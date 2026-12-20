# Filesystem and archive-extraction safety for pscku

**Status:** Research and design proposal, dated 2026-12-20, historically retained below. **v0.2.0 partial implementation:** bounded path/name/URL validation, private `0700`/`0600` no-symlink state/cache/keyring admission, `O_EXCL`/`O_NOFOLLOW` atomic-write/publication helpers, streaming SHA-256 and defensive tar extraction helpers (`internal/archive`), manifest package-location containment, build artifact validation, and root read-only path admission exist with package tests. General untrusted package extraction/installation, privileged staging, and the complete adversarial fixture matrix below are not implemented/exposed; no AUR/external/local package installation exists. No package installation, package transaction, `sudo`/`pkexec` invocation, mount, or host configuration change was performed for the research; see [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md). The body remains design history, not a claim of full implementation.

**Scope:** Filesystem and archive-extraction safety in pscku: untrusted archive and
metadata pathnames, path traversal and absolute paths, symlink and hardlink attacks,
TOCTOU and parent-directory races, special-file entries, archive bombs and resource
quotas, ownership/mode/umask handling, xattrs/ACLs/file capabilities, mount and
bind-mount/root-prefix containment, package cache/state symlink risks, and atomic write
patterns. It maps each threat to concrete Go/OS implementation controls and proposes a
secure extraction/extraction-verification algorithm plus adversarial fixture tests. It
also documents what `pacman`/`libalpm` and `libarchive` actually do in the inspected
versions, so pscku does not accidentally rely on behavior they do not provide.

**Relationship to companion documents:** [`privilege-boundary.md`](privilege-boundary.md)
makes a small fixed root helper the only privileged pscku component and defers local
package-file installation; [`cache-offline.md`](cache-offline.md) defines pscku cache and
state ownership, layout, and atomic update rules; [`external-sources.md`](external-sources.md)
defines artifact integrity and local-source containment; [`repo-index.md`](repo-index.md)
defines bounded parsing of tar-based repository metadata; [`build-sandbox.md`](build-sandbox.md)
isolates untrusted AUR builds; [`test-strategy.md`](test-strategy.md) defines the fake-runner
and opt-in privileged test gates; [`transactions.md`](transactions.md) distinguishes
pscku-owned atomic bookkeeping from pacman's non-atomic package transaction; and
[`arch-compatibility.md`](arch-compatibility.md) records the Go 1.23 module baseline and
filesystem/xattr limitations. This document narrows those requirements to concrete
filesystem and archive-extraction controls.

**Method and source quality:** Primary references are MITRE CWE definitions (CWE 5.1,
pages last updated 2026-12-16), the OWASP Path Traversal Prevention Cheat Sheet, official
Go standard-library and release documentation, Linux man-pages 6.20, libarchive and bsdtar
manual pages plus libarchive's security policy/advisories, Arch Linux manual pages,
ArchWiki, and the pinned `pacman` v7.1.0 source tree. ArchWiki pages are community-held
operational guidance and are not used as proof of source-code behavior. All web sources
were accessed on **2026-12-20**; each URL in Section 10 returned HTTP 200 in a `curl -L`
check on that date unless noted. Local observations were read-only on the same date:

- `go.mod` declares `go 1.23`; the host toolchain reports `go version go1.27.5-X:nodwarf5 linux/amd64`.
  `go doc os.Root` on the host shows the Go 1.24+ API and Go 1.25+ additional methods, but
  those APIs are not available at the declared Go 1.23 module baseline without an explicit
  toolchain/module bump.
- `pacman --version` reports `Pacman v7.1.0 - libalpm v16.0.1`; `/var/cache/pacman/pkg`
  and `/var/lib/pacman` are `root:root` mode `0755`, and the cache contains `.pkg.tar.zst`
  files with `.sig` sidecars. These paths were not modified.
- `pacman` v7.1.0 source was read at release commit
  `5683f8477a0afcc6b331766175a83445b2dcfe89` using the GitHub mirror noted in Section 10
  because the canonical GitLab raw endpoints were not used for line-level reads. Key
  findings were cross-checked against the installed 7.1.0 manual pages.
- At the 2026-12-20 research baseline the repository had no Go source or tests to inspect; Sections 5–8 were a proposed contract, not a description of existing behavior. v0.2.0 now implements only the narrowed subset noted in the status header, not the full extraction/installation model below.

## 1. Recommendation

1. **Do not implement privileged package extraction in pscku.** `pacman`/`libalpm` remains
   the sole extractor for install/remove/upgrade transactions. A root helper must not
   accept caller-selected archive paths, `--root`, `--dbpath`, `--cachedir`, or `--hookdir`;
   it constructs a fixed command from a closed request vocabulary as specified in
   `privilege-boundary.md`. Local package-file installation remains deferred until a
   separate root-owned staging/verification design exists.
2. **Implement pscku-owned extraction only in unprivileged preview/build contexts, into a
   fresh private staging directory.** Examples are materializing a reviewed AUR source tree
   for a sandboxed build or inspecting an untrusted archive without installing it. Never
   extract an untrusted archive directly into the cache root, state directory, build tree,
   system root, or any pre-existing shared directory.
3. **Treat every archive entry name, link target, size, mode, owner, xattr, ACL, and
   metadata field as untrusted input.** Reject an archive if any required entry fails
   validation; do not silently sanitize a traversal into a "safe" name and continue.
   Lexical checks (`filepath.IsLocal`, `io/fs.ValidPath`, `filepath.Localize`) are only a
   first filter; containment must be enforced at the syscall/open time with directory file
   descriptors and no-symlink resolution [12][13][15][16][17].
4. **Use a version-appropriate containment layer.** Recommend raising the module/toolchain
   baseline to Go 1.25+ (or a deliberately tested newer version) to get the complete
   `os.Root` method set [18][19], but note that `os.Root` alone is still insufficient:
   it follows symbolic links that stay inside the root, does not block bind mounts, `/proc`
   magic links, or Unix device files, follows a symlink in the root directory name, and
   documents a Unix race for `Root.Chmod`, `Root.Chown`, and `Root.Chtimes` [13][14].
   Use `os.Root` as a coarse containment layer plus an explicit fd-relative, no-follow
   component walker (or Linux `openat2` resolution flags) and explicit type/ownership/
   mount checks. If staying on Go 1.23, provide the same behavior through an internal
   fd-based layer using `syscall`/`golang.org/x/sys/unix` with platform tests.
5. **Never follow symbolic links while extracting.** Resolve every parent component with
   `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` relative to an opened directory fd, or with
   `openat2` `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS` (plus
   `RESOLVE_NO_XDEV` for private staging where mounts are not expected) [21][22].
   Create links only after validation and after regular files/directories, or reject them
   entirely under a strict policy. Never open an extracted path for verification without
   `O_NOFOLLOW` and a regular-file `fstat` check.
6. **Enforce explicit resource budgets and recover cleanly.** Bound compressed input,
   decompressed bytes, per-entry bytes, entry count, path/component length, depth, link
   count, symlink target length, metadata/xattr bytes, and time. Count bytes from the
   actual decoded stream rather than trusting header sizes [7][8][9]. On any validation,
   limit, write, or verification failure, remove only the known staging tree using
   fd-relative no-follow operations; never publish partial output.
7. **Drop untrusted metadata for pscku-owned extraction.** Create regular files with
   owner-only modes and directories mode `0700` (or a documented safe mode policy below);
   never apply archive UID/GID, setuid/setgid bits, ACLs, file flags, or xattrs, and in
   particular never apply `security.capability`, `security.selinux`, `trusted.*`, or
   `system.posix_acl_*` [28][29][30]. Only `pacman` under the host's configured signature
   policy is allowed to restore trusted package ownership/modes/xattrs during a package
   transaction.
8. **Harden pscku cache/state roots and every file operation inside them.** Roots are
   user-owned `0700` directories; files are `0600`; do not rely on umask for exact modes.
   Open the root once, verify its fd identity/owner/mode/type, and use fd-relative
   operations for all descendants. Reject symlink components, special files, wrong owners,
   and group/world-writable roots or entries. Never use path-based `chmod`/`chown`/xattr
   operations on untrusted paths or `RemoveAll` on a path that could be raced [14][22][26].
   State/manifest updates use temp-file + `fsync` + same-directory `rename` + directory
   `fsync` (and `renameat2(RENAME_NOREPLACE)` where overwrite must be forbidden) [24][32].
9. **Verify root-prefix containment independently of path strings.** A privileged helper's
   root prefix comes only from root-owned configuration, is opened/validated once, and is
   root-owned and not group/world-writable. For pscku staging, verify entries stay on the
   staging mount (device/mount ID and/or `RESOLVE_NO_XDEV`) and reject bind mounts, magic
   links, devices, FIFOs, and sockets. Do not let unprivileged callers choose a root or
   package path [13][14][21][27][35].
10. **Test with adversarial real-filesystem fixtures and deterministic race hooks.** Use
    synthetic tar/zip/gzip bytes, real temporary directories and symlinks, and test-only
    hooks at syscall boundaries to simulate directory/symlink swaps. Default tests must not
    touch `/var/lib/pacman`, `/var/cache/pacman/pkg`, system roots, or require root.

## 2. Threat model, assets, and trust boundaries

### 2.1 Assets

| Asset | Why it matters |
| --- | --- |
| System root filesystem (`/`, `/usr`, `/etc`, `/boot`, mount points) | A path escape or wrong root prefix during privileged extraction can overwrite system files, setuid binaries, kernel/boot artifacts, or service configuration. |
| Pacman local database, package cache, lock, keyring, and logs | Integrity/authenticity policy and transaction state; cache contents and file paths are untrusted data to pscku even when root-owned [42][46]. |
| pscku cache and durable state | Contains verified blobs, advisory metadata, plan/journal/state records, and possibly extracted source workspaces. Other local users must not be able to write, replace, link into, or read private state. |
| Build workspace and materialized source tree | Untrusted AUR/source archives can contain traversal paths, links, special files, or bombs that corrupt the workspace or host before sandboxing. |
| Package archives, repository databases, manifests, and metadata | Inputs from mirrors, AUR, local directories, and custom repositories are untrusted until verified; verification authenticates bytes, not archive structural safety [12][39][40]. |
| Extracted staging tree and publication target | Must contain only validated entries, remain contained under the workspace root, and never be partially published on failure. |
| Root helper and admin-configured root prefix | The authority boundary; if callers can supply a path, root, or writable prefix, containment is lost. |

### 2.2 Actors and assumptions

| Actor | Trust assumption |
| --- | --- |
| Invoking non-root user and its processes | **Untrusted at the privilege boundary.** Controls pscku arguments, environment, working directory, user-owned files, and can race paths in its own directories. Same-UID processes are inside the user's own data trust domain, but must not reach root authority via the helper. |
| Other local users/processes | **Untrusted.** Can create symlinks/hardlinks in shared or misconfigured group/world-writable directories, predict temporary names, attempt mount/namespace tricks, or race pathname resolution. |
| Remote mirrors, AUR, external sources, local source directories | **Untrusted until verified.** Provide archive bytes and metadata; even "trusted" signed packages still require bounded, parser-safe handling outside pacman. |
| Malicious or malformed archive | **Untrusted input.** Controls entry names, types, sizes, compression streams, link targets, modes, owners, xattrs, duplicate entries, and metadata ordering. |
| Administrator and host policy | Trusted when configured safely, but misconfiguration (group/world-writable cache root, broad helper rules, `TrustAll`, disabling sandbox, alternate root on untrusted filesystem) can collapse the boundary. |
| `pacman`/`libalpm` and official signed content | Trusted to perform package transactions under host configuration; package content and scriptlets are root-equivalent. pscku must still not treat pacman as a generic safe extractor for arbitrary untrusted archives. |
| Linux kernel and local filesystem | Trusted to enforce `openat2`, ownership/mode, mount IDs, file capabilities, and `fs.protected_*` when configured. pscku must not depend solely on optional sysctls (for example `fs.protected_symlinks`/`fs.protected_hardlinks`) for containment [35][45]. |

### 2.3 Trust boundary observations

- A signature proves who produced the archive (or at least that it matches a trusted key); it
  does not make a tar parser memory-safe, bound decompression, or make an extraction
  algorithm path-safe. Parser and extraction limits apply to all archives handled by
  pscku itself; signature verification remains mandatory where policy requires it
  [`signatures.md`](signatures.md).
- For unprivileged extraction, attacker-controlled *other users* and *shared directories*
  are the primary TOCTOU concern. For privileged operations, **any user-owned path or
  user-writable directory is untrusted**, including a cache path, a local package path, or
  a temporary directory chosen by the caller.
- `openat`/`openat2`/dirfd containment prevents symlink and parent-directory traversal, but
  does not inherently prevent crossing a root-controlled bind mount, opening a device, or
  following a `/proc` magic link. Type checks, no-follow, no-magic-link, and mount checks
  are separate controls [14][21][23][33][34].

## 3. Evidence about existing tools and implementation constraints

### 3.1 pacman/libalpm v7.1.0

Source review of the pinned v7.1.0 tree establishes the following behavior; pscku must
not assume stronger guarantees:

- **Extraction flags in `perform_extraction`** (`lib/libalpm/add.c`): `ARCHIVE_EXTRACT_OWNER |
  ARCHIVE_EXTRACT_PERM | ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_UNLINK |
  ARCHIVE_EXTRACT_XATTR | ARCHIVE_EXTRACT_SECURE_SYMLINKS`. It does **not** set
  `ARCHIVE_EXTRACT_SECURE_NODOTDOT`, `ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS`,
  `ARCHIVE_EXTRACT_SAFE_WRITES`, or `ARCHIVE_EXTRACT_NO_OVERWRITE` [46].
- **Path composition:** `extract_single_file` builds `filename` with
  `snprintf(..., "%s%s", handle->root, entryname)`, checks that the entry is in the
  package file list (`alpm_filelist_contains`), and calls `archive_read_extract2` with the
  above flags [46]. `add.c` also `chdir(handle->root)` because libarchive requires it for
  hard-link extraction [46]. The file list can come from the archive entries or from a
  package `.MTREE` (`build_filelist_from_mtree` strips a leading `./` from mtree paths) [48].
- **Single-file unpack helper:** `_alpm_unpack` in `lib/libalpm/util.c` changes directory
  to a caller-supplied `prefix`, sets `umask(0022)`, forces modes `0644` for regular files
  and `0755` for directories, and calls `archive_read_extract(archive, entry, 0)` with
  **no secure flags**; `_alpm_unpack_single` is used by `trans.c` to extract `.INSTALL`
  into a temporary directory [47][50]. This helper is not a general untrusted-archive
  extractor despite its use inside pacman.
- **`.MTREE` handling:** `build_filelist_from_mtree` reads the `.MTREE` member into memory
  using `_alpm_greedy_grow` until EOF, without an obvious fixed upper bound in the
  inspected code, then parses it as an mtree archive [48]. A pscku preview path must not
  delegate unbounded archive parsing to `pacman -Qp`/libalpm for a hostile local file
  without its own input/resource bounds or process isolation.
- **Package extraction is trusted-package behavior:** pacman's extraction runs as root
  with `OWNER`, `PERM`, `XATTR`, and `SECURE_SYMLINKS` for signed/trusted packages, and
  supports xattr extraction (added in pacman 6.0.0 per `NEWS`) [46][49]. The host's
  `SigLevel`/`LocalFileSigLevel`/`RemoteFileSigLevel` policy and pacman's file-list checks
  are part of that trust decision [42]. pscku must not bypass or weaken them.

**Implications for pscku:**

1. Do not reimplement privileged extraction; invoke pacman only through the fixed helper
   with fixed, root-owned configuration and no caller-supplied paths/roots.
2. Do not use pacman/libalpm as pscku's untrusted archive inspection/extraction engine.
   Parse archive metadata with a bounded Go reader and never extract a hostile archive
   before applying the controls in Section 5.
3. Never treat a local package path as verified just because it is in a cache directory or
   because pacman will extract it later. Cached files are mutable unless the directory is
   protected and the bytes are verified; local package install needs the deferred
   root-owned staging design from `privilege-boundary.md`.
4. Do not assume pacman's `SECURE_SYMLINKS` alone protects an arbitrary hostile archive with
   `..`, absolute names, hard links, special files, or path races. For system package
   installation, signatures and package contents are trusted under host policy; for
   untrusted input, pscku's own extractor must enforce the stronger contract.
5. `makepkg` builds packages under a temporary root and produces `.pkg.tar.*` archives
   [43]; Arch's package guidelines restrict package names and package directories [44].
   Those packaging conventions are not a containment boundary for untrusted archives:
   pscku must still apply entry-name/type/link/limit validation before any extraction it
   performs itself.

### 3.2 libarchive and bsdtar security notes

- `archive_read_extract` forwards its `flags` argument unmodified to
  `archive_write_disk_set_options`; applications using `archive_write_disk` can choose the
  flags explicitly [36][37].
- Relevant `archive_write_disk` flags include `ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS`
  (refuse absolute paths), `ARCHIVE_EXTRACT_SECURE_NODOTDOT` (refuse any `..` element
  anywhere), `ARCHIVE_EXTRACT_SECURE_SYMLINKS` (refuse extraction whose final location
  would be altered by an on-disk symlink), `ARCHIVE_EXTRACT_NO_OVERWRITE`,
  `ARCHIVE_EXTRACT_SAFE_WRITES` (unique temporary file plus `rename`), `ARCHIVE_EXTRACT_OWNER`,
  `ARCHIVE_EXTRACT_PERM`, `ARCHIVE_EXTRACT_UNLINK`, and `ARCHIVE_EXTRACT_XATTR` [37].
- The libarchive manual states that **by default** absolute paths and `..` paths are not
  refused, symlink location checks are not performed, owner/perms/xattrs are not restored
  unless requested, and implicit directories obey umask while explicit objects obey umask
  unless `ARCHIVE_EXTRACT_PERM` is set. It explicitly warns that restoring `aa/../bb`
  creates intermediate directories unless `SECURE_NODOTDOT` is set, and that the
  symlink-security check disables support for some over-`PATH_MAX` pathnames [37].
  `ARCHIVE_EXTRACT_OWNER` and `ARCHIVE_EXTRACT_PERM` can restore SGID/SUID bits when
  ownership is correct, and `ARCHIVE_EXTRACT_XATTR` restores extended attributes on disk
  [37].
- `bsdtar`'s `SECURITY` section documents that by default it strips leading `/`, refuses
  `..` path components, and checks for symlinks; `-P` suppresses these behaviors and
  allows preservation of absolute paths, `..`, and symlinks to other directories. `-U`
  removes intervening symlinks rather than refusing the entry. The manual advises
  examining archives before extraction and not extracting untrusted archives as superuser
  [38].
- libarchive is a C streaming library with a maintained security policy and advisory list;
  pathname flags are not a substitute for memory-safe parsing, resource bounds, and prompt
  library updates [39][40][51]. Filenames in archives may be arbitrary byte sequences or
  encodings; pscku must treat names as untrusted bytes and must not perform lossy locale
  or encoding conversions before validation [51].

**Implication:** if pscku ever invokes `bsdtar`/`tar`/libarchive as an external helper, it
must not rely on defaults and must pass every relevant secure flag, use unprivileged
private staging, reject unsupported entries, and verify the result. For pscku's own
extractor, a Go implementation with explicit fd-relative syscalls is easier to make
auditable and is preferred.

### 3.3 Go standard-library controls and baseline caveats

- Go 1.24 added `os.Root`/`os.OpenRoot` for directory-limited filesystem access, built on
  `openat` on Unix [13][18]. Go 1.25 added `Root.Chmod`, `Root.Chown`, `Root.Chtimes`,
  `Root.Lchown`, `Root.Link`, `Root.MkdirAll`, `Root.ReadFile`, `Root.Readlink`,
  `Root.RemoveAll`, `Root.Rename`, `Root.Symlink`, and `Root.WriteFile` [19].
- `os.Root` rejects components/links that escape the root, tracks the root directory by fd
  across renames/deletions, and follows symlinks that stay inside the root. It explicitly
  does **not** prohibit traversal of filesystem boundaries, Linux bind mounts, `/proc`
  special files, or Unix device files; `OpenRoot` follows symlinks in the root directory
  name; and on Unix `Root.Chmod`/`Chown`/`Chtimes` are documented as racy if the target is
  changed from a regular file to a symlink [13][14].
- `Root.Symlink` documents that it **does not validate `oldname`**, which may reference a
  location outside the root [14]. A link target must therefore be validated by pscku before
  calling it (or links must be rejected).
- `filepath.IsLocal` is purely lexical and does not account for symlinks [15].
  `io/fs.ValidPath` validates slash-separated paths (no `.`, `..`, empty elements, leading
  or trailing slash) but accepts backslash/colon as ordinary characters and requires the
  caller not to interpret them as separators [17]. `filepath.Localize` requires valid
  `fs` paths and rejects representations the OS cannot express [16].
- The current module baseline is Go 1.23 (`go.mod`), so `os.Root` is not available unless
  the module/toolchain is deliberately raised. `go1.27.5` is installed on the research
  host, but relying on the host toolchain does not change the module's declared language
  baseline for other users.
- **Recommended approach:** raise the module/toolchain baseline to Go 1.25+ and wrap all
  untrusted filesystem operations in an internal safe-filesystem package. Do not use
  `filepath.Join`/`filepath.Clean`/`filepath.EvalSymlinks` followed by a separate path-based
  syscall as the containment mechanism; the Open/use gap is a TOCTOU bug [3][6][13].

## 4. Threat catalog mapped to concrete controls

The invariants in the last column are testable requirements. "Reject" means fail closed
with a typed error and clean up staging; it does not mean skip the entry and continue.
CWE labels beyond the principal definitions in Section 10 are descriptive mappings to the
MITRE CWE taxonomy; the dedicated current definitions cited here are [1]–[11].

### 4.1 Pathname, traversal, and absolute-path attacks

| ID | Threat | CWE | Concrete control (Go/Linux) | Testable invariant |
| --- | --- | --- | --- | --- |
| T1 | Relative traversal (`../`, `a/../../x`) in archive entry name | CWE-22/23 [1] | Validate raw and normalized entry names; reject any `..` or `.` component; enforce at open time with dirfd walk / `openat2` `RESOLVE_BENEATH`; never rely on string prefix checks | No write/read/create occurs outside staging root; outside sentinel unchanged; error is path-escape |
| T2 | Absolute path (`/etc/passwd`, `//host/share`) or drive/UNC-style name | CWE-22/36 [1][12] | Reject leading `/` before joining; do not blindly strip leading `/` unless the archive policy explicitly defines normalization and records it; on Linux still reject Windows device/UNC forms in archive names under strict policy | Entry rejected before any filesystem mutation; root directory contains only expected entries |
| T3 | Empty component, `.` segment, duplicate separators, trailing slash mismatch, overlong/deep path | CWE-22/400 [1][8] | Split/validate bytes conservatively; reject empty segments, `.`/`..`, NUL, control characters, invalid/ambiguous names as policy requires; enforce component/path/depth caps (`NAME_MAX`/`PATH_MAX` are kernel/fs limits, not safety budgets); reject `a/` for regular files | Overlong/deep/ambiguous name rejected before open; no partial file |
| T4 | Silent normalization bug (`Clean`/join hiding traversal, decoded separators, backslash ambiguity) | CWE-22/182 [1][12] | Validate the exact input bytes; decode only at the defined protocol layer once; never re-decode; never use `filepath.Join(base, untrusted)` for containment; for Linux do not treat backslash as separator and document strict rejection policy for untrusted names | Both raw and normalized names checked; encoded/backslash fixtures fail closed; no file created |
| T5 | Duplicate or colliding entries (repeat after link/dir, case-fold or normalization collision) | CWE-22/59 [1][2] | Reject duplicate normalized paths in one archive by default; maintain a manifest keyed by exact path bytes; require explicit overwrite policy otherwise; restrict writable extraction roots to case-sensitive local filesystems or detect unsupported FS | Duplicate entry rejected; earlier entry not replaced/traversed |
| T6 | Untrusted name used in filesystem path for metadata/cache/state/lock | CWE-22/73 [1] | Never use archive/package names as cache/state path components; use fixed labels or content digests; keep names in metadata only; validate all identifiers against allowlists | Hostile package/archive name cannot alter path under cache/state root |

### 4.2 Symlink, hardlink, and magic-link attacks

| ID | Threat | CWE | Concrete control (Go/Linux) | Testable invariant |
| --- | --- | --- | --- | --- |
| T7 | Archive creates symlink to outside (`link -> /etc` or `../../`) then writes through it | CWE-59/61 [2][4] | Reject absolute targets, escaping relative targets, NUL/overlong targets; defer symlink creation until after files/dirs; never follow symlinks in writes; resolve parent components with `O_NOFOLLOW` or `RESOLVE_NO_SYMLINKS`; strict policy rejects all symlinks or rejects `..` in targets | No write through link; outside file unchanged; symlink target either rejected or verified contained |
| T8 | Pre-existing symlink in destination parent or final target | CWE-59/61 [2][4] | Fresh private staging root; create dirs/files with `mkdirat`/`openat` + `O_NOFOLLOW`; if target exists and is symlink, reject; never use `os.OpenFile` on a path with attacker-controllable ancestors; hold dir fds | Pre-seeded symlink causes ELOOP/rejection, never follows to sentinel |
| T9 | Symlink chain/cycle/dangling path escapes or causes unbounded resolution | CWE-59/61 [2][4] | Limit symlink count/target length; after creation verify target resolution stays within root; reject cycles; strict mode rejects `..` segments in symlink targets; never use `filepath.EvalSymlinks` for security decisions [13] | Chain escape/cycle fixture rejected; bounded error; no outside access |
| T10 | Hardlink entry to outside file (`/etc/shadow`, host path) or to a symlink/directory/special file | CWE-59/62 [2][5] | Reject absolute/escaping hardlink targets; permit only targets that are regular files already extracted in this run inside the same root; never use `AT_SYMLINK_FOLLOW`; use `linkat` with dirfd relative names and reject if target is not in manifest; hardlinks are root-relative in tar and need explicit normalization | Hardlink to outside/symlink/dir/special rejected; no new link created; link count unchanged |
| T11 | Hardlink to file outside tree introduced by race or existing inode; hardlink-count/nlink attack | CWE-59/62/363 [2][5][6] | Fresh root prevents pre-existing files; verify every regular file's observed in-tree hardlink count matches `st_nlink` for the staging tree; reject unexpected external links; never expose staging tree until verified | Verification detects external link (`nlink > observed links`) and fails closed |
| T12 | `/proc` magic links or special symlink-like objects | CWE-59/61 [2][4] | `openat2` `RESOLVE_NO_MAGICLINKS` / `RESOLVE_NO_SYMLINKS`; reject `/proc`, `/sys`, `/dev` from staging roots; never extract into `/proc` or a path containing magic links | Magic-link fixture/bind test rejected; `RESOLVE_NO_MAGICLINKS` or component walk blocks it |

### 4.3 TOCTOU, parent-directory races, and fd misuse

| ID | Threat | CWE | Concrete control (Go/Linux) | Testable invariant |
| --- | --- | --- | --- | --- |
| T13 | Check-then-use race replacing a path component with a symlink between validation and open/write | CWE-367/363 [3][6] | Operate on directory fds and open files with `openat`/`openat2`; validate the opened fd via `fstat`; never re-open by path after checking; use `renameat2`/`unlinkat`/`linkat` relative to dirfd [21][22][24][26] | Deterministic race hook swap cannot redirect any operation outside root; outside sentinel untouched |
| T14 | Parent-directory rename/move race during traversal (`a/b/c/../../`) | CWE-367/363 [3][6] | Component-by-component fd walk holding current dir fd; reject `..`; `openat2` `RESOLVE_BENEATH` (retry/fail on `EAGAIN` race indication, bounded attempts; never fall back to insecure path resolution); no `chdir` in concurrent processes [21][13] | Rename/swap concurrency test produces either success contained in original fd tree or error, never escape |
| T15 | Race between `lstat` and `chmod`/`chown`/`setxattr`/`remove` on symlink target | CWE-367 [3] | Perform metadata operations on open file descriptors (`fchmod`, `fchown`, `fsetxattr`, `fremovexattr`, `ftruncate`, `fsync`), not paths; for symlinks operate on link itself only if required and never follow; `os.Root.Chmod/Chown/Chtimes` have documented race on Unix [14] | Hook changing target to symlink mid-metadata-op has no effect on outside file; chmod/chown fails or acts on fd only |
| T16 | Path-based cleanup (`os.RemoveAll`, recursive delete) follows/races into outside tree | CWE-367/59 [3][2] | Cleanup through root fd using `openat`/`unlinkat` (`AT_REMOVEDIR` for dirs), never following symlinks; verify root fd/device/inode; remove only known staging tree; never delete unknown directories | Cleanup when staging contains symlink to outside leaves outside tree intact |
| T17 | Extraction writes through a swapped directory between `Mkdir` and file creation | CWE-367/363 [3][6] | Create/open each directory fd no-follow, verify `fstat` is directory owned by us, then use that fd for child creation; create final file temporarily in the same directory fd and rename/link no-replace | Race hook swapping parent after validation cannot redirect child write |

### 4.4 Special-file entries and blocking objects

| ID | Threat | CWE | Concrete control (Go/Linux) | Testable invariant |
| --- | --- | --- | --- | --- |
| T18 | Archive contains character/block device, FIFO, socket, or unknown type | CWE-59/400 [2][8] | Allowlist entry types (`regular`, `directory`, optionally validated `symlink`/`hardlink`); reject all other `tar`/`zip` types; never call `mknod`, `mkfifo`, or create sockets; reject unsupported sparse/PAX extension semantics or bound expanded size | No special file created; error is unsupported-type; staging contains nothing |
| T19 | Pre-existing FIFO/device/socket at target causes block or side effects on open | CWE-400/59 [8][2] | Fresh root; open targets with `O_NOFOLLOW` and check `fstat` type; open with `O_NONBLOCK` only if absolutely needed? Prefer never opening unknown existing targets; verify type from `fstat` after open; reject non-regular/non-dir; use `O_DIRECTORY` for dirs [22] | Pre-created FIFO never blocks test; rejected by type check; no side effect |
| T20 | Sparse file/GNU/PAX metadata expands far beyond apparent size | CWE-409/400 [7][8] | Count decoded bytes and written bytes, including holes/sparse expansion, against per-entry/total caps; do not trust header size; reject or limit sparse entries per policy; bound PAX record count/size | Sparse bomb hits budget before exhausting disk/inodes; cleanup removes partial file |
| T21 | Tar/zip metadata parser reads huge headers/long names/PAX/xattrs into memory | CWE-409/400/770 [7][8][9] | Stream with bounded readers; enforce max header/name/link/PAX/xattr bytes and entry count; reject on first overflow; do not allocate based on declared sizes; optionally isolate parser if C lib used | Oversized PAX/header fixture rejected with bounded memory; no partial files |

### 4.5 Archive bombs, quotas, and denial of service

| ID | Threat | CWE | Concrete control (Go/Linux) | Testable invariant |
| --- | --- | --- | --- | --- |
| T22 | Compression bomb (gzip/xz/zstd/bzip2) expands far beyond input or declared size | CWE-409 [7] | Bound compressed input size; track actual decompressed bytes from a counting reader; enforce per-entry, total output, ratio ceiling as secondary signal, entry count, time; abort stream early; do not trust declared uncompressed sizes | Manifest with tiny compressed data and > cap output fails before cap exceed; no complete extraction |
| T23 | Many tiny entries/inodes or deep hierarchy exhausts inodes/metadata | CWE-400/770 [8][9] | Caps on entry count, directory count, path depth, path bytes, total metadata; preflight free space/inodes via `statfs` as advisory only; fail closed on limits [45] | Entry-count/depth boundary accepts at cap and rejects cap+1; no partial tree published |
| T24 | Disk full/EDQUOT/EIO/ENOSPC midway through extraction | CWE-400 [8] | Write errors propagate; per-write/close/fsync checks; budget accounting; cleanup staging; never publish partial; do not treat partial extraction as success | Fault-injected short write/ENOSPC leaves no published output and cleans staging |
| T25 | Slow/hostile stream or decompressor consumes CPU/time | CWE-400 [8] | Context/cancellation with deadline; bounded CPU/time for extraction task; avoid unbounded goroutines/buffers; if external helper used, process timeout/resource controls (documented separately) | Deadline expiry aborts and cleans; no stuck goroutine forever |
| T26 | Cache/state quota evasion or exhaustion through metadata/entries | CWE-400/770 [8][9] | Existing cache/state budgets/LRU (`cache-offline.md`); bound state record and metadata size; reject oversized entries before write; reserve/account bytes; fsync errors treated as write failure | Over-budget write rejected before exceeding quota; failed refresh does not replace last good state |

### 4.6 Ownership, mode, setuid/setgid, umask, ACLs, xattrs, and capabilities

| ID | Threat | CWE | Concrete control (Go/Linux) | Testable invariant |
| --- | --- | --- | --- | --- |
| T27 | Archive owner/mode grants root ownership/setuid/setgid/world-write or sticky tricks | CWE-250/732/276 [10][11][45] | For untrusted extraction: ignore archive UID/GID; never `chown`; strip SUID/SGID/sticky/world/group bits; create files `0600` (or documented `0600`/`0700` user-exec policy) and dirs `0700`; use `fchmod` on fd after creation; never rely on umask for exact security mode [22][31] | Archive `04755`/`0666`/`0777` produces owner-only non-special mode; extracted files owned by euid; no setuid/capability bit |
| T28 | Process umask changed by embedding application/goroutine race yields broad permissions | CWE-732/276 [10][11] | Do not rely on process-wide `umask` for pscku security modes (it is process-global and racy in concurrent Go programs); pass explicit restrictive modes at `openat`/`mkdirat` and `fchmod` on opened fds; document startup umask as defense in depth only [22][31] | With umask `0000` test, extracted/staging files remain `0600`/dirs `0700`; with umask `0077` same |
| T29 | xattrs/ACLs restore `security.capability` (file caps), `security.selinux`, `trusted.*`, ACLs | CWE-732/250 [10][29][28] | Do not read/apply archive xattrs/ACLs for untrusted extraction; drop all xattrs/ACLs and file flags; never set `security.capability`; if future need for `user.*`, use strict namespace allowlist + size cap on open fd (`fsetxattr`), never `security.*`/`trusted.*`/`system.*` [28][29] | Archive with `security.capability` xattr extracts no capability; `getcap`/`flistxattr` verification shows allowed set only (empty by default) |
| T30 | File capabilities and namespaced v3 caps survive copy/move or staging into privileged path | CWE-250/732 [10][29] | Strip all xattrs/caps when materializing untrusted files; root helper copies only verifiable regular bytes from a trusted fd and creates destination with fixed metadata; never `rename`/`cp --preserve=xattr` a user-controlled tree into a root-owned path; `chown` clears file caps on owner/group change (but do not rely on this instead of stripping) [29][30] | Hostile v3 capability fixture yields destination with no `security.capability`; helper rejects non-root-owned source |
| T31 | ACL/default ACL or SGID parent directory alters created file permissions/group | CWE-732/276 [10][11] | Use private `0700` staging parent created/verified without default ACL inheritance surprises; check resulting mode/owner via `fstat` after create; `fchmod` explicitly; refuse group/world-writable roots; do not create under SUID/SGID shared dirs | SGID/default-ACL fixture still yields owner-only mode or is rejected; verification detects mismatch |
| T32 | Hardlink or existing file has different owner/mode than expected; overwrite of existing target | CWE-732/59 [10][2] | Reject unexpected existing target in fresh staging; if overwrite policy exists, verify target is a regular file owned by euid, no links, and replace atomically with controlled metadata; never follow target symlink; for cache/state require owner==euid, no group/world write [30][22] | Wrong-owner/mode target refused; symlink target unchanged |

### 4.7 Mount, bind-mount, device, and root-prefix containment

| ID | Threat | CWE | Concrete control (Go/Linux) | Testable invariant |
| --- | --- | --- | --- | --- |
| T33 | Staging root path crosses a bind mount/mount point or contains a mounted filesystem | CWE-59/73 [2][3] | For untrusted staging/verification, open with `openat2` `RESOLVE_NO_XDEV\|RESOLVE_NO_MAGICLINKS` where available; compare `st_dev` and `statx(STATX_MNT_ID)` of each directory/file to the opened staging root mount ID; reject differing device/mount IDs [21][27] | Bind-mount fixture (optional Linux test) rejected; same-mount extraction succeeds |
| T34 | `os.Root` allows bind mounts, `/proc` magic links, or device access inside root | CWE-59/73 [2][14] | Do not rely on `os.Root` alone; add `RESOLVE_NO_XDEV`/`NO_MAGICLINKS` for staging; reject `/proc`, `/sys`, `/dev` as extraction roots; reject non-regular/non-dir entry types; verify `fstat` type before read/write [14][21][23] | Device/FIFO/magic-link/bind-mount tests fail closed; no access to host devices |
| T35 | Root prefix is caller-chosen, symlinked, world-writable, or on untrusted filesystem | CWE-73/59/732 [2][10] | Root helper accepts root only from root-owned admin config/fixed constant; validate absolute path, reject caller-supplied `--root`/`--dbpath`/`--cachedir`/`--hookdir`; open root prefix relative to trusted `/` using no-symlink walk (`openat2 RESOLVE_NO_SYMLINKS` or component `O_NOFOLLOW`), verify uid 0 and mode not group/world-writable for every prefix component and final root; reject unprivileged mounts, FUSE/9p/NFS if admin has not explicitly allowed them; hold root fd [41][42][21][27] | Helper rejects caller root/path arguments; symlink ancestor/world-writable root rejected before pacman spawn |
| T36 | `pacman --root`/`RootDir`/`--sysroot` path confusion or trailing-slash/root composition error | CWE-73/22 [2][1] | Keep pacman's configured absolute paths authoritative; remember pacman's `RootDir`/`DBPath`/`CacheDir`/`HookDir`/`GPGDir`/`LogFile` absolute paths are not universally prepended (man page notes) and `--root` is not suitable for mounted guest systems (`--sysroot` has different semantics); display resolved paths; helper constructs exact fixed argv and config; never pass untrusted root strings [41][42] | Config with nonstandard root/dbpath/cache resolves as pacman reports; helper test refuses `--root`/`--dbpath`/`--sysroot` from caller |
| T37 | Unprivileged user namespace/bind mount tricks against a privileged staging/root path | CWE-59/250 [2][10][33][34] | Keep privileged staging root-owned `0700` outside user-writable paths; require root-owned dirs and no user-controlled mount namespace visibility; use mount-ID/device checks; apply `MS_PRIVATE`/appropriate mount handling only in administrator-managed environments; never accept a user path as root staging [33][34] | User-namespace test cannot introduce a mount into helper staging; helper refuses user-owned staging root |

### 4.8 Package cache, state, and symlink/TOCTOU risks

| ID | Threat | CWE | Concrete control (Go/Linux) | Testable invariant |
| --- | --- | --- | --- | --- |
| T38 | Cache/state root is symlink, group/world-writable, wrong owner, or on untrusted fs | CWE-59/732 [2][10] | Create roots `0700`; open root once and `fstat` check type directory, owner==euid, no group/world write bits, expected device; reject shared roots/wrong owners rather than chmod them; for root path symlink policy either reject (`O_NOFOLLOW`) or allow only if resolved target passes ownership/local-fs checks; never re-resolve after open [22][27][45] | Root mode `0777`/wrong owner/symlink-swapped test refused; valid root accepted; operations use held root fd |
| T39 | Symlink or hardlink inside cache tree redirects blob/entry/state access | CWE-59 [2] | Open every descendant component with `O_DIRECTORY\|O_NOFOLLOW` or `openat2 RESOLVE_NO_SYMLINKS`; reject non-dir components/symlink blobs; blobs are regular files owned by euid, mode no group/world write, size/hash verified; never use `filepath.EvalSymlinks` for validation [13][21][22] | Symlink component/blob rejected with ELOOP; outside sentinel untouched |
| T40 | Temp file squatting/predictable name or temp symlink attack | CWE-377/59 [2] | Use `O_TMPFILE` where supported or `openat` with random name, `O_CREAT\|O_EXCL\|O_NOFOLLOW\|O_CLOEXEC`, mode `0600`; retry bounded on collision; never use predictable fixed temp names; never open an existing temp path | Pre-created temp path causes EEXIST/retry or fail, never opens attacker file; created mode 0600 |
| T41 | Cache/state file replaced or modified between verification and use | CWE-367/59 [3][2] | Verify bytes through an open fd (`fstat` regular/owner/size + hash), then use fd or atomically copy to a trusted fd/new file; do not verify one path and later reopen by path for a privileged operation; cache tree permissions prevent other-user replacement; for cache blobs verify on every read and quarantine corrupt entries; local package path never trusted across privilege boundary (`privilege-boundary.md`) | Hook swapping file after digest check causes re-open/use failure or hash re-check failure, never acceptance of wrong bytes |
| T42 | State file target replaced by symlink before atomic rename; parent directory swapped | CWE-59/367 [2][3] | Open state parent via verifier root fd; `renameat`/`renameat2` relative to trusted dirfd; `rename` replaces symlink itself rather than following it [24]; verify existing target is regular owned by euid before starting; fsync file/dir [32]; parent dir `0700` blocks other users | Symlink at state path is replaced/failed, outside target unchanged; parent symlink swap cannot redirect dirfd operations |
| T43 | Lock file symlink or active-lock unlink race | CWE-59/362 [2] | Open lock relative to cache/state root with `O_CREAT\|O_RDWR\|O_NOFOLLOW\|O_CLOEXEC` mode `0600`; `flock(2)` on fd; never unlink active lock; treat symlink/wrong-owner lock as refusal; follow `pacman-locking.md` for pacman's `db.lck` (never touch it) | Symlink lock rejected; active lock not unlinked; concurrent processes serialize/fail cleanly |
| T44 | GC/cleanup follows symlink inside cache/state tree and deletes outside files | CWE-59/367 [2][3] | Directory-fd walk with `O_NOFOLLOW\|O_DIRECTORY`, `unlinkat` without following symlink; verify root fd/inode/owner; delete only entries matching strict stale/temp naming under owned root; never `os.RemoveAll` on an untrusted/raced path | Cache contains symlink to outside sentinel; GC leaves sentinel and outside tree intact |
| T45 | Pacman cache contents treated as trusted or written by unprivileged pscku | CWE-345/59 [2] | Treat `/var/cache/pacman/pkg` as pacman-owned untrusted bytes for scanning; do not write there as unprivileged; verify signatures/integrity under pacman policy; never copy a user-writable cache file into root staging without verification/fd handoff; use fixed helper rules | Hostile cache file rejected by pacman policy/signature; pscku does not create/modify files in root cache |

### 4.9 Atomic writes, publication, cleanup, and crash consistency

| ID | Threat | CWE | Concrete control (Go/Linux) | Testable invariant |
| --- | --- | --- | --- | --- |
| T46 | In-place truncate/write exposes partial state or corrupts last good state on crash | CWE-362/367 [3] | Write new state/manifest to temp file in same directory, `fchmod` `0600`, write-all, `fsync`; close with error check; `renameat` atomic replace (or `RENAME_NOREPLACE` when creation must not overwrite); `fsync` directory; leave old file intact on any error [24][32] | Fault injection at write/fsync/close/rename leaves old valid state or no state, never truncated state |
| T47 | Cross-filesystem temp/rename (`EXDEV`) or wrong directory breaks atomicity | CWE-362 [3] | Create temp in the **same directory** as target (`rename` same mount only); handle `EXDEV` as error, not copy-in-place; for staging publication put staging sibling under same private parent/mount | Cross-device test fails closed; no partial target |
| T48 | Publishing partial/unverified staging tree or clobbering existing final path | CWE-367/59 [3][2] | Run full verification before publication; publish only via `renameat2(RENAME_NOREPLACE)` when destination must not exist; if overwrite forbidden/unsupported, fail closed; fsync parent; never merge untrusted tree over existing tree by walking paths | Failed verification leaves final path absent/unchanged; existing destination not replaced without explicit policy |
| T49 | Crash leaves orphan staging/temp with untrusted content or accidental deletion of unrelated data | CWE-400/59 [8][2] | Orphan cleanup restricted to strict prefix/pattern under pscku-owned `0700` parent, opened via fd, no symlink following, age threshold, ownership/mode checks; cleanup errors reported/quarantined; never delete unknown directories | Simulated crash leaves only matching orphan; GC deletes orphan not unknown sibling or symlink target |
| T50 | Error messages/logs leak paths/control data or treat malicious names as format strings | CWE-117/209 [1] | Cap and escape/sanitize untrusted names in errors/logs; never format untrusted bytes as format string; avoid full host path leaks in helper responses; log structured data | Hostile name with newlines/control characters cannot forge log lines; bounded output |

## 5. Secure extraction and extraction-verification algorithm

This is a proposed contract for **unprivileged pscku-owned extraction** (for example,
materializing reviewed AUR source trees or inspecting untrusted archives). It is not a
replacement for pacman's trusted package transaction. If extraction is not needed, prefer
streaming metadata parsing over materializing files.

### 5.1 Preconditions and explicit budgets

The extractor must receive an explicit policy with hard limits; these are implementation
configuration, not guessed defaults baked into security checks. At minimum define:

| Limit | Meaning | Required behavior |
| --- | --- | --- |
| `MaxInputBytes` | Maximum compressed/archive input bytes accepted from a file/stream | Stop reading at cap + 1; reject if exceeded |
| `MaxEntryBytes` | Maximum decoded bytes for one regular file (including sparse expansion) | Count actual written bytes; reject before/at cap |
| `MaxTotalBytes` | Maximum total decoded file bytes written | Count globally across entries; reject before/at cap |
| `MaxEntries` | Maximum number of entries (including directories/links/metadata) | Reject at cap + 1 before creating extra object |
| `MaxPathBytes`, `MaxComponentBytes`, `MaxDepth` | Path/name/depth caps (component cap must not exceed filesystem/kernel `NAME_MAX`; total must be checked before use, not by assuming `PATH_MAX` construction) | Reject invalid/overlong/deep names early |
| `MaxLinks`, `MaxSymlinkTargetBytes` | Link count and symlink target length | Reject over cap or cycle/depth |
| `MaxMetadataBytes`, `MaxXattrBytes`, `MaxXattrCount` | PAX/headers/xattrs/metadata | Bound streaming reads; drop xattrs by default; reject oversized metadata |
| `MaxTime` | Wall-clock/CPU deadline for extraction and verification | Cancel via context; abort and clean up |
| Free-space/inode check | Advisory preflight via `statfs` (not a reservation) | Fail early if obviously insufficient; always enforce write-byte budgets at runtime |

Strict metadata policy for untrusted extraction:

- Preserve only **user-executable intent** for regular files if needed by the build
  context: for example, write regular files as `0600`, or `0700` when the archive mode's
  owner-execute bit is set; directories always `0700`; symlinks have no meaningful mode.
  Do not preserve group/other permissions, setuid/setgid, sticky bits on files, ACLs, file
  flags, ownership, or xattrs. This is a proposed policy; whichever exact safe mode policy
  is chosen must be documented and tested at both `umask 0000` and `umask 0077`.
- Never apply archive UID/GID. Never call `chown`/`lchown` for untrusted extraction (root
  helper must not do it either).
- Drop all xattrs/ACLs/file flags. In particular never apply `security.capability`,
  `security.selinux`, `trusted.*`, or `system.posix_acl_*` [28][29]. If a future trusted
  path needs a specific `user.*` attribute, use an explicit allowlist and `fsetxattr` on
  an open regular-file fd with byte/count caps; do not preserve arbitrary archive metadata.

### 5.2 Containment invariants

The implementation must preserve all of these across every entry, every error path, and
every race:

- **I1 — Root identity:** The extraction root is a freshly created private directory
  (`MkdirTemp`/`mkdirat` under a private parent), owned by the effective user, mode `0700`,
  and held open as a directory fd. Its device/inode/mount ID are recorded and verified
  before publication/cleanup.
- **I2 — Path containment at use:** Every filesystem operation is relative to a held
  directory fd; no pathname string containing untrusted components is passed to path-based
  `os` functions after validation. No operation traverses `..`, absolute paths, symlinks in
  parent components, or magic links.
- **I3 — No traversal via symlinks:** During extraction, no write, mkdir, metadata update,
  open, rename, link, or unlink follows a symbolic link. Symlink entries are deferred and
  created only after validation; strict policy may reject all links.
- **I4 — Type allowlist:** Only regular files, directories, and policy-permitted validated
  links exist in staging. No devices, FIFOs, sockets, or unknown file types are created or
  opened. Verification rejects any unexpected type.
- **I5 — Metadata minimization:** Extracted files have owner-only safe modes, no
  setuid/setgid/world/group bits, no ownership changes, no ACLs/file flags, and no xattrs
  outside the explicit allowlist.
- **I6 — Budgets:** Total input bytes, decoded bytes, entries, paths, links, metadata, and
  time are accounted from actual data, and any overflow aborts before publication.
- **I7 — Single mount (staging):** Staging entries remain on the staging root's device and
  mount ID (unless an explicitly documented policy permits crossing an administrator-managed
  mount); `openat2 RESOLVE_NO_XDEV`/mount-ID checks detect bind mounts.
- **I8 — No duplicate clobber:** Duplicate normalized entry names are rejected; no entry
  replaces another unless an explicit policy exists and uses an atomic no-follow replace.
- **I9 — Verification before publication:** Before a staging tree is used as an output or
  published, a full fd-relative verification pass checks paths, types, links, modes/owners,
  xattrs, manifest hashes/sizes, link counts, and mount consistency.
- **I10 — Failure cleanup:** On any failure, only the known staging tree is removed using
  fd-relative no-follow operations; partial output is never published; outside paths remain
  untouched.
- **I11 — Atomic publication:** Publication of a completed tree uses same-filesystem
  `renameat2(RENAME_NOREPLACE)` (or a documented atomic replace for state only), with
  directory `fsync`; cross-device rename is an error.
- **I12 — Truthful result:** A successful return means every entry passed validation,
  limits, extraction, and verification; no warning/partial extraction is reported as
  success.

### 5.3 Algorithm (proposed; illustrative pseudocode)

The following is a normative sequence, written in Go-like pseudocode rather than
compilable code. It uses explicit fd-relative helper names so the required syscall
behavior is visible. On Linux, `openat2` with `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|
RESOLVE_NO_MAGICLINKS` (and `RESOLVE_NO_XDEV` for staging) may implement the component
walk in one syscall; if unavailable, the component-by-component `openat` walk with
`O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` and `fstat` is required. Do not fall back to plain path
opening on error [21][22].

```text
secureExtract(ctx, archiveStream, policy) -> (verifiedTree, error):
  # Phase 0: admission and private root
  require !euidIsRoot()                       # pscku-owned extraction is unprivileged
  parent = openPrivateStagingParent(policy)   # existing 0700 dir owned by euid, fd held
  rootName = randomName(policy)               # crypto/rand; collision bounded
  mkdirat(parent.fd, rootName, 0700)
  root = openat(parent.fd, rootName,
                O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)  # plus openat2 NO_SYMLINKS
  verifyDirFd(root, euid, modeNoGroupOtherWrite)
  rootStat = fstat(root); rootMnt = statxMntId(root)

  # State: manifest of exact path bytes -> entry record; created directories;
  # deferred links; counters; optional hashes/sizes for verification.
  budget = newBudget(policy)
  manifest = newManifest()
  deferredLinks = boundedList(policy.MaxLinks)

  try:
    # Phase 1: stream entries, extract regular files/directories only
    for rawHeader in boundedArchiveReader(archiveStream, policy):
      budget.entryCount++ ; checkEntryCount(budget)
      name = validateEntryName(rawHeader.Name, policy)   # raw bytes first; no NUL;
                                                         # no abs; no ./..; no empty;
                                                         # backslash policy; length/depth
      if duplicate(manifest, name): reject("duplicate entry")

      switch rawHeader.Type:
        case Regular:
          # Reject sparse/unknown unless explicitly bounded and handled.
          checkDeclaredSizeAgainstCaps(rawHeader.Size, budget)  # advisory only
          parentFd, base = walkParentsCreate(root, dirname(name), policy, rootMnt)
              # component-by-component: openat(dirfd, comp,
              #   O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
              # if ENOENT: mkdirat(dirfd, comp, 0700) then open no-follow
              # verify fstat dir, owner==euid, no group/other bits, same mntId
              # any symlink/non-dir/mount-crossing => reject
          tmpName = randomName(policy)
          fd = openat(parentFd, tmpName,
                      O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600)
              # O_TMPFILE alternative on same parent where supported
          streamCopyBounded(rawHeader.Data, fd, budget, MaxEntryBytes, MaxTotalBytes)
              # read actual decoded bytes via LimitReader+counting writer;
              # write-all loop; propagate ENOSPC/EDQUOT/EIO/short write
          mode = safeFileMode(rawHeader.Mode, policy)  # 0600 or 0700; no special bits
          fchmod(fd, mode)
          fstat(fd) verify regular, owner==euid, size==countedBytes
          # no xattr/ACL/owner/times/flags from archive
          closeChecked(fd)
          renameat2(parentFd, tmpName, parentFd, base, RENAME_NOREPLACE)
              # if unsupported, fail closed or use a documented no-overwrite
              # strategy that is race-safe under the private root
          manifest.add(name, Regular, countedBytes, mode)

        case Directory:
          parentFd, base = walkParentsCreate(root, dirname(name), ...)
          mkdirat(parentFd, base, 0700) -> EEXIST? reject duplicate/conflict
          fd = openat(parentFd, base, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
          verifyDirFd(fd, euid, 0700); fchmod(fd, 0700); closeChecked(fd)
          manifest.add(name, Directory, mode=0700)

        case Symlink:
          validateLinkTarget(rawHeader.Linkname, name, policy)
              # reject empty/NUL/absolute; reject escaping resolution; strict policy
              # rejects any .. in target; bounds length/count
          deferredLinks.add(Symlink, name, validatedTarget)

        case Hardlink:
          target = validateHardlinkTarget(rawHeader.Linkname, policy)
              # tar hardlink targets are archive-root-relative; normalize and
              # require safe local path (no abs, no .., no NUL, no duplicate)
          deferredLinks.add(Hardlink, name, target)

        default:
          reject("unsupported entry type: devices/fifo/socket/unknown/sparse")

    # Phase 2: materialize links only after regular files/dirs exist
    for link in deferredLinks:
      parentFd, base = walkParentsExistingNoFollow(root, dirname(link.name), rootMnt)
      require !existsNoFollow(parentFd, base)       # duplicate/conflict rejected
      if link.kind == Symlink:
        if strictPolicy: reject unless allowed
        # symlinkat with target already validated; never follows existing links
        symlinkat(link.target, parentFd, base)
        manifest.add(link.name, Symlink, target=link.target)
      else:  # Hardlink
        # target must be an extracted Regular in manifest, inside this root
        require manifest[link.target].kind == Regular
        targetFd = openExistingNoFollow(root, link.target,
                    O_RDONLY|O_NOFOLLOW|O_CLOEXEC)
        verifyRegularFd(targetFd, euid, sameMntId=rootMnt)
        # do not use AT_SYMLINK_FOLLOW; Linux linkat without AT_EMPTY_PATH uses
        # validated relative name with no symlink components in this fresh tree.
        # If using an fd-based AT_EMPTY_PATH variant, note CAP_DAC_READ_SEARCH.
        linkat(root.fd, link.target, parentFd, base, 0)
        manifest.add(link.name, Hardlink, target=link.target)

    # Phase 3: full extraction verification (fd-relative walk, no symlink following)
    verifyTreeNoFollow(root, rootStat, manifest, policy)
        # walk all dirs with openat(O_DIRECTORY|O_NOFOLLOW);
        # fstatat(AT_SYMLINK_NOFOLLOW) / openat(O_PATH|O_NOFOLLOW) for entries;
        # assert types only Regular/Directory/allowed links;
        # assert owner==euid; modes stripped; dirs 0700; no special bits;
        # flistxattr/fgetxattr: reject all xattrs not explicitly allowlisted
        #   (empty by default; security.*/trusted.*/system.* always rejected);
        # check every regular file size/hash against manifest if hashes recorded;
        # check symlink targets lexical containment + bounded resolution/cycles;
        # check hardlinks: target in manifest, regular, no escaping;
        # compute (dev,ino)->observed link count; reject if observed != st_nlink
        #   (detects an external hard link into staging);
        # check every entry's st_dev and statx stx_mnt_id == staging root mount
        #   (detect bind mounts / crossed filesystems where policy forbids);
        # ensure no entries missing/extra; no unexpected metadata files.
    verifyBudgetNotExceeded(budget)
    return verifiedTree(root, manifest)

  on any error/cancel/panic-equivalent:
    closeOrphanedFds()
    cleanupTreeNoFollow(parent.fd, rootName, root.fd)
        # open root dir fd if needed; walk no-follow; unlink files/symlinks with
        # unlinkat; remove dirs bottom-up with unlinkat(AT_REMOVEDIR); never
        # follow symlinks; never chmod/chown by path; never delete outside root
    return error (typed; no partial result)
```

Publication after verification (when a caller needs a final tree):

```text
publishVerifiedTree(verifiedTree, finalParentFd, finalName):
  require finalParent is a trusted fd for the same filesystem/private parent
  # verifiedTree root is still open; do not re-resolve its path as security decision
  renameat2(stagingParentFd, stagingName, finalParentFd, finalName, RENAME_NOREPLACE)
      # EEXIST / ENOSYS / EINVAL / EXDEV -> fail closed (do not fall back to overwrite
      # with a path-based race-prone check unless an explicitly safe fallback exists)
  fsync(finalParentFd)   # directory entry durability; errors are failures
  close staging root fd
```

**Failure cleanup:** The cleanup tree walk must itself be containment-safe: open each
child directory with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` relative to its parent fd; unlink
files and symlinks with `unlinkat` (never open/follow them); remove directories bottom-up
with `unlinkat(..., AT_REMOVEDIR)`; ignore only expected `ENOENT`; other cleanup errors are
reported and the staging directory is quarantined under the private parent rather than
recursively deleting by an unchecked path [26]. A crash may leave an orphan staging
directory; the next GC pass may remove only directories matching the strict random-prefix
pattern under the pscku-owned private parent, after checking ownership/mode and without
following symlinks [T44, T49].

### 5.4 Pathname validation procedure (raw bytes first)

1. Reject empty names, NUL bytes, and any control characters. For pscku-controlled
   extraction, reject names that are not valid UTF-8 (or document opaque-byte handling and
   escape all display/log output); archives can contain arbitrary byte names [51].
2. On Linux, `/` is the only path separator. Do not interpret `\` as a separator. A strict
   policy may additionally reject `\` (and Windows drive/UNC forms) in untrusted archive
   names to avoid cross-platform ambiguity; if allowed, treat it literally and consistently.
3. Reject any name beginning with `/` (absolute). Do not "repair" absolute paths by
   stripping the slash unless a documented archive policy does so; if a leading `./` is
   accepted for conventional source tarballs, strip at most one `./` prefix before
   validation and record/verify the normalization.
4. Split on `/`; reject empty components (`a//b`, trailing `/` on regular files), `.` and
   `..` components anywhere. Ensure directory entries with a trailing slash are normalized
   only by removing that single directory marker before validation; reject the result if
   empty or if it contains any other empty component.
5. Enforce component/path byte and depth limits. Do not build a `PATH_MAX` string and rely
   on truncation; return a typed limit error. `io/fs.ValidPath`/`filepath.IsLocal` are useful
   lexical checks, but they are not a containment proof [15][17].
6. Validate link targets separately:
   - Symlink target: nonempty, bounded, no NUL/control; reject absolute; resolve
     lexically relative to the symlink's parent directory using a stack; reject any stack
     escape above root. For strict untrusted extraction, reject any `..` component in a
     symlink target (or require a bounded resolver verified after creation). Never call
     `os.Root.Symlink` without validating `oldname` yourself [14].
   - Hardlink target: requires the same safe local-path rules (no absolute, no `..`
     escape, no NUL); must match a regular file already extracted in this run and be in
     the manifest; reject links to directories, symlinks, special files, or paths outside
     the manifest.
7. The validated path bytes become the manifest key; do not silently collapse duplicate
   slashes/dots or case-fold names. On a case-insensitive or normalization-transforming
   filesystem, exact byte collisions or differing behavior are possible; detect unsupported
   filesystem/collision policy and fail closed.

### 5.5 Link policy details

- **Default strict policy:** reject all symlink and hardlink entries for untrusted
  extraction unless the archive is a reviewed source tree that requires links. For source
  materialization, allow only:
  - relative symlinks whose target resolution stays within the staging root (prefer
    targets with no `..` at all; at minimum verify with bounded resolution and reject
    cycles/escalation), created last with `symlinkat`; and
  - hardlinks whose target is a regular file already extracted in the same run, created
    with `linkat` relative to dirfds without following symlinks.
- **Never** create links with `os.Symlink`/`os.Link` using an unvalidated path/string;
  prefer `openat`/`symlinkat`/`linkat` relative to validated parent fds.
- `linkat` without `AT_SYMLINK_FOLLOW` does not dereference a symlink `oldpath` on Linux;
  still reject symlink targets in policy and validate the manifest. `AT_EMPTY_PATH` requires
  `CAP_DAC_READ_SEARCH`, so do not design a root helper around it without that privilege
  analysis; using validated dirfd-relative names in a fresh tree is simpler [25][29].
- Record every created link in the manifest so verification can compare observed in-tree
  hardlink counts with `st_nlink`; an `nlink` greater than the observed count indicates an
  unexpected external hard link and must fail verification [T11].

### 5.6 Resource/quotas notes

- **Do not trust size fields.** `archive/tar` header `Size`, zip headers, and metadata
  sizes are untrusted; stream through a counting writer/reader and reject as soon as
  actual bytes exceed `MaxEntryBytes`/`MaxTotalBytes` [20].
- **Quotas are advisory plus accounting.** `statfs` free blocks/inodes give an early
  warning, but concurrent writers or filesystem overhead can change free space. The hard
  guarantee for pscku's own work is write-byte accounting plus cleanup; filesystem quotas
  (per-user/group/project) are administrator-controlled and may return `EDQUOT` on write
  [45]. Treat `EDQUOT`/`ENOSPC`/`EIO` as fatal extraction errors and clean up.
- **Time/CPU:** apply a context deadline and avoid unbounded allocations/goroutines in
  decompression/metadata parsing; for any external process, rely on the process-control
  rules in `privilege-boundary.md` and `test-strategy.md`.

## 6. Concrete Go implementation controls

### 6.1 Package/toolchain boundary

- **Recommended:** raise the module/toolchain baseline to Go 1.25+ (or a tested newer
  version) so `os.Root` includes the complete method set [18][19]; keep an internal
  `safefs` package as the only approved way to touch untrusted paths. The current
  `go.mod` says `go 1.23`, so adopting `os.Root` requires an explicit baseline change and
  CI testing at that version; do not rely on the fact that the developer machine has Go
  1.27.5.
- **If staying at Go 1.23:** implement an internal Linux fd layer with `syscall.Openat`,
  `syscall.Unlinkat`, `syscall.Renameat`, `syscall.Mkdirat`, `syscall.Fchmod`,
  `syscall.Fchown`, `syscall.Fchmodat`, `syscall.Fchownat`, plus `os.NewFile(fd).Stat()`
  or a small `unix` wrapper; add `golang.org/x/sys/unix` if needed for `openat2`,
  `renameat2`, `linkat`, `symlinkat`, `fstatat`, `fgetxattr`/`flistxattr`, `statx`, and
  `O_TMPFILE` constants. Any fallback to path-based APIs must be limited to trusted,
  validated paths and covered by tests; for security containment prefer failing closed
  when required syscalls/flags are unavailable rather than weakening the check.
- Do not assume `os.Root` provides no-follow behavior: it follows in-root symlinks. For
  cache/state where **no symlinks are allowed**, use `openat2 RESOLVE_NO_SYMLINKS` or an
  explicit component walk with `O_NOFOLLOW`; `os.Root` plus `Lstat` checks is still a
  check-then-use race unless the kernel resolution itself rejects links [13][14][21].

### 6.2 Syscall/API control map

| Need | Go/Linux control | Notes |
| --- | --- | --- |
| Validate lexical name | `io/fs.ValidPath`, `filepath.IsLocal`, custom byte/segment checks | Not containment; `ValidPath` allows `\`/`:` as ordinary chars [15][17] |
| Open contained path | `openat2` with `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS`, optional `RESOLVE_NO_XDEV`; fallback component `openat(O_DIRECTORY\|O_NOFOLLOW\|O_CLOEXEC)` | `EAGAIN`/`EXDEV` on race/escape -> fail/retry bounded; never weak fallback [21] |
| Open file without following final link | `openat(..., O_NOFOLLOW\|O_CLOEXEC)`; `fstat` regular check | `O_NOFOLLOW` protects basename only; parent components handled by no-follow walk [22] |
| Create file safely | `openat` with `O_CREAT\|O_EXCL\|O_NOFOLLOW\|O_CLOEXEC`, mode `0600`; or `O_TMPFILE` on same dir | `O_EXCL` with `O_CREAT` does not follow final symlink; check fd type, `fchmod` exact mode [22][31] |
| Create directory safely | `mkdirat(parentFd, name, 0700)` then `openat(O_DIRECTORY\|O_NOFOLLOW)`; `fstat` verify dir/owner/mode | Avoid `os.MkdirAll` on untrusted path |
| Metadata changes | `fchmod`, `fchown`, `fsetxattr`, `fremovexattr` on open fd; `futimens` if needed; never `chmod`/`chown`/`setxattr` by path | Avoid documented `os.Root.Chmod/Chown/Chtimes` race; symlinks cannot be fchmod'ed via a regular fd [14] |
| Atomic create/replace | `renameat2` `RENAME_NOREPLACE`; `renameat` for atomic replace of trusted state; `fsync` file + directory | `rename` same-fs only; `RENAME_NOREPLACE` returns `EEXIST`; `EXDEV` is failure [24][32] |
| Hardlink | `linkat(olddirfd, oldname, newdirfd, newname, 0)`; reject symlink target; manifest check | `AT_EMPTY_PATH` requires `CAP_DAC_READ_SEARCH`; do not use `AT_SYMLINK_FOLLOW` [25][29] |
| Symlink | Validate target, then `symlinkat(target, parentFd, name)`; reject escapes | `Root.Symlink` does not validate target [14] |
| Delete safely | `unlinkat(parentFd, name, 0)` / `unlinkat(parentFd, name, AT_REMOVEDIR)`; recursive fd walk | Never follow symlinks; never `os.RemoveAll` on untrusted path [26] |
| Type/owner/mode checks | `fstat`/`fstatat(AT_SYMLINK_NOFOLLOW)`/`openat O_PATH\|O_NOFOLLOW`; `statx` for mount ID | `O_PATH` fd works for `fstat`/`linkat`/`readlinkat`, not read/write/fchmod; use real fd for metadata [22][23][27] |
| Mount consistency | `statx(STATX_MNT_ID)` (Linux 5.8+) and `st_dev`; `RESOLVE_NO_XDEV` | Bind mounts can share `st_dev`; mount ID distinguishes; `ROOT` does not block mounts [14][21][27] |
| Locks | `flock(2)` on opened fd; open lock `O_CREAT\|O_RDWR\|O_NOFOLLOW\|O_CLOEXEC` mode `0600` | Never unlink active lock; never touch pacman `db.lck` [`pacman-locking.md`] |
| Durability | `fsync(fd)` on file and directory after rename; report errors | Directory entry not durable without directory fd `fsync` [32] |
| Bounded reads/writes | counting `io.LimitReader`/writer with cap checked on actual bytes; `context` cancellation | Never allocate from untrusted declared size; detect cap overflow by reading cap+1 |

### 6.3 Test-only seams and review guardrails

- Put all untrusted filesystem operations behind a small internal interface (for example
  `openat2`, `openat`, `fstat`, `renameat2`, `unlinkat` wrappers) with test-only hooks
  invoked **before** and **after** component resolution/open. Hooks are for deterministic
  race and fault injection, not for mocking real containment behavior; tests must use real
  temporary directories, real symlinks, and real archive bytes [`test-strategy.md`].
- Static/review guardrails: disallow direct use of `os.Open`, `os.Create`, `os.OpenFile`,
  `os.ReadFile`, `os.WriteFile`, `os.MkdirAll`, `os.RemoveAll`, `os.Rename`, `os.Chmod`,
  `os.Chown`, `os.Link`, `os.Symlink`, `filepath.EvalSymlinks` + separate open, or
  `filepath.Join(base, untrusted)` in archive/cache/state code outside the reviewed
  `safefs` package. Prefer a small API that returns an error for any unsafe name/type and
  exposes explicit policy options (links, xattrs, limits).
- Log/format untrusted names as bounded, escaped strings; never pass them as format
  strings. Do not include full system paths or secret-like values in helper responses.

## 7. Cache, state, and root-prefix containment

### 7.1 pscku cache/state roots and entries

The cache/state layout from `cache-offline.md` remains authoritative; this section defines
the filesystem safety contract:

1. **Root admission.** Create pscku dirs with mode `0700`; verify an existing root is a
   directory owned by the effective user, not group/world-writable, on a supported local
   filesystem. Refuse rather than `chmod` to "fix" an unsafe root. Open the root once with
   `O_DIRECTORY|O_CLOEXEC` (and `O_NOFOLLOW` if the chosen policy forbids a symlinked
   root), `fstat` the fd, and record device/inode. If symlinked XDG roots must be
   supported, resolve the target once with diagnostic checks, allow only if the target is
   user-owned `0700` and not shared, and never re-resolve the path; all descendants use the
   held root fd and `openat2 RESOLVE_NO_SYMLINKS`/component no-follow walk. A strict mode
   may reject a symlinked root outright and report the resolved path [22][27][45].
2. **No untrusted path components.** Cache entries are addressed by validated fixed labels
   or content digests, never package/archive names or URL basenames. Blob paths are
   `cache/v1/blobs/sha256/<prefix>/<digest>` as in `cache-offline.md`; entry metadata is a
   fixed filename. Reject any component that is a symlink or non-directory in the parent
   walk.
3. **Blob read verification.** Open relative to a held dirfd with `O_RDONLY|O_NOFOLLOW|
   O_CLOEXEC`; `fstat` must show a regular file owned by euid, mode with no group/world
   write, expected size; hash from the open fd and compare to expected digest. Never verify
   by path and then reopen by path. On mismatch or special file, refuse/quarantine via
   fd-relative rename/unlink without following links [2][3][22].
4. **Blob write/publication.** Stream to a random temp file in the destination directory
   with `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC` mode `0600` (or `O_TMPFILE`); write with
   budget accounting; `fchmod` `0600`; `fsync`; close checked; publish with
   `renameat2(RENAME_NOREPLACE)` (or `renameat` atomic replace only where replacement is
   intended and the directory is private). If the destination exists, reopen no-follow and
   verify digest/regular/owner; never overwrite a symlink target. `fsync` the containing
   directory after publication [24][32].
5. **State/manifest read/write.** Read with the same no-follow/regular/owner checks and
   bounded reader; reject unknown/invalid schema. Write via temp-in-same-dir, `0600`,
   write-all, `fsync`, close, `renameat` atomic replace, `fsync` directory. On any error,
   leave old state intact and remove temp via dirfd `unlinkat`. Never `os.WriteFile` live
   state in place; never allow a state target that is a directory or special file; a
   symlink target is replaced (not followed) by `rename`, but still fail if the directory
   or existing file indicates tampering [23][24][32].
6. **Locks and cleanup.** Open lock files with `O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC` mode
   `0600` and use `flock` on the fd; never unlink an active lock; follow
   `pacman-locking.md`. GC/cleanup uses dirfd walk with `O_NOFOLLOW|O_DIRECTORY` and
   `unlinkat`, never path-based recursive delete; verify root ownership/inode and skip
   unknown entries [26].
7. **Temporary names.** Use crypto/rand-generated names or `O_TMPFILE`; never fixed
   `.tmp` names shared across processes; bounded retry on collisions; reject symlink/existing
   temp; cleanup only strict patterns under private roots [T40, T44].
8. **Pacman cache boundary.** `/var/cache/pacman/pkg` and `/var/lib/pacman` remain
   pacman-owned (observed root-owned `0755` on this host); pscku must not create temp files
   there unprivileged or treat cache presence as verification. Scanning pacman cache files
   requires no-follow regular-file open and bounded parsing; installing from a user-writable
   path remains a privilege-boundary issue and is not solved by cache perms alone [41][42][46].

### 7.2 Root-prefix and helper controls

- **Fixed root only:** the root helper obtains `RootDir`, `DBPath`, `CacheDir`, `HookDir`,
  `GPGDir`, and `LogFile` from the host's administrator-controlled pacman configuration
  (or fixed constants) and constructs argv itself. It rejects caller-supplied paths, URLs,
  `--root`, `--sysroot`, `--dbpath`, `--cachedir`, `--hookdir`, and local package files
  (until a separate staging design exists) [`privilege-boundary.md`].
- **Root-path validation:** require an absolute root; open/validate prefix components from
  `/` with a no-symlink walk (or `openat2 RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS` on
  Linux), verify each prefix component/final root is owned by uid 0 and not group/world
  writable, is a directory, and is on an administrator-approved filesystem; hold the root
  fd and use its resolved identity for diagnostics. Reject root paths under temporary,
  user-owned, FUSE, network, or otherwise untrusted mounts unless the administrator
  explicitly configures such a root; document that atomic rename/ownership/locking
  guarantees depend on local filesystem behavior [24][32][45].
- **pacman path semantics:** remember that pacman's config paths are absolute and are not
  all automatically prepended by `RootDir`, and `--root` is documented as not suitable for
  mounted guest systems (use `--sysroot`, whose behavior differs for targets) [41][42].
  Do not build arbitrary paths by string concatenation in pscku; resolve/display what
  pacman reports and let pacman perform its trusted-package extraction inside the validated
  root. Never set `--noconfirm`, `--overwrite`, `--dbonly`, unsafe sandbox flags, or
  `SigLevel` changes as a pscku convenience; those alter security/transaction behavior
  [`privilege-boundary.md`].
- **Bind mounts/userns:** `os.Root` does not prevent crossing bind mounts or `/proc`
  magic links [14]. For pscku-owned staging/verification, reject mount crossing with
  `RESOLVE_NO_XDEV`/mount-ID checks. For privileged root installation, legitimate system
  mount points exist (for example separate `/boot` or `/usr` mounts), so do not reject all
  mounts blindly; instead ensure the root prefix/components are root-owned and not
  user-writable, never accept user-controlled bind mounts in helper staging, and use
  whichever administrator-approved mount policy is configured. Unprivileged user namespaces
  can create private mount namespaces/mounts, so never treat a user namespace/mount as
  trusted host state [33][34].
- **No host mutation in research/tests:** default tests use fake runners and temporary
  directories; privileged/mount tests are opt-in disposable containers only
  [`test-strategy.md`].

## 8. Adversarial fixtures and test matrix (proposal; v0.2 covers only its narrowed subset and the full matrix was not run)

At the 2026-12-20 research baseline no tests existed in this repository yet; v0.2.0 has tests for the narrowed subset noted in the status header, while this section remains a design for future broader tests. Fixtures
should be generated deterministically in Go using `archive/tar`, `archive/zip`,
`compress/gzip`, and raw header builders where needed (Go's tar writer may normalize some
fields, so use a small raw tar-header fixture builder for NUL/oversize/invalid cases).
Fixtures are tiny and synthetic; do not check in real distribution packages, real user
keys, or host files. Each test creates:

- a fresh temporary `sandbox`;
- a private extraction `staging` root;
- an `outside/` sentinel directory/file with known bytes and mode, outside staging;
- for race tests, a deterministic hook in the `safefs` operation layer that swaps a
  parent directory or file to a symlink at a specified step;
- assertions that no outside path was created/modified/deleted and that staging is empty
  or fully verified on failure/success as appropriate.

| Fixture group | Concrete cases | Expected result / assertion |
| --- | --- | --- |
| Path traversal/absolute (F1–F8) | `../outside`, `a/../../outside`, `/etc/passwd`, `//server/share`, `./../outside`, `a/./b`, `a//b`, trailing `/` on regular file, empty name, `.` only, NUL in name, control characters, name over `MaxComponentBytes`/`MaxPathBytes`/`MaxDepth`, deep hierarchy | Typed path/limit error; no filesystem write outside staging; no file in staging on rejected archive; outside sentinel unchanged |
| Normalization/collision (F9–F12) | Single leading `./` accepted only if policy; encoded/backslash ambiguity fixture; duplicate exact path; duplicate after leading-dot normalization; case-variant collision on case-insensitive test FS | Policy-conformant acceptance/rejection; duplicates rejected; no clobber; unsupported FS/collision fails closed |
| Symlink attacks (F13–F18) | Absolute target `/etc/passwd`; escaping `../../outside`; dangling target; chain `a -> b`, `b -> ../../outside`; cycle `a -> b`, `b -> a`; symlink entry then `link/pwn` entry; pre-existing symlink in destination parent; final target pre-seeded symlink | No symlink target followed during extraction; escaping/cycle rejected or safe target verified contained; outside sentinel untouched; write-through rejected; no partial tree |
| Hardlink attacks (F19–F24) | `hardlink` target `/etc/passwd`; `../outside`; target symlink; target directory; target special; target appears after link entry; target pre-existing outside; two hardlinks plus injected external link (verify nlink accounting) | Rejected unless target is an already-extracted manifest regular file in root; `linkat`/manifest check rejects; `nlink > observed` verification fails; outside inode/link count unchanged |
| Special files (F25–F28) | Tar `TypeChar`, `TypeBlock`, `TypeFifo`, unknown type; pre-seeded FIFO at final path; sparse/GNU huge-hole entry; socket/zip special entry if supported | Unsupported-type rejection without `mknod`/`mkfifo`/blocking open; no special file in staging; sparse bomb hits budget; no partial result |
| Bombs/limits (F29–F36) | Tiny compressed stream expanding > `MaxEntryBytes`/`MaxTotalBytes`; declared size lies small/large; entry count exactly cap and cap+1; deep path boundary; oversized PAX/header/xattrs; corrupted/truncated gzip/tar after partial writes; slow/blocked stream with context deadline; injected ENOSPC/EDQUOT/short write | Exact-cap accepted where valid, cap+1 rejected; abort before exceeding budget; partial files cleaned; deadline cancels; no `PANIC`/unbounded memory; typed error |
| Ownership/mode/umask/xattrs (F37–F44) | Archive mode `04755`, `02777`, `0666`, `0777` on files/dirs; uid/gid 0; `security.capability` xattr; `user.foo` xattr; POSIX ACL; file flags; run under `umask 0000` and `umask 0077`; pre-existing group/world-writable staging/root and wrong owner; SGID/default-ACL parent | Extracted modes sanitized (`0600`/`0700` policy), owner euid, no SUID/SGID/sticky/world/group bits; no xattrs/caps/ACLs/flags by default; unsafe root refused; wrong-owner existing target refused; no outside change |
| Cache/state symlink/TOCTOU (F45–F54) | Cache root symlink; internal cache subdir symlink; blob symlink; blob wrong owner/mode; blob hardlink/external nlink; state path symlink with outside sentinel; parent dir swapped to symlink via hook before state rename; temp name pre-created; lock symlink; two concurrent state writes/readers | Symlink/non-regular not followed; outside target unchanged; state remains old or new whole record; no partial state; lock rejects symlink; temp mode `0600`; concurrent readers see complete JSON |
| Atomicity/cleanup (F55–F60) | Fault injection before/after temp write, `fsync`, `close`, `rename`, directory `fsync`; cross-device hypothetical `EXDEV`; crash leaves staging orphan; cleanup tree containing symlink to outside; cleanup failure/quarantine | Old state intact or new state complete; never truncated/partial; `EXDEV` fails closed; orphan cleanup deletes only matching owned staging; outside sentinel survives cleanup; cleanup error reported |
| Root/mount (F61–F66, optional Linux) | Caller-supplied root/path rejected by helper argument validation; root prefix symlink ancestor; root prefix group/world-writable/wrong owner; bind mount inside staging (optional rootless/container test skipped if unavailable); `/proc` magic-link/bind fixture; root on unsupported/network FS policy test | Helper rejects caller paths/roots before spawn; unsafe root rejected; mount-ID/`NO_XDEV` rejects bind mount; `/proc`/device access blocked; no host changes in default tests |
| Fuzz/property (F67–F70) | Fuzz path validator with arbitrary bytes/segments/NUL; fuzz archive metadata parser; property: for any archive, every successfully opened/created path is under staging root and no symlink is followed; race stress under `go test -race` with deterministic hooks | No panic/hang/unbounded allocation; containment property holds; race tests deterministic or bounded-skip with explicit reason |

Proposed future commands (not run; use only after implementation/tests exist):
`go test ./...` for default hermetic tests, `go test -race ./...` for concurrency tests, and
a separately gated container/VM test for root/helper/mount cases. Do not mark this document
as verified by those commands; they have not been run.

## 9. Limitations and open questions

- **At the 2026-12-20 research baseline neither Go source nor tests existed yet.** v0.2.0 now has the narrowed helpers/tests noted in the status header; this document does not prove any code path, especially untrusted package extraction/installation, is safe.
  All algorithm and test items are requirements for future work.
- **Limit values are open policy.** Exact byte/entry/time limits depend on pscku's
  performance budget and package/source expectations; they must be explicit, documented,
  and tested at boundaries. A compression-ratio limit alone is insufficient and can reject
  legitimate highly compressible data; absolute decoded-byte/entry caps are primary.
- **Symlink policy tradeoff.** Rejecting all symlinks is safest for untrusted archives but
  may break legitimate source trees; allowing contained relative symlinks requires a
  careful bounded resolver and verification. Hardlinks are rarely needed for source
  materialization and can be rejected by default; the manifest/link-count verification must
  still exist for trusted use cases.
- **Go version baseline.** The module currently declares Go 1.23; `os.Root` requires Go
  1.24+ and complete methods require Go 1.25+. If the baseline is not raised, an internal
  `openat`/`openat2`/dirfd layer using `syscall`/`x/sys/unix` must be maintained and
  tested. `os.Root` alone does not reject in-root symlinks, bind mounts, `/proc` magic
  links, or devices, and its `Chmod`/`Chown`/`Chtimes` methods have a documented Unix race.
- **Kernel/filesystem capabilities.** `openat2` requires Linux 5.6+; `renameat2
  RENAME_NOREPLACE` support is filesystem-dependent; `O_TMPFILE` is filesystem-dependent;
  `statx STATX_MNT_ID` requires Linux 5.8+; `AT_SYMLINK_NOFOLLOW` on `fchmodat` is
  Linux 6.5+ (prefer `fchmod` on an fd, not `fchmodat`). Unsupported operations must fail
  closed or use a documented, tested equivalent, not silently weaken containment. NFS,
  FUSE, case-insensitive filesystems, and network filesystems have caveats (rename on NFS,
  locking, ownership, xattr support, path normalization) and should be refused or
  explicitly policy-gated for pscku-owned writable state/staging [24][32][45].
- **Pacman/libalpm version-specific behavior.** Findings reflect v7.1.0/libalpm 16.0.1.
  Future versions may change extraction flags, metadata parsing, or helpers; pscku must
  capability-probe/test supported behavior and continue to avoid treating pacman as a
  generic untrusted-archive extractor. Local package installation still needs a dedicated
  root-owned staging/fd-handoff design; it is not solved by these controls alone.
- **Archive/parser library risks.** libarchive and other C parsers have a security policy
  and advisories; path flags and resource caps do not eliminate parser memory-safety or
  decompressor vulnerabilities [39][40]. Keep parsers updated and isolate/bound parsing;
  do not parse hostile archives in a privileged helper.
- **Host hardening is not a substitute.** `fs.protected_symlinks`/`fs.protected_hardlinks`,
  `nodev`/`nosuid`/`noexec`, restrictive umask, and filesystem quotas are valuable defense
  in depth but may be disabled or varied across systems; pscku must enforce its own
  containment, mode, and type checks [35][45]. Likewise, `os.Root`/`openat2` do not provide
  resource quotas or prevent CPU exhaustion; those require explicit budgets/timeouts.
- **Atomicity limits.** Temp-fsync-rename-fsync-dir makes pscku-owned state updates atomic
  under the local filesystem assumptions in `transactions.md`, but does not make an
  external pacman transaction atomic or rollbackable. Directory fsync, rename, and write
  ordering can fail or be degraded on non-local filesystems; treat errors as failures and
  do not claim durability on unsupported storage.

## 10. Sources

All web/documentation sources were accessed on **2026-12-20** and their URLs were checked
with `curl -L -o /dev/null -w '%{http_code}'` on that date (HTTP 200 for each listed URL).
Local read-only checks on the same date are noted in Section 3 and in the intro.

1. MITRE, **CWE-22: Improper Limitation of a Pathname to a Restricted Directory**
   (CWE 5.1; page last updated 2026-12-16): <https://cwe.mitre.org/data/definitions/22.html>
2. MITRE, **CWE-59: Improper Link Resolution Before File Access** (CWE 5.1):
   <https://cwe.mitre.org/data/definitions/59.html>
3. MITRE, **CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition** (CWE 5.1):
   <https://cwe.mitre.org/data/definitions/367.html>
4. MITRE, **CWE-61: UNIX Symbolic Link (Symlink) Following** (CWE 5.1):
   <https://cwe.mitre.org/data/definitions/61.html>
5. MITRE, **CWE-62: UNIX Hard Link** (CWE 5.1):
   <https://cwe.mitre.org/data/definitions/62.html>
6. MITRE, **CWE-363: Race Condition Enabling Link Following** (CWE 5.1):
   <https://cwe.mitre.org/data/definitions/363.html>
7. MITRE, **CWE-409: Improper Handling of Highly Compressed Data (Data Amplification)**
   (CWE 5.1): <https://cwe.mitre.org/data/definitions/409.html>
8. MITRE, **CWE-400: Uncontrolled Resource Consumption** (CWE 5.1):
   <https://cwe.mitre.org/data/definitions/400.html>
9. MITRE, **CWE-770: Allocation of Resources Without Limits or Throttling** (CWE 5.1):
   <https://cwe.mitre.org/data/definitions/770.html>
10. MITRE, **CWE-732: Incorrect Permission Assignment for Critical Resource** (CWE 5.1):
    <https://cwe.mitre.org/data/definitions/732.html>
11. MITRE, **CWE-276: Incorrect Default Permissions** (CWE 5.1):
    <https://cwe.mitre.org/data/definitions/276.html>
12. OWASP Cheat Sheet Series, **Path Traversal Prevention Cheat Sheet**:
    <https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html>
13. Go Blog (Damien Neil, 12 March 2025), **Traversal-resistant file APIs**:
    <https://go.dev/blog/osroot>
14. Go package documentation, **`os` (`Root`, `OpenRoot`, file operations)**:
    <https://pkg.go.dev/os#Root>
15. Go package documentation, **`path/filepath.IsLocal`**:
    <https://pkg.go.dev/path/filepath#IsLocal>
16. Go package documentation, **`path/filepath.Localize`**:
    <https://pkg.go.dev/path/filepath#Localize>
17. Go package documentation, **`io/fs.ValidPath`**:
    <https://pkg.go.dev/io/fs#ValidPath>
18. Go, **Go 1.24 Release Notes** (`os.Root` introduction):
    <https://go.dev/doc/go1.24>
19. Go, **Go 1.25 Release Notes** (`os.Root` additional methods):
    <https://go.dev/doc/go1.25>
20. Go package documentation, **`archive/tar`**:
    <https://pkg.go.dev/archive/tar>
21. Linux man-pages 6.20, **`openat2(2)`** (resolution flags, race/`EAGAIN`/`EXDEV`
    semantics, `OPENAT2_REGULAR` Linux 7.2):
    <https://man7.org/linux/man-pages/man2/openat2.2.html>
22. Linux man-pages 6.20, **`open(2)`** (`O_NOFOLLOW`, `O_EXCL`, `O_DIRECTORY`,
    `O_CLOEXEC`, `O_TMPFILE`, `O_PATH`, `openat` rationale):
    <https://man7.org/linux/man-pages/man2/open.2.html>
23. Linux man-pages 6.20, **`symlink(7)`** (magic links, ownership/permissions, flags):
    <https://man7.org/linux/man-pages/man7/symlink.7.html>
24. Linux man-pages 6.20, **`rename(2)`** (`renameat2`, `RENAME_NOREPLACE`, atomic
    replace, symlink overwrite, `EXDEV`):
    <https://man7.org/linux/man-pages/man2/renameat2.2.html>
25. Linux man-pages 6.20, **`linkat(2)`** (`AT_EMPTY_PATH`, `AT_SYMLINK_FOLLOW`,
    capability requirement): <https://man7.org/linux/man-pages/man2/linkat.2.html>
26. Linux man-pages 6.20, **`unlinkat(2)`** (`AT_REMOVEDIR`, dirfd semantics):
    <https://man7.org/linux/man-pages/man2/unlinkat.2.html>
27. Linux man-pages 6.20, **`statx(2)`** (`STATX_MNT_ID`, device/mount identification):
    <https://man7.org/linux/man-pages/man2/statx.2.html>
28. Linux man-pages 6.20, **`xattr(7)`** (namespaces, permissions, limits, quotas):
    <https://man7.org/linux/man-pages/man7/xattr.7.html>
29. Linux man-pages 6.20, **`capabilities(7)`** (file capabilities in
    `security.capability`, `CAP_SETFCAP`, namespaced v3 capabilities, `CAP_DAC_READ_SEARCH`):
    <https://man7.org/linux/man-pages/man7/capabilities.7.html>
30. Linux man-pages 6.20, **`chown(2)`** (clearing setuid/setgid and file capability sets):
    <https://man7.org/linux/man-pages/man2/chown.2.html>
31. Linux man-pages 6.20, **`umask(2)`** (creation mask):
    <https://man7.org/linux/man-pages/man2/umask.2.html>
32. Linux man-pages 6.20, **`fsync(2)`** (file and containing-directory durability):
    <https://man7.org/linux/man-pages/man2/fsync.2.html>
33. Linux man-pages 6.20, **`mount_namespaces(7)`** (mount namespaces and propagation):
    <https://man7.org/linux/man-pages/man7/mount_namespaces.7.html>
34. Linux man-pages 6.20, **`user_namespaces(7)`** (user namespaces and capabilities):
    <https://man7.org/linux/man-pages/man7/user_namespaces.7.html>
35. Linux man-pages 6.20, **`proc_sys_fs(5)`** (`fs.protected_symlinks`,
    `fs.protected_hardlinks`):
    <https://man7.org/linux/man-pages/man5/proc_sys_fs.5.html>
36. libarchive manual, **`archive_read_extract(3)`**:
    <https://man.archlinux.org/man/archive_read_extract.3.en>
37. libarchive manual, **`archive_write_disk(3)`** (extraction flags, defaults, umask/
    owner/perm/xattr/symlink notes):
    <https://man.archlinux.org/man/archive_write_disk.3.en>
38. libarchive/bsdtar manual, **`tar(1)`/`bsdtar(1)`**, `SECURITY` section:
    <https://man.archlinux.org/man/bsdtar.1.en>
39. libarchive GitHub, **Security Policy**:
    <https://github.com/libarchive/libarchive/security/policy>
40. libarchive GitHub, **Security Advisories**:
    <https://github.com/libarchive/libarchive/security/advisories>
41. Arch Linux manual page, **`pacman(8)`** (Pacman 7.1.0):
    <https://man.archlinux.org/man/pacman.8.en>
42. Arch Linux manual page, **`pacman.conf(5)`** (Pacman 7.1.0):
    <https://man.archlinux.org/man/pacman.conf.5.en>
43. Arch Linux manual page, **`makepkg(8)`** (Pacman 7.1.0):
    <https://man.archlinux.org/man/makepkg.8.en>
44. ArchWiki, **Arch package guidelines**:
    <https://wiki.archlinux.org/title/Arch_package_guidelines>
45. ArchWiki, **Security**:
    <https://wiki.archlinux.org/title/Security>
46. Pacman upstream **v7.1.0**, `lib/libalpm/add.c` at release commit
    `5683f8477a0afcc6b331766175a83445b2dcfe89`:
    <https://raw.githubusercontent.com/hegjon/pacman/5683f8477a0afcc6b331766175a83445b2dcfe89/lib/libalpm/add.c>
47. Pacman upstream **v7.1.0**, `lib/libalpm/util.c` at the same commit:
    <https://raw.githubusercontent.com/hegjon/pacman/5683f8477a0afcc6b331766175a83445b2dcfe89/lib/libalpm/util.c>
    (read during the same pinned-source review; URL path checked against the release tree)
48. Pacman upstream **v7.1.0**, `lib/libalpm/be_package.c` at the same commit:
    <https://raw.githubusercontent.com/hegjon/pacman/5683f8477a0afcc6b331766175a83445b2dcfe89/lib/libalpm/be_package.c>
49. Pacman upstream **v7.1.0**, `NEWS` (xattr extraction in 6.0.0 and historical
    extraction/symlink fixes) at the same commit:
    <https://raw.githubusercontent.com/hegjon/pacman/5683f8477a0afcc6b331766175a83445b2dcfe89/NEWS>
50. Pacman upstream **v7.1.0** source tree (canonical tag and pinned commit):
    <https://gitlab.archlinux.org/pacman/pacman/-/tree/v7.1.0> and
    <https://github.com/hegjon/pacman/tree/5683f8477a0afcc6b331766175a83445b2dcfe89>
51. libarchive wiki, **Filenames** (byte sequences vs character semantics, encoding
    limitations): <https://github.com/libarchive/libarchive/wiki/Filenames>

Repository context consulted (not independent authority): [`privilege-boundary.md`](privilege-boundary.md),
[`cache-offline.md`](cache-offline.md), [`external-sources.md`](external-sources.md),
[`repo-index.md`](repo-index.md), [`build-sandbox.md`](build-sandbox.md),
[`test-strategy.md`](test-strategy.md), [`transactions.md`](transactions.md),
[`pacman-locking.md`](pacman-locking.md), and [`arch-compatibility.md`](arch-compatibility.md).
