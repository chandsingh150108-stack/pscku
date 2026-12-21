# pscku cache and offline-operation design

**Status:** Research/design proposal, historically retained below. **v0.3.0 partial implementation:** bounded content-addressed cache blobs for verified external manifest/signature bytes under `<cache>/pscku/v1/`, `pscku.source.state.v1` replay/offline labeling, exclusive cache maintenance/commit locking, and `pscku repair --cache-maintenance` (owned temp/workspace/orphan cleanup, corrupt-cache quarantine, usage recomputation) exist. v0.3 additionally implements a disposable advisory normalized AUR RPC metadata cache (`entries/aur-rpc/<64hex>.json` and shared `blobs/sha256` snapshots; fixed 300 s online TTL, 60 s touch interval, 256 MiB class cap, 8 MiB entry, 16 KiB record, 10,000-entry/16-depth scans, 1 GiB verify read budget, 256 findings; transport-only stale fallback; read-only zero-write offline replay; euid-0 no-cache-write; no negative/empty/error caching; no new config keys) and the explicit `cache status|verify|prune` lifecycle (status/verify/dry-run zero-write and no quarantine/lock creation; real prune requires interactive stdin+stderr TTYs, previews default **No**, rejects `--yes`, refuses euid 0 including `--dry-run`, aborts `plan_changed` on preview drift, and deletes only allowlisted temp/quarantine/corrupt metadata, unreferenced non-state-protected canonical `0400` orphan blobs, and LRU-evicted valid AUR entries to cap under state-reference protection). Additive error codes `cache.corrupt`/`cache.limit` map to exit 1; `aur review`/`build`/`install` never use the AUR metadata cache. General artifact/build caches, persistent Git cache, offline review/build, configurable budgets/eviction beyond the fixed AUR class + explicit prune/repair, and the full verification plan below are not implemented. Normative v0.3 behavior is defined by [`../design/cache-offline-v0.3.md`](../design/cache-offline-v0.3.md), [`../design/cache-cli-test-v0.3.md`](../design/cache-cli-test-v0.3.md), and the authoritative [`../design/cache-audit-resolutions.md`](../design/cache-audit-resolutions.md); see also [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md). Statements in the body about the 2026-12-20 research baseline, including generic AUR/artifact cache lifecycle and budget proposals, are historical and not claims of implemented behavior.
**Scope:** cache taxonomy and layout, integrity and provenance, eviction and disk budgets, locking and concurrent access, crash consistency, offline modes and staleness, and security/privacy of cached artifacts.
**Date:** 2026-12-20

This document defines required behavior and invariants for a future implementation. It refines the cache requirements already noted in [`aur-workflow.md`](aur-workflow.md) and [`external-sources.md`](external-sources.md) and intentionally does not fix CLI syntax or code structure. No package transaction, installation, host modification, or code change was performed for the 2026-12-20 research; at the 2026-12-20 baseline v0.2.0 implemented only the subset noted in the status header, and v0.3.0 now implements the additional cache/AUR/offline/lifecycle subset noted there. Budget values and configurability below are historical research proposals, not measured optima or the v0.3 fixed-constant contract; no performance profiling was performed.

## 1. Evidence baseline and constraints

Read-only checks on the verification host on 2026-12-20 established:

- `pacman --version` reported `Pacman v7.1.0 - libalpm v16.0.1`.
- Resolved pacman configuration was `CacheDir = /var/cache/pacman/pkg/`, `DBPath = /var/lib/pacman/`, `CleanMethod = KeepInstalled`, `DownloadUser = alpm`, `SigLevel = PackageRequired DatabaseOptional`, and `LocalFileSigLevel = PackageOptional`. The local package cache was already multiple GiB (5.3 GiB across 3,597 files), read-only observation only.
- At the 2026-12-20 research baseline the repository contained only `go.mod` (`module pscku`, Go 1.23) and research documents; v0.3.0 now has Go source/tests and the narrowed cache/AUR/lifecycle implementation noted in the status header, but no general cache profiler/benchmark suite.

Design consequences:

1. **pscku does not own the pacman cache.** `pacman.conf(5)` allows multiple `CacheDir` entries, chooses the first writable one for downloads, and notes that `DownloadUser` must be able to access it [2]. Cleanup and retention of pacman package/sync caches belong to pacman, `paccache`, or the administrator, not to pscku's own cache GC.
2. **pscku must run as an unprivileged user.** Its own cache is user-specific. Privileged package operations remain in pacman or a future explicitly designed privileged helper. Passing a user-writable cache path to root requires the privileged side to verify the bytes it actually opens (Section 9).
3. **pscku targets Linux/Arch-like systems, but the exact cache filesystem is a runtime property.** The design requires a local filesystem with working ownership/mode checks, atomic same-filesystem `rename`, `fsync` of files and directories, and advisory `flock`. Network filesystems and filesystems with incompatible semantics are not supported for the writable cache (Section 6).
4. **The module currently declares Go 1.23.** Any use of newer standard-library material such as `os.Root` must be checked against the supported Go version; older toolchains need directory-fd/`openat`-style containment, and `openat2` availability depends on the kernel.

## 2. Core decisions

1. **Separate disposable cache from durable state.** Cache bytes and fetch metadata live under `$XDG_CACHE_HOME/pscku`; accepted source revisions, AUR approvals, pins, and audit records live under `$XDG_STATE_HOME/pscku`. The cache may be deleted at any time without erasing rollback protection or approvals [10].
2. **Keep pacman's cache separate and delegate its policy.** pscku reads resolved paths via `pacman-conf`; it does not delete or rewrite `/var/cache/pacman/pkg`, sync databases, or `db.lck`. Cleaning pacman's cache remains an explicit pacman/`paccache`/admin action [1][2][3][5].
3. **Use immutable, content-addressed blobs plus small atomically replaced metadata records.** The filesystem, not a database, is the v1 authority for integrity. Blobs are named by SHA-256 digest and never modified in place. JSON metadata/state files reference blob digests.
4. **Verify on commit and again at trust boundaries.** Signatures, hashes, sizes, and provenance are checked when bytes enter the cache and when cached bytes are used for an install, build, export, or other trust-boundary action. Cache presence is never proof of authenticity or approval.
5. **Cache writes are serialized per resource and protected by a shared/exclusive maintenance lock.** Concurrent readers/writers are safe; stale or corrupt entries are quarantined; crash leftovers are cleaned and never treated as valid.
6. **Use explicit disk budgets and reservations.** Budgets cover bytes and inodes, include temporary/quarantine files, preserve filesystem free space, and never evict pinned or actively used entries.
7. **Offline is an explicit mode, and staleness is visible.** In offline mode pscku makes no network attempts. Cached metadata is labeled with age/revision. Mutating package operations are refused by default because the pacman CLI has no documented no-network transaction switch.
8. **Treat every cached artifact as untrusted input.** The cache protects against other local users and remote tampering with permissions, signatures, hashes, and rollback state. It is not a security boundary against malware running as the same user.

## 3. Cache taxonomy and layout

### 3.1 Classes

| Class | Contents and examples | Trust / authority | Ownership and location | Eviction / retention rule |
| --- | --- | --- | --- | --- |
| **P — pacman-owned cache and databases** | Downloaded `.pkg.tar.*` files, sync databases, local package database | pacman and its configured OpenPGP policy; pscku never treats cache presence as verification [1][2][6] | Resolved `CacheDir`/`DBPath`; may be multiple or shared; not under pscku's cache root | Outside pscku's budget and GC. pacman `-Sc`/`-Scc`, `paccache`, or admin only [1][2][3] |
| **M — advisory metadata** | AUR RPC search/info responses, AUR metadata archives, HTTP conditional metadata, source status diagnostics | Untrusted/advisory for AUR; TLS and cache integrity do not make AUR content approved [7][8] | `cache/v1/entries/aur-http/...` and small blobs | TTL/conditional revalidation; LRU; safe to delete |
| **V — verified external metadata** | Signed external manifest bytes, detached signatures, trusted-fingerprint snapshot | Signature-verified over raw bytes, rollback/replay checked against durable state; per-source trust | Immutable blobs + entry metadata; accepted pointer in state | Current accepted manifest/signature is pinned by state; older snapshots LRU; stale snapshots may be shown read-only |
| **G — AUR Git mirrors/object stores** | Bare Git mirror/object data by `pkgbase`; never a working tree that is executed from cache | Untrusted source content; review approval is commit + file hashes in state [7] | `cache/v1/git/<repo-key>/...` | LRU/GC; optionally pinned by an approval for offline review; corruption means re-clone |
| **B — verified content blobs** | Package archives, manifests/signatures, downloaded immutable bytes used by pscku | Content-addressed by SHA-256; provenance and signature policy are recorded per source | `cache/v1/blobs/sha256/<prefix>/<digest>` | LRU unpinned; active/pinned retained; corrupt entries quarantined |
| **O — local build outputs** | AUR-built packages or other locally produced artifacts, if pscku stores them | Locally generated; not automatically trusted for installation; provenance includes pkgbase/commit/reviewed hashes/builder | Blobs + build entry metadata; workspaces are transient | Evict/rebuild when unpinned; approval/provenance state is not a cache entry |
| **T — transient and quarantine** | Partial downloads, temp files, partial repositories, quarantined corrupt files and reason records | Unverified/untrusted | `cache/v1/tmp/`, `cache/v1/quarantine/` | Startup sweep; TTL; strict caps; quarantine can be purged by user |
| **S — durable state** | Last accepted source revision and raw manifest/signature hashes, trusted fingerprint, AUR approval records, pins, audit entries | Local durable state; authority for rollback protection and approvals, not reconstructible from cache | `$XDG_STATE_HOME/pscku/v1/` | Never evicted by cache GC; explicit user reset/rotation only |

### 3.2 Paths and naming

Use the XDG base directories: `$XDG_CACHE_HOME` defaults to `$HOME/.cache`, and `$XDG_STATE_HOME` defaults to `$HOME/.local/state`; relative values are invalid and must be ignored or rejected [10]. On Go, `os.UserCacheDir` follows `$XDG_CACHE_HOME` on Unix and returns an error for a relative value or missing home [27]. For state, apply the same absolute-path rule and default explicitly.

```text
$XDG_CACHE_HOME/pscku/v1/                         # mode 0700, user-owned, local filesystem
  .lock                                           # global maintenance flock (persistent)
  locks/                                          # per-resource flock files (persistent)
  tmp/                                            # unique temp files/dirs, same filesystem
  budget/reservations/                            # short-lived admission reservations
  blobs/sha256/ab/<remaining-hex>                 # immutable verified bytes, mode 0400
  entries/<kind>/<key>.json                       # atomic metadata/provenance records
  git/<repo-key>/gen-<generation>/                # bare Git repo generation
  git/<repo-key>/current                          # atomically replaced generation pointer
  quarantine/<id>/                                # metadata + quarantined bytes/reason

$XDG_STATE_HOME/pscku/v1/                         # mode 0700, durable, not cache-GC'd
  sources/<source-id>.json                        # accepted revision, manifest/sig digests, trust
  approvals/<pkgbase-key>.json                    # commit SHA + reviewed file hashes
  pins/<digest>.json                              # user/system retention pins
  audit/                                          # optional durable action records
```

Rules for the layout:

- **No untrusted metadata becomes a path component.** Cache keys, `repo-key`, entry filenames, and quarantine IDs are fixed labels or SHA-256 hex. Original package filenames, URLs, versions, and `pkgbase` values are stored inside validated metadata records and never joined into an unchecked path. If a source identifier appears in a directory name, it must be a validated safe identifier from the source configuration, not a manifest display name. This follows the containment guidance in the source-design documents and OWASP path-traversal guidance [22].
- **All blobs are immutable and digest-named.** A path `blobs/sha256/ab/<rest>` must contain exactly the bytes whose SHA-256 is `ab<rest>` and whose size matches the entry. No filename, mtime, or previous validation substitutes for re-verification before use.
- **Original names are metadata, not identities.** Package filenames, AUR `pkgbase` names, and source URLs are recorded for display/provenance after validation. Deduplication uses the digest; identity/provenance remains per source.
- **AUR Git content is never checked out in the cache.** Keep a bare repository/object store. Materialize a working tree only into a fresh build workspace after the review gate, with path/symlink escape checks, as previously specified in `aur-workflow.md`.
- **Cache root admission checks.** Create directories with mode `0700`; if an existing directory is not owned by the effective user or is group/world-writable, refuse to use it rather than silently changing permissions [10]. Do not follow symlinks inside the pscku cache tree. The root itself should resolve to a user-owned directory on a supported local filesystem.

### 3.3 Why not a SQLite cache metadata database in v1

A filesystem layout gives one simple source of truth for each blob/entry and avoids a second crash-recovery mechanism. SQLite WAL is a valid local-database design, but its own documentation notes that WAL requires all processes on the same host, does not work over network filesystems, has one writer at a time, and has had a rare WAL-reset corruption bug fixed in SQLite 3.51.3 [18]. If a query index over cache metadata is needed later, it should be **rebuildable from the filesystem metadata**, should not be the only record of accepted state or verification, and must specify a fixed SQLite version and local-filesystem requirement. For v1, small strict-JSON entry/state files plus directory scans are sufficient and easier to test under fault injection.

## 4. Integrity, provenance, and entry records

### 4.1 Required provenance fields

Every cache entry should be self-describing, bounded, and schema-versioned. The exact JSON schema belongs to implementation; these fields are required semantically:

| Field group | Required content |
| --- | --- |
| Identity | `schema`, `kind`, cache key, content digest, exact byte length |
| Source/provenance | `source_id`, source kind (`official`, `aur`, `external`, `local-build`), origin URL or local-source label without credentials, source revision/ETag/Last-Modified when available, raw manifest signature digest/fingerprint for external sources |
| Trust decision | verification method (signed manifest, OpenPGP package signature, TLS-advisory only, local build), trusted key fingerprint(s), verification time, policy/source-config fingerprint |
| Temporal | `fetched_at`, `verified_at`, `last_used_at`, optional `max_age`/stale policy; timestamps are UTC and never used as the rollback ordering authority |
| AUR/build provenance | `pkgbase`, commit SHA, tree/parent if relevant, reviewed file-hash set reference, builder/workspace identity for build outputs; approval record itself lives in state, not cache |
| Retention | retention class and whether a state pin references the digest; pins are authoritative in state |

Illustrative example only, not an implemented schema:

```json
{
  "schema": "pscku.cache-entry.v1",
  "kind": "artifact",
  "source_id": "example",
  "origin": "https://example.invalid/packages/foo-1.2.3-1-x86_64.pkg.tar.zst",
  "source_revision": 42,
  "manifest_sha256": "<64 lowercase hex>",
  "filename": "foo-1.2.3-1-x86_64.pkg.tar.zst",
  "size": 1048576,
  "sha256": "<64 lowercase hex>",
  "trust": {
    "method": "signed-manifest",
    "fingerprint": "<full OpenPGP fingerprint>",
    "verified_at": "2026-12-20T00:00:00Z"
  },
  "fetched_at": "2026-12-20T00:00:00Z",
  "verified_at": "2026-12-20T00:00:00Z",
  "last_used_at": "2026-12-20T00:00:00Z"
}
```

### 4.2 Integrity rules

1. **Hash algorithm and binding.** New pscku integrity checks use SHA-256 and exact size; SHA-256 is the standard digest for detecting changed messages [19]. Do not use MD5 or SHA-1 for new cache acceptance. Legacy pacman metadata fields do not override pscku's own verification policy.
2. **Download commit sequence.** Stream into a uniquely named, same-filesystem temp file created with `O_CREAT|O_EXCL|O_NOFOLLOW`; compute SHA-256 and byte count while writing; enforce a known maximum size *before* completion; reject short reads, overlong bodies, hash mismatch, or size mismatch. `fsync` the temp file, close and check errors, verify once more if applicable, then atomically `rename` into the blob path and `fsync` the containing directory [11][12][14]. Never expose a partial blob or metadata entry.
3. **Signature before parse.** Verify detached OpenPGP signatures over the exact raw manifest bytes using configured trusted fingerprints before JSON parsing [20]. Reject unknown keys, expired/revoked/invalid signatures, missing signatures, duplicate JSON member names, wrong types, trailing data, and oversized input [21]. All-or-nothing manifest validation is required, matching `external-sources.md`.
4. **Re-verify at use.** For install/build/export, open the cached blob, confirm regular-file type, digest, size, source acceptance (including last accepted revision), and applicable signature policy before use. A cache hit skips the network, never the integrity check. Read-only listings may verify the small metadata/signature records and use bounded lazy hashing, but must not present an entry as verified if its blob was never checked.
5. **Official packages stay under pacman's verification.** A package file in pacman's cache is not verified merely because it exists there. Do not weaken `SigLevel`, `LocalFileSigLevel`, `RemoteFileSigLevel`, or add `TrustAll`/`--disable-sandbox*`; let pacman enforce the host's configured policy at the privileged boundary [1][2][6]. On the verification host, `LocalFileSigLevel` resolves to `PackageOptional`, so pscku must not assume `pacman -U` alone authenticates an external manifest-approved package (Section 9).
6. **AUR metadata is advisory.** AUR RPC/archives are fetched over HTTPS but are not a package signature or an approval. Cache only well-formed successful responses and usable archives; never cache a transport error as "not found" or as an empty success. Build approval is tied to a reviewed commit and file hashes, not to cached RPC data [7][8][9].
7. **Per-source trust.** Sharing a content blob by SHA-256 is allowed for deduplication, but provenance/trust decisions remain namespaced by `source_id`. Verification under source A must not make the same bytes "trusted" as coming from source B. Record the source selected by resolution/install state, as required by `external-sources.md`.
8. **Corruption handling.** On a metadata parse failure, missing blob, size mismatch, digest mismatch, or signature failure, detach/quarantine the entry and move corrupt bytes to `quarantine/` with a non-secret reason record. Remove it from resolvable entries; never pass it to a backend. Online operations may re-fetch after quarantine; offline operations report unavailable.
9. **No security decisions in cache.** Trusted fingerprints, accepted source revision, same-revision equivocation detection, pins, and AUR approvals are durable state. Clearing cache must not reset a source's last accepted revision or an approval; only an explicit state reset does, and that reset removes rollback protection [10].

## 5. Disk budgets and eviction

### 5.1 Ownership and prior art

- Pacman's `-Sc` removes packages no longer installed plus unused sync databases; `-Scc` removes everything from the cache; `CleanMethod = KeepInstalled|KeepCurrent` controls whether "unused" means not installed or not in sync databases [1][2]. `paccache` defaults to keeping the last three versions of each package and supports `--keep`, `--uninstalled`, `--min-atime`/`--min-mtime`, and moving candidates; a weekly systemd timer is documented [3]. These tools inform retention policy, but pscku must not silently invoke them or count pacman's cache against pscku's budget.
- Do not use filesystem `atime` as pscku's LRU signal. Linux defaults to `relatime`, and mounts may use `noatime`, so atime is not updated on every access [16][17]. Maintain an explicit `last_used_at` in entry metadata (updated atomically and at coarse granularity to avoid write amplification) or an append-only touch log compacted during GC.

### 5.2 Budget model

Configure a cache root with:

- `soft_limit` and `hard_limit` bytes (total across classes);
- optional per-class soft caps (for example, advisory metadata, blobs, Git, quarantine);
- `entry_max` bytes and per-response/decompressed limits;
- filesystem free-space floor and inode floor;
- optional explicit pins that are exempt from eviction but still counted.

Proposed starting defaults (to be validated after usage measurement, not claims of optimality): total soft `1 GiB`, hard `2 GiB`, quarantine cap `128 MiB`, temporary files counted inside the hard cap, and metadata/RPC entries capped at `256 MiB`; users who need an offline package set should configure a dedicated cache root/budget. No fixed default should be treated as a guarantee that a full offline distribution can be stored.

Effective admission limit must satisfy both the configured cap and the filesystem floor:

```text
available_bytes = f_bavail * f_frsize           # available to unprivileged user
reserve_bytes   = max(1 GiB, 5% of filesystem capacity)
effective_hard  = min(hard_limit, max(0, available_bytes - reserve_bytes))

inode_reserve   = max(1024, 1% of f_files)
require f_favail > inode_reserve
```

Use `statvfs`/`fstatvfs` fields `f_bavail` and `f_favail` rather than root-only free counts (`f_bfree` includes blocks reserved for privileged users) [16]. Account for allocated blocks (`st_blocks * 512` on Linux) and inodes, deduplicating hard-linked files by device/inode during scans; logical file size alone can undercount block-rounded or metadata overhead. Check filesystem free space before admission; do not rely solely on a cached total.

### 5.3 Reservation and admission protocol

1. Acquire the shared maintenance lock (Section 6), then briefly acquire the budget lock.
2. Measure current cache usage plus live reservations; verify class/root caps, `entry_max`, filesystem byte/inode floors.
3. For a known-size artifact, reserve the exact signed/expected size. For an unknown-size stream (metadata, Git fetch), reserve the configured maximum and abort/discard if actual exceeds it.
4. Persist a small reservation record in `budget/reservations/` with an ID, size, class, and timestamp; release the budget lock before network I/O. Temp files and committed blobs count against the reservation until released.
5. On success, convert the reservation to committed usage as the entry becomes visible. On failure, `ENOSPC`, `EDQUOT`, `EIO`, or cancellation, remove temp files and release the reservation. On process crash, startup recovery discards reservations because normal operations require the shared maintenance lock, which cannot coexist with recovery's exclusive lock.

Admission must reserve space for temp + old entries before writing; never rely on deleting old entries after a disk-full failure. If pins exceed the hard cap, reject new unpinned admissions and report the over-cap condition; never evict pinned entries to satisfy a new download.

### 5.4 Eviction order and safeguards

GC runs under the exclusive maintenance lock and evicts in this order, stopping at hysteresis target (proposed: 80% of `soft_limit` to avoid thrashing):

1. Expired/abandoned temp files and quarantine items beyond TTL/cap.
2. Expired advisory HTTP/AUR metadata and old AUR archive snapshots that are not pinned/current.
3. Unreferenced/orphan blobs and entries older than a grace period (for example, crash leftovers).
4. Least-recently-used unpinned entries by class, with deterministic digest tie-breaks; evict largest/oldest first where appropriate.
5. If still above hard cap, stop and report. Never evict: entries with an active lease/lock, state-pinned artifacts, the current accepted external manifest/signature snapshot, or an AUR repository explicitly pinned by an approval. Approval records themselves are durable state and are never evicted by cache GC.

Class-specific notes:

- **Advisory metadata (M):** deletable; TTL/LRU. Negative results have short TTL; errors are not cached.
- **External manifests/artifacts (V/B):** accepted snapshot is pinned while current; old verified snapshots are LRU; user pins preserve artifacts for offline use. Evicting an artifact must make offline resolution report it missing, not silently downgrade metadata.
- **AUR Git (G):** repositories can be evicted/re-cloned; an approval may optionally pin a repository for offline review. Never delete a repo while a review/build holds its lock.
- **Build outputs (O):** can be rebuilt; retain provenance/approval state independently. Do not treat a cached build output as approved for installation.
- **Quarantine (T):** keep evidence long enough for diagnostics but bounded; never include credentials or stack dumps with secrets.

Eviction removes resolvable metadata/refs first and the blob second, so a crash leaves an orphan blob (safe to GC) rather than a dangling resolvable entry. Deletion must use directory-fd `unlinkat` semantics and must not follow symlinks. A user-triggered cache purge follows the same locks and never deletes durable state.

## 6. Locking and concurrent access

### 6.1 Filesystem and primitive requirements

pscku cache locking is Linux/POSIX advisory locking on a **local filesystem** using `flock(2)` [13]. `flock` locks are associated with an open file description, are released when all descriptors referring to it close or the process dies, and are advisory only; Linux `flock` does not detect deadlocks [13]. `flock` has materially different semantics on NFS and SMB, including lock emulation/interaction with `fcntl` locks and mandatory-locking behavior in newer SMB emulation [13]. `rename` can also report failure after the server completed it on NFS [11]. Therefore:

- Do not use `flock` on NFS/SMB/other remote filesystems as if it were a local lock. Refuse writable cache use when locking or directory `fsync` is unsupported/fails, or require an explicitly configured local root.
- Prefer `flock` on a single open descriptor per lock file; avoid mixing `fcntl` locks with `flock`. Do not rely on lock files being automatically deleted: unlink while another process may hold them creates a new inode and defeats exclusion. Persistent lock files are harmless; only a cache reset under exclusive maintenance may remove them.
- Use nonblocking acquisition plus bounded backoff/context timeout; handle `EINTR`, `EWOULDBLOCK`, `ENOLCK`, and unsupported errors explicitly. Never wait forever or silently proceed without a lock.
- Open lock files with `O_CREAT|O_NOFOLLOW|O_CLOEXEC`, require a regular file, verify ownership/mode, and avoid two independent open file descriptions for the same lock in one process (a process can conflict with itself under `flock`). A process-wide lock registry/coalescer avoids self-conflicts and duplicate work.

### 6.2 Lock hierarchy and data protected

| Lock | Mode / holding time | Protects |
| --- | --- | --- |
| `v1/.lock` global maintenance | Shared for every cache operation and while a consumer is using a cached artifact; exclusive for GC/recovery/reset | Prevents GC/delete/reset from racing active reads, writes, pins, or backend use. GC tries exclusive nonblocking and skips when busy. |
| `locks/source-<id>.lock` | Exclusive around the source refresh (including its fetch/verify/commit) and state update; not held for unrelated work | Serializes per-source refresh; after acquiring, re-check freshness so a second process observes the first commit instead of re-downloading. Readers only need the shared maintenance lock. |
| `locks/entry-<key>.lock` | Exclusive only for entry metadata update/last-used touch | Prevents lost updates/torn read-modify-write; readers use atomic whole-file replacement and need not block on every read. |
| `locks/blob-<digest>.lock` | Exclusive during finalize/quarantine/replace/repair of a digest; short critical section after download | Prevents two processes from replacing/quarantining the same blob concurrently; readers are protected by the shared maintenance lock and re-verify bytes. |
| `locks/budget.lock` | Exclusive, very brief during admission/reservation/usage update | Makes cap checks plus reservation creation atomic across processes. |
| `locks/state.lock` | Exclusive for state mutation (source revision, approvals, pins, audit) | Serializes strict-JSON state rewrites; atomic replacement gives readers a whole old or new record. |

**Ordering rule:** always acquire the shared global maintenance lock first, then at most one resource/state/budget lock at a time; release each before taking the next. GC/reset acquires only the exclusive global lock. This avoids lock-order inversions. Pins/state mutations occur under shared maintenance + state lock, so GC under exclusive maintenance observes a consistent pin set and cannot evict a newly pinned blob.

### 6.3 Concurrency patterns and edge cases

- **Duplicate downloads:** in-process singleflight coalesces identical requests. Across processes, source/repo/blob locks plus freshness re-check and content-addressed finalization mean concurrent downloads may waste bandwidth but cannot interleave partial bytes. If the destination digest already exists, verify it; keep the verified blob and discard the duplicate temp. If existing bytes are corrupt, quarantine them under the blob lock and replace only after successful verification.
- **Readers versus writer replacement:** immutable blobs are never edited; replacement is atomic rename. Readers re-open and re-verify before a trust-boundary use. Do not hold a read fd and then trust the pathname later.
- **GC versus active use:** GC cannot start while any cooperative process holds the shared maintenance lock. If pscku hands a cached path to a child process (for example pacman) that can outlive pscku, a lock held only in the parent is not sufficient: if pscku is killed, the parent lock releases while the child may still be about to open the path. Either keep a lease holder alive until the child exits, have the child inherit a duplicate shared-lock descriptor where practical, or make GC honor a lease/grace period for that handoff. Do not unlink a blob merely because the parent process exited.
- **Advisory locks are not access control.** They coordinate cooperative pscku processes. A malicious same-user process can ignore locks; integrity/signature checks, not locks, defend the artifact content. GC must not follow symlinks or trust metadata for paths.
- **Per-user isolation:** do not share writable pscku caches across users; do not let root use a user's cache as its own. A shared/system cache is deferred (Section 9) because it changes ownership, privacy, and trust assumptions.
- **Lock failure behavior:** a lock timeout or unavailable lock is a clear "cache busy/unavailable" error, not permission to bypass synchronization or delete a lock file. Stale *lock files* are harmless under `flock`; a busy lock means a live process or unsupported filesystem.

## 7. Crash consistency and recovery

### 7.1 Commit protocol and invariants

The cache uses immutable blobs + atomic metadata/pointers, with this order:

1. **Stage:** create a unique temp file in `tmp/` on the same filesystem with `O_CREAT|O_EXCL|O_NOFOLLOW` and mode `0600`; stream and hash; enforce size limits [14].
2. **Verify:** verify size, digest, and required signature/policy before publishing. On failure, remove the temp file (or move to quarantine if investigating a persistent corrupt source) and abort.
3. **Make blob durable:** `fsync` the temp file; check errors; optionally set mode `0400` via the open fd; atomically rename into the blob path; `fsync` the blob's parent directory [11][12]. If the destination exists, verify existing bytes; never silently overwrite a known-good digest.
4. **Publish entry:** write the JSON entry to a temp file, `fsync`, rename over the entry path, `fsync` the entries directory. Only now is it resolvable.
5. **Update durable state last:** for an accepted source snapshot or approval/pin, write state temp, `fsync`, rename, and `fsync` the state directory. State must never point to a manifest/blob that was not made durable first.

`rename` atomically replaces the destination when old and new paths are on the same filesystem; `EXDEV` means the temp file was placed on the wrong filesystem [11]. `fsync` flushes file data and metadata but does not guarantee the directory entry is durable without an explicit directory `fsync` [12]. `fsync` can report `EIO`, `ENOSPC`, or `EDQUOT` from earlier writes; treat a failure as failure of the commit, not a warning. No performance claim is made about the cost of these sync operations; correctness requires them until measured batching is designed and tested.

**Why state last:** if a crash occurs after the blob/directory fsync but before state update, the old accepted snapshot remains valid and any new blob is an unreferenced orphan. If a crash occurs after state update, the referenced blobs/signatures were already durable. State changes must never be committed before their referenced immutable bytes.

### 7.2 Recovery on open

Recovery/GC runs only under the exclusive maintenance lock; if another process holds the lock, skip and operate normally. Recovery order:

1. Validate cache root ownership/mode, local-fs/lock capability, and state-root writability (if a state mutation is needed).
2. Remove all `tmp/` leftovers and stale reservations; no cooperative operation is active while the exclusive lock is held.
3. Recompute usage bytes/inodes from regular files (deduplicating inodes), not from trusting a stale counter.
4. Mark entries with missing blobs as cache misses/remove their resolvable metadata; if a scrub detects digest/size mismatch, quarantine and remove the entry. Never silently change accepted state in response to cache loss.
5. Remove orphan blobs/entries older than the grace period; enforce caps with the eviction rules; preserve pins/current snapshots.
6. Treat corrupt/unparseable durable state as **fail closed**: do not auto-reset last accepted revisions or approvals. Report the exact state file/problem and require an explicit recovery/reset action that acknowledges lost rollback protection. Cache entry metadata that is unparseable can simply be discarded/quarantined because it is rebuildable.

Crash-window summary:

| Crash point | On-disk result | Safe behavior |
| --- | --- | --- |
| During temp write/download | Partial temp only; no visible entry | Delete temp; report/retry; never use partial bytes |
| After temp fsync, before rename/dir fsync | Temp or possibly lost blob; no resolvable entry | Delete temp or treat orphan blob as unreferenced; GC later |
| After blob rename, before entry | Orphan blob | GC after grace; no user-visible cache hit |
| After entry, before state | New entry/blob plus old state | Old state remains authoritative; new entry is not accepted by state; GC can remove if unreferenced |
| After state update | Durable blobs/entry/state | Valid new snapshot; recovery validates references lazily/full scrub |
| During delete/quarantine | Entry removed first, blob second; or blob quarantined | Orphan blob safe to GC; never a dangling trusted entry |
| Partial Git fetch/crash | Possibly extra objects/lock files; refs old | Treat mirror as disposable; verify target commit/hashes; discard/re-clone under repo lock if corrupt |
| State file torn/parse error | Unparseable durable state | Fail closed; no automatic rollback/approval reset |

For Git, rely on Git's object/ref protocol under a per-repo lock; never run hooks, submodules, or checkout directly from the cache. A generation pointer (as sketched in the layout) can make repo replacement atomic if in-place recovery is not trusted: fetch complete generation, verify target commit, atomically rename/replace `current`, then GC old generations.

## 8. Offline modes and staleness

### 8.1 Modes

- **`online` (default):** pscku-owned clients may use the network according to source policy and per-source freshness/TTL. Prefer conditional requests (`ETag`/`If-None-Match`, `Last-Modified`/`If-Modified-Since`) where supported; a `304` may only reuse bytes that were already verified. Refresh failures for read-only views may show the last verified cached view **with an explicit stale marker, age, and revision**. Operations that plan/install/upgrade/build/approve require fresh/valid metadata by default; a network failure or stale snapshot does not silently authorize them. An explicit stale override may be supported where documented, but it must be visible and must not bypass signatures/rollback checks.
- **`offline` (explicit):** pscku-owned network clients must fail before DNS/socket activity, not merely catch network errors after trying. The transport is disabled by construction. Cached data is usable for read-only discovery/review only when integrity and source state still verify; every result is marked offline/cached with `fetched_at`, source revision/ETag where available, and age. Missing artifact/commit/metadata produces a specific "not available offline" error listing the exact missing digest/source item; no partial resolution or partial transaction.

### 8.2 Official pacman operations offline

Pacman has no documented general offline mode for transactions. The documented options that matter are:

- `-Q*`/`-T` read local databases and do not need network.
- `-Ss`, `-Si`, `-Qu`, `-Sl`, `-Sg` read the existing sync databases and do not refresh them unless `-y` is given [1].
- `-Sp`, `-Rp`, and non-refreshing `-Sup` are print/preview modes; `-Sp` prints target URLs, `-Rp` prints removals, and `-Sup` uses current sync databases. `--print` does not download or commit packages [1].
- `-Sy` refreshes sync databases and `-w`/`--downloadonly` downloads and writes the cache; neither is a dry-run. `-Syuw` also refreshes and carries the partial-upgrade risk [1][4].
- `-S` installs from remote repositories and may download missing packages; `-Syu` performs a full upgrade and refreshes databases. ArchWiki explicitly requires full upgrades and warns that `pacman -Syuw`/`-Sy` alone creates partial-upgrade risk; if `-Syu` fails after refresh, the upgrade must be completed before unrelated package operations [4].

Therefore, in v1 `offline` mode:

- Allow read-only local queries and non-refreshing previews (`-Q*`, `-T`, `-Ss`, `-Si`, `-Qu`, `-Sp`, `-Rp`, `-Sup` without `-y`).
- **Refuse mutating pacman operations** (install/upgrade forms of `-S`, `-R`, `-U`, `-Syu`, anything with `-y`/`-w`) rather than claiming they cannot touch the network. This is conservative even though some local removals need no network, because the wrapper cannot guarantee pacman will not attempt a download for missing dependencies/files.
- For genuinely offline official installs, direct users to an administrator-configured local `file://` repository (the documented custom/local-repository workflow) or a future backend that can prove network isolation [5]. pscku must not fake offline safety with `--noconfirm` or flags that weaken verification.

This limitation should be surfaced in `--help`/errors, not hidden behind a best-effort network failure.

### 8.3 Freshness and staleness policy by source

| Source/class | Online freshness/revalidation | Offline behavior | Staleness gate |
| --- | --- | --- | --- |
| AUR RPC search/info | Honor cache headers if present; otherwise short local TTL (proposed 5 min); coalesce duplicate queries; negative lookups short TTL; never cache transport/application errors as success | Cached only; labeled with fetch time | Advisory only; never authorizes a build/install; stale results must be visibly marked |
| AUR metadata archives | Conditional requests with `ETag`/`Last-Modified`; upstream updates on a rough ~5-minute interval and the API budget is 4,000 requests/day/IP [8][9] | Cached archive only; labeled age | Advisory; bulk/snapshot use must not be confused with current exact metadata |
| AUR Git review data | Fetch on demand under per-repo lock; explicit commit SHA; no moving branch after review | Existing cached commit/tree only; missing commit requires network | Approval is tied to commit + reviewed file hashes; any commit/file change invalidates approval [7] |
| External signed manifest | Refresh per source config; verify signature/schema before replacing accepted snapshot; persist accepted revision and raw manifest hash; reject lower revision and same-revision different bytes | Last accepted verified snapshot + cached artifacts; label revision/fetch time | Read-only may show stale snapshot; new install/upgrade requires successful refresh or explicit stale override; every artifact must be present/verified |
| Official sync databases | pscku never auto-refreshes; online upgrade is full `-Syu`; read-only queries use existing DBs | Existing local DBs; show DB mtime/age warning | Never use `-Sy` alone; stale DB warning; do not claim current package availability |
| Build/local output | Provenance + hashes; approval state checked | Cached verified output only if pinned/present | Not trusted for install without approval; changed inputs invalidate |

Additional rules:

- **Staleness is local-time based.** Compute age from successful local `fetched_at`/`verified_at`, not only upstream `generated_at` or `Last-Modified`. If the wall clock is before `fetched_at` (clock step backwards) or clearly unsynchronized, treat age as unknown/stale and do not silently mint a fresh result. Signature/key validity also depends on system time, as ArchWiki notes for pacman signing [6].
- **HTTP cache headers are hints for caching, not authenticity.** A `304` may reuse verified bytes; never accept unverified bytes because a server said they are fresh. For external manifests, revision/rollback state is authoritative over `generated_at`; see `external-sources.md`.
- **Offline age and override.** Because offline mode cannot refresh, all offline results are marked stale/cached. If a future backend permits state-changing offline work, it must require (a) complete verified inputs/artifacts, (b) integrity/signature checks at use, (c) explicit `--allow-stale`/policy override when `max_age` is exceeded, and (d) a documented no-network guarantee from that backend. v1 does not permit such mutation.
- **Failed refresh never destroys the last good snapshot.** Fetch/verify temp; only after signature/schema/revision checks replace accepted state atomically. Unverified bytes are discarded. Stale accepted state remains available read-only for diagnosis.
- **AUR cache is not an approval.** Cached RPC/Git/archive data never authorizes `makepkg` or installation; approval lives in state and is tied to commit/file hashes. A cached `approvals` record is always re-verified against materialized files.

## 9. Security and privacy

### 9.1 Trust boundaries

- **Cache is untrusted input.** A cached package, manifest, Git object, or metadata record may be corrupt, truncated, replayed, or replaced. Re-verification and source/state checks are mandatory; cache presence or path name carries no trust.
- **Same-user adversary is outside the cache's protection.** A process running as the same user can read or modify `$XDG_CACHE_HOME`, state, config, and binaries. File permissions protect against other local users, not against same-user malware. Do not claim the cache is a security sandbox.
- **Privileged consumer boundary is the critical TOCTOU case.** If pscku verifies a user-owned cache file and then a root process opens the same path later, the file can change between check and use (CWE-367) [24]. Package integrity must be checked by the privileged process on the bytes it actually uses, or the file must be copied into root-owned staging and verified there by root. pscku's unprivileged hash/signature check does not by itself make a path safe to hand to root.
- **Local manifest trust versus pacman trust.** External manifests may be signed by source keys not in pacman's keyring. If such a package is passed to `pacman -U`, pacman's `LocalFileSigLevel` may not require a signature (on the verification host it resolved to `PackageOptional`), so pacman would not enforce the manifest's trust decision. Before external-source installation is enabled, pscku needs either (a) packages signed by keys trusted in pacman's keyring and verified by pacman in the privileged process, or (b) a separately designed privileged verifier/stager that verifies the manifest signature + artifact hash/signature after opening/copying into root-owned storage. Merely passing a user-cache path to `sudo pacman -U` is not sufficient. Never weaken pacman's signature settings to make this work [1][2][6].

### 9.2 Threat and control matrix

| Risk | Mechanism | Required controls |
| --- | --- | --- |
| Other local user reads package history/source URLs | World-readable cache/state, broad umask, predictable temp names | User-only root mode `0700`, files `0600`/`0400`, create with restrictive mode/umask, verify ownership/mode and refuse group/world-writable roots; create dirs `0700` per XDG guidance [10]. Never share writable caches across users. |
| Symlink/hardlink/temp squatting | Writing through symlink, following cache subdirectory symlinks, racing path checks | `O_CREAT|O_EXCL|O_NOFOLLOW` for temps; open root once and use dirfd-relative operations; `openat2` with `RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS` where available [14][15]; reject non-regular cache entries; don't chmod/chown by path; see CWE-59 [25]. |
| Path traversal via metadata | Manifest `filename`, source name, or URL containing `../`, separators, control chars | Validate safe source IDs/basenames; derive cache path keys from fixed labels or SHA-256 only; never join untrusted names; reject absolute paths, `.`/`..`, encoded separators, NUL/control characters; use containment-preserving opens [22]. |
| Cache poisoning / torn content | Partial download, bit rot, tampering, stale replay | Stream-hash + exact-size checks; verify signatures; atomic rename only after verification; re-verify at use; quarantine mismatch; state revision/equivocation checks; no fallback to unverified bytes. |
| Wrong trust scope | Package from source B inherits verification state from source A | Per-source entry provenance/fingerprint/state; dedupe blobs only by digest; never promote trust across sources. |
| Privileged TOCTOU / wrong policy | Root opens user-writable path after check; `LocalFileSigLevel=Optional`/`TrustAll` | Root-side verification or root-owned staging; keep pacman's configured signature/sandbox policy; do not add `--overwrite`/`TrustAll`/sandbox-disable by default; mark installation from cache unverified unless privileged side proves otherwise [1][2][6][24]. |
| Malicious executable AUR content | Cached `PKGBUILD`/scripts executed or reviewed in place | Never execute/source from cache; store bare Git; review gate in fresh workspace; approval pinned to commit + reviewed file hashes; cached metadata/Git never grants approval [7]. |
| Network/MITM, forged manifests, rollback | Mirror swaps manifest/artifact; old manifest replayed | HTTPS + mandatory detached signature over exact bytes with configured full fingerprints; SHA-256 + exact size; persist accepted revision/hash and reject downgrade/equivocation; no TOFU/auto key fetch [20][21][19]. |
| Resource exhaustion / decompression bomb | Huge manifest, JSON, archive, metadata, Git repo, slow stream | Bounded wall-clock/network timeouts, response/manifest/signature/package limits, entry count/string depth limits, decompressed-size cap, streaming hash, repo/class caps, admission reservations; cleanup on abort. |
| Secret leakage into cache/logs | Credentials in URLs, auth headers/cookies, proxy tokens, debug output, file paths | Reject credentials in source URLs; do not cache Authorization/Cookie headers; store no secrets; redact userinfo/query tokens in logs/errors; 0600 state; see CWE-532 and secrets guidance [23][26]. |
| Privacy of queried package names | Search history reveals employer/tooling/health/etc. | Keep cache/state local and user-only; avoid default telemetry; do not log queries to shared systems; support explicit purge/`--no-cache` ephemeral operation; include cache in backup/privacy docs. |
| Shared cache escalation | World-writable shared cache lets users poison entries consumed as root/other users | Not supported in v1. A future shared cache needs root-owned trusted layout, no trust from shared metadata, per-user metadata, immutable content addressing, and privileged re-verification. |

### 9.3 Privacy notes

- Cached data is not generally secret from the invoking user, but it is sensitive metadata: package names, source URLs/local paths, AUR queries, build logs, and install history can reveal system composition. Treat `$XDG_CACHE_HOME/pscku` and `$XDG_STATE_HOME/pscku` as private user data.
- Do not store proxy URLs containing credentials, Git credentials, sudo/askpass secrets, auth headers, or cookies in cache/state/lock/reservation/metadata files. Source configuration should reject URL userinfo as already required by `external-sources.md`.
- Error messages and diagnostics must redact URL userinfo/query values and avoid dumping environment or config secrets. Quarantine reason records should contain error categories/digests, not raw secret-bearing request headers.
- Cache purge should clear cache/quarantine (not durable rollback state/approvals) and report what was retained; an explicit state reset is a separate, visibly destructive action.

## 10. Failure handling, limits, and deferred decisions

| Failure | Required behavior |
| --- | --- |
| `ENOSPC`/`EDQUOT` writing temp, fsync, or rename | Abort; remove temp; release reservation; leave existing committed entries/state intact; report clear disk-budget/filesystem error. Never truncate existing blobs. |
| `EIO`/fsync failure | Do not treat commit as durable. Cache commit fails; state commit failure fails closed and must not be reported as accepted. |
| Corrupt cached blob/entry | Quarantine and report; online may refetch; offline reports unavailable; never pass to backend. |
| Corrupt durable state | Fail closed; do not auto-reset source revision/approvals; require explicit reset with warning. |
| Lock busy/timeout | Report cache busy/unavailable; do not delete persistent lock files or bypass locking. |
| Unsupported filesystem/lock/openat2 | Use directory-fd + `O_NOFOLLOW` fallback where safe; if `flock`/atomic rename/fsync-dir unsupported, refuse writable cache on that root. |
| Offline missing artifact/commit/metadata | Fail with exact missing source/digest and whether cache was evicted vs never present; no partial plan/install. |
| Clock skew/backwards | Treat age as stale/unknown; require refresh or explicit override; don't silently mark fresh. |
| Cache root insecure/read-only | Refuse unsafe owner/mode; read-only cache may serve verified reads if explicitly allowed, but writes/maintenance fail clearly. |
| Root invocation | Use root's own cache/state or an explicit root-owned path; never silently adopt a user's cache or read user cache as root. |

**Limitations and open decisions:**

- At the 2026-12-20 research baseline no cache code, microbenchmark, or cache-hit/metadata measurement existed; v0.3.0 implements the verified external-manifest blob cache and repair maintenance plus the fixed-constant AUR metadata cache/lifecycle noted in the status header, still with no microbenchmark/measurement. Default budgets and TTLs below remain historical policy proposals needing field data for future work; contrary to the research proposal, v0.3 intentionally fixes the AUR TTL/caps/limits as non-configurable constants with no new config keys.
- Pacman transaction offline safety is unsolved in v1: no documented CLI switch guarantees zero network access for `-S`/`-U`; offline mode is read-only for package transactions. A verified local repository or future network-isolated backend is the path to offline installs.
- External-source installation across an unprivileged/privileged boundary needs an explicit privileged verification/staging design (Section 9.1); it must not be improvised with `LocalFileSigLevel=Optional`.
- Writable cache on NFS/SMB or other network filesystems is unsupported due to lock/rename/fsync semantics. Cross-user/shared caches are deferred.
- Key revocation/expiry cannot be refreshed while offline; cached signature validity reflects the last verification time and local trust material. A local clock jump can make signatures/keys appear expired or valid; report honestly.
- Deleting state loses rollback/equivocation protection and approvals; deleting cache loses offline availability but not state. There is no transparency log or remote freshness service in v1.
- Caching AUR source downloads or `makepkg` `SRCDEST` for offline builds is a separate build-workspace concern and is not promised by this cache design.

## 11. Verification plan for a future implementation

No tests were run for this 2026-12-20 research. v0.3.0 has deterministic tests for its narrowed cache/repair subset (with the v0.3 cache/AUR/offline matrix specified in `../design/cache-offline-v0.3.md`, `../design/cache-cli-test-v0.3.md`, and `../design/cache-audit-resolutions.md`; recorded evidence belongs in release notes); for the broader design below, when implemented, deterministic tests should assert:

- Layout/naming/containment: only fixed labels/digests form paths; untrusted filenames appear only in metadata; symlink/file-type/path-escape fixtures are rejected using dirfd/openat2-safe APIs where available.
- Integrity: truncated, overlong, one-byte-changed, mismatched-size, bad-signature, missing-signature, duplicate-key JSON, and corrupt-cache fixtures never become resolvable; quarantine/removal works; re-verification happens before use.
- Budgets: small synthetic caps, concurrent admissions, inode/free-space floors, pinned-over-cap, and GC hysteresis; no pinned/active entry is evicted and temp/quarantine are counted.
- Fault injection: failures at every write/fsync/rename/dir-fsync/state-commit step leave the old accepted state valid, no partial entry visible, and recovery idempotent.
- Concurrency: two processes refreshing one source or downloading one digest; GC versus active use; lock timeouts; only one accepted commit per revision; no deadlock/self-flock conflict.
- Offline: an injected transport that fails the test on any DNS/socket attempt proves `--offline` makes zero network calls; missing/stale data and refused mutations have explicit diagnostics; stale labels include age/revision.
- Security/privacy: insecure root mode/ownership rejected; secrets/URL credentials never appear in cache, state, quarantine, errors, or logs; path traversal/permission fixtures fail closed.
- Portability guards: tests use temporary local directories and fakes; they do not require root, real pacman transactions, network access to AUR/mirrors, or host cache mutation.

## 12. Sources

All sources below were accessed on 2026-12-20.

1. Arch Linux manual page, `pacman(8)` (Pacman 7.1.0), https://man.archlinux.org/man/pacman.8.en.
2. Arch Linux manual page, `pacman.conf(5)` (Pacman 7.1.0), https://man.archlinux.org/man/pacman.conf.5.en.
3. Arch Linux manual page, `paccache(8)` (pacman-contrib 1.13.1), https://man.archlinux.org/man/paccache.8.en.
4. ArchWiki, "System maintenance" (oldid 890549), https://wiki.archlinux.org/title/System_maintenance.
5. ArchWiki, "pacman/Tips and tricks" (oldid 891148), https://wiki.archlinux.org/title/Pacman/Tips_and_tricks.
6. ArchWiki, "pacman/Package signing" (oldid 891693), https://wiki.archlinux.org/title/Pacman/Package_signing.
7. ArchWiki, "Arch User Repository" (oldid 892324), https://wiki.archlinux.org/title/Arch_User_Repository.
8. ArchWiki, "Aurweb RPC interface" (oldid 889929), https://wiki.archlinux.org/title/Aurweb_RPC_interface.
9. AUR, "AUR /rpc" OpenAPI description (v5), https://aur.archlinux.org/rpc/openapi.json.
10. Freedesktop.org, "XDG Base Directory Specification" (version 0.8), https://specifications.freedesktop.org/basedir-spec/latest/.
11. Linux man-pages, `rename(2)`, https://man7.org/linux/man-pages/man2/rename.2.html.
12. Linux man-pages, `fsync(2)`, https://man7.org/linux/man-pages/man2/fsync.2.html.
13. Linux man-pages, `flock(2)`, https://man7.org/linux/man-pages/man2/flock.2.html.
14. Linux man-pages, `open(2)`, https://man7.org/linux/man-pages/man2/open.2.html.
15. Linux man-pages, `openat2(2)`, https://man7.org/linux/man-pages/man2/openat2.2.html.
16. Linux man-pages, `statvfs(3)`, https://man7.org/linux/man-pages/man3/statvfs.3.html.
17. Linux man-pages, `mount(8)`, https://man7.org/linux/man-pages/man8/mount.8.html.
18. SQLite, "Write-Ahead Logging", https://www.sqlite.org/wal.html.
19. NIST, FIPS 180-4, "Secure Hash Standard (SHS)" (August 2015), https://csrc.nist.gov/pubs/fips/180-4/upd1/final.
20. IETF RFC 9580, "OpenPGP" (July 2024), https://www.rfc-editor.org/rfc/rfc9580.html.
21. IETF RFC 8259, "The JavaScript Object Notation (JSON) Data Interchange Format" (December 2017), https://www.rfc-editor.org/rfc/rfc8259.
22. OWASP Cheat Sheet Series, "Path Traversal Prevention Cheat Sheet", https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html.
23. OWASP Cheat Sheet Series, "Secrets Management Cheat Sheet", https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html.
24. MITRE CWE, "CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition" (CWE 5.1), https://cwe.mitre.org/data/definitions/367.html.
25. MITRE CWE, "CWE-59: Improper Link Resolution Before File Access" (CWE 5.1), https://cwe.mitre.org/data/definitions/59.html.
26. MITRE CWE, "CWE-532: Insertion of Sensitive Information into Log File" (CWE 5.1), https://cwe.mitre.org/data/definitions/532.html.
27. Go package documentation, `os` (`UserCacheDir`, `OpenRoot`), https://pkg.go.dev/os#UserCacheDir and https://pkg.go.dev/os#OpenRoot.
