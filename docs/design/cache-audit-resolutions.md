# pscku v0.3 cache audit resolutions (normative appendix)

**Status:** Normative audit-resolution appendix for pscku v0.3. It resolves
every critical/high audit finding against
[`cache-offline-v0.3.md`](cache-offline-v0.3.md) and
[`cache-cli-test-v0.3.md`](cache-cli-test-v0.3.md). No Go code or other
document is changed by this record.

**Authority and supersession.** This appendix is part of the normative v0.3
contract. Where any wording in `cache-offline-v0.3.md`,
`cache-cli-test-v0.3.md`, or another v0.3 design record conflicts with this
appendix, this appendix supersedes that wording. Provisions not contradicted
here remain normative. Where an earlier draft named `LockWait` or
`VerifyMaxBytes`, the corresponding frozen names in this appendix are
`locks.DefaultShortWait` and `cachemanage.LifecycleMaxReadBytes`.

**Related contracts:** [`cache-offline-v0.3.md`](cache-offline-v0.3.md),
[`cache-cli-test-v0.3.md`](cache-cli-test-v0.3.md),
[`cli-contract.md`](cli-contract.md),
[`security-model.md`](security-model.md), `docs/research/cache-offline.md`,
and the v0.2 implementations in `internal/cache`, `internal/locks`,
`internal/repair`, `internal/externalsource`, `internal/opsjournal`,
`internal/aurmeta`, `internal/aur`, `internal/paths`, `internal/cliargs`, and
`internal/app`.

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC
2119. All constants, field names, signatures, tokens, byte bounds, paths,
error codes, details keys, and exit statuses below are normative. All
timestamps are UTC.

## 0. Resolution index

| Group | Topic | Sections |
| --- | --- | --- |
| R1 | Lock ordering, lifecycle lock scopes, lock helper APIs | 1 |
| R2 | Read-only cache view, mutation helpers, atomic temp protocol, repair legacy tolerance, frozen package APIs | 2 |
| R3 | euid-0/no-cache-write, root admission, config skipping, CLI/help precedence, TTY gates | 3 |
| R4 | Transport classification, sanitized errors, stale fallback, oversize mapping, touch and auto-mode failure semantics, offline fd-bound reads | 4 |
| R5 | Multi-term search, canonical info batches, commit/touch ordering, empty search, privacy wording | 5 |
| R6 | Lifecycle scan/read caps, status/verify/prune counters, findings, prune allowlists, preview/confirm drift | 6 |
| R7 | Test matrix/checklist and release-documentation updates | 7 |

Section 8 records the targeted edits made to the two existing v0.3 design
documents. Those edits do not narrow this appendix.

## 1. Locking, ordering, and lock APIs (R1)

### 1.1 Persistent lock invariants

All cache/state locks remain persistent advisory `flock(2)` files. A lock file
is never unlinked, renamed, or replaced to resolve contention, and lock
failure is never ignored or converted into a cache miss.

Every lock file validated or created by the new APIs and new call paths MUST be
a regular file at the validated path with all of:

- exact permission bits `0600` (`mode & 07777 == 0600`, so setuid, setgid, and
  sticky bits are absent);
- `st_nlink == 1`;
- owner UID equal to `os.Geteuid()`;
- no symlink at the lock path or any parent component (dirfd-relative
  `openat`/`fstatat` with `O_NOFOLLOW`);
- a real private `0700` euid-owned directory ancestry below the configured
  root.

Shared read-only acquisition opens the existing lock file with `O_RDONLY`
(the full flag set is `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`). Existing locks are
never passed to `fchmod`, `chmod`, or any mode-normalizing call: an existing
lock with a non-exact mode or special bit is unsafe and fails closed
(`environment.permission`, exit `3`). A newly created lock is created with
mode `0600`; only the newly created descriptor may have its exact `0600` mode
established, and no pre-existing inode is modified.

### 1.2 Allowed acquisition order (supersedes current `locks.ValidateOrder`)

`locks.ValidateOrder` MUST accept exactly the ordered plans below and reject
all others with an error matching `locks.ErrOrdering`. The current
implementation rule forbidding an inner lock under an exclusive global
maintenance lock is superseded.

```text
Plan :=
    [ ClassBuild(Exclusive) ]
  | [ ClassTransaction(Exclusive) ]
  | [ ClassTransaction(Exclusive), Maint(Shared) ]
  | [ ClassTransaction(Exclusive), Maint(Shared), Inner ]
  | [ ClassSourceRefresh(Exclusive) ]
  | [ ClassSourceRefresh(Exclusive), Maint(Exclusive) ]
  | [ Maint(Shared|Exclusive) ]
  | [ Maint(Shared|Exclusive), Inner ]

Maint := ClassCacheMaintenance
Inner := ClassCacheResource(Exclusive)   // entry-*, blob-*, and existing
                                         // budget/git cache-resource families
       | ClassState(Shared)              // read-only existing state snapshot
       | ClassState(Exclusive)           // state writer / repair snapshot
```

Rules:

- The global cache maintenance lock (`ClassCacheMaintenance`, the persistent
  `<cache>/pscku/v1/.lock`) is acquired first, shared or exclusive, and may be
  followed by **at most one** inner lock at a time. A plan lists that one
  inner lock; a caller needing two inner locks MUST release the first before
  acquiring the second.
- Inner locks are entry/blob cache-resource locks and the state lock only.
  `ClassSourceRefresh` is not an inner lock and MUST NOT appear after the
  cache maintenance lock or under the transaction gate.
- The existing per-source refresh lock, when acquired for an operation that
  also commits to the cache, is acquired **before** the exclusive cache
  maintenance lock (`[ClassSourceRefresh(Exclusive),
  ClassCacheMaintenance(Exclusive)]`) and never inside the cache maintenance
  lock.
- `ClassBuild` and `ClassTransaction` remain standalone top-level gates.
  Under the transaction gate only `[Maint(Shared)]` plus at most one inner is
  permitted; exclusive maintenance under a transaction gate remains invalid.
- Non-maintenance locks are exclusive except that `ClassState(Shared)` is
  permitted only for read-only state snapshots (dry-run and real prune).
  Entry/blob/cache-resource inner locks remain exclusive.
- Duplicate paths, invalid modes, empty paths, unknown classes, more than one
  inner lock, and any plan outside the grammar above fail with
  `locks.ErrOrdering` before any filesystem access.
- No cache maintenance, entry, blob, state, or per-source refresh lock is
  held across network I/O or interactive prompts. Bounded lifecycle scans,
  deletions, and verification MAY hold their lock for the duration of the
  bounded scan/deletion (section 6 bounds).

`locks.ValidateOrder` unit tests and the C3 ordering tests MUST be updated to
cover the allowed exclusive-maintenance-plus-inner plan, shared/exclusive
maintenance with shared state lock, source-refresh-before-exclusive-cache,
and rejection of source-refresh inside cache maintenance.

### 1.3 Per-operation lock scopes

| Operation | Locks and order | Release and absent-lock behavior |
| --- | --- | --- |
| Online cache read/fresh hit lookup | Existing `.lock` shared if present (`AcquireExisting`, no create); optional entry inner lock only for an actual rewrite. | Read-only lookup never creates `.lock`, directories, or temp files. If `.lock` is absent, proceed with fd-bound atomic-read validation (concurrent work may yield a miss/corrupt result, never unvalidated data). Network I/O occurs with no lock held. |
| Online refresh commit / eviction (non-euid-0 writes) | Exclusive cache maintenance `.lock`; inner blob lock for blob finalize/quarantine/replace, then release; inner entry lock for entry rewrite if used, then release. | Never holds two inner locks at once; no network I/O inside. A permitted writer may lazily create missing cache root/known directories (`0700`, no symlink, via `EnsurePrivateDir`) before acquiring `.lock`; `AcquireInExistingRoot` creates `.lock` only inside an existing private root and never creates the root/parents. |
| Online hit touch | Shared cache maintenance `.lock`, then exclusive entry lock (`entry-<key>.lock`); release inner, then shared. | Deferred until overall command success (section 4.4). Touch is skipped on rollback, offline, fallback, euid-0/no-cache-write, or failed command. The rewrite temp is `tmp/pscku-tmp-<32hex>` and destination is renamed via dirfds. |
| Offline replay | Existing `.lock` shared (`AcquireExisting`, `O_RDONLY`) if present; no inner lock. | Never creates `.lock`, lock dir, dirs, temp, or quarantine. Absent `.lock` proceeds; concurrent prune/writer may produce `offline.metadata_unavailable`, but validated data is never served from an unvalidated path (fd-bound reads, section 4.4). |
| `cache status`, `cache verify` | Existing `.lock` shared (`AcquireExisting`, `O_RDONLY`) if present, held for the bounded read-only scan; no inner lock. | Never creates `.lock` or directories; absent `.lock` proceeds. No config/state paths or locks are inspected. |
| `cache prune --dry-run` / pre-confirm preview | Existing cache `.lock` shared only (`AcquireExisting`, no create) and existing state `locks/state.lock` shared only (`O_RDONLY`, no create). State snapshot, if needed, is taken and the state lock released before cache preview scanning. | If cache root is absent: return `exists:false` preview without state snapshot and without creating anything. Never creates cache `.lock` or state lock. If state lock is absent, proceed read-only (preview may become stale; real prune re-plans). |
| `cache prune` real execution | After confirmation: open existing private cache root (never create the cache root), acquire/create exclusive cache `.lock` via `AcquireInExistingRoot` (only lock creation allowed; absent `.lock` created `0600` inside existing root), then open existing state `locks/state.lock` `O_RDONLY` with shared flock only (never create it), snapshot read-only state refs, release state lock before any cache scanning/deletion, then re-plan and delete under exclusive cache lock. | If cache root is absent after consent/prompt: return `exists:false`/zero summary without creating anything. Absent state lock is safe under exclusive cache lock by the state-writer invariant below; proceed with the read-only state snapshot. Busy/cancel maps `environment.lock_busy` (`3`). |
| Repair `--cache-maintenance` | Exclusive cache `.lock` first, then the existing create-capable exclusive state `locks/state.lock` snapshot; release state lock before cache scanning/deletion. | Keeps existing create-capable state-lock behavior: it may create a missing `locks/` directory and `state.lock` with exact `0600` under an existing private state root. It must not coerce an existing unsafe lock; an existing non-exact/unsafe lock fails closed. |
| State writers adding cache-blob-referencing state | Shared cache maintenance `.lock`, then exclusive state lock (`ClassState(Exclusive)`). | Must not write cache blobs/entries; holds at most the state inner lock. This coordination is the invariant that makes an absent `state.lock` safe while prune holds exclusive cache `.lock`: no state writer that could add cache-blob references can run while exclusive cache maintenance is held. |
| Per-source refresh | `source-<id>.lock` (exclusive) acquired before any exclusive cache maintenance lock; never inside cache maintenance. | No network or prompt under any lock; release before network wait/refresh I/O. |
| Other state writers/readers | Existing state lock rules; new cache-related writers follow the row above. | No cache/state lock held across network/prompt. |

Locks never held across prompts also means the pre-confirm preview releases
its shared cache/state locks before printing the preview and reading stdin;
real execution acquires its exclusive locks only after `y`/`yes`.

### 1.4 `internal/locks` frozen additions

```go
package locks

const DefaultShortWait = 2 * time.Second // existing; reused for all bounded waits

var ErrAbsent = errors.New("locks: lock absent")

// NewRoots constructs a Manager from the already-resolved absolute v1 roots
// (<cache>/pscku/v1 and <state>/pscku/v1). It performs no filesystem I/O.
func NewRoots(cacheDir, stateDir string) (*Manager, error)

// AcquireExisting opens and locks an existing persistent lock file only.
// It creates no directories or lock files. If the lock path is absent it
// returns (nil, ErrAbsent). Shared mode opens O_RDONLY. Existing locks are
// validated against 1.1 and never chmod'ed.
func (m *Manager) AcquireExisting(path string, mode Mode, opts Options) (*Lock, error)

// AcquireInExistingRoot creates the lock file only when the configured root
// and every parent directory already exist as real private 0700 euid-owned
// directories with no symlink. It never creates the root or parent
// directories, never chmods an existing lock, and validates exact 0600
// regular single-link ownership/no-special-bits.
func (m *Manager) AcquireInExistingRoot(path string, mode Mode, opts Options) (*Lock, error)

func ValidateOrder(reqs []LockRequest) error // updated grammar in 1.2
```

- Bounded acquisition uses `locks.DefaultShortWait` (`2s`) via
  `Options{Wait: locks.DefaultShortWait}` or a shorter context deadline.
  Contention/timeout/cancel waiting maps `environment.lock_busy` (exit `3`).
- `ErrAbsent` is not an error for read-only callers that explicitly document
  absent-lock handling (offline, status, verify, dry-run, prune's state-lock
  snapshot); callers MUST distinguish `ErrAbsent` from unsafe/I/O failures.
- `NewRoots` validates absolute, non-root, NUL-free paths and returns a
  manager whose `CacheDir()`/`StateDir()` are the supplied roots. Existing
  `New`/`NewFromEnv` remain for compatibility.
- Existing `Acquire`/`AcquireContext`/`AcquireOrdered` remain available for
  create-capable repair paths where documented, but new read-only/prune call
  sites MUST use the APIs above. `AcquireOrdered` uses updated
  `ValidateOrder`.

## 2. Cache/storage/atomic APIs, legacy tolerance, and frozen APIs (R2)

### 2.1 Read-only view (`internal/cache`)

Add a no-mutation view that never creates or modifies any directory, file,
lock, temp file, quarantine entry, or state. It opens existing paths only via
dirfds rooted at `<cache>/pscku/v1` with `O_NOFOLLOW` at every component.

```go
package cache

type ReadOnlyView struct { /* unexported */ }

// OpenReadOnly opens an existing cache root read-only. It returns exists=false
// with nil error when the root is absent. Unsafe existing root/layout returns
// an error matching ErrUnsafePath. It never creates directories or locks.
func OpenReadOnly(cacheRoot string) (*ReadOnlyView, bool, error)
func (v *ReadOnlyView) Close() error

// BlobStat validates canonical blob metadata only (lstat/fstatat, no hashing,
// no open-content read). Exists is false when the canonical blob is absent.
// Valid is true only for a regular single-link file owned by euid with exact
// 0400 mode and no special bits; Size is its logical lstat size.
func (v *ReadOnlyView) BlobStat(digest string) (BlobStat, error)

// OpenBlobReadOnly opens the canonical blob read-only, validates the same
// fd (fstat: regular, single-link, owner euid, exact 0400, no special bits),
// reads all bytes up to maxBytes from that fd while hashing, and verifies the
// complete SHA-256 against digest and size <= maxBytes. The returned bytes
// are the verified bytes from the same fd; the path is never reopened.
func (v *ReadOnlyView) OpenBlobReadOnly(digest string, maxBytes int64) (*ReadOnlyBlob, error)

// VerifyBlobReadOnly performs the same fd-bound validation and full hash
// streaming from one fd without retaining the bytes. It never quarantines,
// locks, or writes.
func (v *ReadOnlyView) VerifyBlobReadOnly(digest string, maxBytes int64) (BlobInfo, error)

type BlobStat struct {
    Exists bool
    Valid  bool
    Size   int64
}

type ReadOnlyBlob struct { /* unexported */ }
func (b *ReadOnlyBlob) Info() BlobInfo
func (b *ReadOnlyBlob) Bytes() []byte
func (b *ReadOnlyBlob) Close() error
```

Validation and error semantics:

- Digest arguments must be 64 lowercase hex characters; malformed digests are
  `ErrInvalidDigest`. Canonical blob path is
  `blobs/sha256/<digest[0:2]>/<digest[2:64]>`.
- Leaf validation is on the opened fd for `OpenBlobReadOnly`/
  `VerifyBlobReadOnly` and on the directory-entry lstat for `BlobStat`. Leaf
  mismatch (non-regular, symlink, hardlink `nlink != 1`, wrong owner, mode not
  exactly `0400`, or special bits) is unsafe layout; reads return an error
  matching `ErrUnsafePath` (app maps `environment.permission`, exit `3`).
  `BlobStat` reports `Exists:true, Valid:false` for a present unsafe leaf and
  does not fail the whole scan.
- Content corruption with valid layout is an error matching `ErrCorrupt`
  (digest or size mismatch); oversized read is `ErrTooLarge`; absence is
  `ErrNotFound`. No path in the read path quarantines a blob or acquires a
  blob-entry lock.
- `Bytes()` returns a private copy/read-only byte slice of the complete
  verified content; snapshot decoding MUST consume those verified bytes (or
  the same fd) and MUST NOT reopen the blob path after validation.
- Known directory/open failures that are unsafe map `ErrUnsafePath`; I/O
  failures map `io.error`.

Entry reads use the same rule in `aurcache`/`cacheentry`: open
`entries/aur-rpc` directory via dirfd without following links, open
`<key>.json` with `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`, fstat the fd (regular,
`nlink==1`, owner euid, exact `0600`, no special bits), read at most 16384
bytes from that same fd, strict-decode `cacheentry.Entry` from those exact
bytes, verify the key/filename binding and bounds, then open/verify the
referenced blob from the same `ReadOnlyView` fd-bound path; verify blob size
equals `entry.size` and `len(entry_record)+len(blob) <= 8 MiB`; decode the
snapshot from the verified blob bytes. Never reopen the entry or blob path
after validation.

### 2.2 Mutation helpers (`internal/cache`)

Add helpers used under a caller-held exclusive cache maintenance lock. The
helpers do not acquire the global maintenance lock themselves; callers MUST
hold it (and at most one inner lock at a time as required) and enforce any
entry/blob/allowlist policy.

```go
func (c *Cache) EnsurePrivateDir(rel string) error
func (c *Cache) WriteFileAtomic(rel string, data []byte, mode os.FileMode) error
func (c *Cache) RemoveFile(rel string) error
```

- `rel` is a slash-separated path relative to the cache root restricted to
  canonical pscku paths; absolute paths, `..`, NUL/control bytes, and
  symlinks are rejected. The cache root itself is never created by these
  helpers on behalf of read-only/euid-0/prune-absent paths.
- `EnsurePrivateDir(rel)` creates missing intermediate directories with exact
  `0700` and validates every existing component as a real `0700` euid-owned
  directory with no symlink; creation uses `mkdirat` per component and fsyncs
  the parent directory. It never follows a symlink and never changes an
  existing mode/owner.
- `WriteFileAtomic(rel, data, mode)`:
  1. Requires destination parent to already exist as a validated private
     directory and `mode` to be exactly `0600` or `0400`.
  2. Creates a unique temp file **only** at
     `<cache>/pscku/v1/tmp/pscku-tmp-<32lowerhex>` using
     `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC` (16 random bytes rendered as 32
     lowercase hex from the injected random seam), mode `0600` at open.
  3. Writes all bytes (checking short writes/errors), `fchmod`s the new fd to
     the exact requested mode (defeating umask), `fsync`s the file, checks
     `close` errors.
  4. `renameat`s from the `tmp/` dirfd to the destination name via the
     destination parent dirfd; `fsync`s the destination directory; on any
     error unlinks the temp file when possible and returns the error. Never
     exposes partial bytes.
- `RemoveFile(rel)` unlinks a file/symlink/non-regular leaf via dirfd-relative
  `unlinkat` with no path-following (a symlink itself is removed, never its
  target), rejects directories, fsyncs the parent directory, and returns an
  `os.ErrNotExist`-matching error when absent. Allowlists remain the caller's
  responsibility.
- **Temp naming is universal:** every entry record, blob, and touch rewrite
  temp file is `tmp/pscku-tmp-<32hex>` and is renamed into `entries/...` or
  `blobs/...` via dirfds. No temp file is ever created under `entries/`,
  `entries/aur-rpc/`, `blobs/`, or blob shard directories. Prune/repair
  therefore recognize every pscku temp file in `tmp/`.

### 2.3 Injectable file-operation seam

Export `FSOps` and route all new atomic/remove/read mutation operations
through it so fault injection and call-order assertions are deterministic.

```go
type FSCall struct {
    Op    string // "openat","write","fchmod","fsync","fsyncdir","close",
                 // "renameat","unlinkat","random"
    Dir   string // bounded relative dir label, no host absolute path
    Path  string // bounded relative path/name
    Flags int
    Mode  uint32
    Size  int64
    Err   error
}

type FSOps struct {
    OpenAt   func(dirfd int, name string, flags int, mode uint32) (int, error)
    Write    func(fd int, p []byte) (int, error)
    Fchmod   func(fd int, mode uint32) error
    Fsync    func(fd int) error
    FsyncDir func(dirfd int) error
    Close    func(fd int) error
    RenameAt func(oldDirfd int, oldName string, newDirfd int, newName string) error
    UnlinkAt func(dirfd int, name string, flags int) error
    Random   func(p []byte) (int, error)
    Trace    func(FSCall) // optional call-order recorder
}

func DefaultFSOps() FSOps
```

- Zero-valued function fields default to the real syscall/os implementation.
- `Config` gains an `FSOps *FSOps` injection field (nil uses
  `DefaultFSOps()`). `cachemanage.Limits` carries `FSOps *cache.FSOps` for
  prune/read fault injection; existing `Usage`/`Cleanup` behavior is
  preserved.
- Faults in any of temp create, write, fchmod, file fsync, close, rename,
  directory fsync, remove, or random MUST fail closed with no partially
  visible entry/blob; temp cleanup is attempted; `Trace` order proves blob
  durability precedes entry rename/dir fsync and entry temp is never placed
  under `entries/`.

### 2.4 Repair legacy tolerance versus new strict enforcement

Repair (`repair --cache-maintenance`) retains its v0.2 legacy tolerance so
existing caches/tests remain valid:

- blobs with mode `0600` (and existing valid v0.2 layouts) are accepted by
  repair's legacy checks rather than requiring exact `0400`;
- legacy top-level entry timestamps accept `time.RFC3339Nano`, including a
  numeric UTC offset, normalized to UTC;
- legacy top-level entry keys retain v0.2 token validation without requiring
  the key to equal a 64-hex filename binding.

The new strict readers/validators (`cache verify`, `cache prune`, `cache
status`, offline replay, and online cache reads) enforce exact modes (`0700`
dirs, `0600` entry files, `0400` canonical blobs), single-link, owner euid, no
special bits, and no symlink. New `entries/aur-rpc/<key>.json` records
additionally enforce full strict v0.3 schema/key-filename/path binding/UTC
second timestamps/record+schema bounds and exact snapshot schema/bounds.
Recognized legacy top-level `entries/<name>.json` records remain readable by
repair, verify, and prune under the legacy v0.2 shape already documented in
`cache-offline-v0.3.md` section 3.2: legacy key tokens without a 64-hex
filename binding and legacy `RFC3339Nano`/numeric-offset timestamps are
legacy-only and never accepted for new records. Repair's v0.2 tolerance for
`0600` blobs is likewise repair-only: new verify/offline/status/prune enforce
exact `0400` canonical blobs, so a legacy 0600 blob is an unsafe static-layout
blob reported by verify and preserved by prune, never served or counted valid.
Repair does not parse snapshot schema/bounds (`cache verify`/`cache prune` do).
Repair strict new `entries/aur-rpc/<64hex>.json` handling also enforces exact
single-link euid-owned `0600` metadata with no special bits and 16 KiB/8 MiB
bounds; repair lock acquisition fails closed on non-exact, hardlinked, or
special-bit existing locks and only chmods newly created lock fds.

Unsupported or unsafe static-layout blobs (non-canonical blob paths/names, or
canonical paths with unsafe type/mode/owner/link/special bits) are preserved
by `cache prune`; `cache verify` reports them as findings. Prune only removes
canonical `0400` private regular single-link euid-owned blobs that are
unreferenced and not state-protected (section 6.4).

### 2.5 Read-only state-reference extraction (`internal/cacherefs`)

Extract durable-state reference scanning into a new self-contained package
that never imports `internal/repair` and never writes/creates state, state
directories, or state locks. `SnapshotUnderExistingStateLock` also never
creates the state lock.

```go
package cacherefs

type Refs struct {
    Digests       map[string]bool
    Workspaces    map[string]bool
    PendingOpIDs  map[string]bool
    ResolvedOpIDs map[string]bool
}

type Limits struct {
    MaxScanEntries int
    MaxScanDepth   int
    MaxReadBytes   int64
    MaxRecordBytes int64
}

type Error struct {
    Code      string // canonical pscku code, e.g. "environment.permission",
                     // "state.corrupt", "environment.lock_busy", "io.error"
    Operation string // bounded, optional
    Reason    string // bounded reason token
    Err       error
}
func (e *Error) Error() string
func (e *Error) Unwrap() error

// SnapshotReadOnly performs a bounded read-only scan of stateRoot
// (<state>/pscku/v1) without acquiring or creating any lock. The caller holds
// the applicable lock (e.g. repair holds its create-capable exclusive state
// lock).
func SnapshotReadOnly(ctx context.Context, stateRoot string, now time.Time, limits Limits) (Refs, error)

// SnapshotUnderExistingStateLock opens existing <stateRoot>/locks/state.lock
// O_RDONLY with shared flock only (never creates it or its directories),
// scans state read-only, and releases the state lock before returning Refs
// (so no state lock is held across cache scanning/deletion). If the state
// lock is absent it proceeds read-only. Acquire bounds use
// locks.DefaultShortWait; unsafe lock -> environment.permission; busy/cancel
// -> environment.lock_busy.
func SnapshotUnderExistingStateLock(ctx context.Context, stateRoot string, now time.Time, limits Limits) (Refs, error)
```

Semantics:

- Self-contained read-only scanner mirrors existing repair validation:
  bounded state/operations/pins/leases/source-state inspection, accepted
  `pscku.source.state.v1` `manifest_blob`/`signature_blob` references,
  unresolved operation artifacts/workspaces, active/expired pin/lease rules
  under the existing repair `pscku.pin.v1`/`pscku.lease.v1` schema, optional
  legacy source-lock validation, and fail-closed behavior for corrupt or
  unsafe state/source state.
- Pin/lease validation follows the existing repair schema exactly. Records
  shaped like `opsjournal` pins (for example `schema_version`/`pin_id`/
  `artifact_digest`/`lease_until`) are out of scope and are not supported or
  interpreted as cache-maintenance pin protections.
- Limits zero values use repair-compatible defaults (bounds never weaken
  fixed lifecycle limits); exceeding scan/read limits fails closed with
  `state.corrupt`/`environment.permission` as applicable and no cache
  changes.
- Repair MAY delegate its snapshot refs to `cacherefs` while preserving its
  existing unexported symbols and tests; no existing unexported repair
  symbol is required to be removed. Repair retains its create-capable state
  lock behavior; `cacherefs` never creates locks.

### 2.6 Frozen exported API/signature table

The following signatures are frozen for v0.3. Implementations may add
unexported helpers but MUST NOT rename, remove, or change parameter/result
shapes of these exported items. Existing v0.2 exported APIs not listed remain
unchanged.

#### `internal/cacheentry`

```go
package cacheentry

const (
    SchemaEntryV1         = "pscku.cache.entry.v1"
    KindAURRPC            = "aur-rpc"
    MaxEntryBytes         int64 = 8388608
    MaxEntryRecordBytes   int64 = 16384
    MetadataClassCapBytes int64 = 268435456
)

var ErrInvalid = errors.New("cacheentry: invalid entry")

type Entry struct {
    Schema     string
    Kind       string
    Key        string
    Digest     string
    Size       int64
    CreatedAt  time.Time
    FetchedAt  time.Time
    LastUsedAt time.Time
}

type LegacyEntry struct {
    Schema    string
    Key       string
    Digest    string
    Size      int64
    CreatedAt *time.Time
}

func ParseNewEntry(data []byte, kind, key string) (Entry, error)
func ParseLegacyEntry(data []byte) (LegacyEntry, error)
func ValidateNewEntry(e Entry, kind, key string) error
func EncodeEntry(e Entry) ([]byte, error)
func EntryRelPath(kind, key string) (string, error)
```

- `ParseNewEntry`/`ValidateNewEntry` enforce exact v0.3 fields
  (`schema, kind, key, digest, size, created_at, fetched_at, last_used_at`),
  key/kind/path binding, `1 <= size <= 8388608`, record length
  `<= 16384`, `len(record)+size <= 8388608`, strict UTC
  `YYYY-MM-DDTHH:MM:SSZ` real calendar timestamps with
  `created_at <= fetched_at <= last_used_at`, no unknown/duplicate keys,
  `null`, trailing data, BOM, or invalid UTF-8. `EncodeEntry` emits canonical
  compact JSON in documented key order with one trailing `\n`.
- `ParseLegacyEntry` is strict JSON shape validation for the legacy top-level
  fields (`schema`, `key`, `digest`, `size`, optional `created_at`), using the
  repair legacy timestamp tolerance described in 2.4; new code never creates
  legacy entries. `EntryRelPath` accepts only `KindAURRPC` and a 64-lowerhex
  key and returns `entries/aur-rpc/<key>.json`.

#### `internal/aurcache`

```go
package aurcache

const (
    SnapshotSchemaV1       = "pscku.aur.snapshot.v1"
    KeyDomainV1            = "pscku.cache-key.aur-rpc.v1"
    AURRPCOnlineTTL        = 300 * time.Second
    LastUsedTouchInterval  = 60 * time.Second
    MaxSearchSnapshotItems = 500
    MaxInfoSnapshotItems   = 4096
    MaxPackageNameBytes    = 255
    MaxVersionBytes        = 255
    MaxDescriptionBytes    = 4096
)

type Op string
const (
    OpSearch Op = "search"
    OpInfo   Op = "info"
)

type SnapshotItem struct {
    Name        string
    PackageBase string
    Version     string
    Description *string
}

type Snapshot struct {
    Schema    string
    Operation Op
    Items     []SnapshotItem
}

func SearchKey(term string) (string, error)
func InfoBatchKey(batch []string) (string, error)
func NormalizeSearch(rows []aur.Package) (Snapshot, error)
func NormalizeInfo(rows []aur.Package) (Snapshot, error)
func EncodeSnapshot(s Snapshot) ([]byte, error)
func DecodeSnapshotExpected(data []byte, op Op) (Snapshot, error)
func DecodeSnapshotAny(data []byte) (Snapshot, error)

type Loaded struct {
    Entry    cacheentry.Entry
    Snapshot Snapshot
}

type Error struct {
    Code          string // canonical pscku error code
    Operation     string // "aur.search" | "aur.info"
    Limit         string // "entry_record" | "entry" | "class" | "scan" | ""
    CapBytes      int64
    RequiredBytes int64
    Reason        string // bounded reason token only
    Err           error
}
func (e *Error) Error() string
func (e *Error) Unwrap() error
func (e *Error) ExitCode() int

var (
    ErrMiss         = errors.New("aurcache: cache miss")
    ErrCorrupt      = errors.New("aurcache: corrupt cached content")
    ErrUnsafeLayout = errors.New("aurcache: unsafe cache layout")
    ErrLimit        = errors.New("aurcache: limit exceeded")
)

type Store struct { /* unexported */ }
func NewStore(cacheRoot string, lk *locks.Manager, now func() time.Time, fsOps *cache.FSOps) (*Store, error)
func (s *Store) Load(ctx context.Context, op Op, key string) (Loaded, error)
func (s *Store) Commit(ctx context.Context, op Op, key string, snap Snapshot, now time.Time) (cacheentry.Entry, error)
func (s *Store) Touch(ctx context.Context, op Op, key string, now time.Time) error

type Client interface {
    Search(ctx context.Context, query string) ([]aur.Package, error)
    Info(ctx context.Context, names ...string) ([]aur.Package, error)
}

type ServiceOptions struct {
    Offline     bool
    CacheWrites bool // false = euid-0/no-cache-write mode: Load only,
                     // never Commit/Touch/dirs/locks/temp
}

type Service struct { /* unexported */ }
func NewService(store *Store, client Client, now func() time.Time, opts ServiceOptions) *Service
func (s *Service) Search(ctx context.Context, terms []string) (aurmeta.SearchResult, error)
func (s *Service) Info(ctx context.Context, targets []string) (aurmeta.InfoResult, error)
```

- `Store.Load` is the single exported load method (there is no separate
  `Lookup`). It returns `ErrMiss` for absent entry/blob, `ErrCorrupt` for
  valid-layout content corruption (decode/schema/size/digest/snapshot
  bounds), and `ErrUnsafeLayout`/mapped `environment.permission` error for
  unsafe layout. It never writes, quarantines, creates locks, or touches
  `last_used_at`.
- `Store.Commit` validates and publishes under the exclusive maintenance
  lock per sections 4 and 6; cap failures return `*Error{Code:"cache.limit"}`
  with exact details; it never creates temp files under `entries/`.
- `Store.Touch` performs the deferred online hit rewrite (shared maintenance
  + exclusive entry lock) preserving every field except `last_used_at=now`;
  invalid/absent entry after the hit returns nil without write unless I/O,
  lock, or unsafe-layout failure occurs (which returns a mapped error).
- `NormalizeSearch`/`NormalizeInfo` normalize `aur.Package` rows to the
  snapshot schema, deduplicate exact rows, sort canonically, and enforce
  1..500 (search) / 1..4096 (info) non-empty item bounds and string
  grammars; they never retain upstream extra fields. `DecodeSnapshotExpected`
  enforces the expected operation; `DecodeSnapshotAny` validates schema/
  operation/canonical ordering/bounds for lifecycle validation without an
  expected operation.
- `NewStore`/`NewService` perform no filesystem writes, directory/lock/temp
  creation. `CacheWrites:false` skips Commit/Touch entirely (euid-0 online
  and offline) while still allowing read-only `Load`.

#### `internal/cache`

```go
package cache

// Existing v0.2 API (Open, Config, Cache, Put/PutExpect, Open, Verify,
// Quarantine, Remove, Usage, Cleanup, BlobInfo, Blob, sentinels) is retained.
// Config gains: FSOps *FSOps

type ReadOnlyView struct { /* unexported */ }
func OpenReadOnly(cacheRoot string) (*ReadOnlyView, bool, error)
func (v *ReadOnlyView) Close() error
func (v *ReadOnlyView) BlobStat(digest string) (BlobStat, error)
func (v *ReadOnlyView) OpenBlobReadOnly(digest string, maxBytes int64) (*ReadOnlyBlob, error)
func (v *ReadOnlyView) VerifyBlobReadOnly(digest string, maxBytes int64) (BlobInfo, error)

type BlobStat struct {
    Exists bool
    Valid  bool
    Size   int64
}
type ReadOnlyBlob struct { /* unexported */ }
func (b *ReadOnlyBlob) Info() BlobInfo
func (b *ReadOnlyBlob) Bytes() []byte
func (b *ReadOnlyBlob) Close() error

func (c *Cache) EnsurePrivateDir(rel string) error
func (c *Cache) WriteFileAtomic(rel string, data []byte, mode os.FileMode) error
func (c *Cache) RemoveFile(rel string) error

type FSCall struct {
    Op    string
    Dir   string
    Path  string
    Flags int
    Mode  uint32
    Size  int64
    Err   error
}
type FSOps struct {
    OpenAt   func(dirfd int, name string, flags int, mode uint32) (int, error)
    Write    func(fd int, p []byte) (int, error)
    Fchmod   func(fd int, mode uint32) error
    Fsync    func(fd int) error
    FsyncDir func(dirfd int) error
    Close    func(fd int) error
    RenameAt func(oldDirfd int, oldName string, newDirfd int, newName string) error
    UnlinkAt func(dirfd int, name string, flags int) error
    Random   func(p []byte) (int, error)
    Trace    func(FSCall)
}
func DefaultFSOps() FSOps
```

#### `internal/locks`

```go
package locks

const DefaultShortWait = 2 * time.Second
var ErrAbsent = errors.New("locks: lock absent")

func NewRoots(cacheDir, stateDir string) (*Manager, error)
func (m *Manager) AcquireExisting(path string, mode Mode, opts Options) (*Lock, error)
func (m *Manager) AcquireInExistingRoot(path string, mode Mode, opts Options) (*Lock, error)
func ValidateOrder(reqs []LockRequest) error // updated 1.2 grammar
```

#### `internal/cacherefs`

```go
package cacherefs

type Refs struct {
    Digests       map[string]bool
    Workspaces    map[string]bool
    PendingOpIDs  map[string]bool
    ResolvedOpIDs map[string]bool
}
type Limits struct {
    MaxScanEntries int
    MaxScanDepth   int
    MaxReadBytes   int64
    MaxRecordBytes int64
}
type Error struct {
    Code      string
    Operation string
    Reason    string
    Err       error
}
func (e *Error) Error() string
func (e *Error) Unwrap() error
func SnapshotReadOnly(ctx context.Context, stateRoot string, now time.Time, limits Limits) (Refs, error)
func SnapshotUnderExistingStateLock(ctx context.Context, stateRoot string, now time.Time, limits Limits) (Refs, error)
```

#### `internal/cachemanage`

```go
package cachemanage

const (
    LifecycleMaxScanEntries = 10000
    LifecycleMaxScanDepth   = 16
    LifecycleMaxReadBytes   int64 = 1073741824 // 1 GiB
    MaxVerifyFindings       = 256
)

type Limits struct {
    MaxScanEntries int
    MaxScanDepth   int
    MaxReadBytes   int64
    MaxFindings    int
    FSOps          *cache.FSOps
}

type StatusReport struct {
    Exists         bool
    Truncated      bool
    ScannedEntries int
    ScanLimit      int
    Classes        StatusClasses
    Areas          StatusAreas
    TotalFiles     int64
    TotalBytes     int64
}
type StatusClasses struct { AURRPC ClassStatus `json:"aur_rpc"` }
type ClassStatus struct {
    Entries             int
    EntryBytes          int64
    ValidEntries        int
    InvalidEntries      int
    ReferencedBlobs     int
    ReferencedBlobBytes int64
    MissingBlobs        int
    TotalBytes          int64
    CapBytes            int64
    MaxEntryBytes       int64
    OverCap             bool
}
type AreaCount struct { Files int64; Bytes int64 }
type StatusAreas struct {
    Blobs, Entries, Tmp, Quarantine, Locks, Other AreaCount
}

type VerifyReport struct {
    Exists         bool
    Verified       bool
    CheckedEntries int
    CheckedBlobs   int
    CheckedBytes   int64
    ScannedEntries int
}

type Finding struct {
    Code    string
    Path    string
    Message string
    Digest  string `json:",omitempty"`
}

type PruneSummary struct {
    TempFiles            int64
    TempBytes            int64
    QuarantineEntries    int64
    QuarantineBytes      int64
    CorruptEntries       int64
    CorruptEntryBytes    int64
    OrphanBlobs          int64
    OrphanBlobBytes      int64
    EvictedAUREntries    int64
    EvictedAUREntryBytes int64
    EvictedAURBlobBytes  int64
    ProtectedBlobs       int64
    RemainingAUREntries  int64
    RemainingAURBytes    int64
    RemainingAUROverCap  bool
}

type PruneReport struct {
    DryRun  bool
    Exists  bool
    Summary PruneSummary
}

// Exported handle carrying the preview result; plan items and their fields
// are unexported and cannot be constructed/modified outside cachemanage.
type PrunePreview struct {
    Exists  bool
    Summary PruneSummary
    plan    []prunePlanItem // unexported: relPath, kind, size, digest
}

type Error struct {
    Code              string
    Operation         string
    IncompleteScan    bool
    ScannedEntries    int
    ScanLimit         int
    ReadLimit         int64
    CheckedEntries    int
    CheckedBlobs      int
    CheckedBytes      int64
    Findings          []Finding
    FindingsTruncated bool
    Reason            string
    Err               error
}
func (e *Error) Error() string
func (e *Error) Unwrap() error

func Status(ctx context.Context, cacheRoot string, limits Limits) (StatusReport, error)
func Verify(ctx context.Context, cacheRoot string, limits Limits) (VerifyReport, error)
func PreviewPrune(ctx context.Context, cacheRoot, stateRoot string, now time.Time, limits Limits) (*PrunePreview, error)
func Prune(ctx context.Context, cacheRoot, stateRoot string, now time.Time, limits Limits, confirmed *PrunePreview) (PruneReport, error)
```

`cacheRoot` is `<cache>/pscku/v1`; `stateRoot` is `<state>/pscku/v1`. `Error`
renders the exact JSON details shapes required in sections 6 and 7; no
unexported preview plan field is exported or JSON-serialized. `PreviewPrune`
works for both dry-run (caller uses the returned preview summary with
`dry_run:true` and never calls `Prune`) and real-prune confirmation.

#### `internal/aur` and `internal/aurmeta`

```go
package aur

type TransportError struct {
    Op      string // "search" | "info" | bounded RPC operation token
    Phase   string // bounded: "dns","connect","reset","unreachable",
                   // "timeout","eof","body_read"
    Timeout bool
    Err     error  // classified cause for errors.Is only; never serialized
}
func (e *TransportError) Error() string // fixed sanitized text only
func (e *TransportError) Unwrap() error
func IsTransportOnly(err error) bool
```

```go
package aurmeta

// Canonical batches for cache keys: validates targets, dedups exact strings,
// sorts ascending bytewise, partitions with <=100 names and <=4000 encoded
// query bytes using the fixed 13-byte "/rpc/v5/info?" prefix and arg[]
// encoding; a single valid name always makes progress. Error before key/I/O
// for invalid targets. Existing Service batching/order tests stay unchanged.
func CanonicalInfoBatches(targets []string) ([][]string, error)
```

Existing `aurmeta.Service` order/batching behavior and tests are preserved;
`aurcache` uses `CanonicalInfoBatches` for cache batch keys while
`aur.Client.Info` may sub-split wire requests (section 5.2).

## 3. euid-0, root admission, config skipping, and CLI gates (R3)

### 3.1 euid-0 behavior

| Invocation under euid 0 | Required behavior |
| --- | --- |
| Online AUR metadata (`aur search`, `aur info`, global `search`/`info` with AUR class online, `--source aur` online) | Runs in **no-cache-write mode**: after root read-only admission (3.2), a read-only cache lookup (`OpenReadOnly`/`AcquireExisting` shared only) MAY reuse a valid fresh cache entry; a miss/expired/rollback may perform live network fetch and return fresh data, but MUST NOT create any cache/state/lock directory, lock file, temp file, entry, blob, touch, or commit. It creates no `.lock`; an existing `.lock` is only opened shared `O_RDONLY`. Transport-only fallback to a valid stale cache entry is allowed read-only. Cache commit/touch errors cannot occur because writes are skipped. Content corrupt = miss/refetch; unsafe layout = `environment.permission` (exit 3). |
| Offline AUR replay under euid 0 | Remains read-only exactly like non-root offline: zero network calls, zero writes, existing `.lock` shared `O_RDONLY` only if present, no lock/dir creation. |
| `cache status`, `cache verify` | Permitted only after existing root read-only admission (3.2); if admitted, read-only/zero-write scan; if denied, `policy.root_execution_denied` (exit 5) before content reads. No config/state paths checked. |
| `cache prune` (real or `--dry-run`) | `policy.root_execution_denied` (exit 5) before any config/path/cache/state read, preview scan, lock, prompt, or stdin read. |

### 3.2 Root admission path set

Root admission uses existing lstat ancestor semantics (root-owned, not
group/world-writable, no symlink; missing descendants admitted only under
admitted ancestors) and never creates paths. Tests use the injectable `Euid`
seam, not real root.

- `cache status`/`cache verify` euid-0 admission checks existing components of
  the paths they access: cache base (`XDG_CACHE_HOME`/default base), cache
  root (`<cache>/pscku`), v1 cache root (`<cache>/pscku/v1`), `blobs`,
  `entries`, `entries/aur-rpc`, `tmp`, `quarantine`, `locks`, `.lock`,
  `workspaces`, `git`, and existing lock paths under `locks/` (`entry-*`,
  `blob-*`, and any other existing lock file they would open). It does NOT
  inspect config paths, state paths, or state locks.
- AUR-class read admissions (euid 0) check those same existing cache paths
  (including `entries/aur-rpc` and lock paths actually accessed), plus config
  paths when config is loaded (not `--no-config`). They never check or inspect
  state paths for online/offline AUR metadata reads. Denial is
  `policy.root_execution_denied` (exit 5) before config/cache/network I/O.
- `cache prune` euid-0 denial occurs before all of the above (including
  `--dry-run` and operands/usage precedence for root as existing).
- Other mutating commands retain their existing root refusal/order.

The legacy `paths.ErrCacheUnavailable` returned when cache paths cannot be
resolved maps to canonical `environment.state_unavailable` (exit 3) before
any cache/state read or creation; absent-but-resolvable cache remains
`exists:false` for read-only/prune outcomes.

### 3.3 Config/profile/offline-env skipping

- `cache.*` commands (`cache.status`, `cache.verify`, `cache.prune`) NEVER
  load configuration, profiles, or offline environment behavior and NEVER
  inspect config or state paths for `status`/`verify` (prune inspects only
  state reference paths through a bounded read-only snapshot and may
  shared-open an existing state lock read-only, releasing it before cache
  scanning, as specified). All cache commands never modify state.
  `PSCKU_CONFIG`, `PSCKU_PROFILE`, `PSCKU_OFFLINE`, user/system config files,
  profiles, and source registry files are irrelevant and MUST NOT be read;
  malformed or missing values MUST NOT cause errors.
- `internal/app` MUST skip config/profile load and effective-offline
  resolution for the `cache.*` command family before any path/config access.
  `--config`, `--no-config`, `--profile`, and `--offline` on cache
  subcommands are rejected `usage.unsupported_flag` (exit 2) by the CLI
  applicability layer without config reads.
- AUR metadata commands (`aur search/info`, global auto/`--source aur`) still
  load config/profile/offline normally unless `--no-config`, and map config
  errors as existing. `cache.*` never map `config.*`.

### 3.4 CLI/help/version, TTY gates, and policy exemption

- Root help MAY include the `cache` group summary naming
  `status`/`verify`/`prune` (for example `Inspect, verify, or prune the pscku
  cache`); no generic root-help template change is required. The `cache`
  group is listed at root with its three subcommands discoverable through
  group/command help.
- Group help MAY retain the existing generic
  `pscku cache <status|verify|prune> [options] [--] [operands...]` template
  (including `[operands...]`); operands are rejected at execution. It must
  not advertise unavailable operational flags (`--offline`, `--config`,
  `--no-config`, `--profile`, `--root`, `--source`, `--yes`, `--plan-digest`,
  `--dry-run` at group level).
- `pscku cache` with no help/version request emits `usage.missing_argument`
  (exit 2) with envelope and details `command:"cache"`, matching the existing
  `source` group behavior. `pscku cache bogus` is `usage.unknown_command`
  (exit 2). A top-level dotted token `pscku cache.status` (without `help`) is
  an unknown top-level command (`usage.unknown_command`, exit 2); dotted
  `cache.status`/`cache.verify`/`cache.prune` are valid `help` topics only.
- Help/version precedence: once a command path is valid, `-h`/`--help` prints
  help and exits `0` without loading config/accessing cache/validating other
  flags or unknown options (`pscku cache prune --help --bogus` is help exit
  `0`). `--version` prints version and exits `0` only when no earlier syntax/
  unknown-command/unknown-flag error exists; `--version --bogus` keeps the
  existing unknown-flag error (`usage.unknown_flag`, exit 2). The `version` and
  `help` commands likewise still reject unknown options/earlier syntax errors
  (only `-h`/`--help` ignores unknown flags after a valid path). Unknown
  command/group path fails before help.
- `cache.*` is exempt from the `--kind pacman-repo` pre-config policy: if
  presented to any `cache` subcommand, `--kind pacman-repo` (and any other
  known inapplicable option) returns `usage.unsupported_flag` (exit 2) from
  applicability, not a policy error. Other commands retain existing policy
  behavior.
- Real `cache prune` TTY gate: stdin and stderr MUST both be interactive
  TTYs, `--no-input` MUST be absent, and prompt environment MUST be
  available. Failure before any cache/state content scan, preview output,
  prompt, or stdin read is `consent.required` (exit 5) with details
  `{"operation":"cache.prune","reason":"<bounded token>"}` where reason is
  from the closed set `stdin_not_tty`, `stderr_not_tty`, `no_input`,
  `prompt_unavailable` (the first failing condition in documented order).
  `--json` does not imply `--no-input` or consent; preview/prompt still use
  stderr and stdout receives one JSON envelope.
- Decline/EOF/empty/invalid/overlong/cancelled input and context cancellation
  map `cancelled` (exit 5) with details
  `{"operation":"cache.prune","reason":"<bounded token>"}` from
  `declined`, `empty_input`, `eof`, `invalid_input`, `overlong_input`,
  `context_cancelled`, or `plan_changed` (section 6.5). Details never include
  cache/state content, terms, or targets.
- Validation order for cache subcommands remains: pure argv/help/version/
  conflicts/applicability (exit 2) -> euid gate -> cache prune root denial
  -> operand rejection (`usage.invalid_argument`, exit 2; euid-0 prune root
  denial precedes operands) -> real-prune TTY/`--no-input` gate
  (`consent.required`) -> path resolution (`environment.state_unavailable`) /
  read-only preview scan -> prompt -> exclusive prune execution. No config/
  profile/offline env selection occurs for any cache command.

## 4. Freshness, transport classification, errors, privacy, and offline reads (R4)

### 4.1 Typed sanitized transport errors

`internal/aur` adds `TransportError` and `IsTransportOnly`. Classification is
closed:

| Failure | `IsTransportOnly` | Result |
| --- | --- | --- |
| DNS resolution failure, connection refused/reset/unreachable, network timeout, EOF/reset/read failure while reading the response body of a **2xx** response before any JSON decode/parse | `true` | Eligible for stale fallback if valid stale entry exists; otherwise `upstream.failed` (exit 1). |
| Client timeout with `ctx.Err() == nil` | `true` (transport timeout) | Same as transport-only. |
| Context cancellation or caller deadline (`ctx.Err() != nil`, `context.Canceled`, `context.DeadlineExceeded` observed by caller) | `false` | Maps `cancelled` (exit 5), never fallback. Distinguish from client-internal timeout where `ctx.Err()` is nil (transport-only). |
| Non-2xx HTTP status (including when reading its body also fails) | `false` — non-2xx status overrides any body-read failure | Existing HTTP/RPC/API mapping; never transport/fallback. |
| HTTP 2xx with malformed JSON/envelope, RPC/API `type:"error"`, unsupported RPC version/type, API error message | `false` | Existing mapped error; never fallback. |
| TLS certificate/hostname/x509 verification, TLS protocol/signature failure, redirect/redirect-policy failure, unsupported URL scheme | `false` | Existing upstream/transport-security mapping; never fallback. |
| Parse/schema/normalization failure, response/schema/item/string bound limit, result limit | `false` | Section 4.3 mapping; never fallback. |
| Local validation, caller cancellation, internal validation error | `false` | Usage/cancelled; never fallback. |

- `TransportError.Error()` returns fixed bounded text derived only from
  `Op`/`Phase`/`Timeout`; it MUST NOT interpolate raw `Err.Error()`, URL,
  query, terms, targets, or headers. `Err` is retained only for
  `errors.Is`/`errors.As`. `IsTransportOnly` recognizes only classified
  transport-only `*TransportError` (including through wrapping); it never
  infers transport from arbitrary error strings. A non-2xx status wrapper is
  never transport.
- `mapClientError` (and any app/client error mapping) sanitizes: messages and
  details contain no raw transport error text, return URL, query string,
  terms, targets, headers, or response bodies. Only mapped canonical code,
  fixed bounded message/hint, and bounded non-content details are emitted.

### 4.2 Stale fallback

Only a transport-only failure with an existing valid expired/clock-rollback
entry for the same key falls back. Fresh valid entries are reused before any
network call. The fallback returns the cached snapshot with
`offline:false, stale:true`, the old `fetched_at`, age computed or `null` on
rollback, and performs no entry rewrite and no touch. Transport-only failure
without a valid stale entry maps `upstream.failed` (exit 1). Any non-transport
failure MUST NOT inspect or return a stale entry and fails the whole command.
Content corruption with valid layout is not a valid stale entry (online:
miss/refetch; offline: `offline.metadata_unavailable`); unsafe layout maps
`environment.permission` (3) and never fallback.

### 4.3 Oversize/bound mapping

| Condition | Code (exit) | Details |
| --- | --- | --- |
| Upstream response body/schema/item/string bounds during fetch (except search >500) | `upstream.failed` (1) | Existing bounded mapping; no terms/targets/raw text. |
| Search upstream result count >500 | `usage.invalid_argument` (2) (existing v0.2 behavior preserved) | Existing bounded mapping. |
| Store per-entry record bytes >16 KiB (`16384`) | `cache.limit` (1) | `{"operation":"aur.search"|"aur.info","limit":"entry_record","cap_bytes":16384,"required_bytes":<actual record bytes>}` |
| Store combined entry record + snapshot blob >8 MiB (`8388608`) | `cache.limit` (1) | `{"operation":"aur.search"|"aur.info","limit":"entry","cap_bytes":8388608,"required_bytes":<combined bytes>}` |
| Class cap unsatisfiable after LRU eviction >256 MiB (`268435456`) | `cache.limit` (1) | `{"operation":"aur.search"|"aur.info","limit":"class","cap_bytes":268435456,"required_bytes":<projected class bytes>}` |
| Online accounting scan exceeds 10000 entries | `cache.limit` (1) | `{"operation":"aur.search"|"aur.info","limit":"scan","cap_bytes":10000,"required_bytes":<observed entry count>}` |

`cache.limit` details contain exactly those four keys (`operation`, `limit`,
`cap_bytes`, `required_bytes`), all integers except strings, and no
content/terms/targets. A failed cap may leave an already-published valid
orphan blob on disk, but MUST NOT publish a new entry. Failed bound checks
never fall back to stale, never return partial results, and never claim
success.

### 4.4 Failure/commit/touch semantics in online, auto, and offline modes

- Online commit/touch or unsafe-root/layout errors in explicit AUR metadata
  commands fail the whole command (mapped `cache.limit`/`io.error`/
  `environment.permission`/`environment.lock_busy` as applicable). In global
  `search`/`info` auto mode, online AUR commit/touch or unsafe-root/layout
  errors also fail the whole command (not a warning and not silent skip).
- Auto offline `search`: missing or content-corrupt AUR cache skips the AUR
  class with warning `source.unavailable` and succeeds with remaining sources;
  valid cached AUR entries contribute items/freshness.
- Auto offline `info`: preserves existing unresolved-target
  `offline.metadata_unavailable` details (`operation:"info"`,
  `offline:true`) and warnings; valid cached entries contribute; unsafe
  layout remains `environment.permission` (3).
- Touch eligibility on a fresh online cache hit: only when
  `now - last_used_at >= 60s` and `now >= fetched_at` and cache writes are
  allowed. The touch is **deferred until the overall command succeeds**
  (all keys/batches resolved/committed with no error). If an attempted touch
  fails, the command fails with the mapped error (`environment.lock_busy` 3,
  `io.error` 1, or `environment.permission` 3); it is never silently ignored.
  Touch is skipped on rollback, offline replay, transport fallback, command
  failure, and euid-0/no-cache-write mode.
- Offline mode: zero client calls (an inert client struct/pointer may be
  constructed; no Search/Info method, network, DNS, socket, or request is
  performed), zero filesystem writes of any kind, existing `.lock` opened
  shared `O_RDONLY` only if present (never created). If `.lock` is absent, a
  concurrent prune/writer may cause a miss/corrupt result, but no unvalidated
  data may be served.
- fd-bound offline reads: every entry/blob read opens via dirfd with
  `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`, fstats/hash/size-validates and decodes
  from the **same fd** (or bytes read from it). No path is reopened after
  validation; a concurrent path swap cannot substitute different bytes.

### 4.5 Unsafe layout versus content corruption

| Object/state | Online read/refresh | Offline replay | `cache status` / `cache prune` | `cache verify` |
| --- | --- | --- | --- | --- |
| Unsafe structural layout (cache root/known dirs/shard dirs/locks wrong owner/mode/special bits/symlink/nonregular) | `environment.permission` (3), no writes | `environment.permission` (3) | `environment.permission` (3), no mutations | Findings `layout_unsafe`/`unsafe_symlink` -> `cache.corrupt` (1); unopenable root itself may be `environment.permission` |
| Required entry/blob leaf unsafe (symlink/hardlink/wrong owner/mode/special bits/nonregular) | `environment.permission` (3); never miss/fallback | `environment.permission` (3) | Structural/open-path unsafe -> `environment.permission`; recognized corrupt entry leaves are classified/removed per 6.4 allowlist; unsafe static blobs are preserved; status counts strict-valid vs invalid per 6.2 | Finding (`layout_unsafe`/`unsafe_symlink` for entry safety; `blob_unsafe` for blob path safety) -> `cache.corrupt` (1) |
| Content corruption with valid layout (bad digest/size, invalid snapshot JSON/schema/bounds) | Miss; online may refetch (no quarantine) | `offline.metadata_unavailable` (3) | Corrupt entry metadata removed as `corrupt_entries`; valid-entry-referenced corrupt blob content is not rehashed by prune (left to verify/repair); status counts metadata invalid/missing | Finding (`blob_digest_mismatch`, entry/snapshot codes) -> `cache.corrupt` (1) |

No read/verify/quarantine occurs on online/offline read paths. Verify never
reads state, so unreferenced state-protected external blobs are not findings.

## 5. Multi-term search, canonical info batches, commits, and privacy (R5)

### 5.1 Multi-term search

- Validate all supplied terms with existing `aurmeta.ValidateSearchQueries`
  in order before any cache/network I/O; invalid input fails exit 2.
- Search iterates supplied terms in order. Duplicate supplied terms are
  preserved for client calls (each supplied term position is sent to the
  client with its exact validated term), while cache reads, writes, and
  touches for the same key occur **at most once per unique cache key**.
- Each unique search key has one canonical snapshot. A non-empty per-term
  snapshot is cache-eligible and MAY be committed even when the final AND
  intersection across terms is empty. Empty per-term responses (`items: []`)
  are never cached. Final output items are selected from the **first supplied
  term's snapshot** (filtered by package-name AND against the other term
  snapshots), matching v0.2 behavior.
- If a live search succeeds with no snapshots at all (all per-term results
  empty and nothing cached), the result is `items:[]` with synthesized
  freshness `fetched_at=now`, `age_seconds=0`, `offline:false`,
  `stale:false` (and `revision:null`).
- If some non-empty per-term snapshots were used/cached while the final
  intersection is empty, freshness aggregates those used snapshots per 5.3
  (it is not synthesized as zero age unless no snapshot exists).

### 5.2 Canonical info batches and wire sub-batching

- Validate targets with `aurmeta.ValidateInfoTargets` (1..256 targets) before
  key derivation or I/O.
- Canonical batching uses `aurmeta.CanonicalInfoBatches`:
  1. deduplicate exact target byte strings;
  2. sort unique targets ascending bytewise;
  3. partition deterministically into ordered batches preserving sorted order
     with at most 100 names per batch and at most 4000 bytes of encoded
     multiinfo query including the **fixed 13-byte ASCII prefix
     `/rpc/v5/info?`** plus `arg[]` URL encoding; a single valid name always
     makes progress in its own batch.
- Cache keys use `aurcache.InfoBatchKey` over the canonical sorted batch names
  with the exact domain-separated length-prefixed preimage in existing
  contract section 4.2; independent of operand order/duplicates/base URL.
- `aur.Client.Info` MAY sub-split a canonical batch into multiple wire RPC
  requests when the configured base URL makes a request URL exceed the wire
  URL limit. Wire sub-splitting MUST NOT change canonical batch boundaries,
  cache keys, or resolution units; the client returns the combined rows for
  the canonical batch to `aurcache`.
- Existing `aurmeta.Service` batching/order behavior and tests remain
  unchanged; the new helper is additive for cache use.

### 5.3 Fetch, resolve, commit, touch ordering

- All canonical info batches are fetched and resolved in memory **before any
  commit or touch**. Resolution is performed across all batch snapshots/rows
  with existing `aurmeta` resolution rules and canonical unique targets
  (missing -> `package.not_found`, ambiguity -> `choice.required`). A zero-row
  batch cannot resolve its targets, so a successful info command implies
  every used canonical batch snapshot is non-empty; empty snapshots are never
  cached and produce no partial result.
- Info commits happen after full resolution, sequentially for the canonical
  batches under **one exclusive cache maintenance lock** (at most one inner
  lock at a time). If a commit fails mid-sequence, the command fails (mapped
  error, `data:null`) and already-published valid disposable entries/blobs may
  remain on disk; there is no rollback/deletion of valid published entries and
  no partial command result. Search commits each unique non-empty key at most
  once; a commit failure likewise fails the whole command, with already
  published valid entries allowed to remain.
- Touch is deferred until the overall command succeeds (section 4.4), once
  per unique eligible fresh-hit key. On failure of commit/resolution/touch,
  no success envelope/freshness is returned.
- Freshness aggregation across snapshots used (multi-term search or
  multi-batch info): oldest `fetched_at`; `stale:true` if offline, any used
  snapshot came from transport-only fallback, or any used snapshot had clock
  rollback; `age_seconds:null` if any used snapshot rolled back, otherwise
  non-negative integer age of oldest `fetched_at`; `offline` true iff
  effective offline mode. Synthetic empty-live case is 5.1.

### 5.4 Privacy wording

- Raw request terms, raw target lists, request URLs, query strings, headers,
  and raw upstream packets MUST NOT appear in entry metadata, filenames,
  lock names, snapshot metadata/request fields, quarantine reasons,
  lifecycle outputs (`status`/`verify`/`prune`), verify findings, cache/store
  errors, transport errors, or warnings.
- Normalized snapshots inherently contain returned `name`, `pkgbase`,
  `version`, and `description` values. For `info`, queried names may equal
  returned names/pkgbases, so the target list can be inferred from snapshot
  items; the contract MUST NOT claim otherwise. Snapshots still never store
  the request URL, headers, raw body, or raw query encoding.
- Immediate command success/errors may include v0.2-compatible validated
  operands/returned names (for example `package.not_found` missing validated
  targets and `choice.required` candidates/returned names), but offline,
  cache, and transport error details/messages MUST NOT echo query
  terms/targets/URLs or raw transport text.
- Quarantine reasons are bounded categories/details and contain no cached
  content, terms, targets, or response bodies. Retention of the low-entropy
  key-hash caveat remains: keys hash query terms but are not cryptographic
  secrecy against an attacker who can read the cache and brute-force terms.

## 6. Caps, scans, counters, status, verify, and prune (R6)

### 6.1 Fixed lifecycle limits

| Constant | Value | Use |
| --- | --- | --- |
| `cachemanage.LifecycleMaxScanEntries` | `10000` | Visited directory-entry limit for status/verify/prune scans and state/cache reference scans where applicable. |
| `cachemanage.LifecycleMaxScanDepth` | `16` | Maximum depth below cache root (root depth 0; entries at depth 1..16 inspected; deeper sets incomplete/truncated). |
| `cachemanage.LifecycleMaxReadBytes` | `1073741824` (1 GiB) | Total logical bytes read/hashed for verify and lifecycle snapshot/blob validation/scan before incomplete failure; same value earlier called `VerifyMaxBytes`. Directory enumeration for lifecycle/state scans uses bounded streaming `ReadDirent`/`Readdirnames` batches capped by the remaining scan budget (no unbounded directory accumulation). |
| `cachemanage.MaxVerifyFindings` | `256` | Findings list cap in verify failure details (with `findings_truncated:true`). |
| `cacheentry.MaxEntryRecordBytes` | `16384` | Entry record byte cap. |
| `cacheentry.MaxEntryBytes` | `8388608` | Combined entry record + snapshot blob cap. |
| `cacheentry.MetadataClassCapBytes` | `268435456` | Live AUR class cap. |

Exceeding any scan/read/depth bound MUST yield an honest incomplete error, never
silent truncation or a false clean success:

- `cache verify`: `cache.corrupt` (exit 1), details `incomplete_scan:true`
  with the existing exact verify detail fields (section 5.4 of CLI contract).
- `cache prune`: `cache.corrupt` (exit 1) before any deletion, details
  `{"operation":"cache.prune","incomplete_scan":true,"scanned_entries":<int>,
  "scan_limit":10000,"read_limit":1073741824}` (plus any existing exact
  fields allowed for prune corrupt details; these five keys are mandatory).
- State reference snapshot scan bounds fail closed with the existing
  `state.corrupt` (1)/`environment.permission` (3) mapping and no cache
  changes.

### 6.2 `cache status` semantics and counters

Status is read-only, zero-write, no hashing/blob content read, no snapshot
schema parse, no state/config read. Root/structural unsafe layout fails
`environment.permission` (3); leaf invalid entries/blobs are counted per
below and status exits 0 (never `cache.corrupt`). Absent cache root success
shape is unchanged (`exists:false`, `truncated:false`, `scanned_entries:0`,
`scan_limit:10000`, zero counters/cap constants, six zero areas,
`total_files:0`, `total_bytes:0`).

- Walk: root depth 0; bounded depth 16 and `scan_limit=10000`; `scanned_entries`
  counts every visited directory entry (not the root). Reaching a 10000-entry
  visit limit or a child deeper than 16 sets `truncated:true` and stops;
  counts are honest lower bounds. Entries are traversed deterministically
  using bounded streaming directory enumeration (sorted names per directory,
  no symlink following); status retains bounded full-tree area accounting.
- `classes` contains exactly `aur_rpc`:
  - `entries`: all direct entries under `entries/aur-rpc/` (files, symlinks,
    directories, other; any name).
  - `valid_entries`: direct entries passing strict v0.3 entry metadata
    validation (exact entry file layout/mode `0600`/single-link/owner/no
    special bits, canonical `<64hex>.json` name/key binding, schema, bounds,
    timestamps) **regardless of blob presence**.
  - `invalid_entries`: `entries - valid_entries`.
  - `entry_bytes`: sum of logical JSON record bytes of `valid_entries` only.
  - `referenced_blobs`: count of unique digests from valid entries whose
    canonical blob exists as a private canonical `0400` single-link
    euid-owned regular file with no special bits (lstat metadata only, no
    hash).
  - `referenced_blob_bytes`: sum of logical sizes of those existing valid
    referenced blobs.
  - `missing_blobs`: count of unique referenced digests whose canonical blob
    is absent or invalid (wrong type/mode/owner/link/special).
  - `total_bytes = entry_bytes + referenced_blob_bytes`.
  - `cap_bytes=268435456`, `max_entry_bytes=8388608`,
    `over_cap = total_bytes > cap_bytes` (lower bound when `truncated:true`).
- `areas` counts **regular files only**, each unique `(device, inode)` once,
  in fixed deterministic traversal order (first path visited determines its
  area): `blobs` (all regular files under `blobs/`), `entries` (all regular
  files under `entries/`), `tmp` (all regular files under `tmp/`),
  `quarantine` (all regular files under `quarantine/`), `locks` (root
  `.lock` plus all regular files under `locks/`), `other` (all remaining
  regular files under cache root: `usage.json`, `workspaces/`, `git/`,
  unknown/other paths). Non-regular files and symlinks are not counted in
  areas; they are never followed. `total_files`/`total_bytes` sum the unique
  regular files across the six areas.

### 6.3 `cache verify` semantics and counters

Verify is read-only, zero-write, zero-quarantine, zero-lock-creation, no
state/config reads. If `.lock` exists, shared flock `O_RDONLY`; absent
proceeds. Absent cache root success: `exists:false, verified:true`, counts 0.
An unopenable unsafe root maps `environment.permission`; internal unsafe
layouts are findings `cache.corrupt` (1).

Full-tree bounded scan (depth 16 / 10000 entries / `LifecycleMaxReadBytes`
=1 GiB logical bytes hashed) covers known layout and entries/blobs:

- Known directories (`blobs`, `blobs/sha256`, shards, `entries`,
  `entries/aur-rpc`, `tmp`, `quarantine`, `locks`, `workspaces`, `git`)
  validated as private `0700` real directories owned by euid with no symlink;
  `.lock` validated as private lock; unsafe known dirs/locks/root-level entries
  produce findings `layout_unsafe` or `unsafe_symlink` (symlinks). The known
  directory list includes `tmp`, `quarantine`, `workspaces`, and `git`.
- `tmp/`, `quarantine/`, `workspaces/`, and `git/` top-level directory metadata
  is checked, but their contents are NOT descended and are NOT counted toward
  verify scan limits/findings. Status retains bounded full-tree area
  accounting; prune uses closed allowlists/bounded recursion. Unknown top-level
  entries (outside known top-level names `.lock`, `usage.json`, `blobs`,
  `entries`, `tmp`, `quarantine`, `locks`, `workspaces`, `git`) produce
  `unexpected_entry` and are never followed. `usage.json` is
  recognized/preserved and not parsed as state.
- Verify directory scanning uses bounded streaming enumeration capped by the
  remaining entry/depth/read budget, never accumulating unbounded directory
  listings; opaque directory contents do not consume verify scan limits.
- Canonical blobs `blobs/sha256/<2hex>/<62hex>`:
  - canonical path with unsafe leaf (symlink/hardlink/wrong owner/wrong
    mode/not exact `0400`/special/nonregular) -> `blob_unsafe` (no hash,
    not counted in `checked_blobs`/`checked_bytes`); noncanonical/non-canonical
    names/types under blob tree -> `blob_invalid_name`;
  - safe canonical blob is fully rehashed from one fd; digest mismatch ->
    `blob_digest_mismatch`; every canonical blob actually hash-checked
    increments `checked_blobs` and adds its logical bytes to `checked_bytes`
    (canonical blobs hashed only; entry bytes are NOT included: for the
    existing example 8 blobs/16384 bytes, `checked_bytes` is `16384`, not
    `17408`).
- Entries:
  - legacy top-level `entries/<name>.json` candidates: legacy v0.2 shape
    validation (schema, legacy key token not required to be 64-hex filename-
    bound, digest, size, optional created_at with legacy RFC3339Nano/offset
    acceptance; legacy shape only) plus exact file/dir modes and canonical
    blob 0400; referenced blob missing -> `entry_blob_missing`; size mismatch
    -> `entry_blob_size_mismatch`; a 0600/unsafe blob is `blob_unsafe` and is
    not hash-checked;
  - `entries/aur-rpc/<key>.json` candidates: full v0.3 entry validation
    (section 2.6), key equals filename, blob exists canonical with matching
    digest/size, combined `len(entry_record)+blob <= 8 MiB`, then strict
    snapshot decode/schema/operation/bounds validation (using blob hash
    result from blob pass);
  - `checked_entries` counts all entry candidates inspected: direct `.json`
    children of `entries/` (legacy) plus all direct children of
    `entries/aur-rpc/` (new, including invalid name/type/schema). Other
    non-candidate names/subdirs/unexpected entries produce
    `unexpected_entry` (or `layout_unsafe`/`unsafe_symlink` for recognized
    candidate path with unsafe type/symlink) and are not counted as
    `checked_entries`.
  - Finding mapping is closed and deterministic:
    entry file safety (symlink/unsafe leaf) -> `layout_unsafe`/`unsafe_symlink`;
    invalid JSON -> `entry_invalid_json`; schema/field/timestamp ->
    `entry_schema`; key/filename mismatch -> `entry_key_mismatch`; record/
    combined bounds -> `entry_bounds`; missing/ref/size ->
    `entry_blob_missing`/`entry_blob_size_mismatch`; snapshot invalid JSON ->
    `snapshot_invalid_json`; snapshot schema **including invalid operation**
    -> `snapshot_schema`; per-op item-count overflow (search >500, info
    >4096) and snapshot string/field bounds -> `snapshot_bounds`; blob path
    safety -> `blob_unsafe`; noncanonical blob name -> `blob_invalid_name`;
    digest mismatch -> `blob_digest_mismatch`; unknown top-level/other
    unexpected -> `unexpected_entry`; symlink paths -> `unsafe_symlink`;
    unsafe layout/dirs/locks -> `layout_unsafe`.
- Verify never reads state. It does not report unreferenced blobs as
  findings; state-referenced external blobs are simply canonical blobs checked
  by content if present.
- Finding `path` values are relative to `<cache>/pscku/v1`, slash-separated,
  never absolute, and bounded/sanitized: each untrusted path component is
  percent-encoded into relative ASCII (bytes outside RFC 3986 unreserved plus
  safe `-._~`/slash encoded as uppercase `%XX`, with `%` itself encoded
  `%25`; `.`/`..` components fully encoded; control/ANSI/ESC/high/non-UTF-8
  bytes all encoded), total path length capped at 256 ASCII bytes
  (truncated on an escape boundary); no leading `/`, no backslash, no
  control/ANSI bytes. Mapping from untrusted findings uses `path` relative
  to cache root only; messages never include cached content/descriptions/
  terms/targets/transport text.
- Counters: `scanned_entries` is visited directory entries (root depth 0);
  `checked_entries`, `checked_blobs`, `checked_bytes` as above; clean report
  example uses `checked_blobs:8, checked_bytes:16384` (not 17408).
- Failure details remain existing exact fields:
  `incomplete_scan`, `scanned_entries`, `scan_limit`, `checked_entries`,
  `checked_blobs`, `checked_bytes`, `findings`, `findings_truncated`
  (plus optional `digest` per finding only for canonical-blob findings).
  Findings sorted by `path` then `code`, capped at 256 with
  `findings_truncated:true`. Any finding or incomplete scan is
  `cache.corrupt` exit 1 even with empty findings when incomplete.

### 6.4 `cache prune` allowlists and counters

Prune never touches pacman files/databases/`db.lck`/keyring/log, durable
state contents/approvals/consents/keyrings/source state, `workspaces/`,
`git/`, `locks/` contents, root `.lock` (existing lock files are never
modified/removed; the sole exception is real prune creating a missing
`.lock` inside an existing private cache root), `usage.json`, unknown
names/layouts, or noncanonical/unsupported blobs. Closed allowlists:

- **Temp (`tmp/`)**: only direct entries whose basename matches exactly
  `pscku-tmp-<32lowerhex>` (`^pscku-tmp-[0-9a-f]{32}$`).
  - regular file: unlink itself; counts `temp_files += 1`, `temp_bytes += size`;
  - symlink: unlink the symlink itself, never follow; `temp_files += 1`, bytes 0;
  - nonregular non-directory (FIFO/socket/device): unlink itself; count 1, bytes 0;
  - directory: recurse/remove ONLY if it is a real private directory owned
    by euid with exact `0700` and no symlink, bounded by lifecycle scan/read
    limits; recurse with `openat`/`O_NOFOLLOW`, unlink regular files/symlinks/
    nonregular entries themselves and remove private subdirectories; regular
    files removed inside count logical bytes into `temp_bytes`. If the
    directory is not real private `0700` owner, preserve it untouched.
  - Always preserve `db.lck` and every unknown/nonmatching name (including
    preserved names inside a candidate temp directory; a directory containing
    a preserved/unknown name is left in place rather than recursively deleting
    unknown data).
- **Quarantine (`quarantine/`)**: only direct entries matching
  `^q-[0-9a-f]{12}-[0-9]{1,20}-[0-9a-f]{8}$` (production cache quarantine;
  `cache.Quarantine` emits 8 hex suffix chars) or legacy
  `^q-[0-9a-f]{12}-[0-9]{1,20}-[0-9a-f]{4}$` (cache quarantine) or
  `^q-[0-9a-f]{16}$` (repair quarantine). Symlinks unlink themselves;
  regular/nonregular non-dir unlink themselves; directories recurse only if
  real private `0700` euid-owned (bounded, `O_NOFOLLOW`); unknown names are
  preserved. `quarantine_entries` counts top-level removed entries;
  `quarantine_bytes` sums logical bytes of regular files removed (including
  regular files inside removed private directories).
- **Corrupt entry metadata**: recognized paths are legacy top-level
  `entries/<name>.json` and new `entries/aur-rpc/<64lowerhex>.json`.
  - remove corrupt legacy/new regular files whose strict applicable metadata
    validation fails (schema/key/path binding/bounds/timestamps/digest/size),
    whose referenced blob is missing or size-mismatched, or (for new
    aur-rpc) whose snapshot fails strict decode/schema/operation/bounds;
    `corrupt_entries += 1`, `corrupt_entry_bytes += regular file size`;
  - recognized entry paths that are symlinks or non-regular leaf entries
    (including FIFO/socket/device, and an empty real directory at the exact
    entry path removed with `rmdir` itself) are unlinked/removed without
    following any symlink target; `corrupt_entries += 1`, non-regular bytes 0.
    A non-empty directory at a recognized entry path is unsupported layout and
    is preserved, not recursively deleted. Wrong-owner/mode/special-bit/
    hardlink regular entry files are unsafe layout (4.5), not corrupt metadata;
  - unknown entry kinds/layouts preserved; prune does not rehash live blob
    contents referenced by valid entries (corrupt blob bytes referenced by a
    valid entry are left to verify/repair).
- **Orphan blobs**: only canonical
  `blobs/sha256/<2hex>/<62hex>` blobs that are valid private
  `0400` single-link euid-owned regular files (no special bits), are not
  referenced by any remaining valid entry (legacy or new), and are not
  protected by the state reference snapshot (accepted source state
  manifest/signature blobs, unresolved operation artifacts, active pins/
  leases; state protection semantics per `cacherefs`). Remove and count
  `orphan_blobs += 1`, `orphan_blob_bytes += logical size`. Unsupported/unsafe
  static-layout blobs (noncanonical names, unsafe mode/owner/type/link/special)
  are preserved, not counted as orphans; verify reports them.
- **LRU eviction (AUR class cap)**: compute live AUR class bytes from
  remaining valid `entries/aur-rpc` records + unique referenced snapshot blob
  bytes. If `> 268435456`, evict valid aur-rpc entries in LRU order
  (`last_used_at` ascending, then `fetched_at` ascending, then key bytewise),
  deleting entry metadata first, until `<=268435456` (or fail
  `cache.limit` if unsatisfiable; prune summary still reports remaining
  accounting). After eviction delete now-unreferenced snapshot blobs only when
  canonical 0400 private and not state-protected. Count `evicted_aur_entries`,
  `evicted_aur_entry_bytes` (entry record bytes), `evicted_aur_blob_bytes`
  (blob logical bytes removed as a consequence of LRU eviction; excludes
  orphan-stage removals). Never evict legacy/external/non-aur-rpc entries or
  state-protected blobs.
- **`protected_blobs`**: unique candidate digests skipped from blob deletion
  **solely** due to state reference protection (candidates are
  unreferenced-by-entry blobs at orphan cleanup or after LRU eviction); a blob
  referenced by a valid entry is not a deletion candidate and is not counted;
  a blob skipped for any other reason is not counted. Never double-count one
  digest. This supersedes earlier wording that counted entry references.
- `remaining_aur_entries`/`remaining_aur_bytes`/`remaining_aur_over_cap`:
  post-action live class accounting for valid aur-rpc entries and unique
  referenced blobs (predicted for dry-run; actual for real execution).
- All counts are actual removals for real execution and predicted removals
  for dry-run; `dry_run` is `true` exactly for `--dry-run`. Absent cache:
  `exists:false`, all summary integers 0, `remaining_aur_over_cap:false`.

### 6.5 Previews, confirmation drift, locking, and absent-cache rules

- `PreviewPrune` returns a `PrunePreview` whose unexported plan contains one
  item per planned deletion with relative path, kind, size, and digest
  identity (for canonical blob items the canonical path digest + logical
  size, no blob content rehash; for non-blob regular files a bounded content
  digest identity so content drift of same size is detected; symlink/other
  identity by path/kind/size without following). Items are never exported or
  JSON-rendered. The exported preview carries `Exists` and `Summary` only.
- Dry-run (`cache prune --dry-run`) uses `PreviewPrune` under a shared
  existing cache `.lock` (no create) and existing state.lock shared (no
  create), releases state lock before cache preview scan, performs no writes/
  lock/dir/temp/state creation, requires no TTY, and reports the predicted
  summary with `dry_run:true`. If cache root is absent it skips the state
  snapshot entirely and returns `exists:false` zeros.
- Real prune flow: TTY/`--no-input` gate -> pre-confirm read-only preview
  (shared `.lock`, optional shared state.lock, release locks, render summary,
  prompt default No) -> on `y`/`yes`, `Prune(ctx, ..., confirmedPreview)`
  acquires exclusive cache `.lock` (creating missing `.lock` only via
  `AcquireInExistingRoot` inside existing private cache root; never creating
  cache root), opens existing state.lock `O_RDONLY` shared only (never
  creates; absent safe by state-writer invariant), computes state refs read-
  only, releases state lock before scanning/deletion, re-plans under the
  exclusive lock, and compares re-plan items with the confirmed preview:
  - any new item or changed item (same path with different kind/size/digest)
    not confirmed aborts before any deletion with `cancelled` (exit 5),
    details `{"operation":"cache.prune","reason":"plan_changed"}`; no
    deletions occur;
  - confirmed items now absent from re-plan are skipped (no error);
  - immediately before each unlink revalidate the leaf fd-relative identity/
    type/mode/owner/nlink/size and (for non-blob planned files) content digest,
    re-apply the closed allowlist; drift/swap aborts `plan_changed` with no
    further deletion (unsafe layout maps `environment.permission`);
  - delete only items that match a confirmed plan item (same relative path,
    kind, size, digest identity); actual summary reports what was actually
    removed (including skipped vanished items) and actual remaining accounting;
  - if cache root is absent after consent/prompt, return success
    `exists:false`, zero summary, `dry_run:false`, creating nothing (no lock,
    no state dirs);
  - if cache root was absent in preview but appears before execution, its
    items are new/unconfirmed -> abort `plan_changed` with no deletion;
  - deletion uses dirfd-relative unlink/remove without following symlinks and
    fsyncs affected directories; on I/O failure return `io.error` (exit 1)
    with partial idempotent progress allowed, never success; retry is
    idempotent and skips confirmed absent items.
- State snapshot read failures: corrupt state/source state -> `state.corrupt`
  (1) no cache changes; unsafe state/source-state path/lock ->
  `environment.permission` (3); lock busy/cancel -> `environment.lock_busy`
  (3); incomplete scan/read bounds -> `cache.corrupt` (1) with mandatory
  prune details (`operation:"cache.prune"`, `incomplete_scan:true`,
  `scanned_entries`, `scan_limit:10000`, `read_limit:1073741824`, where
  incomplete state-reference snapshots include the observed state
  `scanned_entries`) no deletions. State-reference enumeration uses bounded
  streaming directory reads. State tree is byte-identical after prune/repair.
- Dry-run/real prune never deletes `workspaces/`, `git/`, `locks/`,
  `.lock`, `usage.json`, unknown names, or noncanonical/unsafe blobs, and
  never modifies state/approvals/consents/keyrings/pacman.

## 7. Test matrix, checklist, and release-documentation updates (R7)

This section amends the test matrix (section 9), compatibility notes
(section 10), and release checklist (section 11) of
`cache-cli-test-v0.3.md`. Where a row conflicts with this section, this
section governs; rows not mentioned remain required.

### 7.1 Required test-matrix deltas

| Resolution area | Required test additions/updates (existing IDs updated) |
| --- | --- |
| euid-0 no-cache-write | A9/E1-E4/E5: euid-0 online AUR metadata does read-only lookup after admission, returns live data on miss/expired without creating cache/state/lock/dir/temp, never touches/commits; existing `.lock` only shared `O_RDONLY`; euid-0 offline replay zero-write unchanged; cache prune real+dry-run root-denied before reads/prompt/operands; status/verify admitted/denied per path set including `workspaces`/`git`/existing lock paths and never config/state paths. |
| Root paths | A9: exact root admission path list (cache base/root/v1/blobs/entries/entries-aur-rpc/tmp/quarantine/locks/.lock/workspaces/git/existing lock paths); AUR-class adds config paths when loaded; missing descendant admission; no config/state paths for status/verify; `ErrCacheUnavailable` -> `environment.state_unavailable` exit 3. |
| Unsafe-vs-corrupt | U9/P3/P4/P5/L1-L3/A7/A8: unsafe internal entry/blob layout (symlink/hardlink/wrong owner/mode/special/nonregular) -> `environment.permission` exit 3 for online/offline reads and structural status/prune layout; content corruption with valid layout -> online miss/refetch, offline `offline.metadata_unavailable` (3), verify `cache.corrupt` (1); verify finding mapping (`layout_unsafe`/`unsafe_symlink`/`blob_unsafe`/`snapshot_schema`/`snapshot_bounds`) and no state read/orphan findings; leaf corrupt exceptions/allowlists per 4.5/6.4. |
| Preview drift | L5/L6/A4/A5: PreviewPrune unexported plan; dry-run shared existing `.lock`/state.lock no create, absent cache root skips state snapshot; real prune re-plans under exclusive lock; new/changed item aborts `cancelled` exit 5 reason `plan_changed` with no deletion; confirmed-absent skipped; only matching confirmed items deleted; absent cache root real prune after consent returns `exists:false` no creation; actual summary vs predicted; partial deletion `io.error` retry idempotent. |
| fd-bound swaps | U9/P5/P7/C1/C4: swap entry/blob path after open/fstat or during read; validation/hash/decode only same fd bytes; no path reopen after validation; fd-bound `OpenBlobReadOnly`/`VerifyBlobReadOnly`/`BlobStat`; no quarantine/lock creation on read. |
| Temp/quarantine allowlists | L5/L6: tmp only `pscku-tmp-<32lowerhex>`, preserve `db.lck`/unknown/dirs with unknown; quarantine only production cache `q-<12hex>-<unixnano>-<8hex>` (`cache.Quarantine` emits 8 hex), legacy cache `q-<12hex>-<unixnano>-<4hex>`, and repair `q-<16hex>`, preserve unknown; symlinks unlink self; only real private 0700 owner dirs recursed bounded; temp writers always `tmp/pscku-tmp-<32hex>` never under entries/blobs; unsupported/unsafe static blobs preserved. |
| Verify opaque dirs / streaming | L1-L4/C5/A2: verify validates top-level metadata of `tmp`/`quarantine`/`workspaces`/`git` (known dir list includes them) without descending/counting contents toward scan limits/findings; status keeps bounded full-tree area accounting; prune uses closed allowlists/recursion; lifecycle/state directory enumeration uses bounded streaming reads capped by remaining scan budget. |
| Duplicate search / auto fatal | P6/A6/A7: duplicate supplied search terms call the client per supplied term position preserving duplicates/order while cache reads/writes/touches occur at most once per unique key; auto-mode upstream AUR failures become warnings/skips, but cache commit/touch errors, `cache.limit`, unsafe cache root/layout `environment.permission`, and context cancellation are fatal whole-command errors. |
| Prune actual/revalidation | L5/L6/A5/C5: real prune revalidates leaf identity/type/mode/owner/nlink/size/content digest+allowlist immediately before unlink; drift/swap aborts cancelled `plan_changed` (unsafe layout `environment.permission`); vanished confirmed items are skipped; summary reports actual removals/remaining accounting and state-snapshot incomplete details include observed `scanned_entries`. |
| Multi-batch commit failure | U4/P6/A6: `aurmeta.CanonicalInfoBatches` fixed 13-byte prefix/100/4000/single-name progress; `aur.Client.Info` wire sub-split without changing keys; all batches fetched/resolved before commit; empty batch/rows cannot succeed; commits sequential under one exclusive lock; failure mid-sequence fails command with already-published valid entries allowed to remain; no partial result. |
| Auto commit fail-closed | P2/P4/A6/A7: auto online commit/touch/unsafe-root/layout errors fail whole command (not warning/skip); auto offline search missing/corrupt skips AUR with `source.unavailable` warning; auto offline info preserves unresolved `offline.metadata_unavailable` details; touch deferred until success and attempted failure maps `lock_busy`/`io`/`permission`; skip on rollback/offline/fallback/failure. |
| Privacy sentinel nuance | P7/A8/E5: raw terms/targets/URLs/headers/transport text absent from entry metadata/paths/quarantine/lifecycle/verify/errors/warnings; snapshot items may contain returned names/pkgbase/version/description; info queried names may equal returned names (target inferable) — tests must assert absent raw request echo outside normalized returned items and allow v0.2 validated operands/returned names in immediate `package.not_found`/`choice.required` success/errors, but not in offline/cache/transport errors. |
| State-lock concurrency | C1-C3/C6 plus cacherefs tests: real prune exclusive cache `.lock` + existing state.lock shared `O_RDONLY` only (never creates), release state before cache scan/deletion; absent state.lock safe under exclusive cache lock; state writers shared cache + exclusive state lock; dry-run opens existing `.lock` and state.lock shared only; repair create-capable state lock retained; no lock across network I/O/prompt; state tree unchanged; race clean; no lock unlink/chmod. |
| Help/version precedence | U14/A1/E1: root help summary MAY name status/verify/prune (generic root template unchanged); group help generic `[operands...]` template accepted; missing `pscku cache` -> `usage.missing_argument` command `"cache"`; `cache.status` top-level unknown/help topic only; `--version --bogus` unknown-flag error; `--help --bogus` help exit 0; `--kind pacman-repo` on cache.* -> `usage.unsupported_flag` exit 2 (exempt pre-config policy). |
| Config skip | A2/E1/E2/A6: malformed/missing `PSCKU_CONFIG`/`PSCKU_PROFILE`/`PSCKU_OFFLINE`, malformed config/profile/registry files are never read/checked by cache.*; app skips config load for cache.*; rejected `--config`/`--no-config`/`--profile`/`--offline` exit 2; AUR metadata still loads/maps config errors. |
| Scan/read bounds | L4/L6/C5: >10000 entries, depth >16, >`LifecycleMaxReadBytes` (1 GiB) read/hash/snapshot-validation bounds -> incomplete `cache.corrupt` exit 1 with verify existing shape and prune mandatory details `operation:"cache.prune"`, `incomplete_scan:true`, `scanned_entries`, `scan_limit:10000`, `read_limit:1073741824`; `cache.limit` `limit:"scan"` cap `10000` required observed for >10000 online accounting entries; state snapshot bounds fail closed no changes. |
| Counters | L1/L3/L5/L6/A3/A10: status `entries` all direct entries under entries/aur-rpc, `entry_bytes` valid records only, `valid_entries` metadata valid regardless blob presence, `invalid_entries=entries-valid`, referenced/missing blob lstat exact 0400 no hash, `total_bytes`; areas regular files once per dev/inode, six areas, total unique; verify `checked_entries` candidates incl invalid, `checked_blobs` canonical hash-checked only, `checked_bytes` canonical blob logical bytes only (example **16384**, not 17408), scanned entries; prune `protected_blobs` state-protection-only unique candidates, LRU eviction fields separate, corrupt entries bytes/symlinks, temp/quarantine counts, remaining accounting, unsupported/unsafe blobs preserved. |
| Existing locked/repair/API checks | U1-U15/P1-P8/L8/C1-C6/E1-E5: update U11 ordering/acquire tests; U9/U10 ReadOnlyView/FSOps fault names/order; U7/U12 transport classification; U13 `CanonicalInfoBatches` while existing Service tests pass; U14 help/CLI precedence; U15 codes; L8 repair legacy tolerance (0600 blobs, RFC3339Nano/offset timestamps, legacy keys without filename binding) versus strict new verify/offline/status/prune; repair create-capable state lock; cacherefs no repair import; opsjournal-shaped pins unsupported by cache maintenance; existing unexported repair symbols/tests preserved. |

### 7.2 Required release-documentation/checklist updates

- `docs/design/cache-offline-v0.3.md` and
  `docs/design/cache-cli-test-v0.3.md` link this appendix at the top as
  authoritative and superseding conflicting wording; implementation/release
  notes MUST link/cite `docs/design/cache-audit-resolutions.md` alongside the
  two contracts.
- `docs/usage.md`, `README.md`, `CHANGELOG.md`, and
  `docs/release/v0.3.0.md` MUST describe the resolved behavior where
  user-visible: euid-0 online AUR metadata no-cache-write; cache.* skipping
  config/profile/offline env; `cache prune` root denial including dry-run and
  TTY consent reasons; lock ordering/state-lock concurrency; transport-only
  stale fallback vs cancellation/HTTP classification; oversize `cache.limit`
  details including `scan`; offline fd-bound read-only zero-write; privacy
  nuance (normalized returned items allowed, no raw request echo); exact
  `cache status`/`cache verify`/`cache prune` counters and corrected
  `checked_bytes` example (`16384`); prune allowlists and preview-drift
  `plan_changed`; `LifecycleMaxReadBytes`/prune `read_limit`; missing
  subcommand command field `"cache"`; help/group-help wording allowances;
  `--version --bogus` vs `--help --bogus`; `--kind` exemption for cache.*.
- The release verification checklist in `cache-cli-test-v0.3.md` section 11
  remains required; release evidence MUST NOT claim checks not run and MUST
  note the documented limitations (no live AUR network/TLS, no real
  root/real TTY/real git/pacman/makepkg/gpg/bwrap/sudo/helper, no native
  arm64 runtime where only cross-build was run). Step 15 repository hygiene
  diff review MUST include all three owned design docs
  (`cache-audit-resolutions.md`, `cache-offline-v0.3.md`,
  `cache-cli-test-v0.3.md`) and confirm no conflicting stale example
  (`17408` `checked_bytes`), enum (`limit` without `scan`), prune details
  without `read_limit`, 4-hex-only quarantine allowlists, `cache.verify
  --help` typo, opaque-directory descent contradictions, stale no-state/read
  wording, or missing-subcommand command field remains; the checklist also
  covers 0.3.0 version output and arm64 cross-build (not native execution).

## 8. Targeted edits applied to the two existing v0.3 documents

Only the following targeted edits were made to the existing docs; each is
subsumed by the normative sections above.

**`docs/design/cache-offline-v0.3.md`**

1. Top `Status`/`Related contracts` notes now link
   `cache-audit-resolutions.md` and state it is the authoritative
   audit-resolution appendix that supersedes conflicting wording.
2. Section 1 decision 4 privacy bullet now distinguishes raw request
   terms/targets from normalized returned items (consistent with section 5.4).
3. Section 8.2 `cache status` semantics bullet now uses the exact entry/blob
   counters (`entries` all direct entries under `entries/aur-rpc`, valid-only
   `entry_bytes`, metadata-valid `valid_entries` regardless of blob presence,
   lstat-only canonical `0400` referenced blobs, missing invalid blobs,
   `over_cap` lower bound).
4. Section 8.3 verify examples `checked_bytes` corrected from `17408` to
   `16384`; added exact `checked_entries`/`checked_blobs`/`checked_bytes`
   meaning and `LifecycleMaxReadBytes` naming.
5. Section 8.4 `protected_blobs` semantics corrected to state-protection-only
   candidate digests; prune incomplete-scan error text names the mandatory
   `operation`/`incomplete_scan`/`scanned_entries`/`scan_limit`/`read_limit`
   details.

**`docs/design/cache-cli-test-v0.3.md`**

1. Top `Status`/`Related contracts` notes now link
   `cache-audit-resolutions.md` and state it supersedes conflicting wording.
2. Section 2.2 root-help wording allows a cache summary naming
   `status`/`verify`/`prune` with the generic root template unchanged; group
   help retains the generic `[operands...]` template because operands are
   rejected.
3. Section 5.1 missing-subcommand command field is `"cache"` (matching the
   `source` group); null remains for unresolved unknown paths.
4. Section 5.3 status counters clarify `entries`/`entry_bytes` semantics.
5. Section 5.4 verify examples `checked_bytes` corrected from `17408` to
   `16384` and field meaning added.
6. Section 5.5 prune `cache.corrupt` details add mandatory `read_limit`
   (`1073741824`) and `protected_blobs` is state-protection-only.
7. Section 6.1/6.2 `cache.limit` detail `limit` enum adds `"scan"` with
   `cap_bytes:10000` and `required_bytes` observed entry count.
8. Section 9.4 A1 row notes missing subcommand emits `command:"cache"`.
9. Section 11.1 touchpoints add this appendix as the authoritative
   amendment source for the matrix/checklist/release updates.

**v0.3 bugfix-hardening addendum (normative clarifications):**

1. Cache quarantine IDs accept production `q-<12hex>-<unixnano>-<8hex>`
   (`cache.Quarantine` emits 8 hex suffix chars), legacy
   `q-<12hex>-<unixnano>-<4hex>`, and repair `q-<16hex>`; fix all 4-hex-only
   wording.
2. Verify validates top-level metadata of `tmp/`, `quarantine/`,
   `workspaces/`, and `git/` (known directory list includes them) without
   descending contents or counting them toward verify scan limits/findings;
   status retains bounded full-tree area accounting and prune uses closed
   allowlists/recursion.
3. Live AUR search calls the client for each supplied term position preserving
   duplicates/order; cache reads/writes/touches occur at most once per unique
   cache key. Auto-mode upstream AUR failures warn/skip, while cache commit/
   touch errors, `cache.limit`, unsafe cache root/layout, and cancellation are
   fatal whole-command errors.
4. `--help` after a valid command path ignores unknown flags/options (exit 0);
   `--version`, `version`, and `help` still reject unknown options. Dotted
   `cache.verify` is a help topic only (`pscku cache.verify` unknown;
   `pscku help cache.verify` works).
5. Real prune revalidates leaf identity/type/mode/owner/nlink/size/content
   digest+allowlist before unlink; drift/swap aborts `plan_changed`/unsafe
   layout `environment.permission`; vanished confirmed items are skipped and
   the summary reports actual removals; incomplete state-reference snapshots
   include observed `scanned_entries`.
6. Repair enforces strict new `entries/aur-rpc/<64hex>.json` metadata/bounds
   while preserving legacy top-level v0.2 tolerance (`0600` blobs, RFC3339Nano/
   offset timestamps, legacy key tokens); repair locks fail closed on non-exact/
   hardlinked/special existing locks and only chmod newly created lock fds.
7. Bounded streaming directory enumeration caps lifecycle and state-reference
   scans by remaining scan/read budgets; checklist step 12 uses `cache verify
   --help` (and/or `help cache.verify`) and step 15 reviews all three design
   docs plus stale examples/version 0.3.0/arm64 cross-build notes.
