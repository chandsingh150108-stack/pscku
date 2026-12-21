# pscku v0.3 offline advisory AUR metadata cache contract

**Status:** Normative implementation contract for pscku v0.3. It defines the
offline advisory AUR RPC metadata cache and the `cache` lifecycle command
group. It does not describe v0.2 behavior; where this document conflicts with
v0.2 limitations in `README.md` or `docs/usage.md`, this contract governs the
v0.3 implementation. No Go code or other document is changed by this design
record.

**Audit-resolution authority:** This contract is amended by
[`cache-audit-resolutions.md`](cache-audit-resolutions.md), the normative
audit-resolution appendix for pscku v0.3. That appendix supersedes any
conflicting wording in this document; provisions it does not contradict remain
normative.

**Related contracts:** [`cache-audit-resolutions.md`](cache-audit-resolutions.md)
(authoritative audit resolutions), `docs/design/cli-contract.md` (CLI
envelope, exit codes, stream rules, repair and AUR workflow contracts),
`docs/design/security-model.md`, `docs/research/cache-offline.md` (cache
taxonomy, integrity, locking, and privacy rationale), and the v0.2
implementation in `internal/cache`, `internal/aurmeta`, `internal/app/aur.go`,
`internal/app/misc.go`, `internal/repair`, and `internal/paths`.

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC
2119. All byte values, field names, paths, error codes, and exit statuses are
normative. All timestamps are UTC.

## 1. Scope and decisions

v0.3 adds one disposable, advisory cache class: normalized AUR RPC v5
search/info metadata. It is a read-through cache with a fixed online TTL, a
strict offline replay mode, a fixed metadata-class capacity, LRU eviction of
AUR entries, and explicit read-only/verify/prune lifecycle commands.

Decisions fixed by this contract:

1. AUR RPC metadata is advisory only. It never establishes review, approval,
   build eligibility, an installation source, or trust in a package. Cached
   metadata never authorizes `aur build`, `aur install`, or package mutation.
2. Only successful, schema-valid, non-empty normalized snapshots are cached.
   No negative result, empty search result, error response, or transport
   failure is cached.
3. The cache is disposable. Deleting the whole cache must not change durable
   state, approvals, consents, source rollback state, pins, or package state.
4. Cache keys are opaque 64-lowercase-hex SHA-256 digests derived from a
   domain-separated request identity. Raw request query terms and target lists
   MUST NOT appear in entry metadata, filenames, quarantine reasons,
   diagnostics, lifecycle output, or error/warning details. Normalized
   snapshots necessarily contain returned package names, pkgbases, versions,
   and descriptions (for info, queried names may equal returned names, so the
   target list can be inferred); snapshots never store the request URL,
   headers, raw query encoding, or raw upstream body.
5. The metadata class cap, per-entry cap, TTL, and scan bounds are fixed
   constants. They are not configurable and add no `pscku.config.v1` keys.
6. All cache writes are atomic (`temp + fsync + rename + directory fsync`) and
   coordinated with the existing cache-maintenance lock
   `<cache>/pscku/v1/.lock`. Existing external-source cache blobs and durable
   state are never evicted or modified by this feature.
7. Offline metadata replay is read-only and zero-network. `cache status` and
   `cache verify` never read config/registry/state or create cache/state
   directories, locks, temp files, or quarantine entries; `cache prune --dry-run`
   is no-write/no-prompt and, like real prune, takes only a bounded read-only
   state-reference snapshot (shared existing state lock only, released before
   cache scanning). All cache commands never modify durable state.

## 2. Fixed constants

All constants below live in the named package and are NOT read from config.

| Constant | Value | Package | Meaning |
| --- | --- | --- | --- |
| `SchemaEntryV1` | `"pscku.cache.entry.v1"` | `cacheentry` | Generic cache entry metadata schema (retains the v0.2 identifier). |
| `KindAURRPC` | `"aur-rpc"` | `cacheentry` | Entry kind for AUR RPC metadata, also the `entries/` subdirectory name. |
| `SnapshotSchemaV1` | `"pscku.aur.snapshot.v1"` | `aurcache` | Normalized AUR metadata snapshot schema stored as a cache blob. |
| `KeyDomainV1` | `"pscku.cache-key.aur-rpc.v1"` | `aurcache` | Domain-separation prefix for AUR cache keys. |
| `AURRPCOnlineTTL` | `300 * time.Second` (300 s) | `aurcache` | Online reuse TTL; refresh when age is `>= 300 s` or the clock rolled back. |
| `LastUsedTouchInterval` | `60 * time.Second` | `aurcache` | Minimum age before an online cache hit rewrites `last_used_at`. |
| `MetadataClassCapBytes` | `268435456` (256 MiB) | `cacheentry` | Fixed live AUR metadata class cap. |
| `MaxEntryBytes` | `8388608` (8 MiB) | `cacheentry` | Maximum combined size of one entry record plus its referenced snapshot blob. |
| `MaxEntryRecordBytes` | `16384` (16 KiB) | `cacheentry` | Maximum size of one entry JSON file. |
| `MaxSearchSnapshotItems` | `500` | `aurcache` | Maximum normalized search items in one snapshot. |
| `MaxInfoSnapshotItems` | `4096` | `aurcache` | Maximum normalized info items in one snapshot. |
| `MaxPackageNameBytes` | `255` | `aurcache` / `aurmeta` | Maximum AUR package/pkgbase name bytes. |
| `MaxVersionBytes` | `255` | `aurcache` | Maximum normalized version bytes. |
| `MaxDescriptionBytes` | `4096` | `aurcache` | Maximum normalized description bytes. |
| `LockWait` | `2 * time.Second` | `locks` / callers | Default bounded wait for cache maintenance/entry/state locks. |
| `LifecycleMaxScanEntries` | `10000` | `cachemanage` | Directory-entry scan limit for status/verify/prune. |
| `LifecycleMaxScanDepth` | `16` | `cachemanage` | Maximum traversal depth below the cache root. |
| `VerifyMaxBytes` | `1073741824` (1 GiB) | `cachemanage` | Maximum logical blob bytes rehashed by one verify scan. |
| `MaxVerifyFindings` | `256` | `cachemanage` | Maximum findings included in one error details object. |

The TTL is not a freshness guarantee of upstream AUR data. It is only a local
reuse bound. Online reuse and offline replay both expose `fetched_at` and
`age_seconds` in the freshness entry.

## 3. On-disk layout

### 3.1 Namespace

All new state is below the existing private cache root
`<cache>/pscku/v1/` (resolved by `internal/paths` as `Paths.CacheDir`):

```text
<cache>/pscku/v1/                                 0700, owner euid, no symlinks
  .lock                                           persistent 0600 maintenance flock
  locks/
    entry-<key>.lock                              persistent 0600 per-entry flock
    blob-<digest>.lock                            persistent 0600 per-blob flock (existing cache)
  tmp/                                            same-filesystem temp files (0600)
  blobs/sha256/<2-lower-hex>/<62-lower-hex>       immutable snapshot/external bytes (0400)
  entries/
    aur-rpc/<64-lower-hex-key>.json               new v0.3 AUR entry records (0600)
    <name>.json                                   legacy v0.2 entry records (read-compatible only)
  quarantine/                                     existing cache/repair quarantine entries
  workspaces/                                     existing transient workspaces (not pruned here)
  git/                                            reserved; not used by v0.3 (no persistent Git cache)
  usage.json                                      repair-derived usage record (not trusted; not pruned here)
```

There is no AUR-specific blob directory. Snapshots use the existing
content-addressed blob store:

```text
blobs/sha256/<digest[0:2]>/<digest[2:64]>
```

The blob path and file are handled exclusively through directory file
descriptors rooted at `<cache>/pscku/v1`, using `openat`/`O_NOFOLLOW` at every
component. Untrusted query text, package names, URLs, and metadata values are
never used as path components. Only the validated kind (`aur-rpc`), a
64-lowercase-hex key, and a 64-lowercase-hex digest appear in cache paths.

### 3.2 Generic cache entry record (`pscku.cache.entry.v1`)

New entry path: `<cache>/pscku/v1/entries/aur-rpc/<key>.json`.

New entry JSON (exact fields, all required, no unknown fields, no `null`,
no duplicate keys, no trailing data, UTF-8 without BOM):

```json
{
  "schema": "pscku.cache.entry.v1",
  "kind": "aur-rpc",
  "key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "digest": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
  "size": 2048,
  "created_at": "2026-12-21T00:00:00Z",
  "fetched_at": "2026-12-21T00:00:00Z",
  "last_used_at": "2026-12-21T00:00:00Z"
}
```

| Field | Type and validation |
| --- | --- |
| `schema` | Exact string `"pscku.cache.entry.v1"`. |
| `kind` | Exact string `"aur-rpc"` in v0.3; must equal the parent directory component under `entries/`. Unknown kinds are not created by v0.3. |
| `key` | 64 lowercase hex chars; must equal the filename stem (`<key>.json`) and be a key derived by section 4. |
| `digest` | 64 lowercase hex chars; SHA-256 of the referenced snapshot blob. |
| `size` | JSON integer `1..8388608`; must equal the referenced blob's exact byte length. Additionally `len(entry_file_bytes) + size <= 8388608` (per-entry cap includes metadata plus blob). |
| `created_at` | Strict UTC RFC 3339 `YYYY-MM-DDTHH:MM:SSZ`, real calendar time. |
| `fetched_at` | Strict UTC RFC 3339 `YYYY-MM-DDTHH:MM:SSZ`, real calendar time; `created_at <= fetched_at <= last_used_at`. |
| `last_used_at` | Strict UTC RFC 3339 `YYYY-MM-DDTHH:MM:SSZ`, real calendar time. |

Formatting written by pscku: canonical compact JSON with the exact key order
above and one trailing `\n`; entry reads accept any strict JSON whitespace but
still reject unknown/duplicate keys, wrong types, `null`, malformed UTF-8, BOM,
and trailing tokens. The entry file must be a regular single-link file owned
by the effective UID with exact mode `0600`; every ancestor directory
(`entries`, `entries/aur-rpc`) must be a real directory owned by the effective
UID with exact mode `0700` and no symlink component.

**Legacy v0.2 compatibility.** Existing top-level files
`entries/<name>.json` using the same `pscku.cache.entry.v1` identifier with
only `schema`, `key`, `digest`, `size`, and optional `created_at` remain
readable by `repair --cache-maintenance`, `cache verify`, and `cache prune`.
They are never created by v0.3 and are not evicted by AUR LRU. A new entry
with missing/extra fields is invalid; the new full record is required under
`entries/aur-rpc/`.

### 3.3 Normalized AUR snapshot blob (`pscku.aur.snapshot.v1`)

The referenced blob is the canonical JSON encoding of one normalized snapshot.
It contains only fields needed to produce `SearchItem`/`InfoItem` results and
to resolve the AUR pkgbase ambiguity:

```json
{
  "schema": "pscku.aur.snapshot.v1",
  "operation": "search",
  "items": [
    {
      "name": "example",
      "pkgbase": "example",
      "version": "1.2.3-1",
      "description": "example package"
    }
  ]
}
```

Field rules:

| Field | Type and validation |
| --- | --- |
| `schema` | Exact string `"pscku.aur.snapshot.v1"`. |
| `operation` | Exact string `"search"` or `"info"`. Must match the operation used to read/validate the entry. |
| `items` | Non-empty JSON array. For `search`: `1..500` items; for `info`: `1..4096` items. Exact duplicate normalized items are removed before sorting. |
| `items[].name` | Valid AUR package name: 1..255 ASCII bytes matching `^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$` (no `/`, `\`, control characters, or leading `-`/`.`). |
| `items[].pkgbase` | Same package-name grammar and bounds; if upstream `PackageBase` is empty, normalization uses `name` (matching v0.2 `packageBase` behavior). |
| `items[].version` | 1..255 bytes matching `^[A-Za-z0-9@._+~:-]{1,255}$`. |
| `items[].description` | `null`, or a non-empty valid UTF-8 string of 1..4096 bytes with no NUL or C0/C1 control characters (U+0000..U+001F, U+007F..U+009F). An upstream empty description normalizes to `null`. |

Snapshot ordering and canonical JSON:

- Items are sorted bytewise by `name`, then `version`, then `pkgbase`, then
  `description` (`null` sorts before any string; string comparison is by UTF-8
  bytes). Exact duplicate rows are discarded before sorting. The resulting
  order is deterministic and MUST be enforced by validation.
- Canonical encoding is UTF-8 without BOM, compact single-line JSON with no
  insignificant whitespace and no trailing newline. Object key order is exactly
  the order listed above (`schema`, `operation`, `items`; item keys `name`,
  `pkgbase`, `version`, `description`). Strings use RFC 8259 minimal escaping
  (quotes/backslash escaped; control characters escaped with the standard
  short escapes or lowercase `\u00xx`; non-ASCII UTF-8 emitted raw).
- Strict decoding rejects unknown fields, duplicate keys, trailing tokens,
  invalid UTF-8/BOM, wrong types, `null` where not allowed, out-of-order or
  duplicate items, and any size/count/string bound violation.
- **Only normalized fields are retained.** Upstream `ID`, `PackageBaseID`,
  `URL`, `URLPath`, `NumVotes`, `Popularity`, `OutOfDate`, `Maintainer`,
  `Submitter`, `FirstSubmitted`, `LastModified`, dependency/license/keyword/
  group arrays, raw HTTP bodies, response headers, ETags, request URLs, query
  terms, and target lists MUST NOT be stored. Unknown upstream fields are
  ignored during normalization and never copied into the snapshot.
- Normalization from `aur.Package`: keep `Name`, `PackageBase` (fallback
  `Name`), `Version`, `Description` (empty -> `null`); reject rows with empty
  `Name` or failing field validation as an upstream schema/parse error.
- The blob must be a regular single-link file owned by the effective UID with
  exact mode `0400`; the complete blob is rehashed and its size checked on
  every read before schema validation. `len(entry_record) + len(blob) <= 8 MiB`.
- Snapshot blobs are content-addressed and may be shared by multiple keys when
  their canonical bytes are identical. Per-entry bounds apply to each entry's
  own record plus blob size; class accounting counts each unique blob once.

### 3.4 Privacy rules

- Entry metadata, lock names, paths, quarantine reason records, lifecycle
  outputs, verify findings, and diagnostics MUST NOT contain raw AUR query
  terms or raw target lists. Entries contain only the opaque key and blob
  digest/size/timestamps.
- Snapshot items necessarily contain returned package names/pkgbases/versions/
  descriptions; they never echo the request term, request URL, headers, or raw
  upstream packet.
- Quarantine reasons are bounded categories/details and never include cached
  content, query terms, target lists, or response bodies.
- The cache remains private user data (`0700`/`0600`/`0400`). A key is a
  SHA-256 of a low-entropy query term; this prevents plaintext terms in
  filenames/metadata but is not cryptographic secrecy against an attacker who
  can read the user's cache and brute-force candidate terms. Do not claim
  otherwise.

## 4. Canonical cache keys

Keys are lowercase 64-hex SHA-256 digests over byte strings. No normalization
other than exact validation/canonical ordering described here is applied.
`uint32be(x)` is a 4-byte big-endian unsigned length/count.

### 4.1 Search keys

AUR search calls the client for each supplied term position, preserving
duplicates and order. Each unique validated term has its own cache key and
snapshot, independent of the other terms and of term order; cache reads, writes,
and touches occur at most once per unique cache key:

```text
preimage =
  ASCII("pscku.cache-key.aur-rpc.v1") || 0x00 ||
  ASCII("search") || 0x00 ||
  uint32be(len(term_bytes)) || term_bytes
key = lowerhex(SHA-256(preimage))
```

`term_bytes` is the exact validated UTF-8/ASCII term from
`aurmeta.ValidateSearchQueries` (2..256 bytes, allowed AUR identifier
characters, not starting `-`/`.`), with no trimming or case folding. Invalid
terms fail validation (exit 2) before key derivation or I/O. Multi-term search
intersects the per-term snapshots in memory by package name (AND semantics)
and never stores the combined query or term list.

### 4.2 Info keys and canonical batches

`aur info` validates 1..256 targets with `aurmeta.ValidateInfoTargets`, then:

1. Deduplicate exact target byte strings.
2. Sort unique targets ascending by byte order.
3. Partition deterministically into ordered batches, preserving sorted order,
   using the v0.2 batching limits: at most 100 names per batch and encoded
   multiinfo query length at most 4000 bytes including the fixed
   `/rpc/v5/info?` prefix and `arg[]` URL encoding; a single valid name always
   makes progress in its own batch.
4. Each batch has one cache key derived from its canonical ordered names:

```text
preimage =
  ASCII("pscku.cache-key.aur-rpc.v1") || 0x00 ||
  ASCII("info") || 0x00 ||
  uint32be(len(batch_names)) ||
  for each name in batch_names:
    uint32be(len(name_bytes)) || name_bytes
key = lowerhex(SHA-256(preimage))
```

Order-independence and deduplication mean the same exact target set produces
the same batch keys regardless of operand order or duplicate operands.
Different target lists that partition into the same canonical batch share that
batch entry. No raw target appears in the key path/metadata. The snapshot for
an info batch contains the normalized rows returned for that batch; resolution
(missing `package.not_found` and multi-pkgbase `choice.required`) is performed
across all batch snapshots using the existing `aurmeta` resolution rules and
the canonical unique targets. Info snapshots are committed only after all
requested targets resolve successfully (no negative/partial caching).

Search and info keys are domain-separated by both the literal operation token
and length-prefixed encoding; a search key can never collide with an info key.

## 5. Freshness, online, offline, and failure semantics

### 5.1 TTL and clock handling

For a valid entry with `fetched_at`:

```text
if now < fetched_at:                 clock_rollback = true; NOT fresh
else age_seconds = floor((now - fetched_at) / 1s)
     fresh = age_seconds < 300
```

- Online: a valid fresh entry is reused without network access. An entry at
  `age_seconds >= 300`, or any clock-rollback entry, is expired and MUST be
  refreshed online before returning data, unless a transport-only failure
  allows the bounded stale fallback in 5.3.
- Clock rollback (`now < fetched_at`) is never presented as fresh. Online
  refresh is attempted; transport-only fallback, offline replay, and online
  hit handling mark `stale:true` and `age_seconds:null`. Touch is skipped on
  rollback. A successful new fetch writes `created_at = fetched_at =
  last_used_at = now`; cross-entry timestamp monotonicity is not required.
- Offline: TTL is irrelevant; a valid entry is replayed stale regardless of
  age. Non-negative age is still reported when `now >= fetched_at`.

### 5.2 Online lookup, fetch, and commit

`aur search`, `aur info`, and the explicit `--source aur` AUR class perform,
for each validated key:

1. Validate input/options first (usage errors, exit 2) before any cache or
   network access.
2. Validate/read the cache read-only (semantics identical to offline read,
   except that an absent cache root is a miss). Entry, blob, snapshot schema,
   bounds, path binding, ownership/mode, and digest/size integrity are checked.
   A missing or invalid/corrupt entry is a miss: it is never returned, never
   used as a fallback, and is not quarantined by this read path.
3. If a valid entry is fresh, reuse it with `offline:false, stale:false`.
   The online hit MAY update `last_used_at` to `now` when
   `now - last_used_at >= 60s` and `now >= fetched_at`, using an atomic entry
   rewrite under the lock rules of section 7; otherwise no write occurs.
4. If absent/expired/rollback, perform the live AUR RPC request without holding
   any cache lock across network I/O. On success, normalize to the strict
   snapshot schema. Only successful non-empty result snapshots are eligible to
   be cached. Info batches are committed only after the complete info
   resolution succeeds.
5. On successful fetch, commit the snapshot blob then entry atomically under
   the exclusive maintenance lock and cap/eviction rules of sections 6 and 8.
   Return fresh data with `offline:false, stale:false` and the new
   `fetched_at`.
6. On failure, apply section 5.3. Never return partial search/info results on
   failure.

Online cache write/commit errors are fail-closed: lock busy maps
`environment.lock_busy` (exit 3), unsafe paths map `environment.permission`
(exit 3), and I/O/fsync/rename/cap failures map `io.error` or `cache.limit`
(exit 1). Do not silently return unpersisted success or bypass an unsafe cache
root. If a previous valid entry existed and an online refresh succeeds in
fetching but fails to commit, the command fails rather than pretending the
refresh committed.

For global `search`/`info` with `--source auto`: online AUR handling uses the
same cache-backed AUR class. Upstream AUR query failures become envelope
warnings/skips (with the auto failure retained for unresolved `info` targets),
but cache commit/touch errors, `cache.limit`, unsafe cache root/layout
(`environment.permission`), and context cancellation are fatal whole-command
errors rather than warnings. Offline auto retains the existing class policy:
valid cache entries may contribute AUR items/freshness; a missing/corrupt AUR
entry does not add a fifth failure mode beyond existing auto warning/skip
behavior for `search` (warning `source.unavailable`) and the existing
unresolved-target `offline.metadata_unavailable` behavior/details for `info`.
Offline explicit `--source aur` and `aur search`/`aur info` fail
`offline.metadata_unavailable` (exit 3) on any missing/corrupt entry.

`aur review` and `aur build` do not use this cache: they resolve pkgbase over
live AUR RPC only, fail offline `source.unavailable` (exit 3), and never read,
write, or fall back to advisory cached metadata.

### 5.3 Failure classification and stale fallback

Only a **transport-only failure** may trigger stale fallback, and only when a
valid existing entry for the same key exists (expired or clock-rollback; fresh
entries would already have been reused).

| Failure class | Examples | Fallback allowed? | Result |
| --- | --- | --- | --- |
| Transport-only | DNS resolution failure, connection refused/reset/unreachable, network timeout, EOF/reset/read failure while obtaining the response body, before any JSON is parsed | Yes, to a valid stale entry: `offline:false, stale:true`; preserve old `fetched_at`; age computed or `null` on rollback; no rewrite of entry | If no valid stale entry: existing `upstream.failed` (exit 1) mapping. |
| HTTP/RPC/API error | non-2xx HTTP status, RPC `type:"error"`/API message, unsupported RPC version/type, query-too-small/too-many results API errors | No | Existing mapped error (`usage.invalid_argument` 2 or `upstream.failed` 1). |
| Parse/schema | malformed JSON/envelope, missing package name, invalid package/version/description, snapshot normalization failure | No | `upstream.failed` (exit 1). |
| Result/response limit | search >500 results, response body too large, snapshot items > limits or snapshot/entry > bounds | No | Existing result-limit mapping (`usage.invalid_argument` 2 for search cap; `upstream.failed` 1 for oversized response/snapshot bounds). |
| Integrity/TLS | TLS certificate/hostname verification error, signature/TLS protocol failure, cached blob digest/size mismatch, snapshot schema mismatch, entry path/key mismatch | No | Integrity/cache error is never served or used as fallback. Cache read invalid -> miss/refetch online; offline -> `offline.metadata_unavailable` 3. TLS/TLS-verification -> existing upstream error, no fallback. |
| Local validation/cancellation | invalid operands, invalid config, user cancellation | No | Existing usage/config/cancelled mappings. |

Rules:

- On transport-only fallback, do not update `last_used_at`, do not write the
  cache, and do not turn the fallback into fresh data. The result freshness is
  `offline:false, stale:true`.
- On non-transport failure, never inspect or return a stale entry; fail the
  whole search/info command. No error/negative cache entry is created.
- A valid cache entry is never quarantined or modified by a read/failure path.
- **No negative/error caching:** empty search results (`items` length 0),
  `package.not_found`, `choice.required`, HTTP/API errors, malformed/oversized
  responses, result-limit errors, and transport failures MUST NOT create or
  refresh entries. Search snapshots require `1..500` items; info snapshots are
  committed only after full successful resolution and require non-empty rows.

### 5.4 Offline mode

Offline metadata commands (`aur search --offline`, `aur info --offline`,
explicit `--source aur --offline`, or effective config offline):

1. Make zero network calls. No client request, DNS lookup, socket, or network
   construction is performed; the AUR client MUST NOT be invoked.
2. Read the cache read-only with zero filesystem writes: no cache/state/lock
   directory creation, no lock file creation, no temp files, no `last_used_at`
   update, no quarantine, no `usage.json` update. If the persistent `.lock`
   already exists, open it without creating and acquire a shared flock for the
   duration of the read; if absent, proceed with atomic-read validation.
3. For every required key, validate entry metadata, referenced blob digest and
   size, snapshot schema/bounds/operation, ownership/mode/no-symlink, and path
   binding. Replay valid data with freshness `offline:true, stale:true`,
   `fetched_at` from the entry, `revision:null`, and age computed per 5.5.
4. If any required entry/blob is missing or corrupt/invalid, fail the explicit
   metadata command with `offline.metadata_unavailable` (exit 3), details
   include `operation` (`"aur.search"`/`"aur.info"`), `offline:true`, and do
   not leak query terms/targets. Do not return partial items. Unsafe cache
   root/directory/lock layout (symlink, wrong owner/mode) remains a fail-closed
   `environment.permission` (exit 3) error, not a cache miss.
5. A valid cached info snapshot that resolves with ambiguity/missing target
   uses the existing `choice.required` (5) / `package.not_found` (4) mapping;
   missing cache entries/blobs are `offline.metadata_unavailable` (3).

### 5.5 Freshness output

AUR success data keeps the existing `freshness` array shape and emits exactly
one `DataFreshness` entry for the AUR source:

```json
{"source":{"kind":"aur","id":"aur"},"offline":false,"stale":false,"fetched_at":"2026-12-21T00:00:00Z","revision":null,"age_seconds":12}
```

For multi-term search or multi-batch info, aggregate across all snapshots used:

- `source`: `{"kind":"aur","id":"aur"}`; `revision`: `null`.
- `fetched_at`: earliest (oldest) `fetched_at` among used snapshots.
- `offline`: true iff effective offline mode.
- `stale`: true if offline, OR any used snapshot came from transport-only
  fallback, OR any used snapshot had `now < fetched_at` (clock rollback);
  otherwise false.
- `age_seconds`: non-negative integer age of the oldest `fetched_at` when no
  used snapshot has `fetched_at > now`; `null` if any used snapshot clock
  rolled back or no timestamp exists.

Cached online reuse (fresh) is `offline:false, stale:false`. Online transport
fallback is `offline:false, stale:true`. Offline replay is
`offline:true, stale:true`.

## 6. Capacity, admission, and eviction

### 6.1 Accounting

The AUR metadata class charge is:

```text
class_bytes = sum(size of entries/aur-rpc/*.json valid entry records)
            + sum(size of unique snapshot blobs referenced by valid aur-rpc entries)
```

- Snapshot blobs shared by multiple keys are counted once in `class_bytes`;
  per-entry bounds still apply to each entry.
- Corrupt/invalid entries are not counted as valid class bytes but their files
  remain on disk until `cache prune` or repair quarantines them; status reports
  them honestly.
- Orphan blobs are not attributed to the AUR class (they may be external or
  crash leftovers) and are reclaimed only by `cache prune` or
  `repair --cache-maintenance` under state reference protection.
- Limits: `class_bytes <= 268435456` (256 MiB) and each entry's
  `entry_record_bytes + blob_size <= 8388608` (8 MiB), with
  `entry_record_bytes <= 16384`. New entry record or snapshot bound violations
  fail closed: never publish, never fall back to stale, no partial entry.
  `cache.limit` (exit 1) details are bounded to `operation` (`aur.search`/
  `aur.info`), `limit` (`entry_record`/`entry`/`class`/`scan`), `cap_bytes`, and
  `required_bytes`; `scan` uses `cap_bytes:10000` and the observed online
  accounting entry count as `required_bytes`.

### 6.2 Online commit admission and eviction

All commit/eviction work for an online refresh occurs under the exclusive
cache maintenance lock (section 7), without holding it during network I/O:

1. Re-validate the new entry/snapshot bounds in memory. Fail closed if the
   combined per-entry size exceeds 8 MiB.
2. Publish the immutable snapshot blob via temp+fsync+0400+rename+dir fsync
   (`PutExpect` semantics: verify digest/size; an existing known-good blob is
   preserved; an existing corrupt blob at the same digest path is quarantined
   under the blob lock before replacement). If another process already
   published the same valid blob, reuse it.
3. Compute the projected class charge after replacing key K (subtract old K's
   record and any old snapshot blob that becomes unreferenced; add the new
   record and new blob if not already referenced). If projected charge
   exceeds 256 MiB, evict valid AUR entries in LRU order until it fits:
   ascending `last_used_at`, then `fetched_at`, then `key` bytewise. Never
   evict legacy/external entries or any non-`aur-rpc` metadata. Online
   eviction removes entry metadata files first and their directory entries are
   fsynced; it does **not** delete blobs (blob reclamation is deferred to
   prune/repair so external-source/source-state protection is always checked
   with a state reference snapshot). If the cap still cannot be satisfied,
   fail `cache.limit` (exit 1) with no new entry published.
4. Publish the new entry record to `entries/aur-rpc/<key>.json` atomically
   (temp+fsync+0600+rename+`entries/aur-rpc` dir fsync). Blob durability
   precedes entry visibility. If replacing an existing entry, the atomic
   rename replaces it; fsync failure is a commit failure, not a warning.
5. Never delete external-source protected blobs in this path. Crash after
   blob publish/before entry leaves an orphan blob (safe); crash during
   eviction before entry publish loses cache entries only (safe).

### 6.3 LRU and protection rules

- LRU order uses explicit `last_used_at` in entry metadata (never filesystem
  `atime`). `last_used_at` is refreshed on online hits at most once per
  `LastUsedTouchInterval` (60 s), and set to commit time on successful
  refresh; offline replay and transport fallback do not touch it.
- Ties sort by `fetched_at` then key bytewise for deterministic eviction.
- All valid `aur-rpc` entries are disposable and eligible for LRU eviction.
  No AUR entry is pinned by durable state.
- Blob deletion is allowed only for canonical blobs that are not referenced by
  any remaining valid cache entry AND not protected by the state reference
  snapshot (accepted external source `manifest_blob`/`signature_blob`,
  unresolved-operation artifacts, active pins/leases). External-source
  protected blobs, including blobs shared by digest with an external state
  reference, MUST NEVER be evicted or deleted by online eviction, prune, or
  repair.
- `cache prune` has the state reference snapshot and may reclaim evicted/orphan
  blobs only after that protection check; online commit never deletes blobs.

## 7. Locking, atomicity, and crash consistency

### 7.1 Lock inventory and ordering

Existing persistent advisory `flock` files and local-filesystem assumptions
apply; lock files are never unlinked, are single-link regular `0600` files
owned by the effective UID, no symlink, and reject special mode bits.

| Lock | Path | Mode and duration | Protects |
| --- | --- | --- | --- |
| Global cache maintenance | `<cache>/pscku/v1/.lock` | Shared for online cache reads/hits, offline replay (existing lock only), `cache status`, `cache verify`; exclusive for online refresh commit/eviction, `cache prune` real execution, `repair --cache-maintenance` | Prevents prune/repair from racing reads, commits, and touches. |
| Per-entry | `<cache>/pscku/v1/locks/entry-<key>.lock` | Exclusive only for the short atomic `last_used_at` touch update; held under shared global lock | Prevents lost `last_used_at` updates/torn read-modify-write. |
| Per-blob | `<cache>/pscku/v1/locks/blob-<digest>.lock` | Existing `internal/cache` short lock for blob finalize/quarantine/replace | Prevents concurrent replacement/quarantine of one digest. |
| State | `<state>/pscku/v1/locks/state.lock` | Brief exclusive snapshot lock for repair; prune opens existing lock read-only/never creates it (section 8.4) | Consistent durable-state reference snapshot. |

Ordering rule: acquire the global maintenance lock first (shared or
exclusive), then at most one inner lock (`entry-*`, `blob-*`, or state lock)
while the caller holds no other inner lock; release inner before next. Never
hold any cache/state lock across network I/O, prompts, or long scans. Exclusive
maintenance excludes all shared readers; shared maintenance excludes
prune/repair/commit.

- Lock acquisition uses nonblocking `flock` plus bounded wait
  (`LockWait = 2s` default), handling `EINTR`/`EWOULDBLOCK`; timeout/cancel maps
  `environment.lock_busy` (exit 3). Never delete/ignore a persistent lock or
  bypass lock failure.
- Online cache root/dir/lock creation/validation uses `0700` dirs, `0600`
  locks, exact owner euid, no symlink. `cache status`, `cache verify`, offline
  replay, and `cache prune --dry-run` MUST NOT create the cache root,
  directories, or lock files; they open existing paths only. If `.lock` exists
  they validate and take shared flock; if absent they proceed without creating
  it. Real prune may create/validate the persistent cache `.lock` only inside
  an existing private cache root; it does not create the cache root.
- Repairs and prune acquire only the exclusive global cache lock and release
  it around state snapshot as described; state lock is never held across cache
  scanning/deletion.
- Advisory locks coordinate cooperative pscku processes only; integrity
  checks and strict validation, not locks, defend cached data.

### 7.2 Atomic write protocol

For every blob, entry record, and lock metadata replacement:

1. Create a unique same-filesystem temp file in `tmp/` or target directory
   using `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC` with mode `0600`, fchmod exact
   mode (defeats umask), write complete bytes, check write errors.
2. `fsync` the temp file; close and check close errors.
3. Atomically `renameat` into the fixed destination path (never follow
   symlinks; directory fds rooted at cache root; `EXDEV`/cross-fs failure is an
   error).
4. `fsync` the destination directory (parent fsync for new directories).
5. On any error remove the temp file (when possible) and report failure; never
   expose partial bytes. `fsync`/rename failures fail the commit.

Ordering for a new snapshot: blob durable (file fsync + blob shard dir fsync)
before entry rename + entries dir fsync. State is never modified by AUR cache
operations. For deletion/eviction, remove entry metadata first and fsync its
directory; delete blob only second (prune/repair with protection) and fsync
blob shard. A crash leaves an orphan blob, never a resolvable entry pointing
at a missing/partial blob.

Crash-window behavior:

| Crash point | On-disk result | Behavior |
| --- | --- | --- |
| During blob/entry temp write | temp leftover only | Never visible; prune/repair removes temp. |
| After blob publish before entry | orphan blob | Not resolvable; prune/repair reclaims after protection check. |
| After entry publish | durable blob + entry | Valid if fsyncs completed; otherwise verification catches and reports; never partial. |
| During eviction | entry removed, blob possibly orphan | Safe; retry/prune reclaims; no dangling entry. |
| During prune removal | entry removed before blob; per-file operations atomic | Orphan blob safe to reclaim; command may return `io.error` on failure, retry idempotent. |

## 8. `cache` command group

### 8.1 Grammar, options, and common rules

```text
pscku cache status [options]
pscku cache verify [options]
pscku cache prune [--dry-run] [options]
```

- Command paths are canonical `"cache.status"`, `"cache.verify"`,
  `"cache.prune"`; no aliases/abbreviations; operands are rejected
  (`usage.invalid_argument`, exit 2); missing subcommand is
  `usage.missing_argument` and an unknown subcommand is
  `usage.unknown_command` (exit 2).
- Accepted common options: `--json`, color options/`NO_COLOR`, `--quiet`,
  `--verbose`, `--no-input`, `-h`/`--help`, `--version`.
- Rejected known options for all cache subcommands include `--offline`,
  `--config`, `--no-config`, `--profile`, `--root`, `--source`, `--yes`,
  `--plan-digest`, and any other operation option not accepted above (the
  complete applicability matrix is in `cache-cli-test-v0.3.md` section 3.2).
  Each is `usage.unsupported_flag` (exit 2); unknown options are
  `usage.unknown_flag` (exit 2). All cache subcommands reject `--offline`
  because they never use the network and never read config/profile/registry
  files or `PSCKU_CONFIG`, `PSCKU_PROFILE`, or `PSCKU_OFFLINE`. No config is
  loaded by cache commands. `--dry-run` is accepted only by `cache prune`; on
  status/verify it is an unsupported flag (`usage.unsupported_flag`, exit 2).
- No network access, no elevation, no pacman/db.lck access, no state
  modification, no approvals/consents/keyrings/source-state writes. `cache
  status`/`cache verify` never read config/registry/state; `cache prune` (real
  and `--dry-run`) reads durable state references read-only through a bounded
  snapshot and may shared-open an existing state `locks/state.lock` read-only,
  releasing it before cache scanning, but never writes/modifies/deletes state.
- `cache status` and `cache verify` are read-only: euid-0 follows the existing
  root read-only admission rule (all accessed paths root-owned, not
  group/world-writable, no symlink; otherwise `policy.root_execution_denied`,
  exit 5 before reads). `cache prune` is mutating for root purposes **even
  with `--dry-run`**: euid 0 fails `policy.root_execution_denied` (exit 5)
  before path/config/cache/state reads.
- JSON output follows `pscku.output.v1`; diagnostics/warnings/prompts go to
  stderr; human output goes to stdout (plan/prompt on stderr). Errors use
  bounded/sanitized details with no cached content, query terms, or targets.

### 8.2 `cache status`

Read-only bounded scan. No creation/modification of directories, files,
locks, temp, quarantine, `last_used_at`, or `usage.json`; no network; no hash
verification/snapshot schema validation (it reports counts, not integrity
claims). It validates the cache root/known directories are private real
directories owned by euid (`0700`) with no symlink; unsafe root/known
directory fails `environment.permission` (exit 3). If `.lock` exists it must
be a valid private lock file and is opened shared without creating; if absent
no lock is created. Symlinks inside are not followed and are counted/skipped
honestly in `other` or invalid counters.

Success JSON `data` (exit 0; absent cache is success with `exists:false` and
zero counts):

```json
{
  "exists": true,
  "truncated": false,
  "scanned_entries": 42,
  "scan_limit": 10000,
  "classes": {
    "aur_rpc": {
      "entries": 4,
      "entry_bytes": 1024,
      "valid_entries": 4,
      "invalid_entries": 0,
      "referenced_blobs": 4,
      "referenced_blob_bytes": 8192,
      "missing_blobs": 0,
      "total_bytes": 9216,
      "cap_bytes": 268435456,
      "max_entry_bytes": 8388608,
      "over_cap": false
    }
  },
  "areas": {
    "blobs": {"files": 8, "bytes": 16384},
    "entries": {"files": 4, "bytes": 1024},
    "tmp": {"files": 0, "bytes": 0},
    "quarantine": {"files": 0, "bytes": 0},
    "locks": {"files": 1, "bytes": 0},
    "other": {"files": 0, "bytes": 0}
  },
  "total_files": 13,
  "total_bytes": 17408
}
```

Semantics:

- The walk stops at `scan_limit = 10000` directory entries or depth 16, sets
  `truncated:true`, and preserves counts as lower bounds; it MUST NOT claim
  complete totals when truncated. `scanned_entries` is the actual visited
  entry count.
- `classes.aur_rpc.entries` counts all direct entries under
  `entries/aur-rpc/` (files, symlinks, directories, other; any name).
  `valid_entries` counts those passing strict entry metadata validation
  (exact layout/mode/owner/single-link/no special bits, canonical
  `<64hex>.json` key binding, schema, bounds, timestamps) regardless of blob
  presence; `entry_bytes` sums only their JSON record bytes; `invalid_entries`
  = `entries - valid_entries`. `referenced_blobs` counts unique digests from
  valid entries whose canonical blob exists as a private `0400` single-link
  euid-owned regular file with no special bits (lstat only, no hashing);
  `referenced_blob_bytes` sums those existing blob logical sizes;
  `missing_blobs` counts unique referenced digests whose blob is absent or
  invalid. `total_bytes` = `entry_bytes + referenced_blob_bytes`; `over_cap` =
  `total_bytes > cap_bytes` (a lower bound when `truncated:true`).
- `areas` counts regular files by area (`entries` includes both legacy and
  AUR entries, `blobs` includes all blobs, etc.); hard-linked files are counted
  once by device/inode; `total_files`/`total_bytes` sum unique regular files.
  Symlinks and unexpected types are not followed; they are skipped/recorded in
  `other` where safe.
- Status never returns `cache.corrupt` for findings; findings are reflected in
  counts/truncation and exit is 0. Unsafe layout errors fail closed.

### 8.3 `cache verify`

Read-only full integrity verification of the cache tree. No writes, no
quarantine, no deletion, no cache/state/lock creation; network none. If
`.lock` exists, take shared flock without creating; if absent proceed. If the
cache root is absent, success with `exists:false` and zero checks. Unsafe root
itself fails `environment.permission` (exit 3). Unsafe entries/directories
inside produce findings and the error below.

Checks:

1. Known directory layout/modes (`blobs`, `blobs/sha256`, shards, `entries`,
   `entries/aur-rpc`, `tmp`, `quarantine`, `locks`, `workspaces`, `git`)
   private/regular/no symlink; unexpected types/symlinks are findings, never
   followed. `tmp`, `quarantine`, `workspaces`, and `git` are validated at
   top-level directory metadata only: verify does not descend their contents
   and does not count them toward verify scan limits/findings. Status retains
   bounded full-tree area accounting, and prune uses closed allowlists and
   bounded recursion for the areas it can delete.
2. Every canonical blob `blobs/sha256/<2hex>/<62hex>`: regular single-link
   owner euid mode `0400` with no special bits; fully rehash and compare
   SHA-256 to path digest; malformed/non-canonical names/types are findings.
   Count total logical bytes of canonical blobs actually hash-checked against
   `LifecycleMaxReadBytes = 1 GiB` (`VerifyMaxBytes` denotes the same bound).
3. Every entry record under `entries/`:
   - legacy top-level entry: strict legacy v0.2 validation (schema, key,
     digest, size>=0, optional created_at), referenced blob exists canonical
     with matching size/digest;
   - `entries/aur-rpc/<key>.json`: full v0.3 entry validation (section 3.2),
     key equals filename, blob exists canonical with matching digest/size,
     per-entry combined size <= 8 MiB; then strict snapshot decode/schema/
     bounds/operation validation (section 3.3) and blob hash checked in step 2;
   - other names/subdirectories/symlinks/unexpected files are findings; no
     unknown file is followed or modified.
4. Does not report valid unreferenced blobs as findings: external
   manifest/signature blobs are referenced only by durable state, not entries.
   It does not read/modify state or approvals.
5. Scan stops at `LifecycleMaxScanEntries = 10000` entries / depth 16 or
   `LifecycleMaxReadBytes = 1 GiB`; any limit hit makes the scan incomplete
   and is an error (`incomplete_scan:true`), never a silent truncation.

Clean success JSON `data` (exit 0):

```json
{
  "exists": true,
  "verified": true,
  "checked_entries": 4,
  "checked_blobs": 8,
  "checked_bytes": 16384,
  "scanned_entries": 32
}
```

`checked_entries` counts entry candidates inspected (legacy top-level and
`entries/aur-rpc` including invalid), `checked_blobs` counts canonical blobs
actually hash-checked, `checked_bytes` counts only their logical bytes (16384
here, not entry bytes), and `scanned_entries` counts visited directory
entries.

If any finding exists or the scan is incomplete, return envelope `ok:false`,
`data:null`, exit `1`, error code `cache.corrupt`, with `details`:

```json
{
  "incomplete_scan": false,
  "scanned_entries": 32,
  "scan_limit": 10000,
  "checked_entries": 4,
  "checked_blobs": 8,
  "checked_bytes": 16384,
  "findings": [
    {"code": "blob_digest_mismatch", "path": "blobs/sha256/ab/<62hex>", "message": "blob digest does not match path", "digest": "<64hex>"}
  ],
  "findings_truncated": false
}
```

Finding codes (closed set): `entry_invalid_json`, `entry_schema`,
`entry_key_mismatch`, `entry_bounds`, `entry_blob_missing`,
`entry_blob_size_mismatch`, `blob_invalid_name`, `blob_unsafe`,
`blob_digest_mismatch`, `snapshot_invalid_json`, `snapshot_schema`,
`snapshot_bounds`, `unexpected_entry`, `unsafe_symlink`, `layout_unsafe`.
Findings are deterministically ordered by path then code; list capped at 256
with `findings_truncated:true` while still returning `cache.corrupt` exit 1.
Messages/paths contain no cached package descriptions, request terms, or raw
file content.

### 8.4 `cache prune`

`pscku cache prune` removes disposable pscku cache garbage and evicts oldest
AUR entries to the fixed cap. It never creates or modifies pacman files,
durable state, approvals, consents, keyrings, source state, source-protected
blobs, workspaces, git, `usage.json`, or unknown cache kinds, and it never
modifies or removes existing lock files. The only lock exception is that real
(non-dry-run) prune may create or open the persistent cache `.lock` inside an
existing private cache root as specified below; `--dry-run` never creates
locks. Both real and `--dry-run` prune take only a bounded read-only
state-reference snapshot and may open an existing state `locks/state.lock`
shared read-only (never create it), releasing it before cache scanning.

CLI/consent rules:

- `--dry-run` produces a read-only plan: no writes, no directory/lock/temp
  creation, no state lock creation, no prompt, no TTY required. It uses a
  bounded read-only state reference snapshot (shared existing state lock only
  if present, released before cache scanning; same validation/fail-closed rules
  as repair) and reports the same summary fields as real prune.
- Real prune (without `--dry-run`) requires an interactive stdin+stderr TTY
  and `--no-input` is refused. Non-TTY/`--no-input` fails `consent.required`
  (exit 5) before scanning cache/state content. After a read-only preview, it
  prints the planned summary to stderr and prompts default **No**
  (`Prune pscku cache (...)? [y/N]`); only `y`/`yes` proceeds; anything else,
  EOF, or decline fails `cancelled` (exit 5) with no changes. `--yes` is not
  accepted (exit 2).
- euid-0 refusal happens before path/state/cache reads for both dry-run and
  real prune (`policy.root_execution_denied`, exit 5).
- Real execution, after confirmation:
  1. If the cache root exists, validate it and acquire the **exclusive**
     `<cache>/pscku/v1/.lock` (2 s bounded wait; busy ->
     `environment.lock_busy` exit 3). Create/validate `.lock` only inside an
     existing private cache root; do not create the cache root. If the cache
     root is absent, return success with `exists:false`/zero summary without
     creating anything.
  2. Take the state reference snapshot **read-only**: open and flock the
     existing `<state>/pscku/v1/locks/state.lock` if present (never create
     it), validate/scan state records under the same fail-closed rules as
     `repair --cache-maintenance` (corrupt state/source state ->
     `state.corrupt` exit 1; unsafe permissions -> `environment.permission`
     exit 3), compute protected digests/workspaces using bounded streaming
     directory enumeration, release state lock before scanning cache. Never
     write state, state lock files, or approvals. If state lock is absent, the
     snapshot is a bounded read-only scan of atomically replaced state records;
     prune holds the exclusive cache lock, which also excludes external-source
     commits. Incomplete snapshot bounds fail closed as `cache.corrupt` with
     the observed state `scanned_entries` and scan/read limits.
  3. Recompute the plan under the lock using the fresh state references; if
     the bounded scan cannot complete (entry/depth/read limit exceeded) fail
     `cache.corrupt` exit 1 before any deletion with details including
     `operation:"cache.prune"`, `incomplete_scan:true`,
     `scanned_entries`, `scan_limit:10000`, and `read_limit:1073741824`.
     Perform only these action
     classes, never broader than the preview:
     - Remove all recognized temp files/directories under `tmp/` without
       following symlinks (preserve any entry named `db.lck`, consistent with
       repair sentinel protection).
     - Remove all entries directly under `quarantine/`: pscku quarantine
       directories/files including production cache
       `q-<12hex>-<unixnano>-<8hex>` (`cache.Quarantine` emits 8 hex suffix
       chars), legacy cache `q-<12hex>-<unixnano>-<4hex>`, and repair
       `q-<16hex>` entries; unlink symlinks themselves and recurse only
       through real private directories with `openat`/`O_NOFOLLOW`, never
       following link targets.
     - Remove corrupt entry metadata under `entries/` (recognized legacy
       top-level `.json` and `entries/aur-rpc/<key>.json`): strict schema/key/
       path/bounds failure, referenced blob missing/size mismatch, or for
       aur-rpc strict snapshot schema/bounds/operation failure. Also remove
       unsafe symlink/non-regular metadata entries without following them.
       Unknown entry kinds/layouts are left untouched. Prune does not rehash
       live blob contents; corrupt blob bytes referenced by a valid entry are
       left to `cache verify`/repair.
     - Remove orphan canonical blobs under `blobs/sha256/` that are not
       referenced by any remaining valid entry (legacy or new) AND not
       protected by the state reference snapshot. Never delete blobs
       referenced by accepted `pscku.source.state.v1` files, unresolved
       operations, or active pins/leases; count skipped protected blobs.
     - Compute live AUR class bytes (valid aur-rpc entries + unique referenced
       snapshot blobs). If > 256 MiB, evict valid aur-rpc entries in LRU order
       (`last_used_at`, then `fetched_at`, then `key`) until <= cap; delete
       entry metadata first; after eviction remove now-unreferenced,
       non-state-protected snapshot blobs. Never evict non-AUR entries or
       protected blobs.
  4. Immediately before each unlink, real prune revalidates the planned leaf
     identity/type/mode/owner/nlink/size/content digest (non-blob files) and
     re-applies the closed allowlist. Drift or swap aborts `cancelled` with
     reason `plan_changed` (unsafe layout aborts `environment.permission`);
     confirmed items that vanished are skipped and the summary reports actual
     removals. Each deletion uses dirfd-relative unlink/remove without
     following symlinks; fsync affected directories; stop with `io.error` on
     failure (partial idempotent progress allowed; never report success on
     failure). Do not write `usage.json`; `repair --cache-maintenance`
     recomputes it.
- Dry-run uses the same categories/order/protection checks but performs no
  lock creation, state writes, or deletions and requires no TTY confirmation.

Success JSON `data` (exit 0; for dry-run fields are what would be removed; for
real prune fields are actually removed/summary):

```json
{
  "dry_run": false,
  "exists": true,
  "summary": {
    "temp_files": 2,
    "temp_bytes": 123,
    "quarantine_entries": 1,
    "quarantine_bytes": 456,
    "corrupt_entries": 1,
    "corrupt_entry_bytes": 10,
    "orphan_blobs": 2,
    "orphan_blob_bytes": 200,
    "evicted_aur_entries": 3,
    "evicted_aur_entry_bytes": 60,
    "evicted_aur_blob_bytes": 1000,
    "protected_blobs": 2,
    "remaining_aur_entries": 4,
    "remaining_aur_bytes": 9216,
    "remaining_aur_over_cap": false
  }
}
```

Field semantics: `temp_*` and `quarantine_*` removed entries/bytes;
`corrupt_entries`/`corrupt_entry_bytes` corrupt metadata files removed;
`orphan_blobs`/`orphan_blob_bytes` unreferenced blobs removed outside LRU
eviction; `evicted_aur_entries`/`evicted_aur_entry_bytes` LRU entry metadata
removed; `evicted_aur_blob_bytes` snapshot blob bytes removed as a consequence
of LRU eviction; `protected_blobs` counts unique candidate digests skipped
from blob deletion solely because state references protect them
(entry-referenced blobs are not deletion candidates and are not counted);
`remaining_aur_*` post-action live class accounting
(also predicted for dry-run); `remaining_aur_over_cap` true only if cap still
exceeded (should be false after eviction). All fields report actual removals
for real execution and predicted removals for dry-run. Exit 0 even if nothing
to prune. Errors: root 5, consent 5, cancel 5, lock busy 3, unsafe
state/cache paths 3, corrupt state/source state 1, incomplete scan/corrupt
cache 1 (including incomplete state-reference snapshot with observed state
`scanned_entries`), I/O 1.

## 9. Repair integration (`repair --cache-maintenance`)

`pscku repair --cache-maintenance` remains backward-compatible in options,
consent, locking, action records, quarantine format, and `usage.json` schema.
It is not an LRU evictor and does not enforce the 256 MiB class cap; it only
cleans pscku-owned temp/workspaces/orphans/corrupt cache metadata as in v0.2
and quarantines corrupt entries/blobs with `pscku.quarantine.reason.v1`.

Required changes for v0.3 compatibility:

1. **Entry decoding/validation.** Replace the repair-local `CacheEntry` strict
   decoder with the shared `cacheentry` validator and support two shapes:
   - legacy top-level `entries/<name>.json`: exact v0.2 shape/validation
     tolerance (no new required fields, `0600` blobs, RFC3339Nano/offset
     timestamps, legacy key tokens) so existing fixtures and caches remain
     valid;
   - `entries/aur-rpc/<64hex>.json`: full strict v0.3 entry schema (section
     3.2), including `kind`, filename/key binding, timestamps, size/combined
     bounds, and strict metadata (regular single-link euid-owned exact `0600`
     with no special bits, 16 KiB record/8 MiB combined bounds).
   The decoder MUST NOT reject the new `kind`, `fetched_at`, `last_used_at`
   fields as unknown; truly unknown fields/duplicate keys/trailing data still
   quarantine the entry as corrupt (`entry_invalid_json`/`entry_schema`).
2. **Directory safety.** If `entries/aur-rpc` exists, validate it as a real
   private `0700` directory owned by euid with no symlink; symlinked/unsafe
   paths fail closed (`environment.permission`) before mutation. Never follow
   symlinks; existing repair behavior for other known dirs is unchanged.
3. **AUR entry blob protection.** A valid new entry's `digest` is added to the
   entry-reference set exactly like legacy entries. Valid blobs referenced by
   AUR entries are never treated as orphans, even when no external source
   state or pin references them. A referenced corrupt/missing/size-mismatched
   blob quarantines the entry with the existing reasons
   (`referenced_blob_corrupt`, `missing_blob`, `size_mismatch`). Repair does
   not parse snapshot schema/bounds (that is `cache verify`/`cache prune`
   corrupt-metadata classification); it validates entry metadata and
   verifies blob digest+size as before, preserving last-good blobs.
4. **No eviction/cap changes.** Repair preserves all valid AUR entries and
   their referenced blobs, does not evict LRU, and does not delete state or
   external-source-protected blobs. Its state reference snapshot continues to
   protect `pscku.source.state.v1` manifest/signature blobs
   (`protectSourceStateRefs`), unresolved-operation artifacts, and active
   pins/leases. Existing validation of the optional legacy
   `<state>/pscku/v1/sources/locks/` directory is unchanged.
5. **Locks and atomicity.** Repair keeps acquiring exclusive
   `<cache>/pscku/v1/.lock` first, then briefly `<state>/pscku/v1/locks/state.lock`
   for the state reference snapshot, releasing state lock before cache scanning
   and writing `usage.json` atomically. Lock acquisition fails closed on
   non-exact, hardlinked, or special-bit existing locks and only chmods newly
   created lock fds. No network/state content mutations.
6. **Quarantine/reasons/usage unchanged.** Repair quarantines corrupt new
   entries under the same `q-<16hex>` quarantine layout with
   `pscku.quarantine.reason.v1`; reason details never contain query terms or
   cached content. `usage.json` (`pscku.cache.usage.v1`) remains the same
   schema and counts real regular files (automatically includes new entries/
   blobs).

`cache prune` and `repair --cache-maintenance` share state-reference protection
semantics but differ deliberately: prune deletes temp/quarantine/orphan/
corrupt metadata and evicts AUR entries to cap under explicit confirmation;
repair quarantines corrupt metadata/blobs and preserves all valid entries,
never evicting to cap.

## 10. Stable package/API boundaries

New packages own pure contracts and orchestration; `internal/app` owns only
CLI parsing, TTY/consent, JSON/human rendering, and error mapping. No package
imports `internal/app`.

| Package | Responsibility and minimum exported API | Dependencies | Must not |
| --- | --- | --- | --- |
| `internal/cacheentry` (new, pure) | Generic entry schema/layout constants (`SchemaEntryV1`, `KindAURRPC`, `MaxEntryBytes`, `MaxEntryRecordBytes`, `MetadataClassCapBytes`), `Entry` struct, strict `ParseNewEntry(data, kind, key)`, `ParseLegacyEntry(data)`, `EncodeEntry`, `ValidateNewEntry`, `EntryRelPath(kind, key)`, key/kind/timestamp/path helpers. No I/O. | stdlib only | Touch filesystem, network, or AUR package logic. |
| `internal/aurcache` (new) | AUR cache domain types/constants (`SnapshotSchemaV1`, `KeyDomainV1`, `AURRPCOnlineTTL`, item bounds), `Snapshot`/`SnapshotItem`, `SearchKey(term)`, `InfoBatchKey(batch)`, `CanonicalInfoBatches(targets)`, `NormalizeSearch(rows)`, `NormalizeInfo(rows)`, canonical `EncodeSnapshot`/strict `DecodeSnapshot(expectedOp)`, `IsTransportOnly(err)` classification (using `aur` typed transport errors), read-only `Store.Lookup/Load`, `Store.Commit` (exclusive lock/cap/atomic), `Store.Touch`, `Service.Search/Info` (TTL/offline/fallback/aggregation). | `internal/cacheentry`, `internal/cache`, `internal/locks`, `internal/aurmeta`, `internal/aur`, stdlib | Touch state/approvals/source state, config, pacman, or mutate cache on read/offline/fallback. |
| `internal/cache` (extend) | Existing blob store + new read-only no-mutation view/open/verify APIs (no quarantine, no directory creation) used by offline/status/verify; existing atomic blob publication helpers reusable by commit. | stdlib, `paths` contracts | Change v0.2 blob semantics or touch external state. |
| `internal/locks` (extend) | Existing `Manager` plus bounded shared/exclusive global maintenance lock and state lock acquisition, and open-existing-read-only shared lock mode (no create) for status/verify/offline. Persistent lock file validation. | stdlib | Unlink lock files or create locks for read-only callers. |
| `internal/cacherefs` (new, extracted from `repair`) | Read-only durable-state reference snapshot: accepted external source `manifest_blob`/`signature_blob`, unresolved-operation artifacts, active pins/leases/workspaces; fail-closed validation of state/source-state/locks directory. `SnapshotReadOnly(ctx,stateRoot,now,limits)` and `SnapshotUnderExistingStateLock(...)`. | `internal/externalsource`, state parsers/limits, stdlib | Write/modify state, create state locks when read-only caller; return stale or partial refs. |
| `internal/cachemanage` (new) | Read-only `Status(ctx, cacheRoot, Limits) (StatusReport, error)`, `Verify(ctx, cacheRoot, Limits) (VerifyReport, error)` (findings returned as typed error `ErrCorrupt` with details), `PreviewPrune(ctx, cacheRoot, stateRoot, now, Limits) (PruneSummary, error)` (zero-write), and `Prune(ctx, cacheRoot, stateRoot, now, Limits) (PruneSummary, error)` (acquires exclusive cache lock + read-only state refs, re-plans, deletes per section 8.4). Uses shared entry/snapshot validators. | `cacheentry`, `aurcache` (snapshot validation), `cache`, `cacherefs`, `locks`, stdlib | Network, TTY/prompt, JSON/CLI formatting, state/pacman mutation, lock creation for read-only operations. |
| `internal/aur` (extend) | Classify network/transport failures separately from API/parse/TLS/limit errors (e.g., exported `TransportError`/`IsTransportOnly`), without changing successful RPC parsing or limits. | stdlib | Change endpoint, limits, response schema, or fallback policy. |
| `internal/aurmeta` (extend minimally) | Reuse existing validation, normalization helpers, resolution/error mapping; expose pure row normalization/resolution helpers needed by `aurcache`; keep package free of cache/network/state I/O. | `internal/aur` | Import cache/store or perform I/O. |
| `internal/repair` (modify) | Consume `cacheentry` for legacy+new entries, delegate state refs to `cacherefs`, preserve v0.2 behavior/actions/usage/locks/quarantine for cache maintenance. | `cacheentry`, `cacherefs`, existing; no `cachemanage`/`aurcache` | Evict LRU/enforce cap, parse snapshot schema, alter state or source protection. |
| `internal/app` + `internal/cliargs` + `internal/errs` (modify) | Wire `cache status|verify|prune` grammar/options/help/read-only/root gates; route `aur search|info` and explicit AUR/auto AUR class through cache-backed service; keep `aur review|build` live-only; add canonical error codes `cache.corrupt` (exit 1) and `cache.limit` (exit 1); map errors without leaking terms/content. | all above | Put cache filesystem logic or snapshot schema in `app`. Update config schema. |

Existing `internal/paths` needs no new config or symlink semantics; callers
derive `entries/aur-rpc` from `Paths.CacheDir`/`Paths.CacheEntriesDir` using
`cacheentry.EntryRelPath`. Root read-only admission for `cache status/verify`
checks the existing cache root/dir/blob paths plus entries path as applicable.

## 11. Work packages and ownership

These packages are sized for parallel implementation with minimal file overlap.

| WP | Scope | Owned files/packages | Depends on |
| --- | --- | --- | --- |
| WP1 | Entry schema/layout/key-path/legacy validation | `internal/cacheentry` (new), unit tests | none |
| WP2 | Read-only cache view/no-quarantine verify + lock helpers | `internal/cache` read-only additions, `internal/locks` additions, tests | none |
| WP3 | Key derivation, canonical snapshot schema/normalization, transport classification | `internal/aurcache` schema/key/normalize files; `internal/aur` transport classification; `internal/aurmeta` pure helpers; tests | WP1 |
| WP4 | AUR cache store/service (TTL/offline/fallback/commit/cap/touch) | `internal/aurcache` store/service files; tests | WP1, WP2, WP3 |
| WP5 | State reference extraction + repair integration | `internal/cacherefs` (new), `internal/repair` updates, existing cache tests preserved | WP1 |
| WP6 | Lifecycle engine status/verify/prune | `internal/cachemanage` (new), tests | WP1, WP2, WP3, WP5 |
| WP7 | CLI wiring, JSON/human output, error codes, docs/help/tests | `internal/app`, `internal/cliargs`, `internal/errs`, command/help tests; later README/usage/changelog updates (not part of this doc task) | WP4, WP6 |

No code in WP1–WP7 is written by this document task. Implementation must not
modify external-source behavior or config schema.

## 12. Acceptance checks

A v0.3 implementation is accepted only when automated tests cover at least:

**Schema, layout, and privacy**

- New entry at `entries/aur-rpc/<64hex>.json` strict-decodes; all required
  fields, key/path binding, ordering of timestamps, combined 8 MiB bound, and
  16 KiB record bound are enforced. Unknown fields, duplicate keys, trailing
  data, nulls, wrong types, malformed UTF-8/BOM, uppercase/short keys, wrong
  kind, oversized record/snapshot, and symlink/wrong-owner/wrong-mode/hardlink
  entries are rejected and never followed.
- Snapshot canonicalization produces byte-identical blobs for reordered input,
  deduplicates exact rows, sorts deterministically, normalizes empty
  description to `null`, rejects raw/unknown fields and out-of-order/duplicate
  items, and enforces name/pkgbase/version/description/count bounds. Extra
  upstream fields are never retained.
- No raw query term or target list appears in entry JSON, paths, snapshot,
  quarantine reason, status/verify/findings, or diagnostics.
- Legacy v0.2 top-level entries remain accepted by repair/verify/prune.

**Keys**

- Search key encoding is exact and case-sensitive; different terms/domains
  produce different keys; info canonical dedup/sort/batch partition yields the
  same batch keys for reordered/duplicated target lists; search/info domain
  separation; invalid input fails before key use/I/O.

**Freshness/online/offline**

- Valid entry at age `<300s` is reused with zero client calls and
  `offline:false, stale:false`; age `>=300s` or clock rollback triggers
  refresh.
- Transport-only failure with valid stale entry returns
  `offline:false, stale:true`, old `fetched_at`, no entry rewrite; without
  stale entry fails mapped error.
- Parse/schema/HTTP/API/TLS/result-limit/oversize failures never fall back and
  never write cache entries; empty search, missing/ambiguous info, and all
  errors are not cached.
- Offline replay makes zero client/network calls, zero filesystem writes
  (snapshot tree unchanged, no dirs/locks/temp/quarantine/last_used/usage
  writes), labels `offline:true, stale:true`; missing/corrupt fails
  `offline.metadata_unavailable` exit 3; unsafe cache path fails
  `environment.permission` exit 3.
- Clock rollback never returns fresh; age is `null`; fallback/offline mark
  stale honestly; aggregate freshness is oldest `fetched_at`, stale if any
  fallback/rollback/offline, age null if any rollback.
- `aur review`/`aur build` never use this cache and preserve offline
  `source.unavailable`.

**Capacity/eviction/atomicity/locking**

- Per-entry cap rejects overshoot without publishing; class cap evicts oldest
  valid AUR entries by `last_used_at`/`fetched_at`/key only; concurrent/shared
  blobs counted once; no external/legacy entry evicted; source-state-protected
  blobs never deleted.
- Fault-injected temp/fsync/rename failures never expose partial blobs/entries;
  blob durable before entry; crash leftovers are safe orphans/temps; entry
  atomic replacement; power-loss ordering verified by fault tests.
- Shared maintenance lock permits concurrent online/offline reads; exclusive
  lock serializes commit/eviction/prune/repair; busy wait maps
  `environment.lock_busy` exit 3; no lock unlink; read-only commands do not
  create lock files; entry lock prevents lost touch updates.

**Lifecycle commands**

- `cache status`: exit 0 for present/absent/truncated/over-cap/invalid entries;
  zero-write tree snapshots; honest lower-bound counts and `truncated:true` at
  scan limits; no hashing/verification claim; no lock creation.
- `cache verify`: clean exit 0; corrupt blob hash, bad entry JSON/schema/key/
  path/ref/size, bad snapshot JSON/schema/bounds, unsafe symlinks/layout all
  return `cache.corrupt` exit 1 with bounded ordered findings; incomplete scan
  returns `cache.corrupt` with `incomplete_scan:true`; zero writes/no
  quarantine/no lock creation; no false orphan finding for state-referenced
  external blobs; validates top-level metadata of `tmp`/`quarantine`/
  `workspaces`/`git` without descending/counting contents toward scan limits or
  findings.
- `cache prune`: `--yes` rejected exit 2; root refused exit 5 before reads
  (including dry-run); non-TTY/`--no-input` `consent.required` 5; default-No
  prompt decline `cancelled` 5 with no changes; dry-run no-prompt/no-write/no
  lock creation; real/dry-run read-only bounded state-reference snapshot
  (shared existing state lock only); real prune exclusive lock + state
  reference snapshot, per-leaf revalidation before unlink with
  `plan_changed`/unsafe-layout abort and actual summary, production 8-hex and
  legacy 4-hex cache quarantine plus repair `q-<16hex>` allowlists; removes only
  temp/quarantine/orphan/corrupt metadata/symlinks and LRU AUR entries to cap;
  preserves
  pacman/db.lck, state/approvals/consents/keyrings/ops/pins/source state,
  source blobs, workspaces/git/existing locks and
  `.lock`/`usage.json`/unknown entries;
  symlinks never followed; corrupt state/source state fails closed with no
  cache changes; idempotent retry; state tree byte-identical after prune.
- `cache status|verify` JSON data fields/exit codes match section 8; `cache
  prune` summary fields match actual deletions.

**Repair**

- All existing repair tests (legacy cache fixtures, locking, source state
  protection, combined actions, usage recomputation) still pass unchanged.
- New aur-rpc entries validate without being mistaken for corrupt; valid
  referenced snapshot blobs are protected from orphan removal; corrupt new
  entry JSON/schema/key/path or missing/size-mismatched blob is quarantined
  with existing reasons; repair does not evict to cap; state/source protection
  and lock ordering remain unchanged.

## 13. Non-goals and explicit exclusions

- No persistent Git cache, bare mirror, object store, or cached AUR checkout.
  `aur review`/`aur build` continue fresh temporary workspaces and network
  resolution; offline review/build still fail `source.unavailable`.
- No offline `aur review`, `aur build`, approval creation, or AUR package
  review from cached metadata. Cached metadata never implies approval.
- No artifact/package download, storage, staging, installation, `aur install`
  support, or helper changes.
- No new configuration keys or schema version; TTL/cap/limits are fixed
  constants, not profile/CLI-configurable.
- No changes to external-source semantics, registry, manifest/signature
  verification, rollback state, offline replay labels, or external blob
  protection. No external-entry eviction.
- No changes to pacman cache/databases/`db.lck`/keyring/log; no deletion
  outside `<cache>/pscku/v1`; no cache for official repositories or pacman
  queries.
- No negative/error/empty-result caching; no conditional HTTP/ETag caching; no
  raw HTTP headers/body retention.
- No general cache budget CLI beyond the fixed AUR class operations; no
  `cache clear`, no configurable eviction policy, no `--yes` for prune, no
  approval/state reset from cache commands.
- No new AUR RPC fields beyond normalized name/pkgbase/version/description;
  no dependency/vote/maintainer metadata cache.
- No cross-user/shared cache, no root cache access beyond existing read-only
  admission, no network-filesystem lock claims.

## 14. Migration and compatibility notes

- v0.2 caches contain no AUR metadata entries. The first v0.3 online `aur
  search`/`aur info` creates `entries/aur-rpc` lazily with `0700`; no migration
  or state reset is required. Clearing the cache or pruning AUR entries does
  not alter approvals, source revisions, pins, consents, or config.
- v0.2 behavior `aur search|info --offline` always failed
  `offline.metadata_unavailable`; v0.3 may succeed if a valid cached entry
  exists, and still fails the same code on a miss/corruption. v0.2 tests that
  assert unconditional offline failure must be updated to cover both replay
  and miss.
- Legacy `entries/<name>.json` records remain readable by repair/verify/prune
  and are never created or LRU-evicted by v0.3. New fields are accepted only
  in the new `entries/aur-rpc/<key>.json` layout.
- `pscku repair --cache-maintenance` remains the backward-compatible repair
  path; `cache prune` is the only explicit deletion/LRU lifecycle command.
  New canonical error codes `cache.corrupt` and `cache.limit` (both runtime
  exit 1) are additive; existing error families/codes/exit statuses are
  unchanged.
- v0.2 `usage.json` is derived and unchanged; lifecycle status/verify/prune do
  not trust or rewrite it. Repair recomputes it with the same schema.
