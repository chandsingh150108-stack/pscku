# pscku v0.3 cache CLI/UX contract and deterministic test strategy

**Status:** Normative CLI/UX and verification companion to
[`cache-offline-v0.3.md`](cache-offline-v0.3.md) for pscku v0.3. It defines the
user-visible `cache` command group, cache-backed AUR metadata behavior, JSON
and human output, error/exit contracts, interaction gates, and the deterministic
acceptance test matrix and release checklist. It adds no implementation code and
does not change the v0.2 contracts where v0.3 does not explicitly extend them.

**Audit-resolution authority:** This document is amended by
[`cache-audit-resolutions.md`](cache-audit-resolutions.md), the normative
audit-resolution appendix for pscku v0.3. That appendix supersedes any
conflicting wording in this document, including its test matrix and release
checklist; provisions it does not contradict remain normative.

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119.
All field names, tokens, byte values, exit statuses, and file paths are
normative. All timestamps are UTC (`YYYY-MM-DDTHH:MM:SSZ`).

**Related contracts:** [`cache-audit-resolutions.md`](cache-audit-resolutions.md)
(authoritative audit resolutions),
[`cache-offline-v0.3.md`](cache-offline-v0.3.md)
(storage schema, keys, TTL, fallback, locking, prune action classes),
[`cli-contract.md`](cli-contract.md) (invocation grammar, JSON envelope, error
families, stream rules, interaction rules), [`security-model.md`](security-model.md),
[`../usage.md`](../usage.md), and the existing tests in
`internal/cliargs`, `internal/app`, `internal/e2e`, `internal/repair`, and
`internal/aurmeta`.

## 0. Contract alignment note

This document and `cache-offline-v0.3.md` are aligned: **all `cache`
subcommands (`status`, `verify`, and `prune`) reject `--offline`** with
`usage.unsupported_flag` (exit `2`), just as `source` subcommands reject it.
Because cache commands never perform network I/O and never read config or
offline environment values, `--offline` is rejected as unsupported rather than
accepted. Section 8.1 of `cache-offline-v0.3.md` and the applicability
matrix in Section 3.2 of this document state the same contract. The two
documents specify the same CLI contract.

## 1. Scope and invariants

1. v0.3 adds a disposable, advisory AUR RPC metadata cache below
   `<cache>/pscku/v1/` and the `cache` lifecycle group:
   `cache status`, `cache verify`, and `cache prune`.
2. Cached AUR metadata is advisory only. It never establishes review,
   approval, build eligibility, an installation source, or trust. `aur review`,
   `aur build`, and `aur install` never read, write, or fall back to this cache.
3. `cache status` and `cache verify` are read-only and zero-write and never
   read config/registry/state or create locks. `cache prune --dry-run` is
   no-write/no-prompt. `cache prune` (real and `--dry-run`) takes only a bounded
   read-only state-reference snapshot and may shared-open an existing state
   `locks/state.lock` read-only (released before cache scanning), but never
   modifies durable state; real `cache prune` requires interactive confirmation
   (+TTY).
4. `cache` commands never load configuration or profiles, never read
   `PSCKU_CONFIG`/`PSCKU_PROFILE`/`PSCKU_OFFLINE` behavior, never perform network
   access, never elevate, never touch pacman databases/`db.lck`/keyring/cache,
   never modify durable state/approvals/consents/keyrings/source state, and
   never write `usage.json`.
5. `aur search`, `aur info`, and the explicit `--source aur` AUR class are
   cache-backed online and replay the cache offline. Global `search`/`info`
   auto-mode keeps existing source-order, warning, and fallback rules, with the
   AUR class using cached/offline data when valid; auto-mode upstream AUR query
   failures become warnings/skips, while cache commit/touch errors,
   `cache.limit`, unsafe cache root/layout (`environment.permission`), and
   context cancellation are fatal whole-command errors. `aur review`/`aur build`
   remain live-only and fail `source.unavailable` (exit `3`) offline.
6. Cache keys, entry/blob validation, privacy rules, fixed caps, and lock
   ordering are owned by `cache-offline-v0.3.md`; the CLI MUST NOT weaken them.
7. No new configuration keys or `pscku.config.v1` changes are introduced.

## 2. Command grammar and help behavior

### 2.1 Invocation grammar

```text
pscku cache status [options]
pscku cache verify [options]
pscku cache prune [--dry-run] [options]
pscku help cache
pscku help cache status
pscku help cache verify
pscku help cache prune
pscku help cache.status
pscku help cache.verify
pscku help cache.prune
```

| Canonical command | Synopsis | Operands | Classification | Help topic |
| --- | --- | --- | --- | --- |
| `cache.status` | `pscku cache status [options]` | none | Read-only, zero-write | `cache.status` |
| `cache.verify` | `pscku cache verify [options]` | none | Read-only, zero-write | `cache.verify` |
| `cache.prune` | `pscku cache prune [--dry-run] [options]` | none | Mutating; read-only preview with `--dry-run` | `cache.prune` |

- Commands use exact lowercase ASCII names; there are no aliases or
  abbreviations. `pscku cache.bogus` is `usage.unknown_command` (exit `2`).
- A missing subcommand (`pscku cache`, with no `--help`/`--version`) is
  `usage.missing_argument` (exit `2`), matching the existing group-path rule
  for `source` and `aur`. An unknown subcommand (`pscku cache bogus`) is
  `usage.unknown_command` (exit `2`) with a close-spelling hint when applicable.
- Any operand on a cache subcommand (`pscku cache status extra`,
  `pscku cache verify -- extra`, `pscku cache prune foo`) is
  `usage.invalid_argument` (exit `2`). `--` does not make an operand legal.
- Options may appear before or after the command path, before `--`; `--` ends
  option parsing. A flag-looking operand after `--` is still validated as an
  operand and rejected.

### 2.2 Help forms and content

All existing help forms apply to the new group:

- `pscku help`, `pscku --help`, `pscku -h`: root help; includes the `cache`
  group line. The existing generic root-help template is unchanged and need
  not list every subcommand at root; the cache summary MAY name
  `status`/`verify`/`prune` (for example `Inspect, verify, or prune the pscku
  cache`).
- `pscku help cache`, `pscku cache --help`, `pscku cache -h`: group help;
  topic `"cache"`, kind group. Usage line
  `pscku cache <status|verify|prune> [options] [--] [operands...]` (the
  existing generic group template retaining `[operands...]` is acceptable
  because operands are rejected at execution); lists `status`, `verify`,
  `prune` summaries; advertises only presentation flags common to all three
  (`-h/--help`, `--version`, `--json`, `--color`, `--no-color`, `--quiet`,
  `--verbose`, `--no-input`) and MUST NOT advertise `--config`,
  `--no-config`, `--profile`, `--offline`, `--root`, `--source`, `--yes`,
  `--plan-digest`, or `--dry-run` at group level.
- `pscku help cache status`, `pscku help cache.status`,
  `pscku cache status --help`/`-h`: topic `"cache.status"`, kind command;
  usage `pscku cache status [options]`; mutation section states read-only;
  options list contains exactly the accepted presentation options and no
  unsupported local options.
- Same for `cache.verify` (`pscku cache verify [options]`, read-only) and
  `cache.prune` (`pscku cache prune [--dry-run] [options]`, mutating with
  `--dry-run` preview; options include `--dry-run` and the presentation
  options, never `--yes`).
- Unknown help topic (`pscku help cache bogus`, `pscku help cache.bogus`) is
  `usage.unknown_command` (exit `2`). Extra/invalid topic tokens
  (`pscku help cache status extra`, `pscku help cache.status.extra`,
  `pscku help cache..status`) are `usage.invalid_argument` (exit `2`).
- Help/version short-circuits follow existing `cliargs` behavior: once the
  command path is valid, `-h`/`--help` prints help and exits `0` without
  loading configuration, accessing cache/state, or validating other flags/
  unknown options and duplicate/conflict checks (`pscku cache prune --help
  --bogus` is help, exit `0`). By contrast, `--version`, the `version` command,
  and the `help` command still fail on unknown options or earlier syntax errors
  (`--version --bogus`, `version --bogus`, `help cache.verify --bogus` keep
  `usage.unknown_flag`, exit `2`). An unknown command/group path still fails
  before help (`pscku cache bogus --help` is `usage.unknown_command`). Dotted
  `cache.verify` is a `help` topic only: top-level `pscku cache.verify` is
  `usage.unknown_command` while `pscku help cache.verify` works as documented.
- Help JSON output is `command: "help"`, `data:
  {"topic":"<canonical topic>","text":"<help text>"}`, matching existing
  behavior. Human help is written to stdout with empty stderr.

### 2.3 Validation order (cache group)

For deterministic failures, cache subcommands validate in this order:

1. Pure argv parsing, command/help/version resolution, duplicate/conflict
   checks, and flag applicability (exit `2`). Unknown flags are
   `usage.unknown_flag`; known-but-inapplicable flags are
   `usage.unsupported_flag`; repeats/conflicts are `usage.conflict`.
2. euid-0 gate (Section 4.1): `cache prune` including `--dry-run` fails
   `policy.root_execution_denied` (exit `5`) before any path/config/cache/state
   read or prompt; `cache status`/`cache verify` apply root read-only path
   admission, otherwise `policy.root_execution_denied` (exit `5`) before reads.
3. No configuration/environment selection or config load occurs. Invalid or
   missing `PSCKU_CONFIG`, `PSCKU_PROFILE`, `PSCKU_OFFLINE`, user config files,
   and registry files are irrelevant and MUST NOT cause errors or file reads.
4. Operand rejection (`usage.invalid_argument`, exit `2`).
5. For real `cache prune` only: interactive TTY/`--no-input` gate
   (`consent.required`, exit `5`) before scanning cache/state content.
6. Cache/state path resolution, validation, lock acquisition, read-only
   state-reference snapshot (cache prune real/dry-run; shared existing state
   lock only), preview/scan, prompt (real prune after preview), execution, and
   I/O error mapping.

For `aur search`/`aur info` and global `search`/`info` with the AUR class:

1. Pure argv syntax/help/version/conflicts/applicability (exit `2`).
2. euid-0 gate (mutating AUR commands denied; metadata read-only admission
   includes config paths when applicable and cache paths).
3. Config/profile selection and strict load (exit `3`) unless `--no-config`.
4. Operand/term validation (`usage.invalid_argument`/`usage.invalid_target`,
   exit `2`) before any cache or network I/O.
5. Effective offline determination (`--offline` or config `network.offline`).
6. Cache read/hit/fetch/fallback/commit or offline replay; no network call is
   constructed in offline mode.

## 3. Command and flag applicability

### 3.1 Global presentation flags (accepted by all cache subcommands)

`-h`/`--help`, `--version`, `--json`, `--color <auto|always|never>`,
`--no-color`, `--quiet`, `--verbose`, `--no-input`.

- `--json` emits one `pscku.output.v1` envelope on stdout; JSON disables
  color/progress/pager but does not imply `--no-input`, `--offline`, or
  consent. On a TTY, real prune still prompts on stderr while stdout receives
  one final envelope.
- `--color`/`--no-color`/`NO_COLOR`/`TERM=dumb` follow existing precedence.
  `--no-color` with `--color=always` is `usage.conflict` (exit `2`).
- `--quiet`/`--verbose` are mutually exclusive (`usage.conflict`, exit `2`);
  quiet never suppresses requested data, errors, warnings, or the prune
  consent prompt; verbose adds detail on stderr only and never changes JSON
  stdout.
- `--no-input` disables every prompt. For read-only `cache status`/`cache
  verify` and `cache prune --dry-run` it is accepted and has no effect. For
  real `cache prune` it fails `consent.required` (exit `5`) before cache/state
  content scanning, even on a TTY.
- Help/version accept and ignore operational flags consistent with existing
  commands (Section 2.2).

### 3.2 `cache` subcommand applicability matrix

| Option | `cache.status` | `cache.verify` | `cache.prune` | Failure when rejected |
| --- | --- | --- | --- | --- |
| `-h`/`--help`, `--version`, `--json`, `--color`, `--no-color`, `--quiet`, `--verbose`, `--no-input` | allowed | allowed | allowed | — |
| `--dry-run` | rejected | rejected | allowed | `usage.unsupported_flag` (exit `2`) on status/verify |
| `--config`, `--no-config`, `--profile` | rejected | rejected | rejected | `usage.unsupported_flag` (exit `2`) |
| `--offline` | rejected | rejected | rejected | `usage.unsupported_flag` (exit `2`) |
| `--root`, `--source` | rejected | rejected | rejected | `usage.unsupported_flag` (exit `2`) |
| `--yes`, `--plan-digest` | rejected | rejected | rejected | `usage.unsupported_flag` (exit `2`) |
| `--commit`, `--allow-network`, `--kind`, `--fingerprint`, `--allowed-origin`, `--key-file`, `--checkpoint`, `--quarantine`, `--release-pins`, `--cache-maintenance`, `--acknowledge-operation`, `--resolution` | rejected | rejected | rejected | `usage.unsupported_flag` (exit `2`) |
| Any unknown option (for example `--bogus`) | rejected | rejected | rejected | `usage.unknown_flag` (exit `2`) |

- All non-repeatable options (including `--json`, `--dry-run`, presentation
  booleans, value options) are single-occurrence; repetition is
  `usage.conflict` (exit `2`). `--config` + `--no-config`, `--profile` +
  `--no-config`, `--quiet` + `--verbose`, and `--no-color` + `--color=always`
  are conflicts (`usage.conflict`, exit `2`) even though some named options are
  unsupported by the command; conflict checks precede applicability checks as
  in `cliargs`.
- Boolean options reject `=value` (`--json=true`, `--dry-run=1`) with
  `usage.invalid_argument` (exit `2`). Value options follow existing
  `--flag value`/`--flag=value` rules; a missing value is
  `usage.missing_argument` (exit `2`).
- `--dry-run` + `--yes` is still rejected on `cache prune` because `--yes` is
  unsupported. There is no `--yes`, `--force`, `--all`, or `cache clear`
  surface.

### 3.3 AUR metadata applicability

- `aur search`/`aur info` accept config/profile/offline and global presentation
  flags; they reject `--root`, `--source`, `--yes`, `--dry-run`, `--plan-digest`,
  and `--allow-network` as `usage.unsupported_flag` (exit `2`), preserving v0.2.
- Global `search`/`info` accept `--source auto|official|external|aur`,
  config/profile/offline, `--root` where documented; `--source aur` uses the
  cache-backed AUR service online and offline replay; `--source official` and
  `--source external` never read/write the AUR metadata cache.
- `aur review`, `aur build`, `aur install` keep their v0.2 option surface and
  gates. They never consult this cache and keep offline `source.unavailable`
  (exit `3`) for review/build and `policy.verified_staging_unavailable` (exit
  `5`) for install.

## 4. euid-0 and TTY/consent gates

### 4.1 euid-0 gates

| Invocation | euid 0 behavior | Ordering |
| --- | --- | --- |
| `cache prune` (with or without `--dry-run`) | `policy.root_execution_denied` (exit `5`) | Before any config/path/cache/state access, preview scan, lock, prompt, or stdin read. |
| `cache status`, `cache verify` | Root read-only admission: every existing component of the cache paths they would access (cache root, `<cache>/pscku/v1`, `blobs`, `entries`, `entries/aur-rpc`, and existing lock paths as applicable, including `/`) must be root-owned, not group/world-writable, and not a symlink; missing descendants are admitted only under admitted ancestors. Otherwise `policy.root_execution_denied` (exit `5`) before reading cache contents. | Before any cache content read or lock acquisition; config/state paths are not checked because cache commands do not load config or modify state. |
| `aur search`, `aur info`, and global `search`/`info` AUR/AUR-class reads | Existing read-only admission applies; v0.3 additionally checks the cache paths the AUR class accesses (cache root/`v1`/blobs/entries/entries-aur-rpc as applicable) plus config paths when not `--no-config`. Denial is `policy.root_execution_denied` (exit `5`) before cache/network I/O. | Before config load when denied; no write/network on denial. |
| `aur review`, `aur build`, `aur install`, `repair`, other mutating commands | Existing root refusal (`policy.root_execution_denied`, exit `5`) before config/state access. `cache` state does not weaken these gates. | Unchanged v0.2 ordering. |

Root admission uses existing Lstat ancestor semantics; it never creates paths.
Tests use the injectable `Euid` seam, not a real root process.

### 4.2 TTY and consent gates

| Command | Prompt/TTY requirement | Non-TTY / `--no-input` behavior |
| --- | --- | --- |
| `cache status`, `cache verify` | None; never prompts or reads stdin. | Success; `--no-input` accepted; stdin is never read. |
| `cache prune --dry-run` | None; never prompts or reads stdin; no state/cache lock creation. | Success; `--no-input` accepted; stdin is never read. |
| `cache prune` (real) | Requires stdin and stderr to be interactive TTYs, `--no-input` absent, and prompt environment available. stdout may be redirected/pipe for human data or `--json`. | `consent.required` (exit `5`) with no cache/state content scan, no preview output, no writes, and stdin not read. |

- `--json` does not imply `--no-input` or consent. In JSON mode real prune still
  displays the preview and prompt on stderr, then emits exactly one envelope on
  stdout.
- Real prune gate order: usage/euid checks → TTY/`--no-input` gate
  (`consent.required`) → read-only preview scan → stderr preview + prompt →
  `cancelled` on decline/EOF/unrecognized input (no changes) → exclusive cache
  lock → read-only state reference snapshot → re-plan/delete → success/error.
- Prompt default is **No**. Exact preview/prompt templates are in Section 7.3.
  Only an ASCII case-insensitive `y` or `yes` confirms; `n`, empty line, EOF,
  closed input, overlong input (>4096 bytes), or any other text fails
  `cancelled` (exit `5`) with no changes.
- Cancellation via context during scans/execution maps `cancelled` (exit `5`)
  with no success claim; partial deletion failures map `io.error` (exit `1`),
  never success.

## 5. JSON output (`pscku.output.v1`)

### 5.1 Envelope rules

Every `--json` invocation emits exactly one UTF-8 JSON object with a trailing
newline on stdout:

```json
{"schema":"pscku.output.v1","ok":true,"command":"cache.status","data":{},"error":null,"warnings":[]}
```

- `command` is the canonical dotted command path when resolved (`aur.search`,
  `aur.info`, `cache.status`, `cache.verify`, `cache.prune`, `help`, ...), or
  `null` when no valid command path could be identified (for example an unknown
  top-level command or unknown `cache` subcommand before resolution). A missing
  subcommand for a known group (`pscku cache` with no help/version request)
  emits `command:"cache"` (and details `command:"cache"`), matching the
  existing `source` group behavior. Help responses use `command:"help"` and
  `data:{"topic":...,"text":...}`.
- Failure envelopes have `ok:false`, `data:null`, `error` with exactly
  `code`, `message`, `details` (object), and `warnings` array. Human error/hint
  text is printed to stderr and is never a separate JSON field.
- Field names are lowercase `snake_case`; counts/bytes/ages are JSON integers
  (not strings); booleans are booleans; timestamps are UTC RFC 3339 or `null`;
  arrays are deterministic and never `null` when the contract says zero items
  (use `[]`).
- Additive fields are not introduced into existing v0.2 shapes. The new cache
  command data objects below are exact for v0.3.
- Details, warnings, paths, and messages MUST NOT contain raw AUR query terms,
  target lists, cached package descriptions, raw file content, secrets, or
  environment dumps.

### 5.2 `aur.search` and `aur.info` cached/offline data

`aur search` (and global `search` AUR items) keeps the existing item shape:

```json
{
  "items": [
    {
      "name": "example",
      "version": "1.2.3-1",
      "arch": "unknown",
      "description": "example package",
      "source": {"kind": "aur", "id": "aur"}
    }
  ],
  "freshness": [
    {
      "source": {"kind": "aur", "id": "aur"},
      "offline": true,
      "stale": true,
      "fetched_at": "2026-12-21T00:00:00Z",
      "revision": null,
      "age_seconds": 42
    }
  ]
}
```

`aur info` keeps the existing item shape:

```json
{
  "items": [
    {
      "name": "example",
      "version": "1.2.3-1",
      "arch": "unknown",
      "description": "example package",
      "source": {"kind": "aur", "id": "aur"},
      "installed": false,
      "installed_version": null
    }
  ],
  "freshness": [
    {
      "source": {"kind": "aur", "id": "aur"},
      "offline": false,
      "stale": true,
      "fetched_at": "2026-12-21T00:00:00Z",
      "revision": null,
      "age_seconds": 420
    }
  ]
}
```

- `freshness` always contains exactly one `DataFreshness` entry for the AUR
  source on success. The fields are exactly `source`, `offline`, `stale`,
  `fetched_at`, `revision`, `age_seconds`.
- `source` is always `{"kind":"aur","id":"aur"}`; `revision` is always `null`
  for AUR metadata. `fetched_at` is the stored entry timestamp (UTC RFC 3339) or
  the new fetch/commit timestamp; it is never `null` on a successful AUR
  result.
- `age_seconds` is `floor((now - fetched_at)/1s)` as a non-negative integer
  when `now >= fetched_at`; it is `null` when clock rollback (`now < fetched_at`)
  applies to any used snapshot.
- Freshness mode matrix:

| Mode | `offline` | `stale` | `fetched_at` | `age_seconds` |
| --- | --- | --- | --- | --- |
| Online fresh cache hit (`age < 300s`, no rollback) | `false` | `false` | entry `fetched_at` | computed age (`0..299`) |
| Online live fetch success (miss, expired, rollback refresh) | `false` | `false` | new commit/fetch time | `0` or computed age |
| Online transport-only fallback to valid stale entry | `false` | `true` | old entry `fetched_at` | computed age, or `null` on rollback |
| Offline replay of valid entry (TTL irrelevant) | `true` | `true` | entry `fetched_at` | computed age, or `null` on rollback |
| Online hit/online fallback/offline with clock rollback | `false`/`true` | `true` | entry `fetched_at` | `null` |

- Multi-term search and multi-batch info aggregate all snapshots used into one
  freshness entry: `fetched_at` is the earliest (oldest) `fetched_at` among
  used snapshots; `offline` is true iff effective offline mode; `stale` is true
  if offline, any used snapshot came from transport-only fallback, or any used
  snapshot had clock rollback; `age_seconds` is the non-negative age of the
  oldest `fetched_at` if no used snapshot has `fetched_at > now`, otherwise
  `null`.
- Empty live search success is `{"items":[],"freshness":[...]}` with online
  fresh labels and no cache write. Missing/ambiguous info and all failures have
  `data:null` with no partial items/freshness.
- Offline missing/corrupt cache failures use `offline.metadata_unavailable`
  (exit `3`) with `details` containing `operation` (`"aur.search"` or
  `"aur.info"`) and `offline:true`, and no query terms/targets. Global auto
  `info --offline` unresolved-target failures preserve the existing
  `offline.metadata_unavailable` behavior/details (`operation:"info"`,
  `offline:true`) and warnings; auto offline `search` skips AUR with warning
  `source.unavailable` when cache is missing/corrupt, and contributes cached
  items/freshness when valid.

### 5.3 `cache.status` data

Success (exit `0`) data shape:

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

- Absent cache is success exit `0` with `exists:false`,
  `truncated:false`, `scanned_entries:0`, `scan_limit:10000`, all `aur_rpc`
  counts `0`, `cap_bytes:268435456`, `max_entry_bytes:8388608`,
  `over_cap:false`, all six `areas` objects `{"files":0,"bytes":0}`,
  `total_files:0`, `total_bytes:0`.
- `classes` contains exactly `aur_rpc`; `areas` contains exactly the six named
  keys. Counts are lstat/metadata-only (no blob hashing, no snapshot schema
  validation); status never returns `cache.corrupt` for findings.
- At the 10,000-entry/depth-16 scan limit, `truncated` is `true` and counts are
  honest lower bounds; tests assert deterministic limits. Symlinks are never
  followed; hard-linked regular files are counted once by device/inode in
  `areas`/totals. `entries` area includes legacy and new entry files under
  `entries/`; `aur_rpc.entries` counts all direct entries under
  `entries/aur-rpc/`; `valid_entries` are those passing strict entry metadata
  validation regardless of blob presence; `invalid_entries = entries -
  valid_entries`; `aur_rpc.entry_bytes` counts only valid entry JSON record
  bytes (not invalid files); referenced blobs require canonical `0400`
  single-link euid-owned regular metadata (lstat only); missing/invalid
  referenced blobs count in `missing_blobs`.

### 5.4 `cache.verify` data and failure details

Clean/absent success (exit `0`):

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

Absent cache returns `exists:false`, `verified:true`, all counts `0`.
`checked_entries` counts entry candidates inspected (legacy and aur-rpc
including invalid), `checked_blobs` counts canonical blobs actually
hash-checked, and `checked_bytes` counts only their logical bytes (16384 here,
not 17408 including entry bytes).

On any finding or incomplete scan, the envelope is `ok:false`, `data:null`, and
`error.code` is `cache.corrupt` with exit status `1`:

```json
{
  "incomplete_scan": false,
  "scanned_entries": 32,
  "scan_limit": 10000,
  "checked_entries": 4,
  "checked_blobs": 8,
  "checked_bytes": 16384,
  "findings": [
    {
      "code": "blob_digest_mismatch",
      "path": "blobs/sha256/ab/<62hex>",
      "message": "blob digest does not match path",
      "digest": "<64hex>"
    }
  ],
  "findings_truncated": false
}
```

- `details` contains exactly the fields shown (minus optional `digest`):
  booleans `incomplete_scan`, `findings_truncated`; integers `scanned_entries`,
  `scan_limit`, `checked_entries`, `checked_blobs`, `checked_bytes` (logical
  bytes of canonical blobs hashed only); array `findings` (possibly `[]`).
- Each finding has exactly `code`, `path`, `message`, plus optional `digest`
  (64 lowercase hex) only for canonical-blob findings. `path` is relative to
  `<cache>/pscku/v1`, slash-separated, bounded/sanitized, and never an absolute
  host path or file content. Messages are concise English and never include
  query terms, targets, cached descriptions, or raw bytes.
- Closed finding-code set: `entry_invalid_json`, `entry_schema`,
  `entry_key_mismatch`, `entry_bounds`, `entry_blob_missing`,
  `entry_blob_size_mismatch`, `blob_invalid_name`, `blob_unsafe`,
  `blob_digest_mismatch`, `snapshot_invalid_json`, `snapshot_schema`,
  `snapshot_bounds`, `unexpected_entry`, `unsafe_symlink`, `layout_unsafe`.
- Findings are ordered by `path` then `code`, capped at 256 with
  `findings_truncated:true` while still returning `cache.corrupt` exit `1`.
  Any scan depth/entry limit or `LifecycleMaxReadBytes = 1 GiB`
  (`VerifyMaxBytes` denotes the same bound) hit sets `incomplete_scan:true`
  and returns `cache.corrupt` even with `findings:[]`.
- Verify validates top-level metadata of `workspaces/`, `git/`, `tmp/`, and
  `quarantine/` (known directory list includes them), but does NOT descend
  their contents and does not count them toward verify scan limits/findings.
  Status retains bounded full-tree area accounting; prune uses closed
  allowlists/recursion.
- Unsafe cache root itself fails `environment.permission` (exit `3`), not
  `cache.corrupt`. Unsafe layouts/entries/symlinks inside the root produce
  findings and `cache.corrupt`. State-referenced unreferenced blobs are not
  findings.

### 5.5 `cache.prune` data

Success (exit `0`) for both dry-run and confirmed real execution:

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

- `dry_run` is `true` exactly for `--dry-run`, else `false`. For dry-run the
  summary fields are predicted removals/remaining accounting with zero writes;
  for real execution they are actual removals and post-action accounting.
- Absent cache: success `exists:false` with all summary integers `0` and
  `remaining_aur_over_cap:false` (dry-run requires no TTY; real prune still
  follows consent/prompt gates and performs no creation).
- `summary` has exactly the 15 fields shown, all integers except
  `remaining_aur_over_cap` boolean. Field semantics follow
  `cache-offline-v0.3.md` section 8.4; `protected_blobs` counts unique
  candidate digests skipped from blob deletion solely because state references
  protect them (entry-referenced blobs are not deletion candidates and are not
  counted), and `remaining_*` is live class accounting after (or predicted
  after) actions; LRU eviction fields (`evicted_aur_*`) are separate from
  orphan-blob fields. Both dry-run and real prune take only a bounded read-only
  state-reference snapshot (shared existing state lock only, released before
  cache scanning). Before unlink real prune revalidates leaf identity/type/
  mode/owner/nlink/size/content digest and allowlist; drift/swap aborts
  `cancelled` (exit 5) reason `plan_changed` (unsafe layout
  `environment.permission`), vanished confirmed items are skipped, and the
  summary reports actual removals. Quarantine allowlists accept production
  `q-<12hex>-<unixnano>-<8hex>` (`cache.Quarantine` emits 8 hex), legacy
  `q-<12hex>-<unixnano>-<4hex>`, and repair `q-<16hex>`.
- `cache prune` never returns `data` on failure; deletion/lock/state failures
  use the error table in Section 6 and never claim success for partial work. A
  `cache.corrupt` prune failure (including incomplete state-reference snapshot)
  uses `details:{"operation":"cache.prune","incomplete_scan":true,
  "scanned_entries":<int>,"scan_limit":10000,"read_limit":1073741824}` with the
  observed scanned_entries. Preview/confirmation drift aborts `cancelled`
  (exit 5) with `details:{"operation":"cache.prune","reason":"plan_changed"}`
  before any deletion.

## 6. Exit statuses and error codes

### 6.1 Codes and statuses

| Code | Exit | Commands/triggers | Notes |
| --- | --- | --- | --- |
| `cache.corrupt` | `1` | `cache verify` findings/incomplete scan; `cache prune` bounded cache scan/re-plan cannot complete safely (`incomplete_scan:true`). | Additive v0.3 runtime code; details shapes in 5.4/5.5. Never used by `cache status` for findings. |
| `cache.limit` | `1` | Online AUR refresh commit rejects per-entry record >16 KiB / combined >8 MiB, class cap 256 MiB still cannot be satisfied after LRU eviction, or online accounting scan exceeds 10000 entries (`limit:"scan"`). | Additive v0.3 runtime code; details bounded (`operation`, `limit`, `cap_bytes`, `required_bytes`), no terms/targets. Never returns a stale/partial success. |
| `io.error` | `1` | Cache read/write/fsync/rename/delete/lock I/O failure during online commit, verify read failure, prune deletion/re-plan failure. | Partial idempotent prune progress allowed, but never success on failure. |
| `state.corrupt` | `1` | `cache prune` read-only state/source-state reference snapshot finds corrupt state or source state; `repair --cache-maintenance` failures preserve existing `state.corrupt` mapping. | Never repairs/rewrites state; no cache changes on failure. |
| `upstream.failed` | `1` | Live AUR search/info failure without fallback: transport-only failure with no valid stale entry, non-2xx/API/RPC error, malformed JSON/schema, TLS verification/protocol error, result/response size limit beyond search cap. | Never falls back on non-transport failures; never caches errors. |
| `offline.metadata_unavailable` | `3` | Offline `aur search`/`aur info`, offline explicit `--source aur`, or offline auto `info` unresolved targets when required entry/blob is missing/corrupt. | Details include `operation` and `offline:true` as in 5.2; no query terms/targets. Does not apply to valid replay. |
| `environment.lock_busy` | `3` | Bounded lock acquisition timeout/cancel for maintenance/entry/blob/state lock in cache commands, AUR cache commit/touch, offline/read lock, or prune/repair. | Default `LockWait = 2s`; persistent lock files are never removed. Details bounded with operation/lock family/wait time. |
| `environment.permission` | `3` | Unsafe cache root/known directory/entry/blob/lock layout (symlink, wrong owner/mode, hardlink, special bits), or unsafe state/source-state path during prune state snapshot. | Fail closed; never treated as cache miss/offline unavailability; no mutations. |
| `environment.state_unavailable` | `3` | XDG/HOME base paths for cache (or state for prune) cannot be resolved. | Consistent with existing path error mapping; absent-but-resolvable cache is still success `exists:false`. |
| `source.unavailable` | `3` | `aur review`/`aur build` offline (unchanged); offline auto `search` skip warning for AUR when cache missing/corrupt (warning code, not failure). | Existing v0.2 mapping preserved. |
| `package.not_found` | `4` | Live `aur info` missing names; valid cached info resolution missing target. | No partial results; whole command fails. |
| `choice.required` | `5` | Live or cached `aur info` multi-pkgbase ambiguity. | Ordered candidates; rerun with exact pkgbase; no interactive choice. |
| `policy.root_execution_denied` | `5` | euid-0 `cache prune` (including `--dry-run`); failed root read-only admission for `cache status`/`cache verify`/AUR metadata; existing mutating commands. | Before cache/state reads and prompts; details include `command`. |
| `consent.required` | `5` | Non-TTY stdin/stderr or `--no-input` (or unavailable prompt environment) for real `cache prune`. | Fails before scanning cache/state content; stdin is not read. |
| `cancelled` | `5` | Real prune decline (`n`, empty, unrecognized, EOF/closed/overlong input); context cancellation during scan/execution. | No changes on decline; no success claim. |
| `usage.no_command` | `2` | Bare non-TTY invocation. | Existing behavior. |
| `usage.unknown_command` | `2` | Unknown top-level command, `cache` subcommand, or help topic. | Dotted `cache.status` is not a top-level command token. |
| `usage.unknown_flag` | `2` | Unrecognized option for any command. | Never echoes option `=value`; existing hint behavior. |
| `usage.missing_argument` | `2` | `pscku cache` without subcommand; missing option value; missing required operands/options. | Group-path rule. |
| `usage.invalid_argument` | `2` | Operands on cache subcommands; invalid option values; invalid AUR search terms; `version` operands. | Cache operands are rejected only after euid gate per 2.3. |
| `usage.invalid_target` | `2` | Invalid AUR package target/name. | Existing AUR validation. |
| `usage.conflict` | `2` | Repeated single-occurrence option or conflicting pair (`--quiet`+`--verbose`, `--no-color`+`--color=always`, config conflicts). | Checked before applicability. |
| `usage.unsupported_flag` | `2` | Known option inapplicable to cache subcommand (including `--offline`, `--config`, `--no-config`, `--profile`, `--root`, `--source`, `--yes`, `--plan-digest`, `--dry-run` on status/verify); existing unsupported flags elsewhere. | Cache group reports this for all rejected known flags. |
| `config.*` | `3` | `aur search`/`aur info`/global search/info config loading only. | Cache commands never load config, so config env/files cannot cause `config.*`. `aur review/build` existing mappings unchanged. |
| `review.required`, `verification.failed`, `policy.verified_staging_unavailable` | `5` | Existing `aur review`/`build`/`install` gates. | Cached metadata never satisfies or alters these gates. |

### 6.2 Required details and precedence notes

- `offline.metadata_unavailable`: mandatory `operation` and `offline:true`;
  for `aur search`/`aur info`/explicit `--source aur`, `operation` is
  `"aur.search"`/`"aur.info"`. For auto `info` unresolved targets, preserve
  existing `operation:"info"` details and warnings.
- `policy.root_execution_denied`: mandatory `command` canonical path
  (`"cache.prune"`, `"cache.status"`, `"cache.verify"`, `"aur.search"`, ...).
  Root denial details/messages never include user paths or file contents.
- `consent.required`: mandatory `operation:"cache.prune"` and bounded
  `reason` describing missing TTY/`--no-input`; no cache/state content.
- `cancelled`: mandatory `operation:"cache.prune"` and bounded `reason`; no
  cache/state content.
- `cache.limit`: details `{"operation":"aur.search"|"aur.info",
  "limit":"entry"|"entry_record"|"class"|"scan","cap_bytes":<int>,
  "required_bytes":<int>}` with caps `8388608`, `16384`, `268435456`, or
  `10000` (`scan`, `required_bytes` = observed entry count) as applicable; no
  content/terms/targets.
- Human error format uses the existing concise stderr lines:
  `pscku: error: <message> [<code>]`, optional `hint: ...`, and `--verbose`
  details only on stderr. No stack traces by default.
- Validation precedence: usage/help checks precede euid gate, which precedes
  config (only AUR metadata) and operand validation; for cache commands operand
  rejection follows euid gate per Section 2.3. For non-root `cache prune extra`
  → `usage.invalid_argument` (2) before `consent.required`; for euid-0
  `cache prune extra` → `policy.root_execution_denied` (5).

## 7. Human output and prompts

Human output is line-oriented and not a stable machine API, but for
deterministic tests and UX it MUST follow these layouts under fixed fixtures,
`NO_COLOR=1`, and `TERM=dumb`. All stdout data is requested output; prompts,
previews, warnings, and errors are stderr only. No JSON mode output is polluted
by human tables/prompts.

### 7.1 `aur search` / `aur info` and global AUR items

- Keep existing table shapes: `aur search`/`aur info` print
  `NAME  VERSION  ARCH  DESCRIPTION` (or `No AUR metadata results.` when
  empty); global `search`/`info` keep their `SOURCE` column tables (or
  `No results.`).
- Fresh online data prints no extra line. When the AUR freshness entry has
  `offline:true` or `stale:true`, append exactly one line to stdout after the
  table/empty message (not in `--json`, not suppressed by `--quiet`):

  ```text
  AUR freshness: offline=<true|false> stale=<true|false> fetched_at=<RFC3339|unknown> revision=null age_seconds=<integer|unknown>
  ```

  `unknown` is used when `fetched_at`/`age_seconds` is `null`. This note is
  derived only from freshness fields and contains no query terms/targets.
- Warnings (for example auto offline AUR skip) remain standard
  `pscku: warning: ... [code]` lines on stderr; `--quiet` does not suppress
  requested data or warnings.

### 7.2 `cache status` and `cache verify`

- `cache status` absent cache (exit `0`): stdout exactly
  `No pscku cache found.`; stderr empty (unless warnings, none defined).
- `cache status` present (exit `0`), four deterministic stdout lines (exact
  key order/labels may include color only when enabled):

  ```text
  Cache: present (truncated=<true|false>, scanned_entries=<n>, scan_limit=<n>)
  Total: <total_files> files, <total_bytes> bytes
  AUR RPC: entries=<n> valid_entries=<n> invalid_entries=<n> entry_bytes=<n> referenced_blobs=<n> referenced_blob_bytes=<n> missing_blobs=<n> total_bytes=<n> cap_bytes=<n> max_entry_bytes=<n> over_cap=<true|false>
  Areas: blobs=<files> files/<bytes> bytes entries=<files> files/<bytes> bytes tmp=<files> files/<bytes> bytes quarantine=<files> files/<bytes> bytes locks=<files> files/<bytes> bytes other=<files> files/<bytes> bytes
  ```

- `cache verify` absent cache (exit `0`): stdout exactly
  `No pscku cache found.`.
- `cache verify` clean (exit `0`): stdout exactly

  ```text
  Cache verification passed: entries=<checked_entries> blobs=<checked_blobs> bytes=<checked_bytes> scanned_entries=<scanned_entries>.
  ```

- `cache verify` failure (`cache.corrupt` or `environment.permission`):
  stdout empty; standard human error on stderr with message beginning
  `cache verification failed` for finding/incomplete-scan failures and
  `hint:` guidance; `--verbose` adds bounded details JSON (including findings)
  on stderr; `--json` emits only the failure envelope on stdout plus the
  concise error on stderr.

### 7.3 `cache prune` preview, prompt, and result

Real prune preview (stderr, both human and JSON modes, after TTY gate and
read-only scan, before prompt):

```text
pscku cache prune plan (exists=<true|false>):
temp_files: <n>
temp_bytes: <n>
quarantine_entries: <n>
quarantine_bytes: <n>
corrupt_entries: <n>
corrupt_entry_bytes: <n>
orphan_blobs: <n>
orphan_blob_bytes: <n>
evicted_aur_entries: <n>
evicted_aur_entry_bytes: <n>
evicted_aur_blob_bytes: <n>
protected_blobs: <n>
remaining_aur_entries: <n>
remaining_aur_bytes: <n>
remaining_aur_over_cap: <true|false>
Prune pscku cache (temp_files=<n>, quarantine_entries=<n>, corrupt_entries=<n>, orphan_blobs=<n>, evicted_aur_entries=<n>)? [y/N]
```

- The final line is the exact prompt: the implementation passes
  `Prune pscku cache (temp_files=..., quarantine_entries=..., corrupt_entries=..., orphan_blobs=..., evicted_aur_entries=...)?`
  to `tty.Environment.Confirm`, which appends `" [y/N] "` (trailing space, no
  newline). It must be on stderr and no stdin read occurs unless stdin+stderr
  are TTYs and `--no-input` is absent.
- Default is No. Only `y`/`yes` (ASCII case-insensitive per `tty.Confirm`)
  proceeds. Empty line, `n`, EOF, closed input, overlong input, or any other
  answer fails `cancelled` (exit `5`) with no filesystem changes and no success
  stdout data. Preview and prompt contain counts only, never cached content,
  package descriptions, query terms, or target lists.
- `cache prune --dry-run` never prints the preview/prompt; it prints the result
  summary directly to stdout (or JSON envelope).
- Result summary (human stdout, both dry-run and confirmed real execution;
  absent cache included with zeros):

  ```text
  Cache prune (dry_run=<true|false>, exists=<true|false>)
  temp_files: <n>
  temp_bytes: <n>
  quarantine_entries: <n>
  quarantine_bytes: <n>
  corrupt_entries: <n>
  corrupt_entry_bytes: <n>
  orphan_blobs: <n>
  orphan_blob_bytes: <n>
  evicted_aur_entries: <n>
  evicted_aur_entry_bytes: <n>
  evicted_aur_blob_bytes: <n>
  protected_blobs: <n>
  remaining_aur_entries: <n>
  remaining_aur_bytes: <n>
  remaining_aur_over_cap: <true|false>
  ```

  For a confirmed real prune, this summary goes to stdout after prompt/execution;
  in `--json` mode stdout is the single JSON envelope and no human summary is
  written. Failure cases print nothing to stdout in human mode and use the
  standard stderr error format.

## 8. Deterministic test architecture

Default verification MUST run offline, as a non-root user, with no real
network, git, pacman, `pacman-conf`, `makepkg`, `gpg`, `bwrap`, `sudo`, helper,
or root/TTY requirements, and must write only under `t.TempDir()` (or the
built-binary harness temp root). Tests assert both observable results and side
effects (filesystem tree/modes, call counts, stdin reads, stdout/stderr
separation).

### 8.1 Seams and fixtures

| Boundary | Test seam / fixture | Required assertions |
| --- | --- | --- |
| Clock | App/package `Now` function returning fixed UTC times; advance only by assigning new fixed times (no sleeps). | TTL 299/300, age values, rollback (`now < fetched_at`), oldest aggregation, LRU timestamp ordering. |
| AUR RPC | Existing `fakeAUR` in app/e2e; fake `aurcache.Client`/`aurmeta.Client`; package-level `httptest`/custom `RoundTripper` only for `internal/aur` transport classification (loopback/no live host). | Exact call counts/argv/query order/batch slices; zero calls offline and fresh-hit; injected errors classified. |
| UID / root gates | Injectable `Deps.Euid`/Euid seam (existing tests) plus `rootAdmitsPath` unit fixtures. No real `sudo`/root. | Denied before reads/writes/prompts/stdin; exact `policy.root_execution_denied` details; admitted root-owned path rules. |
| TTY/streams | `Deps.TTY` booleans, `bytes.Buffer` stdout/stderr, `strings.Reader`/`trackingReader` stdin, existing `tty.Environment` tests. No real PTY needed for default pass. | Prompt only on stderr; stdin unread on gate failure; `--json` one envelope; stdout clean on errors/cancel. |
| Filesystem | Real temp dirs with explicit `0700`/`0600`/`0400` chmod, symlinks/hardlinks, sentinel files and byte-identical tree snapshots (mode/type/content/target). | Zero-write snapshots for status/verify/dry-run/offline/fallback/no-cache paths; no symlink following; preserved sentinels/state. |
| Cache durability faults | Injectable `internal/cache` `fsOps`-style primitives and equivalent seams in new packages for temp create/write/fsync/close/rename/dir-fsync/remove/flock/rand. | Fault at each write/rename/fsync step fails closed, leaves no partial visible entry/blob, cleans temp when possible; fault log verifies ordering. |
| Locks | Real persistent lock files under temp dirs with separate file descriptors/goroutines and injectable flock/wait seam; use short test-configured wait or context deadline (never sleeps for timing). | Shared/exclusive semantics, busy mapping, no unlink, no creation by read-only commands, cancellation/EINTR handling, ordering. |
| State references | Fixture builders for `pscku.source.state.v1` (with manifest/signature digests), unresolved operation records/events/artifacts, active/expired pins/leases, workspace dirs; corrupt/unsafe variants. | Protected blobs/workspaces never deleted; corrupt/unsafe state fails closed as state.corrupt/environment.permission with no cache changes. |
| Repair/state config | Existing repair fixtures/confirmer, source fixtures, pacman sentinel trees, `snapshotTree` helpers. | Legacy and new entries handled; schema/usage/locks/quarantine compatibility; no pacman/state mutation. |
| External tools | Existing `fakeRunner`, `fakeGPG`, `fakeGitRunner`, `fakeElevation`, fake sandbox/build boundaries; built-binary shim `PATH` scripts. | Exact argv/env/no shell; no shim calls for cache/offline-refused paths; no real tool dependency. |
| Built binary | Existing e2e harness building `cmd/pscku` once in `TestMain`, isolated HOME/XDG/tmp/`PATH`/secret env, non-TTY `cmd.Stdin=nil`. | Real process exit codes/stdout/stderr/JSON envelopes/help/usage/cache lifecycle/offline replay; no network/root/tool calls. |
| Secret/privacy probes | Unique sentinel query terms/target list/description/env secret/URL tokens in fixtures. | Raw terms/targets/secrets absent from entry JSON, paths, snapshots' metadata (returned names/descriptions allowed only in snapshot `items`), warnings, errors, verify findings, status/prune output, logs/stderr. |

Test helpers MUST construct canonical keys/snapshots/entries using production
encoders/validators (or checked-in golden vectors) so fixtures cannot drift.
Path-safety and atomicity tests use real filesystem objects, not mocked path
APIs. Deterministic tests MUST NOT use `time.Sleep` for lock/retry/expiry
behavior; use fake clocks, channels, context deadlines, and injectable wait/lock
seams.

### 8.2 Deterministic fixture set

Create reusable test fixtures (in new package test files, no production test
deps):

1. Valid `pscku.cache.entry.v1` new-layout entry + canonical
   `pscku.aur.snapshot.v1` search and info blobs at
   `entries/aur-rpc/<key>.json` and `blobs/sha256/<2hex>/<62hex>` with exact modes
   and canonical key derivation.
2. Shared-blob fixture (two keys referencing identical snapshot bytes), legacy
   top-level `entries/<name>.json` fixture, corrupt variants for every closed
   verify finding code, symlink/hardlink/unsafe-mode fixtures, and
   `db.lck`/workspace/git/usage/quarantine/lock sentinels.
3. State-reference fixture with accepted source state + protected blobs,
   unresolved operation artifact + workspace, active pin/lease, expired pin,
   and corrupt/unsafe state variants.
4. Freshness fixture matrix with fixed `now`: age 0/299/300, clock rollback,
   offline replay, transport fallback, mixed multi-snapshot timestamps.
5. Lock/fault seams: deterministic lock holder, injectable failing
   fsync/rename/remove/flock operations, and a call recorder proving lock order
   and no network I/O under lock.

## 9. Acceptance test matrix

All rows are required for v0.3 acceptance. Package names in the first column
indicate the owning tests; cross-package rows are integration/contract tests.

### 9.1 Unit and schema contracts

| ID | Package | Scenario | Key assertions |
| --- | --- | --- | --- |
| U1 | `cacheentry` | New entry strict encode/decode round-trip and canonical bytes; legacy decode accepted with only legacy fields; missing/extra/unknown/duplicate keys, trailing data, nulls, wrong types, BOM/invalid UTF-8, uppercase/short key, wrong kind, bad timestamps/order reject. | Exact field/path/key binding, 16 KiB record bound, combined 8 MiB bound, canonical compact JSON + newline; no filesystem I/O. |
| U2 | `cacheentry` | Path helper `EntryRelPath` and key/kind/timestamp validation boundary cases. | Deterministic `entries/aur-rpc/<64hex>.json`; no raw input as path; rejects unsafe names. |
| U3 | `aurcache` | Search key vectors (known term→known SHA-256 hex), case sensitivity, domain separation search vs info, length-prefix boundaries. | Exact hardcoded vectors; distinct domains never collide; no normalization/trimming. |
| U4 | `aurcache` | Info canonical dedup/sort/batch partition (`<=100` names, `<=4000` encoded query bytes, single-name progress), operand reorder/duplicates. | Same batch slices/keys for reordered/duplicate targets; deterministic batch order; no raw targets in keys. |
| U5 | `aurcache` | Snapshot normalization/canonical encoding: reorder/dedup/sort, empty description→null, pkgbase fallback, raw/unknown fields ignored, strict decode rejects out-of-order/duplicate/unknown/raw fields, bounds (500/4096 items; name/pkgbase/version/description lengths/grammar/control chars). | Byte-identical canonical bytes for equivalent input; no upstream extras retained; all bounds fail closed. |
| U6 | `aurcache` | TTL and freshness calculation/aggregation: age 0/299/300, rollback, offline, fallback; multi-term and multi-batch aggregation. | Fresh iff age `<300` and no rollback; oldest fetched_at; stale if any offline/fallback/rollback; age null if any rollback; exact fresh object shape. |
| U7 | `aurcache` | Transport classification table for `IsTransportOnly`: DNS/connect/refused/reset/timeout/EOF/body-read failure before JSON vs non-2xx/API/RPC/malformed/parse/schema/TLS/limit/validation/context cancellation. | Only transport-only true; TLS/parse/API/limit false; cancellation false (maps cancelled). |
| U8 | `aurcache` | No negative/empty caching: empty search, missing/ambiguous info, API error, oversize response, transport failure produce no entry/blob/commit calls. | Store/fake sees zero commit calls; no directories/files created. |
| U9 | `cache` | Existing cache tests unchanged + new read-only open/verify view APIs: no directory/lock creation, no quarantine, corrupt digest/size detection, unsafe mode/owner/hardlink/symlink rejection. | Tree snapshot unchanged on read-only failures; existing `PutExpect` semantics/atomic protocol preserved. |
| U10 | `cache` | `fsOps` fault injection for temp create/write/fsync/close/rename/dir-fsync/remove/random failure. | Each fault returns error, no partial visible blob/entry, temp cleanup, existing known-good preserved where specified. |
| U11 | `locks` | Existing plus open-existing-read-only shared lock (no create), bounded shared/exclusive wait, cancellation/EINTR, unsafe lock file rejection, no unlink. | No lock file created by read-only path; timeout maps busy; persistent file remains; injected flock errors fail closed. |
| U12 | `aur` | Transport-only vs non-transport error classification through client/transport fixtures (loopback or fake RoundTripper; no live network). | Body-read failure before JSON is transport-only; non-2xx/API/malformed/oversize/TLS not; successful RPC parsing/limits unchanged. |
| U13 | `aurmeta` | Existing tests unchanged; pure normalization/resolution helpers used by `aurcache`; no cache/I/O imports. | Existing mapping/batching/ambiguity/freshness tests pass unchanged; package stays pure/no cache imports. |
| U14 | `cliargs` | Cache command metadata/group help/root help/help resolution/applicability matrix/flags validation/order. | 3 new commands + `cache` group in metadata; root/group/command help topics and text; all rejected flags give `usage.unsupported_flag`; unknown flags `usage.unknown_flag`; duplicates/conflicts `usage.conflict`; no aliases; operands returned for app rejection. |
| U15 | `errs` | Canonical codes include `cache.corrupt`, `cache.limit` in runtime family exit 1; existing codes/families unchanged. | `CanonicalCodes`/`FamilyForCode`/`ExitForCode` expectations; no regression to `state.corrupt`/repair mapping. |

### 9.2 Storage, freshness, offline, fallback (package/integration)

| ID | Area | Scenario | Key assertions |
| --- | --- | --- | --- |
| P1 | Store commit | Blob durable before entry; canonical path/mode/owner; entry record + snapshot valid; shared blob reused; existing corrupt blob at same digest quarantined under blob lock before replacement. | fsOps call order log (blob fsync/dir fsync before entry rename/dir fsync); no partial entry; quarantine record bounded/no content leaks. |
| P2 | Store admission | Per-entry record/combined bounds and class 256 MiB cap: projected shared blob counted once; LRU eviction by `last_used_at`/`fetched_at`/key; no legacy/external eviction; online only removes entry metadata, never blobs; cap unsatisfiable → `cache.limit`. | Deterministic eviction order/remaining accounting; no blob deletes online; legacy/external untouched; error mapping. |
| P3 | Store lookup | Fresh hit age<300 → zero client calls, `offline:false,stale:false`; age>=300/rollback → refresh; corrupt/missing entry → online miss (no quarantine) refetch; touch rules (>=60s, online hit only, entry lock). | Exact client call counts; old fetched_at not used on corrupt; touch rules/no lost update under concurrent touch; no touch offline/fallback/rollback. |
| P4 | Failure fallback | Transport-only failure with valid stale entry → old fetched_at, `offline:false,stale:true`, no rewrite/touch; without stale → `upstream.failed`; HTTP/API/parse/schema/TLS/limit/oversize/cancel never fallback and never write cache. | Exact freshness; unchanged tree for fallback; failed fetch leaves prior valid entry untouched; no negative cache. |
| P5 | Offline replay | `--offline` search/info valid cache: zero client construction/calls, zero filesystem writes, zero lock/dir creation, `offline:true,stale:true`, age computed (TTL ignored), revision null; missing/corrupt → `offline.metadata_unavailable`; unsafe root → `environment.permission`. | Byte-identical tree snapshot; call counters zero; exact details/no terms/targets; no partial results. |
| P6 | Multi-term/batch | Multi-term search per-term keys independent of order; intersection in memory; multi-batch info canonical keys/resolution; commit only after full info resolution; all-or-nothing failure. | Same keys for reordered/duplicate targets; no partial commits; freshness oldest/any-rollback/any-fallback aggregation; missing/ambiguous cached resolution maps `package.not_found`/`choice.required`. |
| P7 | Privacy | Sentinels in query terms/targets/upstream extra fields/HTTP headers/URLs; inspect entries, filenames, snapshot blobs, quarantine reasons, verify/status/prune outputs, errors/warnings. | No raw terms/targets in entry metadata/paths/findings/errors; snapshot contains only normalized `name/pkgbase/version/description`; no extra upstream fields. |
| P8 | Review/build isolation | `aur review`/`aur build` with cache populated/fake client, online and offline. | Cache/store never called; offline still `source.unavailable`; review/build gates/approval requirements unchanged; cached metadata never approval/build eligible. |

### 9.3 Cache lifecycle engine (`status`/`verify`/`prune`)

| ID | Command | Scenario | Key assertions |
| --- | --- | --- | --- |
| L1 | `cache status` | Absent; valid; shared blobs; legacy+new entries; corrupt entries; over-cap; dangling/missing blobs; symlinks/hardlinks; scan limit/depth truncation. | Exit 0 including findings/over_cap/truncated; exact data shape/counts/lower-bound semantics; no blob hashing/snapshot parsing; zero-write tree snapshot. |
| L2 | `cache status` | Unsafe cache root/known directories/lock or permission errors. | `environment.permission` exit 3 fail closed, no reads/writes; no lock creation. |
| L3 | `cache verify` | Absent/clean/new+legacy valid entries/shared blobs; each closed finding code (corrupt blob hash, invalid entry JSON/schema/key/path/bounds/ref/size, invalid snapshot JSON/schema/bounds, unexpected entry, unsafe symlink/layout); findings ordering/cap 256; state-referenced unreferenced blob not a finding; opaque `workspaces`/`git`/`tmp`/`quarantine` top-level metadata only. | Clean exit 0 exact data; findings `cache.corrupt` exit 1 exact details/order/cap/no content; zero writes/no quarantine/lock create; no false orphan finding; opaque dirs not descended/counted toward scan limits/findings. |
| L4 | `cache verify` | Limits: >10,000 entries, depth>16, >1 GiB rehash budget. | `incomplete_scan:true` + `cache.corrupt` exit 1 even with no findings; no silent clean/truncation; zero writes. |
| L5 | `cache prune --dry-run` | Fixture with temp (incl. `db.lck` sentinel/symlink), quarantine entries (production 8-hex, legacy 4-hex, repair `q-<16hex>`, files/dirs/symlink/nested), corrupt legacy+new entries, orphan blobs, state-protected blobs, shared blobs, over-cap AUR entries; absent cache; truncated scan; unsafe path/corrupt state. | Exit 0 predictions equal eventual real summary; bounded read-only state snapshot/shared existing state lock only; no cache/state writes/no lock/temp creation/no prompt/no stdin read; protected/state/pacman/workspaces/git/locks/`.lock`/usage/unknown preserved; truncated/unsafe errors map correctly. |
| L6 | `cache prune` real | Same fixture with confirmation; default-No decline/EOF/invalid; confirmation y/yes; absent cache; lock busy; corrupt state/source state; leaf drift/swap and vanished-confirmed race; deletion I/O fault; repeat run idempotency. | Only after y/yes; exclusive maintenance lock, bounded read-only state refs (released before scanning), re-plan under lock; per-leaf revalidation identity/type/mode/owner/nlink/size/content digest+allowlist; drift/swap aborts cancelled `plan_changed` (unsafe layout `environment.permission`) with no deletion; vanished confirmed skipped with actual summary; exact deletion categories/LRU/cap/remaining accounting; `state.corrupt` 1 on bad state before changes; `environment.lock_busy` 3 no changes; `io.error` 1 partial idempotent retry; second run zero removals; state/pacman byte-identical. |
| L7 | Prune protection | Accepted source-state manifest/signature blobs (including shared digest with orphan), unresolved operation artifact/workspace, active pins/leases, expired pins. | Protected blobs/workspaces never deleted and counted; state tree unchanged; expired non-protected references handled per state rules. |
| L8 | Repair compatibility | Existing repair cache tests + new aur-rpc fixtures: valid new entry accepted; valid referenced snapshot blob protected; corrupt new entry JSON/schema/key/path and missing/size-mismatched blob quarantined with existing reasons; snapshot schema-bounds-bad entry preserved by repair (validated by verify/prune corrupt classification); repair never evicts to cap; state/source protection/lock ordering unchanged; usage schema unchanged; strict new aur-rpc metadata/bounds with legacy v0.2 tolerance; unsafe existing locks fail closed and only new lock fds are chmodded. | Existing tests pass unchanged; exact quarantine `q-<16hex>`/reason schema; strict new metadata/bounds/legacy tolerance; fail-closed lock validation; no cap eviction; no pacman/state mutation; no snapshot parsing in repair. |

### 9.4 App/CLI contract (`internal/app`)

| ID | Scenario | Key assertions |
| --- | --- | --- |
| A1 | Cache grammar/help/version: all help forms, `--json` help data, unknown/missing subcommand, extra operands, `--` operands, unknown/inapplicable flags, duplicates/conflicts, boolean `=value`, `--help --bogus` vs `--version/version/help --bogus`, top-level `cache.verify`. | Exit codes/codes per Sections 2/3/6; `--help` on valid path exits 0 ignoring unknown flags; `--version`/`version`/`help` unknown flags fail `usage.unknown_flag`; help/version never load config/cache; missing subcommand emits `usage.missing_argument` with command/details `cache`; top-level `cache.verify` unknown while `help cache.verify` works; unknown command `command:null` where unresolved; canonical command field on resolved errors. |
| A2 | No config loading: malformed/missing `PSCKU_CONFIG`, invalid `PSCKU_PROFILE`/`PSCKU_OFFLINE`, malformed user config/registry present; cache commands succeed/behave independent; rejected `--config`/`--no-config`/`--profile` exit 2; AUR metadata still loads config/reports config errors. | Cache commands never load config/profile/offline env and never modify state; `cache status`/`verify` never read state; `cache prune` takes only a bounded read-only state snapshot and shared existing state lock (released before cache scanning); AUR config errors unchanged; tree snapshot shows no config access writes and no state/cache modification. |
| A3 | `cache status`/`verify`: absent/present/corrupt/truncated/unsafe JSON+human exact shapes/tables, exit 0/1/3, quiet/verbose/color/NO_COLOR, stdout/stderr separation, zero-write snapshots, stdin unread. | Exact data/details/exit/human templates; `--no-input` accepted; no writes; no lock creation; no secret/content leaks. |
| A4 | `cache prune` gates: non-TTY stdin, non-TTY stderr, `--no-input` on TTY, euid-0 (real+dry-run) before reads/prompt; TTY confirm `y`/`yes`/`Y`/`YES`, decline `n`, Empty, EOF, overlong, `maybe`; `--json` prompt on stderr/one envelope; dry-run TTY-free successful; euid-0 precedence with operands vs non-root usage precedence. | `consent.required`/`cancelled`/`policy.root_execution_denied`/`usage.invalid_argument` exact exit/codes/order; stdin read count 0 when gated; exact preview/prompt/default No; no changes on cancel/deny; zero writes dry-run. |
| A5 | `cache prune` execution: lock busy (held exclusive lock via temp file/fake seam, including busy after confirmation), corruption state, deletion fault; preview summary equals data summary; idempotent retry; sentinel/state/pacman unchanged; exit codes. | `environment.lock_busy` 3, `state.corrupt` 1, `io.error` 1, `environment.permission` 3; no success on failure; exact JSON/human summary; no unlink lock; no writes to state/pacman. |
| A6 | `aur search`/`info` online cache behavior with fake client: miss→fetch→commit→fresh response; second call hit zero client; expired/rollback refresh; duplicate search terms (client called per supplied position/order, cache ops at most once per unique key); multi-term/batch key use; empty/missing/ambiguous no cache; auto-mode upstream failure warning/skip vs fatal commit/touch/limit/permission/cancellation; invalid term/target exit 2 before cache/network/dirs; transport fallback labels/old timestamp/no rewrite; non-transport no fallback/no write; touch rules. | Exact freshness fields/modes/age; client call counts/queries including duplicates/order; cache op counts per unique key; auto warnings vs fatal whole-command errors exact; never raw terms in errors/entry data; cache files modes/valid; failure no partial data; rollback stale/age null. |
| A7 | Offline AUR/global modes: `aur search/info --offline` replay success + miss/corrupt failure; explicit `--source aur --offline`; effective config `network.offline`; auto offline search valid cache contributes vs missing warning `source.unavailable` skip/success; auto offline info valid contributes / unresolved `offline.metadata_unavailable`; zero client calls/writes; unsafe cache root `environment.permission` (fatal even in auto); valid cached info resolution errors. | Exact success/flags/freshness; exact error codes/details (`operation`/`offline:true`, auto info existing details); warning code/message; zero tree writes/no dirs/locks; cached `package.not_found`/`choice.required`; no review/build cache use. |
| A8 | Error mapping/privacy: map every new code/exit (`cache.corrupt`, `cache.limit`, `state.corrupt`, `environment.lock_busy`, `environment.permission`, `io.error`, `offline.metadata_unavailable`, `consent.required`, `cancelled`, `policy.root_execution_denied`, usage errors); human error/hint format; JSON failure envelope exact keys; secret/term/target sentinels absent from all output/details/warnings. | Exact codes/exits; `data:null`, error details object; no raw terms/targets/descriptions/secrets in stdout/stderr/JSON; canonical `cache.corrupt`/`cache.limit` not mapped to `state.corrupt`; repair still maps state.corrupt. |
| A9 | Root read-only admission: euid seam for cache status/verify and AUR metadata with user-owned/writable/symlink cache paths → denied before content reads; root-owned non-writable path cases via unit path checks; mutating cache prune/aur denied before reads/config; admitted path doesn't change root rules for other commands. | Exact denial code/details/order; no stdout data; no stdin reads; no cache/state/network writes. |
| A10 | Human output: freshness note for cached/offline/search/info table; cache status/verify/prune templates; `--quiet` retention; `--verbose` stderr details only; color precedence; JSON mode no human tables/summary. | Exact line templates under fixed fixtures; requested data never suppressed; no ANSI with NO_COLOR/JSON; stderr/stdout separation. |

### 9.5 Built-binary E2E (`internal/e2e`)

| ID | Scenario | Key assertions |
| --- | --- | --- |
| E1 | Built `pscku` help/version/usage: root/group/command help for cache forms, `--json` data topic/text, unknown subcommand/flag, missing subcommand, rejected cache flags incl `--offline`/`--yes`/`--config`, bare non-TTY, version 0.3.0. | Exact exits/codes/envelopes/stdout-stderr; help/version never read config/cache; no shim calls; no cache/state dirs created. |
| E2 | Built `pscku` cache status/verify/prune --dry-run on isolated temp XDG fixtures (absent, valid new+legacy cache, corrupt cache, unsafe root), JSON+human. | Exact exits/data/details/human templates/zero-write snapshots for read-only/dry-run; no prompts/stdin reads; no shim/network/root/git/pacman/sudo. |
| E3 | Built `pscku` real prune non-TTY and `--no-input` (no real TTY needed): isolated fixture with state/cache; verify consent.required 5, no changes, no prompt; plus `--json` envelope one line. Optional in-process TTY tests cover interactive prompt (A4) rather than requiring a PTY binary test. | Exit 5 `consent.required`, details/operation, stdout empty human, tree unchanged, stdin nil; no shim calls. |
| E4 | Built `pscku` offline AUR replay/miss on isolated XDG: prebuilt valid fixture entry/blob for `aur search`/`aur info` (and explicit/global `--source aur`), plus empty/corrupt cache cases; review/build offline unchanged. | Replay exit 0 data/freshness offline true stale true exact items, zero writes/client absence; miss/corrupt exit 3 `offline.metadata_unavailable` with no terms; review/build `source.unavailable`; no shim/network/git/pacman/sudo calls. |
| E5 | Built `pscku` root/secret hygiene and regression: env secret/URL token sentinels, hostile cwd/temp exclusions, stdout/stderr separation, cache/prune/offline outputs redacted; existing v0.2 CLI journeys unchanged. | Existing `assertNoSecretLeak`/no-shim assertions; no stray human output in JSON stdio; no cache/state writes outside temp XDG; existing tests updated only where v0.3 behavior explicitly changes. |

### 9.6 Race, concurrency, locking, and fault-injection matrix

| ID | Scenario | Key assertions |
| --- | --- | --- |
| C1 | Concurrent online reads (shared maintenance lock) while another reads/hits; concurrent commits to same key and different keys; shared blob same digest. | `go test -race` clean; shared readers proceed; exclusive commit serializes; final entry/blob valid; no lost touch updates; class accounting consistent; no partial visibility. |
| C2 | Concurrent commit/eviction vs prune real/dry-run vs repair cache-maintenance vs offline replay/status/verify. | Exclusive maintenance lock serializes mutation; shared readers excluded only during exclusive; busy after injected wait maps `environment.lock_busy` (3) with no writes/partial state; locks never unlinked; no lock held across fake network call/prompt/long scan (recorder asserts ordering). |
| C3 | Lock ordering: global shared/exclusive then at most one inner (entry/blob/state) lock; state lock released before cache scan/deletion; prune/repair never create state lock read-only; read-only commands never create `.lock`/dirs. | Lock recorder/trace verifies order/release; no deadlock with multiple goroutines; persistent lock files remain; `db.lck` rejected/never touched. |
| C4 | Crash-window/fault injection in commit/eviction/prune: temp failure, blob publish then fail before entry, entry publish fsync failure, eviction mid-delete, prune mid-delete, touch rewrite failure. | Never resolvable partial entry; orphan temp/blob safe and reclaimed later; failure returns `io.error`/`cache.limit`/`environment.permission` appropriately; retry idempotent; no stale fallback on commit failure; no success claim. |
| C5 | Verify/status/prune scan bounds and I/O read errors: injected read errors, 10k/depth/1GiB limits, context cancellation mid-scan/mid-delete. | Incomplete scan → `cache.corrupt` 1; read/delete `io.error` 1; cancellation → `cancelled` 5; zero writes on verify/status/dry-run and no changes after canceled prune before execution; no panic/goroutine leak. |
| C6 | TTY/lock race: second confirm/decline behavior, EOF, closed stdin, overlong input; concurrent prompt attempts not shared; JSON writer single envelope under concurrent warnings. | No stdin read on gate failure; deterministic cancel/consent; writer emits exactly one envelope/race clean. |

## 10. Compatibility and regression cases

1. **Existing CLI surface unchanged:** all v0.2 commands/options/help topics/
   canonical codes/exit statuses not explicitly extended keep behavior; no
   aliases/abbreviations added. `cache` is an additive group; `cache.corrupt`
   and `cache.limit` are additive runtime codes (exit `1`) and `errs` canonical
   code tests must be updated. `state.corrupt` mapping for repair remains
   unchanged (repair failures MUST NOT be re-mapped to `cache.corrupt`).
2. **Config compatibility:** no new `pscku.config.v1` keys/schema changes;
   unknown keys/enum/type errors unchanged; cache constants are fixed and not
   configurable. `network.offline` now governs AUR metadata replay/offline
   behavior through the existing effective-offline path; cache commands ignore
   config/env entirely.
3. **Existing AUR API/data compatibility:** SearchItem/InfoItem field sets,
   ordering, `arch:"unknown"`, `description:null` normalization, `freshness`
   field shape, batched info resolution/ambiguity/no-partial semantics remain.
   Empty search remains success with no caching. Cached/offline views add no
   fields; `revision` remains `null`.
4. **v0.2 offline AUR behavior change (explicitly updated tests):**
   v0.2 `aur search|info --offline` always failed `offline.metadata_unavailable`;
   v0.3 replays valid cached entries and still fails the same code/details on
   miss/corruption. Update `internal/app/aur_test.go`
   (`TestAURSearchAndInfoMetadataOnly`, `TestAURValidationOfflineAndFailClosedGates`),
   `internal/e2e/cli_test.go` (`TestAURMetadataAndFailClosedGates` — do not
   assert offline failure in an environment whose preceding online calls
   populated the cache), and any other test that assumes unconditional offline
   failure; add replay and miss cases. Preserve existing v0.2 tests that use an
   empty cache/binary environment (for example `TestBinary...` offline AUR
   failure and auto offline `--no-config` warning tests).
5. **Auto-mode offline search regression:** with no valid AUR cache entry,
   auto `search --offline` (including `--no-config`) still succeeds with
   warning code `source.unavailable` and the existing zero-write/no-config
   behavior; existing v0.2 contract tests remain valid. With a valid entry,
   AUR items/freshness contribute; auto offline `info` unresolved behavior
   remains `offline.metadata_unavailable` with existing details/warnings.
6. **Review/build/install isolation:** existing `aur review`/`build`/`install`
   tests pass unchanged; offline review/build still `source.unavailable`; no
   cached metadata can satisfy `review.required` or change approval hashes;
   `aur install` still `policy.verified_staging_unavailable`.
7. **Legacy cache/repair compatibility:** legacy top-level
   `entries/<name>.json` remain readable by verify/prune/repair and are never
   created or LRU-evicted. All existing repair cache/source-state/locking/
   combined-action tests must pass without fixture rewrites. New
   `entries/aur-rpc/<64hex>.json` entries enforce strict metadata/bounds (exact
   `0600` single-link owner, no special bits, 16 KiB/8 MiB bounds) while legacy
   top-level entries preserve v0.2 tolerance (`0600` blobs, RFC3339Nano/offset
   timestamps, legacy key tokens); repair lock acquisition fails closed on
   non-exact/hardlinked/special existing locks and only chmods newly created
   lock fds. Quarantine layout `q-<16hex>`, reason schema, `usage.json` schema,
   source-state protection, and optional legacy source-locks validation remain
   unchanged. Repair does not enforce the AUR cap or parse snapshot
   schema/bounds.
8. **External-source and package-system compatibility:** external source
   registry/manifests/signatures/state/offline replay/transport-fallback labels/
   source-state blob protection and existing external tests remain unchanged.
   No pacman files/databases/`db.lck`/keyring/log/workspace/git/unknown cache
   kinds are touched by cache commands. Existing official package mutation,
   helper, elevation, and sandbox behavior/tests remain unchanged.
9. **Version/release metadata update:** v0.3.0 bumps buildinfo default and
   release-script fallback (`0.3.0`/`0.3.0-dev`), README/usage/changelog/release
   notes; existing v0.2 contract tests asserting default version `0.2.0` and
   root help command/group metadata must be updated to `0.3.0`/new surface
   (the v0.2 release notes remain historical).
10. **Security/privacy regression:** all existing secret-redaction, root
    admission, symlink/hardlink containment, no-shell/argv-safety, JSON single-
    envelope, and offline zero-write assertions continue to pass; new cache
    sentinel tests cover terms/targets/descriptions/secrets.

## 11. v0.3.0 release verification checklist

### 11.1 Documentation touchpoints

Implementation/release MUST update, at minimum:

- `README.md`: v0.3.0 status/supported surface (cache-backed AUR metadata,
  `cache status|verify|prune`, offline AUR replay), updated limitations
  (cache is disposable/advisory; no Git cache/artifact cache; no `--yes`/root
  cache prune), docs/release link.
- `docs/usage.md`: title/version references; command grammar/options
  (`cache` group, rejected flags including `--offline`, global presentation
  flags); AUR search/info cache/offline/fallback/freshness semantics; JSON
  shapes for cache commands and AUR cached/offline; human output/prompt;
  error/exit table additions; root/consent/TTY gates; filesystem cache layout
  (`entries/aur-rpc`, locks, blobs); troubleshooting (`cache.corrupt`,
  `cache.limit`, `offline.metadata_unavailable` replay, prune consent/root/
  lock busy).
- `CHANGELOG.md`: `[0.3.0]` entry with components, additive error codes,
  behavior change for offline AUR replay, and compatibility notes.
- `docs/release/v0.3.0.md`: release notes with observed verification commands,
  results, and explicit "what was not verified here" (no live AUR network,
  real git/pacman/sudo/root, real TTY/root binary, native arm64 runtime, etc.).
- `docs/design/cli-contract.md`: status/v0.3 notes or additive command/error
  contract entries for `cache.status|verify|prune`, cache error codes, and
  `aur search/info` offline replay exceptions to v0.2 limitations.
- `docs/design/cache-offline-v0.3.md`: status/link to this companion; section
  8.1 is aligned with this document and requires all `cache` subcommands to
  reject `--offline` as `usage.unsupported_flag` (exit `2`).
- `docs/design/cache-audit-resolutions.md`: authoritative audit-resolution
  appendix; matrices, checklist rows, release notes, and any conflicting
  wording in this document MUST be updated/read consistently with its R1-R7
  resolutions (lock order/state-lock concurrency, euid-0 no-cache-write,
  root/config/CLI precedence, transport/fallback/touch, multi-batch commits,
  privacy nuance, counters, prune allowlists/preview drift, scan/read caps).
- `docs/design/security-model.md` and `docs/research/cache-offline.md` /
  `docs/research/test-strategy.md`: update only if status/privacy/test-strategy
  statements still claim AUR metadata is uncached or cache has no lifecycle
  command; keep historical research context honest.
- `docs/design/cache-cli-test-v0.3.md` (this document): stays consistent with
  the merged architecture contract.

### 11.2 Commands and expected evidence

Run on a clean worker tree (record exact HEAD/date/tool versions in release
notes; do not paste secrets):

| Step | Command | Expected evidence |
| --- | --- | --- |
| 1 | `go test -count=1 ./...` | All packages `ok`; default suite offline/non-root with fakes/temp dirs; no network/git/pacman/sudo/root invoked. |
| 2 | `go test -race -count=1 ./...` | All packages `ok` under race detector (requires cgo/cc in CI); concurrency/lock tests clean; no `DATA RACE`. |
| 3 | `go vet ./...` | Exit 0, no findings. |
| 4 | `make fmt-check` | Exit 0 (gofmt clean). |
| 5 | `env PSCKU_VERSION=0.3.0 make release` | Runs test/vet/fmt-check/build and `sha256sum -c SHA256SUMS`: all packages ok; vet/fmt pass; `dist/pscku` and `dist/pscku-helper` built with `CGO_ENABLED=0`; `pscku: OK`, `pscku-helper: OK`. |
| 6 | `./dist/pscku --version` and `./dist/pscku --json version` | Human `pscku 0.3.0 (...)`; JSON one-line `pscku.output.v1` with `data.version` `"0.3.0"`. |
| 7 | Isolated temp XDG smoke: `TMP=$(mktemp -d); env -i HOME="$TMP/home" XDG_CACHE_HOME="$TMP/cache" XDG_STATE_HOME="$TMP/state" XDG_CONFIG_HOME="$TMP/config" NO_COLOR=1 TERM=dumb ./dist/pscku --json cache status` (create `$TMP/home` `0700`) | Exit 0, one line `ok:true command:"cache.status" data.exists:false` zero counts; `$TMP/cache`/`$TMP/state` not created. |
| 8 | Same env: `./dist/pscku --json cache verify` and `./dist/pscku --json cache prune --dry-run` | Exit 0; verify `exists:false`, `verified:true`; prune `dry_run:true`, `exists:false`, zero summary; no writes/state/cache creation. |
| 9 | Same env: `./dist/pscku --json cache prune` with stdin non-TTY (`< /dev/null`) and with `--no-input` | Exit 5 `consent.required`; `data:null`; no prompt on stderr in non-TTY; no cache/state writes. |
| 10 | Same env: `./dist/pscku --json cache prune --yes`; `./dist/pscku --json cache status --offline`; `./dist/pscku --json cache status --config /nonexistent` | Each exit 2 `usage.unsupported_flag`; valid command field where resolved; no config/cache reads. |
| 11 | Same env: `./dist/pscku --json --offline aur search foo` and `./dist/pscku --json --offline aur info alpha` | Exit 3 `offline.metadata_unavailable`; details `operation`/`offline:true`; no query terms in output; zero cache/state dirs created. |
| 12 | Same env: `./dist/pscku --json help cache`, `help cache status`, `help cache.verify`, `cache verify --help`, `cache prune --help`; `./dist/pscku --json cache bogus` | Help exit 0 topics `cache`/`cache.status`/`cache.verify`/`cache.prune` with expected text; unknown subcommand exit 2 `usage.unknown_command`. |
| 13 | Built-binary e2e fixture replay (covered by `E4`; run via `go test -count=1 ./internal/e2e -run 'Cache|AUR'` or full suite) | Offline replay exit 0 with `offline:true,stale:true` and byte-identical cache/state tree; miss/corrupt exit 3; no shim calls. |
| 14 | arm64 cross-build: `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o /dev/null ./cmd/pscku` and same for `./cmd/pscku-helper` | Both exit 0; report as cross-build only, not native arm64 execution (verify step 6 reports 0.3.0 on the host build). |
| 15 | Repository hygiene checks: `git status --short`, `git diff --name-only`, `go list -m all`, `git diff -- docs/design/cache-audit-resolutions.md docs/design/cache-offline-v0.3.md docs/design/cache-cli-test-v0.3.md` | Only intended v0.3 files changed; no new module dependencies (stdlib + `pscku`); docs touchpoints updated; no config schema change; review all three design docs for conflicting stale examples (`17408` checked_bytes, 4-hex-only quarantine IDs, `cache.verify --help` typo, missing `limit:"scan"` or prune `read_limit`, stale no-state wording) and confirm none remain; tests/fixtures contain no live network endpoint dependency. |

- The release notes MUST explicitly state what was not verified (no live AUR
  network/real HTTP TLS, no real git/pacman/makepkg/gpg/bwrap/sudo/helper/root,
  no native arm64 runtime, no real desktop/TTY binary prompt where only
  in-process TTY seams were used) and MUST NOT claim checks that were not run.
- CI should run steps 1–5 with Go 1.23 compatibility (module baseline) and a
  current toolchain; `-race` requires a C/CGO-capable job. No secret values,
  credentials, or user cache/state paths are published in release evidence.

## 12. Test scope limitations and non-goals

- Default tests do not exercise real AUR network/HTTP TLS endpoints, real Git,
  pacman, makepkg, gpg, bwrap, sudo/elevation, real root euid 0, or real
  terminal devices; those are intentionally replaced by deterministic fakes,
  loopback fixtures, temp-directory filesystem objects, and the existing
  injectable euid/TTY seams. Optional opt-in real-tool compatibility suites are
  outside the default v0.3 acceptance gate.
- No wall-clock sleep/timing assertions, benchmark thresholds, or performance
  claims are part of the acceptance matrix; fixed clocks and fault seams are
  used for TTL, lock, and crash-window checks.
- Cache commands do not provide general cache GC/budget controls, `cache
  clear`, config/profile selection, `--yes`, network operations, or state/
  approval reset. `repair --cache-maintenance` remains the quarantine/repair
  path and is not an LRU evictor; `cache prune` is the only explicit deletion/
  LRU lifecycle command.
