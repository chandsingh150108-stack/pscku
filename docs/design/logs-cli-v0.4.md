# pscku v0.4 `logs` CLI contract

**Status:** Normative design contract for implementation and deterministic
tests. It adds the `logs` command group in v0.4 without changing existing
v0.3 commands, config schema, storage formats, or log record schema.

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119.
All command names, option names, tokens, byte values, JSON fields, error codes,
exit statuses, file names, and limits in this document are normative. All
timestamps are UTC.

**Related contracts:** [`logging-integration-v0.4.md`](logging-integration-v0.4.md)
(v0.4 structured logging eligibility, events, insertion boundaries and
non-fatal integration), [`logging-test-v0.4.md`](logging-test-v0.4.md) (v0.4
acceptance test strategy), [`cli-contract.md`](cli-contract.md) (invocation
grammar, JSON envelope, streams, interaction rules), [`../research/logging-privacy.md`](../research/logging-privacy.md)
(log record format, redaction, retention/rotation, privacy classes),
[`cache-cli-test-v0.3.md`](cache-cli-test-v0.3.md) and
[`cache-offline-v0.3.md`](cache-offline-v0.3.md) (v0.3 cache lifecycle
conventions mirrored here), [`security-model.md`](security-model.md), and the
implemented packages `internal/cliargs`, `internal/app`, `internal/logging`,
`internal/paths`, and `internal/errs`.

## 1. Scope and invariants

1. v0.4 adds one unprivileged command group with three canonical commands:

   | Canonical command | Synopsis | Operands | Classification |
   | --- | --- | --- | --- |
   | `logs.status` | `pscku logs status [options]` | none | Read-only, metadata-only, zero-write |
   | `logs.show` | `pscku logs show [options]` | none | Read-only, zero-write |
   | `logs.purge` | `pscku logs purge [--dry-run] [options]` | none | Mutating; read-only zero-write preview with `--dry-run` |

2. **Single path root.** `logs` commands MUST only access the directory
   `paths.Resolve().LogsDir` (`<state>/pscku/logs`, where `<state>` follows
   `XDG_STATE_HOME` or `$HOME/.local/state`). They MUST NOT access, list, stat,
   read, write, lock, create, or delete sibling state/approvals/consents/
   keyrings/source state/audit/pins/ops/locks under `<state>/pscku/v1`, cache or
   workspaces, config, registry, or any other path. `paths.LogFile` and
   `paths.AuditLog` name two fixed children of `LogsDir`; recognized rotation
   and lock names below are fixed siblings inside the same directory.

3. **No configuration/state loading.** No `logs` command loads configuration or
   profiles, consults the source registry, reads config/state/approval/consent
   content, or reads `PSCKU_CONFIG`, `PSCKU_PROFILE`, or `PSCKU_OFFLINE`. Invalid
   or missing values of those variables MUST NOT cause errors or file reads.
   Path resolution uses only the environment lookup already used by
   `paths.Resolve` (XDG/HOME base resolution, no I/O). No `logs` command performs
   network I/O, elevation, package operations, subprocess execution, or writes
   to any log stream.

4. **Unprivileged only.** Every executed `logs.*` command (`logs.status`,
   `logs.show`, `logs.purge`, including `logs.purge --dry-run`) MUST fail closed
   with `policy.root_execution_denied` (exit `5`) when the effective UID is `0`,
   before reading any environment-derived path, statting/opening any path,
   scanning, locking, prompting, or reading stdin. Root read-only path admission
   (used by some v0.3 read-only commands) MUST NOT be used for `logs`. Help and
   version requests resolved by the existing parser short-circuit
   (`pscku logs --help`, `pscku logs status --help`, `pscku help logs.show`,
   `pscku --version`, `pscku logs status --version`) perform no path access and
   keep their existing exit `0` behavior.

5. **Zero-write guarantees.**
   - `logs.status` is metadata-only and MUST NOT create, modify, truncate,
     unlink, chmod, chown, touch, lock, or fsync any file or directory, and MUST
     NOT open log files for reading. It performs `lstat`/directory-listing
     metadata inspection only.
   - `logs.show` and `logs.purge --dry-run` MUST NOT create the logs directory,
     create lock sidecars, acquire locks, modify any file/directory, or write
     state; they only list/read existing recognized entries. `logs.purge
     --dry-run` never prompts and never reads stdin.
   - Real `logs.purge` is the only write path. It MUST ONLY unlink planned
     recognized log files (active files and canonical rotations) after
     revalidation and MAY create missing lock sidecars as specified in Section
     5.3. It MUST NOT unlink lock sidecars, modify/delete unknown entries,
     truncate files, write log records, remove the logs directory, or touch any
     sibling path.
   - `logs` commands MUST NOT write structured log records or audit events for
     their own execution (this avoids self-created log files after purge and
     keeps all zero-write guarantees strict).

6. **Treat logs as untrusted input.** `logs.show` validates every returned
   record strictly against the fixed allowlisted JSONL schema before emitting
   it, rejects malformed/unsafe records with `logs.corrupt`, never emits raw
   rejected line content, and renders human output without terminal control
   sequences.

7. **Fixed limits (not configurable):**

   | Constant | Value | Meaning |
   | --- | --- | --- |
   | `MaxScanEntries` | `1024` | Maximum directory entries examined in one `logs` scan. |
   | `MaxShowRecords` | `512` | Maximum records returned/validated by `logs.show`. |
   | `MaxShowBytes` | `8388608` (8 MiB) | Maximum source bytes of returned records in `logs.show` (sum of raw record lines including `\n`). |
   | `MaxRecordBytes` | `16384` (16 KiB) | Maximum serialized JSONL record line including its terminating newline. Matches `logging.MaxRecordBytes`. |
   | `PurgeMaxRevalidateBytes` | `67108864` (64 MiB) | Maximum total planned leaf bytes read/hashed by `logs.purge` preflight and again during revalidation. |
   | `LockWait` | `2000` ms | Bounded wait for real purge stream-lock acquisition (mirrors the v0.3 cache lock wait). |

   Exceeding a scan/show record/byte bound is described in Sections 5.1–5.3;
   there is no option or config key to raise or lower any limit.

8. **Recognized layout.** Inside `LogsDir`, the only recognized names are:

   | Name pattern | Kind | Purge behavior |
   | --- | --- | --- |
   | `pscku.log` | Operational active log | Planned removal leaf |
   | `pscku.log.<N>` | Operational rotation; `<N>` is a canonical positive decimal integer (`^[1-9][0-9]{0,17}$`) | Planned removal leaf |
   | `pscku.log.lock` | Operational stream lock sidecar | Never read as log, never unlinked |
   | `pscku-audit.log` | Audit active log | Planned removal leaf |
   | `pscku-audit.log.<N>` | Audit rotation; same canonical `<N>` grammar | Planned removal leaf |
   | `pscku-audit.log.lock` | Audit stream lock sidecar | Never read as log, never unlinked |

   Every other directory entry (including `pscku.log.0`, `pscku.log.01`,
   `pscku.log.1.tmp`, compressed names, subdirectories, symlinks, sockets, and
   any other file) is an **unknown entry**: it MUST be preserved untouched and
   counted in `unknown_entries`. Unknown entries are never followed, opened,
   validated recursively, or included in plans.

9. **Empty/absent logs.** The logs directory is optional. If `LogsDir` cannot be
   resolved (`StateAvailable` false / empty `LogsDir`), `logs` commands fail
   `environment.state_unavailable` (exit `3`). If it resolves but `LogsDir`
   does not exist (`lstat` -> ENOENT), `logs.status`, `logs.show`, and
   `logs.purge --dry-run` succeed with `exists:false` and zero counts; real
   `logs.purge` follows the TTY/prompt flow in Section 5.3 and on confirmation
   succeeds with `exists:false` and zero counts, creating nothing.

10. **No new config keys, no schema changes.** `pscku.config.v1`, log record
    schema `"1"`, redaction version `"1"`, and the file names/rotation/lock
    naming produced by `internal/logging` are unchanged. Rotation/retention
    defaults remain owned by `internal/logging`; `logs` commands add no
    retention policy.

## 2. Command grammar and help

### 2.1 Grammar

```text
pscku logs <status|show|purge> [options] [--] [operands...]
pscku logs status [options]
pscku logs show [options]
pscku logs purge [--dry-run] [options]
pscku help logs
pscku help logs status
pscku help logs show
pscku help logs purge
pscku help logs.status
pscku help logs.show
pscku help logs.purge
```

- Commands are exact lowercase ASCII with no aliases or abbreviations.
  `pscku logs` without a subcommand and without help/version is
  `usage.missing_argument` (exit `2`) with details `{"command":"logs"}` and
  envelope `command:"logs"`.
- An unknown subcommand (`pscku logs bogus`) is `usage.unknown_command`
  (exit `2`); a close spelling may appear only in a hint. A top-level dotted
  token `pscku logs.status` (without `help`) is `usage.unknown_command`;
  dotted paths are help topics only.
- Every operand on any `logs` subcommand (`logs status extra`,
  `logs show -- extra`, `logs purge foo`) is `usage.invalid_argument` (exit
  `2`) after option/command parsing and the euid-0 gate. `--` ends option
  parsing but does not make an operand legal.
- Missing option values, invalid option values, boolean `=value`
  (`--json=true`, `--dry-run=1`), unknown flags, repeated single-occurrence
  options, and conflicting pairs follow existing `cliargs` behavior
  (`usage.missing_argument`, `usage.invalid_argument`, `usage.unknown_flag`,
  `usage.conflict`, exit `2`).

### 2.2 Help and version

- Existing help forms extend to `logs`: root help includes a `logs` group line;
  `pscku logs --help`, `pscku help logs`, and `pscku logs -h` return group help
  with topic `"logs"` (usage line
  `pscku logs <status|show|purge> [options] [--] [operands...]`; subcommand
  summaries; only presentation flags appear at group level; `--dry-run` is not
  advertised at group level).
- `pscku help logs status`, `pscku help logs.status`, `pscku logs status
  --help`/`-h` return topic `"logs.status"` with usage
  `pscku logs status [options]` and read-only classification. Same for
  `logs.show` (`pscku logs show [options]`) and `logs.purge`
  (`pscku logs purge [--dry-run] [options]`, mutating with `--dry-run` preview;
  never advertises `--yes`).
- Once a valid root/group/command path is known, `-h`/`--help` wins over other
  flags/unknown options and duplicate/conflict checks
  (`pscku logs purge --help --bogus` is help, exit `0`); an unknown group/
  subcommand still fails first (`pscku logs bogus --help` is
  `usage.unknown_command`). `--version`, the `version` command, and the `help`
  command still fail on unknown options or earlier syntax errors
  (`--version --bogus`, `version --bogus`, `help logs.show --bogus` remain
  `usage.unknown_flag`, exit `2`).
- Help and version never load config, inspect environment paths, or access the
  logs directory. Help JSON/human output follows existing conventions: JSON
  `command:"help"`, data `{"topic":"<topic>","text":"<text>"}`; human help to
  stdout with empty stderr.

### 2.3 Validation order

For deterministic failures, each `logs` command validates in this order:

1. Pure argv parsing, command/help/version resolution, syntax errors, repeated/
   conflicting options, pre-config checks, and flag applicability (exit `2`,
   `usage.*`). Applies before any environment/path/config/state access.
2. euid-0 root gate (`policy.root_execution_denied`, exit `5`) for all executed
   `logs.*` commands, including `logs.purge --dry-run`, before environment path
   resolution, path reads, scanning, locks, prompts, or stdin reads.
3. No configuration/environment selection or config load occurs. Invalid/missing
   `PSCKU_CONFIG`, `PSCKU_PROFILE`, `PSCKU_OFFLINE`, user config, registry, and
   state are irrelevant and never read.
4. Operand rejection (`usage.invalid_argument`, exit `2`). (For deterministic
   precedence, euid-0 `pscku logs status extra` is
   `policy.root_execution_denied` (`5`); non-root is
   `usage.invalid_argument` (`2`).)
5. For real `logs.purge` only: interactive stdin+stderr TTY, `--no-input`
   absent, prompt environment available; failure is `consent.required` (exit
   `5`) before path resolution/preflight/preview/prompt/stdin read.
6. Logs path resolution (`environment.state_unavailable`, exit `3` when
   unresolvable), layout validation/scanning/preflight/prompt/execution, with
   error mappings in Section 6.
7. `logs.show` record validation and emission, or `logs.purge` revalidation/
   unlink/result.

## 3. Options and applicability

### 3.1 Accepted common flags

All three subcommands accept only the existing common presentation/help flags:

`-h`/`--help`, `--version`, `--json`, `--color <auto|always|never>`,
`--no-color`, `--quiet`, `--verbose`, `--no-input`.

- `--json` emits exactly one `pscku.output.v1` envelope on stdout; JSON is
  uncolored; it does not imply `--no-input` or consent. On a TTY, real
  `logs.purge` still writes preview/prompt to stderr while stdout receives one
  final envelope.
- `--color`/`--no-color`/`NO_COLOR`/`TERM=dumb` follow existing precedence.
  `--no-color` + `--color=always` is `usage.conflict` (exit `2`).
- `--quiet`/`--verbose` conflict (`usage.conflict`, exit `2`). `--quiet` never
  suppresses requested data, errors, warnings, or the purge prompt; `--verbose`
  adds bounded detail on stderr only and never changes JSON stdout.
- `--no-input` is accepted on all three commands with existing semantics:
  it is a no-op for `logs.status`, `logs.show`, and `logs.purge --dry-run`
  (which never prompt or read stdin); for real `logs.purge` it fails
  `consent.required` (exit `5`) with reason `no_input` before scanning/prompt/
  stdin read, even on a TTY.

### 3.2 Applicability matrix

| Option | `logs.status` | `logs.show` | `logs.purge` | Failure when rejected |
| --- | --- | --- | --- | --- |
| `-h`/`--help`, `--version`, `--json`, `--color`, `--no-color`, `--quiet`, `--verbose`, `--no-input` | allowed | allowed | allowed | — |
| `--dry-run` | rejected | rejected | allowed | `usage.unsupported_flag` (exit `2`) on status/show |
| `--yes` | rejected | rejected | rejected | `usage.unsupported_flag` (exit `2`) |
| `--config`, `--no-config`, `--profile` | rejected | rejected | rejected | `usage.unsupported_flag` (exit `2`) |
| `--offline` | rejected | rejected | rejected | `usage.unsupported_flag` (exit `2`) |
| `--root`, `--source` | rejected | rejected | rejected | `usage.unsupported_flag` (exit `2`) |
| `--plan-digest` | rejected | rejected | rejected | `usage.unsupported_flag` (exit `2`) |
| `--kind`, `--fingerprint`, `--allowed-origin`, `--key-file` | rejected | rejected | rejected | `usage.unsupported_flag` (exit `2`) |
| `--commit`, `--allow-network` | rejected | rejected | rejected | `usage.unsupported_flag` (exit `2`) |
| `--checkpoint`, `--quarantine`, `--release-pins`, `--cache-maintenance`, `--acknowledge-operation`, `--resolution` | rejected | rejected | rejected | `usage.unsupported_flag` (exit `2`) |
| Any unknown option (for example `--bogus`) | rejected | rejected | rejected | `usage.unknown_flag` (exit `2`) |

- Non-repeatable options (including presentation booleans and `--json`/
  `--dry-run`) are single-occurrence; repetition is `usage.conflict` (exit
  `2`). Conflicts `--quiet`+`--verbose`, `--no-color`+`--color=always`,
  `--config`+`--no-config`, `--profile`+`--no-config` are checked before
  applicability as in `cliargs`.
- **`--kind pacman-repo` exception:** on `logs.*` commands `--kind` is an
  inapplicable option and MUST fail `usage.unsupported_flag` (exit `2`)
  through applicability, not the pre-config `policy.source_unsupported` error.
  Implementation applicability metadata must treat `logs.*` like `cache.*` for
  the pre-config `--kind pacman-repo` exception. `--source external|aur` is not
  a mutating-command policy exception on `logs`; it is
  `usage.unsupported_flag` (exit `2`).
- There is no `--yes`, `--force`, `--all`, `--follow`, `--tail`, `--lines`,
  `--stream`, `--file`, `--path`, `--root`, `logs clear`, or `logs prune`
  alias. `pscku logs prune` is `usage.unknown_command` (exit `2`).
- `--dry-run` + `--yes` is rejected because `--yes` is unsupported. There is no
  unattended purge mode.

## 4. Path, layout, and safety validation

### 4.1 Logs directory

`LogsDir` is `paths.Resolve().LogsDir` (`<state>/pscku/logs`). Paths resolution
is pure environment lookup; no config/state/cache path is opened.

When `LogsDir` exists, every existing path component from `/` to `LogsDir` MUST
be inspected with `lstat` without following symlinks:

- No component may be a symlink or non-directory; symlinked or non-directory
  components fail `environment.permission` (exit `3`) with reason
  `logs_dir_unsafe`. Non-pscku ancestor directories (for example `/home`,
  `/tmp`, `/home/<user>`) are only required to be directories/non-symlinks;
  they are not required to be `0700` or root/euid-owned by this check.
- The final `LogsDir` MUST be a directory owned by the invoking effective UID,
  with exact permission bits `0700` and no setuid/setgid/sticky bits. Any
  failure (symlink, non-directory, wrong owner, wrong mode, special bits,
  `EACCES`, other stat error) fails `environment.permission` (exit `3`). The
  directory is never repaired, chmodded, or recreated.
- A missing `LogsDir` (ENOENT on final component and no unsafe existing
  prefix) is the normal `exists:false` case; a missing intermediate component
  is also treated as absent logs (no creation).

### 4.2 Recognized entries

Directory entries are examined in ascending basename byte order, stopping at
`MaxScanEntries = 1024` examined entries. `scanned_entries` is the number of
entries actually examined (`0..1024`).

Each examined entry's basename is classified exactly by Section 1 item 8.
Recognized log files and lock sidecars MUST satisfy all of:

- regular file (not symlink, directory, FIFO, socket, device, or other type);
- owned by the invoking effective UID;
- exact permission bits `0600`, with no setuid/setgid/sticky bits;
- link count `nlink == 1`;
- for log files, any size is allowed within the operation's own read/digest
  budget (`MaxRecordBytes` per record for `show`; `PurgeMaxRevalidateBytes` for
  `purge`); for lock files, content is never read and size is not constrained.

Any recognized entry failing metadata validation (including `lstat` errors,
symlink, wrong owner/mode/nlink/type/special bits) is an unsafe layout and
fails `environment.permission` (exit `3`) with reason `entry_unsafe` (log
file) or `lock_unsafe` (lock sidecar), before any log content read, prompt, or
unlink. Unknown entries are counted only and never validated, followed, or
modified.

If more than `MaxScanEntries` directory entries exist, only the first 1024 in
ascending basename order are examined (counts are honest lower bounds):

- `logs.status`: succeeds with `truncated:true` (never `logs.corrupt` for
  truncation).
- `logs.show` and `logs.purge` (real and `--dry-run`): fail `logs.corrupt`
  (exit `1`) with reason `scan_limit` and `stream:null`, `file:null`, `line:0`
  (Section 6) before preview/validation/removal.

### 4.3 Lock sidecars

The two persistent lock sidecars are `<stream>.lock`:
`pscku.log.lock` (operational) and `pscku-audit.log.lock` (audit). They match
`internal/logging`'s lock path and are never treated as log content, never read
for validation, and **never unlinked** by any `logs` command (including purge
success, cancellation, drift, or failure).

- `logs.status` and `logs.show` never open lock sidecars for locking; they only
  validate their metadata when present (unsafe -> `environment.permission`
  reason `lock_unsafe`).
- `logs.purge --dry-run` never creates or locks lock sidecars; it validates
  existing lock metadata only.
- Real `logs.purge` acquires exclusive advisory locks (`flock(LOCK_EX)`) on
  both stream lock sidecars in fixed order **operational (`pscku.log.lock`)
  then audit (`pscku-audit.log.lock`)**, only after confirmation and only when
  `LogsDir` exists and has passed layout validation. Existing lock files are
  validated/opened `O_RDWR|O_NOFOLLOW|O_CLOEXEC` and must be the same regular
  `0600` euid-owned single-link inode before locking; mismatch/unsafe ->
  `environment.permission` (`lock_unsafe`). Missing lock files are created
  exclusively inside the existing validated `0700` `LogsDir` with
  `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC` and explicit mode `0600` (independent
  of umask), then verified/locked; never created outside `LogsDir`, never in
  a parent, never by status/show/dry-run. Locks are held across revalidation
  and unlink and released (unlock+close) in reverse order (audit then
  operational); files remain on disk permanently. Lock acquisition uses the
  bounded `LockWait` (2000 ms); timeout/cancel before both acquisitions release
  any acquired lock and fail `environment.lock_busy` (exit `3`) with
  `{"operation":"logs.purge","reason":"lock_busy","wait_ms":2000}` (or
  `cancelled`/`context_cancelled` if context ends first). Any lock file created
  remains even when a later acquisition/step fails.

## 5. Command contracts

### 5.1 `logs status`

Usage: `pscku logs status [options]`. No operands.

- Read-only, metadata-only, zero-write. Validates `LogsDir`/recognized entry
  metadata as in Section 4, counts entries, and MUST NOT open or read any log
  file, hash content, parse records, create locks, or report `logs.corrupt` for
  content findings or truncation.
- Success exit `0` for absent directory and for present directory.
- Exact JSON `data` shape (field names/types exact; no additional fields):

```json
{
  "exists": true,
  "truncated": false,
  "scanned_entries": 5,
  "scan_limit": 1024,
  "unknown_entries": 1,
  "streams": {
    "operational": {
      "active_exists": true,
      "active_bytes": 1234,
      "rotated_files": 2,
      "rotated_bytes": 2048,
      "total_bytes": 3282,
      "lock_exists": true
    },
    "audit": {
      "active_exists": false,
      "active_bytes": 0,
      "rotated_files": 0,
      "rotated_bytes": 0,
      "total_bytes": 0,
      "lock_exists": false
    }
  }
}
```

- Absent directory (`exists:false`): `truncated:false`, `scanned_entries:0`,
  `scan_limit:1024`, `unknown_entries:0`, and both stream objects with
  `active_exists:false`, `active_bytes:0`, `rotated_files:0`,
  `rotated_bytes:0`, `total_bytes:0`, `lock_exists:false`.
- `active_bytes` is the `lstat` size of the active file (0 if absent);
  `rotated_files`/`rotated_bytes` count/sum recognized canonical rotations only;
  `total_bytes = active_bytes + rotated_bytes`; `lock_exists` reports presence
  of the recognized lock sidecar; unknown entries and lock bytes are not
  included in stream byte totals.
- Human output under fixed fixtures/`NO_COLOR=1`/`TERM=dumb`:
  - absent: stdout exactly `No pscku logs found.\n`, stderr empty;
  - present, exactly four lines:
    ```text
    Logs: present (truncated=<true|false>, scanned_entries=<n>, scan_limit=1024)
    Operational: active=<true|false> active_bytes=<n> rotations=<n> rotated_bytes=<n> total_bytes=<n> lock=<true|false>
    Audit: active=<true|false> active_bytes=<n> rotations=<n> rotated_bytes=<n> total_bytes=<n> lock=<true|false>
    Unknown entries: <n>
    ```

### 5.2 `logs show`

Usage: `pscku logs show [options]`. No operands.

- Read-only, zero-write, no locks. Validates layout as in Section 4, then reads
  recognized **log files only** (active and canonical rotations; never lock
  sidecars, never unknown entries).
- **Deterministic order:** operational stream first, then audit stream. Within
  each stream, canonical rotations are read in descending numeric rotation
  order (highest `<N>` first, oldest to newest), then the active base file last
  (for example `pscku.log.2`, `pscku.log.1`, `pscku.log`). Lines within a file
  are read in ascending order starting at line `1`. Streams with no files
  contribute nothing.
- Files are opened `O_RDONLY|O_NOFOLLOW|O_CLOEXEC` and revalidated by `fstat`
  (regular, euid owner, exact `0600`, nlink 1, no special bits, same identity as
  scanned `lstat`). Metadata/identity mismatch or symlink race fails
  `environment.permission` (`entry_unsafe`); a file disappearing after
  enumeration fails `io.error` (`operation:"logs.show"`). File size is the
  `fstat` snapshot size; growth after snapshot is ignored for this invocation.
- **Record validation (strict).** Each raw line is treated as untrusted:
  1. A line is read up to `MaxRecordBytes+1` bytes including its terminating
     `\n`. If its length including `\n` exceeds `MaxRecordBytes` (16384),
     fail `logs.corrupt` reason `record_too_large` (even if the show record/byte
     limit would otherwise stop the scan).
  2. A non-empty final line lacking a terminating `\n` fails `unterminated_record`.
     An empty line (`\n` with zero preceding bytes) fails `blank_line`.
  3. Raw bytes must be valid UTF-8 with no BOM; invalid UTF-8/BOM fails
     `invalid_utf8`. Raw C0 controls other than the terminating `\n`, DEL, C1
     controls, U+2028/U+2029, or bidi embedding/isolate controls fail
     `control_character`. (A record must be one compact JSON object with no
     leading/trailing whitespace; leading/embedded whitespace syntax failures
     are `invalid_json`, and whitespace/other tokens after the object are
     `trailing_data`.)
  4. Parse one JSON value strictly: syntax errors -> `invalid_json`; duplicate
     keys at any object level -> `duplicate_key`; non-object top level -> `not_object`;
     trailing tokens/whitespace after the object -> `trailing_data`.
  5. All object values must be valid JSON scalars/arrays per the schema; `null`
     is never accepted (`wrong_type`). String escape sequences must decode to
     valid Unicode scalar values (unpaired surrogates -> `invalid_value`).
  6. Object keys are closed. Required common keys are `schema_version`, `ts`,
     `level`, `event`, `app_version`, `component`, `seq`, `redaction_version`.
     Optional common key is `invocation_id`. Event-specific keys are allowed
     only if listed for that `event` in the table below. Missing required key ->
     `missing_field`; any key not in common or allowed for that event ->
     `unknown_field`.
  7. Types/enums/grammars/ranges are checked per tables below. Any violation ->
     `wrong_type` (wrong JSON type) or `invalid_value` (malformed enum/timestamp/
     regex/range/control or empty event string). Any decoded string value
     longer than `MaxFieldBytes = 1024` bytes -> `field_too_large`. Any decoded
     string value containing C0/C1 controls, DEL, U+2028/U+2029, or bidi
     controls U+202A..U+202E/U+2066..U+2069 -> `invalid_value`.
  8. At most `MaxAttributes = 16` event-specific fields may be present ->
     otherwise `too_many_attributes`.

  Field rules (common fields):

  | Field | Required | Type and exact rule |
  | --- | --- | --- |
  | `schema_version` | yes | string, exactly `"1"` |
  | `ts` | yes | string matching `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$` and a valid UTC calendar time (exact millisecond UTC form emitted by `logging`; no offsets/fractions beyond 3 digits) |
  | `level` | yes | string, one of `DEBUG`, `INFO`, `WARN`, `ERROR` |
  | `event` | yes | string, one of the 21 events in the event table below |
  | `app_version` | yes | string matching `^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$` |
  | `component` | yes | string, one of `cli`, `config`, `pacman`, `aur`, `builder`, `cache`, `external`, `logging`, `diagnostics`, `telemetry` |
  | `invocation_id` | no | if present, string matching `^[A-Za-z0-9_-]{1,64}$` |
  | `seq` | yes | JSON integer (no fraction/exponent) in `1..18446744073709551615` |
  | `redaction_version` | yes | string, exactly `"1"` |

  Event-specific allowed fields and value rules:

  | Field | Type and exact rule |
  | --- | --- |
  | `mode` | string, `online` or `offline` |
  | `profile` | string matching `^[a-z0-9][a-z0-9_-]{0,31}$` |
  | `operation` | string, one of closed operations set: `search`, `info`, `install`, `remove`, `upgrade`, `upgradeable`, `list`, `source.add`, `source.list`, `source.remove`, `source.enable`, `source.disable`, `aur.search`, `aur.info`, `aur.review`, `aur.build`, `aur.install`, `repair`, `doctor`, `version`, `help`, `preview`, `build`, `full-upgrade` |
  | `result` | string matching `^[a-z][a-z0-9_-]{0,31}$` |
  | `error_code` | string matching `^[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)*$` |
  | `duration_ms`, `exit_code`, `target_count`, `requested`, `resolved`, `skipped`, `artifact_count`, `byte_count`, `record_count`, `dropped_count` | JSON integer (no fraction/exponent) in `0..9007199254740992` (`2^53`) |
  | `source_kind` | string, `official`, `aur`, `external`, or `custom` |
  | `source_class` | string, `default`, `user`, `env`, or `flag` |
  | `source_id` | string matching `^[a-z0-9][a-z0-9_-]{0,31}$` |
  | `sandbox` | string, `bwrap`, `nspawn`, or `podman` |
  | `backend`, `scope`, `category`, `approval_kind`, `override_kind` | string matching `^[a-z][a-z0-9_-]{0,31}$` |
  | `log_retained` | JSON boolean |
  | `url_origin` | string, either `<custom-source>` or matching `^[a-z][a-z0-9+.-]*://[A-Za-z0-9.\-:\[\]_]+$` (no path/query/fragment/userinfo; matches `logging.sanitizeOrigin` output) |
  | `path` | string, either matching `^<[A-Z][A-Z0-9_]*>(?:/[A-Za-z0-9._-]+)*$`, or exactly `/etc/pacman.conf`, or exactly `/etc/pacman.d/mirrorlist` |
  | `action` | string, one of `approve`, `reject`, `revoke`, `grant` |
  | `approval_id` | string matching `^[A-Za-z0-9._-]{1,128}$` |
  | `purpose` | string, `local_logs`, `diagnostics`, `crash_reports`, or `usage_telemetry` |
  | `policy_version` | string matching `^[a-z0-9][a-z0-9._-]{0,31}$` |
  | `destination_class` | string, `stdout`, `file`, or `preview` |
  | `commit` | string, exactly 40 or 64 lowercase hexadecimal characters |
  | `package_base` | string matching `^[A-Za-z0-9@._+/-]{1,128}$` |
  | `artifact_sha256` | string, exactly 64 lowercase hexadecimal characters |
  | `target_names` | JSON array of 1..16 strings, each matching `^[A-Za-z0-9@._+/-]{1,128}$` |

  Event catalog (exactly these events and allowed event-specific fields; a
  field not listed for the record's event is `unknown_field`):

  | Event | Allowed event-specific fields |
  | --- | --- |
  | `app.start`, `app.exit` | `mode`, `profile`, `result`, `exit_code`, `duration_ms` |
  | `command.start`, `command.finish` | `operation`, `result`, `error_code`, `duration_ms`, `target_count` |
  | `config.load` | `source_class`, `result`, `error_code` |
  | `repo.refresh`, `source.verify` | `source_kind`, `result`, `error_code`, `duration_ms`, `url_origin`, `source_id` |
  | `package.resolve`, `package.plan` | `requested`, `resolved`, `skipped`, `source_kind`, `result`, `error_code` |
  | `transaction.start`, `transaction.finish` | `operation`, `backend`, `result`, `exit_code`, `target_count`, `duration_ms`, `target_names` |
  | `build.start`, `build.finish` | `sandbox`, `result`, `exit_code`, `duration_ms`, `artifact_count`, `log_retained`, `package_base`, `commit` |
  | `security.verification_failed` | `error_code`, `source_kind`, `operation`, `artifact_sha256`, `target_names` |
  | `security.override_used` | `error_code`, `source_kind`, `operation`, `override_kind`, `target_names` |
  | `approval.changed` | `action`, `approval_kind`, `approval_id`, `package_base`, `commit` |
  | `consent.changed` | `purpose`, `action`, `policy_version` |
  | `diagnostics.export` | `scope`, `destination_class`, `result`, `byte_count` |
  | `telemetry.queue`, `telemetry.flush` | `category`, `record_count`, `result`, `error_code` |
  | `logging.error` | `error_code`, `dropped_count` |

  Event strings present must be non-empty and match exactly (empty string is
  `invalid_value`). JSON object key order in output is not semantically
  significant; the canonical encoder emits common fields and event fields in
  the fixed order of `logging.outputRecord` (`schema_version`, `ts`, `level`,
  `event`, `app_version`, `component`, `invocation_id` if present, `seq`,
  event-specific fields, then `redaction_version`).

- **Show limits and truncation:** Records are appended to output in the
  deterministic order above until a limit stops the scan.
  - `MaxShowRecords = 512`: after 512 valid records are returned, no further
    record is read or validated. `truncated` is `true` if unread bytes remain
    in the current snapshot file or any later recognized non-empty log file;
    otherwise `false`.
  - `MaxShowBytes = 8388608`: `returned_bytes` is the sum of raw source line
    byte lengths (including `\n`) of returned records. Before accepting a next
    record, if reading it would make `returned_bytes` exceed `MaxShowBytes`, it
    is not validated or returned and the scan stops with `truncated:true` (its
    raw length is still checked against `MaxRecordBytes` and fails
    `record_too_large` if oversized). A bounded one-line lookahead beyond
    `MaxShowBytes` (at most `MaxRecordBytes+1` bytes) is permitted solely to
    make this decision; the scanner never reads more than
    `MaxShowBytes + MaxRecordBytes + 1` source bytes total. File ends/directory
    ends without further data leave `truncated:false`.
  - Truncation is success (`ok:true`, exit `0`), not `logs.corrupt`. Validation
    covers only records visited within the limits; corruption after the stopping
    point is not detected (limitation).
- **Corruption failure:** On the first invalid record in deterministic order,
  fail `ok:false`, `data:null`, `error.code:"logs.corrupt"` (exit `1`) with
  details exactly:
  `{"operation":"logs.show","stream":"operational"|"audit","file":"<basename>","line":<1-based int>,"reason":"<closed reason>"}`
  where `<basename>` is one of the six recognized basenames (safe fixed name)
  and `<reason>` is one of `record_too_large`, `unterminated_record`,
  `blank_line`, `invalid_utf8`, `control_character`, `invalid_json`,
  `duplicate_key`, `not_object`, `trailing_data`, `missing_field`,
  `unknown_field`, `wrong_type`, `invalid_value`, `field_too_large`,
  `too_many_attributes`, or `scan_limit` (for the directory scan-limit failure,
  details are `{"operation":"logs.show","stream":null,"file":null,"line":0,"reason":"scan_limit"}`).
  No raw line content, decoded field value, or absolute path may appear in any
  error field, warning, or human diagnostic. Human stdout is empty on failure.
- Exact JSON `data` shape on success:

```json
{
  "exists": true,
  "truncated": false,
  "scanned_entries": 5,
  "scan_limit": 1024,
  "max_records": 512,
  "max_bytes": 8388608,
  "returned_records": 1,
  "returned_bytes": 318,
  "unknown_entries": 1,
  "records": [
    {
      "stream": "operational",
      "file": "pscku.log.1",
      "line": 1,
      "record": {
        "schema_version": "1",
        "ts": "2026-12-20T15:04:05.123Z",
        "level": "WARN",
        "event": "build.finish",
        "app_version": "0.4.0",
        "component": "builder",
        "invocation_id": "c1f6b7e2a4d94e2f8b3c5a6d7e8f9012",
        "seq": 42,
        "result": "failure",
        "error_code": "build.failed",
        "duration_ms": 1234,
        "exit_code": 4,
        "sandbox": "bwrap",
        "log_retained": false,
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "package_base": "example",
        "redaction_version": "1"
      }
    }
  ]
}
```

- Absent directory: `exists:false`, `truncated:false`, `scanned_entries:0`,
  `scan_limit:1024`, `max_records:512`, `max_bytes:8388608`,
  `returned_records:0`, `returned_bytes:0`, `unknown_entries:0`,
  `records:[]`. Present directory with no recognized log files/records is the
  same with `exists:true`.
- Human output under fixed fixtures/`NO_COLOR=1`/`TERM=dumb`:
  - absent: stdout exactly `No pscku logs found.\n`;
  - present with zero records: stdout exactly `No log records.\n`;
  - otherwise one line per returned record, in deterministic order:
    ```text
    <stream> <file>:<line> <ts> <level> <event>[ <field>=<json-value>]...
    ```
    where optional fields appear only when present for that record, in the
    fixed event-field order listed in the canonical record order above; each
    `<json-value>` is a compact JSON scalar (strings quoted with JSON escaping
    of controls/line separators/bidi controls, numbers/booleans bare) or compact
    JSON array (`target_names`). No raw control/ANSI/terminal escape bytes may
    be emitted to stdout/stderr.
  - If `truncated:true`, append exactly one stdout line after all records:
    `Logs truncated: returned_records=<n> returned_bytes=<n> max_records=512 max_bytes=8388608.`
    (not suppressed by `--quiet`, omitted in `--json` mode).
  - `--verbose` adds bounded detail on stderr only; `--quiet` never suppresses
    requested record lines or the truncation line.

### 5.3 `logs purge`

Usage: `pscku logs purge [--dry-run] [options]`. No operands.
Canonical command `logs.purge`.

#### 5.3.1 `--dry-run`

- Read-only, zero-write preview: no TTY requirement, never prompts/reads stdin,
  never creates/locks lock sidecars or the logs directory, never unlinks.
- Validates layout/entries as in Section 4; preflights all recognized entries
  (locks validated metadata-only; planned leaves are all recognized active and
  canonical-rotation log files for both streams). For each planned leaf a
  snapshot is opened/`fstat`-validated and hashed with SHA-256 over exactly its
  snapshot size bytes; total planned bytes MUST be `<= PurgeMaxRevalidateBytes`
  (64 MiB), otherwise fail `logs.corrupt` (exit `1`) with
  `{"operation":"logs.purge","stream":null,"file":null,"line":0,"reason":"revalidate_limit"}`
  before producing output. If a leaf disappears/changes identity during
  preflight before output, fail `cancelled` (exit `5`) with
  `{"operation":"logs.purge","reason":"plan_changed"}` and no changes; read
  errors fail `io.error`; unsafe entries fail `environment.permission`.
- Returns success exit `0` with `data.dry_run:true`, predicted summary counts,
  `vanished_files:0`, `vanished_bytes:0`, `locks_created:0`. Absent logs:
  `exists:false` with all summary integers `0`. No preview/prompt is printed;
  human mode prints only the result summary (Section 5.3.5).

#### 5.3.2 Real purge gates and preflight

Order is fixed:

1. Usage/applicability and euid-0 gate (Section 2.3). `--yes` is rejected
   (`usage.unsupported_flag`, exit `2`).
2. Operand rejection (`usage.invalid_argument`, exit `2`).
3. TTY/consent gate: requires stdin TTY, stderr TTY, `--no-input` absent, and
   prompt environment available, checked in that order (reasons
   `stdin_not_tty`, `stderr_not_tty`, `no_input`, `prompt_unavailable`). Failure
   is `consent.required` (exit `5`) with
   `{"operation":"logs.purge","reason":"<reason>"}` before path resolution,
   preflight, preview, prompt output, or stdin read. stdout may be redirected/
   piped and does not affect the gate.
4. Path resolution (`environment.state_unavailable`, exit `3`, details
   `{"operation":"logs.purge","reason":"logs_unavailable"}` when unresolvable)
   and layout validation (Section 4). Context cancellation ->
   `cancelled` reason `context_cancelled` before any change.
5. Read-only preflight with no locks held: enumerate/validate entries and build
   the plan of all recognized active+rotated log files for both streams
   (lock sidecars are validated metadata-only and preserved; unknown entries
   preserved and counted). Each planned leaf plan record includes stream,
   basename, device/inode identity, file type, mode `0600`, owner euid, nlink
   `1`, snapshot size, and SHA-256 digest of exactly the snapshot bytes read
   via an opened `O_NOFOLLOW` fd (bounded total read `PurgeMaxRevalidateBytes`;
   exceed -> `logs.corrupt` reason `revalidate_limit` as in 5.3.1). If
   `LogsDir` is absent: plan is empty with `exists:false`. Preflight drift
   (leaf identity/meta changed between directory scan and snapshot, or leaf
   vanished before preview) fails `cancelled` reason `plan_changed` with no
   changes; unsafe race layout -> `environment.permission`; read failure ->
   `io.error`.
6. Print aggregate preview to stderr in both human and JSON modes, then prompt
   on stderr with default **No** using `tty.Environment.Confirm`; no locks are
   held across preview/prompt. Exact preview/prompt in Section 5.3.4.
   Decline/empty/EOF/closed/overlong (>4096-byte input)/other invalid input ->
   `cancelled` (exit `5`) details `{"operation":"logs.purge","reason":"declined"|"empty_input"|"eof"|"invalid_input"|"overlong_input"}`
   with no filesystem changes and no success data. Only ASCII case-insensitive
   `y`/`yes` proceeds.

#### 5.3.3 Locks, revalidation, and removal

After confirmation:

1. Re-check `LogsDir`. If the preflight plan had `exists:false`:
   - if `LogsDir` is still absent: succeed with `exists:false`, all summary
     integers `0`, creating nothing (no locks/dirs);
   - if `LogsDir` now exists: abort `cancelled` reason `plan_changed` with no
     creation/locks.
   If the preflight plan had `exists:true` and `LogsDir` is now absent: succeed
   with `exists:false`, all summary integers `0`, creating nothing.
2. Validate existing directory layout again; acquisition of both stream locks
   in fixed operational-then-audit order per Section 4.3 (creating missing
   `0600` lock sidecars only here, inside the existing validated `0700`
   `LogsDir`; never outside it; `locks_created` counts newly created lock
   sidecars, `0..2`). Lock wait timeout -> `environment.lock_busy`; unsafe lock/
   dir -> `environment.permission`.
3. Under both locks, re-scan/re-plan before deleting anything:
   - Any **new** recognized log file not in the preview plan, or any planned
     leaf whose identity/type/mode/owner/nlink/size/digest/allowlist changed
     from the preview plan -> abort `cancelled` (exit `5`) with
     `{"operation":"logs.purge","reason":"plan_changed"}` before removal (lock
     files created remain; no planned leaves removed).
   - A planned leaf confirmed absent is skipped (not an abort) and counted in
     `vanished_files`/`vanished_bytes`.
   - Unsafe layout/entry/lock at any point -> `environment.permission`
     (`logs_dir_unsafe`/`entry_unsafe`/`lock_unsafe`).
4. For each remaining planned leaf, immediately before its unlink revalidate
   with `lstat`/open-fd checks: it is still an allowlisted recognized basename
   in the validated `LogsDir`, regular, euid-owned, exact `0600`, nlink `1`, no
   special bits, and its device/inode/type/mode/owner/nlink/size and SHA-256
   content digest equal the preview plan snapshot (re-read budget total
   `<= PurgeMaxRevalidateBytes`; if the revalidation read budget would be
   exceeded, abort `cancelled` reason `plan_changed` without further removals).
   - Vanished leaf: skip and add to `vanished_files`/`vanished_bytes`.
   - Drift/swap/metadata/content mismatch: abort `cancelled` (exit `5`) reason
     `plan_changed`; no further leaves are unlinked.
   - Unsafe layout/swap detected as unsafe entry/lock -> `environment.permission`
     (`entry_unsafe`/`lock_unsafe`).
   - Unlink failure (other than ENOENT treated as vanished) -> `io.error`
     (exit `1`); never report success.
5. Unlink only the validated leaf path within `LogsDir` (never follow symlinks;
   never touch lock sidecars or unknown entries). Increment actual removed
   `operational_*`/`audit_*` counts and bytes only on successful unlink; compute
   `total_files`/`total_bytes` from actual removals. Release locks in reverse
   order (files remain). Report actual result summary (exit `0`). Partial
   progress on mid-execution drift/unlink failure is possible and is never
   reported as success; retry is idempotent (already removed leaves are simply
   absent).

#### 5.3.4 Preview and prompt (real purge only)

Preview written to stderr after TTY gate/preflight, before prompt, in both
human and JSON modes:

```text
pscku logs purge plan (exists=<true|false>):
operational_files: <n>
operational_bytes: <n>
audit_files: <n>
audit_bytes: <n>
total_files: <n>
total_bytes: <n>
unknown_entries_preserved: <n>
```

The exact prompt string passed to `tty.Environment.Confirm` (never written to
stdout; contains counts only):

```text
Purge pscku logs (operational_files=<n>, operational_bytes=<n>, audit_files=<n>, audit_bytes=<n>)?
```

`tty.Environment.Confirm` appends ` [y/N] ` (trailing space, no newline) on
stderr. Default is **No**; stdin is never read unless stdin+stderr are TTYs and
`--no-input` is absent. Preview/prompt MUST NOT contain log content, package
names, paths, or host details.

#### 5.3.5 Result data and human output

Exact JSON `data` shape (dry-run predicted or real actual):

```json
{
  "dry_run": false,
  "exists": true,
  "summary": {
    "operational_files": 2,
    "operational_bytes": 2300,
    "audit_files": 1,
    "audit_bytes": 500,
    "total_files": 3,
    "total_bytes": 2800,
    "vanished_files": 0,
    "vanished_bytes": 0,
    "unknown_entries_preserved": 1,
    "locks_created": 0
  }
}
```

- `dry_run` is `true` exactly for `--dry-run`, else `false`. For dry-run all
  summary fields are predicted; `vanished_files`, `vanished_bytes`, and
  `locks_created` are `0`. For real execution `operational_*`/`audit_*`/
  `total_*` are actual successful removals (`total_files =
  operational_files + audit_files`; `total_bytes = operational_bytes +
  audit_bytes`), `vanished_*` are confirmed absent/skipped planned items,
  `unknown_entries_preserved` is the preflight count of unknown entries (never
  modified), and `locks_created` is the number of missing lock sidecars created
  (`0..2`). Absent logs returns `exists:false` with all summary integers `0`.
- Human stdout (both dry-run and confirmed real execution; absent included):

```text
Logs purge (dry_run=<true|false>, exists=<true|false>)
operational_files: <n>
operational_bytes: <n>
audit_files: <n>
audit_bytes: <n>
total_files: <n>
total_bytes: <n>
vanished_files: <n>
vanished_bytes: <n>
unknown_entries_preserved: <n>
locks_created: <n>
```

In `--json` mode stdout is the single JSON envelope and no human summary is
written. Failures write empty stdout in human mode and use standard stderr
errors; JSON failures emit one failure envelope.

## 6. Exit statuses, error codes, and details

Envelope rules follow v0.1/v0.3: `--json` emits exactly one
`pscku.output.v1` UTF-8 object plus trailing newline on stdout with
`schema`, `ok`, `command` (canonical dotted path `logs.status`/`logs.show`/
`logs.purge`, or group `"logs"` for missing subcommand, `null` when no valid
path), `data`, `error` (`code`,`message`,`details`) or `null`, and `warnings`
(always `[]`; no warning codes are defined for `logs`). Failure envelopes have
`ok:false`, `data:null`. Field names are lowercase `snake_case`; counts/bytes are
JSON integers; booleans are booleans; arrays are `[]` when empty; timestamps
are UTC RFC 3339. Details/messages/paths MUST NOT contain raw log content,
decoded field values, secrets, absolute host paths, or environment dumps.

| Code | Exit | Triggers | Details |
| --- | --- | --- | --- |
| `usage.no_command` | `2` | Bare non-TTY invocation (existing). | Existing behavior. |
| `usage.unknown_command` | `2` | Unknown top-level/`logs` subcommand or help topic; `logs prune`. | Existing bounded details. |
| `usage.missing_argument` | `2` | `pscku logs` without subcommand; missing option value. | `{"command":"logs"}` for missing subcommand. |
| `usage.invalid_argument` | `2` | Any operand on `logs.*`; invalid option value; boolean `=value`. | Existing bounded details; operands rejected after euid gate. |
| `usage.unknown_flag` | `2` | Unrecognized option. | Existing behavior; never echo `=value`. |
| `usage.conflict` | `2` | Repeated single-occurrence option; `--quiet`+`--verbose`; `--no-color`+`--color=always`; config conflicts. | Existing behavior. |
| `usage.unsupported_flag` | `2` | Any known inapplicable option in Section 3.2, including `--yes`, `--dry-run` on status/show, config/profile/offline/root/source/plan-digest, source/AUR/repair flags, and `--kind pacman-repo` on `logs.*`. | Existing bounded details `{"command","option","argument_index"}`. |
| `policy.root_execution_denied` | `5` | Any executed `logs.status`/`logs.show`/`logs.purge` (including `--dry-run`) under euid `0`. | Exactly `{"command":"logs.status"|"logs.show"|"logs.purge"}`; no paths/content. Before any path read/scan/lock/prompt/stdin. |
| `environment.state_unavailable` | `3` | `LogsDir` cannot be resolved (`StateAvailable` false/empty path). | `{"operation":"logs.status"|"logs.show"|"logs.purge","reason":"logs_unavailable"}`. |
| `environment.permission` | `3` | Unsafe logs directory/layout/recognized entry/lock sidecar, or unsafe swap/race detected during open/revalidation. | `{"operation":"logs.status"|"logs.show"|"logs.purge","reason":"logs_dir_unsafe"|"entry_unsafe"|"lock_unsafe"}`; no raw paths/content. |
| `environment.lock_busy` | `3` | Real purge bounded lock wait timeout/cancel before both stream locks acquired. | `{"operation":"logs.purge","reason":"lock_busy","wait_ms":2000}`. |
| `logs.corrupt` | `1` | **New additive runtime code.** `logs.show` malformed/unsafe record or directory scan limit; `logs.purge` scan limit or preflight/revalidation read-budget exceed (`revalidate_limit`). | Record-level: `{"operation":"logs.show","stream":"operational"|"audit","file":"<basename>","line":<1-based int>,"reason":"<closed reason>"}`. Directory/budget-level: `{"operation":"logs.show"|"logs.purge","stream":null,"file":null,"line":0,"reason":"scan_limit"|"revalidate_limit"}`. Closed reasons: `scan_limit`, `revalidate_limit`, `record_too_large`, `unterminated_record`, `blank_line`, `invalid_utf8`, `control_character`, `invalid_json`, `duplicate_key`, `not_object`, `trailing_data`, `missing_field`, `unknown_field`, `wrong_type`, `invalid_value`, `field_too_large`, `too_many_attributes`. No raw content. |
| `io.error` | `1` | Read/open/close/unlink failure not classified as unsafe/permission, or recognized file vanished between enumeration and open/show. | `{"operation":"logs.status"|"logs.show"|"logs.purge"}` (bounded). Partial purge progress possible; never success. |
| `consent.required` | `5` | Real `logs.purge` without interactive stdin TTY, without stderr TTY, with `--no-input`, or prompt environment unavailable. | `{"operation":"logs.purge","reason":"stdin_not_tty"|"stderr_not_tty"|"no_input"|"prompt_unavailable"}`; before scan/preview/prompt/stdin read. |
| `cancelled` | `5` | Real purge decline/empty/EOF/overlong/invalid input; preflight/execution drift; context cancellation. | `{"operation":"logs.purge","reason":"declined"|"empty_input"|"eof"|"invalid_input"|"overlong_input"|"context_cancelled"|"plan_changed"}`; no success data. |

Implementation MUST add `logs.corrupt` to the canonical runtime error mapping
(`internal/errs`, family `runtime`, exit `1`); all other referenced codes
already exist in the canonical families. `logs.status` MUST NOT return
`logs.corrupt` (metadata-only, truncation-only). Error precedence follows
Section 2.3: usage/help checks precede the euid gate, which precedes operand
rejection, which precedes the real-purge TTY gate and path/layout/content
errors. For example non-root `logs purge extra` -> `usage.invalid_argument`
(`2`) before `consent.required` (`5`); euid-0 `logs purge extra` ->
`policy.root_execution_denied` (`5`).

Human errors use existing concise stderr format:
`pscku: error: <message> [<code>]`, optional `hint: ...`, and `--verbose`
bounded details on stderr only. No stack traces by default. In `--json` mode the
concise error may still be written to stderr while stdout carries only the one
envelope.

## 7. Privacy, security, and explicit non-goals

### 7.1 Security and privacy properties

- Logs are untrusted input: strict allowlisted schema validation, bounded
  record/field/array sizes, UTF-8/control validation, and JSON-escaped human
  display prevent terminal escape/control injection, forged lines, and
  unbounded output. Rejected lines are never echoed.
- Logs remain private user data (owner-only `0700` directory, `0600` files and
  locks). Unsafe layout is refused, never repaired. No symlink is followed;
  race/swap handling fails closed as `environment.permission` or
  `cancelled`/`plan_changed`.
- No `logs` command elevates, performs network I/O, reads credentials/config/
  environment secrets, or touches package/system logs (including pacman's
  `/var/log/pacman.log`) or journald.
- `logs show` does not add semantic redaction; records were redacted at write
  time and are validated against the emitted schema, but a malicious file that
  satisfies the schema may contain arbitrary valid allowlisted values. Users
  must treat output as private diagnostics; sharing/pasting output is outside
  this contract.
- euid-0 refusal prevents root from inspecting or purging a user's private
  logs (research: root never reads/writes user logs; a root-owned separate log
  path is out of scope).
- Structural validation is not integrity or authenticity verification: a
  same-user attacker can rewrite well-formed records. No hash chain, signature,
  secure erase, or backup/snapshot deletion is provided.
- `logs status`/`show` take no locks; concurrent writes/rotation by a logging
  writer may be observed. `show` may fail closed (`logs.corrupt`, or
  `io.error`/`environment.permission` on a race) rather than guess; rerun on a
  stable snapshot. Real `logs.purge` holds both stream locks across revalidation
  and unlink, serializing with `internal/logging` writers, and aborts on drift;
  preflight/prompt occur outside locks, so concurrent changes yield
  `plan_changed`.

### 7.2 Compatibility and limitations

- Additive v0.4 surface only: no changes to v0.3 commands, config schema,
  log JSONL schema/version, redaction rules, rotation/retention defaults,
  cache, helper, or state formats. `logs.corrupt` is an additive runtime code
  (exit `1`); existing error mappings are unchanged.
- Rotation recognition requires canonical positive decimal suffixes
  (`^[1-9][0-9]{0,17}$`). Noncanonical rotation-like names (for example
  `pscku.log.0`, `pscku.log.01`, compressed names) are unknown entries and are
  preserved, even if external tooling or older helpers might treat them
  differently. Generated `internal/logging` rotations use canonical `.N` names.
- Only uncompressed JSONL log files produced by `internal/logging` are
  validated/displayed/purged; no gzip/xz/other compression, no log file content
  from build workspaces, diagnostics, pending queues, or system logs.
- Purge handles only the present directory entries; files already rotated away,
  copied, backed up, snapshotted, or held open by another process remain
  outside its control. Unlinked data is not securely erased. Lock creation for
  real purge may leave persistent lock files even if later revalidation aborts.
- Scan limit 1024: `status` reports lower bounds with `truncated:true`; `show`
  and `purge` fail `logs.corrupt` (`scan_limit`) because complete bounded
  operation cannot be guaranteed.
- Show limit 512 records / 8 MiB: output is a bounded prefix, not a complete
  dump; truncation is reported honestly and validation after the stop point is
  not performed.
- Purge revalidation budget 64 MiB: larger planned logs fail
  `logs.corrupt` (`revalidate_limit`) rather than being hashed unboundedly; no
  partial purge occurs from that failure.
- No lock coordination for `status`/`show`/`purge --dry-run`; external
  processes that modify recognized files outside `internal/logging` are
  untrusted and may cause validation/permission failures.

### 7.3 Explicit non-goals

- No diagnostics bundle, telemetry, crash upload, log export, network upload,
  or `PSCKU_NO_TELEMETRY`/consent changes.
- No `logs tail`/`follow`/streaming, filtering/search/query language, line-range
  selection, file/stream operands, `--path`, `--root`, `--file`, or arbitrary
  log path access.
- No log writing, clearing beyond recognized leaves, rotation trigger, retention
  configuration, compression, truncation, repair/quarantine, or log schema
  changes.
- No management of approvals, consents, keyrings, source state, cache,
  workspaces, helper audit logs, pacman logs, journald, or build logs.
- No secure erase, tamper-evidence/hash-chain verification, authenticity
  claims, or recovery of corrupted records; corrupted records fail closed and
  are never rewritten.
- No configuration keys, environment switches, or per-command limits; no
  `--yes`/unattended purge; no `logs prune` alias; no root access path.
