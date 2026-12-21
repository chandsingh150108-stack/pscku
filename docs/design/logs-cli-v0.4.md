# pscku v0.4 `logs` CLI contract

**Status:** Normative design contract for implementation and deterministic
tests. It adds the `logs` command group in v0.4 without changing existing
v0.3 commands, config schema, storage formats, or log record schema versions;
the only schema change is the additive `error_code` allowlist extension on
`transaction.start`/`transaction.finish`/`build.start`/`build.finish` in
Section 5.2, matching [`logging-integration-v0.4.md`](logging-integration-v0.4.md)
Section 4.4 (existing records remain valid, field order and `MaxAttributes`
unchanged).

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
   `XDG_STATE_HOME` or `$HOME/.local/state`) and, for safety checks only, its
   ancestor components. They MUST NOT access, list, read, write, create, or
   delete sibling state/approvals/consents/keyrings/source state/audit/pins/ops/
   locks under `<state>/pscku/v1`, cache or workspaces, config, registry, or any
   other path. `paths.LogFile` and `paths.AuditLog` name two fixed children of
   `LogsDir`; recognized rotation and lock names below are fixed siblings inside
   the same directory. Ancestor access is limited to `lstat` of each component
   and opening `LogsDir` itself when present (Section 4.1); no `logs` command
   reads config or state content.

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
     NOT open log files for reading. It performs `lstat`/`fstatat`/directory-
     listing metadata inspection only (through a read-only `LogsDir` dirfd).
   - `logs.show` and `logs.purge --dry-run` MUST NOT create the logs directory,
     create lock sidecars, acquire locks, modify any file/directory, or write
     state; they only list/read existing recognized entries. `logs.purge
     --dry-run` never prompts and never reads stdin.
   - Real `logs.purge` is the only write path. It MUST ONLY unlink planned
     recognized log files (active files and canonical rotations) after
     revalidation and MAY create missing lock sidecars as specified in Section
     5.3. It MUST NOT unlink lock sidecars, modify/delete unknown entries,
     truncate files, write log records, remove the logs directory, or touch any
     sibling path. Real and dry-run purge inspect and hash file bytes for
     metadata identity/digest revalidation only: purge does NOT parse JSONL
     record content, so layout-valid log files with corrupt JSONL content are
     planned and purgeable; only unsafe metadata/layout is refused.
   - `logs` commands MUST NOT write structured log records or audit events for
     their own execution (this avoids self-created log files after purge and
     keeps all zero-write guarantees strict).

6. **Treat logs as untrusted input.** `logs.show` validates every returned
   record strictly against the fixed allowlisted JSONL schema before emitting
   it and, on the first invalid record (deterministic order), fails closed with
   `logs.corrupt`, `ok:false`, `data:null`, and exact details (Section 5.2);
   it never emits raw rejected line content and renders human output without
   terminal control sequences. `logs.status` is metadata-only: it never reads
   content or reports `logs.corrupt` for content findings or truncation.

7. **Fixed limits (not configurable):**

   | Constant | Value | Meaning |
   | --- | --- | --- |
   | `MaxScanEntries` | `1024` | Maximum directory entries examined in one `logs` scan; streaming enumeration reads at most 1025 raw dirents (`MaxScanEntries+1`) to detect overflow. |
   | `MaxShowRecords` | `512` | Maximum records returned/validated by `logs.show`. |
   | `MaxShowBytes` | `8388608` (8 MiB) | Maximum source bytes of returned records in `logs.show` (sum of raw record lines including `\n`). |
   | `MaxRecordBytes` | `16384` (16 KiB) | Maximum serialized JSONL record line including its terminating newline. Matches `logging.MaxRecordBytes`. |
   | `PurgeMaxRevalidateBytes` | `67108864` (64 MiB) | Maximum total planned leaf bytes read/hashed by `logs.purge` during preview preflight, and separately the maximum under-lock revalidation hash budget (total invocation <= 128 MiB); any single leaf larger than 64 MiB is rejected. |
   | `LockWait` | `2000` ms | Bounded wait for real purge stream-lock acquisition (mirrors the v0.3 cache lock wait). |

   Exceeding a scan/show record/byte bound is described in Sections 5.1–5.3;
   there is no option or config key to raise or lower any limit. Status byte
   sums use checked/saturating arithmetic and saturate at `9007199254740992`
   (`2^53`); purge read/digest budgets and accounting use checked/saturating
   arithmetic as well.

8. **Recognized layout.** Inside `LogsDir`, the only recognized names are:

   | Name pattern | Kind | Purge behavior |
   | --- | --- | --- |
   | `pscku.log` | Operational active log | Planned removal leaf |
   | `pscku.log.<N>` | Operational rotation; `<N>` is a canonical positive decimal integer matching `^[1-9][0-9]{0,17}$` (shared with `internal/logging`; for example `.999` is canonical) | Planned removal leaf |
   | `pscku.log.lock` | Operational stream lock sidecar | Never read as log, never unlinked |
   | `pscku-audit.log` | Audit active log | Planned removal leaf |
   | `pscku-audit.log.<N>` | Audit rotation; same exact canonical `<N>` grammar (`^[1-9][0-9]{0,17}$`; `.999` is canonical, never a small-index threshold) | Planned removal leaf |
   | `pscku-audit.log.lock` | Audit stream lock sidecar | Never read as log, never unlinked |

   Every other directory entry (including `pscku.log.0`, `pscku.log.01`
   and other leading-zero/noncanonical suffixes, `pscku.log.1.tmp`, compressed
   names, subdirectories, symlinks, sockets, and any other file) is an
   **unknown entry**: it MUST be preserved untouched and counted in
   `unknown_entries`. Unknown entries are never followed, opened, validated
   recursively, or included in plans. The rotation suffix grammar is identical
   to the grammar used by the writer/rotation code in `internal/logging`; no
   cutoff below `.999` exists.

9. **Empty/absent logs.** The logs directory is optional. If `LogsDir` cannot
   be resolved (`StateAvailable` false / empty `LogsDir`), `logs` commands fail
   `environment.state_unavailable` (exit `3`). If it resolves but any component
   from the root to `LogsDir` is missing (`lstat` -> ENOENT on a missing
   component, with no unsafe existing prefix), logs are absent: `logs.status`,
   `logs.show`, and `logs.purge --dry-run` succeed with `exists:false` and zero
   counts; real `logs.purge` follows the TTY/prompt flow in Section 5.3 and on
   confirmation succeeds with `exists:false` and zero counts, creating nothing.
   Any existing unsafe component fails `environment.permission` (exit `3`) with
   reason `logs_dir_unsafe` (Section 4.1).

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
  `usage.missing_argument` (exit `2`, envelope `command:"logs"`) with the
  existing parser's generic details
  `{"command":"logs","argument_index":<n>}` where `<n>` is the parser's
  1-based argv token index of the group (`2` for bare `pscku logs`, including
  any preceding option tokens). Parser/app tests assert this generic shape.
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

- Existing help forms extend to `logs`: root help includes a `logs` group line
  after `cache` and before `repair`, consistent with the existing root group
  order `source`, `aur`, `cache`, `logs` (before `repair`/`doctor`/`version`/
  `help`); `pscku logs --help`, `pscku help logs`, and `pscku logs -h` return
  group help with topic `"logs"` (usage line
  `pscku logs <status|show|purge> [options] [--] [operands...]`; subcommand
  summaries; only presentation flags appear at group level; `--dry-run` is not
  advertised at group level; group/config/flags rules unchanged).
- `pscku help logs status`, `pscku help logs.status`, `pscku logs status
  --help`/`-h` return topic `"logs.status"` with usage
  `pscku logs status [options]` and read-only classification. Same for
  `logs.show` (`pscku logs show [options]`) and `logs.purge`
  (`pscku logs purge [--dry-run] [options]`). `logs.purge` help advertises
  `--dry-run` as supported (read-only preview) together with the default-No
  confirmation warning for mutating purge; it never advertises `--yes`.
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
   `usage.invalid_argument` (`2`). Usage/applicability always precedes the
   euid gate: euid-0 `pscku logs status --offline` is
   `usage.unsupported_flag` (`2`), `pscku logs` is `usage.missing_argument`
   (`2`) regardless of euid, while euid-0 `pscku logs status extra` reaches the
   gate first and is `policy.root_execution_denied` (`5`).)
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

### 4.1 Logs directory and ancestor policy

`LogsDir` is `paths.Resolve().LogsDir` (`<state>/pscku/logs`). Paths resolution
is pure environment lookup; no config/state/cache path is opened. The
ancestor/path policy is unified with the writer's policy in `internal/logging`
and `internal/paths`:

- `logs` commands may `lstat` only the components from `/` to `LogsDir`, and may
  open/lock only `LogsDir` itself (and recognized child entries through its
  opened dirfd). No other path is inspected, opened, or locked.
- Every existing path component from `/` to `LogsDir` MUST be inspected with
  `lstat` without following symlinks. Every component MUST be a real directory,
  never a symlink or non-directory; a symlink or non-directory fails
  `environment.permission` (exit `3`) with reason `logs_dir_unsafe`. Existing
  ancestors that are not pscku state (for example `/home`, `/tmp`, `/home/<user>`)
  MUST reject group/world write permission bits unless they carry the sticky
  bit (such as `/tmp`); they are not otherwise required to be `0700` or
  root/euid-owned by this check.
- If `<state>/pscku` is present, it MUST be a real directory owned by the
  invoking effective UID with exact mode `0700` and no `setuid`/`setgid`/`sticky`
  special bits (matching the writer's private-directory rules).
- If present, the final `LogsDir` MUST be a real directory owned by the invoking
  effective UID with exact permission bits `0700` and no `setuid`/`setgid`/
  `sticky` bits. Any failure (symlink, non-directory, wrong owner, wrong mode,
  special bits, group/world-writable non-sticky ancestor, `EACCES`, or other
  stat error) fails `environment.permission` (exit `3`) with reason
  `logs_dir_unsafe`. The directory is never repaired, chmodded, or recreated.
- If any component from `/` to `LogsDir` is missing (`ENOENT` on that component
  with no unsafe existing prefix), logs are absent for every `logs` command
  (`exists:false`, no creation), including when the final `LogsDir` or an
  intermediate component is missing. Absence is never an error and never
  triggers `Mkdir`/repair.
- Every operation that enumerates or touches entries MUST hold an opened
  `LogsDir` dirfd obtained only after the ancestor checks (read-only directory
  open with no write access). All entry access is dirfd-relative via
  `openat`/`fstatat`/`unlinkat` with `O_NOFOLLOW|O_CLOEXEC`; content opens add
  `O_NONBLOCK`. The opened directory fd is `fstat`-verified as the safe
  euid-owned `0700` real directory with no special bits, and its `(dev,ino)`
  identity is recorded in the purge preview plan and compared again before
  locking and before/while unlinking. A detected directory swap/identity
  mismatch on purge is `cancelled` reason `plan_changed` (exit `5`), or
  `environment.permission` (`logs_dir_unsafe`) if the swapped/replaced layout
  is unsafe; status/show refuse unsafe swaps as `environment.permission`.

### 4.2 Recognized entries and scan bound

Directory enumeration is streaming: `MaxScanEntries = 1024` bounds the raw
directory entries examined, and at most `MaxScanEntries+1 = 1025` raw dirents
are read from the directory stream. If a 1025th dirent is observed, the
directory is truncated; no further dirents are read and no full-directory read
or global sort is required. The at most 1024 examined entries are sorted by
basename byte order **before classification** (for an untruncated directory
this is a complete order; for a truncated directory it orders only the first
1024 raw entries selected by streaming enumeration, without any global-sort
requirement). `scanned_entries` is the number of examined entries (`0..1024`).

Each examined entry's basename is classified exactly by Section 1 item 8. The
canonical rotation suffix grammar is the shared `^[1-9][0-9]{0,17}$`; `.999`
(and any canonical positive suffix up to 18 digits) is canonical, while
`.0`, `.01`, other leading-zero/noncanonical suffixes, compressed names, and
everything else are unknown entries preserved untouched. Recognized log files
and lock sidecars MUST satisfy all of:

- regular file (not symlink, directory, FIFO, socket, device, or other type),
  opened/checked dirfd-relative with `O_NOFOLLOW|O_CLOEXEC`;
- owned by the invoking effective UID;
- exact permission bits `0600`, with no setuid/setgid/sticky bits;
- link count `nlink == 1`;
- for log files, any size is allowed within the operation's own read/digest
  budget (`MaxRecordBytes` per record for `show`; `PurgeMaxRevalidateBytes` for
  `purge`, with any single leaf above 64 MiB rejected for purge); for lock
  files, content is never read and size is not constrained.

Any recognized entry failing metadata validation (including `lstat`/`fstatat`
errors, symlink, wrong owner/mode/nlink/type/special bits, or identity
mismatch) is an unsafe layout and fails `environment.permission` (exit `3`)
with reason `entry_unsafe` (log file) or `lock_unsafe` (lock sidecar), before
any log content read, prompt, or unlink. Unknown entries are counted only and
never validated, followed, or modified. Purge (dry-run and real) does **not**
parse JSONL record content: a layout-valid recognized log file with malformed
JSON, invalid UTF-8, oversized records, or schema-invalid records is still a
planned, purgeable leaf within size budgets; only unsafe metadata/layout is
refused. `logs.show` validates record content separately (Section 5.2), and
`logs.status` never reads content.

The scan overflow behavior is fixed:

- `logs.status` succeeds (`ok:true`, exit `0`) with `truncated:true` and
  lower-bound counts computed over the first 1024 examined entries (sorted
  before classification); it never reports `logs.corrupt` for truncation or
  content.
- `logs.show` and `logs.purge` (dry-run and real) fail `logs.corrupt` (exit
  `1`, `data:null`) with exact details
  `{"operation":"logs.show"|"logs.purge","stream":null,"file":null,"line":0,"reason":"scan_limit"}`
  before preview/record validation/removal.

### 4.3 Lock sidecars

The two persistent lock sidecars are `<stream>.lock`:
`pscku.log.lock` (operational) and `pscku-audit.log.lock` (audit). They match
`internal/logging`'s lock path and are never treated as log content and never
read for validation. No `logs` command modifies, truncates, or unlinks them;
only confirmed real `logs.purge` may create a missing sidecar as below. Locks
are never unlinked even on cancellation, drift, failure, or success.

- `logs.status` and `logs.show` never open lock sidecars for locking; they only
  validate their metadata (`fstatat` via the `LogsDir` dirfd) when present
  (unsafe -> `environment.permission` reason `lock_unsafe`).
- `logs.purge --dry-run` never creates or locks lock sidecars; it validates
  existing lock metadata only. No lock or directory creation occurs on
  status/show/dry-run or any refusal.
- Real `logs.purge` acquires exclusive advisory locks (`flock(LOCK_EX)`) on
  both stream lock sidecars in fixed order **operational (`pscku.log.lock`)
  then audit (`pscku-audit.log.lock`)**, only after confirmation and only when
  `LogsDir` exists and has passed layout validation, using the opened `LogsDir`
  dirfd (never a parent or sibling path). Existing lock files are opened
  dirfd-relative `O_RDWR|O_NOFOLLOW|O_CLOEXEC`, `fstat`-validated as the same
  regular `0600` euid-owned single-link inode with no special bits as scanned
  (identity mismatch/fake/unsafe -> `environment.permission`, reason
  `lock_unsafe`). Missing lock sidecars are created only here, after
  confirmation, inside the existing validated `0700` `LogsDir` with
  dirfd-relative `openat` using `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, then set
  to exact mode `0600` via `fchmod` (independent of umask), then `fstat`-verified
  (regular, euid owner, `0600`, nlink 1, no special bits) before locking.
- Both exclusive acquisitions share **one aggregate** `LockWait = 2000` ms
  deadline (the deadline is not reset per stream). Context cancellation has
  precedence and returns `cancelled` reason `context_cancelled` (exit `5`);
  deadline expiry returns `environment.lock_busy` (exit `3`) with
  `{"operation":"logs.purge","reason":"lock_busy","wait_ms":<effective LockWait>}`
  (`2000` by default). Any already-acquired lock is released (unlock+close) in
  reverse order (audit then operational) on failure/cancellation; any created
  sidecar remains on disk permanently.
- The additive lock helper required for real purge MUST expose the number of
  lock sidecars it newly created (`0..2`, feeding `locks_created`) and the
  acquired lock identity/validation state, must validate opened lock fds
  (regular, euid owner, exact `0600`, nlink `1`, no special bits, expected
  directory-relative identity) before reporting success, and must fail
  fake/unsafe/replaced locks as `environment.permission` (`lock_unsafe`).
  Exact internal package/API names are left to architecture documentation.

## 5. Command contracts

### 5.1 `logs status`

Usage: `pscku logs status [options]`. No operands.

- Read-only, metadata-only, zero-write. Validates the ancestor/`LogsDir`
  policy as in Section 4.1, holds the opened read-only `LogsDir` dirfd, and
  inspects recognized entry metadata via dirfd-relative `fstatat` only. It
  counts entries and MUST NOT open or read any log file, hash/parse content,
  create locks, write anything, or report `logs.corrupt` for content findings
  or truncation. Directory scanning follows Section 4.2: streaming enumeration
  reads at most 1025 raw dirents; on overflow it succeeds with
  `truncated:true` and lower-bound counts over the first 1024 examined entries
  (the examined set sorted before classification), without any global-sort
  requirement for the truncated directory.
- Context cancellation observed during the metadata scan fails `cancelled`
  (exit `5`) with exact details
  `{"operation":"logs.status","reason":"context_cancelled"}` and `data:null`.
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
- `active_bytes` is the `lstat`/`fstatat` size of the active file (0 if absent);
  `rotated_files`/`rotated_bytes` count/sum recognized canonical rotations only
  (canonical suffix `^[1-9][0-9]{0,17}$`, including `.999`; `.0`/`.01`/other
  noncanonical names are unknown entries); `total_bytes` is the
  checked/saturating sum of `active_bytes + rotated_bytes`, with every byte
  sum saturated at `9007199254740992` (`2^53`) to avoid JSON integer overflow;
  `lock_exists` reports presence of the recognized lock sidecar; unknown
  entries and lock bytes are not included in stream byte totals.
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
- `logs.show` holds the opened read-only `LogsDir` dirfd (Section 4.1) and
  opens recognized log files dirfd-relative with
  `O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`, revalidating each via `fstat`
  (regular, euid owner, exact `0600`, nlink `1`, no special bits, same
  device/inode/type/mode/owner/nlink/size identity as the directory scan).
  Metadata/identity mismatch, symlink, or an unsafe replacement fails
  `environment.permission` (`entry_unsafe`); a file disappearing after
  enumeration or during open/read/close, a read error, a short read, or early
  EOF before the `fstat` snapshot size bytes are consumed fails `io.error`
  (`operation:"logs.show"`, exit `1`). File size is the `fstat` snapshot size;
  growth after snapshot is ignored for this invocation. Context cancellation
  observed while scanning/reading/validating fails `cancelled` (exit `5`) with
  exact details `{"operation":"logs.show","reason":"context_cancelled"}` and
  `data:null`, never partial success.
- **Record validation (strict).** Each raw line is treated as untrusted:
  1. A line is read up to `MaxRecordBytes+1` bytes including its terminating
     `\n`. If its length including `\n` exceeds `MaxRecordBytes` (16384),
     fail `logs.corrupt` reason `record_too_large` (even if the show record/byte
     limit would otherwise stop the scan; this size check applies to every
     line read before the stopping point, including the bounded lookahead
     allowed by `MaxShowBytes`).
  2. A non-empty final line lacking a terminating `\n` fails `unterminated_record`.
     An empty line (`\n` with zero preceding bytes) fails `blank_line`.
  3. Raw bytes must be valid UTF-8 with no BOM; invalid UTF-8/BOM fails
     `invalid_utf8`. Raw C0 controls other than the terminating `\n`, DEL, C1
     controls, U+2028/U+2029, or Unicode bidi/format controls (general
     category `Cf`, including at least U+061C, U+200E, U+200F,
     U+202A..U+202E, U+2066..U+2069) fail `control_character`. (A record must be one compact JSON object with no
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
  7. Types/enums/grammars/ranges are checked per tables below. Any violation of
     JSON type -> `wrong_type`. Any malformed enum/timestamp/regex, empty
     event string, out-of-range integer (including `seq`/counts above their
     ranges or negative values), unpaired surrogate, or forbidden control ->
     `invalid_value`. Any decoded string value longer than
     `MaxFieldBytes = 1024` bytes -> `field_too_large` (checked before
     equality/range use; numeric overflow is `invalid_value`, never wrapped).
     Any decoded string value containing C0/C1 controls, DEL, U+2028/U+2029,
     or Unicode bidi/format controls (general category `Cf`, including at least
     U+061C, U+200E, U+200F, U+202A..U+202E, U+2066..U+2069) ->
     `invalid_value`.
  8. At most `MaxAttributes = 16` event-specific fields may be present ->
     otherwise `too_many_attributes`. `target_names`, when allowed, must be an
     array of `1..16` strings each matching its element rule; an empty/too-long
     array or invalid element fails `invalid_value`/`field_too_large` as
     applicable.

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
  | `action` | string, one of `approve`, `reject`, `revoke`, `grant` |
  | `approval_id` | string matching `^[A-Za-z0-9._-]{1,128}$` |
  | `purpose` | string, `local_logs`, `diagnostics`, `crash_reports`, or `usage_telemetry` |
  | `policy_version` | string matching `^[a-z0-9][a-z0-9._-]{0,31}$` |
  | `destination_class` | string, `stdout`, `file`, or `preview` |
  | `commit` | string, exactly 40 or 64 lowercase hexadecimal characters |
  | `package_base` | string matching `^[A-Za-z0-9@._+/-]{1,128}$` |
  | `artifact_sha256` | string, exactly 64 lowercase hexadecimal characters |
  | `target_names` | JSON array of 1..16 strings, each matching `^[A-Za-z0-9@._+/-]{1,128}$` |

  The dead/legacy `path` field is reserved and unreachable in v0.4: no event in
  the event catalog allows it, so any occurrence is `unknown_field`; it is
  omitted from the accepted field rules and from human output.

  Event catalog (exactly these events and allowed event-specific fields; a
  field not listed for the record's event is `unknown_field`):

  | Event | Allowed event-specific fields |
  | --- | --- |
  | `app.start`, `app.exit` | `mode`, `profile`, `result`, `exit_code`, `duration_ms` |
  | `command.start`, `command.finish` | `operation`, `result`, `error_code`, `duration_ms`, `target_count` |
  | `config.load` | `source_class`, `result`, `error_code` |
  | `repo.refresh`, `source.verify` | `source_kind`, `result`, `error_code`, `duration_ms`, `url_origin`, `source_id` |
  | `package.resolve`, `package.plan` | `requested`, `resolved`, `skipped`, `source_kind`, `result`, `error_code` |
  | `transaction.start`, `transaction.finish` | `operation`, `backend`, `result`, `error_code`, `exit_code`, `target_count`, `duration_ms`, `target_names` |
  | `build.start`, `build.finish` | `sandbox`, `result`, `error_code`, `exit_code`, `duration_ms`, `artifact_count`, `log_retained`, `package_base`, `commit` |
  | `security.verification_failed` | `error_code`, `source_kind`, `operation`, `artifact_sha256`, `target_names` |
  | `security.override_used` | `error_code`, `source_kind`, `operation`, `override_kind`, `target_names` |
  | `approval.changed` | `action`, `approval_kind`, `approval_id`, `package_base`, `commit` |
  | `consent.changed` | `purpose`, `action`, `policy_version` |
  | `diagnostics.export` | `scope`, `destination_class`, `result`, `byte_count` |
  | `telemetry.queue`, `telemetry.flush` | `category`, `record_count`, `result`, `error_code` |
  | `logging.error` | `error_code`, `dropped_count` |

  The `error_code` field on `transaction.start`, `transaction.finish`,
  `build.start`, and `build.finish` is the additive allowlist extension defined
  in [`logging-integration-v0.4.md`](logging-integration-v0.4.md) Section 4.4:
  the field name, canonical key slot (immediately after `result`), closed value
  regex, `MaxAttributes = 16`, and `schema_version`/`redaction_version = "1"`
  are unchanged, and all previously valid records remain valid. No other event
  catalog row changes. Event strings present must be non-empty and match exactly
  (empty string is `invalid_value`). JSON object key order in output is not semantically
  significant; the canonical encoder emits common fields and event fields in
  the fixed order of `logging.outputRecord` (`schema_version`, `ts`, `level`,
  `event`, `app_version`, `component`, `invocation_id` if present, `seq`,
  event-specific fields, then `redaction_version`).

- **Show limits and truncation:** Records are appended to output in the
  deterministic order above until a limit stops the scan.
  - `MaxShowRecords = 512`: after 512 valid records are returned, stop
    immediately without reading or validating any further line (no 513th-line
    read or lookahead). `truncated` is `true` if unread snapshot bytes remain
    in the current snapshot file or any later recognized non-empty log file
    snapshot; otherwise `false`.
  - `MaxShowBytes = 8388608`: `returned_bytes` is the sum of raw source line
    byte lengths (including `\n`) of returned records. Before accepting a next
    record, only to decide fit and size, the scanner may perform one bounded
    lookahead of at most `MaxRecordBytes+1` bytes of the next line. That
    lookahead is solely to test: (a) raw line length including `\n` is not
    greater than `MaxRecordBytes` (otherwise fail `logs.corrupt` reason
    `record_too_large`); and (b) accepting/returning it would keep
    `returned_bytes <= MaxShowBytes`. If (b) fails, stop with `truncated:true`
    without schema-validating or returning that line (other corruption in the
    unaccepted lookahead is not detected); if it is within `MaxRecordBytes` and
    fits, validate and return it. The scanner never reads more than
    `MaxShowBytes + MaxRecordBytes + 1` source bytes total. File ends/directory
    ends without further data leave `truncated:false`.
  - Truncation is success (`ok:true`, exit `0`), not `logs.corrupt`. Validation
    covers only records visited before the stopping point; corruption after
    the stop point (after 512 returned records, or after the byte-limit stopping
    lookahead) is not detected (limitation).
- **Corruption failure (show):** On the first invalid record in deterministic
  order, fail `ok:false`, `data:null`, `error.code:"logs.corrupt"` (exit `1`);
  no previously accepted records are emitted and human stdout is empty. Exact
  record-level details:
  `{"operation":"logs.show","stream":"operational"|"audit","file":"<basename>","line":<1-based int>,"reason":"<closed reason>"}`.
  `<basename>` is any recognized canonical log basename (exact active basename
  or canonical rotation `pscku.log.<N>`/`pscku-audit.log.<N>` with canonical
  `<N>` matching `^[1-9][0-9]{0,17}$`), never a path or arbitrary name. The
  record-level `<reason>` is one of `record_too_large`, `unterminated_record`,
  `blank_line`, `invalid_utf8`, `control_character`, `invalid_json`,
  `duplicate_key`, `not_object`, `trailing_data`, `missing_field`,
  `unknown_field`, `wrong_type`, `invalid_value`, `field_too_large`,
  `too_many_attributes`. Directory scan overflow is the distinct
  directory-level shape `{"operation":"logs.show","stream":null,"file":null,"line":0,"reason":"scan_limit"}`
  (Section 4.2), never a record-level shape. No raw line content, decoded field
  value, or absolute path may appear in any error field, warning, or human
  diagnostic.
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
    The prefix is exactly `<stream> <file>:<line> <ts> <level> <event>` and
    then **only event-specific fields** present for that record are appended,
    in canonical `outputRecord` field order: `mode`, `profile`, `operation`,
    `result`, `error_code`, `duration_ms`, `exit_code`, `target_count`,
    `requested`, `resolved`, `skipped`, `source_kind`, `source_class`,
    `source_id`, `sandbox`, `backend`, `artifact_count`, `log_retained`,
    `url_origin`, `action`, `approval_kind`, `approval_id`, `purpose`,
    `policy_version`, `scope`, `destination_class`, `byte_count`, `category`,
    `record_count`, `commit`, `package_base`, `artifact_sha256`,
    `override_kind`, `dropped_count`, `target_names`. Common fields
    (`app_version`, `component`, `invocation_id`, `seq`, `redaction_version`)
    are omitted from human lines. Each `<json-value>` is compact JSON with
    HTML escaping disabled (`SetEscapeHTML(false)`) plus explicit escaping of
    C0/C1 controls, DEL, U+2028/U+2029, and bidi controls; numbers/booleans are
    bare and `target_names` is a compact JSON array. `logs.show` never performs
    semantic redaction or re-sanitization of schema-valid values: validated
    values are displayed as stored, with only this output escaping applied.
    Rejected raw lines/content are never echoed, and no raw control/ANSI/
    terminal escape bytes may be emitted to stdout/stderr.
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
  never creates the logs directory or lock sidecars, never acquires locks or
  unlinks. If present, it opens only the read-only `LogsDir` dirfd and uses
  dirfd-relative `fstatat`/`openat` checks.
- Validates layout/ancestor policy and entries as in Sections 4.1–4.2
  (including the streaming scan bound: a directory with more than 1024 entries
  fails `logs.corrupt` `scan_limit` exactly as in Section 4.2). Preflights all
  recognized entries; lock sidecars are validated metadata-only; planned leaves
  are all recognized active and canonical-rotation log files for both streams.
  Purge does not parse JSONL record content: any layout-valid recognized log
  file (even with malformed/invalid JSONL content) is a planned leaf.
- For each planned leaf, a snapshot is opened dirfd-relative
  `O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`, `fstat`-validated against the scan
  identity/metadata, and streamed through SHA-256 over exactly its snapshot
  size bytes. All planned leaves are hashed streaming with total planned bytes
  `<= PurgeMaxRevalidateBytes` (64 MiB), using checked/saturating arithmetic;
  any single leaf larger than 64 MiB or a total exceeding 64 MiB fails
  `logs.corrupt` (exit `1`, `data:null`) with exact directory/budget-level
  details
  `{"operation":"logs.purge","stream":null,"file":null,"line":0,"reason":"revalidate_limit"}`
  before producing output. If a leaf disappears/changes identity during
  preflight before output, fail `cancelled` (exit `5`) with
  `{"operation":"logs.purge","reason":"plan_changed"}` and no changes; unsafe
  layout/metadata fails `environment.permission`; read errors fail `io.error`;
  context cancellation fails `cancelled` reason `context_cancelled`.
- Returns success exit `0` with `data.dry_run:true`, predicted summary counts,
  `vanished_files:0`, `vanished_bytes:0`, `locks_created:0`. Absent logs:
  `exists:false` with all summary integers `0`. No preview/prompt is printed;
  human mode prints only the result summary (Section 5.3.5).

#### 5.3.2 Real purge gates and preflight

Order is fixed:

1. Usage/applicability and euid-0 gate (Section 2.3). `--yes` is rejected
   (`usage.unsupported_flag`, exit `2`). Usage/applicability precedes the euid
   gate (for example euid-0 `logs status --offline` is `usage.unsupported_flag`
   exit `2`; `pscku logs` is `usage.missing_argument` exit `2`), while the gate
   precedes operand rejection (euid-0 `logs status extra` is
   `policy.root_execution_denied` exit `5`).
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
   and layout validation (Section 4.1). Context cancellation observed at gates
   or checkpoints returns `cancelled` reason `context_cancelled` before any
   change.
5. Read-only preflight with no locks held: enumerate/validate entries using the
   streaming scan bound (more than 1024 examined entries fails `logs.corrupt`
   reason `scan_limit` with exact directory-level details
   `{"operation":"logs.purge","stream":null,"file":null,"line":0,"reason":"scan_limit"}`
   before preview/prompt) and build the plan of all recognized active+rotated
   log files for both streams (lock sidecars are validated metadata-only and
   preserved; unknown entries preserved and counted). The plan records the
   opened `LogsDir` `(dev,ino)` identity and, for each planned leaf, stream,
   basename, device/inode identity, file type, mode `0600`, owner euid, nlink
   `1`, snapshot size, and SHA-256 digest of exactly the snapshot bytes read
   via an opened dirfd-relative `O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK` fd. Preview
   hashing is streaming; total planned leaf bytes MUST be
   `<= PurgeMaxRevalidateBytes` (64 MiB), any single leaf larger than 64 MiB is
   rejected, and checked/saturating arithmetic is used. Exceeding the bound
   fails `logs.corrupt` reason `revalidate_limit` with the directory/budget
   shape above before preview/removal. Purge does not parse JSONL content, so
   layout-valid corrupt-content files are included. If `LogsDir` is absent:
   plan is empty with `exists:false`. Preflight drift (leaf identity/meta
   changed between directory scan and snapshot, or leaf vanished before
   preview) fails `cancelled` reason `plan_changed` with no changes; unsafe
   race layout -> `environment.permission`; read failure -> `io.error`.
6. Print aggregate preview to stderr in both human and JSON modes, then prompt
   on stderr with default **No** using `tty.Environment.Confirm`; no locks are
   held across preview/prompt. Preview write failure, prompt write failure, or
   prompt read I/O failure maps `io.error` (exit `1`, `data:null`, operation
   `logs.purge`) with no filesystem changes and no success data. These I/O
   failures are distinct from prompt input outcomes: decline/empty/EOF/closed/
   overlong (>4096-byte input)/other invalid input -> `cancelled` (exit `5`)
   details
   `{"operation":"logs.purge","reason":"declined"|"empty_input"|"eof"|"invalid_input"|"overlong_input"}`
   with no filesystem changes and no success data. Context cancellation during
   preview/prompt/loop returns `cancelled` reason `context_cancelled`. Only
   ASCII case-insensitive `y`/`yes` proceeds. Exact preview/prompt text is in
   Section 5.3.4.

#### 5.3.3 Locks, revalidation, and removal

After confirmation:

1. Re-check `LogsDir` and compare its current `(dev,ino)` with the preview plan
   before creating locks or unlinking:
   - If the preflight plan had `exists:false`: if `LogsDir` is still absent,
     succeed with `exists:false`, all summary integers `0`, creating nothing
     (no locks/dirs); if `LogsDir` now exists with a safe layout, abort
     `cancelled` reason `plan_changed` with no creation/locks; an unsafe
     layout fails `environment.permission` (`logs_dir_unsafe`).
   - If the preflight plan had `exists:true` and `LogsDir` is now absent
     (vanished after confirmation), succeed with `exists:false`, all summary
     integers `0` (including `vanished_files`/`vanished_bytes` zero, **not**
     vanished counts), creating nothing.
   - If `(dev,ino)` differs or the directory was replaced/swapped, abort
     `cancelled` reason `plan_changed` with zero unlink/lock creation; if the
     replacement layout is unsafe, fail `environment.permission`
     (`logs_dir_unsafe`).
2. Acquire both stream locks through the existing validated `LogsDir` dirfd in
   fixed operational-then-audit order per Section 4.3. Missing lock sidecars
   are created only here, after confirmation, with dirfd-relative
   `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC` and exact `0600` via `fchmod`;
   `locks_created` counts newly created sidecars (`0..2`) from the lock helper.
   Both exclusive acquisitions share one aggregate 2000 ms `LockWait` deadline.
   Context cancellation has precedence -> `cancelled` reason
   `context_cancelled`; deadline timeout -> `environment.lock_busy` with
   `wait_ms` equal to the effective limit; unsafe/fake/replaced locks ->
   `environment.permission` (`lock_unsafe`). Any acquired locks are released
   on failure; created sidecars never unlinked.
3. Under both locks, revalidate before deleting anything: re-open/validate the
   `LogsDir` dirfd and compare its `(dev,ino)` with the preview plan (swap ->
   `cancelled` reason `plan_changed` with zero unlink; unsafe layout ->
   `environment.permission`), then re-scan metadata/identity and compare with
   the preview plan before the first unlink. Any **new** recognized log file
   not in the preview plan, or any planned leaf whose identity/type/mode/owner/
   nlink/size/allowlist differs from the preview plan, aborts `cancelled`
   (exit `5`) reason `plan_changed` with **zero unlink** before removal (any
   lock sidecars created remain). A planned leaf confirmed absent is skipped
   and counted in `vanished_files`/`vanished_bytes` (not an abort). Unsafe
   layout/entry/lock at any point -> `environment.permission`
   (`logs_dir_unsafe`/`entry_unsafe`/`lock_unsafe`).
4. For each remaining planned leaf, immediately before its unlink, revalidate
   per leaf: dirfd-relative open with
   `O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK` and `lstat`/`fstat` checks that
   it is still an allowlisted recognized basename in the validated `LogsDir`,
   regular, euid-owned, exact `0600`, nlink `1`, no special bits, and its
   device/inode/type/mode/owner/nlink/size match the preview plan snapshot;
   then stream SHA-256 over exactly the snapshot bytes and compare with the
   preview digest. The under-lock revalidation hash budget is independently
   `<= PurgeMaxRevalidateBytes` (64 MiB) with checked/saturating arithmetic
   (preview 64 MiB + under-lock 64 MiB => total invocation read/hash
   `<= 128 MiB`); any single leaf larger than 64 MiB is rejected. Budget
   exhaustion aborts `cancelled` reason `plan_changed` (zero unlink before the
   first unlink; stop further unlinks mid-execution). New recognized files
   that appear during deletion are left untouched and not unlinked/counted.
   - Vanished leaf (confirmed ENOENT): skip and add to `vanished_files`/
     `vanished_bytes`.
   - Drift/swap/metadata/content-digest mismatch: stop further unlinks; before
     the first unlink abort `cancelled` reason `plan_changed` with zero unlink;
     after partial progress return `cancelled` reason `plan_changed` (exit
     `5`) with partial progress never reported as success; retry is idempotent.
   - Unsafe layout/entry/lock/type/mode/owner/special bits detected:
     `environment.permission` (`logs_dir_unsafe`/`entry_unsafe`/`lock_unsafe`);
     stops further unlinks before the first unlink or with partial progress,
     never success. Ordinary open/read/stat I/O error -> `io.error` stops
     further unlinks, never success.
   - Unlink failure (other than ENOENT treated as confirmed vanished) ->
     `io.error` (exit `1`), stops further unlinks, never report success.
5. Unlink only the validated planned leaf basename via dirfd-relative
   `unlinkat` within the held `LogsDir` dirfd (never follow symlinks; never
   touch lock sidecars, unknown entries, or unplanned/new files). Increment
   actual removed `operational_*`/`audit_*` counts and bytes only on successful
   unlink; compute `total_files`/`total_bytes` from actual removals with
   checked/saturating arithmetic. Call `fsync` on the directory fd after every
   unlink or after each batch; an `fsync` error maps `io.error` (exit `1`),
   stops further unlinks, and is never reported as success. Release locks in
   reverse order (audit then operational); lock files remain. Report actual
   result summary (exit `0`) only when every planned leaf was removed or
   confirmed vanished and no drift/error occurred. Partial progress on
   mid-execution drift/unlink/fsync failure is never reported as success; retry
   is idempotent (already removed leaves are absent).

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
names, paths, or host details. Preview write, prompt write, or prompt read I/O
failure maps `io.error` (exit `1`, operation `logs.purge`) with no changes;
empty/EOF/closed/declined/overlong/invalid input maps `cancelled` as specified;
context cancellation maps `cancelled` reason `context_cancelled`.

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
  by this invocation (`0..2`, from the lock helper). Layout-valid corrupt JSONL
  content is included in planned/actual counts because purge does not parse it.
  Absent logs, or `LogsDir` vanishing after confirmation before any unlink,
  returns `exists:false` with all summary integers `0` (not vanished counts).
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
| `usage.missing_argument` | `2` | `pscku logs` without subcommand; missing option value. | Missing subcommand uses existing parser generic `{"command":"logs","argument_index":<n>}` (`<n>` is the parser's 1-based argv token index of `logs`; `2` for bare `pscku logs`). Missing option value keeps existing `{"option":"<option>","argument_index":<n>}`. |
| `usage.invalid_argument` | `2` | Any operand on `logs.*`; invalid option value; boolean `=value`. | Existing bounded details; operands rejected after euid gate. |
| `usage.unknown_flag` | `2` | Unrecognized option. | Existing behavior; never echo `=value`. |
| `usage.conflict` | `2` | Repeated single-occurrence option; `--quiet`+`--verbose`; `--no-color`+`--color=always`; config conflicts. | Existing behavior. |
| `usage.unsupported_flag` | `2` | Any known inapplicable option in Section 3.2, including `--yes`, `--dry-run` on status/show, config/profile/offline/root/source/plan-digest, source/AUR/repair flags, and `--kind pacman-repo` on `logs.*`. | Existing bounded details `{"command","option","argument_index"}`. |
| `policy.root_execution_denied` | `5` | Any executed `logs.status`/`logs.show`/`logs.purge` (including `--dry-run`) under euid `0`. | Exactly `{"command":"logs.status"|"logs.show"|"logs.purge"}`; no paths/content. Before any path read/scan/lock/prompt/stdin. |
| `environment.state_unavailable` | `3` | `LogsDir` cannot be resolved (`StateAvailable` false/empty path). | `{"operation":"logs.status"|"logs.show"|"logs.purge","reason":"logs_unavailable"}`. |
| `environment.permission` | `3` | Unsafe logs directory/ancestor/layout/recognized entry/lock sidecar, unsafe/fake/replaced lock, or unsafe swap/race detected during open/revalidation. | Exactly `{"operation":"logs.status"|"logs.show"|"logs.purge","reason":"logs_dir_unsafe"|"entry_unsafe"|"lock_unsafe"}`; no raw paths/content. |
| `environment.lock_busy` | `3` | Real purge aggregate lock-wait deadline expiry before both stream locks are acquired. | Exactly `{"operation":"logs.purge","reason":"lock_busy","wait_ms":<effective LockWait>}` (`wait_ms` is `2000` by default, or the injected lower test limit); context cancellation wins over timeout. |
| `logs.corrupt` | `1` | **New additive runtime code** (canonical family `runtime`, exit `1`). `logs.show`: first invalid record or directory scan limit; `logs.purge` (dry-run and real preflight): directory scan limit or preview preflight read-budget exceed/single-leaf-over-64 MiB (`revalidate_limit`). Under-lock revalidation budget exhaustion aborts `cancelled`/`plan_changed` (Section 5.3.3), not `logs.corrupt`. Never returned by `logs.status`. | Exact shapes: record-level (show only) `{"operation":"logs.show","stream":"operational"|"audit","file":"<recognized canonical basename>","line":<1-based int>,"reason":"<record reason>"}`; directory/budget-level `{"operation":"logs.show"|"logs.purge","stream":null,"file":null,"line":0,"reason":"scan_limit"|"revalidate_limit"}`. `<basename>` is any recognized canonical log basename pattern (active or `.<N>` with canonical `^[1-9][0-9]{0,17}$`), never a path. Show record reasons: `record_too_large`, `unterminated_record`, `blank_line`, `invalid_utf8`, `control_character`, `invalid_json`, `duplicate_key`, `not_object`, `trailing_data`, `missing_field`, `unknown_field`, `wrong_type`, `invalid_value`, `field_too_large`, `too_many_attributes`. Directory/budget reasons: `scan_limit` (show/purge), `revalidate_limit` (purge preflight/dry-run only). `data:null`, no raw content/paths/values. |
| `io.error` | `1` | Read/open/close/stat/unlink/fsync failure not classified as unsafe/permission; file vanished after enumeration or during show open/read/close; show short read/early EOF before snapshot size; real purge preview write, prompt write, or prompt read I/O failure; purge unlink or directory fsync failure. | Exactly `{"operation":"logs.status"|"logs.show"|"logs.purge"}` for logs I/O failures (bounded; no path/cause/content/reason). Partial purge progress stops further unlinks and is never success. Input outcomes (empty/EOF/overlong/decline/invalid) map `cancelled`, not `io.error`. |
| `consent.required` | `5` | Real `logs.purge` without interactive stdin TTY, without stderr TTY, with `--no-input`, or prompt environment unavailable. | `{"operation":"logs.purge","reason":"stdin_not_tty"|"stderr_not_tty"|"no_input"|"prompt_unavailable"}`; before scan/preview/prompt/stdin read. |
| `cancelled` | `5` | Real purge decline/empty/EOF/overlong/invalid input; preflight/execution drift; lock timeout cancellation; context cancellation at gates/loops/preview/prompt/execution; `logs.show` or `logs.status` context cancellation. | Purge: `{"operation":"logs.purge","reason":"declined"|"empty_input"|"eof"|"invalid_input"|"overlong_input"|"context_cancelled"|"plan_changed"}`. Show/status: `{"operation":"logs.show"|"logs.status","reason":"context_cancelled"}`. No success data; partial purge progress is never success. |

Implementation MUST add `logs.corrupt` to the canonical runtime error mapping
(`internal/errs`, family `runtime`, exit `1`); all other referenced codes
already exist in the canonical families. `logs.status` MUST NOT return
`logs.corrupt` (metadata-only; content and truncation are never corruption for
status). `logs.show` fails `logs.corrupt` on the first invalid record in
deterministic order with `data:null` and exact record-level details; directory
scan overflow uses the distinct null-stream directory shape. `logs.purge`
never parses JSONL record content and never returns record-level corruption;
its `logs.corrupt` failures are directory/budget-level only. Error precedence
follows Section 2.3: usage/help/applicability checks precede the euid gate,
which precedes operand rejection, which precedes the real-purge TTY gate and
path/layout/content errors. Examples: euid-0 `logs status --offline` ->
`usage.unsupported_flag` (`2`, applicability before gate); euid-0
`logs status extra` -> `policy.root_execution_denied` (`5`, gate before
operand rejection); `pscku logs` -> `usage.missing_argument` (`2`, parser
error before gate); non-root `logs purge extra` -> `usage.invalid_argument`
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
  unbounded output. Rejected lines are never echoed. `logs.show` fails closed
  with `logs.corrupt` on the first invalid record (`data:null`, exact details);
  `logs.status` is metadata-only and never reports content corruption or
  truncation corruption; purge never parses JSONL content, so a layout-valid
  recognized file with corrupt JSONL content is purgeable while unsafe
  metadata is refused.
- Logs remain private user data (owner-only `0700` directory, `0600` files and
  locks, shared ancestor policy with the writer: every component real
  non-symlink, non-sticky group/world-writable ancestors rejected,
  `<state>/pscku` private if present). Unsafe layout is refused, never repaired.
  No symlink is followed; all entry operations use a held `LogsDir` dirfd with
  dirfd-relative `openat`/`fstatat`/`unlinkat` and `O_NOFOLLOW|O_CLOEXEC`
  (`O_NONBLOCK` for content opens); race/swap handling fails closed as
  `environment.permission` or `cancelled`/`plan_changed`.
- No `logs` command elevates, performs network I/O, reads credentials/config/
  environment secrets, or touches package/system logs (including pacman's
  `/var/log/pacman.log`) or journald.
- `logs show` does not add semantic redaction or re-sanitize schema-valid
  values; records were redacted at write time and are validated against the
  emitted schema, then displayed as stored with compact JSON output escaping
  only, but a malicious file that satisfies the schema may contain arbitrary
  valid allowlisted values. Users must treat output as private diagnostics;
  sharing/pasting output is outside this contract.
- euid-0 refusal prevents root from inspecting or purging a user's private
  logs (research: root never reads/writes user logs; a root-owned separate log
  path is out of scope).
- Structural validation is not integrity or authenticity verification: a
  same-user attacker can rewrite well-formed records. No hash chain, signature,
  secure erase, or backup/snapshot deletion is provided.
- `logs status`/`show` take no locks; concurrent writes/rotation by a logging
  writer may be observed. `show` may fail closed (`logs.corrupt`, or
  `io.error`/`environment.permission` on a race) rather than guess; rerun on a
  stable snapshot. Real `logs.purge` acquires both stream locks under one
  aggregate 2000 ms deadline, holds them across under-lock revalidation and
  unlink, serializing with `internal/logging` writers, compares `LogsDir`
  `(dev,ino)` from the preview plan before locking/unlinking, and stops on
  drift; preflight/prompt occur outside locks, so concurrent changes yield
  `plan_changed`. Missing lock sidecars are created only after confirmation
  with exact `0600` and are never unlinked.

### 7.2 Compatibility and limitations

- Additive v0.4 surface only: no changes to v0.3 commands, config schema,
  log JSONL schema/version, redaction rules, rotation/retention defaults,
  cache, helper, or state formats. `logs.corrupt` is an additive runtime code
  (exit `1`); existing error mappings are unchanged. The event catalog in
  Section 5.2 additively allows the existing `error_code` field on
  `transaction.start`/`transaction.finish`/`build.start`/`build.finish` as
  specified by [`logging-integration-v0.4.md`](logging-integration-v0.4.md)
  Section 4.4; existing records remain valid and schema/redaction versions are
  unchanged.
- Rotation recognition requires canonical positive decimal suffixes
  (`^[1-9][0-9]{0,17}$`), the exact grammar shared with `internal/logging`:
  `.999` and every positive 1–18 digit suffix are canonical. Noncanonical
  rotation-like names (for example `pscku.log.0`, `pscku.log.01`, other
  leading-zero/noncanonical suffixes, compressed names) are unknown entries
  and are preserved, even if external tooling or older helpers might treat them
  differently. Generated `internal/logging` rotations use canonical `.N` names.
- Only uncompressed JSONL log files produced by `internal/logging` are
  validated/displayed/purged; no gzip/xz/other compression, no log file content
  from build workspaces, diagnostics, pending queues, or system logs. Show
  validates JSONL content; purge does not parse content and removes
  layout-valid recognized leaves even when their JSONL is corrupt (within
  budget).
- Purge handles only the present directory entries; files already rotated away,
  copied, backed up, snapshotted, or held open by another process remain
  outside its control. Unlinked data is not securely erased. Lock creation for
  real purge may leave persistent lock files even if later revalidation aborts.
- Scan limit 1024 entries: streaming enumeration reads at most 1025 raw
  dirents; `status` reports lower-bound counts over the first 1024 examined
  entries (sorted before classification, with no global-sort requirement for
  truncated directories) and `truncated:true`; `show` and `purge` (dry-run and
  real) fail `logs.corrupt` (`scan_limit`) with exact
  `{"operation":"logs.show"|"logs.purge","stream":null,"file":null,"line":0,"reason":"scan_limit"}`.
- Status byte sums saturate at `9007199254740992` (`2^53`) using checked/
  saturating arithmetic instead of overflowing JSON integers.
- Show limit 512 records / 8 MiB: output is a bounded prefix, not a complete
  dump. After 512 returned records no further line is read or validated (no
  lookahead); the byte limit permits only a single bounded lookahead of at most
  `MaxRecordBytes+1` bytes solely to test next-record fit and
  `record_too_large`, with total source read at most
  `MaxShowBytes+MaxRecordBytes+1`. Truncation is reported honestly and
  corruption after the stop point is not detected.
- Purge budgets: preview hashes all planned leaves streaming within 64 MiB;
  real purge revalidates under both locks with an independent 64 MiB hash
  budget (total invocation read/hash `<= 128 MiB`), rejects any single leaf
  larger than 64 MiB, and uses checked/saturating arithmetic. Larger planned
  logs fail `logs.corrupt` (`revalidate_limit`) at preview rather than being
  hashed unboundedly; no partial purge occurs from a preflight budget refusal.
  Mid-execution drift/unlink/fsync failure stops further unlinks and returns
  `cancelled`/`io.error` with partial progress never reported as success; retry
  is idempotent. A directory vanishing after confirmation before any unlink
  yields `exists:false` with all-zero summary (not vanished counts).
- No lock coordination for `status`/`show`/`purge --dry-run`; external
  processes that modify recognized files outside `internal/logging` are
  untrusted and may cause validation/permission failures. Real purge lock
  acquisition uses one aggregate 2000 ms deadline; context cancellation takes
  precedence over timeout; created lock sidecars persist and are never
  unlinked.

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

## 8. Implementation seams

Implementation uses the bounded lifecycle package `internal/logmanage` for
layout validation, scanning, show, purge preview, and purge execution, with
deterministic test seams required by the v0.4 logging test strategy:

- fixed `Limits` defaults matching Section 1 (`MaxScanEntries=1024`,
  `MaxShowRecords=512`, `MaxShowBytes=8388608`, `MaxRecordBytes=16384`,
  `PurgeMaxRevalidateBytes=67108864`, `LockWait=2000` ms), with injected lower
  positive limits honored in tests and no CLI/config override;
- an injectable `FSOps` seam for dirfd-relative syscall/fault injection,
  an `Euid` owner/root seam, and an injectable/effective `LockWait` seam for
  deterministic lock-timeout/cancellation tests, so tests need no real root,
  TTY, wall-clock sleeps, or host state;
- the additive real-purge stream-lock helper behavior specified in Section 4.3
  (dirfd-relative lock sidecar open/create, exact `0600` via `fchmod`,
  identity/type/mode/owner/nlink validation, created-count and lock-identity
  exposure, aggregate deadline, cancellation precedence, never unlink),
  without prescribing its exact internal package or API name.

Architecture documentation may specify the exact API signatures and seam
field names; this contract fixes only the observable behavior and test
requirements. The existing v0.3 contracts remain unchanged.
