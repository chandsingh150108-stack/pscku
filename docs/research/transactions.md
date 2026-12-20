# pscku package-operation transaction semantics

**Status:** Research/design proposal, historically retained below. **v0.2.0 partial implementation:** official-repository planning/dry-run/plan-digest revalidation, fixed helper-backed `install`/`remove`/`upgrade` execution, durable operation journal/consent/checkpoint/repair subset, unresolved-operation blocking, and advisory state/cache/source locks exist with tests. The full transaction controller, external/AUR/local artifact stages, automatic recovery/rollback, complete fault-injection matrix, and formal verification plan below are not implemented; pacman remains authoritative and non-atomic. See [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).
**Scope:** planning and validation, locking, journaling, atomicity limits, rollback versus recovery, crash consistency, concurrency, partial failure, and idempotency for pscku package operations. The package backend remains the host's `pacman` CLI and `libalpm`, as decided in [`pacman-backend.md`](pacman-backend.md). CLI syntax, package layout, and exact state-file schema are implementation choices left open here.  
**Date verified:** 2026-12-20

This document defines required behavior and invariants for a future implementation. It is not an implementation. No Go code, tests, package installation, package transaction, or host configuration change was performed in producing it.

## 1. Recommendation

1. **Treat a pscku package operation as a supervised, journaled invocation of an external, non-atomic package manager mutation.** `pacman` remains authoritative for dependency resolution, signature policy, package/file changes, hooks, scriptlets, and the package database. pscku must not reimplement extraction, database writing, or rollback.
2. **Do not promise transaction-level rollback or all-or-nothing package installation.** `pacman`/`libalpm` has no undo log or rollback operation. A commit can stop after earlier packages, files, database entries, hooks, and scriptlets have already changed the host. pscku's recovery model must be **forward repair with explicit re-planning**, not automatic rollback.
3. **Journal intent before spawning a mutating child, and verify the host afterward.** The pscku journal is a progress, intent, and evidence record. It is not an undo log and cannot make pacman's commit atomic. A durable intent record must exist before a package mutation is launched; terminal state must be based on reconciling observed host state, not solely on exit status or parsed human messages.
4. **Keep two distinct locking layers.**
   - `db.lck` in pacman's `DBPath` is pacman/libalpm's cross-process package-database lock. pscku never creates, removes, bypasses, or "fixes" it. It reports contention and leaves stale-lock decisions to an administrator.
   - pscku uses its own advisory `flock(2)` locks in its state/cache directories for pscku journal, operation, and cache coordination. These locks do not serialize other users, root, or direct `pacman` invocations; only pacman's lock does that. They also do not prove that a package transaction is not running.
5. **Validate in two layers.** pscku preflight/planning is advisory and read-only; pacman's own prepare/commit checks under its lock are final. `pacman --print` is a target preview only: it does not lock, download, run hooks/scriptlets, or prove commit will succeed. Re-plan or warn when catalog/sync-database state changes between plan and execution; never claim an approved plan guarantees the transaction that pacman actually resolves and executes.
6. **Make pscku-owned steps atomic where possible: plan records, artifact staging/verification, journal transitions, and state/cache updates.** Explicitly mark the unavoidable non-atomic package-operation steps: pacman's multi-package commit, per-file removal/extraction, local-database metadata writes, pre/post-transaction hooks, install scriptlets, `-U` remove-then-add, and the separate refresh-then-upgrade sequence of `-Syu`.
7. **Automatic recovery is limited to idempotent pscku work and read-only inspection.** Do not automatically retry package mutations, do not automatically downgrade/rollback packages, and do not automatically remove locks. An interrupted or uncertain package operation requires reconciliation, a new plan, and explicit user/administrator action.

The governing sentence is: **pscku can make its own bookkeeping and staging atomic; it cannot make pacman's filesystem/database mutation atomic or undo it.**

## 2. Evidence baseline and method

Read-only checks on the verification host and source review on 2026-12-20 established:

- Local `pacman --version` reported `Pacman v7.1.0 - libalpm v16.0.1`.
- Local installed manuals (Pacman 7.1.0) for `pacman(8)`, `pacman.conf(5)`, `alpm-hooks(5)`, `libalpm_trans(3)`, `libalpm_handle(3)`, `libalpm_databases(3)`, `libalpm_errors(3)`, and `libalpm_misc(3)`, plus `/usr/include/alpm.h`, were read.
- Read-only inspection of `/var/log/pacman.log` showed the observed format consists of timestamped `[ALPM] transaction started`, per-package `installed`/`reinstalled` lines, and `transaction completed`; there were no transaction IDs in the observed entries. Source inspection confirms `transaction failed` and `transaction interrupted` entries also exist [10].
- The pacman v7.1.0 source tree was read at release commit `5683f8477a0afcc6b331766175a83445b2dcfe89` (the commit used for the v7.1.0 release; its `meson.build` reports version `7.1.0` and `libalpm_version = '16.0.1'`) for transaction, locking, commit, hook, signal, and local-database behavior [10]. Canonical links are the GitLab `v7.1.0` tag; because GitLab raw endpoints were behind an automated browser challenge during this research, source text was read from a GitHub mirror pinned to that release commit [10]. Key functions were cross-checked against the installed 7.1.0 manual pages and `/usr/include/alpm.h`.
- At the 2026-12-20 research baseline the repository contained only `go.mod` and research/design documents; v0.2.0 now contains Go source/tests and the narrowed journal/planning/helper/repair subset noted in the status header, not a full transaction controller.

No `sudo`, package refresh, package transaction, install, removal, or host configuration change was performed. All statements below about host state are from read-only inspection or official source/documentation, not from running package operations.

## 3. Terms and the atomicity boundary

### 3.1 Terms

| Term | Meaning in this document |
|---|---|
| **Package operation / transaction** | A user-requested install, remove, reinstall, full upgrade, AUR/local-package install, or related refresh-and-install workflow. One pscku operation may require one or more pacman invocations; each pacman invocation is its own transaction with its own lock lifecycle. |
| **Plan** | Read-only computed target set, expected before/after package states, source/approval/artifact references, warnings, and validation results. A plan is not a commitment. |
| **Pscku journal** | Durable pscku record of an operation's intent, phases, inputs, observations, and outcome. It supports crash detection and idempotent bookkeeping only. |
| **Atomic step** | An action whose observable state changes from old to new as a whole, or leaves the old state intact, under the stated failure model. |
| **Non-atomic step** | An action with intermediate observable states; a crash or error can leave some files/packages/entries changed and others not. |
| **Rollback** | Undoing a package transaction's changes to restore the previous package/filesystem state. This is not provided by pacman and is not an automatic pscku feature. |
| **Recovery / repair** | Reconciling pscku records with host state and, where needed, planning a new forward action (reinstall, complete upgrade, consistency check) with explicit confirmation. |
| **Resume** | Re-submitting a previously interrupted/unfinished operation. Only safe for idempotent pscku-owned steps; a package mutation requires a fresh re-plan, not blind replay. |

### 3.2 What can be atomic, and what cannot

| Layer/step | Can pscku make it atomic? | Required treatment |
|---|---|---|
| Plan generation, dependency metadata parsing, catalog reads | Yes, as a read-only snapshot; no host mutation | Pin catalog generation/source revision; treat as advisory; re-check before mutation. |
| Download/staging of a pscku-managed artifact | Yes, per artifact: temp file, size/hash/signature verification, `fsync`, atomic `rename` (same filesystem), directory `fsync`; partial temp discarded [11][12][17] | Never expose partial bytes as a verified artifact; re-verify before handing to pacman. Pacman's own cache is pacman-owned [2][8]. |
| Pscku journal transition and durable state update | Yes, per record: write temp file in same directory, `fsync`, `rename`, `fsync` directory [11][12][17] | One whole old or new record; corrupt/unparseable state fails closed; never write live JSON in place. |
| Pscku lock acquisition | Yes, at the lock primitive level: `open(O_CREAT|O_EXCL)` for an exclusive-create lock file [14] or `flock(2)` on an open descriptor [13] | Advisory only; local filesystems; release/crash behavior differs between pacman's lock file and pscku `flock`. |
| Pacman `-Sy` sync-database refresh | No as a multi-repository/policy operation | Separate from upgrade; holds its own db lock during update, then releases it; a failed later upgrade leaves refreshed databases (partial-upgrade hazard) [8][9][10]. |
| Pacman prepare/commit across multiple packages | **No** | Multi-package commit loop can stop partway; earlier files/database entries remain; no undo [8][9][10]. |
| Per-package file removal/extraction and local DB write | **No** | Files are unlinked/extracted in place; local DB metadata is written directly; hooks/scriptlets run around these steps [10]. |
| Hooks and scriptlets | **No** | Arbitrary external side effects; pre-hooks can abort before package changes; post-hooks run only after a completed transaction; failures are not fully reflected in package DB state [3][10]. |
| `pacman -U` local package install/upgrade | **No** | Pacman documents `-U` as a "remove-then-add" process; a crash can occur between removal and addition [1]. |
| Pscku state + pacman package DB as one unit | **No** | No two-phase commit or shared transaction log exists across pscku and pacman. Order writes and reconcile; never claim both are jointly atomic. |
| Reboot, service restart, `.pacnew` merge, manual intervention | **No** | Outside package transaction atomicity; must be surfaced as post-transaction manual work [1][8][9]. |

**Explicit boundary:** pscku must clearly separate *its own* atomic bookkeeping/staging from *pacman's* unavoidable non-atomic package-operation steps. It must not describe an entire package operation as atomic, idempotent, or rolled back.

## 4. Transaction states and lifecycle

The state names below are a proposed pscku-level model, not libalpm states. Every durable phase transition is written with the atomic-replace discipline in Section 7. The journal's phase is a claim about what pscku attempted; host state remains authoritative.

### 4.1 States

| State | Durable? | Meaning and invariants |
|---|---|---|
| `PLANNED` | Optional; durable if a plan is saved for confirmation | Read-only plan/preview exists. No host package mutation has been authorized. May become stale if catalog/sync DB changes. |
| `STAGED` | Yes, if staging artifacts/approvals | Required artifacts are cached/verified and approvals/source revisions are pinned. Still no package mutation. A staging failure removes/ignores temp files and never produces a usable `STAGED` record. |
| `AUTHORIZED` | Yes | User explicitly authorized this plan or intent (stored plan digest). Not yet written as a submission intent. Cancellation here is safe and leaves no package change. |
| `SUBMITTING` | Yes, write-ahead | The exact operation intent (targets, expected plan, artifacts/argv policy, elevation mode) is durable. A pacman child may be about to start, be starting, or have started; a crash in this window is indistinguishable from "not started" until reconciliation. **No package-mutating child may be spawned unless this record is durable.** |
| `RUNNING` | Yes (best effort after spawn) | pscku has observed child start/launch and has not reaped a result. The child may hold or be waiting for `db.lck`; package changes may occur. Do not hold the short state lock across this phase. |
| `VERIFYING` | Yes | Child exited, was signaled, disappeared, or parent lost track; pscku is performing read-only reconciliation of host package DB/files and lock state. Outcome is not assumed from exit code. |
| `SUCCEEDED_VERIFIED` | Yes, terminal-for-this-attempt | Expected observable postconditions match the plan and no contradiction was found. Still carries flags for unobservable/manual effects (hooks/scriptlets/reboot needed). Not proof that external side effects all succeeded. |
| `NO_CHANGE_VERIFIED` | Yes, terminal-for-this-attempt | Reconciliation found no package-system changes attributable to this attempt (for example preparing failed, user declined before commit, lock contention before commit, or download failed). Distinguish cause in the record. |
| `PARTIAL` | Yes, terminal-for-this-attempt until explicitly resolved | Some expected package-level effects occurred and some did not, or the transaction failed partway, or files/DB divergence is detected. Requires explicit forward-repair planning; never auto-retried or auto-rolled-back. |
| `UNKNOWN_NEEDS_REVIEW` | Yes, recovery-hold | Evidence is insufficient or contradictory: a lock is present, package queries fail, the journal is damaged, child fate is unknown, or hooks/scriptlets make external state unknown in a way that matters. Blocks new pscku package mutations until explicitly reconciled/acknowledged. |
| `CANCELLED` | Yes, if cancellation happened before `SUBMITTING` | User declined or operation was abandoned before any package-mutating spawn. No package-system change. |

**Interruption is a condition, not success.** A signal/stop request observed while `RUNNING` or `VERIFYING` is recorded as an `interrupted` flag and forces reconciliation. It maps to `PARTIAL`, `NO_CHANGE_VERIFIED`, or `UNKNOWN_NEEDS_REVIEW` depending on observed host state; it never directly maps to success.

### 4.2 Lifecycle

```text
PLANNED ──> STAGED ──> AUTHORIZED ──> SUBMITTING ──> RUNNING ──> VERIFYING
   │           │            │             │             │            │
   └───────────┴────────────┴──> CANCELLED             │            ├──> SUCCEEDED_VERIFIED
                                                       │            ├──> NO_CHANGE_VERIFIED
                                                       │            ├──> PARTIAL
                                                       └────────────┴──> UNKNOWN_NEEDS_REVIEW
                                                                                 │
                                                           explicit reconciliation
                                                                                 ├──> SUCCEEDED_VERIFIED
                                                                                 ├──> NO_CHANGE_VERIFIED
                                                                                 └──> PARTIAL
```

Rules:

- **One-way for a given attempt.** A terminal record is not reopened to `SUBMITTING`; a retry creates a new operation ID with `retry_of` pointing to the prior attempt and a fresh plan. This prevents two attempts from sharing an idempotency identity.
- **Write-ahead before spawn.** `AUTHORIZED`/`SUBMITTING` must be durable before spawning, elevating, or otherwise initiating the package-mutating child. If the journal write/fsync fails (including `ENOSPC`, `EIO`, or unsupported durability), do not spawn.
- **No success from exit status alone.** `exit 0` is not sufficient. In the inspected v7.1.0 source, an interrupted `alpm_trans_commit` can log `transaction interrupted`, skip PostTransaction hooks, and return 0 when the package loop stops between packages [10]. Post-install/post-remove scriptlet failures and PostTransaction hook failures do not roll back package changes [3][10]. Reconciliation is mandatory.
- **Host authority.** Installed package truth is the local pacman database plus package files; follow-up queries and consistency checks are read-only evidence. The journal supplies intent and correlation; it does not override host observations.
- **Unknown blocks automatic progress.** `UNKNOWN_NEEDS_REVIEW` must not be silently overwritten, auto-retried, or deleted to "clear" a failure. Resolve or explicitly acknowledge it with the evidence recorded.
- **One mutation attempt at a time per pscku state root.** Use the pscku operation lock plus pacman's own lock; see Section 6. Do not rely on the journal alone for mutual exclusion.

### 4.3 Minimum journal record

The exact on-disk schema belongs to implementation. Semantically, one operation record must carry:

| Group | Required content |
|---|---|
| Identity | Schema version, unique operation ID, `created_at`/`updated_at` in UTC, optional `retry_of`, parent operation ID if one user request spans multiple pacman invocations |
| Intent/plan | Operation kind, target package names/revisions, expected before/after versions (where known), plan digest, catalog generation or source revision, warnings/manual-intervention flags |
| Inputs | Artifact digests/paths if pscku staged local/AUR packages, source/approval reference, elevation mode and the non-secret command policy/argv used or intended (never passwords/secrets) |
| Phase | State, monotonic sequence number, start/end timings, child exit status/signal if observed, interruption flag, error classification |
| Verification | Read-only reconciliation results (observed installed versions, query failures, consistency-check outcome), what could not be verified, lock observations |
| Resolution | Explicit recovery/reconciliation action, actor, time, resulting classification; preserve prior evidence rather than overwriting a failure with success |

Avoid storing secrets, sudo/doas credentials, or untrusted package metadata as path components. Journal files live in private, user-owned durable state with restrictive permissions; paths are illustrative and should align with the existing cache/state design in [`cache-offline.md`](cache-offline.md).

## 5. Planning and validation

### 5.1 Separation of pscku validation and pacman authority

Pacman's transaction lifecycle is: initialize transaction (and acquire the database lock), choose add/remove packages, prepare (dependency/conflict/architecture checks, ordering), commit (download/verify, file-conflict/disk-space checks, pre-hooks, removals/adds with scriptlets, post-hooks), then release transaction and lock [4][8][10]. Its manual and source expose several non-obvious boundaries:

- `--print`/`-p` forces non-interactive preview behavior, sets `ALPM_TRANS_FLAG_NOLOCK` and `ALPM_TRANS_FLAG_NOCONFLICTS`, prepares and prints targets, then releases without committing [1][10]. It does not acquire `db.lck`, download packages, check file conflicts/disk space at commit time, run hooks/scriptlets, or prove a subsequent real commit will succeed [1][10].
- `-w`/`--downloadonly` is **not** a dry run; it downloads and writes to the pacman cache and, with `-Syuw`, still refreshes databases and carries partial-upgrade risk [1][8][9].
- `-U` is explicitly a "remove-then-add" operation [1]. A plan for local/AUR packages has the same non-atomic commit limits as a repository transaction.
- Pacman's `--noconfirm` skips confirmations and uses prompt defaults, including provider/group selections; it must only be used with explicit user consent and does not make commit atomic [1].

| Check | pscku preflight (advisory) | Pacman final check (authoritative) |
|---|---|---|
| Target existence/name/version | Pin catalog/source snapshot and validate syntax; resolve intended targets | Resolve targets against live sync DBs/files at transaction time; may prompt for providers/groups |
| Dependencies/conflicts | Can warn/preview using local catalog/index; never bypass pacman | `alpm_trans_prepare` resolves deps, checks conflicts/architecture and sorts transaction [4][10] |
| Signatures/checksums/artifacts | Verify staged artifact digests/signatures before handing to pacman; re-verify cached bytes | Pacman verifies per configured `SigLevel` and package validity during `sync_load`/check phases [1][2][10] |
| File conflicts/disk space | Approximate warning only if supported; do not claim completeness | Commit-time `_alpm_sync_check` checks file conflicts and, when `CheckSpace` is enabled, available disk space [2][10] |
| Hooks/scriptlets | Inventory and warn from resolved packages where inspectable; treat effects as non-atomic | Run configured pre/post hooks and scriptlets under pacman/libalpm [3][10] |
| Lock availability | Observe lock presence/likely contention for diagnostics only; never create/delete `db.lck` | Transaction init/refresh acquires `db.lck`; commit requires a locked transaction [4][10] |
| Upgrade policy | Refuse isolated refresh-for-install; require full upgrade semantics | Pacman itself does not prevent all partial-upgrade mistakes; ArchWiki/Arch policy requires full upgrades [8][9] |

**Plan-to-execute drift:** The plan may become stale because sync databases, repository contents, installed packages, or file conflicts change between preview and execution. pscku should pin the catalog generation/source revision used for planning and revalidate before launch; if it changed, require a fresh plan or clearly warn. Because pacman acquires `db.lck` only when its own transaction/refresh begins, a race between pscku preflight and another package manager remains possible. Pacman's own prepare/commit checks and its interactive target confirmation are the final authority; pscku must not treat an earlier preview as permission to skip them. With `--noconfirm`, the approved risk must be recorded explicitly.

### 5.2 Validation rules

1. **No mutation during validation.** Planning/preflight must not download/install/refresh or write pacman's DB/cache. Use read-only queries, `pacman-conf` resolved configuration, and `pacman -Sp`/`-Rp`/`-Sup` previews where appropriate; remember `-Sup` uses already-cached sync DBs while `-Syup` refreshes and requires root [1].
2. **Never use `-Sy` alone to make an install work.** Arch only supports full upgrades; a failed `-Syu` after the refresh phase still leaves newer sync databases and requires completing the full upgrade before unrelated package operations [8][9].
3. **Reject unsupported or silently dangerous flags by default.** `--nodeps`/`-d`, double `-d`, `--dbonly`, `--noscriptlet`, `--overwrite`, cascade removal, and sandbox-disable flags bypass safety or change semantics; do not use them to make a plan or recovery succeed [1][8][9].
4. **Local/AUR artifacts are verified inputs, not approvals by filename.** Check artifact digest/signature and approval binding (for AUR, reviewed commit/file hashes) before passing a path to pacman; pacman's local file verification policy still applies [2]. Note: an approval binds build content, not the success of scriptlets/hooks at install.
5. **Preflight cannot prove transaction success.** It can only make it more likely that pacman gets to commit; failures during download, file conflicts, disk-space checks, hooks, extraction, scriptlets, or database writes remain possible.

## 6. Locking and concurrency

### 6.1 Pacman/libalpm database lock

Verified behavior in pacman/libalpm v7.1.0 [10]:

- The lock path is `<DBPath>db.lck` (`dbpath` plus `db.lck`), default `/var/lib/pacman/db.lck`; `DBPath` can be customized, so pscku must not hardcode the path [1][2][10].
- `_alpm_handle_lock` creates the lock with `open(lockfile, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0000)`, retrying on `EINTR`. It is an exclusive-create file convention, **not** a kernel byte-range/flock lock and not a PID/owner lease.
- `alpm_trans_init` acquires the lock unless `ALPM_TRANS_FLAG_NOLOCK` is set; `alpm_trans_commit` asserts that the transaction is not `NOLOCK` and that it is prepared [4][10]. The lock is held during transaction preparation, prompts, downloads/validation, hooks, and commit, and is released by `alpm_trans_release` [10].
- `alpm_db_update` separately acquires the lock around refresh/download/validation and releases it before returning [5][10]. Therefore `-Syu` has a refresh lock phase and a later transaction lock phase; it is not one continuous lock from refresh through upgrade.
- `pacman --print` sets `NOLOCK` (and non-interactive/conflict flags) and never commits [10].
- A crash can leave `db.lck` behind because the file is not automatically reclaimed by the kernel. The ArchWiki explicitly describes the stale-lock case and requires confirming that no package manager is running before an administrator deletes it, for example using `fuser` [8]. pscku must never delete it automatically and must never retry with `-Sy` to "fix" contention.
- **Documentation caveat:** some generated header/man-page wording [16] about `alpm_initialize` "creating the lockfile" is imprecise about acquisition timing. In the v7.1.0 source, `alpm_initialize` computes the lock path; actual acquisition occurs in `alpm_trans_init` (unless `NOLOCK`) and `alpm_db_update`, and release in `alpm_trans_release`/`alpm_release` [10].

Consequences for pscku:

- Rely on pacman itself to acquire/release `db.lck`; never pre-create it to "secure" a plan and never reuse/delete it.
- If pacman fails with an unable-to-lock error, report the lock path/error and suggest verifying no package manager is running. Do not loop forever, do not bypass, and do not automatically retry with different flags.
- Read-only queries can run concurrently with a package transaction and may observe a mid-transaction state. Do not use a query result taken while `db.lck` exists as authorization for a mutation or as proof that a previous operation completed.

### 6.2 pscku advisory locks

pscku's own locks use Linux `flock(2)` on a local filesystem, as in the cache design [13] and the runtime design in [`minimal-runtime.md`](minimal-runtime.md). They coordinate cooperative pscku processes only; they are advisory and do not stop direct pacman or root operations.

| pscku lock | Scope | Rules |
|---|---|---|
| **Operation/mutation lock** | Held from authorization/submission through final reconciliation for one pscku package-operation attempt (or per state root); does not replace `db.lck` | Prevents two pscku mutations from the same state root interleaving journal/child steps. Try nonblocking/bounded wait; report busy cleanly. The kernel releases `flock` if the process dies, but that does not prove the child pacman is not still running. |
| **State/journal lock** | Very short critical section around read-modify-write of journal/state records | Acquire after the operation lock when both are needed; reload under lock, validate, write temp/fsync/rename, release. Never hold across network waits, interactive prompts, or the pacman child. Readers rely on atomic replacement rather than holding this lock. |
| **Cache maintenance/resource locks** | Existing cache coordination from [`cache-offline.md`](cache-offline.md) | If pacman consumes a pscku-cached artifact path, keep it leased/pinned against GC until the child has definitively exited; a parent-only lock is insufficient if the parent dies while the child still needs the path. |

Lock hygiene [13][14]:

- Open lock files with `O_CREAT|O_NOFOLLOW|O_CLOEXEC` (or equivalent), require a regular file, verify ownership/mode, and use one open file description per lock per process. Keep lock descriptors close-on-exec and do not pass them to pacman.
- Use nonblocking acquisition with bounded retry/backoff and context cancellation; handle `EINTR`, `EWOULDBLOCK`, `ENOLCK`, and unsupported filesystem errors explicitly. Never wait forever or proceed unlocked.
- Do not unlink persistent advisory lock files while another process might hold them; unlinking creates a new inode and defeats exclusion. A persistent lock file with no held `flock` is harmless.
- Do not use these locks on NFS/SMB or filesystems with unreliable `flock`/`rename`/directory-`fsync`; refuse writable state/cache there or require an explicitly configured local root [12][13].
- Avoid lock-order inversion: establish a fixed order (for example operation lock → cache shared/maintenance lock if needed → short state/resource locks), never acquire the operation lock while holding a short state lock, and have GC/recovery try locks nonblocking or skip when busy.

### 6.3 Concurrency and race rules

1. **Two pscku mutations, same state root:** operation lock serializes; the second fails with a clear busy/contended result (or waits only for a bounded, documented period). It must not spawn a second pacman.
2. **pscku mutation vs direct pacman/other package manager (including root):** pacman's `db.lck` is the only package-system serialization. pscku may lose the race at child start; pacman fails with a lock error, pscku classifies `NO_CHANGE_VERIFIED` after confirming nothing changed, and reports the contention. Do not automatically retry; user may retry after the other manager finishes and a fresh plan is made.
3. **Read-only queries vs mutation:** allow read-only operations without taking the mutation lock, but label/lock-scope any results that matter; never use a read snapshot taken before a mutation as the postcondition of that mutation. Pin catalog generations and re-resolve if they change [repo-index context].
4. **Parent process dies while elevated pacman runs:** the pscku advisory lock is released by the kernel, but pacman may still be running or may hold `db.lck`. Recovery must observe both the journal and host lock/state; it must not launch a new transaction merely because the pscku lock is free.
5. **Cancellation/signals:** do not use default force-kill behavior on an active pacman child (kill mid-transaction can worsen partial state). Let pacman process SIGINT/SIGHUP via its own soft handler or the terminal's foreground delivery; document that interruption can leave partial changes [10]. When implementing in Go, do not rely on the default force-kill behavior of `os/exec.CommandContext` for an active pacman child; configure cancellation and `WaitDelay` deliberately [15]. Never send `SIGKILL` from pscku to an active package transaction. The inspected pacman soft handler calls `alpm_trans_interrupt` for SIGINT/SIGHUP during commit; before commit's `STATE_COMMITTING`, `alpm_trans_interrupt` rejects the state and the handler unlocks and exits abruptly with `128+signum` [10]. Treat all termination paths as needing post-run reconciliation.

## 7. Journaling, crash consistency, and idempotency

### 7.1 Journal storage and durability

Use one small, strict, schema-versioned record per operation (or equivalent bounded state file), updated by entire-record atomic replacement. This matches the filesystem-first durability approach in [`cache-offline.md`](cache-offline.md) and avoids a second transaction log format.

Required write discipline for each transition:

1. Hold the short state/journal lock; reload and validate the current sequence number.
2. Write a new unique temp file in the same directory with restrictive permissions, `O_CREAT|O_EXCL|O_NOFOLLOW`, and check every write/close result.
3. `fsync` the temp file; report `EIO`, `ENOSPC`, `EDQUOT`, etc. as failure of the transition, not a warning.
4. `rename` atomically over the record path on the same filesystem; `EXDEV` means wrong staging location. `rename(2)` gives atomic replacement of the name, not durability of the new directory entry [11].
5. `fsync` the containing directory; `fsync` on the file does not guarantee the directory entry is durable [12].
6. Release the short state lock. If durability cannot be assured (unsupported filesystem, failed directory fsync), fail closed and do not spawn a package mutation.

Atomic replacement prevents readers from seeing a torn record, but it does not by itself guarantee durability across power loss or storage failure. That requires honoring file/directory `fsync` errors and relying on filesystem semantics that actually persist the replacement; crash-consistency research shows these ordering and durability assumptions vary by filesystem, so an unsupported or failed `fsync` path must fail closed rather than silently degrade [12][17]. Process death while the OS remains healthy is a weaker failure model than sudden power loss or lost device write caches; recovery must be correct under the stronger one.

A per-operation file is intentionally chosen over in-place append/in-place rewrite:
- Every reader sees either the old complete record or the new complete record.
- There is no torn-tail parsing ambiguity; transitions are infrequent relative to filesystem operations, and the correctness cost of `fsync` is accepted until measured otherwise (no performance claim is made here).
- Corrupt/unparseable journal records are **fail closed**: quarantine/preserve the file and report it; do not silently reset to empty or auto-retry a mutation. An operator may explicitly resolve after inspecting host state.

**Crash-window ordering:**

| Crash window | Durable pscku state | Durable package state | Recovery expectation |
|---|---|---|---|
| Before `SUBMITTING` record is durable | Prior state only (no submission intent) | Unchanged (spawn invariant not reached) | No package mutation was authorized to start; clean temp files; require new plan. |
| After `SUBMITTING` durable, before pacman spawns/changes anything | `SUBMITTING` | Unchanged | Reconcile read-only; if lock absent, queries match before-state, and no evidence of child success, classify `NO_CHANGE_VERIFIED` only after explicit verification; do not auto-retry. |
| During pacman prepare/download or pre-hook phase | `SUBMITTING`/`RUNNING` | Package files usually unchanged; pacman cache/`db.lck`/temp files may exist; pre-hook external side effects possible | Observe lock; don't delete it; read-only reconcile; if lock is present/child fate unknown, `UNKNOWN_NEEDS_REVIEW` until administrator/process check resolves; no automatic mutation. |
| During pacman commit (files/DB/hook/scriptlet) | `SUBMITTING`/`RUNNING` | Some files/packages/DB entries may be changed; `db.lck` may be stale if process died; hooks/scriptlets may have external effects | Reconcile package DB/files; classify `PARTIAL` or `UNKNOWN_NEEDS_REVIEW`; forward repair only with new plan; stale lock handled manually. |
| After pacman commit, before pscku records result | `SUBMITTING`/`RUNNING`/`VERIFYING` | Committed (or partial) | Verify against expected postconditions; if matches, record `SUCCEEDED_VERIFIED` with flags for unobservable effects; **do not rerun pacman** just because result was missing. |
| During pscku journal/state write after pacman success | Old whole record (or new whole record) | Committed | Atomic replacement leaves old/new valid record; reconcile from pacman state; state-write failure after pacman success is reported as pscku diagnostic/warning, never as package failure or as recorded success if not durable. |
| Journal file torn/corrupt or host unreadable | Corrupt/contradictory | Unknown | Fail closed for new pscku mutations; preserve evidence; require explicit recovery/reset acknowledging loss of pscku history. |

### 7.2 Cross-system ordering

There is no atomic commit spanning the pacman local database, the root filesystem, and pscku's user state. The only safe ordering is:

1. **Before mutation:** make pscku staging/approval/intent durable first (so an attempt cannot be launched without a durable record).
2. **Package mutation:** let pacman commit against host state.
3. **After mutation:** verify host state, then make pscku result/provenance state durable. If step 3 fails, report a pscku bookkeeping warning and reconcile on the next run; do not rerun pacman solely to make bookkeeping succeed, and do not claim the pscku state was recorded when it was not.
4. Never claim two-phase commit or that a pscku approval/state update and a pacman transaction are atomic. A crash between 2 and 3 produces a valid host result with old pscku state, which is recoverable by reading the host.

### 7.3 Idempotency and retry rules

| Step | Idempotent? | Policy |
|---|---|---|
| Read-only queries/planning/verification | Yes, as observations | Safe to repeat; re-evaluate current host state each time; do not cache a previous result as proof of a new operation. |
| Atomic journal transition for same operation/phase/result | Yes | Use compare-and-set by operation ID/sequence; repeating identical terminal result is harmless; conflicting transition is an error, not a second mutation. |
| Artifact caching/staging | Yes by digest/size/signature | Temp+verify+rename; re-verify before use; retry only idempotent transport requests with bounds. |
| `pacman --needed` install | Partially | `--needed` skips targets already installed and up-to-date [1]; it is not a general retry guarantee when other targets, dependency changes, replacements, or side effects exist. Equality uses pacman version semantics. Reinstalls/upgrades can still run scriptlets/hooks. |
| Package removal, upgrade, `-Syu`, local `-U` | **No** | Do not blindly replay after an uncertain outcome. Re-plan from observed installed state; if a previous attempt may have changed packages, require reconciliation and explicit new confirmation. |
| Hooks/scriptlets/post-hooks | **No** | Arbitrary external side effects; repeated execution can duplicate service restarts, users, files, or other changes. Scriptlet/hook exit behavior is not transactional [3][10]. |
| Pscku state reconciliation/provenance update | Yes | Recompute from read-only host observations and merge idempotently; never overwrite a prior failure/unknown record silently. |

**Operation identity:** A mutating operation gets a unique ID and plan digest. Duplicate submission of the same ID while it is `SUBMITTING`/`RUNNING`/`VERIFYING`/unresolved must return the existing status/busy result, not launch a second child. A user-requested retry is a **new operation ID** with `retry_of`, a fresh read-only reconciliation/plan, and explicit consent if package mutation is required. Do not implement automatic retry loops around pacman mutations. Automatic retries are only appropriate for idempotent reads/download cache operations with bounded backoff/cancellation.

**`--needed` nuance:** `--needed` avoids reinstalling targets pacman considers already installed and up-to-date [1], but it does not make a failed multi-package transaction idempotent or prove no hooks/scriptlets ran on other targets. Use it as a normal install convenience, not as a transaction recovery primitive.

## 8. Atomicity limits and failure matrix

### 8.1 Specific non-atomic behaviors in the verified v7.1.0 implementation

These are source-verified v7.1.0 behaviors [10]; future/derivative versions may differ, so pscku must test behavior conservatively rather than rely on exact messages.

1. **Commit processes packages sequentially, not as an atomic batch.** `_alpm_upgrade_packages` loops over `trans->add`; on package failure it sets `STATE_INTERRUPTED`/`ALPM_ERR_TRANS_ABORT`, stops later packages, and returns `-1`, but earlier packages are already changed. `_alpm_remove_packages` similarly loops and stops on interruption/failure without undoing earlier removals.
2. **A package with extraction errors can still have its local DB entry written.** In `commit_single_pkg`, extraction errors are counted; after extraction it still writes the local DB entry, logs `installed`/`upgraded`/etc., runs the post-install scriptlet, and returns failure if errors were counted. A failed commit is therefore not proof of "no package changed".
3. **Pacman's failure message is not an atomicity statement.** `sync_prepare_execute` prints `Errors occurred, no packages were upgraded.` whenever `alpm_trans_commit` fails, even if the commit failed after earlier packages were installed/upgraded or partially extracted. pscku must not parse that message as proof of no change; it must inspect host state.
4. **Local DB metadata writes are not whole-file atomic transactions.** `be_local.c` writes/removes package metadata files directly (for example `fopen(path, "w")` and directory/file unlinks), without an apparent temp+fsync+rename record commit in these paths. A crash during metadata updates can leave inconsistencies that require read-only checks and repair. `pacman -Dk` checks local DB internal consistency [1][8].
5. **File removals/extractions are in-place.** Upgrades run `_alpm_remove_single_package` on the old package before extracting the new one; files are unlinked and extracted individually. `.pacnew`/`.pacsave` handling preserves some configuration files but is not a transaction rollback [1][10]. Removal file errors are logged/warned; `_alpm_remove_single_package` has a TODO about checking returned errors and returns 0 even when database removal logging reports failure in this version—do not treat exit status as proof every file/DB change succeeded [10].
6. **Hooks are external commands.** PreTransaction hooks run before package changes; `AbortOnFail` applies only to PreTransaction hooks and can abort the transaction, but earlier pre-hooks may already have external side effects [3][10]. PostTransaction hooks do not run if the transaction fails, and their failure does not roll back package changes; `alpm_trans_commit` ignores `_alpm_hook_run(POST_TRANSACTION)` return value, and `transaction completed` is logged before post-hooks run [3][10].
7. **Scriptlet return codes are not transaction aborts in this path.** Pre/post install, upgrade, and removal scriptlet calls in `add.c`/`remove.c` do not check a non-zero return to fail or roll back the package commit [10]. A package DB entry can be consistent while scriptlet side effects failed or were skipped.
8. **`alpm_trans_interrupt` is graceful only during `STATE_COMMITTING`.** The source permits interruption in `STATE_COMMITTING`/`STATE_INTERRUPTED`; pacman's SIGINT/SIGHUP handler calls it, and if it fails (including before commit begins), unlocks and exits immediately with `128+signum` [10]. During commit, interruption sets a flag; the current package step may complete and remaining packages stop. The commit function then logs `transaction interrupted`, skips PostTransaction hooks, and returns 0 if no package error occurred; do not infer complete success from exit 0.
9. **`-Sy`/`-Syu` refresh and upgrade are separate lock intervals.** `alpm_db_update` locks only its refresh, then releases; `sync_trans` later locks the upgrade transaction. A failure of the upgrade after refresh leaves updated sync databases with an incomplete upgrade, which ArchWiki says must be resolved and the full upgrade completed before other package operations [8][9][10].
10. **Pacman log is not a transaction journal.** It has no observed transaction ID, logs package entries before post-install scriptlets and logs `transaction completed` before post-transaction hooks, and can contain package lines for a failed/partial transaction [10]. Use it only for diagnosis/correlation (for example identifying packages to replay during an administrator-led recovery [8]), not as commit proof or an idempotency ledger.

### 8.2 Failure matrix

| Failure scenario | Possible durable package-system state | Pscku journal/lock observation | Recovery expectation and pscku behavior |
|---|---|---|---|
| **Crash: before submission intent is durable** | Unchanged | No submission record or only prior phase; no child should have been spawned | Clean staging temps; no package action; require a fresh plan to proceed. |
| **Crash: after durable `SUBMITTING`, before pacman changes packages** | Unchanged; pacman cache temp/`.part` files may exist | `SUBMITTING`; pscku operation lock released by kernel if parent died; `db.lck` may be absent or created briefly | Read-only reconcile: check `db.lck`, installed state, and artifacts. If no lock and state matches pre-plan, classify `NO_CHANGE_VERIFIED`; do not auto-retry. |
| **Crash: during pacman prepare/download or pre-hook** | Package files normally unchanged; pacman cache/temp files and possibly pre-hook side effects exist | `SUBMITTING`/`RUNNING`; `db.lck` may be stale if pacman died; pre-hook processes may have left effects | Never delete `db.lck`; report it. Have the user/administrator verify no package manager remains before any lock removal [8]. Reconcile read-only; if child fate is uncertain or hooks ran, use `UNKNOWN_NEEDS_REVIEW`. |
| **Crash: during pacman commit** | Some packages/files/DB entries may be changed, some not; current package may be partially extracted; post hooks not run; local DB metadata write may be torn | `SUBMITTING`/`RUNNING`; stale `db.lck` possible; pacman log may end mid-transaction | Treat as `PARTIAL`/`UNKNOWN_NEEDS_REVIEW`; stop automatic progress; read-only inspect package DB/files; plan forward repair (reinstall/full upgrade) with explicit confirmation; no automatic rollback. |
| **Crash: after pacman commit, before pscku records result** | Committed or partial, depending on commit path | Old phase (`SUBMITTING`/`RUNNING`/`VERIFYING`) | Reconcile host state; if expected postconditions match, record success (with external-effect flags); do not rerun pacman merely to close the journal. |
| **Interruption: SIGINT/SIGHUP before `STATE_COMMITTING` (prepare/download/pre-hook/prompt)** | Usually no package files changed; temp downloads/lock effects possible; pre-hook side effects possible | Interrupted flag; handler unlocks and exits with `128+signum` in source path [10] | Verify lock absence/state; classify `NO_CHANGE_VERIFIED` if confirmed, otherwise `UNKNOWN_NEEDS_REVIEW`; clean stale staging; fresh plan required. |
| **Interruption: SIGINT/SIGHUP during commit** | Current package step may complete; later packages skipped; PostTransaction hooks skipped; exit status may be 0 [10] | `interrupted` flag; transaction may log `transaction interrupted`; lock normally released | Do not trust exit 0. Reconcile installed versions/files against plan; classify `PARTIAL` or `SUCCEEDED_VERIFIED` only from evidence; require fresh forward plan for missing work. |
| **Interruption: SIGKILL/power loss** | Same as crash during commit plus possible torn local DB/log; stale `db.lck`; possible filesystem damage depending on mount/FS | Journal may show `RUNNING`; lock may exist; host queries may fail | Fail closed for mutations; verify no package manager, handle stale lock administratively, inspect filesystem/package DB consistency; use `UNKNOWN_NEEDS_REVIEW` until resolved. |
| **Lock contention: pacman `db.lck` held** | No change by this attempt | pscku may have durable `SUBMITTING` only if it spawned; pacman fails at init/refresh with lock error before commit | Report lock/path and other-manager guidance; classify `NO_CHANGE_VERIFIED` after confirming no child changes; never delete lock, never bypass, never retry with `-Sy`; user retries after manager finishes with fresh plan. |
| **Lock contention: stale `db.lck` after a prior crash** | Depends on prior attempt; may be partial | Current pscku attempt fails lock acquisition; `db.lck` exists with no known owner | Same lock error; only an administrator who has verified no package manager is running may remove it [8]. pscku remains read-only and reports the recovery requirement. |
| **Lock contention: pscku operation/state lock busy** | No new attempt should start | Lock held by another cooperative pscku process | Fail fast or bounded wait; report busy/unavailable; no child spawn, no deleting lock file, no journal overwrite. Read-only commands can proceed. |
| **Partial success: package N fails after packages 1..N-1 changed** | Earlier packages/removals/files/DB entries remain; failing package may be partial or even registered in DB after extraction errors | `VERIFYING` -> `PARTIAL`; pacman exit non-zero; generic "no packages were upgraded" message may be misleading | Reconcile per-package versions/files; present observed state and missing/failed targets; propose forward repair (reinstall/complete full upgrade) as a new plan; no automatic retry or rollback. |
| **Partial success: `-Syu` refresh succeeds, upgrade fails** | New sync databases, old installed system; potential partial upgrade state | `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` depending on observed changes | Must resolve error and complete the full upgrade before unrelated package operations [8][9]; do not run standalone `-Sy` to "help"; new plan requires current host state. |
| **Partial success: pre-hook AbortOnFail** | No package changes performed (pre-hook aborts before commit); hook side effects may exist; downloads/cache may exist | Commit failed before transaction started; `NO_CHANGE_VERIFIED` for package state, external-effects flag | Report hook failure; no rollback of hook side effects; user fixes hook/environment and re-plans; do not bypass hooks. |
| **Partial success: post-hook or scriptlet failure** | Package DB/files committed; external side effects may be missing/partial | Commit may return success; output/log may show failure; no automatic transaction failure/rollback [3][10] | Report package change as committed but flag post-install/hook completion as manually verifiable; user reruns/fixes service/hook only deliberately; no automatic package rollback. |
| **Partial success: pscku state write fails after pacman success** | Package system committed; pscku state old/stale | Journal transition failed; pacman result exists | Warning/diagnostic distinct from package failure; reconcile from host on next run; do not rerun pacman solely because bookkeeping failed; fail closed only for future state-dependent mutations if reconciliation is unavailable. |
| **Failed download/signature/checksum** | No package removed/installed; partial temp files possible; pacman cache may have `.part` | Commit failed before package changes; `NO_CHANGE_VERIFIED` if confirmed | Remove/ignore pscku temps; let pacman handle its cache; report error; do not disable signature checks or sandbox; retry requires fresh plan/revalidation. |
| **Journal corrupt/unreadable** | Host may be any state; last operation unknown | Fail closed; preserve/quarantine corrupt record | Do not silently reset or auto-retry; require explicit recovery inspection and acknowledgment; read-only host queries remain available. |

### 8.3 Read-only reconciliation tools and caveats

Recovery inspection should use read-only pacman diagnostics before proposing any new mutation:

- `pacman -Q`/`-Q <pkg>` to compare installed versions with expected before/after state; `-Qe`/`-Qd` can check install reasons; `-Qm` identifies foreign/AUR packages [1][8].
- `pacman -Qk <pkg>` (and `-Qkk` for deeper checks) to detect missing/changed files; the ArchWiki warns there can be false positives, especially under `/etc` [1][8].
- `pacman -Dk` to check local database internal consistency [1].
- `pacman -Qo <file>` to identify file ownership when diagnosing conflicts [1][8].
- `pacman.log` and pacman's own output as diagnostic/correlation evidence, not commit proof [10].
- Host filesystem/package tool checks may require root/admin; pscku should not escalate for recovery automatically. If `db.lck` is present, report it and do not remove it.

Read-only checks cannot establish whether arbitrary hooks/scriptlets succeeded or whether services need restarting. Those remain explicit manual flags in the result until verified by an appropriate tool/administrator.

## 9. Rollback versus recovery/resume policy

### 9.1 Policy decision

**No automatic transaction rollback and no automatic resume of package mutations.** pscku's policy is:

1. **Halt forward mutation** when an attempt is interrupted, uncertain, or partial; allow read-only queries/reconciliation.
2. **Preserve evidence** (journal, captured output, host observations) and classify the attempt accurately.
3. **Require a new plan** based on current host state and explicit user/administrator consent before another package mutation.
4. **Repair forward** using normal pacman transactions (reinstall exact packages, complete the full upgrade, fix the failing hook/dependency), following Arch guidance and never using unsafe bypass flags to hide the error.
5. **Never claim rollback.** A user may deliberately downgrade/reinstall or restore an administrator snapshot outside pscku's automatic transaction model; pscku should present that as a separate, risky, explicitly chosen operation, not as undo.

### 9.2 Why automatic rollback is not viable

- **No undo log or previous-file snapshot.** Pacman removes/extracts files in place and writes local DB entries directly; it does not retain enough prior bytes/metadata to undo arbitrary filesystem changes [1][10]. Configuration backups (`.pacsave`/`.pacnew`) are selective, not a transaction snapshot [1].
- **External side effects are not recorded as package state.** Hooks and scriptlets can modify services, users, initramfs, bootloader, databases, or arbitrary files; reversing package files does not reverse those effects [3][10].
- **Downgrade/rollback can create unsupported partial upgrades.** Arch supports full upgrades only; mixing older packages with newer sync databases/libraries or selectively downgrading is hazardous. ArchWiki treats downgrading broken updates as a last resort and warns about partial upgrades [8][9].
- **Old packages/artifacts may be unavailable or insecure.** Keeping downgrade versions is not guaranteed by current cache policy; relying on them for rollback is unsafe and outside the transaction contract [8].
- **Filesystem/root and package DB must move together.** A snapshot rollback of `/usr` without `/var/lib/pacman`, `/boot`, or separately mounted volumes can create a database/filesystem mismatch; snapshots are administrator infrastructure, not a package transaction [8]. pscku must not silently invoke them.
- **A pscku journal cannot make external changes reversible.** It records intent and observations, not reversible file deltas.

### 9.3 Recovery matrix

| Situation | Automatic action allowed? | Required pscku behavior |
|---|---|---|
| Failure/cancellation before `SUBMITTING` or before any package change, verified | Cleanup of pscku temp files; read-only queries | Record `NO_CHANGE_VERIFIED`; allow user to re-plan. |
| Lock contention with no changes | Read-only diagnostics only | Report lock/contended; do not delete/retry automatically. |
| `SUBMITTING`/`RUNNING` with lock present or child fate unknown | **No package mutation** | Enter/keep `UNKNOWN_NEEDS_REVIEW`; tell user/administrator to verify no package manager and resolve lock manually; do not launch another transaction. |
| Crash/interruption during commit with confirmed partial changes | **No rollback/auto-retry** | Report `PARTIAL` with observed/missing targets; propose a new forward-repair plan; for a failed full upgrade, require completing the full upgrade before unrelated operations [8][9]. |
| Failed `-Syu` after database refresh | **No standalone `-Sy` retry or unrelated install** | Surface refreshed-DB/partial-upgrade state; require resolving error and completing full upgrade [8][9]. |
| Interrupted upgrade needing administrator recovery | **No automatic action** | Follow ArchWiki interruption recovery: inspect log, replicate the exact package upgrade list in a proper recovery environment so the right scriptlets/hooks run [8]; treat as a deliberate admin recovery plan, not automatic resume. |
| Post-hook/scriptlet failure after package commit | **No package rollback** | Report committed package state plus manual verification flags; user fixes/reruns affected hook/service explicitly. |
| Pscku state write failure after pacman success | Idempotent state reconciliation from host | Warn separately; reconcile next run; do not rerun pacman or call package operation failed. |
| Corrupt journal | Fail closed | Preserve/quarantine; no auto reset/retry; explicit acknowledgment/reset loses pscku history/evidence. |

### 9.4 What is safe to make automatic or resumable

Only pscku-owned, idempotent work:

- Deleting/ignoring pscku temp files that are not referenced by a durable record.
- Re-reading host state and rewriting a missing/incomplete pscku result record atomically.
- Re-verifying cached artifacts by digest/signature and quarantining corrupt entries [cache-offline].
- Cleaning up orphaned blobs/reservations under the cache lock rules [cache-offline].
- Retrying idempotent read-only metadata/download requests with bounded backoff/cancellation, not mutating package commands.
- Acquiring and releasing pscku advisory locks; recovering their state after process death without assuming what the dead process's child did.

Even these must not delete evidence of an unresolved package attempt or clear `UNKNOWN_NEEDS_REVIEW` without an explicit resolution path.

## 10. Requirements for a future implementation (verification plan; only the narrowed v0.2 subset is implemented)

No tests or implementation existed for the 2026-12-20 research; v0.2.0 now has deterministic tests for its narrowed subset. For the full model below, when implemented, deterministic tests should be possible with a fake `Runner`, fake clock, temp state/cache directories, and fault injection, without root or a real package transaction:

- **State/lifecycle:** every valid/invalid transition; duplicate operation ID; retry creates new ID; terminal states never reopen; corrupt journal fails closed; interruption flag forces verification.
- **Write-ahead invariants:** inject failure before/after journal temp write, `fsync`, `rename`, directory `fsync`, and process spawn; assert no package-mutating child is invoked unless the intent record is durable, and recovery is idempotent.
- **Success criteria:** fake pacman exiting 0 with missing expected packages does not become success; fake pacman exiting 0 after simulated interrupt does not become success; partial output/versions produce `PARTIAL`; lock error no-change produces `NO_CHANGE_VERIFIED` only after checks; all success requires observed postconditions.
- **Locking/concurrency:** two pscku processes contend on operation/state locks; no self-deadlock; close-on-exec; no lock unlink; read-only runs concurrently; stale journal + free pscku lock still blocks on pacman lock/unknown; never calls delete on `db.lck`.
- **Failure classification:** simulated failures for every matrix row; no automatic mutation retry; no automatic rollback; no automatic deletion of stale locks; no `-Sy` workaround; no unsafe flag addition.
- **Cross-process handoff:** cached artifact leased/pinned while fake child runs; parent crash simulation does not let GC delete in-use artifact; lock release not treated as child completion.
- **Integration (opt-in only):** any real pacman tests must run in disposable containers/VMs against temporary `RootDir`/`DBPath`/`CacheDir`, never on the host; default `go test` stays hermetic [test-strategy context].

## 11. Limitations and open questions

- **Version-specific behavior.** Details above were verified against pacman 7.1.0/libalpm 16.0.1. Arch-based derivatives may ship older/newer pacman with different message text, signal handling, hook/scriptlet error propagation, or lock behavior. pscku should probe supported capabilities and keep recovery conservative rather than encoding exact quirks as guarantees.
- **Direct pacman is invisible to pscku's journal.** If the user runs pacman outside pscku, pscku has no intent record for that transaction; only host-state reconciliation and lock observations are possible. Never treat the absence of a pscku journal as proof no package transaction happened.
- **External side effects cannot be proven.** Package DB/files may match the plan while hooks/scriptlets failed, were skipped, or require service restart/reboot. Result flags must distinguish verified package state from externally unverifiable effects.
- **Journal is not a distributed transaction.** It cannot atomically commit with the host package DB or coordinate across machines; local filesystem assumptions for atomic replace/fsync/flock apply. Network filesystems are unsuitable for writable pscku state/cache [12][13].
- **No rollback or snapshot integration in scope.** A deliberate user-driven downgrade or administrator snapshot restore is a separate operation with its own risks; pscku research here does not promise it.
- **Read-only diagnostics are not fault-free.** `pacman -Qk` can have false positives under `/etc`; package queries can fail on damaged DB or permissions; local DB metadata writes may be torn after power loss.
- **Implementation schema/CLI open.** Exact state paths, JSON schema naming, CLI recovery commands, retention/GC limits, and whether to use a single per-op file or a bounded event log in addition remain implementation decisions; preserve the invariants above.

## 12. Sources

All web/documentation sources were accessed on **2026-12-20** unless noted. Local installed manuals/header/log checks were performed read-only on the same date against pacman 7.1.0/libalpm 16.0.1.

1. Arch Linux manual page, **pacman(8)** (Pacman 7.1.0): <https://man.archlinux.org/man/pacman.8.en>. Also installed locally as `/usr/share/man/man8/pacman.8.gz`.
2. Arch Linux manual page, **pacman.conf(5)** (Pacman 7.1.0): <https://man.archlinux.org/man/pacman.conf.5.en>. Also installed locally.
3. Arch Linux manual page, **alpm-hooks(5)** (Pacman 7.1.0): <https://man.archlinux.org/man/alpm-hooks.5.en>. Also installed locally.
4. Arch Linux manual page, **libalpm_trans(3)** (Pacman 7.1.0/libalpm 16.0.1): <https://man.archlinux.org/man/libalpm_trans.3.en>. Also installed locally.
5. Arch Linux manual page, **libalpm_databases(3)** (Pacman 7.1.0/libalpm 16.0.1): <https://man.archlinux.org/man/libalpm_databases.3.en>. Also installed locally.
6. Arch Linux manual page, **libalpm_errors(3)** (Pacman 7.1.0/libalpm 16.0.1): <https://man.archlinux.org/man/libalpm_errors.3.en>. Also installed locally.
7. Arch Linux manual page, **libalpm_misc(3)** (Pacman 7.1.0/libalpm 16.0.1): <https://man.archlinux.org/man/libalpm_misc.3.en>. Also installed locally.
8. ArchWiki, **pacman** (oldid 892327): <https://wiki.archlinux.org/title/Pacman>. Includes transaction workflow, lock troubleshooting/stale `db.lck`, interrupted-upgrade recovery, and reinstall/check guidance.
9. ArchWiki, **System maintenance** (oldid 890549): <https://wiki.archlinux.org/title/System_maintenance>. Includes unsupported partial upgrades, failed `-Syu` after refresh, and reverting broken updates.
10. Pacman upstream **v7.1.0** source tree (version 7.1.0, `libalpm` 16.0.1), canonical tag: <https://gitlab.archlinux.org/pacman/pacman/-/tree/v7.1.0>, release commit `5683f8477a0afcc6b331766175a83445b2dcfe89`. Files checked for this document: `lib/libalpm/trans.c`, `handle.c`, `alpm.c`, `add.c`, `remove.c`, `sync.c`, `hook.c`, `be_sync.c`, `be_local.c`, `alpm.h`; `src/pacman/pacman.c`, `sync.c`, `remove.c`, `upgrade.c`, `util.c`, `sighandler.c`, `conf.c`; and `meson.build` version declaration. Because the canonical raw endpoints were behind an automated browser challenge during access, source text was read from a GitHub mirror pinned to that release commit: <https://github.com/hegjon/pacman/tree/5683f8477a0afcc6b331766175a83445b2dcfe89>.
11. Linux man-pages project, **rename(2)**: <https://man7.org/linux/man-pages/man2/rename.2.html>. Atomic replacement on same filesystem and `EXDEV` behavior.
12. Linux man-pages project, **fsync(2)**: <https://man7.org/linux/man-pages/man2/fsync.2.html>. File data/metadata durability, directory-entry fsync requirement, and error/ENOSPC/EIO reporting.
13. Linux man-pages project, **flock(2)**: <https://man7.org/linux/man-pages/man2/flock.2.html>. Advisory open-file-description locks, release on close/process death, and NFS/SMB caveats.
14. Linux man-pages project, **open(2)**: <https://man7.org/linux/man-pages/man2/open.2.html>. `O_CREAT|O_EXCL` exclusive creation, `O_NOFOLLOW`, `O_CLOEXEC`.
15. Go package documentation, **`os/exec`** (`CommandContext`/`WaitDelay` cancellation behavior relevant to avoiding unintended force-kill policies): <https://pkg.go.dev/os/exec>. Used only as implementation-boundary context; no Go code was evaluated.
16. Arch Linux manual page, **libalpm_handle(3)** (Pacman 7.1.0/libalpm 16.0.1): <https://man.archlinux.org/man/libalpm_handle.3.en>. Checked locally for handle/initialization documentation; actual lock acquisition timing was verified in source [10].
17. Pillai, T. S., Chidambaram, V., Alagappan, R., Al-Kiswany, S., Arpaci-Dusseau, A. C., and Arpaci-Dusseau, R. H. **All File Systems Are Not Created Equal: On the Complexity of Crafting Crash-Consistent Applications.** Proceedings of the 11th USENIX Symposium on Operating Systems Design and Implementation (OSDI '14), 2014: <https://www.usenix.org/system/files/conference/osdi14/osdi14-paper-pillai.pdf>. Crash-consistency evidence for the limits of `fsync`/`rename` assumptions across filesystems.

Repository context consulted (not independent authority): [`pacman-backend.md`](pacman-backend.md), [`cache-offline.md`](cache-offline.md), [`minimal-runtime.md`](minimal-runtime.md), [`repo-index.md`](repo-index.md).
