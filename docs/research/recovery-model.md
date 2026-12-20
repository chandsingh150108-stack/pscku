# pscku crash recovery and failure-reconciliation model

**Status:** Research/design proposal, historically retained below. **v0.2.0 partial implementation:** durable operation intent/event/checkpoint/consent state helpers (`internal/opsjournal`), unresolved-operation scanning, and confirmation-gated `pscku repair` actions (`--checkpoint`, `--quarantine`, `--release-pins`, `--cache-maintenance`, `--acknowledge-operation`) exist with deterministic tests under state/cache locks. There is no automatic crash recovery/resume controller, no transactional rollback of pacman, no live/interrupted package-transaction reconciliation, and the full fault-injection/scenario matrix below is not implemented/run. See [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md); the body is design history.
**Scope:** Failure classes across pscku's download, verification, build, privilege handoff, package transaction, state update, and cleanup stages; what `pacman`/`libalpm` guarantees versus what pscku must record; an intent/journal format and staging protocol; crash-point state machine; idempotent resume; stale-lock policy; reconciliation with the pacman local database; doctor/repair behavior; rollback limits; recovery invariants; and fault-injection test scenarios.  
**Related documents:** [`transactions.md`](transactions.md) defines transaction states, atomicity limits, and the no-rollback policy; [`pacman-locking.md`](pacman-locking.md) defines lock paths and stale-lock handling; [`privilege-boundary.md`](privilege-boundary.md) defines the validating helper boundary; [`cache-offline.md`](cache-offline.md) defines blob/staging durability; [`aur-workflow.md`](aur-workflow.md) and [`build-sandbox.md`](build-sandbox.md) define build isolation; [`pacman-backend.md`](pacman-backend.md) defines CLI mapping and read-only queries.

**Date verified:** 2026-12-20. This document proposes required behavior; v0.2.0 implementation scope is limited to the status header. No code was changed, no package was installed, no package transaction or refresh was run, and no host lock, database, or configuration file was modified during the 2026-12-20 research.

The governing rule is: **pscku can make its own artifacts, journal records, and state files crash-safe with staging and `fsync`; it cannot make pacman's package commit atomic, resumable, or reversible.**

## 1. Recommendation

1. **Treat pacman/libalpm as a non-transactional external mutator with useful pre-commit checks, not as a recoverable database.** It provides dependency/conflict checks, package integrity/signature checks, `db.lck` mutual exclusion, and ordered per-package operations, but no undo log, redo log, per-package atomic commit, or crash-resume protocol [1][4]–[8].
2. **Write a durable intent record before any mutating child or privilege handoff starts.** No package mutation may be launched unless the intent and submission records are durable. The journal is evidence and coordination, never an undo log [4][5].
3. **Make every pscku-owned write atomic and durable on a local filesystem.** Stage in a same-directory temp file with `O_CREAT|O_EXCL|O_NOFOLLOW`, verify, `fsync` the file, atomically `rename`, and `fsync` the containing directory. Treat `EIO`, `ENOSPC`, `EDQUOT`, `EXDEV`, or unsupported directory `fsync` as failure, not warning [10][11][15].
4. **Use a per-attempt journal directory with immutable intent and immutable numbered events plus an atomically replaced checkpoint.** This preserves evidence and removes torn-tail ambiguity; recovery derives state from the event sequence and reconciles against the host.
5. **Never trust exit code or human output alone.** `pacman` can exit 0 after an interrupted commit, can report no packages upgraded after earlier packages changed, and can leave package files/DB entries inconsistent on extraction or write errors [5][7]. Terminal classification requires read-only host reconciliation.
6. **Do not automatically retry, roll back, downgrade, or "finish" package mutations.** An uncertain/partial attempt blocks new pscku package mutations until reconciled; a retry is a new operation ID with a fresh read-only plan and explicit consent [1][12].
7. **Never create, modify, `flock`, or delete `<DBPath>/db.lck`.** Lock presence is a stop condition, not evidence of staleness. Only an administrator who has verified no package manager is active may remove a stale lock [1][9].
8. **Keep the model fail closed.** Corrupt/contradictory state, missing event sequence numbers, failing read-only queries, unknown child fate, or an unsupported filesystem must produce `UNKNOWN_NEEDS_REVIEW` or a hard refusal, never silent reset or automatic mutation.
9. **Make doctor read-only by default and repair limited to idempotent pscku-owned work.** Package-state repair is a new, explicitly confirmed forward plan; no repair action uses bypass flags or deletes evidence.
10. **Be explicit about rollback limits.** No journal can reverse in-place file extraction/removal, direct local-DB writes, hooks/scriptlets, or external service/config changes. Snapshot restoration and downgrades are administrator decisions outside automatic recovery [1][12][13].

## 2. Evidence baseline and method

Read-only local checks on 2026-12-20:

- `pacman --version` reported `Pacman v7.1.0 - libalpm v16.0.1`.
- `pacman-conf DBPath` reported `/var/lib/pacman/`; the resolved lock path is therefore `/var/lib/pacman/db.lck`. This is an observation, not a hardcoded default.
- Local `pacman(8)`, `pacman.conf(5)`, `alpm-hooks(5)`, `makepkg(8)`, and `PKGBUILD(5)` manual pages matched the cited Arch manual pages.

Upstream/source baseline:

- Statements about implementation behavior refer to pacman tag `v7.1.0`, release commit `5683f8477a0afcc6b331766175a83445b2dcfe89` (`libalpm` 16.0.1). The canonical GitLab source endpoints returned an Anubis browser challenge on access, so source text was read from the GitHub mirror pinned to that exact commit [14], and cross-checked against the 7.1.0 manuals [1]–[3][16][17].
- Files inspected for this document: `lib/libalpm/trans.c`, `handle.c`, `sync.c`, `add.c`, `remove.c`, `be_local.c`, `hook.c`, `trans.h`; `src/pacman/sighandler.c` [14].
- Linux `fsync(2)` and `rename(2)` man pages were retrieved on 2026-12-20 [10][11]. Their current versions are man-pages 6.20 (2026-02-08).
- ArchWiki pages were read on 2026-12-20 at the revisions recorded in [9][12][13]. ArchWiki is community-maintained operational guidance, not proof of source behavior.

No `sudo`, package mutation, network refresh, or host configuration change was performed. All URLs in Section 16 were accessed on 2026-12-20.

## 3. What libalpm/pacman guarantees and what pscku must own

### 3.1 Source-verified behavior in pacman 7.1.0/libalpm 16.0.1

| Area | Verified behavior | Recovery consequence |
|---|---|---|
| Database lock | `_alpm_handle_lock()` creates `<canonical DBPath>/db.lck` with `open(O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0000)`, retrying only `EINTR`. It is a sentinel file, not a kernel lock, and contains no PID/owner/time [6][14]. | Presence blocks every frontend; crash/power loss leaves it behind; no reliable age/owner inference. |
| Lock lifetime | `alpm_trans_init()` takes the lock unless `ALPM_TRANS_FLAG_NOLOCK`; `alpm_db_update()` takes it independently for refresh. `alpm_trans_release()`/`alpm_release()` close and `unlink()` without inode identity checks [6][14]. | Lock can be held across prompts, downloads, hooks, and scriptlets. A manually replaced lock can later be unlinked by the original holder. Never remove or replace. |
| Prepare checks | `alpm_trans_prepare()` checks architecture, resolves dependencies, checks conflicts, sorts by dependency, and prepares add/remove lists. Failure occurs before `STATE_COMMITTING` [6][14]. | Prepare failure normally means no package files changed, but downloads/pre-hooks/locks may exist. Must verify host state. |
| Download | `_alpm_sync_load()` downloads into a pacman-owned temporary cache directory using `.part` temp files and `allow_resume = 1`, then checks keyring, integrity/checksums/signatures, and package metadata before returning [7][14]. | Pacman owns its cache/temp/`.part` files; pscku must not treat them as its journal or delete them. A failed download is not proof of zero external side effects. |
| Validation | `check_validity()` verifies package integrity/signature per configured `SigLevel`; corrupted packages can be prompted for deletion. `load_packages()` checks package file metadata against sync DB and rejects mismatches [7][14]. | Validation happens before extraction for sync packages, but does not cover package scriptlets/hooks effects or make commit atomic. |
| Commit order | `alpm_trans_commit()` runs sync load/check, then PreTransaction hooks (a failing `AbortOnFail` pre-hook aborts before package changes), sets `STATE_COMMITTING`, logs `transaction started`, removes conflicted/replaced packages, then upgrades/adds packages [5][14]. | Pre-hook abort protects package files but not prior hook side effects; commit itself is sequential and non-atomic. |
| Per-package commit | `_alpm_upgrade_packages()` loops over `trans->add`; a package failure sets `STATE_INTERRUPTED`/`ALPM_ERR_TRANS_ABORT` and stops later packages, leaving earlier packages installed. `commit_single_pkg()` removes old files, extracts individually, still writes the local DB entry even after extraction errors, logs, and runs post-install scripts [5][14]. | A failed transaction can contain partially extracted packages and already-registered DB entries. "Failed" does not imply "unchanged". |
| Removal | `_alpm_remove_packages()` loops sequentially and stops on interruption/failure without undoing earlier removals. `remove_package_files()` removes files individually and `_alpm_remove_single_package()` removes the DB entry; in 7.1.0 it carries a TODO for checking file-removal errors and returns 0 [5][14]. | Removal failure can leave missing files and DB/filesystem divergence. Exit status is insufficient evidence. |
| Local database writes | `be_local.c` writes `desc`/`files` directly with `fopen(path, "w")` and removes entries with unlinks/rmdir. No temp+`fsync`+rename transaction or redo log appears in these paths [8][14]. | A crash during DB writes can leave torn or missing metadata; `pacman -Dk` is a check, not a repair log. |
| Hooks and scriptlets | Hooks are external commands. `AbortOnFail` applies only to `PreTransaction`; `PostTransaction` hooks do not run if transaction fails; `_alpm_hook_run(POST_TRANSACTION)` return value is ignored. Scriptlet return codes do not abort/roll back the package commit in the inspected add/remove paths [3][5][14]. | Package DB/files may be committed while external side effects failed or were skipped. |
| Signals | `SIGINT`/`SIGHUP` use a soft handler: if `alpm_trans_interrupt()` succeeds (only in `STATE_COMMITTING`/`STATE_INTERRUPTED`), commit stops between packages; otherwise it unlocks and `_Exit(128+signum)`. `SIGTERM`, `SIGKILL`, segfault, and power loss do not run normal cleanup [5][14]. | Interrupted commit can return 0 and skip post-hooks; abrupt death can leave stale `db.lck` and partial state. |
| `-Syu` phases | Refresh calls `alpm_db_update()` (locks/updates/unlocks), then the upgrade transaction initializes/locks separately [6][7][14]. | Another process can interleave; a failed upgrade after refresh leaves a partial-upgrade hazard [13]. |
| Read-only checks | `pacman -Q*`, `-T`, `-Dk`, `-Qk`/`-Qkk`, `-Qo` read state but do not lock against writers and can observe a concurrent mid-transaction state [1][9][15]. `-Qk` has false positives, especially under `/etc` [9]. | Reconciliation is point-in-time evidence, not a snapshot or proof of completion. |
| Pacman log | The log records human-oriented transaction lines and per-package entries; it has no transaction ID, logs package lines before post-install scriptlets, and logs `transaction completed` before post-transaction hooks [5][14]. | Log is diagnostic/correlation evidence only; not a journal or idempotency ledger. |

### 3.2 What pacman/libalpm does not guarantee

- No atomic multi-package or per-package commit; no rollback/undo operation.
- No crash-consistent local database transaction or `fsync` ordering contract across extracted files, DB files, and logs.
- No resume/replay checkpoints; no idempotency keys or transaction IDs.
- No durable ownership/lease record in `db.lck`; no automatic stale-lock recovery.
- No guarantee that exit 0 means every package/file/hook/scriptlet succeeded or completed.
- No protection against direct `pacman` activity outside pscku's journal.
- No guarantee that a pre-hook's external side effects are absent when the hook aborts.

### 3.3 What pscku must own

1. **Durable intent** for every pscku-initiated operation, including attempt identity, plan digest, expected pre/post package state, artifact digests, approvals, elevation mode, and intended mutation class.
2. **Durable progress/evidence** around external boundaries: pre-launch pin/lease, launch intent, launch/exit observation (best effort), read-only verification results, classification, and explicit resolution.
3. **Staged, verified, content-addressed artifacts** that are never exposed partially and never handed to a privileged consumer based on an unprivileged path check alone [15].
4. **Private workspace lifecycle** for builds and downloads, including bounded cleanup that never deletes evidence for an unresolved attempt.
5. **Reconciliation and fail-closed policy** when pscku state and host observations disagree.
6. **Read-only doctor diagnostics and narrowly scoped idempotent repair** of pscku-owned state, locks, temp files, and cache artifacts.
7. **Honest user/administrator guidance** for operator actions pscku must not take (stale lock removal, broken-system recovery, downgrade/snapshot decisions).

## 4. Failure classes across pscku stages

The classes below cover both failure before host mutation (safe cleanup/replan) and failure after an external side effect (reconciliation required). "pscku record" is what must exist so a subsequent invocation can classify the state without guessing.

| Stage | Failure/crash points | Possible durable state | pscku-owned record / recovery requirement |
|---|---|---|---|
| **Download** | DNS/TLS/HTTP error; short/long body; connection reset; disk full during temp write; process crash mid-write; duplicate concurrent fetch; source revision changed. Pacman's own download can also fail/leave `.part` or temp directories. | Unverified temp bytes; no published blob/entry. Pacman-owned cache temp/`.part` files may exist. | Record artifact intent and reservation; write only to unique same-filesystem temp with `O_CREAT|O_EXCL|O_NOFOLLOW`; enforce size cap while streaming; delete/unreference temp on failure; never use partial bytes. Idempotent retry allowed only for verified immutable transport/byte fetch with bounded backoff; pacman temp/cache is not pscku's to clean [7][9][15]. |
| **Verification** | Digest/size mismatch; missing/invalid/expired signature key; manifest schema/revision rollback; signature valid but manifest semantic invalid; verification succeeded then file changed before privileged use (TOCTOU). | Corrupt/untrusted bytes exist in temp or cache; no verified artifact should have been published. | Verify before publishing; quarantine corrupt bytes with reason; never overwrite a known-good digest; re-verify at use. Cross-privilege handoff must verify actual bytes in root-owned staging/helper, not only by path; failure produces `NO_CHANGE_VERIFIED` for package state, with failed artifact evidence [15]. |
| **Build** | `makepkg` failure/exit codes (`4, 6, 8, 9, 10, 12, 13, 14, 15`, etc.); sandbox setup failure; timeout/kill; builder dies leaving children; partial/truncated/wrong-owner outputs; symlink/path escape; host/network leakage attempt; missing dependency; PKGBUILD changed after approval. | Partial workspace/build directory/logs/output dir; possibly partial package files; no host package mutation if build was isolated without `--install`/`--syncdeps`. | Record build attempt, approved commit/file hashes, sandbox/backend report, argv/env summary (no secrets), log ref. Build output is untrusted until validated as regular files, expected names/count, contained paths, size/digest. Never treat a build as installation approval; killed build leaves workspace for inspection/quarantine, not auto-install. A retry is a new build attempt (not idempotent) [16][17]. |
| **Privilege handoff** | Validation rejection; authentication canceled/denied; helper missing/protocol mismatch; `sudo`/`doas`/`pkexec` fails before helper execution; helper execs pacman then pscku parent dies; helper dies after spawning pacman; audit write fails; caller/helper disagreement about command. | No package mutation (pre-exec failures), or pacman child/helper may still be running or may have mutated host after parent death. Parent's advisory lock is released by kernel; pacman lock may remain. | Before handoff: durable intent/permission decision and pin. Treat "helper invoked" as the irreversible spawn boundary; record launch intent before invoking elevation. Do not infer failure from parent-side error/EOF/signal; reconcile host and lock state. Correlate via validated opaque attempt ID in helper audit where available, but do not depend on reading root-only logs; host state is authoritative [15]. |
| **Package transaction** | Lock busy; prepare/dependency/conflict/arch failure; download/validation failure; pre-hook `AbortOnFail`; removal/add loop stops mid-commit; extraction error but DB entry written; local DB write failure; scriptlet failure; post-hook failure; `SIGINT`/`SIGHUP` during commit; `SIGKILL`/SIGTERM/power loss; `-Syu` refresh succeeds but upgrade fails. | Varies from unchanged to partially extracted packages, mixed installed versions, removed files, torn/partial DB metadata, skipped/failed scriptlets/hooks, refreshed sync DBs with old installed packages, stale `db.lck`. | Always reconcile read-only; classify `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` when evidence is mixed/insufficient. Never auto-rollback/retry. For failed `-Syu` after refresh, require completing the full upgrade before unrelated operations [13]; for interrupted upgrade, administrator-led recovery follows Arch guidance to replay exact upgraded packages so hooks/scriptlets run [9]. |
| **State update** | Journal event/checkpoint write fails (`EIO`/`ENOSPC`/`EDQUOT`); crash between event and checkpoint; crash between host commit and result record; corrupt/truncated record; concurrent writer; permission/ownership change; duplicate operation submission. | Last durable event/checkpoint may lag actual host state; old state may reference missing artifact or vice versa; corrupt record fails parsing. | Event-first then checkpoint ordering; atomic replacement; strict parse bounds; fail closed on corruption. A state update failure after host success is a pscku diagnostic, not package failure; next run reconciles from host. Do not rerun pacman to make bookkeeping succeed. Duplicate op ID returns existing status; no second child. |
| **Cleanup** | Crash mid-delete/quarantine; GC races with active child; orphan temp/workspace/blob; stale pin/lease; deleting unresolved evidence; cleanup during lock contention; old download/temp directories. | Unreferenced temp/blob/workspace; retained pin (safe space leak); missing cache entry; potentially lost evidence if cleanup was wrong. | Cleanup is idempotent and only for provably unreferenced pscku-owned items under exclusive/appropriate locks. Never delete `db.lck`, pacman cache files, unresolved attempt evidence, or active locks. Pins/leases protect artifacts across child lifetime; stale pins can be released only after reconciliation/grace and not while an unresolved op references them [15]. |

## 5. Intent/journal format

### 5.1 Layout and authority

Use a private, user-owned durable state root (for example `$XDG_STATE_HOME/pscku/v1/`), directories `0700` and files `0600`, with lock files opened `O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC`. This refines the minimum record in [`transactions.md`](transactions.md) §4.3 and aligns with [`cache-offline.md`](cache-offline.md) durability rules.

```text
ops/<operation-id>/
  intent.json                 # immutable durable write-ahead intent (written once)
  events/<seq-zero-padded>.json   # immutable numbered transition/observation records
  checkpoint.json             # atomically replaced derived summary; rebuildable from events
```

Rules:

- `operation-id` is generated by pscku as a random opaque ID (safe filename, e.g. 128-bit random hex/UUID); it is never derived from untrusted package names. Retry uses a new `operation-id` with `retry_of`.
- `intent.json` is written via temp+`fsync`+`rename`+directory `fsync` and never rewritten. If an attempt needs new intent, it is a new operation.
- Events are numbered by a strictly contiguous sequence starting at 1. Each event is a new file created exclusively in `events/` via temp+`fsync`+`rename`+directory `fsync`; events are never edited or overwritten. `seq` in the body must match the filename.
- `checkpoint.json` contains `last_seq`, current phase, terminal classification, and unresolved flags. It is replaced atomically after the corresponding event is durable. It is a **cache/index**, not the sole authority: recovery scans events, verifies contiguity, and rebuilds or reports a stale checkpoint.
- A crash between event and checkpoint leaves a durable newer event; recovery replays it. A gap/duplicate/malformed/oversized event, unknown schema version, or unknown required field fails closed; preserve/quarantine the operation and require explicit review.
- No secrets (passwords, sudo/doas credentials, authentication tokens, raw environment, askpass output, URL userinfo) are stored. Untrusted strings are bounded and encoded as data; package names/paths are stored as validated values or digests, never used as unchecked path components.
- Readers must not need to hold a lock: atomic file replacement/immutable events give whole-record visibility. Writers use the short state lock and compare-and-set on `operation-id`/`seq`.
- Filesystem must be local and support atomic same-fs `rename`, regular-file `fsync`, directory `fsync`, and `flock`. Refuse writable state on NFS/SMB or unsupported filesystems.

### 5.2 `intent.json` required content

Exact naming/schema is an implementation decision, but the semantic content is required:

| Group | Fields |
|---|---|
| Envelope | `schema` (fixed, versioned string, no downgrade), `operation_id`, `created_at` (UTC), `retry_of` (optional), `parent_operation_id` (optional for multi-step workflows) |
| Classification | `kind` (`install`, `remove`, `full_upgrade`, `build`, `download`, `verify`, etc.), `mutation` (`none`, `pscku_state`, `package_system`), `approval_ref`, `plan_digest` |
| Intent | `targets` (validated package names/constraints or artifact descriptors), `expected_before` / `expected_after` installed versions where known, `catalog_generation`/source revision, `manual_intervention_flags`, `warnings` |
| Artifacts | Content digests (SHA-256), exact sizes, verified source/provenance, cache paths only as derived safe internal references; re-verify before use |
| Handoff | Elevation mode, helper/action/protocol version and non-secret argv policy; optional opaque `attempt_id` for helper audit correlation; never passwords/env secrets |
| Expectations | What host evidence would count as success/no-change/partial/unknown; observable postconditions; unobservable effects flagged (hooks, scriptlets, reboot) |

### 5.3 Event kinds

At minimum: `STAGED`, `AUTHORIZED`, `SUBMITTING` (launch intent), `RUNNING_STARTED`/`LAUNCHED` (best effort child observation), `CHILD_EXITED`/`CHILD_SIGNALED`/`CHILD_LOST`, `VERIFICATION_STARTED`, `VERIFICATION_EVIDENCE`, `CLASSIFIED`, `CLEANUP_STARTED`, `CLEANUP_DONE`, `RESOLUTION_RECORDED`. Every event carries `schema`, `operation_id`, `seq`, `at` (UTC), `kind`, and typed payload; evidence events reference read-only query commands/results or bounded digests, not giant raw outputs.

**Never write an event that claims a host result pscku did not observe.** `CHILD_EXITED` records only the observed wait status; `VERIFICATION_EVIDENCE` records query facts; `CLASSIFIED` records the policy classification derived from those facts.

## 6. Staging and atomic commit/fsync ordering

### 6.1 The durable-write primitive

For every pscku-owned durable file (artifact metadata, intent, event, checkpoint):

1. Create a unique temp file in the **same directory/filesystem** as the destination with `O_CREAT|O_EXCL|O_NOFOLLOW` and restrictive mode; verify regular file, owner, and parent directory ownership/permissions.
2. Write fully, checking every write/close error; for downloads, stream-hash and enforce maximum size while writing.
3. If applicable, verify size/digest/signature before publishing.
4. `fsync(temp_fd)` and check the result. `fsync` flushes file data and metadata but does not guarantee the directory entry is durable [10].
5. For create-once files (`intent.json`, numbered event), `rename` temp to the final non-existing name (or use no-replace semantics where supported) and `fsync` the containing directory. For replaceable files, `rename` atomically replaces the destination on the same filesystem; `EXDEV` means wrong staging location [11]. Then `fsync` the containing directory [10].
6. If any step fails (`EIO`, `ENOSPC`, `EDQUOT`, `EXDEV`, unsupported directory sync), remove the temp where safe and fail the transition. Never report a state as durable, accepted, or commit-ready.
7. If a directory was newly created, `fsync` each directory whose entry changed (the new directory and its parent) before relying on the pathname.

`rename(2)` atomic replacement prevents readers from seeing a torn name, but does not itself make prior file bytes durable; file `fsync` must precede rename. Crash-consistency research shows filesystem assumptions vary and failed sync paths must fail closed [15].

### 6.2 Commit ordering by stage

1. **Download:** stream to temp → verify size/digest/signature → `fsync` temp → rename to immutable content-addressed blob path → `fsync` blob directory → write/commit entry metadata atomically → `fsync` metadata directory → update durable state last. A crash before the entry/state commit leaves only unreferenced temp/orphan blobs, never a resolvable bad artifact [15].
2. **Verification/quarantine:** if verification fails, do not publish; move bytes to quarantine (or unlink temp) under the cache/quarantine lock, write a reason record atomically, and record failure event. Never overwrite known-good content; re-verify existing digest before reuse.
3. **Build:** fresh private workspace and output directory per attempt; capture bounded logs; record build launch event only after workspace/approval checks; after builder exits, inspect outputs as untrusted regular files (no symlinks/escapes/unexpected names), compute digests, copy/stage into blob cache with temp→verify→`fsync`→rename→dir `fsync`; record artifact evidence durable. Do not use builder exit 0 as artifact trust.
4. **Journal:** stage/verify/build intent state → write `intent.json` durable → write `SUBMITTING` event durable → checkpoint → **only then** invoke helper/pacman. After child outcome, write observation event durable → run read-only reconciliation → write evidence/classification event durable → checkpoint. If checkpoint write fails after event, next recovery replays the event; host truth remains authoritative.
5. **Cross-system order (no 2PC):** durable pscku artifacts and intent → external mutation → read-only observation → durable pscku result. A crash between mutation and result yields valid host state with old pscku state, recoverable by reconciliation; never claim pscku and pacman committed atomically [15].

### 6.3 Crash windows for staging/commit

| Crash window | Durable result | Required recovery |
|---|---|---|
| Before temp `fsync` | Partial/unverified temp; destination absent/old | Delete/ignore temp; never use partial bytes; retry is idempotent fetch/build attempt as appropriate. |
| After file `fsync`, before rename | Durable temp only; destination absent/old | Delete temp or treat orphan as unreferenced; no visible new artifact/event. |
| After rename, before directory `fsync` | Name may or may not survive power loss | On restart, validate destination presence/parse/hash; never assume success; orphan blob is safe to GC; for intents/events, missing durable record means operation did not pass boundary. |
| After event rename+dir sync, before checkpoint | Event durable; checkpoint stale | Replay contiguous events and rebuild checkpoint (idempotent). |
| After intent durable, before spawn | Intent exists; host unchanged or unknowable until check | Reconcile read-only; do not assume spawn failed solely because no `RUNNING` event exists. |
| After spawn, before `RUNNING` event | Child may be running/have mutated host | Reconcile lock/host; `UNKNOWN_NEEDS_REVIEW` until resolved; never auto-respawn. |
| After host commit, before result event | Host committed/partial; pscku old intent/phase | Verify host postconditions; record evidence/classification without rerunning pacman. |
| During cleanup after classification | Evidence/classification durable; some temp remaining | Idempotent cleanup of only unreferenced pscku items; preserve evidence and unresolved artifacts. |

## 7. Crash-point state machine

The pscku-level states are the same as [`transactions.md`](transactions.md) §4.1; this section adds crash-point semantics and recovery transitions. These are **not** libalpm states.

| State | Durable meaning | Allowed next states |
|---|---|---|
| `PLANNED` | Read-only plan/preview; no mutation authorized | `STAGED`, `CANCELLED` |
| `STAGED` | Required artifacts verified/pinned; no package mutation | `AUTHORIZED`, `CANCELLED` |
| `AUTHORIZED` | User explicitly authorized this plan digest | `SUBMITTING`, `CANCELLED` |
| `SUBMITTING` | Durable write-ahead intent; helper/pacman may be about to start, be starting, or have started | `RUNNING`, `VERIFYING`, `UNKNOWN_NEEDS_REVIEW`, `NO_CHANGE_VERIFIED` |
| `RUNNING` | pscku observed launch and has not yet reaped child; package changes possible | `VERIFYING`, `UNKNOWN_NEEDS_REVIEW` |
| `VERIFYING` | Child exited/signaled/lost, or pscku is reconciling after restart; read-only host checks | `SUCCEEDED_VERIFIED`, `NO_CHANGE_VERIFIED`, `PARTIAL`, `UNKNOWN_NEEDS_REVIEW` |
| `SUCCEEDED_VERIFIED` | Observable package postconditions match intent; flags carry unverified manual/external effects | terminal for attempt; retry creates new ID |
| `NO_CHANGE_VERIFIED` | Read-only evidence shows no package-system change attributable to this attempt | terminal for attempt |
| `PARTIAL` | Some expected package effects occurred and some did not, or failure path left mixed state | terminal until explicitly resolved/forward-repaired; resolution records evidence |
| `UNKNOWN_NEEDS_REVIEW` | Evidence insufficient/contradictory, lock present, child fate unknown, journal damaged, query failed | explicit reconciliation → `SUCCEEDED_VERIFIED`/`NO_CHANGE_VERIFIED`/`PARTIAL`; otherwise blocks new package mutations |
| `CANCELLED` | Abandoned/declined before `SUBMITTING` | terminal; no package change |

Rules:

- **Write-ahead invariant:** `intent.json` + `SUBMITTING` event durable before any helper/pacman launch. If durability cannot be established, do not launch.
- **One-way attempt:** terminal states do not reopen to `SUBMITTING`; retries use a new `operation-id` and fresh plan. A prior unresolved attempt remains preserved and referenced by `retry_of`/recovery record.
- **No success from exit status:** `exit 0` only advances to `VERIFYING`; `SUCCEEDED_VERIFIED` requires observed postconditions. This covers the source-verified case where an interrupted commit returns 0 and skips post-hooks [5].
- **Interruption is a condition, not success:** SIGINT/SIGHUP/SIGTERM/cancel sets `interrupted` and forces `VERIFYING`; outcome depends on host evidence (`PARTIAL`, `NO_CHANGE_VERIFIED`, or `UNKNOWN_NEEDS_REVIEW`).
- **Unknown blocks mutation:** `UNKNOWN_NEEDS_REVIEW` cannot be auto-cleared, overwritten, or deleted; only explicit resolution with recorded evidence moves it to a terminal classification.
- **Read-only reconciliation may run without mutation authorization** (queries, lock lstat, doctor diagnostics) but must not acquire package mutation locks or spawn pacman mutations.

**Crash-point classification (proposed):**

| Durable state at recovery | Required checks | Classification outcome |
|---|---|---|
| No intent / only `PLANNED`–`AUTHORIZED` | Confirm no child could have launched; clean temp/staging | `CANCELLED`/`NO_CHANGE_VERIFIED` without package queries if invariant guarantees no spawn; new plan needed to proceed. |
| `SUBMITTING` or `RUNNING`, no `VERIFYING` after restart | lstat configured `db.lck`; read-only package queries; compare to expected before/after; inspect lock/process evidence if available | If lock present or queries fail/contradict or child fate unknown → `UNKNOWN_NEEDS_REVIEW`; if no lock and state equals before and no change evidence → `NO_CHANGE_VERIFIED`; if expected post matches → `SUCCEEDED_VERIFIED` (consider hooks/scriptlets flag); if mixed → `PARTIAL`. |
| `VERIFYING` | Complete read-only evidence collection; never assume previous partial evidence is final | Same classification rules; record evidence event and classification event before checkpoint. |
| Corrupt/gapped journal, unknown schema, unreadable state | Do not reset; preserve/quarantine; run doctor read-only | `UNKNOWN_NEEDS_REVIEW`/hard failure; no package mutation. |
| Direct pacman/pacman-frontend mutation outside pscku | No pscku intent exists; observe host only | Cannot classify pscku attempt; doctor reports host/lock state; absence of journal is not proof no mutation occurred. |

## 8. Idempotent resume and retry rules

| Work item | Idempotent? | Rule |
|---|---|---|
| Read-only queries, plan recomputation, host reconciliation | Yes (as observations) | Repeatable; always re-read current host state, never reuse stale query result as proof. |
| Journal event append for same op/seq/kind | Yes if identical | Compare-and-set by `seq`; duplicate identical event write is harmless; conflicting content/sequence fails closed. |
| Checkpoint rebuild from events | Yes | Derived from immutable events; do not rewrite history. |
| Download/artifact staging | Yes by digest/size/signature | Temp→verify→fsync→rename; if digest already exists, verify bytes and keep/discard duplicate; corrupt existing blob quarantined under lock. Bounded transport retry only. |
| Build attempt | **No** (new attempt) | Rerun in fresh workspace with new attempt ID; never auto-install or treat old partial outputs as valid. |
| Pscku state result write after host commit | Yes | Recompute from host evidence; merge idempotently; preserve prior evidence. |
| Cleanup of unreferenced temp/workspace/orphan blob | Yes | Under proper locks; never delete referenced/unresolved evidence; repeat-safe. |
| Helper/pacman mutation submission | **No** | Duplicate `operation-id` returns existing status/busy; never spawn a second child. Re-submission after failure is a new operation ID with fresh plan/confirmation. |
| `pacman --needed` install | Partially | Skips up-to-date targets but is not a retry guarantee; other packages, dependencies, hooks/scriptlets may still run [1]. |
| Upgrade/remove/full-upgrade/local `-U` | **No** | Do not blindly replay after uncertain outcome; reconcile and re-plan. |
| Hooks/scriptlets/post-hooks | **No** | Arbitrary external side effects; repeated execution can duplicate changes; failures do not roll back package state [3][5]. |
| Stale pin/lease release | Conditional | Only after verifying no unresolved op references artifact and no active child needs it; a crash leaving a pin is safe retention, not loss [15]. |

**Resume policy:** automatic recovery on next invocation is limited to idempotent pscku bookkeeping, artifact verification/quarantine, cleanup of provably unreferenced items, and read-only reconciliation. It never automatically resumes a package transaction or rebuilds/reinstalls packages. A user-requested retry creates a new operation ID with `retry_of`, fresh read-only reconciliation/plan, and explicit confirmation if mutation is required.

## 9. Stale lock handling and concurrency

### 9.1 Pacman `db.lck`

- pscku resolves the effective `DBPath` via the same configuration semantics (`pacman-conf` and matching config/root flags), derives `<canonical DBPath>/db.lck`, and never hardcodes `/var/lib/pacman/db.lck` [1][2][6].
- pscku never creates, opens for write, `flock`s, chmods, renames, or unlinks `db.lck`. It performs at most a read-only no-follow `lstat` preflight and reports the resolved path.
- Lock age, mtime, PID guesses, absence of a visible process, or successful `flock` on the file are not proof of staleness/absence. libalpm's sentinel has no owner metadata and is not an fd lock [6][14].
- On lock errors (`unable to lock database`, `File exists`, permission/read-only filesystem variants), fail closed with raw stderr, path, "another package manager may be active; pscku did not modify or remove the lock," and operator guidance. Never auto-retry, never use `-Sy` to work around, never touch pacman cache/lock.
- A stale lock can remain after `SIGTERM`/`SIGKILL`/crash/power loss because `SIGINT`/`SIGHUP` are the only soft-handled signals and normal unlink does not run on abrupt death [14].

**Operator procedure (documentation/UI only, never an automatic pscku action):** After stopping package-manager automation, an administrator verifies with read-only checks (`ls -l`/stat, `fuser -v`, `pgrep`/process and open-fd inspection as permitted) that no package manager, hook, scriptlet, or libalpm frontend is active for that DBPath. Only then may the administrator manually remove the stale lock. Removing a lock does not repair an interrupted transaction; after recovery, follow ArchWiki/pacman guidance for the interrupted operation (for example complete a failed full upgrade) and run read-only checks [9][13]. Never use `fuser -k` or kill a package manager to free the lock.

### 9.2 pscku-owned locks, pins, and stale state

- pscku uses advisory `flock(2)` only on pscku-owned lock files in private state/cache directories; kernel releases these on process death. Persistent empty lock files are harmless and must not be unlinked while another process may use them.
- Never hold pscku state/cache locks across interactive prompts, network waits, builds, or the elevated child. Hold the per-DBPath transaction gate as the outer mutation gate; take short state/cache locks only in pre-launch pin/intent and post-run reconciliation sections [15].
- Pins/leases protect staged artifacts while a child may still use them even if pscku parent dies; the child does not inherit pscku lock descriptors (`O_CLOEXEC`). A stale pin is retained safely and can be released by explicit cleanup/reconciliation when no unresolved operation references it.
- A free pscku lock does **not** prove the pacman child is gone; verify the pacman lock/host state first. A busy pscku lock returns `pscku_busy` fail-fast, no child spawn, no journal overwrite, no lock deletion.
- Locks on unsupported/network filesystems fail closed rather than falling back to no synchronization [15].

## 10. Reconciliation with the pacman local database

### 10.1 Read-only evidence sources

Use only read-only diagnostics; pin `LC_ALL=C` and `--color never` for stable parsing; do not elevate automatically. All are point-in-time and may observe concurrent writers [1][9][15]:

- Resolve paths: `pacman-conf DBPath CacheDir RootDir` (and same config/root flags used for the operation).
- Installed state: `pacman -Q` or `pacman -Q -- <names>`; `-Qi` for detail; `-Qe`/`-Qd` for install reason; `-Qm` for foreign packages. Compare exact observed name/version strings against intent; do not reimplement Arch version ordering in Go—use `vercmp`/pacman only if ordering is required [15].
- File consistency: `pacman -Qk <pkg>` and `-Qkk <pkg>` (deeper); remember false positives, especially under `/etc`. `pacman -Qo <file>` for ownership conflicts.
- Local DB consistency: `pacman -Dk` (and `-Dkk` checks sync DBs). These check but do not repair; a failure is a strong signal for `PARTIAL`/`UNKNOWN` and administrator recovery [1][9].
- Lock observation: no-follow `lstat` on resolved `db.lck`; if present, do not mutate. Presence is never sufficient alone to classify package state.
- Pacman log and captured stdout/stderr: diagnostic/correlation only; no transaction IDs, package lines may precede scriptlets, `transaction completed` logs before post-hooks, and failed/interrupted transactions may still log package lines [5][14].

### 10.2 Classification algorithm (proposed)

After an attempt in `SUBMITTING`/`RUNNING`/`VERIFYING`, or when doctor inspects an unresolved attempt:

1. If `db.lck` exists (no-follow check), or the child may still be running, or read-only package queries fail/are permission-denied/inconsistent → `UNKNOWN_NEEDS_REVIEW` (report lock/path/process guidance; no mutation).
2. Collect observed installed versions/reasons for all targeted and affected packages, plus any expected removals/replacements/refreshed sync DB observations. Mark timing; do not treat transient inconsistency as success.
3. Compare against intent's expected before/after:
   - **Matches expected after** for all target postconditions and no contradictory installed/removed state → `SUCCEEDED_VERIFIED`; attach flags for unverifiable hooks/scriptlets/manual `.pacnew`/service/reboot effects.
   - **Matches expected before** (and no removed/changed target) with no evidence mutation occurred (e.g., prepare/lock/pre-hook abort failure) → `NO_CHANGE_VERIFIED`; record cause/raw error.
   - **Mixed** (some after, some before; missing files; partial extraction; DB/filesystem contradiction; refresh done but upgrade not) → `PARTIAL`; list observed/missing targets and propose forward repair plan only.
   - **Contradictory or insufficient** (journal corrupt, query errors, unexpected versions, lock present, unknown child fate) → `UNKNOWN_NEEDS_REVIEW`.
4. Persist evidence (bounded facts/command exit codes/digests, no secrets) and classification as immutable events; update checkpoint; release pscku locks. Do not delete unresolved operation records or evidence.

**External effects:** Package DB/version match cannot prove hooks/scriptlets succeeded or were skipped, services restarted, bootloader/initramfs updated, or `.pacnew` handled. Record these as explicit `manual_verification_required`/`external_effect_unknown` flags; never claim full success from package state alone.

### 10.3 Direct pacman outside pscku

If a user runs `pacman` directly, pscku has no intent record and cannot know which pscku plan it corresponds to. Doctor/reconciliation may read host state and report observed versions/lock/consistency, but must not invent an operation record or assume absence of a journal means no transaction occurred.

## 11. Doctor and repair behavior

### 11.1 `doctor` (read-only diagnostics; unprivileged)

Default doctor must perform no writes to state/cache/pacman paths, no network, no elevation, no package mutations, no lock creation/removal, and no spawning of mutating pacman. Proposed checks:

1. **Configuration/paths:** resolve effective DBPath/CacheDir/RootDir and lock path; report pacman/pacman-conf version and whether `pacman-conf` is available; report non-default/custom paths.
2. **State filesystem/permissions:** verify state/cache roots are local, owned, `0700`/`0600`, no group/world writable, no symlink/escape; verify required operations (`rename`, file/dir `fsync`, `flock`) are expected to work; report unsupported setup as blocking mutations.
3. **Journal/state integrity:** parse every operation intent/event/checkpoint with strict schema/bounds; verify contiguous `seq`, matching `operation_id`/`seq`, checkpoint ≤ last event, no orphan/gap/duplicate/truncated/oversized records; list unresolved/terminal operations and whether checkpoint needs rebuild. Do not mutate/flush/delete during diagnosis; quarantine/rebuild only under explicit repair.
4. **Lock status:** no-follow `lstat` of resolved `db.lck` and pscku state/gate locks (report presence, type, mode, path, whether pscku sees a holder); never report lock age as staleness proof; provide administrator process/open-fd guidance if lock present.
5. **Host reconciliation:** for unresolved attempts, run read-only package queries/`-Dk`/selected `-Qk` checks and report observed vs expected state, without classifying as success unless evidence supports it; mark point-in-time/advisory and query failures.
6. **Artifacts/cache:** verify referenced blobs exist and match digest/size; detect missing blobs, corrupt entries, quarantined items, orphan temp/workspaces, stale pins/leases; report cache/quarantine/workspace usage; never trigger network or auto-redownload.
7. **Build/handoff evidence:** report build attempt logs/artifacts, approval refs, helper/audit correlation if readable, and any unverified/manual flags; do not inspect or mutate root-only files without permission.
8. **Output/exit status:** structured report with severity, exact paths/evidence, safe next steps, and a nonzero exit for blocking/unresolved conditions; human text must not instruct "just delete" locks or bypass flags. No secrets in output.

### 11.2 `repair` (explicit, user/administrator-invoked, narrowly scoped)

Repair may only make **idempotent pscku-owned changes** under the appropriate locks and only after re-validating state:

Allowed:

- Rebuild a missing/stale `checkpoint.json` from a valid contiguous event log (atomic temp+fsync+rename+dir fsync), preserving all events.
- Quarantine/preserve corrupt journal/state files with a reason record; do not reset history automatically. Explicit reset requires acknowledgment that evidence/history is lost and must not create a package mutation.
- Remove provably unreferenced pscku temp files, abandoned workspaces, or orphan blobs after grace/GC rules (cache design); never remove blobs referenced by an unresolved operation or active pin/lease.
- Release stale pscku pins/leases after confirming no unresolved operation/active child references them; leave safe extra pins otherwise [15].
- Record an explicit resolution/acknowledgment for `UNKNOWN_NEEDS_REVIEW` after doctor evidence and operator confirmation (e.g., "no change verified", "partial accepted", "administrator will repair"); store actor/time/evidence; do not rewrite/purge prior events.
- Re-run read-only reconciliation and update classification only from observed facts.

Forbidden:

- Deleting/modifying `<DBPath>/db.lck`, pacman cache/database/log files, or any host package file.
- Automatically retrying or launching pacman mutations, `-Sy`, downgrades, `-U --dbonly`, `--overwrite`, `--nodeps`, `--noscriptlet`, sandbox disabling, or signature weakening.
- Auto-removing unresolved evidence or clearing `UNKNOWN_NEEDS_REVIEW` without explicit recorded resolution.
- Elevating automatically; repair of pscku-owned user state runs unprivileged. Package-system repair requires a separate, explicitly confirmed normal operation and the privilege helper boundary [15].
- Rewriting prior evidence to appear successful.

### 11.3 Forward repair and administrator escalation

After `PARTIAL` or administrator-confirmed `UNKNOWN_NEEDS_REVIEW`, pscku may **propose** a new plan based on current host state: reinstall exact affected packages, complete the full upgrade, fix a failing hook/dependency, or re-plan missing targets. The user must confirm; it runs as a new operation ID through normal backend/helper policy. Do not use bypass flags to hide errors.

For damaged local DB/filesystem or unbootable systems, direct the administrator to ArchWiki/pacman recovery guidance (read-only checks first; interrupted-upgrade recovery by replaying the exact upgraded package list in a proper recovery environment so hooks/scriptlets run [9]; local DB reconstruction guidance [9]; `pacman -Qk`/`-Dk` diagnostics). pscku must not automate the dangerous `--dbonly --noscriptlet --overwrite "*" --nodeps`-style database reconstruction procedure from the ArchWiki Restore local database page; it is an administrator last resort [9].

## 12. Limits of rollback

1. **No undo/redo log:** pacman removes old files and extracts new files in place, writes local DB metadata directly, and does not keep prior package bytes/metadata sufficient to reverse arbitrary filesystem changes [5][8][14].
2. **No file backup snapshot:** `.pacnew`/`.pacsave` are selective config-file mechanisms, not transaction snapshots [1].
3. **External side effects are not package state:** hooks/scriptlets can change services, users, initramfs, bootloader, databases, or arbitrary files; restoring package files does not reverse them [3][5].
4. **Sequential non-atomic commit:** earlier packages/removals can complete before a later package fails; current package files/DB may be partially applied; exit status/messages do not define a clean boundary [5][14].
5. **Local DB and filesystem can diverge:** crash during DB writes can leave torn/missing metadata; a snapshot restore of `/usr` without `/var/lib/pacman`, `/boot`, and other mounts can mismatch DB and files [8][9].
6. **Downgrades are risky and not guaranteed available:** cache/Archive availability is not guaranteed, downgrading one package may require dependencies, soname changes, or rebuilds, and partial upgrades are unsupported; ArchWiki treats downgrading as a last resort [1][12][13].
7. **Journal is evidence/coordination only:** it cannot make external changes reversible or atomically commit with pacman's DB; snapshot/VM-level restore is administrator infrastructure outside pscku's automatic model.
8. **What is possible instead:** halt mutation, preserve evidence, classify honestly, forward-repair with a new confirmed plan, or let the user/administrator deliberately downgrade/restore from cache/Archive/snapshot as a separate risky operation with its own review. pscku must never present that as automatic rollback.

## 13. Recovery invariants (testable)

- **R1 (write-ahead):** no package-mutating helper/pacman launch occurs unless `intent.json` and the `SUBMITTING` event are durable (including directory `fsync`). Failed sync/rename means no launch.
- **R2 (atomic pscku writes):** every pscku-owned state/artifact/metadata file transitions old→new atomically on the same filesystem; no reader sees partial JSON/bytes; temp files are never treated as valid.
- **R3 (event log integrity):** operation events are immutable, contiguous in `seq`, match `operation_id`, and strictly parsed with bounded sizes/unknown-field rejection. Gaps/duplicates/corruption fail closed and are preserved, not reset.
- **R4 (host authority):** pscku classification is derived from observed host state and recorded evidence, never exit status or human messages alone; `SUCCEEDED_VERIFIED` requires observed postconditions.
- **R5 (no unsafe automation):** pscku never automatically retries/rolls back/downgrades/finishes package mutations, never deletes `db.lck`, never bypasses signature/sandbox/dependency checks, and never silently clears `UNKNOWN_NEEDS_REVIEW`/`PARTIAL`.
- **R6 (unknown blocks):** any unresolved/uncertain attempt blocks new pscku package mutations until explicitly reconciled; read-only/doctor commands remain available.
- **R7 (idempotency):** repeating event append, checkpoint rebuild, verification, cleanup of unreferenced items, or reconciliation is safe; duplicate operation submission never spawns a second child; retry creates a new operation ID.
- **R8 (artifact trust):** only verified, content-addressed, durably committed artifacts are resolvable/usable; corrupt bytes are quarantined; artifacts are re-verified at use, and root-side handoff verifies the actual bytes rather than trusting an unprivileged path check.
- **R9 (locks):** pscku uses advisory `flock` only for its own state/cache/transaction gate; descriptors are `O_CLOEXEC` and never inherited by children; persistent lock files are never unlinked while active; pacman's sentinel is only observed read-only.
- **R10 (ordering across systems):** artifacts and intent are durable before mutation; host observation precedes durable result; pscku state is never reported durable if its write/sync failed.
- **R11 (evidence preservation):** cleanup and repair never delete unresolved operation records, evidence, quarantine reason records, or locks; corrupt records are quarantined/preserved.
- **R12 (safety of diagnostics):** doctor is read-only, unprivileged by default, network-free, and mutation-free; repair is explicit, locked, idempotent, and limited to pscku-owned state/artifacts.
- **R13 (privacy/containment):** no secrets in journal/logs/errors; private permissions/ownership verified; untrusted names never become unchecked path components; symlink/temp races rejected.
- **R14 (durability precondition):** if the state/cache filesystem cannot support required atomic rename, `fsync` (file+dir), ownership checks, and `flock`, pscku refuses mutations rather than silently weakening recovery.

## 14. Fault-injection and fixture test scenarios (proposal; only the narrowed v0.2 subset is implemented)

All scenarios run with temporary directories, fake `Runner`/`pacman`/`pacman-conf`/helper, injected filesystem/syscall fault seams, fake clock, and deterministic pipes/barriers. Default unit tests must not invoke real package transactions, require root, touch `/var/lib/pacman/db.lck`, contact mirrors/AUR, or sleep; use `go test -race -count=1 -shuffle=on`. Integration tests against real pacman are opt-in only in disposable containers/VMs with temporary `RootDir`/`DBPath`/`CacheDir` [15]. Fixtures record pacman version, locale, command, capture date, and provenance; drift tests check hashes.

| ID | Scenario / injected fault | Required assertions |
|---|---|---|
| T1 | Crash/fault at each atomic-write step for intent, event, checkpoint, artifact metadata: temp write fail, file `fsync` `EIO`/`ENOSPC`/`EDQUOT`, rename fail/`EXDEV`, directory `fsync` fail. | No launch without durable intent/event; destination remains old/absent on failure; no partial/torn visible record; temp removed or ignored; error typed/nonzero; retry idempotent. |
| T2 | Crash points: before intent durable; after intent before spawn; after spawn before `RUNNING` event; after child exit before observation; after evidence event before checkpoint; after host commit before result event. | Recovery derives state from durable records + host evidence; never assumes no spawn; no auto-respawn; checkpoint rebuild returns same classification; no second child; evidence preserved. |
| T3 | Event log corruption: truncated JSON, bad schema, unknown field, duplicate/gapped `seq`, mismatched `operation_id`, oversized event, corrupt checkpoint with valid events. | Corrupt op fails closed `UNKNOWN_NEEDS_REVIEW`/doctor failure; events preserved/quarantined; valid events rebuild checkpoint; no auto-reset or mutation; doctor makes no writes. |
| T4 | Duplicate operation-ID submission while `SUBMITTING`/`RUNNING`/`UNKNOWN`; retry with new ID. | Duplicate returns existing status/busy, zero extra helper/pacman spawns, journal unchanged except no conflicting write; new retry has `retry_of`, fresh plan, cannot share old ID. |
| T5 | Fake pacman exits 0 but target package version absent/mixed (simulating interrupted commit / pre-hook abort / extraction error with DB entry). | Never `SUCCEEDED_VERIFIED`; classification `PARTIAL` or `NO_CHANGE_VERIFIED` per observed evidence; recorded evidence contains versions; no auto-retry. |
| T6 | Fake pacman emits `Errors occurred, no packages were upgraded.` while fake host query shows some earlier targets changed; separate case where truly unchanged. | Message alone never decides; changed case = `PARTIAL`; unchanged case = `NO_CHANGE_VERIFIED` only after host query; no rollback. |
| T7 | PreTransaction hook `AbortOnFail` (no package change, hook side effect flag); PostTransaction/scriptlet failure after commit (package changed, exit 0). | Pre-hook abort classification with external-effect caution; post-hook failure not rolled back, success carries manual verification flag; no auto service/hook rerun. |
| T8 | Fake `-Syu`: refresh phase succeeds, upgrade phase fails; check no `-Sy` workaround/unrelated install. | `PARTIAL`/`UNKNOWN` with partial-upgrade warning; new plan requires resolving/completing full upgrade; no standalone refresh retry. |
| T9 | Lock preflight variants: existing regular file/symlink/directory temp `db.lck`; permission/read-only lock error; stale sentinel with no holder; fake child killed with `SIGKILL` leaving sentinel. | Mutation blocked before elevation; sentinel inode/mode/content unchanged; no open/delete/retry/`-Sy`; guidance points to operator verification; read-only queries still allowed. |
| T10 | Concurrent mutations same DBPath using temp state roots/fake child barrier; parent crash while fake child continues holding temp sentinel; pscku lock released by kernel. | One child at a time; second gets busy; parent crash releases only pscku lock, child/sentinel still block; no new transaction; kernel/persistent pscku lock files remain unlinked-free. |
| T11 | Child outcome ambiguity: helper exec fails before pacman; auth canceled; parent dies while helper/pacman continues; helper exits without status; host unchanged vs changed variants. | Pre-exec failures classify no-change only after evidence; ongoing/unknown child → `UNKNOWN_NEEDS_REVIEW`; no auto rollback/retry; helper audit correlation optional and non-authoritative. |
| T12 | Privilege handoff request/response: malformed/oversized attempt ID, unknown action/target, failed root-side verification of staged bytes, path swapped after unprivileged check. | Helper rejects closed-schema violations; no pacman spawn; no fallback to broad sudo/pkexec; root-side bytes verified; failed handoff leaves no package change and records evidence. |
| T13 | Download/verification: short/long body, hash mismatch, bad/missing signature, manifest revision rollback, corrupt existing blob, crash after blob rename before metadata/state. | No invalid blob/entry published; quarantine reason written; existing good bytes not overwritten; orphan blob unreferenced; re-verify at use; bounded retry only for transport. |
| T14 | Build faults: killed/timed-out sandbox, leftover child, missing dependency, unexpected output file, symlink/path escape in output, corrupt package artifact, approval commit/hash mismatch. | No install action; workspace retained/quarantined; invalid outputs rejected; no host mutation; new build attempt has new ID; approval binding enforced; logs bounded/no secrets. |
| T15 | Cleanup/GC: orphan temp/blob/workspace, stale pin, GC while fake child still uses artifact, parent crash after pin, unresolved op references artifact. | Active/pinned/referenced artifact never deleted; stale pin released only when safe/grace and explicit; cleanup repeat-safe; unresolved evidence preserved; no `db.lck`/pacman cache touched. |
| T16 | Doctor/repair API: unresolved op + corrupt state + valid events; run doctor then repair. | Doctor performs zero writes/mutations/network/elevation and no lock delete; repair rebuilds checkpoint/cleans only unreferenced items under locks; corrupt evidence preserved/quarantined; explicit resolution recorded; forbidden repair actions absent. |
| T17 | Pacman local DB reconciliation fixtures: `-Q` missing target, permissions failure, query command failure, `-Dk` inconsistency, `-Qk` missing/altered files, concurrent-reader advisory labeling, direct pacman outside pscku. | Query failure/contradiction → `UNKNOWN`; `-Dk`/file mismatch → `PARTIAL`/`UNKNOWN` not success; no journal invention for direct pacman; results labeled advisory; commands pinned `LC_ALL=C` and no elevation. |
| T18 | Filesystem/path safety: state/cache on unsupported/network-like fake FS without dir fsync/rename/flock; group/world-writable root; symlinked state file; temp squat/O_NOFOLLOW; `EXDEV`; permissions changed mid-operation. | Mutations refused fail-closed; symlinks/foreign ownership rejected; no following/unlinking untrusted paths; no fallback to unguarded write. |
| T19 | Cancellation/signals: SIGINT/SIGHUP during fake commit, SIGTERM/SIGKILL, pscku context cancel. | `interrupted` forces verification; SIGKILL leaves sentinel/locks as observed; pscku never sends `SIGKILL` to active package transaction; partial result classified from evidence; no auto retry. |
| T20 | Secrets/logging/redaction: error strings with CR/LF/control chars, URL credentials, fake askpass output, oversized pacman output. | No secrets in journal/log/error; untrusted strings bounded/encoded; journal/log permissions `0600`/`0700`; doctor output safe. |

## 15. Limitations and open questions

- **Version drift:** behavior was verified against pacman 7.1.0/libalpm 16.0.1. Derivatives may differ in messages, signal handling, DB layout/version, local DB write behavior, or lock lifetime. Tests must pin versions and recovery must stay conservative.
- **Direct pacman/blurred attribution:** pscku cannot journal or intercept direct pacman/helper activity. Host queries and lock inspection may show concurrent or prior changes with no pscku intent; absence of a journal is never proof of no change.
- **Unobservable external effects:** hooks/scriptlets, services, bootloader/initramfs, `.pacnew` merges, and user-space config changes cannot be proven by package queries; the journal records the limitation rather than claiming success.
- **No global snapshot:** pscku cannot provide atomic state+host recovery; backup/snapshot infrastructure (and whether it covers `/`, `/var/lib/pacman`, `/boot`, other mounts) is administrator-owned and out of scope.
- **Filesystem dependency:** staging/durability/locking require a local filesystem with honest `fsync`, atomic same-fs `rename`, and `flock`; hardware/filesystem bugs, lying caches, or power loss during sync can violate durability and are outside app-level guarantees.
- **Implementation choices remain open:** exact schema field names, event payloads, retention/pruning policy for terminal operations, doctor CLI flags/exit codes, whether helper audit exposes a correlation ID, and state-root path naming. These must preserve invariants R1–R14 and fail-closed behavior.
- **At the 2026-12-20 research baseline no tests existed yet:** these scenarios were proposed for a future phase. v0.2.0 has deterministic tests for its narrowed opsjournal/repair subset, while the full fault-injection and recovery behavior below remains unimplemented and must not be claimed as verified.

## 16. Sources

All URLs accessed **2026-12-20**. ArchWiki revisions are as displayed on those pages at access time. Local manuals checked against pacman 7.1.0/libalpm 16.0.1.

1. Arch Linux manual, **pacman(8)** (Pacman 7.1.0): <https://man.archlinux.org/man/pacman.8.en>. Covers operations, `-p`/`--print`, `-U` remove-then-add, config-file handling, `-Qk`/`-Dk`, and `--overwrite`/`-d` warnings.
2. Arch Linux manual, **pacman.conf(5)** (Pacman 7.1.0): <https://man.archlinux.org/man/pacman.conf.5.en>. `DBPath`, `RootDir`, `CacheDir`, `SigLevel`, hooks/download settings.
3. Arch Linux manual, **alpm-hooks(5)** (Pacman 7.1.0): <https://man.archlinux.org/man/alpm-hooks.5.en>. `PreTransaction`/`PostTransaction`, `AbortOnFail`, post-hooks not running on failed transactions.
4. Arch Linux manual, **libalpm_trans(3)** (libalpm 16.0.1): <https://man.archlinux.org/man/libalpm_trans.3.en>. Public transaction API context; implementation timing verified in source [5][14].
5. Pacman upstream **v7.1.0** source, `lib/libalpm/trans.c`, `add.c`, `remove.c`, `sync.c`, `hook.c`, `be_local.c`, `handle.c`, `trans.h`; `src/pacman/sighandler.c`. Canonical tag: <https://gitlab.archlinux.org/pacman/pacman/-/tree/v7.1.0> (GitLab returned an Anubis challenge at access time). Source text was read from the GitHub mirror pinned to release commit `5683f8477a0afcc6b331766175a83445b2dcfe89`: <https://github.com/hegjon/pacman/tree/5683f8477a0afcc6b331766175a83445b2dcfe89> (raw file URLs under `https://raw.githubusercontent.com/hegjon/pacman/5683f8477a0afcc6b331766175a83445b2dcfe89/...`).
6. Pacman v7.1.0 source, `lib/libalpm/trans.c` and `handle.c` (same pinned mirror as [5]): `alpm_trans_init`, `alpm_trans_commit`, `alpm_trans_release`, `alpm_trans_interrupt`, `_alpm_handle_lock`, `alpm_unlock`; lock/transaction sequence and signal semantics.
7. Pacman v7.1.0 source, `lib/libalpm/sync.c` (same pinned mirror): `download_files`, `_alpm_sync_load`, `check_validity`, `load_packages`, `alpm_db_update` call path; `.part` temp downloads, validation, download-only behavior.
8. Pacman v7.1.0 source, `lib/libalpm/be_local.c` (same pinned mirror): local DB `desc`/`files` read/write/remove implementation using direct `fopen`/unlink/rmdir, not atomic record replacement.
9. ArchWiki, **pacman** (revision `892327`, last edited 2026-12-18): <https://wiki.archlinux.org/title/Pacman>. Installed package transaction workflow, stale `db.lck` troubleshooting/`fuser`, interrupted-upgrade recovery by replaying the exact upgraded packages from `pacman.log`, `-Qk`/`-Dk` checks, `.pacnew`/`.pacsave`, partial upgrades warning; independently, ArchWiki **pacman/Restore local database** (revision `878363`, last edited 2026-06-07): <https://wiki.archlinux.org/title/Pacman/Restore_local_database>. Local database reconstruction context.
10. Linux man-pages 6.20, **fsync(2)** (page dated 2026-02-08, retrieved 2026-12-20): <https://man7.org/linux/man-pages/man2/fsync.2.html>. File data/metadata flush, error reporting (`EIO`/`ENOSPC`/`EDQUOT`), and explicit requirement to `fsync` the containing directory for directory-entry durability.
11. Linux man-pages 6.20, **rename(2)** (page dated 2026-02-08, retrieved 2026-12-20): <https://man7.org/linux/man-pages/man2/rename.2.html>. Atomic replacement on same filesystem, failure leaves `newpath` instance, `EXDEV`, NFS caveat.
12. ArchWiki, **Downgrading packages** (revision `887421`, last edited 2026-10-09): <https://wiki.archlinux.org/title/Downgrading_packages>. Downgrade dependency/soname caveats, cache availability, Archive context, and warning that downgrading may require dependencies or snapshots.
13. ArchWiki, **System maintenance** (revision `890549`, last edited 2026-11-14): <https://wiki.archlinux.org/title/System_maintenance>. Unsupported partial upgrades, failed `-Syu` after refresh must be resolved before other operations, avoid `-Sy`/`--overwrite`/`-d`, revert broken updates as last resort.
14. Pacman v7.1.0 source mirror use and local host baseline: local `pacman --version` (`Pacman v7.1.0 - libalpm v16.0.1`), `pacman-conf DBPath` (`/var/lib/pacman/`), and local manual pages read read-only on 2026-12-20. Mirror URL and pinned commit as in [5].
15. Repository research context (not independent authority): [`transactions.md`](transactions.md), [`pacman-locking.md`](pacman-locking.md), [`privilege-boundary.md`](privilege-boundary.md), [`cache-offline.md`](cache-offline.md), [`pacman-backend.md`](pacman-backend.md). Used for consistent pscku lock paths, staging, helper boundary, and CLI query policy.
16. Arch Linux manual, **makepkg(8)** (Pacman 7.1.0): <https://man.archlinux.org/man/makepkg.8.en>. Build/source/install separation, `--syncdeps`/`--install` behavior, exit codes (`0`–`17` including root refusal `10`, dependency/install failures `8`/`14`, PKGBUILD errors `4`/`12`), environment variables and `SOURCE_DATE_EPOCH`.
17. Arch Linux manual, **PKGBUILD(5)** (Pacman 7.1.0): <https://man.archlinux.org/man/PKGBUILD.5.en>. `prepare`/`build`/`check`/`package` execution model, Bash sourcing, fakeroot packaging, split packages, source checksums/signatures, install script phases.
18. Pillai et al., **All File Systems Are Not Created Equal: On the Complexity of Crafting Crash-Consistent Applications**, OSDI '14: <https://www.usenix.org/system/files/conference/osdi14/osdi14-paper-pillai.pdf>. URL verified 2026-12-20 via HTTP HEAD (redirects to `https://files.usenix.org/s3fs-public/cdn/osdi14-paper-pillai.pdf`, HTTP 200, `application/pdf`); background only—the direct `fsync(2)`/`rename(2)` claims used here are from [10][11].
