# Pacman/libalpm locking and concurrent-operation safety for pscku

**Status:** Research complete (decision-ready), dated 2026-12-20, historically retained below. **v0.2.0 partial implementation:** pscku uses persistent advisory `flock` sidecars for state, cache maintenance (`<cache>/pscku/v1/.lock`), shared per-source lifecycle/commit (`<state>/pscku/v1/locks/source-<id>.lock`), approvals, and build/transaction gates; online external commits take the per-source then cache-maintenance lock; repair validates an optional legacy/known `<state>/pscku/v1/sources/locks/` directory safely. pscku never creates, modifies, flocks as authority, or deletes pacman's `<DBPath>/db.lck`; `doctor` only reports its presence. The full lock inventory/ordering schema, stale-lock operator runbook, and fixture matrix below remain design guidance; see [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).
**Scope:** How `pacman`/`libalpm` acquire, hold, and remove the package-database lock;
which operations are serialized; how pscku should coordinate its own state, cache,
build, and transaction work; safe stale-lock handling; error/timeout behavior; and
deterministic tests that do not perform host package transactions.  
**Date verified:** 2026-12-20

This document proposes behavior; v0.2.0 implements only the narrowed locking subset in the status header. No code
was changed, no packages were installed, no package transactions were run, and no host
lock or database file was created, modified, or removed during the 2026-12-20 research.

## 1. Recommendation

1. **Treat pacman's `<DBPath>/db.lck` as the sole authority for package-database
   mutation.** pscku must never create, open for write, `flock`, chmod, rename, or
   unlink this file, and must never add a "force unlock" or automatic stale-lock
   deletion feature.
2. **Do not use `flock` on `db.lck` as a substitute or probe.** pacman/libalpm uses a
   create-exclusive sentinel file, not `flock`; a successful `flock` on `db.lck` proves
   nothing about pacman activity and would create misleading behavior.
3. **Use kernel-backed advisory `flock(2)` only for pscku-owned locks** (cache, durable
   state, build, and a best-effort per-`DBPath` pscku transaction gate). Persistent
   lock-file presence is not the lock; the open file description is. Never unlink an
   active pscku lock file.
4. **Fail fast on pacman lock errors; never auto-retry a mutation and never delete a
   lock.** pscku can perform a read-only, no-follow `lstat` preflight on the lock path
   to avoid an unnecessary elevation prompt, but absence of the lock is not a
   guarantee; pacman's own lock check remains authoritative.
5. **Serialize pscku package mutations with a best-effort advisory per-`DBPath` gate,
   but do not claim it excludes other package managers.** Only pacman's sentinel
   coordinates across arbitrary tools, users, and launchers. The pscku gate is an
   auxiliary pscku coordination lock and is not a replacement for pacman's lock.
6. **Never hold pscku state/cache locks across interactive prompts, network waits,
   builds, or elevated pacman transactions.** Acquire the per-`DBPath` transaction
   gate as the outer mutation gate; while holding it, pin needed cache artifacts and
   record journal intent in short cache/state critical sections, release those locks,
   then invoke pacman holding only the transaction gate. Record the result in another
   short critical section after the child exits and before releasing the gate. This
   keeps the lock order acyclic (transaction gate -> cache shared -> one inner
   state/resource lock) and prevents a long transaction from blocking unrelated state
   or cache work.
7. **Stale pacman locks are an operator-recovery case, not a pscku cleanup case.** The
   lock contains no reliable owner or age information, and a legitimate transaction can
   hold it across a long download, an interactive prompt, hooks, and scriptlets.
   pscku reports the resolved lock path and safe operator procedure; only an
   administrator who has confirmed no package manager is active may remove it.
8. **Test locking with deterministic fakes and temporary directories.** Default tests
   must never touch `/var/lib/pacman/db.lck` or run a real package transaction.

## 2. Evidence baseline and observed host

Read-only local probes on 2026-12-20 (no `sudo`, no `-Sy`, no transactions):

- `pacman --version` reported `Pacman v7.1.0 - libalpm v16.0.1`.
- `pacman-conf DBPath` reported `/var/lib/pacman/` (trailing slash included). The
  resolved lock path is therefore `/var/lib/pacman/db.lck`.
- `LC_ALL=C pacman --verbose -Q pacman` printed the effective paths, including
  `Lock File : /var/lib/pacman/db.lck`; source in `src/pacman/pacman.c` prints
  `Lock File : %s` from `alpm_option_get_lockfile(handle)` [10].
- `/var/lib/pacman` was a root-owned `0755` directory and `/var/lib/pacman/db.lck`
  did not exist at observation time. This is only a point-in-time observation, not an
  invariant.
- The local host has `/usr/sbin/fuser` and `/usr/sbin/lsof`, and Linux `/proc` is
  available. `fuser(1)` reads process/file usage from `/proc` and may show only partial
  information without sufficient privileges [14].
- The local `pacman(8)`, `pacman.conf(5)`, and relevant `libalpm_handle(3)` /
  `libalpm_trans(3)` pages were inspected and agree with the cited behavior. Notably,
  **the v7.1.0 `pacman(8)` manual does not document `db.lck`**; a search for "lock" finds only `Landlock` sandbox descriptions. It does
  document `--dbpath`, `--root`, and `--print` [1]. `pacman.conf(5)` documents
  `DBPath` and does not define a separate lock-file directive [2].

Upstream baseline:

- All source statements below refer to git tag `v7.1.0` (annotated tag object
  `208ff2b57e49f2851ce7bca5ac9090c6cb8aa746`, resolving to commit
  `5683f8477a0afcc6b331766175a83445b2dcfe89`, committed 2025-11-01) [3]–[10].
  The tag metadata is [3]; source-file citations are [4]–[10].
- At access time (2026-12-20), upstream `master` was commit
  `2662c21aca7db39fcb3e4d33f96c6acd3aea18e2` (committed 2026-12-13). Diffing the
  v7.1.0 tag against `master` showed `lib/libalpm/trans.c` unchanged and the lock
  functions in `lib/libalpm/handle.c` unchanged; the only observed `handle.c` additions
  were unrelated sandbox option accessors [11]. This supports treating v7.1.0 as
  current for lock behavior while still pinning tests to a recorded pacman version.
- ArchWiki's `Pacman` troubleshooting section "Failed to init transaction (unable to
  lock database)" was read at revision `892327` (2026-12-18T09:54:29Z) and is
  community-maintained operational guidance, not primary source behavior [12].
- `flock(2)`, `open(2)`, `unlink(2)`, and `fuser(1)` man pages were retrieved on
  2026-12-20 [13]–[16].

`libalpm`'s public-header comments are not fully consistent with implementation:
`alpm_initialize()` is commented as creating the lockfile and `alpm_release()` as
removing it, while the lockfile accessor section says it is created during commit; the
implementation actually prepares only the path at initialization and acquires the lock
in `alpm_trans_init()` or `alpm_db_update()` [5][6][7][9][16]. **Use the implementation and
the ArchWiki operational guidance, not the stale header comment, for lifecycle claims.**

## 3. Observed and documented `db.lck` lifecycle

### 3.1 Path and file identity

libalpm derives the path in `alpm_initialize()` by concatenating the canonicalized
`dbpath` with `"db.lck"` [4]:

```c
const char *lf = "db.lck";
...
snprintf(myhandle->lockfile, lockfilelen, "%s%s", myhandle->dbpath, lf);
```

`dbpath` is canonicalized with `realpath` when it exists and has a trailing `/`
appended, so the effective path is `<canonical DBPath>/db.lck` [5]. In practice:

- The default is `/var/lib/pacman/db.lck`; `--dbpath <path>` or `DBPath = ...` in
  `pacman.conf` changes it. `DBPath` is absolute and is not automatically prefixed by
  `RootDir`; `--sysroot` does prepend the configured paths in `src/pacman/conf.c`
  (`prepend_sysroot`) [1][2][10]. pscku should resolve the same effective DBPath using
  the same config/root flags rather than hardcoding `/var/lib/pacman/db.lck`.
- There is no separate `LockFile` configuration option in `pacman.conf(5)` [2].
- `pacman --verbose` prints the resolved lock path for diagnostics [10].

The lock is a **sentinel file**, not an advisory lock on file content. `_alpm_handle_lock()`
creates the parent directory path if needed and then calls [5]:

```c
handle->lockfd = open(handle->lockfile,
        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0000);
```

Only `EINTR` is retried; every other failure returns an error immediately. The created
file is empty and has mode `0000` (subject to the process umask; zero remains zero), no
PID, timestamp, hostname, or transaction metadata is written to it, and the descriptor
is kept open while the lock is held and marked close-on-exec. `open(2)` documents that
`O_CREAT|O_EXCL` atomically fails with `EEXIST` if the pathname already exists, and
that if the pathname is a symbolic link the call fails regardless of where the link
points [13]. There is no waiting, polling, signal notification, or timeout in libalpm:
a second frontend fails immediately.

The sentinel is advisory in the security sense: any process with directory permission
can ignore or delete it. It is not access control; it is a cooperative exclusion
protocol among frontends using the same DBPath. Linux `flock(2)` is not used anywhere
in this path [5][6][7]; a `flock` probe on `db.lck` therefore does not reflect pacman
lock state.

### 3.2 When it is acquired and held

There are two source-level acquisition sites:

1. **Transaction lock — `alpm_trans_init()`** [6]:

   ```c
   if(!(flags & ALPM_TRANS_FLAG_NOLOCK)) {
       if(_alpm_handle_lock(handle)) {
           RET_ERR(handle, ALPM_ERR_HANDLE_LOCK, -1);
       }
   }
   ```

   This happens at transaction initialization, **before** targets are processed,
   before `alpm_trans_prepare()`, before target display/confirmation prompts, and
   before `alpm_trans_commit()`. Consequently the lock is held while pacman:

   - resolves targets and dependency/conflict data;
   - waits for an interactive confirmation prompt (potentially indefinitely);
   - downloads package files and signatures during `alpm_trans_commit()`;
   - runs `PreTransaction` hooks, package removal/add scriptlets, and
     `PostTransaction` hooks;
   - commits local database updates.

   `alpm_trans_commit()` asserts that the transaction is prepared and that
   `ALPM_TRANS_FLAG_NOLOCK` was not used [6]. The lock is held until
   `alpm_trans_release()` is called after success, failure, "nothing to do", or a
   declined confirmation. It is not a brief commit-only lock.

2. **Sync-database update lock — `alpm_db_update()`** [7]:

   `alpm_db_update()` calls `_alpm_handle_lock(handle)` before iterating databases and
   calls `_alpm_handle_unlock(handle)` in its `cleanup:` path after downloading,
   validating, and replacing sync database files. This is the path used by `-Sy`,
   `-Syy`, `-Fy`, and `-Fyy` (`sync_syncdbs()` in `src/pacman/util.c`) [8][10]. It
   takes the lock even if a caller passed `ALPM_TRANS_FLAG_NOLOCK` for a transaction,
   because the lock is unconditional inside `alpm_db_update()`.

`alpm_trans_init()` acquires the lock even for operations that are not package
payload commits, including `-Sc` cache/sync-database cleaning and `-D --asdeps` /
`--asexplicit` local-database reason changes [6][10]. Source and header documentation
should not be read as saying the lock is acquired only at commit time.

### 3.3 Normal release, cleanup, and lock errors

`alpm_unlock()` closes the descriptor, sets `lockfd = -1`, and then calls
`unlink(handle->lockfile)` [5]. If `unlink` returns `ENOENT`, `_alpm_handle_unlock()`
logs/records a warning `"lock file missing %s"` and treats it as success; other unlink
errors warn and return failure. Normal pacman paths call `trans_release()` (which calls
`alpm_trans_release()`) on success and error paths; transaction release frees the
transaction and calls `_alpm_handle_unlock()` unless the transaction was initialized with
`ALPM_TRANS_FLAG_NOLOCK` [6][8][9]. `pacman`'s top-level `cleanup()` calls
`alpm_release()`; `alpm_release()` requires `handle->trans == NULL`, then calls
`_alpm_handle_unlock()` and frees the handle [4]. If no lock is held, `alpm_unlock()`
returns without unlinking because `lockfd < 0` [5].

Two operational consequences follow:

- **Unlink does not verify identity.** `alpm_unlock()` unlinks the pathname without
  comparing inode/device or ownership. If an administrator manually deletes the lock
  while a pacman process is active and another transaction creates a new `db.lck`, the
  old process's eventual unlink can remove the newer lock. This is another reason to
  never remove or replace a lock while any package manager may be running. `unlink(2)`
  removes the name; an open descriptor can still refer to the deleted inode [15].
- **Close-then-unlink is a sentinel handoff, not an fd lock.** Normal exclusion relies
  on the name existing; the kernel does not release it when a process dies. A crash or
  forced kill therefore leaves the name behind.

On lock acquisition failure, pacman prints the libalpm error text. For a transaction
failure, `src/pacman/util.c::trans_init_error()` prints [8]:

```text
error: failed to init transaction (unable to lock database)
error: could not lock database: <strerror(errno)>
  if you're sure a package manager is not already
  running, you can remove <lockfile>
```

The final two-line suggestion is printed only if `access(lockfile, F_OK) == 0`. For a
sync-database refresh failure, `sync_syncdbs()` prints only the generic line:

```text
error: failed to synchronize all databases (unable to lock database)
```

Exact English wording is available with `LC_ALL=C`; pscku should keep versioned golden
fixtures for both forms and still use exit status, preflight metadata, and operation
context rather than treating any single human string as a complete error API.

### 3.4 Signals, crashes, and stale sentinels

Pacman installs a "soft interrupt" handler for `SIGINT` and `SIGHUP` only
(`src/pacman/sighandler.c`) [10]. Its behavior is:

- It calls `alpm_trans_interrupt(handle)`. That succeeds only when the transaction state
  is `STATE_COMMITTING` or `STATE_INTERRUPTED` [6]; while committing it marks the
  transaction interrupted and returns, so pacman can finish the current package and
  stop before the next package, then release the transaction/lock through normal
  cleanup.
- If `alpm_trans_interrupt()` does not succeed (for example during initialization,
  prepare, download, or after commit state), the handler calls `alpm_unlock(handle)`
  and then `_Exit(128 + signum)`. `alpm_unlock()` is declared safe to call from signal
  handlers [5][9]. Thus `SIGINT`/`SIGHUP` usually removes the sentinel even on an early
  exit, although abrupt exit can leave downloads/files in an incomplete state.

Other paths can leave the sentinel behind:

- **`SIGTERM` is not handled** by the installed handler; default signal action
  terminates the process without running pacman cleanup. `SIGKILL`, `SIGQUIT` outside
  the temporary chroot/download child handling, segmentation faults, power loss, hard
  reboot, kernel panic, and abrupt container/VM termination can also leave the lock.
- The `SIGSEGV` handler resets the signal and re-raises it to generate a core dump; it
  does not unlock [10].
- `SIGINT` during a state where `alpm_trans_interrupt()` returns failure unlocks and
  `_Exit`s rather than waiting for full transaction cleanup; this is intentional signal
  safety but not a guarantee of package-state recovery.

Pacman's own upstream test harness treats a leftover lock as an error and removes it
only inside the disposable test root (`test/pacman/pmtest.py`) [17]. pscku's default
tests must similarly diagnose a leftover lock and only operate on temporary test
paths; production pscku must never replicate that cleanup against the host.

## 4. Read versus write behavior and operation matrix

The following is derived from the v7.1.0 front-end and libalpm source paths [6]–[10].
"Locked" means `<DBPath>/db.lck` is acquired by the pacman process (or its libalpm
call).

| pacman operation | Takes `db.lck`? | Lock scope / implications |
|---|---|---|
| `-S` install transaction (non-print) | Yes | `trans_init()` before target processing and prompts; held across prepare, download, confirmation, hooks/scriptlets, and commit; released by `trans_release()`. |
| `-R` remove transaction (non-print), `-U` local/remote upgrade transaction (non-print) | Yes | `trans_init()` before loading/preparing/confirming/committing; note remote-URL `-U` may fetch files before `trans_init()`, but database modification remains under the lock. |
| `-Syu` / `-Su` full upgrade | Yes, in two phases | Refresh via `alpm_db_update()` locks during sync and releases; then the transaction phase calls `trans_init()` and locks again. There is no single continuous lock across refresh and transaction, so another process can interleave in the gap. |
| `-Sy`, `-Syy`, `-Fy`, `-Fyy` refresh | Yes | `alpm_db_update()` locks around downloading/validating/replacing sync databases, then unlocks. Requires root for the refresh. |
| `-Sc`, `-Scc` cache/sync-database clean | Yes | `pacman_sync()` calls `trans_init(0, 0)` around `sync_cleancache()` and `sync_cleandb_all()`, then `trans_release()`. |
| `-D --asdeps`, `-D --asexplicit` | Yes | `change_install_reason()` calls `trans_init(0, 0)` before local DB edits and `trans_release()` after. |
| `-D --check`, `-Dkk` | No | Read-only consistency checks; no transaction lock. Can observe transient state during a concurrent writer. |
| `-Q*` queries, `-T` dependency test | No | Read local DB/sync data/files without `db.lck`. Concurrent writers can produce a point-in-time or partial view; not snapshot-isolated. |
| `-Ss`, `-Si`, `-Ssq`, `-Sl`, `-Sg`, `-F` search/list (without `-y`) | No | Read sync DBs without a transaction lock. |
| `--print` / `--print-format` for `-S`, `-R`, `-U` (`-Sp`, `-Rp`, `-Up`, `-Sup`) | No | `src/pacman/pacman.c` sets `ALPM_TRANS_FLAG_NOLOCK` when `config->print && !config->op_s_clean`; print mode is a read-only target preview. Results are advisory and may be stale. |
| `-S --print` combined with `-y` refresh (for example `-Syup`, `-Sy --print`) | Yes during refresh | The print flag sets NOLOCK for the transaction, but the `-Sy` refresh still calls `alpm_db_update()`, which always locks and mutates sync DBs. |
| `-Sw`, `-Suw`, `-Uw` (`--downloadonly`) | Yes (unless also `--print`) | The transaction is initialized/locked; downloads occur in commit path; it returns without installing, but still serializes with other database-mutating operations while active. |

Additional consequences for pscku:

- **Read-only is concurrent, not consistent.** `-Q`, `-Ss`, `-Si`, `-T`, `-F` queries
  can run while pacman is installing/removing or refreshing databases. They must not be
  used to prove that no transaction is active, and their output must not authorize a
  mutation. Re-check state after acquiring pscku coordination; let pacman re-evaluate
  under its lock.
- **`--print` is not a lock reservation.** It intentionally does not create `db.lck`.
  A preview can run while another package manager is writing, and a preview followed by
  a real mutation can see changed sync DBs/packages. Use pin/revalidate logic for
  catalog generations and always let pacman prepare/commit under its own lock.
- **`-Syu` has two serialized phases plus a gap.** pscku's own transaction gate can be
  held across the whole pscku-initiated invocation to serialize other pscku mutations,
  but it cannot prevent an external pacman process from operating in the refresh/commit
  gap. The partial-upgrade hazard remains pacman's/operator's policy (never use isolated
  `-Sy` for an install; finish `-Syu` or resolve failure).
- **Long lock holds are normal.** Because the lock spans interactive prompts, downloads,
  hooks, and scriptlets, lock age or elapsed wall time is not evidence that a lock is
  stale.

## 5. Concurrent invocation scenarios

| Scenario | What actually serializes | Required pscku behavior |
|---|---|---|
| Two pscku mutations, same user, same effective DBPath | pscku per-DBPath transaction gate; pacman `db.lck` is final authority | First holds the pscku gate while its pacman runs; second fails fast with `pscku_busy` (or, if it reaches pacman, `pacman_lock_busy`). Never delete/replace either lock. |
| pscku mutation + manual `pacman -Syu` / `paru` / `yay` / `pamac` / other libalpm frontend | Same `<DBPath>/db.lck` sentinel (if it uses the same DBPath) | Whichever acquires first wins; the other fails with pacman's lock error. pscku's gate does not exclude non-pscku tools. Surface raw error and operator guidance. |
| pscku mutation run by a different user or under a different `XDG_STATE_HOME` | Only pacman's sentinel is cross-user; pscku's advisory gate is per user-state directory | Still rely on pacman lock. Do not share or assume a user's state lock across users/root. Root pscku uses root state/cache or an explicit administrator path. |
| pscku read-only query/search/info while pacman transaction is active | Nothing; read operations take no lock | Allow concurrent reads, label results as point-in-time, never block on pacman lock, never infer lock state from a read result, and never mutate based on a query without revalidation. |
| pscku preview (`--print`) while pacman transaction is active | Nothing; print mode sets NOLOCK | Allow preview without waiting, but mark it advisory; do not treat success as evidence the DB is unlocked or that a later mutation cannot conflict. |
| `-Syu` refresh/transaction gap | Each phase locks separately; gap is unlocked | pscku may hold its own gate for its invocation, but external pacman can interleave in the gap. Re-plan/revalidate if needed; report partial-upgrade risk on failure. |
| pscku mutation crashes while elevated pacman continues | pscku advisory gate releases with parent process death; pacman child keeps `db.lck` open/existing | Next pscku operation sees pacman's lock error and refuses. If pacman exits normally, it removes its lock; if it is killed/power loss, operator recovery is required. Do not kill pacman from pscku. |
| Stale `db.lck` from killed/crashed pacman or power loss | Nothing; file exists but no process holds an fd | Every pacman mutation fails with `EEXIST`/lock error and every pscku mutation reports the same. No pscku operation deletes it; administrator follows safe recovery runbook. |
| Two builds of same AUR `pkgbase`; build vs install | per-pkgbase build lock / unique workspaces; elevated install uses pacman lock | Serialize same-pkgbase build work, isolate workspaces, release build lock before any pacman transaction, and never let build tooling install concurrently with another pscku/pacman transaction. `makepkg -s/--syncdeps` invoking package installation is itself another pacman transaction. |
| Different DBPath/`--root`/chroot configurations | Separate sentinel paths, one per resolved DBPath | Resolve and display the exact effective lock path for that operation. Do not assume all pacman activity shares `/var/lib/pacman/db.lck`. |

## 6. Sentinel file versus `flock(2)` tradeoffs

| Property | pacman sentinel (`db.lck`) | pscku advisory `flock(2)` |
|---|---|---|
| Primitive | `open(..., O_CREAT|O_EXCL, 0000)` creates an empty named file; existence is the lock | `flock(fd, LOCK_EX/LOCK_SH | LOCK_NB)` on a persistent file descriptor |
| Mutual exclusion | Cooperative via atomic file creation; all participants must use the same DBPath | Advisory among processes that open and lock the same file description; Linux `flock` does not detect deadlocks [13] |
| Crash/SIGKILL/power-loss release | **Not automatic.** File remains and blocks all frontends until removed by a person or host repair | **Automatic** when all descriptors referring to the open file description close, including process death; persistent filename remains harmless [13] |
| Stale-lock handling | Cannot distinguish stale from active from file metadata alone; requires operator process/fd check | Kernel tells you via lock acquisition; a leftover file is not a lock. Never unlink while another process may hold a lock; unlink replaces the inode and defeats exclusion [15] |
| Shared vs exclusive | Only exclusive sentinel; readers do not participate | Shared and exclusive modes, but conversion is not guaranteed atomic and can allow another waiter in between [13] |
| Wait/timeout behavior | `open` returns immediately; no wait or notification | Nonblocking or blocking; use `LOCK_NB` plus bounded polling/context to avoid indefinite waits |
| Process/thread interactions | Process dies -> kernel closes fd, but name remains; no fd identity check on unlink | Associated with open file description; duplicate fds share lock; separate opens in same process can conflict; `exec` preserves unless `O_CLOEXEC`/`FD_CLOEXEC` [13] |
| Filesystem caveats | `O_EXCL` atomicity depends on filesystem; `open(2)` documents NFSv3/v2.6 caveats where `O_EXCL` locking may be unavailable/racy [13] | NFS/SMB semantics differ by kernel/protocol; newer kernels emulate via `fcntl` and SMB may become mandatory; do not use as a local lock on network filesystems [13] |
| Ownership/observability | No owner/PID/time content; `fuser`/`/proc` can show an open fd if permitted, but not proof for namespaced/privileged processes [12][14] | Holder is visible only as open fd to kernel; a persistent empty/owned file can carry no trusted metadata |
| Compatibility with pacman | Authoritative; pscku must never replace it or flock it as a substitute | Does not coordinate with pacman at all; suitable only for pscku-owned state/cache/build coordination |

Use `flock(2)` for pscku-owned locks because it is crash-safe and avoids stale-lock
ambiguity. Use the sentinel only as pacman's external constraint: observe/report it,
never own it. Do not mix `fcntl` record locks with `flock` on pscku lock files; if an
implementation ever needs OFD/fcntl locks instead of `flock`, it must choose one model
consistently and revisit the filesystem requirements.

## 7. Proposed pscku lock protocol

### 7.1 Lock inventory, paths, and file rules

All pscku locks are Linux/POSIX advisory `flock(2)` locks on a local filesystem, created
in user-private `0700` directories with regular files opened
`O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC` and mode `0600` (or stricter). Verify with
`fstat` after open that the object is a regular file, is owned by the effective user,
and is in an owned, non-group/world-writable directory; refuse symlinks, FIFOs,
directories, and foreign/unexpected ownership. Persistent lock files are expected;
their existence is not the lock. Keep one open file description per lock in the
process and track it in a process-wide registry to avoid self-conflict and duplicate
acquisition. Do not unlink any lock file while another process could be using it.
`O_CLOEXEC` means children do not inherit pscku lock descriptors by accident.

| Lock | Location / key | Mode and hold time | Protects / scope |
|---|---|---|---|
| Cache global maintenance | `$XDG_CACHE_HOME/pscku/v1/.lock` (persistent; existing cache design) | Shared for normal cache operations and active artifact consumers; exclusive for GC/recovery/reset. Short shared critical sections except explicit leases; GC tries exclusive nonblocking and skips if busy | Excludes GC/delete/reset while readers/writers/leases use cache artifacts. Outer lock of the cache/state family. |
| Cache resource locks | `$XDG_CACHE_HOME/pscku/v1/locks/{source,entry,blob,budget,git}-<key>.lock` (existing cache design; add git/repo lock if not already covered by source lock) | Exclusive, short; nonblocking/bounded; one at a time | Serialize source refresh/commit, metadata update, blob finalize/quarantine, budget reservation, Git generation replacement. |
| Durable state lock | `$XDG_STATE_HOME/pscku/v1/locks/state.lock` (co-locate with durable state; state is not cache-GC'd) | Exclusive, very short (reload-validate-mutate + temp/fsync/rename) | Serialize strict-JSON state writes: accepted revisions, approvals, pins/leases, audit; never held over prompts/network/pacman. |
| Build gate | `$XDG_STATE_HOME/pscku/v1/locks/build-<sha256(pkgbase)>.lock` (or equivalent stable key in the chosen shared root) | Exclusive, held only while building that `pkgbase`; standalone top-level gate | Prevents two concurrent builds of same pkgbase from racing on shared outputs/provenance; different pkgbases may build concurrently in unique workspaces. Never held across privileged install. |
| Package transaction gate | `$XDG_STATE_HOME/pscku/v1/locks/pacman-txn-<sha256(canonical DBPath)>.lock` | Exclusive, fail-fast nonblocking; outermost pscku gate held from the short pre-launch pin/intent section through pacman child exit and short post-run reconciliation; cache/state locks may nest only in those short boundary sections and are never held while the child runs | Best-effort serialization of pscku-initiated mutations for one resolved DBPath; the package-operation gate bounded to one pacman invocation/DBPath. **Not** a substitute for pacman's `db.lck`; per-user/state-root only. |

Use a SHA-256 key for paths derived from `DBPath` or `pkgbase` rather than embedding
raw user-controlled text in filenames. Canonicalize `DBPath` the same way libalpm does
(`realpath`, trailing `/`) before hashing so `/var/lib/pacman` and `/var/lib/pacman/`
or symlinked equivalents map to one gate. If the cache design keeps its state lock
under the cache tree instead, the lock manager must still ensure cache reset cannot
remove or replace a live state lock; co-locating state locks with durable state is
clearer. Root must use its own state/cache root or an explicit administrator path;
never adopt a normal user's lock/state directory.

### 7.2 Lock ordering and release rules

Use a strict, documented order; never acquire locks in the opposite direction:

1. **Pacman's lock is external.** Only the child `pacman` process acquires and releases
   `<DBPath>/db.lck`. pscku never creates, opens, `flock`s, probes, waits on, or
   removes it. pscku does hold its own per-`DBPath` transaction gate while the child
   runs; that gate is a cooperative pscku lock and does not touch pacman's sentinel or
   make pscku authoritative against other frontends.
2. **Inside the pscku cache/state family:** acquire the cache global maintenance lock
   (shared) first; then acquire **at most one** inner lock at a time — a cache resource
   lock (source/entry/blob/budget/git) **or** the durable state lock — and release it
   before taking any other inner lock. GC/reset acquires only the exclusive global lock
   and no inner locks. Do not upgrade shared to exclusive while holding; release and
   retry (conversion is non-atomic per `flock(2)`) [13].
3. **Package transaction gate is the outer mutation gate.** Acquire it only after
   releasing every cache/state/build lock. While holding it, the only allowed nested
   acquisitions are a short cache-shared + one-inner (state or cache resource) pair for
   pre-launch pin/journal writes or post-run reconciliation; release those inner locks
   **before** invoking `pacman`, prompting, or doing network/build work. Never acquire
   the transaction gate while holding a cache/state lock, and never hold it together
   with the build gate.
4. **Build gate:** acquire `build-<pkgbase>` only with no cache/state/transaction lock
   held; do not nest the transaction gate or long cache operations inside it. Release
   the build gate before any package transaction. If a future build workflow truly
   needs a cache lock while holding the build gate, define and test that explicit order
   rather than nesting opportunistically.
5. **Pin/lease handoff instead of holding cache locks across long operations.** To hand
   a pscku cache artifact to pacman: acquire the transaction gate; under shared
   maintenance + state lock write a durable pin/lease for the artifact digest, write
   and fsync state/journal intent, and release both locks; then invoke pacman while
   holding only the transaction gate. GC under exclusive maintenance observes the pin
   and cannot evict the artifact. After pacman exits, under a short shared+state
   critical section record audit/result and clear or downgrade the pin, release those
   locks, then release the transaction gate. A crash leaves a safe extra pin (space
   leak, not data loss) and the kernel releases the gate; next run or explicit cleanup
   may remove the pin under the proper locks.
6. **State/cache operations remain short.** Do not hold state or cache locks across
   interactive confirmation, network waits, package downloads, builds, or elevated
   pacman. The build gate is intentionally held across a long local build; the
   transaction gate is intentionally held across pscku's pacman child (not across
   human prompts inside pscku—those happen before acquiring the gate) and the brief
   pre/post-run bookkeeping sections. Never hold either across unrelated work.
7. **No lock while prompting/planning in pscku.** Confirmations and previews occur
   before acquiring build/transaction gates. Pins and launch intent are written in the
   brief pre-launch critical section after confirmation and after acquiring the
   transaction gate.
8. **Cleanup never unlinks active locks.** Close the fd to release a `flock`; the file
   remains. Persistent files may be removed only by an explicit cache reset while the
   exclusive global lock is held and no other cooperative process can be opening
   resource locks; state locks and global locks should simply remain persistent.

### 7.3 Timeouts, retries, and error taxonomy

pscku never waits indefinitely on a cooperative lock and never retries itself into a
pacman mutation loop.

| Lock class | Proposed default | On contention |
|---|---|---|
| Short state/cache resource/entry/blob/budget/catalog locks | Bounded wait `2s` total, context deadline may shorten; nonblocking `LOCK_EX`/`LOCK_SH` attempts with short capped backoff and injected jitter | On deadline return typed `pscku_busy` with lock purpose/path; predecessor still running or wedged. No deletion. |
| Cache GC/recovery/reset exclusive global lock | Single nonblocking attempt (`0s` wait) | If busy, skip GC/recovery as existing cache design specifies; never block normal work or delete a lock. |
| Source refresh / build / other long-operation locks | Default fail-fast single nonblocking attempt; optional explicit bounded wait only if a future CLI option documents it | Return `pscku_busy`; do not hold another inner lock while waiting. |
| pscku package transaction gate | Fail-fast nonblocking (`0s`) | Return `pscku_busy` before elevation/pacman; message names the DBPath operation; retry is user-initiated. |

Acquisition mechanics:

- Use nonblocking `flock(fd, op | LOCK_NB)` so context cancellation/deadlines can be
  honored with injectable timers/clocks. Handle `EINTR` by retrying the syscall;
  `EWOULDBLOCK`/`EAGAIN` by bounded wait; `ENOLCK`, `EOPNOTSUPP`, `ENOSYS`, `EINVAL`,
  `EACCES`, `EROFS`, and unsupported-filesystem errors by immediate
  `pscku_lock_unavailable` (fail closed). Never proceed without a lock or silently
  downgrade to no synchronization.
- Keep path/key derivation, lock acquisition, and ownership checks in a small injectable
  lock package; return typed errors (`pscku_busy`, `pscku_lock_unavailable`, path,
  operation, retryable flag) instead of string-matching.
- Keep lock fds `O_CLOEXEC`; do not pass them in `ExtraFiles` to pacman or build
  children. Artifact protection across child lifetime is handled by durable pins, not
  by relying on accidental fd inheritance.
- Do not use a blocking `flock` without `LOCK_NB` and a deadline; a wedged peer must
  produce an actionable busy error, not a hung CLI.

### 7.4 Pacman lock preflight and error UX

For a pacman **mutation** (including refresh/clean/DB-reason changes; not pure queries or
print-only previews):

1. Resolve effective `DBPath`/`RootDir`/config via the same source pscku uses for the
   operation (`pacman-conf` with the same `--config`/root flags; never a second
   `pacman.conf` parser) [1][2][19]. Derive `<canonical DBPath>/db.lck`.
2. Do a read-only **no-follow metadata check** (`lstat`/equivalent) of the lock
   pathname. Any existing directory entry—regular file, symlink (including dangling),
   directory, or other—means pacman's `O_CREAT|O_EXCL` would fail. Treat it as
   `pacman_lock_busy`/unavailable and stop before requesting elevation; report the
   resolved path and say another package manager may be active or the lock may be stale.
   Do not open, follow, read, chmod, or remove it.
3. If no entry is found, acquire the pscku transaction gate (for a pscku-initiated
   mutation), re-check the lock pathname once to narrow the pscku-to-pscku race, then
   perform the short pre-launch pin/intent section and invoke pacman. This is only a
   fast-path optimization; a lock can appear immediately after any check (including
   from another user or frontend), so always run pacman and classify its lock errors.
4. On pacman lock error, classify into:
   - **`pacman_lock_busy`** for `unable to lock database`/`File exists`/an existing
     lock entry: report raw stderr, resolved lock path, "another package manager may be
     running; pscku did not modify or remove the lock", and a link/reference to the
     operator runbook. Do not retry automatically, do not run `-Sy`, do not delete.
   - **`pacman_lock_unavailable`** for permission, read-only filesystem, missing DBPath,
     or other `strerror` variants (for example `Permission denied`, `Read-only file
     system`, `No space left on device`): preserve raw stderr and path; advise
     administrator/filesystem inspection, not lock deletion.
   - **`pacman_child_signaled`** with signal number/name and a warning that a stale
     lock may remain if pacman could not clean up (for example `SIGKILL`/`SIGTERM`);
     never remove it.
5. Keep `LC_ALL=C` and `LANG=C` for deterministic classification, version the expected
   error fixtures, and treat unexpected lock-related text as failure with raw output—
   never as permission to bypass locking. Exit nonzero (preserve pacman's raw status in
   diagnostics/structured result); do not map a busy lock to "nothing to do".
6. For **read-only queries/previews**, do not preflight-fail on lock existence and do
   not acquire the transaction gate. Allow pacman to run; report any failure from
   pacman. Mark results as point-in-time/advisory. A print preview that includes a
   refresh (`-Sy...`) is a mutation of sync DBs and must follow mutation rules.

**Timeout/cancellation policy for pacman:** pscku must not impose a short command
timeout that kills an active package transaction. A mutation's elevated pacman child
may legitimately wait at an interactive prompt or download for a long time. On user
cancellation, forward/handle signals without `SIGKILL`: `pacman` handles `SIGINT`/
`SIGHUP` and can clean its lock on normal/soft exit; forced termination risks stale
lock and partial transaction. If pscku itself is killed, do not try to remove a lock or
reap/kill the still-running pacman child as a lock workaround; report/reconcile on the
next invocation. Read-only query timeouts may cancel/kill their query child safely
(they hold no database lock), but still report signal termination distinctly.

## 8. Safe stale-lock policy and operator recovery

### 8.1 pscku policy

- pscku has **no code path that deletes, truncates, renames, chmods, or creates**
  `<DBPath>/db.lck` or anything inside pacman's DBPath. It does not expose
  `--force-unlock`, does not delete after N minutes, does not rely on mtime/PID age, and
  does not probe with `flock`.
- Lock age is not evidence of staleness: source shows pacman holds the lock across
  downloads, prompts, hooks, and scriptlets [6][7]. Clock skew and suspended processes
  make age worse.
- `lslocks`/`flock` tools cannot decide pacman lock state because pacman uses a
  sentinel file, not `flock`. `fuser`/`/proc` fd inspection can be a diagnostic aid when
  run with sufficient privilege, but is not proof: non-root `fuser` may omit other
  users' descriptors, and processes in namespaces/containers can complicate observation
  [14].
- For pscku's own `flock` locks, a persistent empty file with no holder is harmless and
  should not be deleted. Process death closes descriptors and releases the kernel lock
  automatically; unsupported filesystem/lock errors fail closed rather than falling back
  to a sentinel or unguarded operation.

### 8.2 Operator runbook (documentation/UI guidance; not executed by pscku)

Use the resolved path (default `/var/lib/pacman/db.lck`, but derive it from effective
`DBPath`). Run diagnostics as an administrator; read-only checks first:

```sh
# Resolve the effective path (read-only; use same config/root flags as pacman)
pacman-conf DBPath

# Inspect the directory entry without modifying it; note file type/owner/mode
ls -l -- /var/lib/pacman/db.lck

# Check for processes with this file open; root is needed to see other users
sudo fuser -v -- /var/lib/pacman/db.lck

# Check for package-manager frontends/automation that may be waiting or active
pgrep -a -x pacman
```

Then, only after stopping package-manager automation and confirming **no** package
manager/frontend, hook, scriptlet, or libalpm process is active, ArchWiki's documented
operator recovery is to remove the stale lock explicitly [12]. Treat that as an
administrator-only action, never a pscku option:

```sh
# ONLY after confirming no package manager is using the DBPath
sudo rm -- /var/lib/pacman/db.lck
```

Caveats to surface in the runbook/UI:

- Confirm with both process/open-fd inspection and a quiesced system; a `fuser` result
  can be incomplete in restricted/namespaced environments, and a new package manager
  can start between the check and removal (unavoidable TOCTOU). Stop all launchers and
  scripts first.
- Never use `fuser -k` / kill a package manager merely to free the lock; killing a
  transaction can corrupt package state and create a worse lock/transaction recovery
  situation. `SIGKILL` cannot clean the lock and can interrupt database updates.
- If a lock is a symlink or unexpected type, do not follow or blindly `rm -rf`; inspect
  the directory entry and treat it as a host anomaly. Removing a symlink only removes
  the link, but confirming no active process/path misuse is still required.
- Removing a stale lock does **not** repair a partially committed transaction or sync
  database refresh. After recovery, follow ArchWiki/pacman guidance for the interrupted
  operation (for example completing a failed full upgrade) and use read-only checks;
  pscku must not claim rollback or automatic repair.
- pscku errors should not instruct users to "just delete" the lock. They should state
  that pscku left it untouched, that another package manager may be active or the lock
  may be stale, and direct an administrator to verify processes/open fds before any
  manual removal.

## 9. Crash-release summary

| Event | pscku-owned `flock` locks | Pacman `db.lck` | State/cache data |
|---|---|---|---|
| Normal pscku completion | Release/close fds; persistent files remain | Released by normal pacman exit | Atomic temp+fsync+rename completed under short locks |
| pscku killed/crash/SIGKILL | Kernel closes fds and releases locks when last descriptor closes; persistent files harmless | If pacman child still running, lock stays held/open until child exits; if child was killed/crashed, sentinel may remain | In-flight temp writes/partial temp files not visible as committed; next recovery runs under exclusive cache lock; durable state preserves last valid snapshot |
| Pacman child killed by `SIGKILL`/power loss/`SIGTERM` | pscku gate releases with pscku | Sentinel may remain; no pscku cleanup | Host package DB may need pacman/operator recovery; pscku reconciles only via read-only pacman queries |
| Pacman receives `SIGINT`/`SIGHUP` | pscku parent sees exit status | Soft handler sets interrupt during commit or calls `alpm_unlock` then `_Exit`; usually removes lock | Transaction may be partially completed; pacman reports/recovery needed as appropriate |
| pscku process dies after spawning pacman | pscku gate released (unless child inherited fd, which we deliberately prevent); pacman remains authoritative | Child keeps sentinel until it exits; next pscku sees busy instead of racing | Durable pin/lease may remain; safe space retention, not deletion |

## 10. Deterministic fixture and concurrency test scenarios

All scenarios below are **proposed** and run only with temporary paths, fake
`pacman`/`pacman-conf`, and test helper processes. They must not invoke real pacman
mutations, delete a host lock, require root, use `time.Sleep`, or contact the network.
Use `t.TempDir()` per test, fixed fixture metadata, pipes/FIFOs/channels/barriers for
ordering, and injectable lock/clock seams; run race-sensitive tests with
`go test -race -count=1 -shuffle=on`. Fixtures record pacman version (`7.1.0`),
locale (`LC_ALL=C`), command, capture date, and whether derived from source or captured;
a drift test checks fixture hashes. Test helper subprocesses use the Go test-binary
re-exec pattern or framework-provided subprocess harness, never an external package
manager.

| ID | Scenario / setup | Deterministic control | Required assertions |
|---|---|---|---|
| L1 | Lock path resolution: fake `pacman-conf DBPath` returns custom `/tmp/.../db` with and without trailing slash, symlinked path, and custom `--config`/root fixture | Fake `pacman-conf` + temp dirs/symlink; no real pacman | Lock path is `<canonical realpath(DBPath)>/db.lck`; pscku txn gate key is identical for equivalent representations; error text prints resolved path, never hardcoded `/var/lib/pacman/db.lck`; relative/missing DBPath is rejected as configuration error. |
| L2 | Preflight lock-present: create temp sentinel/lock entry (regular file, symlink, directory variants) at temp DBPath `db.lck` | Temp filesystem; no real pacman; no removal by production code | Mutation fails `pacman_lock_busy` before elevation; entry's inode, mode, content, mtime unchanged; no fake pacman call; no `rm`; no `-Sy`; error mentions operator recovery and that pscku did not modify it. Read-only/preview commands are not blocked by this preflight. |
| L3 | Pacman lock failure from runner (lock absent at preflight, appears before child): fake runner returns 7.1.0 transaction lock stderr (`failed to init transaction (unable to lock database)`, `could not lock database: File exists`, remove-hint lines) and exit 1 | Fake `Runner` captures exact argv/env/calls; deterministic scripted response; include fixture with custom lock path | Classified `pacman_lock_busy`; raw stderr preserved; no retry (exactly one pacman call), no elevation after lock error, no `-Sy`, no unlock helper called; temp lock entry untouched. |
| L4 | Refresh lock failure: fake `-Sy`/`-Fy` returns `failed to synchronize all databases (unable to lock database)` exit 1; separate case returns `Permission denied` / `Read-only file system` | Fake runner scripted fixtures; inspect type by exit+stderr | First maps to busy; permission/RO map to `pacman_lock_unavailable`; error guidance never suggests deleting a lock for permission errors; raw status preserved; no retries/deletes. |
| L5 | Preview/read-only while lock exists: temp sentinel present; fake runner succeeds for `-Sp`, `-Q`, `-Ss`; mutation route fails | Temp sentinel + fake runner; recorded lock states | Queries/previews run without waiting or preflight failure; transaction gate is not acquired for pure read; sentinel unchanged; preview result is labeled advisory (no mutation authorization assertion). |
| L6 | Concurrent pscku mutations same DBPath: two built pscku processes share temp `XDG_STATE_HOME`/cache and fake pacman; process A acquires txn gate then fake pacman blocks on a FIFO/pipe until test releases it | Barrier via FIFO/pipe; no sleeps; same binary env except operation args | Exactly one fake pacman invocation at a time; B fails fast `pscku_busy` before elevation/pacman; after releasing A, B can succeed on retry; neither lock file removed; gate file inode remains. |
| L7 | Cross-user/foreign gate bypass + pacman sentinel contention: two pscku processes use different temp state roots (so different pscku gates) but same temp DBPath; fake pacman helper enforces `O_CREAT|O_EXCL` temp `db.lck` and blocks while holding it | Helper subprocess (Go/Python fake, not real pacman) with pipes; deterministic start/stop markers | One fake pacman gets sentinel; other returns scripted lock-busy fixture; neither deletes/replaces sentinel; illustrates pacman lock is final authority independent of pscku gates. |
| L8 | External live sentinel: fake child creates temp `db.lck`, signals ready, holds open fd; pscku mutation attempt; then child closes/unlinks normally | Pipe/ready byte; single-threaded event sequence | pscku refuses busy, does not open/delete sentinel; after release, retry succeeds; `fuser`-equivalent fd check in fixture observes open descriptor while held. |
| L9 | Stale sentinel without holder: precreate empty `0000`/`0600` temp `db.lck`, no process; pscku mutation fails; test harness separately removes temp sentinel; retry succeeds | Temp filesystem; harness explicitly performs the simulated operator removal, not production code | pscku refuses and leaves inode/size/mtime unchanged across attempts; no age-based deletion even with old mtime via injected clock; explicit harness removal demonstrates recovery without touching host. |
| L10 | Child forced death leaves sentinel: fake pacman helper creates temp lock, signals ready, then is killed with `SIGKILL`; pscku reports child signaled; next pscku attempt fails busy | Wait for ready via pipe, send `SIGKILL`, wait/reap deterministically | Child signal classification distinct; stale-lock warning; sentinel still exists unchanged; no automatic recovery/deletion by pscku. |
| L11 | pscku parent crash while child continues: fake pacman holds temp sentinel; kill pscku parent; verify pscku advisory gate is released; child still holds sentinel; new pscku gets busy; release child normally (removes its temp sentinel); retry succeeds | Helper process + control FIFO to keep child alive after parent kill; wait via process handles | Kernel releases parent's flock; persistent pscku lock file remains harmless; pacman sentinel still blocks new mutation; no pscku deletion; clean child handoff works. |
| L12 | `flock` semantics and crash release: helper process opens/acquires exclusive/shared lock on temp lock file, signals ready; parent nonblocking attempt conflicts; kill helper with `SIGKILL`/close all fds; parent acquires | Re-exec test helper or lock package injected with real temp files; pipes for ordering; no host locks | Shared/shared coexist; shared/exclusive conflicts; duplicate separate opens in one process conflict while duplicated fd shares lock; `O_CLOEXEC` fd absent in spawned helper; after helper death/close lock is acquirable; file remains same inode (no unlink/recreate). |
| L13 | Timeout/error/cancellation injection: lock ops wrappers simulate `EINTR`, `EWOULDBLOCK`, `ENOLCK`, `EOPNOTSUPP`, `EROFS`; context canceled immediately; fake clock/timer advances deadline deterministically for the 2s short-lock default | Injectable lock syscall wrapper, fake clock/timers, immediate-cancel context; no real `time.Sleep` | `EINTR`/`EWOULDBLOCK` retried within deadline; deadline yields `pscku_busy` with no hang; unsupported errors fail closed `pscku_lock_unavailable`; no undelete/bypass; cancellation returns promptly and preserves old state; no tight timing assertions. |
| L14 | Lock file security: temp `locks/` with symlink, FIFO, directory, wrong owner/mode, or group/world-writable parent; also lock file mode check after creation | Temp dirs with controlled modes; test runs as non-root; ownership seams where needed | Symlink rejected via `O_NOFOLLOW` (ELOOP) without touching target; non-regular/unsafe dirs rejected; created lock file is regular `0600`; failure does not unlink pre-existing object or bypass locking. |
| L15 | Ordering/GC/pin and deadlock stress: instrument lock manager to record acquisition stack; exercise shared cache + state pin, source lock, GC exclusive, transaction gate, build gate; run concurrent operations with barriers under `-race` | Instrumented lock registry and fake lock ops; channels/barriers; context deadlines as failure detector | Order always cache shared -> one inner resource/state; transaction gate may be outermost only around short cache-shared -> one-inner pre/post-launch sections, with all state/cache locks released before fake pacman starts; build gate never nested with transaction/cache/state locks; no opposite-order nesting; no self-flock conflict; GC skips while shared held; durable pin prevents GC eviction during simulated long pacman handoff; no deadlock under repeated runs. |
| L16 | State/cache crash consistency and concurrency: N test processes update state/append audit under state lock with barrier; inject failure at temp-write/fsync/rename/state-commit points during recovery; kill a writer mid-critical-section | Helper subprocesses + barrier; fault-injection filesystem wrapper; injected crash via helper exit/SIGKILL | Serialized updates yield valid strict JSON with no lost update; failure leaves old valid state visible and temp cleaned/recovered under exclusive cache lock; crash releases flock automatically; no partial file visible; recovery does not delete durable state/pins. |
| L17 | Build serialization: two helpers build same pkgbase (temp cache/state, fake `makepkg` helper blocking on pipe), and two different pkgbases concurrently; one build killed mid-way | Fake builder/helper only (no real makepkg/pacman), pipes, temp workspaces | Same-pkgbase second build is `pscku_busy` (or documented bounded outcome); different pkgbases can run concurrently; workspaces unique `0700`; build lock releases on crash; no pacman transaction invoked while build gate held; no cache lock held across long build. |
| L18 | Static/contract guard: lock module exposes no unlink/remove/rename/chmod/write API for pacman lock path; fake runner contract asserts no mutation of lock; source-derived fixtures hash-match and unknown lock-like diagnostics fail closed | Go unit/architecture test + fixture drift test; fake `Runner`/filesystem wrappers | No production call can delete/create/chmod the resolved pacman lock path; exactly one pacman invocation per failure; error fixtures classified; unexpected lock text produces non-success with raw output and no lock removal. |

Optional real-pacman coverage, if ever added, belongs only in the existing disposable
unprivileged/privileged container suites described in `test-strategy.md` [18]; it must use
temporary DBPath/config/root trees, never mount host `/var/lib/pacman` or remove a host
lock, and remains opt-in behind explicit guards. This research did not run such tests.

## 11. Limitations and open questions

- **`pacman(8)` does not document `db.lck`.** The lifecycle claims are from v7.1.0
  source, ArchWiki operator guidance, upstream README/tests, and companion pscku
  research [17][18]; older or derivative
  pacman versions may differ in messages or edge behavior. Record the tested pacman
  version and keep contract fixtures version-labeled.
- **No live lock contention or transaction probe was run on the host** (by task
  constraint). Error-message fixtures in the test plan should be re-captured in a
  disposable container when possible; until then, mark them source-derived. Local
  read-only observation confirmed the lock path and clean host state.
- **A sentinel cannot be made crash-safe by pscku.** Only changing pacman/libalpm itself
  could do that; pscku must not patch or wrap pacman's lock semantics. The sentinel's
  stale-lock risk is inherent and handled by operator recovery.
- **pscku's transaction gate is per user/state root and advisory.** It cannot exclude
  other users, root, `paru`/`yay`/`pamac`, scripts, or directly linked libalpm tools;
  pacman's lock remains the cross-process/cross-user authority.
- **Operator `fuser` checks are not omniscient.** Privilege restrictions, namespaces,
  containers, or moment-in-time races can hide/miss activity; the runbook must demand
  quiescing package management first and must not automate removal.
- **Network filesystems are out of scope for writable pscku state/cache** (consistent
  with existing cache design), and pacman's own sentinel is also unreliable on
  filesystems without working `O_EXCL` semantics (notably older NFS cases documented in
  `open(2)`) [13]. Do not attempt to add pscku locking workarounds for unsupported DBPath
  filesystems.
- **Whether pscku runs as root or elevates pacman via `sudo`/`doas`** affects where the
  per-user advisory transaction gate lives, but not correctness of pacman's lock. Root
  pscku must use root-owned state/cache or an explicit admin path; never silently reuse
  a normal user's lock/state roots. A system-wide advisory gate was not proposed; if
  needed later, it needs its own security/ownership design.
- **A future direct `libalpm` backend** would inherit the sentinel behavior and must
  obey the same rules: do not nest `alpm_db_update()` with an active transaction (the
  implementation has one `lockfd` per handle and `_alpm_handle_lock()` returns success if
  already locked, while `alpm_db_update()` unconditionally unlocks at cleanup [5][7]),
  do not delete locks, and release `alpm_trans_release()`/`alpm_release()` on all
  paths. The CLI-wrapper decision in `pacman-backend.md` avoids this extra surface for
  now.

## 12. Sources

All URLs were accessed on **2026-12-20**. Source citations use the pinned `v7.1.0` tag;
the `master` check is noted explicitly.

1. Arch Linux manual, `pacman(8)` (v7.1.0): <https://man.archlinux.org/man/pacman.8.en>; source `doc/pacman.8.asciidoc` at tag `v7.1.0`: <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/doc/pacman.8.asciidoc>.
2. Arch Linux manual, `pacman.conf(5)` (v7.1.0): <https://man.archlinux.org/man/pacman.conf.5.en>; source `doc/pacman.conf.5.asciidoc`: <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/doc/pacman.conf.5.asciidoc>.
3. pacman upstream repository, tag `v7.1.0` (annotated tag object `208ff2b57e49f2851ce7bca5ac9090c6cb8aa746`, commit `5683f8477a0afcc6b331766175a83445b2dcfe89`): <https://gitlab.archlinux.org/pacman/pacman/-/tree/v7.1.0>.
4. pacman source, `lib/libalpm/alpm.c` (v7.1.0): lockfile path construction in `alpm_initialize()`, `alpm_release()` cleanup: <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/alpm.c>.
5. pacman source, `lib/libalpm/handle.c` (v7.1.0): `_alpm_handle_lock()` `open(..., O_CREAT|O_EXCL, 0000)`, `alpm_unlock()` close/unlink, `_alpm_handle_unlock()`, path canonicalization: <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/handle.c>.
6. pacman source, `lib/libalpm/trans.c` (v7.1.0): `alpm_trans_init()` lock acquisition, `alpm_trans_commit()` NOLOCK assertion, `alpm_trans_interrupt()`, `alpm_trans_release()`: <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/trans.c>.
7. pacman source, `lib/libalpm/be_sync.c` (v7.1.0): `alpm_db_update()` lock/unlock around sync database download/validation: <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/be_sync.c>.
8. pacman source, `src/pacman/util.c` (v7.1.0): `trans_init()`/`trans_init_error()` lock messages, `trans_release()`, `sync_syncdbs()` and "failed to synchronize all databases" message: <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/util.c>.
9. pacman source, `lib/libalpm/alpm.h` (v7.1.0) and `lib/libalpm/alpm.h` on `master` commit `2662c21aca7db39fcb3e4d33f96c6acd3aea18e2`: error codes (`ALPM_ERR_HANDLE_LOCK`, `ALPM_ERR_TRANS_NOT_LOCKED`), `ALPM_TRANS_FLAG_NOLOCK`, lockfile docs, `alpm_unlock()` signal-safety note: <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/alpm.h>; master at commit `2662c21aca7db39fcb3e4d33f96c6acd3aea18e2`: <https://gitlab.archlinux.org/pacman/pacman/-/raw/2662c21aca7db39fcb3e4d33f96c6acd3aea18e2/lib/libalpm/alpm.h>.
10. pacman source, `src/pacman/pacman.c`, `src/pacman/sighandler.c`, `src/pacman/sync.c`, `src/pacman/remove.c`, `src/pacman/database.c`, `src/pacman/files.c`, `src/pacman/query.c`, `src/pacman/conf.c` (v7.1.0): `--print` NOLOCK setup, verbose `Lock File` output, signal handlers, transaction calls, operation paths, `--sysroot` path prepending:
    - <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/pacman.c>
    - <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/sighandler.c>
    - <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/sync.c>
    - <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/remove.c>
    - <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/database.c>
    - <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/files.c>
    - <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/query.c>
    - <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/conf.c>
11. pacman source on upstream `master` at commit `2662c21aca7db39fcb3e4d33f96c6acd3aea18e2` (committed 2026-12-13): `lib/libalpm/trans.c` and `lib/libalpm/handle.c` lock logic checked against v7.1.0; no locking changes observed: <https://gitlab.archlinux.org/pacman/pacman/-/raw/2662c21aca7db39fcb3e4d33f96c6acd3aea18e2/lib/libalpm/handle.c> and <https://gitlab.archlinux.org/pacman/pacman/-/raw/2662c21aca7db39fcb3e4d33f96c6acd3aea18e2/lib/libalpm/trans.c>.
12. ArchWiki, `Pacman`, section "Failed to init transaction (unable to lock database)" error, revision `892327` (2026-12-18T09:54:29Z; community-maintained): <https://wiki.archlinux.org/title/Pacman#%22Failed_to_init_transaction_(unable_to_lock_database)%22_error>; raw source: <https://wiki.archlinux.org/title/Pacman?action=raw>.
13. Linux man-pages project, `flock(2)` (man-pages 6.20, 2026-02-08): advisory locking, open-file-description semantics, release on close/process exit, non-atomic conversion, NFS/SMB details, deadlock detection: <https://man7.org/linux/man-pages/man2/flock.2.html>.
14. Linux man-pages project, `fuser(1)` (psmisc 2022-11-02): identifies processes using files/sockets; `open file`/`open file for writing` access; partial information without privileges/namespaces: <https://man7.org/linux/man-pages/man1/fuser.1.html>.
15. Linux man-pages project, `open(2)` and `unlink(2)`: `O_CREAT|O_EXCL`/symlink behavior, `O_CLOEXEC`, `O_NOFOLLOW`, NFS caveats; unlink name/inode semantics: <https://man7.org/linux/man-pages/man2/open.2.html>, <https://man7.org/linux/man-pages/man2/unlink.2.html>.
16. Arch Linux manual, `libalpm_handle(3)` and `libalpm_trans(3)` (documented libalpm API, including the stale init-time lockfile comment noted in Section 2): <https://man.archlinux.org/man/libalpm_handle.3.en>, <https://man.archlinux.org/man/libalpm_trans.3.en>.
17. pacman source, `README` and `test/pacman/pmtest.py` (v7.1.0): default `<dbpath>/db.lck` description and upstream test-harness leftover-lock check/cleanup in disposable test root: <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/README>, <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/test/pacman/pmtest.py>.
18. Companion pscku research: `docs/research/pacman-backend.md`, `docs/research/cache-offline.md`, `docs/research/minimal-runtime.md`, `docs/research/repo-index.md`, `docs/research/test-strategy.md` (local repository, read 2026-12-20) for existing CLI/elevation, cache/state locking, and test-isolation decisions referenced in this design.
19. Arch Linux manual, `pacman-conf(8)` (resolved configuration values, including `DBPath`/`--config`): <https://man.archlinux.org/man/pacman-conf.8.en>.
