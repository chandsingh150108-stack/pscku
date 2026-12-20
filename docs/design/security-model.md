# pscku security model

**Status:** Planning / design contract, dated 2026-12-20. This document specifies
security requirements for a future implementation. The repository currently has no
production Go packages, helper binary, or test suite; none of the tests described
below have been implemented or run. This is not a vulnerability assessment of
existing code.

**Scope:** End-to-end threat model and security requirements for pscku across
official repositories, external signed sources, AUR, build workspaces, archives,
desktop integration, state/config/logging, and the elevation boundary.

**Related documents:** This model synthesizes and sets requirements over the
subsystem contracts in `docs/research/`. Detailed wire formats, schemas, command
mappings, and fixture layouts remain owned by those documents:

- [privilege-boundary.md](../research/privilege-boundary.md),
  [pacman-backend.md](../research/pacman-backend.md),
  [pacman-locking.md](../research/pacman-locking.md)
- [aur-workflow.md](../research/aur-workflow.md),
  [build-sandbox.md](../research/build-sandbox.md),
  [build-cache.md](../research/build-cache.md)
- [external-sources.md](../research/external-sources.md),
  [signatures.md](../research/signatures.md),
  [repo-index.md](../research/repo-index.md),
  [repo-precedence.md](../research/repo-precedence.md)
- [filesystem-safety.md](../research/filesystem-safety.md),
  [cache-offline.md](../research/cache-offline.md),
  [config-format.md](../research/config-format.md)
- [x11-xfce.md](../research/x11-xfce.md),
  [wayland.md](../research/wayland.md),
  [desktop-metadata.md](../research/desktop-metadata.md)
- [logging-privacy.md](../research/logging-privacy.md),
  [hooks-policy.md](../research/hooks-policy.md),
  [transactions.md](../research/transactions.md),
  [recovery-model.md](../research/recovery-model.md),
  [test-strategy.md](../research/test-strategy.md),
  [minimal-runtime.md](../research/minimal-runtime.md)

Where documents describe different evolution stages, the stricter security
boundary applies:

1. The **fixed, validating, root-owned helper** in `privilege-boundary.md` is the
   only privileged pscku component. Generic "re-exec pacman through sudo/doas"
   seams in earlier backend/runtime notes do not authorize a direct `sudo pacman`
   rule, and `pkexec`/`sudo` do not validate arguments.
2. Official transaction verification, `SigLevel`, keyring, hook, and sandbox policy
   are delegated to the host's `pacman` under administrator configuration.
   pscku never weakens or replaces them.
3. Local package-file installation (`pacman -U`, including AUR/external artifacts)
   is **deferred** until a root-owned staging and root-side verification design
   exists. No unprivileged path or cache file may be handed to root `pacman` in v1.
4. The configuration schema in `config-format.md` is closed: security-relevant
   command paths, signature bypasses, and helper paths are not user-configurable
   fields.

The key words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** are normative
requirements for implementation and review.

## 1. Security objectives and non-goals

### Objectives

- Keep all parsing, networking, AUR review, builds, cache/state handling, and
  desktop helpers unprivileged. Elevate only a narrowly validated package
  transaction.
- Treat every package name, URL, JSON document, `.SRCINFO`, `PKGBUILD`, archive,
  database field, child-process output, path, and environment value as untrusted
  input until validated at the boundary that consumes it.
- Preserve package origin, integrity, and signature policy from source retrieval
  through cache use and through root-side package enforcement.
- Prevent filesystem escape, symlink/hardlink traversal, TOCTOU substitution,
  archive resource exhaustion, and unsafe file modes/xattrs during pscku-owned
  extraction, staging, and caching.
- Protect passwords, credentials, private metadata, and user logs from appearing
  in argv, environment, files, notifications, errors, diagnostics, or telemetry.
- Make configuration, cache, state, approvals, and advisory locks fail closed under
  corruption, races, crashes, and concurrent invocations without taking ownership
  of pacman's database or lock.
- Produce deterministic, offline, non-root security tests with explicit assertions
  for every high-risk boundary.

### Non-goals and accepted residual risks

- **Root-equivalent package contents.** A trusted signed package, or an explicitly
  installed package, can run maintainer scriptlets and hooks as root and can
  persist code. Signature and review checks reduce trust decisions; they cannot
  sandbox an installed package.
- **Compromised trust anchors.** A compromised trusted signing key, administrator
  account, elevation policy, or helper binary defeats the corresponding trust
  boundary. Offline key revocation may also be stale; no CRL/OCSP or transparency
  service is assumed.
- **Same-UID adversaries.** File permissions protect user data from other local
  users and from root adopting user state; they do not protect a user's cache,
  state, config, logs, or process memory from malware running as that same user.
- **Kernel/hardware compromise.** Namespaces, seccomp, cgroups, and fd containment
  are not a defense against a kernel/container escape, compromised firmware,
  malicious device, or physical attacker.
- **Transaction atomicity/rollback.** pacman transactions, hooks, and scriptlets
  are not atomically rolled back by pscku. pscku records intent and assists
  reconciliation; it does not claim transactional rollback.
- **Complete privacy deletion.** Backups, snapshots, copy-on-write storage, swap,
  and SSD wear levelling may retain deleted data; pscku can bound retention and
  remove its own files but cannot guarantee physical erasure.
- **Denial of service is reduced, not eliminated.** Resource limits bound pscku's
  own parsing/download/extraction and provide sandbox limits where the host
  supports them; a privileged local user or upstream outage can still deny service.

## 2. Assets

| ID | Asset | Why compromise matters |
| --- | --- | --- |
| A1 | System root filesystem, installed binaries/configuration, `/usr`, `/etc`, `/boot` | A malicious package, hook, scriptlet, traversal, or wrong root path can persist root code or break the system. |
| A2 | Pacman local database, sync databases, package cache, `db.lck`, log, and keyring (`/var/lib/pacman`, configured `CacheDir`, `/etc/pacman.d/gnupg`, `/etc/pacman.conf`) | These determine installed state, package authenticity policy, locks, and admin transaction history. pscku reads resolved values but must not corrupt or weaken them. |
| A3 | Repository metadata, package archives, external manifests/signatures, and AUR repositories | Tampered metadata/artifacts or stale signed data can select or install attacker-controlled software. |
| A4 | User files, shell/home configuration, SSH/GPG agents, keyrings, tokens, and desktop session | An unsandboxed build or hijacked helper can read, exfiltrate, or modify them. |
| A5 | Authentication secrets: passwords, PAM/polkit credentials, askpass output, session/agent state | Disclosure permits unauthorized elevation or account compromise. |
| A6 | pscku configuration, approvals/review records, accepted source revisions, pins, journals, locks, cache/quarantine | Tampering can bypass human review, roll back source freshness, poison future builds/installs, corrupt state, or evade locking. |
| A7 | pscku workspaces, build logs, diagnostics, telemetry-off state, and crash artifacts | These may contain source code, package names, paths, usernames, credentials, or other private data. |
| A8 | Privileged helper executable, askpass helper, and administrator elevation policy (sudoers/doas/polkit) | These files are the authority boundary; if writable or over-broad, least privilege is lost. |
| A9 | Availability: disk/inodes, memory/CPU/PIDs, terminal integrity, and network capacity | Archive bombs, log floods, fork bombs, lock holding, or blocking helpers can exhaust resources or corrupt interactive output. |

## 3. Actors and trust assumptions

| Actor | Trust assumption and capabilities |
| --- | --- |
| Invoking unprivileged user and same-UID processes | **Untrusted at the privilege boundary.** Controls CLI input, environment, cwd, user files, cache/state, and terminal. Same-UID processes can alter user-owned files before/after checks. |
| Other local users/processes | **Untrusted.** May read group/world-readable files, create symlinks/hardlinks in shared or misconfigured directories, predict temp names, or race pathname resolution. |
| Remote mirrors, AUR, external sources, upstream servers | **Untrusted until authenticated under policy.** Control JSON, URLs, metadata fields, archives, Git files, and TLS endpoints; TLS and signatures/checksums are defense-in-depth layers, not blanket trust. |
| AUR/external package maintainers and package contents | **Untrusted executable/install content.** `PKGBUILD`, patches, `.install`, hooks, units, and binaries may execute at build or root-install time. |
| Local authenticated user | **Untrusted until validated.** Chooses reviewed packages and approves installation; their selections still pass through the fixed helper grammar and pacman policy. |
| Local administrator | **Trusted to configure host policy**, including pacman, keyring, helper/askpass paths, sudo/doas/polkit, and sandbox templates. Misconfiguration (for example `NOPASSWD`, `TrustAll`, `env_keep`, `yes`, or broad sudoers wildcards) can collapse a boundary; pscku does not auto-repair it. |
| Elevation/authentication stack (sudo, doas, pkexec, PAM, polkit, agents) | **Trusted only when configured correctly and invoked through fixed paths.** It authenticates the caller and launches the helper; it is not an argument validator. |
| Fixed root-owned pscku helper | **Trusted minimal TCB.** Parses a closed request grammar, validates operands independently, writes fail-closed audit, and executes one fixed pacman command. It must not import network/AUR/build/GUI logic. |
| `pacman` / libalpm and administrator-provided sandbox tools (`bwrap`, configured external builder) | **Trusted to enforce their own configured policy** (signatures, keyring, db lock, hooks, download sandbox; namespaces/seccomp/cgroups). Accepted packages/scripts remain root-equivalent or build-user-equivalent. |
| Desktop helpers and session environment (`notify-send`, `zenity`, TTY, D-Bus/display variables) | **Environment hints are untrusted; executable paths must be compiled/fixed and trusted.** Helpers are short-lived and may fail silently for non-critical notifications. |
| Linux kernel and local filesystem | **Trusted to enforce syscalls, ownership, fd resolution, mounts, and file modes** when available. pscku must fail closed if required containment/locking primitives are unavailable, not rely on optional sysctls. |

## 4. Trust boundaries and data flow

```text
 [Untrusted network: official mirrors, AUR RPC/Git, external manifests/sources]
                 |  untrusted bytes, TLS endpoint, JSON, Git objects, archives, URLs
                 v
 +--------------------------------------------------------------------------------+
 | Unprivileged pscku process (normal user UID)                                   |
 |  CLI/config -> validation -> resolution/planning -> AUR review/build           |
 |  archive/intake -> cache/state -> logs/desktop helpers -> elevation client     |
 |  No root, no setuid, no shell, no inherited secrets, no trusted user paths     |
 +------------------|---------------------------------|---------------------------+
                    | closed validated request         | GUI/TTY prompt or pipe
                    v                                 v
 [Admin-configured elevation: sudo/doas/pkexec]   [Fixed askpass/TTY/polkit UI]
                    | launches only helper path        | secret stays in pipe/agent
                    v                                 |
 +--------------------------------------------------------------------------------+
 | Fixed root-owned, non-setuid helper (minimal TCB)                              |
 |  re-validate action/targets -> audit -> exec fixed /pacman path, argv, fixed env |
 +------------------------------------------|-------------------------------------+
                                            v
 [Root pacman/libalpm: configured repos/keyring/SigLevel/DownloadUser/sandbox]
   reads root-owned config/DB/cache, acquires db.lck, downloads, verifies,
   extracts package, runs hooks/scriptlets as root
                                            |
                                            v
 [System root filesystem, package DB, pacman log, package-provided root code]
```

Additional boundaries:

| Boundary | Crossing rule |
| --- | --- |
| B1 Network/AUR/external source -> pscku parsers | Bytes are untrusted until authenticated under the source's policy and validated with bounded parsers. Valid signature does not make malformed/oversized structures safe. |
| B2 User input/env/config/cwd -> planning and children | Validate into typed values; never construct shell strings; freeze config once; pass only allowlisted environment and explicit argv. |
| B3 Unprivileged orchestration -> elevation | Only the fixed helper may be launched. Pass action and validated targets, never raw pacman flags, file paths, URLs, config overrides, or caller environment. Authentication stays inside sudo/doas/polkit. |
| B4 Helper -> root pacman -> root filesystem | Helper is already root, uses fixed absolute executable, fixed minimal env/cwd, `--` before operands, and leaves pacman policy/lock verification intact. Package installation remains root-equivalent for package contents. |
| B5 AUR/source/archive -> build workspace/sandbox | Materialize reviewed snapshot into a fresh private directory; run untrusted build code only unprivileged in the sandbox; no host home/sockets/secrets; outputs are untrusted until validated. |
| B6 Untrusted fields -> terminal/logs/diagnostics | Allowlist schema and fixed message templates; escape/strip controls and ANSI; redact secrets and private paths; never log raw argv/env/body/child streams by default. |
| B7 User cache/state -> privileged consumer | Root must never trust a user-writable path or a prior unprivileged verification. In v1 the helper accepts no local package path; future local install must stage and re-verify bytes in root-owned storage. |
| B8 Admin config/keyring/policy -> pscku | Read effective values (for example via `pacman-conf`, read-only) and never modify them. User config cannot override admin trust/policy or security-sensitive executable paths. |

### Untrusted input summary

pscku MUST validate all of the following at the consuming boundary:

- Package/base/repository names, version constraints, search terms, target lists.
- URLs, origins, redirects, DNS answers, HTTP headers, content lengths, and
  downloaded bytes, including JSON RPC envelopes, signed manifests, `.SRCINFO`,
  repository `.db`/`.files`, and archive metadata.
- `PKGBUILD` and all other AUR repository files, patches, `.install` scripts,
  hooks, symlinks, and Git object/tree contents.
- Local files, symlinks, mounts, file types, owners, modes, xattrs/ACLs, and
  directory entries under workspaces/cache/state/build inputs.
- Environment variables, desktop/session variables, cwd, TTY input, helper output,
  child exit status, stdout/stderr, and log records read back from disk.
- Config files, includes, profile selections, and allowlisted environment overrides.

## 5. Prohibited practices

These are explicit MUST NOT requirements. Any implementation or test fixture that
does one of these is a security defect, not a compatibility trade-off.

1. **MUST NOT** run `makepkg`, arbitrary `PKGBUILD` code, AUR review/parsing, or
   pscku orchestration as root/euid 0. Builds are for a normal unprivileged user in
   a sandbox; installation is a separate, explicitly approved transaction.
2. **MUST NOT** elevate `makepkg`, `git`, a package build, a shell, or the whole
   pscku process. The fixed helper is the only privileged pscku component and has
   no build or local-package-path action.
3. **MUST NOT** invoke a shell (`sh -c`, `bash -c`, `eval`, command concatenation,
   globbing) for orchestration, helper construction, build commands, Git, pacman,
   or desktop helpers. Use explicit argv arrays and `--` before pacman operands.
4. **MUST NOT** pass a password, token, key, askpass value, or proxy credential in
   argv, environment variables (including child environments), files, logs,
   notifications, diagnostics, or telemetry. Do not use `sudo -S`. Passwords stay
   in the administrator-configured elevation tool/agent/fixed askpass pipe.
5. **MUST NOT** run a build or elevated command with inherited unsafe environment
   variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `GCONV_PATH`, `BASH_ENV`,
   `ENV`, `PYTHON*`, `PERL*`, `MAKEPKG_CONF`, `PACMAN_AUTH`, caller `HOME`/`TMPDIR`,
   `SUDO_*`, inherited `SUDO_ASKPASS`, `SSH_AUTH_SOCK`, tokens, or unvalidated
   proxy settings). Construct child environments from an allowlist.
6. **MUST NOT** locate a privileged executable through caller `PATH`, cwd, or a
   user-writable directory. Use fixed root-owned absolute paths; do not pass
   `--keep-cwd`, `-E`, `keepenv`, `SETENV`, `env_keep`, or arbitrary `--config`,
   `--root`, `--dbpath`, `--hookdir`, `--gpgdir`, `--cachedir`, `--logfile`, or
   local package paths to the helper.
7. **MUST NOT** weaken or bypass package verification: no automatic `SigLevel`,
   `LocalFileSigLevel`, keyring, download-sandbox, dependency (`--nodeps`),
   `--overwrite`, `--dbonly`, `--noscriptlet`, `--noconfirm` pass-through, or
   makepkg integrity bypass (`--skipinteg`, `--skipchecksums`, `--skippgpcheck`).
8. **MUST NOT** delete, replace, or take over `/var/lib/pacman/db.lck`; never retry
   an uncertain package transaction, kill an active root pacman transaction, or
   fall back to a broader elevator/authentication method after denial/cancel.
9. **MUST NOT** extract untrusted archives into an existing shared directory,
   cache/state root, build root, or system root, follow symlinks while extracting,
   or apply archive-provided UID/GID/modes/setuid/capabilities/xattrs/ACLs.
10. **MUST NOT** derive filesystem paths directly from untrusted package names,
    filenames, URLs, source IDs, or metadata; use fixed layouts or validated keys.
11. **MUST NOT** treat user cache/state/config as root-trusted, adopt a user path
    in root, or log raw secrets/credentials/source contents/environment dumps.
12. **MUST NOT** auto-upload telemetry/diagnostics, enable telemetry by default, or
    make network access in explicit offline mode.

## 6. Security requirements

### 6.1 Privilege separation and elevation

- **PRIV-01 — Unprivileged default.** Read-only queries, previews, AUR metadata
  review, source fetching, builds, cache maintenance, and logging run under the
  invoking user. Read-only paths never invoke elevation. Mutating/build modes
  invoked with euid 0 MUST fail closed with guidance to run unprivileged; root
  orchestration must not read/adopt user config, cache, state, or logs.
- **PRIV-02 — Single minimal privileged component.** A separate root-owned,
  non-setuid/setgid helper is the only privileged pscku executable. It contains
  only request parsing, independent validation, audit, and execution of one fixed
  pacman command. It MUST NOT import or embed AUR/network/archive/build/GUI code or
  trust a caller-side parser verdict. Admin policy targets only this helper.
- **PRIV-03 — Closed request grammar.** The helper accepts a versioned, closed
  action set only: install targets, remove targets, and full upgrade (no operands)
  in v1. Package-name/repository/constraint tokens follow the documented grammar.
  It rejects raw options, extra operands, paths, URLs, local `-U`, bare `-`,
  leading `-`/`.`, control characters, whitespace outside grammar, shell
  metacharacters, empty/oversized inputs, non-root invocation, and unknown fields.
  Caller-supplied `--noconfirm` is not accepted in v1.
- **PRIV-04 — Fixed execution policy.** The helper constructs argv from constants
  and validated operands, inserts `--` before operands, invokes a fixed root-owned
  pacman path, sets cwd `/`, closes unnecessary descriptors, and builds a minimal
  allowlisted child environment from administrator policy. No shell, no user
  `PATH`, no caller `TMPDIR`/`HOME`, no caller proxy credentials, no caller-open
  file descriptors beyond pacman's required TTY streams.
- **PRIV-05 — Authentication stays external.** Sudo/doas/pkexec and PAM/polkit
  authenticate the caller before the helper runs. The helper never prompts for,
  reads, stores, or retries passwords and refuses to run unless euid 0. No pscku
  or helper setuid bits, `NOPASSWD`/polkit `yes` defaults, generic `ALL` rules, or
  direct `pacman` sudo rules are part of the design.
- **PRIV-06 — Fail closed, no fallback.** Missing/untrusted helper or policy,
  denied/invalid request, canceled/timed-out authentication, unavailable polkit
  agent, or missing pacman MUST return a distinct typed error and execute nothing.
  Never fall back to `sudo pacman`, `su`, a shell, another elevation backend after
  a prompt, weaker flags, lock deletion, or config/signature changes.
- **PRIV-07 — Local package installation deferred.** v1 helper rejects local
  paths, URLs, and package-file installation. A future local/AUR/external install
  action MUST accept bytes only into root-owned staging and verify them in the
  root process under administrator signature policy before `pacman -U -- <staged>`.
  An unprivileged hash or manifest check is not authorization for root.
- **PRIV-08 — Auditable privilege use.** The helper emits bounded structured audit
  records for accepted and denied invocations (action, validated targets, decision,
  argv digest/fixed command, exit/signal, timestamps). Audit sink paths are fixed
  root-owned paths, not caller-selected. If the mandatory audit write fails before
  launch, the helper fails closed without executing pacman.

### 6.2 AUR review and build isolation

- **BUILD-01 — Review gate before execution.** Never source, `eval`, or execute a
  `PKGBUILD` or repository script to obtain metadata. Review displays every
  repository file and the full diff; approval binds `pkgbase`, exact commit SHA,
  and reviewed file hashes. Any commit/file/rename/delete/link change or missing
  commit invalidates approval and requires re-review.
- **BUILD-02 — Pure metadata parsing.** AUR RPC JSON is bounded and type-checked
  for envelope/version/type and used only for discovery/display. `.SRCINFO` is
  parsed by a dedicated bounded pure parser (no shell expansion/execution),
  retaining split/arch-specific fields and surfacing `SKIP`/weak checksums,
  unpinned VCS sources, local paths, `validpgpkeys`, install hooks/scripts, and
  malformed/duplicate/stale metadata for review. Unknown AUR RPC fields are
  tolerated forward-compatibly but never confer trust.
- **BUILD-03 — Controlled retrieval.** Validate `PackageBase`/names before URLs or
  argv; use explicit argv for Git (no shell), controlled Git config/environment
  (no user hooks/config/credential helpers), no submodules, and checkout of an
  explicit commit. Reject workspace-escaping paths/symlinks when materializing
  files; record the resolved file list.
- **BUILD-04 — Unprivileged isolated build.** `makepkg` runs as the invoking user
  only. Default untrusted builds use the selected sandbox backend (default
  `bwrap`) with a read-only/immutable prepared rootfs, fresh writable overlay or
  copy, private `/proc`/`/dev`/`/tmp`/workdir, new PID/IPC/network/UTS/user
  namespaces, dropped capabilities, no-new-privileges, seccomp, new session,
  parent-death cleanup, and resource/time limits. Host home, `/root`, `/run`,
  host temp, D-Bus, display, SSH/GPG agents, keyrings, sockets, and package
  manager authority are not exposed.
- **BUILD-05 — No build network or secrets by default.** Network is disconnected
  in the sandbox by default; network-requiring builds need explicit reduced-
  isolation approval and still receive no secrets. Build environment is built from
  an allowlist with private `HOME`/`TMPDIR`, fixed `PATH`/locale, controlled
  `makepkg.conf`, and no inherited shell/loader/compiler/credential variables.
- **BUILD-06 — Fail closed capability preflight.** Check backend availability,
  required namespaces, seccomp loading, rootfs template identity, cgroup limits,
  and overlay/copy availability before build. Do not use `--unshare-*-try` for a
  required boundary. If the required isolation is unavailable, fail with
  remediation instead of silently falling back to host `makepkg`, plain `chroot`,
  `fakeroot`, or an unbounded sandbox. `aur.build.backend` remains an enum; no
  arbitrary executable paths.
- **BUILD-07 — Build/install separation.** Never add `--install`/`--syncdeps` by
  default, never pass `PACMAN_AUTH` or host sudo capability into the sandbox, and
  never install automatically after build. Outputs are untrusted files validated
  as regular expected artifacts (count/names/type/digest) before any future use;
  build success never authorizes installation.
- **BUILD-08 — Workspace lifecycle.** Each build gets a fresh unique private
  workspace (`0700` directories) under a private parent, with controlled outputs
  and logs. Do not reuse an existing build directory or user compiler cache by
  default. On success/failure/timeout, terminate the process tree and clean up
  with fd-relative no-follow operations; retained logs are private and bounded.

### 6.3 Authentication, password handling, and desktop helpers

- **AUTH-01 — Password confinement.** Passwords/passphrases exist only in the
  administrator-configured elevation mechanism, agent, or fixed askpass helper
  process/pipe. They MUST NOT appear in pscku/helper argv, environment, files,
  logs, notifications, diagnostics, errors, cache/state, shell history, or
  telemetry. No `sudo -S` password pipe from pscku.
- **AUTH-02 — Trusted fixed helper paths.** Execute desktop/askpass/elevation
  helpers only from compiled/packaged fixed absolute root-owned paths (for example
  proposed `/usr/lib/pscku/pscku-askpass`, `/usr/bin/zenity`, `/usr/bin/pkexec`);
  never inherit untrusted `SUDO_ASKPASS`/`ASKPASS`, resolve helpers through user
  `PATH`, or execute from user-writable locations. Askpass helper is not setuid.
- **AUTH-03 — Bounded secret capture.** If a fixed askpass helper captures a
  password (for example via fixed-argument `zenity --password`), it reads a
  bounded single newline-terminated line through a private pipe, rejects
  empty/embedded newline/NUL/control/oversized output, writes only the one-line
  secret to sudo's askpass pipe, zeroes mutable buffers best-effort, and exits
  without logging. pscku never receives that output.
- **AUTH-04 — TTY fallback boundary.** Terminal prompting, where supported, uses
  the controlling `/dev/tty` (never redirected stdin), disables echo, restores
  termios on all exits/signals, accepts one bounded line, emits no secret, and
  fails cleanly with no controlling TTY. Non-interactive contexts do not hang or
  read stdin. TTY is elevation/tool-owned where the system elevator provides it.
- **AUTH-05 — No automatic auth/backend fallback.** A canceled, failed, timed-out,
  or malformed prompt returns a typed failure and is not retried with another
  password/backend. `pkexec` exit 126 (cancel/dismiss) and 127
  (denied/unavailable) stay distinct from pacman's status. Do not chain askpass,
  TTY, pkexec, sudo, or clipboard methods after a prompt or failure.
- **AUTH-06 — Desktop environment sanitization.** Session detection reads
  environment hints only and spawns nothing. GUI helper environments are built
  from an allowlist (`DISPLAY`, `XAUTHORITY`, `WAYLAND_DISPLAY`, session bus,
  `XDG_RUNTIME_DIR`, desktop/session/locale identifiers as needed); credential,
  loader, shell, test-hook, and unrelated environment variables are excluded.
  Values are untrusted hints; never use them in shell/argv templates.
- **AUTH-07 — Safe notifications and terminal output.** Notifications use fixed
  argv, fixed/localized strings, bounded length, no untrusted command text, no
  secrets, and non-fatal failure/timeout behavior. Strip/escape ANSI/control
  characters before rendering any external text to a terminal or notification.
- **AUTH-08 — No policy installation.** pscku never edits sudoers, doas.conf,
  polkit policy/rules, PAM, or system helper directories, and never grants group
  membership or installs helpers automatically. Policy examples remain
  administrator-installed and verified with the host tools.

### 6.4 Integrity, checksums, and signatures

- **INT-01 — Delegate official enforcement.** Use the host's configured
  `pacman`/`pacman-conf` semantics for repositories, order, `Usage`, `Architecture`,
  `SigLevel`, `GPGDir`, `DBPath`, `CacheDir`, keyring, hooks, and download sandbox.
  Never hardcode Arch defaults or call pacman with overrides for these paths or
  policy.
- **INT-02 — Verify before trust.** Metadata signatures, if required or present
  under policy, are checked over exact raw bytes before metadata is labeled
  authenticated. Artifact signatures and checksums are bound to the actual package
  bytes and authenticated metadata. A database signature does not authenticate a
  package by itself; neither does a filename, mtime, URL origin, or prior cache
  status.
- **INT-03 — Fail closed on verification outcomes.** Missing required signature,
  invalid/corrupt/truncated signature, unknown/untrusted key, expired/revoked/
  disabled key or signature, invalid/unsupported algorithm, unreadable keyring,
  clock-skew failure, or metadata/artifact mismatch rejects the item. Optional
  unsigned policy is recorded as unsigned/optional, never as signature-verified.
  Never auto-fetch/import/sign/refresh keys or change time/SigLevel to pass.
- **INT-04 — Keyring/config provenance.** Store verification verdicts with
  artifact digest, signer full fingerprint/UID when known, signature source,
  effective policy, config fingerprint, and keyring identity/version. Any change
  to bytes, policy, keyring, config, or verifier version invalidates the verdict
  and requires re-verification or re-planning.
- **INT-05 — External signed manifest v1.** Require detached OpenPGP signature over
  exact raw `manifest.json` bytes using configured full fingerprints before JSON
  parsing. Use strict schema: reject duplicate keys, unknown fields, invalid
  UTF-8/BOM, wrong types, non-integer integers, missing fields, unsafe filenames,
  duplicate `(name, arch)`/filename, and excessive sizes/counts all-or-nothing.
  Require exact SHA-256 and exact byte length for every artifact.
- **INT-06 — External rollback and source isolation.** Persist last accepted
  revision and raw manifest digest per source ID; reject lower revisions and
  same-revision/different-bytes equivocation, while allowing identical idempotent
  bytes. Namespace cache/state/trust by source ID; never let one source's keys or
  origin authorize another source. Preserve last good snapshot only as stale/
  unverified for read-only display after a failed refresh.
- **INT-07 — AUR/source checksum transparency.** Surface `.SRCINFO` checksum
  algorithms/values, `SKIP`, weak hashes, mutable VCS refs/branches, local paths,
  and PGP key expectations in review. Prefer pinned commits and strong checksums;
  never pass makepkg integrity-bypass flags by default or as config settings.
  Approval is not a cryptographic signature; it binds reviewed bytes to a build.
- **INT-08 — Cache is untrusted.** Recompute declared SHA-256 and exact size while
  streaming downloads; reject short/overlong/mismatched/truncated bodies before
  publishing. Store immutable blobs by verified digest and metadata separately.
  Re-verify cached artifacts before use; quarantine/remove corrupted entries and
  never pass them to pacman, the builder, or a future installer.
- **INT-09 — No trust transfer across privilege boundary.** Unprivileged
  verification may inform planning only. pacman re-verifies under its live
  admin policy at transaction time. Local/AUR/external artifacts cannot be
  installed from a user cache path in v1; future installation requires root-side
  verification on root-opened/staged bytes.

### 6.5 Archives, filesystem, path, symlink, and TOCTOU safety

- **FS-01 — Bounded extraction only.** pscku-owned extraction/inspection occurs
  only unprivileged into a freshly created private staging root. Never extract
  into cache/state/system/build roots or a pre-existing shared directory; never
  delegate hostile archive extraction to `pacman`/`libalpm`/`bsdtar` defaults.
- **FS-02 — Raw-byte pathname validation.** Reject empty/NUL/control/invalid
  encodings per policy; reject absolute paths, any `.`/`..` component, empty
  components, path traversal or encoded separators (`%2e`, `%2f`, `%5c`), leading
  slash, ambiguous backslashes/drive letters, and duplicate/colliding normalized
  entries. Do not "sanitize" traversal into a different safe name; reject the
  archive. Apply component/path byte and depth limits.
- **FS-03 — No symlink following.** Resolve every component relative to an opened
  root directory fd with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` and `openat2`
  (`RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS`, plus `NO_XDEV` in
  private staging where mounts are unexpected) or equivalent checked fd walk.
  Go 1.23's stdlib lacks `os.Root`; implement an internal secure-fs layer or
  explicitly raise the module baseline after review. Do not use path-based checks
  as the containment proof.
- **FS-04 — Link policy.** Default untrusted extraction rejects symlinks and
  hardlinks. For a reviewed source tree, allow only bounded relative symlinks that
  resolve inside the staging root (prefer no `..`), created last after regular
  files/directories, and hardlinks only to regular files already extracted in the
  same manifest. Reject absolute/escaping/magic links and verify observed hardlink
  counts/types/mount identity after extraction.
- **FS-05 — Type and metadata policy.** Accept only regular files and directories
  (plus explicitly allowed reviewed links). Reject devices, FIFOs, sockets,
  sparse/special entries, setuid/setgid/sticky bits, file capabilities, ACLs,
  xattrs (`security.*`, `trusted.*`, `system.*`), and archive owner/timestamps by
  default. Create directories private (`0700`) and regular files with controlled
  owner-only modes; never apply archive UID/GID/modes as root or user.
- **FS-06 — Limit actual decoded bytes.** Bound compressed input, decompressed
  total, per-entry size, entry count, path/component/link/target lengths, metadata
  bytes, depth, and wall time. Count bytes from the actual decoded stream, not tar/
  zip headers or `Content-Length`; abort on overrun, `ENOSPC`, `EDQUOT`, `EIO`, or
  short reads. A failed extraction publishes nothing.
- **FS-07 — Mount/root containment.** Verify root/staging device and mount
  identity; reject bind mounts, mount crossings, `/proc` magic links, and roots not
  owned by the expected UID/mode. A root prefix used by a future privileged design
  comes only from root-owned config and is opened/validated by root; unprivileged
  callers never select a root.
- **FS-08 — Race-safe writes and cleanup.** Create temp files with
  `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC` mode `0600` in a private same-filesystem
  directory; write-all, fsync, and rename atomically without overwriting
  unexpectedly. Use fd-relative `fchmod`/`unlinkat`/`renameat2(RENAME_NOREPLACE)`
  where appropriate; never `chmod`/`chown`/`RemoveAll` an untrusted pathname.
  Cleanup validates its own directory identity and quarantines rather than
  recursively deleting an unexpected tree.
- **FS-09 — No path derivation from metadata.** Cache/state paths use only fixed
  labels or validated IDs/digests; metadata filenames may be stored as bounded
  data but are not joined into paths until validated as safe basenames and opened
  with containment. Validate `%FILENAME%`, manifest `filename`, source IDs, and
  archive entry names before any filesystem use.
- **FS-10 — TOCTOU-resistant use.** Open and `fstat` the object actually consumed;
  bind verification to file descriptor/digest where practical; reject changed
  type/owner/mode/nlink/mount between checks; re-verify before use. For any future
  privileged install, root opens or copies bytes into root-owned storage and
  verifies there; a prior unprivileged check is never sufficient.

### 6.6 Configuration, cache, state, locking, and recovery

- **STATE-01 — Private roots and exact modes.** pscku-owned cache/state/log/
  workspace roots are user-owned directories mode `0700`, and files written there
  are `0600` unless an immutable blob is explicitly `0400`. Create/open with
  explicit modes, not umask. Verify owner, type, and absence of group/world write;
  refuse symlinked or unsafe private roots rather than repairing paths owned by
  others. Configuration files follow STATE-02 (non-group/world-writable, but need
  not be unreadable).
- **STATE-02 — Strict, frozen configuration.** Load only `/etc/pscku/config.json`,
  `$XDG_CONFIG_HOME/pscku/config.json`, or an explicitly selected file, never cwd/
  repository config. Open once, permitting a symlink only to the final target,
  and require the opened regular-file descriptor to have an allowed owner (root
  for system; invoking UID or root for user/explicit) and a non-group/world-
  writable mode. Use a strict decoder: UTF-8 without BOM, no duplicate keys, no
  unknown keys, no `null`, no trailing data, exact schema/type/enum, bounded
  sizes/depth/includes, cycle detection, no remote/glob/tilde expansion. Any error
  rejects the whole config before side effects. Freeze the effective config for
  the invocation.
- **STATE-03 — No security weakening through config.** Config has no secret fields,
  no arbitrary executable/helper paths, no pacman signature/sandbox/dependency/
  confirmation bypass switches, no makepkg integrity bypasses, and no raw pacman
  arguments. Defaults are official-first source order, `bwrap` build backend,
  disconnected build network, no automatic install after build, and online mode
  unless configured. Admin policy is not overridden by user config.
- **STATE-04 — Atomic durable writes.** Persist state/cache metadata/approvals/
  revisions through same-directory temp file, complete write, `fsync`, atomic
  rename, and directory `fsync`; use `RENAME_NOREPLACE` where overwrite is
  forbidden. Commit referenced immutable blobs/directories first, then publish
  metadata, then update durable state last. Treat `fsync`/rename errors as
  failures; do not truncate or overwrite existing good blobs/state.
- **STATE-05 — Crash recovery and corruption.** On open/recovery under the
  exclusive maintenance lock, remove only known owned temp/orphans, recompute
  usage from real files, quarantine corrupt cache entries, and preserve existing
  valid state. Corrupt durable state (approvals, revisions, pins, journal) fails
  closed; never silently reset approval/revision state. Deleting state requires
  an explicit destructive reset that warns rollback/replay protection is lost.
- **STATE-06 — Locking hierarchy and scope.** Use OS `flock` locks on private
  local files for pscku-owned coordination, with fixed ordering and short
  critical sections. Never hold cache/state/global/transaction locks across
  interactive prompts, network waits, long builds, or an entire pacman child.
  Use bounded waits/backoff and typed `busy`/lock-unavailable errors; do not
  delete persistent lock files or auto-break stale locks. Writable locked roots on
  NFS/SMB or filesystems lacking required semantics are unsupported and must fail.
- **STATE-07 — Pacman authority.** Never create, modify, release, or delete
  pacman's `db.lck`, sync/local databases, keyring, or cache files outside
  pacman's protocol. pscku locks are per-user advisory gates only; root uses its
  own root-owned state/cache or explicit admin path, never a user's. Direct
  pacman and pscku-lock absence mean pacman's own lock/policy remains final.
- **STATE-08 — Snapshot/revalidation.** Pin source/repository/config/keyring/
  installed-state fingerprints with plans. Before executing a mutation, compare
  the pinned snapshot with current state; if changed, invalidate and re-resolve/
  require re-planning. Cache generations are immutable; publication uses a single
  atomic generation pointer. A stale snapshot is read-only and never authorizes a
  new install/upgrade/build.
- **STATE-09 — Source revision memory.** Persist accepted external-manifest
  revision/hash, keyring/policy provenance, AUR approvals (commit + file hashes),
  and pins so rollback, equivocation, and approval invalidation can be enforced.
  Do not treat cache metadata, Git refs, or filenames as durable trust state.
- **STATE-10 — Transaction/recovery honesty.** Record pre-operation intent and
  outcome in durable state without claiming atomic rollback of pacman. Never
  automatically retry or resume an interrupted/uncertain privileged transaction;
  reconcile using read-only evidence and explicit user/admin recovery. Package
  post-hooks are not guaranteed to have completed even when pacman exits success.

### 6.7 Secrets, logging, privacy, and output integrity

- **LOG-01 — Allowlisted structured logs.** Emit bounded JSON Lines from typed
  allowlisted events/fields with schema version, timestamp, component, result,
  error code, and bounded lengths. Never serialize arbitrary maps, whole structs,
  raw `argv`, raw environment, config contents, request/response bodies, or raw
  child stdout/stderr by default.
- **LOG-02 — Secret exclusion and redaction.** Passwords, askpass/PAM/polkit
  secrets, tokens, cookies, authorization/proxy headers, private keys, agent
  material, and URL userinfo/credential query/fragment values are never logged,
  stored in cache/state, rendered, or uploaded. Typed secret wrappers deny them at
  construction; sanitizer rules strip URL userinfo/query values, bearer/basic/JWT/
  key patterns, known personal paths, usernames, emails, and IP addresses from
  free text on a best-effort fail-closed basis. Never log search query text.
- **LOG-03 — Injection and terminal safety.** Untrusted strings (package metadata,
  Git/HTTP fields, errors, helper output, log lines) are sanitized: reject/NUL-
  strip invalid encodings, remove/escape C0/C1 controls, CR/LF, DEL, ANSI/terminal
  escapes, cap length, and JSON-encode. Fixed templates are used for messages.
  Logs loaded from disk are schema-validated and escaped before terminal display;
  never evaluate/source log or metadata content.
- **LOG-04 — Private sinks and rotation.** Logs/audit/diagnostics are private
  user-owned `0600` files under `0700` dirs (or root-owned helper audit sink),
  opened/created without following links (`O_NOFOLLOW`, `O_EXCL` on create),
  checked for regular type/owner/nlink/mode. Rotation is bounded by size/age/count
  and serialized to avoid torn writes. Logging failures do not leak values or
  abort normal non-privileged operations; secret-handling/helper audit failures
  fail closed where required.
- **LOG-05 — No raw system log adoption.** Unprivileged core pscku must not write
  private data into `/var/log/pacman.log`, syslog, or the system journal; treat
  pacman logs as administrator-owned and possibly world-readable. Any future
  administrator-configured logging service requires separate review. Do not claim
  local logs are tamper-proof; same-user attackers can alter user-owned logs.
  Stronger integrity requires external/admin-controlled audit forwarding, not a
  local promise.
- **LOG-06 — Local-only privacy defaults.** Diagnostic bundles are generated only
  on request, masked by default, previewed before sharing, and never uploaded
  automatically. Telemetry is off in v1 and absent in offline/CI/non-interactive
  mode; any future telemetry requires explicit granular opt-in, exact payload
  preview, revocation, data minimization, short retention, and a new security/
  privacy review.
- **LOG-07 — Desktop and cache privacy.** Notifications contain no secrets or raw
  command output and are treated as public to the session. Cache/state/logs may
  reveal installed software, queries, and build activity; keep them local, private
  from other local users, and support purge/clear actions that include rotations
  and pending diagnostics without deleting separate approval/rollback state.
- **LOG-08 — Bounded error/diagnostic output.** Error messages contain stable
  codes plus sanitized bounded detail; never `err.Error()` raw if it may include
  paths/URLs/headers/secrets, and never dump environment/config to troubleshoot.
  Diagnostics use read-only probes and user-selected explicit output paths.

### 6.8 Network, external sources, and offline operation

- **NET-01 — Transport safety.** Remote requests use HTTPS with system trust-store
  certificate and hostname verification; never disable verification or inherit
  insecure TLS settings. Missing CA trust fails closed. Credential-bearing URLs
  (userinfo, auth query values) are rejected.
- **NET-02 — External URL/origin rules.** Source and manifest URLs are HTTPS only,
  no query/fragment/userinfo/backslash/control characters. Package URLs resolve
  only under the manifest directory or configured exact HTTPS origins; percent-
  encoded separators/dot segments are rejected before decoding. No redirects in v1.
- **NET-03 — SSRF controls.** Resolve host once, inspect every IPv4/IPv6 answer
  after IPv4-mapped/NAT64 normalization, reject loopback/private/link-local/
  multicast/unspecified/special-purpose ranges, and connect to the validated IP
  while preserving original host/SNI/Host. Revalidate any future retry/redirect;
  do not allow ambient proxies to bypass destination validation.
- **NET-04 — Bound all transfers.** Apply connect/read/header/body/total timeouts,
  response/manifest/signature/package byte caps, count limits, decompression caps,
  and streaming hashing. Do not trust `Content-Type`, `Content-Length`, ETag, or
  server-supplied filename for identity/integrity; verify signed metadata and
  digest/size.
- **NET-05 — Offline by construction.** Explicit offline mode disables network by
  configuration before DNS/socket activity, including telemetry/updates. Offline
  results come only from fully verified cached inputs, with age/staleness labels;
  missing artifacts fail explicitly. Mutation/install remains refused offline for
  official pacman operations unless a separately proven network-isolated/local
  backend exists.
- **NET-06 — AUR politeness and scope.** Send explicit user agent, use documented
  RPC/Git endpoints with encoded path/query parameters, enforce response/count
  limits and backoff, and never cache application errors as successful empty
  results. AUR metadata/cache/snapshot is never approval.

### 6.9 Package installation, hooks, and build/install artifacts

- **PKG-01 — Installation is explicit and separate.** A successful build/review
  never authorizes install. Installing requires explicit user action and the
  fixed helper transaction; installation cannot be enabled by config default
  (`install_after_build` is false).
- **PKG-02 — Inspect root-installed payload risks.** During review, inspect package
  files/scripts/hooks including `.install`, systemd units/service files, package
  executable permissions, and `.hook` payloads under hook directories. AUR/
  external/unknown packages with hooks/install scripts default to review/deny
  policy; official packages follow admin policy. Static inspection does not make
  package code safe.
- **PKG-03 — Preserve host hook/scriptlet policy.** Let pacman execute the
  administrator-configured hooks/scriptlets and signature/sandbox policy. Do not
  expose `--dbonly`/`--noscriptlet` as hook bypasses; do not claim hooks are
  skipped using `--dbonly`; prevent package payload from silently overriding
  admin hook directories where policy can detect it.
- **PKG-04 — Honest hook/post-transaction state.** A privileged transaction that
  exits 0 does not prove post-hooks completed or system state converged (post-
  hooks may fail/be skipped after commit; no rollback). Record and display
  advisory hook inventory and surface failures/unknown state; do not auto-kill an
  active pacman hook/transaction or delete its lock.
- **PKG-05 — Validate artifacts before future use.** Build/cache outputs must be
  regular files matching expected names/types/sizes/digests and are still
  untrusted package data. They enter publishable cache/approval only after
  validation; none grants installation rights, signature trust, or authority to
  expose on a root-visible path.

## 7. Module responsibility mapping

The names below are logical modules requested for the planning architecture; the
exact Go package layout is an implementation decision. No production code exists
for any module yet.

| Module | Security responsibilities | Must not own / assume |
| --- | --- | --- |
| `backend` | Official-repository adapter (`pacman`/`pacman-conf` argv runners), plan/snapshot revalidation, elevation client request construction, the isolated fixed helper (closed grammar, authoritative revalidation, fixed argv/env/cwd, fail-closed audit), pacman policy/signature enforcement delegation, transaction outcome recording. | AUR/network/Git parsers, GUI/password prompts, archive extraction, user-config trust, arbitrary pacman flags, setuid, direct fallback to sudo pacman. |
| `aurbuild` | AUR RPC/Git clients, bounded `.SRCINFO` pure parser, review/diff/approval state transitions, safe tree materialization, build workspace lifecycle, sandbox backend policy/preflight, sanitized `makepkg` environment/argv, artifact validation. | Root operations or installation, sourcing `PKGBUILD` for metadata, host fallback when sandbox unavailable, trusting AUR metadata/cache as approval, storing build secrets. |
| `archive` | Bounded archive/package/database parsing and unprivileged safe extraction; fd-relative no-follow containment; link/type/mode/xattr rejection; URL/origin/SSRF checks for artifact intake; checksum/digest/size and detached-manifest signature verification primitives; quarantine of corrupt intake. | Executing extracted code or package hooks/scriptlets, privileged extraction, trusting metadata after signature alone, using pathname checks as containment, weakening pacman verification. |
| `desktop` | Session detection from untrusted hints, fixed-path notification/askpass/terminal helpers, allowlisted GUI child environments, bounded secret-pipe capture for askpass, fixed-argument `zenity`/TTY behavior, terminal/notification output escaping and non-fatal notification handling. | Authorization or security-policy decisions, reading/writing secrets/logs, choosing elevation binary from env/PATH, automatic backend fallback after cancel/failure, browser/network logic. |
| `state` | Strict config load/freeze and admission checks, private cache/state/workspace root ownership/modes, atomic durable writes, generation/source revision/approval storage, lock hierarchy and recovery, structured allowlisted logging/redaction/diagnostics/telemetry-off, config/cache/state path safety. | Storing secrets, editing pacman databases/locks/config/keyring, escalating privileges, trusting user state from root, weakening security settings through config, treating cache as trust. |

### Requirements-to-module matrix

| Requirements | Primary module | Supporting modules | Notes |
| --- | --- | --- | --- |
| PRIV-01..08 | `backend` | `desktop`, `state` | Helper and request grammar in `backend`; authentication UI in `desktop`; frozen config/audit storage in `state`. |
| BUILD-01..08 | `aurbuild` | `archive`, `state` | Review/Git/build/sandbox in `aurbuild`; archive/input validation and workspace privacy shared with `archive`/`state`. |
| AUTH-01..08 | `desktop` | `backend`, `state` | Fixed helpers and pipes in `desktop`; helper boundary in `backend`; no-secret logging in `state`. |
| INT-01..09 | `archive` | `backend`, `aurbuild`, `state` | Manifest/artifact verification in `archive`; official pacman enforcement in `backend`; approval/source metadata in `aurbuild`/`state`. |
| FS-01..10 | `archive` | `aurbuild`, `state` | Safe extraction/containment primitives in `archive`; workspace use in `aurbuild`; cache/state path discipline in `state`. |
| STATE-01..10 | `state` | `backend`, `aurbuild` | Persistence/locking/config/logging in `state`; execution revalidation in `backend`; approval/build state transitions in `aurbuild`. |
| LOG-01..08 | `state` | `desktop`, `archive`, `backend` | Structured logging/redaction in `state`; display helpers in `desktop`; untrusted field handling in `archive`/`backend`. |
| NET-01..06 | `archive` | `aurbuild`, `state` | External artifact/network safety in `archive`; AUR client policy in `aurbuild`; offline config/cache labeling in `state`. |
| PKG-01..05 | `backend` | `archive`, `aurbuild` | Installation boundary in `backend`; payload/archive inspection in `archive`; AUR review/build outputs in `aurbuild`. |

## 8. Threat-to-mitigation table

| ID | Threat / abuse case | Required mitigations | Modules | Required tests |
| --- | --- | --- | --- | --- |
| T-01 | **Command / option / argument injection** through package names, constraints, search terms, config values, repo names, or helper operands. | Closed grammar and independent helper validation (PRIV-03/04); explicit argv/no shell; `--` before pacman targets; reject leading `-`/`.`/bare `-`, paths/URLs/control/metachars; fixed executable paths; no raw pacman/config options (BUILD-03, AUTH-02, INT-01, STATE-03). | `backend`, `aurbuild`, `state` | ST-01, ST-02, ST-17 |
| T-02 | **Environment/PATH/loader hijack** via `LD_PRELOAD`, `BASH_ENV`, `PATH`, `MAKEPKG_CONF`, `PACMAN_AUTH`, `SUDO_*`, `HOME`/`TMPDIR`, or untrusted desktop variables in builds, helper, or GUI children. | Allowlisted env for every child; fixed absolute executables; no inherited secrets/tokens/agents; helper fixed cwd `/` and env; sandbox sanitized env (PRIV-04, BUILD-05, AUTH-02/06, STATE-03). | `backend`, `aurbuild`, `desktop`, `state` | ST-02, ST-05, ST-09 |
| T-03 | **Password capture, exposure, or malicious askpass/fallback**, including passwords in argv/env/logs, `sudo -S`, hijacked `SUDO_ASKPASS`, retry prompting, TTY echo leakage. | External auth only; fixed trusted askpass/TTY; private bounded pipe; no `sudo -S`; no secrets in logs/errors/notifications; no automatic fallback/retry; distinct cancel/deny/errors (AUTH-01..08, LOG-02, PRIV-05/06). | `desktop`, `backend`, `state` | ST-08, ST-09, ST-21 |
| T-04 | **Over-broad policy or whole-program root**: setuid helper, `NOPASSWD`/polkit `yes`, generic sudoers/pkexec rules, pscku run as root. | Only fixed non-setuid root-owned helper; admin-authenticated policy by default; refuse root orchestration/builds; no policy auto-edit; fail-closed helper checks (PRIV-01..06, AUTH-08). | `backend`, `desktop`, `state` | ST-03, ST-26 |
| T-05 | **Local package path/signature bypass/TOCTOU** (`pacman -U` of user-cache file, config/keyring override, mutable cache path). | Helper rejects paths/URLs/`-U`; no local install v1; root-side verification/staging required later; preserve `SigLevel`/`GPGDir`; root never trusts user path or prior unprivileged verdict (PRIV-03/07, INT-01/09, FS-10). | `backend`, `archive`, `state` | ST-02, ST-10, ST-12, ST-15 |
| T-06 | **Forged, unsigned, tampered, or downgraded metadata/artifact** from mirror/proxy/external source; signature-labeling confusion. | Verify exact bytes under effective policy/keyring; fail closed on missing/invalid/unknown/expired/revoked; optional unsigned labeled unverified; distinguish DB vs artifact signatures; no auto key fetch or policy weakening (INT-01..05). | `archive`, `backend`, `state` | ST-10, ST-11 |
| T-07 | **Rollback, replay, equivocation, or cross-source mix-and-match** of validly signed external metadata. | Persist source-scoped revision/raw digest; reject lower revision/different bytes at same revision; strict schema/origin isolation; stale labels; invalidate on source/config/keyring change (INT-05..06, STATE-08/09, NET-02). | `archive`, `state` | ST-11, ST-20, ST-22 |
| T-08 | **Checksum/size mismatch or poisoned cached artifact** accepted due to filename, Content-Length, mtime, or stale "verified" flag. | Stream exact SHA-256+size; early abort; immutable content-addressed cache; re-verify at use/quarantine; verdict bound to digest/policy/keyring/config; no trust from cache path (INT-02/04/08, STATE-04/08). | `archive`, `state`, `backend` | ST-11, ST-12, ST-18 |
| T-09 | **Archive path traversal / absolute path / encoded separator / duplicate normalized entry** writing outside staging. | Raw-byte validation; reject absolute/`.`/`..`/NUL/control/ambiguous encodings; fd-relative containment; all-or-nothing reject; no silent sanitization (FS-01..03/09). | `archive`, `aurbuild` | ST-13 |
| T-10 | **Symlink, hardlink, magic-link, bind-mount escape; setuid/xattr/ACL/owner restoration.** | Reject links by default; controlled reviewed-source link policy; openat2/no-follow/no-magic/no-xdev; metadata stripped; verify mount/device/nlink/type post-extract (FS-03..07). | `archive`, `aurbuild` | ST-13, ST-14, ST-15 |
| T-11 | **TOCTOU/symlink swap/temp squatting** between validation and use in workspace, cache/state, or future privileged handoff. | `O_EXCL` and `O_NOFOLLOW` temps, private roots, fd-based opens/hashes/fstats, no path chmod/chown/RemoveAll, root-side copy/verify for future install (FS-03/08/10, STATE-01/04). | `archive`, `state`, `backend` | ST-15, ST-16, ST-22 |
| T-12 | **Archive decompression/entry/path bombs, special files, disk/inode/CPU/terminal exhaustion.** | Hard byte/entry/depth/link/time/metadata budgets; count actual decoded bytes; reject special files; finite process/cleanup behavior; bounded log/output fields (FS-02/05/06, LOG-01/04/08). | `archive`, `aurbuild`, `state` | ST-13, ST-14, ST-21 |
| T-13 | **Malicious/stale AUR update, `PKGBUILD`, install script, hook, or split-package confusion** bypassing review. | Pure `.SRCINFO` parsing; full file/diff review; approval binds pkgbase+commit+hashes; any change invalidates; hook payload inspection; pinned commit; no metadata-only execution (BUILD-01..03, INT-07, PKG-02). | `aurbuild`, `archive`, `backend` | ST-07, ST-23 |
| T-14 | **Build-time host file/secret/network access or sandbox escape fallback.** | Non-root isolated default `bwrap` profile; fresh private root/workspace; no host home/sockets/devices; network off; sanitized env; capability drop/no-new-privs/seccomp/cgroup/timeouts; fail closed if isolation unavailable (BUILD-04..08). | `aurbuild`, `archive` | ST-05, ST-06 |
| T-15 | **Parser ambiguity/resource attack** in `.SRCINFO`, AUR JSON, config, manifests, `.db`/`.files`, or malformed/duplicate/unknown fields. | Schema/version/type/enum checks; bounded input/count/depth/line limits; duplicate/unknown rules per producer; pure parsers, no shell/eval; stream DB parsing; structured typed errors (BUILD-02, INT-05, STATE-02, FS-06, NET-04). | `aurbuild`, `archive`, `state` | ST-07, ST-11, ST-17 |
| T-16 | **SSRF, DNS rebinding, redirect/TLS downgrade, credential URL, or hostile external package URL.** | HTTPS only; exact origin/path rules; reject redirects/userinfo/query; validate all resolved IPs and pin connection; block special ranges; no ambient proxy bypass; reject local escape (NET-01..04, INT-05/06). | `archive`, `aurbuild` | ST-11, ST-24 |
| T-17 | **Desktop/session/notification/terminal injection**, untrusted helper paths, Pango/option injection, or spoofed UI messages. | Env hints only; fixed absolute helper paths/argv; no untrusted text in args/notifications; allowlisted GUI env; escape controls/ANSI; notification non-fatal; no automatic auth fallback (AUTH-02/06/07, LOG-03). | `desktop`, `state` | ST-08, ST-09, ST-21 |
| T-18 | **Secret leakage, log injection/forging, or private metadata exposure** through logs, errors, diagnostics, telemetry, notifications, or cache. | Typed allowlisted logs; never log raw argv/env/body/child output/secrets; redaction/URL stripping; control-char escaping; `0600` sinks/rotation; diagnostics preview/masking; telemetry off (LOG-01..08). | `state`, `desktop`, `archive`, `backend` | ST-08, ST-21 |
| T-19 | **Config tampering/cwd auto-load/permission weakness/security-disabling setting** (source order, backend helper, bypass flags). | Strict closed schema/decoder; fixed system/user/explicit paths only; ownership/mode checks; bounded includes/no expansion/cycles; frozen snapshot; no security-weakening keys; fail entire config before side effects (STATE-02/03, NET-05). | `state`, `backend`, `aurbuild` | ST-17 |
| T-20 | **State/cache corruption, torn writes, lost approval/revision/pin, or silent recovery** after crash/disk errors. | Temp+fsync+rename+dir fsync; blobs then metadata then state; fail on `EIO`/`ENOSPC`; corrupt cache quarantined, corrupt durable state fail closed; no silent reset; explicit destructive reset warning (STATE-04/05/09). | `state`, `archive`, `backend` | ST-18, ST-19 |
| T-21 | **Concurrent pscku/pacman races, lock bypass/self-deadlock, or deleting `db.lck`.** | OS flock hierarchy with short critical sections; never hold locks over prompt/network/build/pacman; typed timeout/busy; no lock deletion; pacman lock/authority final; root never adopts user locks (STATE-06/07, PRIV-08). | `state`, `backend` | ST-19, ST-26 |
| T-22 | **Preview-to-execution drift** in repository order, Usage/Architecture, catalog generation, keyring, config, installed set, or helper request. | Pin fingerprints/generation/source/verification policy; revalidate before mutation; invalidate/re-resolve on change; helper resolves root-side against live config; no cached verdict authorization (STATE-08/09, INT-04/09, PRIV-06). | `backend`, `state`, `aurbuild` | ST-10, ST-20 |
| T-23 | **Package scriptlet/hook root effects, hidden PostTransaction hook, failed post-hook, or false rollback assumption.** | Review all files including hooks/scripts; read-only hook payload inspection; preserve pacman hook policy; no `--dbonly` bypass; honest post-hook/transaction outcome; no automatic retry/rollback or killing active pacman (PKG-02..04, STATE-10). | `backend`, `archive`, `aurbuild` | ST-23, ST-19 |
| T-24 | **Accidental network access in offline mode or unapproved build/telemetry exfiltration.** | Offline disables DNS/socket by construction; default build network disconnected; telemetry off/no auto upload; fail with missing verified cache info; network-required build explicit reduced-isolation policy (NET-04/05, BUILD-05, LOG-06). | `archive`, `aurbuild`, `state` | ST-06, ST-24 |
| T-25 | **Other local users read/tamper private files** (cache, state, logs, temp, workspace) via loose mode/umask/symlink/hardlink/shared dir. | Private `0700` roots/`0600` files created explicitly; owner/mode/type checks; O_NOFOLLOW/O_EXCL; private staging; no shared writable caches/temps; bounded cleanup (STATE-01, FS-01/08, LOG-04). | `state`, `archive`, `desktop` | ST-16, ST-19, ST-21 |
| T-26 | **Helper audit evasion/tampering/log injection** when a denied or accepted request cannot be recorded or includes hostile text. | Fixed root-owned audit sink; bounded structured encoding; reject control chars; log accepted/denied with safe fields; fail closed pre-launch if mandatory audit write fails; no secrets/raw env; rate/size bounds (PRIV-08, LOG-01..04). | `backend`, `state` | ST-03, ST-04, ST-21 |

## 9. Required security tests

All tests below are requirements for the future implementation; **none exist or
were run in this planning task**. The default security suite MUST be deterministic,
non-root, offline, and free of real pacman/makepkg/sudo/pkexec/dbus/X11/Wayland
operations or host mutation. Use `t.TempDir`, injected clocks/transports/runners,
fakebin helpers, synthetic generated fixtures, and test-only keys; never use real
user keys or distribution package archives as fixtures. Assert exact
argv/env/cwd/status rather than timing or host state. Tests that require real policy/containers/kernel
features are opt-in in a disposable VM/container and MUST fail loudly (not skip
silently) when the required job expects them.

| ID | Requirements / threats | Fixture and method | Required assertion |
| --- | --- | --- | --- |
| ST-01 | PRIV-03, T-01 | Table-driven and fuzz tests for the closed helper grammar and all package/target parsers. Include valid names/repo qualifiers/constraints; leading `-`/`.`; bare `-`; paths/URLs; NUL/CR/LF/whitespace/control/Unicode/shell metacharacters; unknown fields/actions/version; empty/oversize tokens; duplicate operands; extra operands for `full-upgrade`. | Valid grammar accepted; every invalid case rejected before spawn with bounded typed error and no truncation acceptance; no panic/unbounded allocation; helper validation rejects even if an unprivileged validator is bypassed. |
| ST-02 | PRIV-03/04, T-01/02/05 | Fake absolute pacman executable and fake helper environment; capture argv, env, cwd, stdio, inherited FDs for install/remove/full-upgrade. Seed hostile `LD_PRELOAD`, `PATH`, `TMPDIR`, `HOME`, `BASH_ENV`, `SUDO_*`, `PKEXEC_UID`, `SUDO_ASKPASS`, proxy/token variables. | No shell invocation; exact fixed flags/absolute path; `--` before operands; no forbidden flags/paths/config overrides; cwd `/`; minimal allowlisted env; no hostile variables, credentials, or unexpected FDs; missing spawn/pacman fails cleanly. |
| ST-03 | PRIV-05/06, T-04/26 | Fakebin sudo/doas/pkexec with scripted exit codes (including 126/127/cancel/timeout/missing policy/helper-not-root); run read-only query/preview and mutation requests; check fallback attempts. | Read-only operations make zero elevation calls; canceled/denied/missing helper/auth returns distinct error; no second prompt, no sudo pacman/su/shell fallback, no lock deletion/config change; no success when pacman did not exit 0. |
| ST-04 | PRIV-08, T-26 | Helper audit sink fixture with failure injection (`EACCES`, `ENOSPC`, unwritable path), hostile target/pacman error text with CR/LF/ANSI, and oversized output; fake pacman success/denial. | Accepted/denied requests logged as bounded structured records; controls escaped; no secrets/raw env; audit write failure before launch prevents pacman spawn; no caller-selected log path accepted. |
| ST-05 | BUILD-05, T-02/14 | Fake sandbox/builder captures child argv/env; inject `LD_*`, `BASH_ENV`, `MAKEPKG_CONF`, `PACMAN_AUTH`, `SSH_AUTH_SOCK`, `GNUPGHOME`, tokens, proxy variables, caller `HOME`/`TMPDIR`; include canary secrets. | Build env contains only allowlist/fixed private paths; no canary/env/agent/token inherited; no `--syncdeps`/`--install`/bypass flags; separate output/log paths; fake helper sees no secrets in argv/env/files. |
| ST-06 | BUILD-04/06, T-14/24 | Capability injection tests disabling each required sandbox feature (bwrap missing, userns disabled, seccomp load fail, required namespace option unsupported, rootfs missing/changed, cgroup limits unavailable); inspect default network flag. | Missing required isolation fails closed with actionable typed error; no silent host makepkg/plain chroot/fakeroot fallback; network disconnected by default; backend enum rejects arbitrary executable paths. |
| ST-07 | BUILD-01/02/03, T-13/15 | Synthetic AUR fixtures: `.SRCINFO` malformed/duplicate/split/arch-suffixed/`SKIP`/weak/local/VCS; fuzz parser. Git tree with symlink/traversal/hooks/submodule; approval changed by one file/commit/delete/rename/symlink edit. | Parser never shells/sources/evaluates; risky metadata surfaced; malformed rejected; Git argv safe and config/hooks isolated; materialization escapes rejected; any approved tree change invalidates approval and blocks build. |
| ST-08 | AUTH-01..05, T-03/18 | Fakebin `zenity`/`sudo -A`/`pkexec`/TTY using canary password bytes; emit valid single-line, empty, multiline, NUL/control, oversized, cancel/timeout codes; fake helper logs argv/env/files/errors/notifications. | Canary appears only in the test's password pipe/sink, never argv/env/files/logs/notifications/errors; malformed/empty/oversized fails closed; cancel/deny distinct; no fallback/retry; no `sudo -S`; zeroing invoked best-effort where practical. |
| ST-09 | AUTH-02/06/07, T-02/17 | Fakebin-only desktop matrix with minimal env; PATH contains only test dir; missing/non-executable helpers; X11/Wayland hints conflicting; notification text contains CR/LF/ANSI/markup/oversize; injected incompatible askpass paths. | Only fixed trusted fake paths invoked; session detection spawns nothing; GUI env allowlist excludes loader/credential/sudo variables; untrusted text sanitized; notification failure/timeout non-fatal; no PATH/SUDO_ASKPASS hijack. |
| ST-10 | INT-01/03, T-05/06/22 | Fake pacman/runner and fake verifier fixtures for required/optional/unsigned/invalid/unknown/expired/revoked/disabled keys and policy lookup errors; mutate config/keyring between preview and execute. | No `SigLevel`/keyring/config/path override passed; signature failure surfaces original error and stops; unsigned optional never labeled verified; no auto key fetch/trust; stale verdict invalidated and plan requires revalidation. |
| ST-11 | INT-05/06, NET-01..04, T-06/07/08/15/16 | Checked-in tiny test keys/manifests/artifacts; invalid signatures/bytes; duplicate keys/BOM/unknown fields/trailing data; traversal filenames/URLs/encoded separators; rollback/equivocation; SSRF IP/DNS-rebinding/redirect/TLS failure fixtures; exactly sized/corrupt/overlong bodies. | Only exact signed raw bytes accepted; schema all-or-nothing; revision downgrade/equivocation reject; exact SHA-256+size required; invalid URLs/origins/SSRF/redirects/TLS fail before commit; failed downloads leave no cache/state entry. |
| ST-12 | INT-08/09, T-05/08 | Pre-seeded cache with correct, one-byte-changed, truncated, wrong-size, and corrupt-metadata blobs; fake installer/privileged verifier seam. | Cache hit re-verifies digest/size/signature; corrupt entry quarantined/removed and never passed on; unprivileged hash does not authorize root install path; user cache path refused by v1 helper. |
| ST-13 | FS-01..06/09, T-09/10/12 | Synthetic tar/zip/gzip fixtures with `../`, absolute, encoded separators, backslashes, `.`/`..`, duplicates/collisions, symlink/hardlink escapes, devices/FIFOs/sockets, bombs, oversized/deep names; extract into fresh temp tree. | Every malicious archive rejected with no partial publication; no entry written outside staging; valid regular reviewed entries extract safely; no mount/symlink following for hostile archive; cleanup contains no escaped artifacts. |
| ST-14 | FS-04/05/07, T-10/12 | Archive entries with setuid/setgid/sticky, owner UID/GID, xattrs/ACLs/capabilities, unexpected links, bind mount/mount crossing fixtures; verify post-walk. | Special bits/owner/xattrs/caps never applied; disallowed types/links/mounts rejected; allowed reviewed hardlink only to already-extracted regular file; observed nlink/type/device verified; failure removes/quarantines only owned tree. |
| ST-15 | FS-03/07/10, T-05/10/11 | Deterministic race hooks at syscall boundaries swap a parent directory to symlink, replace regular file with symlink/FIFO, or mount a bind point between validation/use; `-race` where relevant. | No write/verify follows swapped symlink or crosses mount; fd-based identity checks reject mismatch; no `chmod`/`chown`/`RemoveAll` on raced path; boundary fails closed without escaping staging. |
| ST-16 | STATE-01, FS-01/08, T-11/25 | Run with umask `0022`, pre-create temp names/symlinks/hardlinks, world/group-writable roots, wrong owner, concurrent temp creation; assert modes via stat. | Private dirs `0700`, files `0600`; temp creation with `O_EXCL` and `O_NOFOLLOW` fails on squatting; insecure roots refused; no shared/predictable temp; cleanup preserves containment. |
| ST-17 | STATE-02/03, T-15/19 | Config fixtures: duplicate keys/escaped duplicates, BOM/invalid UTF-8, null/wrong types, unknown/security-weakening keys, oversized/deep, cycles/duplicates/includes, relative/URI include, wrong owner/mode, symlink target, cwd-only config; valid profiles/includes. | Strict decoder rejects every invalid document and entire effective config before side effects; no cwd auto-load; symlink target ownership/mode checked; includes bounded/deterministic; frozen config cannot change mid-run; no secret/ordered-exec fields accepted. |
| ST-18 | STATE-04/05/09/10, T-08/20 | Fault-inject `EIO`/`ENOSPC` at temp write, fsync, rename, parent dir fsync, and state commit; simulate crash at each point and corrupt state/cache metadata; restart recovery under lock. | No partial entry/state visible; old valid state remains; blob-first/state-last ordering holds; fsync/rename error fails commit; corrupt cache quarantined; corrupt durable state fails closed without resetting approvals/revisions. |
| ST-19 | STATE-06/07, T-20/21/23 | Instrumented lock registry + fake blocking pacman/prompt/network/build; concurrent processes for cache/state/refresh/build; timeout injection and SIGKILL; monitor pacman `db.lck` path sentinel. | Lock order fixed/no deadlock; no cache/state/transaction lock held across prompts/network/build/pacman; timeout returns typed busy; process crash releases flock; pacman sentinel never created/modified/deleted by pscku. |
| ST-20 | STATE-08, INT-04, T-07/22 | Change sync DB digest/config order/Usage/Architecture/keyring/installed set between plan pin and execution; fake helper/pacman with catalog generation fixtures. | Pinned plan invalidated/re-resolved on any fingerprint change; stale snapshot cannot authorize new mutation; changed generation is surfaced; root-side helper resolves against current live config. |
| ST-21 | LOG-01..08, T-03/17/18/25/26 | Canary secrets/tokens/JWT/auth headers/URL userinfo/query/home paths/usernames/hostnames/emails/child output/search text through every logger/error/diagnostic/notification/display path; CRLF/ANSI/huge fields; umask `0022`; rotation/ENOSPC. | No canary/secret/private search text appears in any sink/preview; logs valid bounded JSONL; controls escaped; paths symbolically redacted; dirs `0700`/files `0600`; rotation bounded and concurrency-safe; logging failure does not leak or break non-critical operation. |
| ST-22 | FS-09, STATE-01, T-07/11 | Malicious source IDs/package names/manifest filenames/`%FILENAME%` metadata with traversal, symlink pre-seeding, hardlinks, wrong file types; concurrent replacement of cache blob path. | Cache/state path never derived from unsafe metadata; containment opens reject symlink/wrong type; only digest/label paths used; replaced blob re-verified and rejected; no path escape/overwrite. |
| ST-23 | PKG-02..04, BUILD-01, T-13/23 | Synthetic package archive containing `.install`, `.hook` payload under hook dirs, systemd units, and changed hook content; fake hook scanner and simulated post-hook failure; try hook-bypass flags in helper/config. | Payload inspection finds hooks/scripts without executing/extracting to host; unreviewed AUR/external hook blocks according to policy; hook/change invalidates approval; `--dbonly`/`--noscriptlet` not accepted; post-hook failure/uncertainty reported honestly and no rollback claimed. |
| ST-24 | NET-05/06, BUILD-05, T-24 | Injected transport that fails test on any DNS/socket attempt; run offline queries/cache refresh/telemetry paths and network-enabled/unavailable build fixture. | Offline mode performs zero DNS/socket calls and returns explicit stale/missing results; default build uses network-disconnected flags; telemetry remains disabled/absent; failed network transfer does not commit cache/state. |
| ST-25 | PRIV/BUILD/LOG static guardrails, T-01/02/03 | Architecture/import/build guard scanning implementation for `sh -c`/shell execution, `syscall.Setuid`/setuid bits, forbidden helper imports, raw pacman flag exposure, and logging of secret-named attrs; fuzz all parsers with bounded corpus. | Build fails on forbidden patterns/setuid artifact/helper importing untrusted modules; helper dependency surface is minimal; fuzz targets show no panic/unbounded allocation/hang on bounded inputs. |
| ST-26 | PRIV-01/02/05/08, T-04/21 | Run CLI with euid 0 simulated/in guarded harness; verify read-only unprivileged paths; inspect packaged helper mode and policy examples in disposable test only. | Mutating/build root orchestration refused; read-only works unprivileged without helper; helper binary is non-setuid root-owned with fixed path; policy examples avoid wildcard/`NOPASSWD`/`yes`/`keepenv` and are not auto-installed. |

## 10. Open decisions and limitations

- **No implementation or verification.** These requirements have not been tested
  against code. Exact Go package layout, helper protocol encoding/path, audit sink,
  and policy snippets remain implementation decisions constrained by the
  requirements above.
- **Toolchain baseline.** `go.mod` currently declares Go 1.23 and stdlib-only v1.
  Safe filesystem containment must use an internal fd-relative layer or a reviewed
  module/toolchain bump; `os.Root` alone is not a complete containment answer.
- **Local/AUR/external installation.** v1 supports reviewed official-repository
  transactions through the fixed helper, while local package-file installation
  from AUR/external artifacts is deferred pending a root-owned staging and root-
  side verification design. This is a functional limitation, not a security gap to
  work around with `sudo pacman -U`.
- **Delegated verification.** Official signature/keyring enforcement is delegated
  to pacman. Any future independent verifier must reproduce pacman's policy and
  keyring semantics or be used only as non-authoritative diagnostics.
- **Sandbox availability.** Strong build isolation depends on host kernel support
  (unprivileged user namespaces, namespaces, seccomp, cgroup delegation) and
  administrator-provisioned rootfs templates/external backends. When unavailable,
  untrusted builds fail closed rather than using host makepkg or plain chroot.
- **Hooks and root content remain root-equivalent.** Hook policy and review
  reduce surprises; installed package scripts/executables and hooks can still
  modify the system. Post-hook effects and rollback are not guaranteed.
- **Local audit is not tamper-proof.** Same-UID attackers can alter user logs;
  root helper audit still depends on the host's logging/storage integrity. Strong
  non-repudiation requires external/admin-controlled audit, which is outside v1.
- **Offline refresh/revocation limits.** Offline use cannot discover new key
  revocations, source revisions, or mirror freshness; the last verified cache
  remains stale-labeled and cannot authorize new mutations.
- **Cross-distribution variation.** Tool versions, policy syntax, sandbox support,
  keyring layout, and filesystem semantics differ on Arch-based derivatives and
  non-systemd/minimal systems. Capabilities must be probed, and unsupported safety
  prerequisites must fail closed rather than silently degrade.
