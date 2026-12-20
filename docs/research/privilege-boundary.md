# Privilege separation and elevation boundary for pscku

**Status:** Research and design proposal, dated 2026-12-20, historically retained below. **v0.2.0 partial implementation:** the fixed root-owned non-setuid helper `/usr/lib/pscku/pscku-helper` with closed `install`/`remove`/`full-upgrade` grammar, independent operand validation, fixed `/usr/bin/pacman` argv/env/cwd, mandatory fail-closed audit at `/var/log/pscku/helper-audit.jsonl`, euid-0 refusal for mutations, and fixed `/usr/bin/sudo --` launcher exist with package/CLI tests. doas/pkexec support remains only in the internal elevation library and is not CLI-selectable; no password/askpass/GUI support, helper installer, sudoers/polkit automation, or local/AUR/external installation exists. Policy examples and the full live policy/test matrix below remain proposals; no package installation, package transaction, `sudo`/`pkexec` invocation, or host configuration change was performed for the research. See [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).

**Scope:** Separation between unprivileged pscku orchestration (queries, previews, AUR
review/build, cache/state handling) and privileged package operations (`pacman` install,
remove, refresh/upgrade, and future local package installation). It covers sudo/doas/polkit
mechanisms, helper design, least privilege, argument/environment/PATH validation, package and
payload trust boundaries, auditing, and denial/fallback behavior.

**Relationship to companion documents:** `docs/research/pacman-backend.md` defines the backend
command mapping and the elevation seam; `docs/research/aur-workflow.md` requires non-root builds
and a separate installation step; `docs/research/cache-offline.md` and
`docs/research/external-sources.md` define artifact/cache trust; `docs/research/x11-xfce.md` and
`docs/research/wayland.md` define password-helper and askpass behavior; and
`docs/research/test-strategy.md` defines the fake-runner and opt-in privileged test gates. This
document constrains what may be executed across the elevation seam. In particular, it narrows
the earlier "re-exec `pacman` through sudo/doas" seam to a **fixed, validating helper**; direct
`pacman` execution through a broad sudo/doas rule is not a sufficient least-privilege boundary
for pscku's delegated package operations.

**Method and source quality:** Primary references are Arch Linux manual pages,
`pacman`/`makepkg` manuals, upstream sudo and polkit manuals, Go standard-library
documentation, MITRE CWE definitions, OWASP Cheat Sheets, and NIST SP 800-53 Rev. 5. ArchWiki
pages are community-maintained and are used for Arch-specific operational practice and
cross-checks, not as proof of source-code behavior. All sources were accessed on 2026-12-20
unless noted. The manual-page versions displayed on the Arch site at access time included
pacman 7.1.0, sudo 1.9.17p2, polkit/pkexec 128, and `opendoas`/doas 6.8.2; this research did not
install or exercise those tools.

## 1. Recommendation

1. **Run pscku unprivileged, and run only a minimal helper as root.** pscku must never be
   installed setuid/setgid and must not run the orchestration process as root. Read-only
   queries and previews (`pacman -Q*`, `-Ss`, `-Si`, `-Ssq`, `-Sp`/`-Rp`/`-Sup`, `pacman-conf`)
   never elevate. Mutating operations and AUR builds must fail if pscku itself is running with
   euid 0 rather than silently continuing with root's authority. This follows the least
   privilege and defense-in-depth principles in ArchWiki Security [11] and NIST AC-6 [24].
2. **Make a small, root-owned, non-setuid validating helper the only privileged pscku
   component.** The helper accepts a closed, versioned request vocabulary (for example
   `install`, `remove`, `full-upgrade`), validates every operand itself, constructs the exact
   `pacman` argv from constants, and executes `pacman` directly with no shell. It does not
   accept arbitrary `pacman` arguments, configuration paths, repositories, URLs, local package
   paths, or raw environment variables. Its attack surface is deliberately limited to request
   parsing, validation, audit logging, and one `exec` of a fixed `pacman` path.
3. **Authenticate the caller with an administrator-controlled mechanism, preferably sudo or
   doas in the first implementation; offer polkit/pkexec as an optional desktop backend.**
   Install no default `NOPASSWD` or polkit `yes` rule. The helper requires euid 0 and never
   performs authentication itself. Sudoers/doas/polkit policy must target only the helper, not
   `/usr/bin/pacman`, a shell, or pscku. The helper is not setuid; authentication and
   environment reset remain the responsibility of the audited system elevation tool.
4. **Use defense in depth, with the helper as the authoritative validator.** The unprivileged
   side should validate early for good diagnostics, but the helper must repeat all validation
   after crossing the privilege boundary. Reject anything not in the allowlist, including
   leading `-`, a bare `-`, path/URL/file syntax, control or whitespace characters, unknown
   fields/options, excessive lengths/counts, and unsupported actions. Always insert `--`
   before operand targets in the constructed `pacman` argv. These controls address command and
   argument injection (CWE-78/CWE-88) and untrusted search paths (CWE-426) [15][16][17][18][22].
5. **Do not treat the helper as a sandbox for package code.** Installing a package can run
   maintainer-supplied hooks and install scriptlets as root, so the `install` action is
   inherently root-equivalent for package contents. Least privilege is achieved by limiting who
   can request which operations and by constraining the request surface, not by pretending a
   root `pacman` transaction is unprivileged. Keep AUR `makepkg` non-root and separate from
   installation; never wire the helper into `makepkg --install`/`--syncdeps` or `PACMAN_AUTH`.
6. **Do not support local package-file installation through the v1 helper.** A user-supplied
   path passed to a root process creates a check-then-use race and a signature-policy hazard
   (CWE-367) [19]. A future local-package action needs a separate root-owned staging and
   verification design (or an appropriately protected file-descriptor protocol) and must use
   the host's configured signature policy. Until then, the helper rejects paths, URLs, `-U`,
   and AUR/build actions.
7. **Do not automatically fall back to a broader mechanism.** If the helper is absent,
   unauthorized, invalid, unsupported, or the authentication is canceled/unavailable, pscku
   fails closed with an actionable typed error. It must not retry with direct `sudo pacman`,
   `su`, a shell, another authentication backend after a prompt, `--noconfirm`, weakened
   signature settings, disabled sandbox flags, or lock deletion. Read-only operations must
   continue to work without elevation.
8. **Audit both sides of the boundary.** The helper writes structured, root-owned records for
   accepted/denied requests and the constructed command/result, without passwords or secrets.
   Sudo/doas/polkit authentication logs and pacman's own transaction log complement—but do not
   replace—helper logging. Treat logged untrusted strings as data to encode and bound, not as
   trusted message text [20][23].

## 2. Assets, actors, and trust boundaries

### 2.1 Assets

| Asset | Why it matters |
| --- | --- |
| System root filesystem (`/`, `/usr`, `/etc`, `/boot`) | Package installation, hooks, and scriptlets can modify system files, configuration, boot artifacts, services, and permissions. |
| Pacman database, cache, lock, logs, and GnuPG keyring (`/var/lib/pacman`, cache/log paths, `/etc/pacman.d/gnupg`) | Integrity of the installed-package database, package authenticity policy, transaction state, and audit history. Paths are host-configured and may be overridden by pacman options [1][2]. |
| Pacman configuration, repository definitions, `SigLevel`, `HookDir`, `UseSyslog`, `LogFile`, `DownloadUser`, and sandbox settings | These decide which repositories and signatures are trusted, which hooks can execute as root, how packages are downloaded, and where transactions are logged [1][2]. |
| Package payloads, install scripts (`.install`), hooks, systemd units, and maintainer scripts | Signed official packages and reviewed local packages run trusted code with package-manager privileges; untrusted AUR code must not run as root [3][4][9][14]. |
| Helper executable and elevation policy (`sudoers`, `doas.conf`, polkit `.policy`/`.rules`) | These are the actual authority boundary; if a user can modify them or name a different helper, the boundary is lost. |
| User-owned pscku caches, state, build workspaces, downloaded artifacts, environment, and TTY/session | Untrusted or attacker-influenced inputs must not be handed to root without validation; root must not trust user-writable paths or metadata. |
| Authentication secrets (user/admin passwords, PAM state, polkit agent state, askpass data) | Must never appear in argv, environment, helper logs, pscku logs, or error messages; askpass/agent helpers are part of the security path [5][9][12]. |
| Audit logs and system availability | Package transactions can lock the database or break the system if the package or requests are wrong; denied attempts must be visible without enabling log injection or disk exhaustion. |

### 2.2 Actors

| Actor | Trust assumption and capabilities |
| --- | --- |
| Invoking non-root user and any process running with that UID | **Untrusted.** Controls pscku arguments, environment, working directory, user files, and can race user-owned paths. A malicious caller may talk to the helper directly, not only through pscku. |
| Other local users/processes | May modify group/world-writable files, predict temporary names, read world-readable logs, or attempt races; must not be able to influence root decisions through shared writable state. |
| Remote mirrors, AUR, and external sources | **Untrusted until verified.** Serve package databases, packages, source metadata, and build files. Signatures, keyrings, checksums, review, and network policy provide trust—not the transport or helper [1][2][3][4][14]. |
| Local administrator | **Trusted to configure policy**, but misconfiguration (for example `NOPASSWD`, `env_keep`, `ALL`, polkit `yes`, or broad sudoers wildcards) can collapse the boundary. The design should make the safe configuration the small, obvious one. |
| Authentication stack: sudo/doas/pkexec, PAM, polkitd, agents | **Trusted to authenticate and launch** when correctly configured. Their policies, environment behavior, caching, and logging semantics differ; the helper must not depend on undocumented behavior. |
| Root-owned pscku helper | **Trusted, minimal TCB.** It is the first code in the boundary that trusts caller-supplied arguments only after validation. It must not import untrusted parsers, network clients, AUR build logic, or GUI code. |
| `pacman` and official repository content | `pacman` is trusted to enforce configured transaction behavior; packages and scripts are trusted according to the host's signature policy and administrator review. A package install is still root-equivalent for the package contents. |
| Desktop/notification/askpass helpers | Trusted only when resolved from fixed, trusted paths. Their environment and the user's session variables are not trusted. |

### 2.3 Trust boundaries

```text
+-------------------------------------------------------------------+
| Unprivileged user session                                         |
|   pscku CLI/library: queries, previews, AUR review/build, cache    |
|   attacker-controlled: argv, env, cwd, files, cache, TTY/D-Bus    |
+-----------------------------|-------------------------------------+
                              | closed request: action + validated package targets
                              | (no raw pacman flags, paths, URLs, env, shell)
                              v
+-------------------------------------------------------------------+
| Elevation/auth boundary: sudo | doas | pkexec + polkit            |
|   PAM/admin authentication, policy match, timestamp/agent handling |
+-----------------------------|-------------------------------------+
                              | root-owned, non-setuid helper; admin policy
                              v
+-------------------------------------------------------------------+
| Root-owned pscku-helper (minimal TCB)                             |
|   repeat validation, audit, construct constant pacman argv        |
|   fixed absolute pacman path, fixed PATH/env, cwd "/", no shell   |
+-----------------------------|-------------------------------------+
                              | execve fixed argv; inherited TTY for prompts
                              v
+-------------------------------------------------------------------+
| pacman (euid 0)                                                   |
|   config/signature policy, repo/db/cache, transaction lock,       |
|   hooks and install scriptlets, pacman log                        |
+-----------------------------|-------------------------------------+
                              v
+-------------------------------------------------------------------+
| System root filesystem / package payload / package-provided code  |
+-------------------------------------------------------------------+
```

The critical crossing is **user-controlled request -> helper -> root `pacman`**. The request is
data until the helper has validated it. Once valid, package-manager and package-content effects
are privileged by design; the helper cannot confine a malicious signed package or a malicious
root-run `post_install` script. Those are controlled by repository/signature trust, package
review, and administrator policy, not by argument validation or unlinking a shell.

## 3. Concrete threats and escalation/injection scenarios

The following scenarios are realistic failure modes for a package-manager front end. The
controls are requirements for the boundary, not claims that current code implements them.

| ID | Concrete scenario | Impact | Required control |
| --- | --- | --- | --- |
| P1 | **Shell construction.** pscku runs `/bin/sh -c "sudo pacman -S --needed <input>"` or `exec.Command("sh", "-c", ...)`. A crafted target such as `foo; ...` or `$(...)` executes arbitrary commands as the caller or, inside an elevation path, as root [16][22]. Even quoting in one layer is fragile when multiple layers re-parse strings. | Root code execution; full host compromise. | Never invoke a shell for orchestration or the helper. Pass a program and each argument as separate Go `exec.Command` elements; Go's `os/exec` explicitly does not invoke a shell or expand globs [15]. The helper constructs its own argv from constants. |
| P2 | **Option/argument injection.** A package target is passed without `--` or is accepted as a raw pacman option. `--overwrite '*'`, `--config /home/u/pacman.conf`, `--hookdir /home/u/hooks`, `--gpgdir /home/u/keys`, `--root /tmp/root`, `--dbpath /tmp/db`, or `-U /tmp/x.pkg.tar.zst` changes what root `pacman` reads, trusts, or writes. A bare `-` can also activate pacman's "read targets from stdin" behavior [1]. | Root-controlled configuration, hooks, keyring, paths, or package files; bypass of conflict/signature controls; privilege escalation [17][22]. | Helper accepts only an action enum plus allowlisted package names/constraints, never raw options. Always insert `--` before targets. Reject targets beginning with `-` or `.`, a bare `-`, whitespace/control characters, paths, URLs, and extra operands for operand-free actions. Validate length and count. The helper itself must parse only its own closed grammar, not a generic option parser that can silently accept flags. |
| P3 | **Broad sudoers rule with argument wildcard.** An administrator adds `%pscku ALL=(root) /usr/bin/pacman -S --needed *`, intending "install only". Sudoers matches command-line arguments as a single concatenated string, and `*` matches spaces and additional words [6]. The user appends `--overwrite '*' --hookdir /tmp/h --config /home/u/pacman.conf`, or chooses options that subvert the intended transaction. Regex rules are hard to maintain and still leave arbitrary package-manager semantics. | The rule grants more than package installation policy; effectively a root package-management capability with attacker-selected flags. | Do not grant pscku a direct `pacman` sudoers/doas/polkit rule. Grant only the fixed helper path. Put action/target validation in the helper, where the ambiguity of shell-style wildcard argument matching does not apply. If an administrator independently permits `sudo pacman`, that is outside pscku's boundary and must not be used as its fallback. |
| P4 | **Environment injection into a privileged child.** A user sets `BASH_ENV=/home/u/evil`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `GCONV_PATH`, `TAR_OPTIONS`, `PYTHONPATH`, `PERL5OPT`, `HOME`, `TMPDIR`, `PATH`, or `SUDO_ASKPASS`. If the elevation policy preserves it (`SETENV`, `env_keep`, doas `keepenv`/`setenv`, or helper uses the inherited environment), a shell, hook, helper subprocess, or privileged child loads attacker code or configuration [6][8]. | Root code execution or credential theft, depending on which layer consumes the variable. | Do not use `sudo -E`, `-i`, `-s`, or `SETENV`. Sudoers' default `env_reset` is helpful [6], but the helper must independently clear its child environment and set a fixed minimal allowlist (`PATH`, locale, and only admin-approved proxy/TTY settings if needed). Never pass `SUDO_*`, `PKEXEC_UID`, `SUDO_ASKPASS`, `LD_*`, shell-startup variables, or user `TMPDIR`/`HOME` to pacman. Validate configured values from root-owned policy, not from caller environment. |
| P5 | **PATH/search-path hijack.** The helper resolves `pacman` through `PATH`, pscku resolves the helper/elevator through the user's `PATH`, or a hook invokes a bare command with user-controlled `PATH`. A user places `~/bin/pacman` (or `~/bin/sh`) first; if the privileged process searches that path, it executes attacker code as root [18]. | Root code execution; bypass of all argument controls. | Resolve the helper, elevators where applicable, and `pacman` through fixed absolute paths in root-owned directories (final path is a packaging decision). Do not rely on `exec.LookPath` or a user `PATH` for any privileged executable [15][18]. Set pacman's `PATH` to a fixed administrator-controlled value. Verify root-owned directories/permissions during packaging and deployment; never place the helper or policy in a user-writable directory. |
| P6 | **User-controlled config/keyring/hook/path TOCTOU.** The helper accepts a user path for a config, hook directory, keyring, local package, or log/write location. The unprivileged side checks it, then the root side opens it later; an attacker swaps a file or symlink between check and use, or exploits an already-user-writable directory [2][19]. A user-supplied `HookDir` is especially direct root code execution. | Root reads or executes attacker-chosen files; unsigned/attacker-signed packages; arbitrary root hook execution. | Never accept path-valued options from the caller. Use the host's fixed `/etc/pacman.conf`, its configured keyring/cache/db/log paths, and administrator-owned hook directories. Do not accept `--config`, `--root`, `--dbpath`, `--cachedir`, `--logfile`, `--gpgdir`, `--hookdir`, or `--sysroot`. Bind logs to a root-owned location. Defer local package paths to a future root-side verification/staging design (Section 5.5). |
| P7 | **Malicious AUR/PKGBUILD or build-time elevation.** A review-bypassing or compromised PKGBUILD runs at build time as the invoking user; a wrapper mistakenly runs `makepkg` via sudo or exposes a `build-and-install` helper action. The PKGBUILD or its `.install`/package hooks then modify the host as root. `makepkg` itself refuses euid 0 with exit code 10 [4], but a wrapper can bypass that check by changing which process runs or by running an install script as root. | Root code execution; persistent system compromise; violation of AUR review boundary [14]. | Keep build and install separate. Build only as an unprivileged user with a sanitized environment; never elevate `makepkg`, `git`, or a PKGBUILD interpreter. The helper exposes no build action and must reject any attempt to run `makepkg`. Installation is a separate explicitly confirmed request; even then, package scripts/hooks run as root and require review/signature trust. Do not connect the helper to `makepkg --install`/`--syncdeps` or `PACMAN_AUTH`. |
| P8 | **Local package/signature-policy bypass.** The host has `LocalFileSigLevel=Optional` (or an attacker supplies a config/keyring), and a local `.pkg.tar.*` is installed through an unvalidated path or via `--gpgdir`/`--config` from a user directory. The package is unsigned or signed by a key the attacker controls [1][2]. | Installation of unverified root code; integrity compromise. | The v1 helper does not accept local package paths or `-U`. Never permit caller-supplied `--config`, `--gpgdir`, or signature/sandbox weakening. Keep the host's configured `SigLevel`, `DownloadUser`, and sandbox behavior. A future local action must copy/open bytes into root-owned storage and verify there, using the administrator-selected keyring/policy; an unprivileged hash check before a root path open is not sufficient [19]. |
| P9 | **Askpass/password-helper hijack or leakage.** pscku uses an inherited `SUDO_ASKPASS` or searches `PATH` for `zenity`/askpass and launches an attacker path. The attacker program captures the password or returns a malicious prompt; or pscku pipes a password with `sudo -S`, mixing it with pacman's stdin/TTY and risking logs. `sudo -A` executes the askpass helper; `SUDO_ASKPASS` can name that helper [5][12]. | Credential theft, failed or unintended elevation, password disclosure. | Use only an administrator-configured, fixed, root-owned askpass helper path (or let sudo's `sudo.conf`/policy-configured helper run); discard inherited `SUDO_ASKPASS`/`ASKPASS` unless it is the explicitly trusted path. Preserve the TTY/agent boundary. Never put passwords in argv, environment, logs, or files; never use `sudo -S`; no second prompt/backend retry after cancel. Follow the desktop documents' secret-handling contract. |
| P10 | **Audit-log injection or secret leakage.** An error message or target containing CR/LF/control characters is written to a log; an attacker forges extra entries, terminal escape sequences, or hides activity. A proxy URL with credentials or an askpass secret is copied into a log/error. `CWE-117` and OWASP describe log forging as a security issue when logs are parsed downstream [20][23]. | Misleading audit trail, false attribution, secret exposure, log parser/resource abuse. | Validate and reject control characters in request fields; log only validated target tokens/action/status and structured fields. Use structured encoding (for example JSON lines) with bounded lengths and safe escaping, not concatenated free-form text from untrusted strings. Never log passwords, askpass output, raw environment, or URL userinfo. Restrict log read/write permissions and plan rotation/size bounds. |
| P11 | **Running the whole pscku as root.** A user invokes `sudo pscku ...`, or a wrapper sets euid 0 for the whole program. Parsers, HTTP/AUR/Git handling, user cache/state reads, config discovery, and build helpers then run with root privileges and may trust user-writable files/environment; `makepkg` may be attempted as root [4]. | Broad root attack surface and accidental root-owned writes; environment/path injection; violation of least privilege [11][21]. | pscku's normal orchestration must refuse mutating/build modes when euid 0 and instruct the user to run unprivileged. Only the minimal helper may execute as root. Do not adopt a user's cache/state/log paths as root; never use `sudo` to run the whole Go program. |
| P12 | **Over-broad or passwordless policy / setuid helper.** The helper is installed setuid, or sudoers grants `NOPASSWD` to all users, or polkit policy uses `allow_active=yes`, or a policy file/directory is writable by non-root. Any local user can invoke package operations without administrator authentication, or modify the helper/policy. | Unauthorized package installation/removal; full system compromise; audit bypass. | Do not make the helper setuid/setgid. Install helper and policy root-owned with restrictive permissions; require administrator-controlled authentication by default. Grant only an explicit admin/delegated group, not all users. No `NOPASSWD`/polkit `yes` by default; review policy file ownership/modes (sudoers is conventionally `root:root 0440` [12]). Do not let pscku automatically write policy files. |
| P13 | **Polkit/D-Bus confusion and implicit/persistent authorization.** A polkit rule returns `yes` for `wheel`, uses `auth_admin_keep` while policy depends on target arguments, or a D-Bus service trusts a caller-supplied UID/PID or `command_line` string. `pkexec` does not validate program arguments; polkit's `*_KEEP` authorizations are cached for the action and subject even if lookup variables differ [9][10]. | Unintended subsequent privileged requests; argument smuggling; authorization bypass if service trusts untrusted identity/command text. | Prefer `auth_admin` (not `yes`/`*_KEEP` by default) for package actions. Treat `pkexec` action selection as authentication/UX, never as argument validation; the helper validates independently. If a future D-Bus mechanism is added, authorize every request against the bus sender subject using polkit (or an equivalent trusted policy), never caller-supplied identity/PID/command strings [10]. Verify policy with `pkcheck`/`pkaction` in a disposable test environment. |
| P14 | **Preview-to-execution drift and root-side races.** pscku previews package set `foo` as an unprivileged user. Between preview and elevation, sync databases/mirrors change or the attacker changes the request; the helper executes a stale `--noconfirm` plan. A cached package or manifest file is replaced after the user's hash check but before root opens it [2][19]. | Different packages/versions/dependencies installed than shown; bypass of approval intent; root opens attacker-controlled bytes. | Treat unprivileged preview as advisory; the helper passes only validated package names/version constraints and lets root `pacman` resolve against the root-owned config. Do not accept a caller-generated plan/token as proof of root-side contents. Do not accept `--noconfirm` from the caller in v1; keep pacman's interactive prompts, especially provider/group/HoldPkg prompts. For future file installation, verify the actual bytes inside root-owned staging, never by path re-check. |
| P15 | **Unsafe fallback and lock/security disabling.** Helper missing/denied -> pscku automatically falls back to `sudo pacman`, `su`, or `pkexec sh`; or a failed transaction triggers lock deletion, `--overwrite`, `--disable-sandbox*`, or a signature-policy change. | Boundary bypass; concurrent corruption; weakened verification; root writes. | Fail closed with a typed error when helper/policy is unavailable or authentication fails. Never delete `/var/lib/pacman/db.lck`, never retry automatically with weaker flags, and never modify host config/signatures/locale/environment to "make it work". Surface pacman's failure and let the administrator remediate [1][2][25]. |

## 4. Comparison of privilege mechanisms

The mechanisms below are not equivalent. A mechanism that only launches an arbitrary root
process (broad sudo/pkexec) authenticates the user but does not make the operation
least-privilege. The recommended design is a **validating helper invoked through one of the
administrator's existing elevation mechanisms**.

| Mechanism | Privilege footprint / authorization | Input enforcement | Environment and PATH behavior | UX / availability | Audit behavior | Assessment |
| --- | --- | --- | --- | --- | --- | --- |
| Run pscku itself as root / setuid pscku | Whole Go program has root; setuid adds a custom privilege boundary and broad attack surface [11][21]. | No meaningful boundary; pscku parses untrusted data and AUR content while root. | Must recreate environment/PATH/password safety; setuid binaries need careful startup and are a known escalation target [11]. | "Just works" until it writes root-owned user files or runs untrusted build logic. | Logging depends on pscku; root process may not have an audited wrapper. | **Reject.** Violates least privilege and build non-root requirement [4][11]. |
| Direct `sudo`/`doas`/`pkexec` -> `pacman` (no helper) | Elevates directly into pacman; broad `pacman` rule effectively delegates package-manager authority. | Sudoers matches args as a concatenated string; `*` spans spaces; pkexec explicitly performs no argument validation; doas args are literal matching but still cannot express safe dynamic package policy [6][8][9]. | Sudo/doas reset environment by default, but `SETENV`/`keepenv`/`env_keep` can break it; pkexec has a minimal env; PATH must still be fixed [5][6][8][9]. | Simplest for admins already using `sudo pacman`; pkexec can show a GUI agent. | Sudo/doas log wrapper attempts; pacman logs transactions; no component enforces pscku's action allowlist or validates targets. | **Reject as pscku's supported boundary.** Acceptable only as an explicit administrator's own unrestricted policy, never as an automatic fallback. |
| **`sudo`/`doas` -> fixed validating helper** | Helper is root-owned, non-setuid; policy allows only the helper path; authentication via PAM/password (sudo/doas). Helper executes fixed pacman argv. | Helper implements the closed schema and authoritative validation; sudoers/doas rule cannot open arbitrary flags through the helper. No shell. | Sudo defaults to `env_reset`; doas creates a new environment by default; helper additionally clears env, fixes `PATH`, absolute pacman path, and cwd. Avoid `SETENV`/`keepenv`. [5][6][7][8] | Works over TTY/SSH/headless without D-Bus or a graphical agent. Sudo supports `-A`/configured askpass; doas is terminal-oriented and simpler. Sudo may cache credentials per TTY; doas can use `persist` only if configured [5][7][8]. | Sudo logs allowed/denied attempts to syslog/audit and optionally I/O; doas logs successful commands unless `nolog`; helper adds structured request/result audit [6][8]. | **Recommended default first implementation.** Smallest new privileged code and broad host availability; requires administrator policy install. |
| `pkexec` -> fixed validating helper (polkit action) | `pkexec` is a setuid launcher using polkit; action can require `auth_admin`; helper is root-owned/non-setuid. Polkit action/rule only controls authentication, not argument safety. | Same helper validation required; `pkexec(1)` explicitly says it does no validation of program arguments [9]. Define specific actions per verb (`exec.path` + `argv1` annotation) and never rely on generic `command_line` for security [9][10]. | `pkexec` sets a minimal environment and does not forward GUI variables by default; helper clears again and uses fixed paths/cwd. Never use `--keep-cwd` from a user-writable directory [9]. | Good graphical UX when a polkit agent and system D-Bus exist; not guaranteed on minimal XFCE (example: no graphical agent) or TTY-only systems; error 126/127 semantics need mapping [9][12][13]. | Polkit rules can log with `polkit.log()` at authpriv; `pkexec`/polkit auth logs and helper audit supplement each other [10][13]. | **Good optional desktop backend.** Must still use the validating helper and `auth_admin`; not a substitute for helper validation or for headless availability. |
| Polkit + long-running root D-Bus service | Root daemon exposes methods over system D-Bus; polkit authorizes each request; daemon must treat every subject as untrusted and check authorization [10]. | Daemon must validate all args and verify the actual bus sender; caller-supplied UID/PID/argv/`command_line` cannot be trusted. Root daemon increases persistent attack surface. | Daemon controls env/cwd internally but runs long-lived with root; needs careful lifecycle, update, and failure handling. | Smoothest GUI/async UX if implemented well; requires D-Bus, polkitd, service packaging, bus policy, and a working agent; more deployment complexity than pkexec. | Centralized application logging possible, but polkit auth logging/audit integration is additional work; root service needs hardening and monitoring. | **Defer** until a concrete async/GUI requirement justifies the larger privileged service; not needed for v1. |
| Setuid/setgid helper or file capabilities | Custom binary always has elevated effective privilege at entry; must authenticate/authorize callers itself. File capabilities grant a subset of root powers but `pacman` + hooks/scriptlets need broad filesystem/ownership/namespace effects, not a clean capability subset. | Must implement authentication, deskilling, fd/path hygiene, and validation in a small native/Go program; setuid/setgid environments are hostile. | Loader/environment sanitization and runtime behavior must be proven; extra SUID binaries are a known attack surface [11]. | No admin policy integration or standard password/agent workflow unless reimplemented. | Logging/audit must be implemented from scratch; no standard sudo/polkit audit semantics. | **Reject.** Use sudo/doas/pkexec for authentication and keep the helper non-setuid. Capabilities are not a substitute for package-manager root semantics. |

### 4.1 Mechanism-specific notes

- **Sudo.** Sudo is a setuid-root command launcher that authenticates according to policy
  (commonly the invoking user's password via PAM), supports a per-terminal credential cache,
  and logs allowed and denied attempts. Its `sudoers` plugin has `env_reset` on by default, but
  `secure_path` is disabled by default; do not rely on either setting alone [5][6]. Sudoers
  argument matching uses shell-style wildcards over a **single concatenated argument string**,
  so a wildcard can match additional words and options; the manual recommends regex or
  external processing for nontrivial arguments, and notes that allowing a command that permits
  shell escapes gives root shell access [6]. The safe sudoers rule therefore names only the
  helper and does not grant `NOPASSWD`, `SETENV`, `ALL`, or `/usr/bin/pacman`.
- **Doas.** OpenDoas provides a small, simple setuid-root launcher with a new environment by
  default; it sets `HOME`, `LOGNAME`, `PATH`, `SHELL`, `USER`, and umask for the target and
  inherits `DISPLAY`/`TERM` unless configured otherwise [7]. `doas.conf` uses last-match
  semantics, denies when no rule matches, and can retain environment only with `keepenv` or
  `setenv`; successful commands are logged to syslog unless `nolog` is set [8]. It does not
  provide sudo's `-A` askpass contract or polkit's desktop agent; it is a reasonable optional
  elevation backend for TTY/headless installations where already configured.
- **Polkit/pkexec.** Polkit is an authorization framework in which a privileged *mechanism*
  asks the polkit authority about an untrusted *subject*; the mechanism remains responsible for
  handling the request safely [10]. Policies define actions and default authorizations such as
  `auth_admin`; rules can override them in JavaScript, and `*_KEEP` results are cached for the
  action and subject even when lookup variables differ [10]. ArchWiki notes that polkit is
  intended to expand access to privileged services and does not curtail users who already have
  sudo/root access; `sudoers` remains necessary for restricting privileged users [13].
  `pkexec` adds a setuid launcher, uses the generic `org.freedesktop.policykit.exec` action by
  default, can select another action via `org.freedesktop.policykit.exec.path` (and optionally
  `argv1`), sets a minimal environment, runs the program in the target's home unless
  `--keep-cwd`, and explicitly does **not** validate arguments [9]. It returns 126 when the
  user dismisses authentication and 127 for denial/unavailable/error, which must not be
  confused with a privileged program's own status [9]. A custom `pkexec` action with
  `auth_admin` is suitable for a GUI-friendly adapter to the same validating helper.
- **Why not a root D-Bus service now.** A persistent root daemon provides smoother
  asynchronous/graphical interaction but adds a long-running privileged network/IPC endpoint,
  bus policy, lifecycle/update obligations, and per-request authorization correctness. Polkit
  only decides authorization; it does not make the mechanism's parsing or identity checks
  safe [10]. This is disproportionate for v1 and unnecessary for TTY-oriented package
  management.

## 5. Recommended least-privilege boundary

### 5.1 Process and privilege model

1. **Unprivileged pscku.** The normal process runs with the invoking user's UID/GID, reads
   host configuration and package metadata through unprivileged tools, and never holds root
   capabilities. It never performs `seteuid(0)`, never invokes `sudo` from within a shell, and
   never runs `makepkg` as root. Queries and previews always use the unprivileged runner [25].
2. **Root invocations are refused for orchestration.** If the normal pscku process is started
   with euid 0, mutating package operations and AUR builds should return a clear error and
   instructions to run unprivileged. Read-only diagnostics may be allowed only if they do not
   write cache/state into a user's home; the simplest policy is to refuse root orchestration
   altogether and leave root work to the helper and system administration.
3. **One helper executable.** The helper is a separate, small, root-owned binary at a fixed
   path (for example a packaging-selected libexec directory; exact path is an implementation
   decision). It is **not** setuid/setgid and is not writable by non-root. Its source/TCB must
   not include pacman output parsing, HTTP/AUR/Git clients, package reviewing, `makepkg`
   invocation, plugin loading, or GUI code. It only parses a closed request, validates it,
   writes audit records, and executes one fixed `pacman` argv. Prefer a statically linked Go
   binary without cgo/dynamic plugin loading if Go remains the implementation language; verify
   that choice in the implementation's build/release design.
4. **Elevation.** The administrator configures sudo/doas/pkexec policy to launch only this
   helper. Authentication happens in the system tool (PAM/polkit agent), not in pscku or the
   helper. The helper refuses to proceed unless euid 0; it must not try to authenticate,
   self-elevate, or fall back to another mechanism.
5. **No setuid helper.** Setuid/setgid pscku or helper binaries are prohibited. Authentication,
   password prompting, environment reset, and policy matching belong to the existing,
   administrator-configured elevation tool; a custom setuid program would add a new
   privileged parsing surface and must reproduce these controls [11].
6. **The helper is a privileged broker, not a sandbox.** Once the helper invokes root
   `pacman`, package maintainer code and hooks run with package-manager authority. This is
   accepted only because the administrator chooses which repositories/keys/packages are
   trusted. The helper reduces the *request* surface, not the authority of an accepted package
   transaction.

### 5.2 Closed request grammar and input validation

The exact wire format is an implementation decision, but the helper's accepted request must
satisfy all of these rules:

- **Versioned protocol without downgrade.** The helper binary/package defines the accepted
  protocol version, for example through a versioned helper name or package version; if a
  protocol version field is present it must carry a fixed accepted value (and must not precede
  the action operand, so `pkexec` `argv1` selection remains unambiguous). An unknown
  helper/protocol version fails with `protocol-mismatch`. There is no negotiation to a looser
  version.
- **Closed action set.** The first positional operand is one of a small fixed action enum. For
  v1, map at most:
  - `install <target>...` -> `pacman -S --needed --color never -- <targets>`
  - `remove <target>...` -> `pacman -R --color never -- <targets>`
  - `full-upgrade` (no package operands) -> `pacman -Syu --color never`
  These mirror the reviewed command mapping [25]. Do not expose arbitrary pacman flags,
  `--overwrite`, `--nodeps`, `--dbonly`, `--noscriptlet`, `--assume-installed`, `-U`, `-Sy`
  alone, sandbox-disable flags, or config/path overrides. Optional behaviors such as
  `-Rs`/`-Rn` should be distinct reviewed action variants or absent in v1, never a
  pass-through option string. Keeping the action first also lets a `pkexec` `exec.argv1`
  annotation select a specific polkit action without using unsafe `command_line` matching [9].
- **No caller-controlled confirmation bypass in v1.** Do not accept `--noconfirm` from the
  unprivileged caller. Keep pacman's interactive provider/group/HoldPkg confirmation prompts
  except where an administrator later approves a separately documented non-interactive action.
  An unprivileged preview/plan is advisory; root-side resolution is authoritative.
- **Target allowlist.** Accept only package targets conforming to the documented package-name
  grammar: alphanumerics plus `@ . _ + -`, not starting with `-` or `.`; optional repository
  qualification with a single `/` where both sides are validated; optional version constraint
  where supported by the action and strictly parsed using the documented comparison operators
  and version token rules [1][3][25]. Do not split package names on `-`. Reject:
  - empty target or empty operand list where one is required;
  - a bare `-` (pacman's stdin-target mode) [1];
  - targets beginning with `-` or `.`;
  - whitespace, NUL, CR/LF, other control characters, or non-ASCII bytes outside the allowed
    class;
  - absolute/relative paths, `..` path segments, URLs, `file://`, and any slash outside the
    single repository separator;
  - shell metacharacters or quoting characters outside the package/version grammar;
  - duplicate/ambiguous forms or an excessive total size/count (propose a bounded target count
    and total byte limit; failure is a validation error, not truncation).
- **Operands are not options.** For operand-free `full-upgrade`, reject every additional
  operand. For `remove`, accept exact package names only (no version constraints/repo
  selection unless a future action explicitly documents it). Do not accept a target that
  parses as a pacman option under any spelling. `--` in the constructed pacman argv is
  defense in depth, not a substitute for validation [22].
- **No generic option parser ambiguity.** Parse the helper's own request with a strict,
  bounded parser that rejects unknown tokens and extra fields. Do not place a generic
  `flag`/getopt parser before the allowlist in a way that permits `--`/short-option aliases or
  environment-driven option injection. If a structured/JSON request is used, enforce a strict
  schema, canonical encoding, field allowlist, nesting/length/size bounds, and reject unknown
  fields; JSON must never contain shell commands or environment overrides.
- **The helper must not import pscku's untrusted workflow.** Share only a small pure validator
  or duplicate the constant grammar inside the helper; the helper must not call the
  unprivileged parser to decide whether input is safe. Session identity (`SUDO_UID`,
  `PKEXEC_UID`) is audit context only, never an authorization decision; authentication has
  already been decided by the elevation layer.

### 5.3 Execution environment and PATH

The helper must execute `pacman` like this conceptually:

```text
argv: [/fixed/absolute/pacman, <fixed action flags>, --color, never, --, <validated targets>]
env:  fixed minimal allowlist only (for example PATH, LC_ALL/LANG; admin-approved proxy
      settings only if required and validated; no inherited caller environment)
cwd:  "/" (root-owned)
shell: none
```

Specific rules:

- **Absolute executable.** Use a fixed root-owned pacman path resolved by the administrator's
  packaging/policy, not `LOOKPATH` over the caller's `PATH`. `exec.LookPath` searches `PATH`
  and Go only rejects current-directory-relative results; it does not make a user-controlled
  `PATH` safe [15][18]. Package hooks or scripts that invoke other commands must inherit a
  fixed administrator-controlled `PATH`, not the caller's.
- **Clear environment.** Construct `cmd.Env` from an explicit allowlist; never pass
  `os.Environ()` from the elevated process to pacman. Exclude `LD_*`, `GCONV_PATH`,
  `GLIBC_TUNABLES`, `BASH_ENV`, `ENV`, shell function variables, `PYTHON*`, `PERL*`,
  `RUBYOPT`, `NODE_OPTIONS`, `TAR_OPTIONS`, `HOME`/`TMPDIR` from the caller, `SUDO_*`,
  `PKEXEC_UID`, `SUDO_ASKPASS`, `SSH_ASKPASS`, and pscku test hooks. Locale should be fixed or
  explicitly selected; do not rely on elevated output for parsing (use unprivileged
  previews/queries for structured parsing) [25].
- **Network proxy policy is administrator policy.** If root `pacman` needs
  `http_proxy`/`https_proxy`, take it from a root-owned administrator configuration rather
  than the caller environment, validate it as a URL without credentials/control characters,
  and never log its value if it could contain credentials. If the administrator does not
  configure one, fail the download rather than adopting a user proxy.
- **Fixed cwd and fds.** Set `cmd.Dir="/"`; do not preserve a user-writable cwd. Let the helper
  inherit only the TTY/stdin/stdout/stderr needed for pacman's own prompts/output; do not
  pass user-opened descriptors to root. Never invoke `sh -c`, `bash -c`, `sudo -i`, `sudo -s`,
  or a login shell.
- **No shell at any layer.** The helper itself must not call `sudo`/`pkexec`/`su` (it is
  already root), must not run `system("...")`, and must not build command strings. Use
  `exec.Command`/`exec.CommandContext` with separate argv elements [15]. Always include `--`
  before pacman targets [22].
- **Resource and cancellation policy.** Bound helper input and output logging; hash/truncate
  oversized pacman output in helper logs rather than logging unbounded data. Once a pacman
  transaction starts, do not automatically retry or kill/restart based on a timeout; report
  pacman's exit/signal and preserve its lock/diagnostic state. Cancel before launch stops
  without prompting again.

### 5.4 Policy installation and examples

The helper and policy are **administrator-provisioned**; pscku must not install the helper,
edit `sudoers`, write polkit policy, add groups, or change host configuration automatically
[11][25]. Installation documentation should show the exact path and require validation of file
ownership/modes.

Illustrative sudoers shape (not installed automatically; verify with `visudo`; use a dedicated
delegated group if package management is delegated):

```text
# Illustrative only. The helper validates all operands.
%pscku ALL=(root) NOSETENV: /usr/libexec/pscku-helper
```

This rule does not permit `/usr/bin/pacman`, a shell, `ALL`, `NOPASSWD`, or `SETENV`. Because no
arguments are listed in the rule, sudo permits arbitrary arguments to the named helper; that is
acceptable only because the helper's own closed grammar rejects all non-allowlisted input.
Sudo's `env_reset` default and `NOSETENV` provide defense in depth, but the helper still clears
its child environment [5][6]. Ensure `/etc/sudoers` and `/etc/sudoers.d` entries are root-owned
and use `visudo`; the conventional sudoers mode is `0440` [12].

Illustrative doas shape (if OpenDoas is the administrator's chosen elevator; verify with the
host's `doas -C` tooling before use):

```text
# Illustrative only; no nopass, no keepenv, no setenv.
permit :pscku as root cmd /usr/libexec/pscku-helper
```

Doas' last matching rule wins and unmatched requests are denied [8]. Do not use `nopass`,
`keepenv`, `setenv`, or a broad target rule.

If the polkit/pkexec adapter is offered, define one action per helper action, for example
`org.pscku.package.install`, `org.pscku.package.remove`, and `org.pscku.package.upgrade`, with
`auth_admin` for the applicable defaults and administrator rule; do not default to `yes` or
`*_KEEP`. Select the helper with `exec.path` and the action token with `exec.argv1` where
appropriate, while keeping the helper's own validation authoritative [9][10]. `pkexec` must be
called with the fixed helper path and separate arguments, without `--keep-cwd`, and with the
usual exit mapping (126 canceled/dismissed, 127 denied/unavailable/error) [9]. Install policy
XML/rules root-owned; test with `pkcheck`/`pkaction` in a disposable environment. Do not use
the generic action's `command_line` lookup for any security decision; pkexec documents it as
unsafe for security checks [9].

### 5.5 Package payloads, AUR, and future local installation

- **Official repository transactions.** `pacman` enforces the host's configured repositories,
  `SigLevel`, hooks, scriptlets, cache, `DownloadUser`, and sandbox. The helper must not pass
  options that weaken these controls or substitute a caller config/keyring. Package content
  and hooks run with package-manager authority; users/admins should understand that installing
  a package can execute root code [1][2][3][25].
- **AUR builds.** `makepkg` refuses to run as root with exit code 10 [4]. Build and review
  remain unprivileged; AUR helpers are not supported by Arch and can introduce unsafe package
  manager flags [14]. The helper has no build action. When a reviewed AUR package is ready to
  install, the same explicit installation boundary applies; package install scripts/hooks run
  root and require administrator/user confirmation. Do not pass a user-writable package path
  directly to root; see below.
- **External sources and cached artifacts.** Cache/workflow code may fetch and verify
  manifests/artifacts, but an unprivileged verification is not a trust transfer to root. Root
  must verify the bytes it uses or accept only a root-owned staged object. Do not add `--config`,
  `--gpgdir`, or `LocalFileSigLevel` overrides to the helper [25].
- **Future local/AUR package installation (deferred).** If pscku later adds local `-U`
  installation, design a separate helper action that:
  1. obtains package bytes through a root-safe mechanism (for example root-owned staging
     populated over a bounded pipe/fd and fsynced, or an equivalent mechanism that avoids
     root re-opening a user-controlled path);
  2. verifies the bytes in the root process using the administrator-selected signature/keyring
     policy (and, for manifest sources, the manifest-approved trust decision);
  3. invokes `pacman -U -- <root-owned-staged-path>` without caller-controlled flags;
  4. records hashes/signature outcome in the audit log.
  Until that design is implemented and tested, the action must be denied, not improvised with
  `sudo pacman -U`.

## 6. Auditing and accountability

Audit has three complementary layers; none alone is sufficient.

| Layer | What it records | Caveats and requirements |
| --- | --- | --- |
| Elevation/authentication | Sudo logs allowed and denied attempts (syslog/log file/system audit where supported) and can log I/O; doas logs successful commands by default unless `nolog`; polkit rules can log via `polkit.log()` at `LOG_AUTHPRIV` [6][8][10][12]. | Depends on administrator configuration; sudoers can disable categories or use a policy that doesn't log details; doas `nolog` disables successful logging. These logs show the wrapper invocation, not root-side package resolution. Do not rely on them as the transaction audit. |
| Helper application audit | Structured event for every invocation: helper/protocol version, runtime identity from wrapper if trustworthy as context, action, validated targets, decision (`accepted`/`denied` + category), constructed pacman argv or canonical digest, exit status/signal, timestamps/duration, and audit-sink errors. | Root-owned, non-user-writable sink; bounded/encoded fields; no passwords/askpass secrets/proxy credentials/raw environment. If the configured audit sink cannot be written before launch, fail closed rather than silently performing a privileged transaction. The helper must not accept a caller-selected log path. |
| Pacman system log | Pacman records transaction activity in its configured `LogFile` (default `/var/log/pacman.log`) and can additionally use syslog via `UseSyslog` [1][2]. | Pacman's log may not capture denied/invalid helper requests or pre-transaction validation; it is a system record, not a replacement for helper auth audit. Do not override `LogFile` from the helper. |

Additional audit rules:

- **Log validation failures and denials.** OWASP recommends logging input-validation failures,
  authorization failures, and administrative actions, and treating unexpected input as
  suspicious but not proof of attack [23]. A denied helper request (invalid target, forbidden
  option, wrong protocol, not-root, unsupported action) must produce a structured denial event
  before returning an error.
- **No secrets.** Never log passwords, askpass output, PAM/polkit credentials, environment
  dumps, or URL userinfo; exclude or redact them from error messages as well [5][9][23].
  Package names and actions are not secrets; proxy URLs with credentials and user session
  details can be sensitive and must not be copied from the caller environment.
- **Prevent log injection.** Reject CR/LF/control characters in request fields; encode all
  log fields, including pacman error text if included, with a structured logger and sane
  length limits; do not concatenate untrusted text directly into log templates [20][23]. Log
  rotation/size bounds must prevent a caller from exhausting disk space with repeated invalid
  requests.
- **Protect log integrity.** Keep helper logs and pacman logs readable only by root/auditors,
  non-writable by non-root, and preferably collect them with the host's normal logging/audit
  mechanism. Optionally use auditd/remote logging if the administrator requires tamper
  evidence; this must not become a dependency of the core package path. Sudo's remote
  `sudo_logsrvd` is an available administrator option for wrapper logs, not a full substitute
  for helper application events [6].
- **Correlation.** Use a helper-generated request identifier in the helper's audit entries and
  diagnostics so an administrator can correlate a pscku invocation, denial, pacman log entry,
  and exit status. Never treat a caller-supplied ID or timestamp as authoritative; record
  helper-side time and the actual executed argv.

## 7. Denial and fallback behavior

The following outcomes must be distinguishable to callers. Exact names/exit codes are an
implementation contract; the helper must use a helper-owned error range that does not collide
with sudo's generic failure or pkexec's 126/127 semantics, preserve pacman's raw status in the
result/log, and never report success when pacman did not exit 0 [9][25].

| Condition | Required behavior |
| --- | --- |
| Read-only query/preview (`-Q*`, `-S*` read-only modes, `-Sp`/`-Rp`/`-Sup`, `pacman-conf`) | Execute unprivileged; never invoke the helper or prompt; work when the helper/policy is absent. |
| Mutation requested, helper absent/not executable/not root-owned | Return `helper-unavailable` with fixed installation/administrator guidance; **do not** try `sudo pacman`, `su`, a shell, or another elevator. |
| Unsupported action (AUR build, local path/`-U`, config edit, keyring/cache maintenance, arbitrary command) | Return `unsupported-action`; log denial; do not spawn anything. Input validation failure is `invalid-request`, not a fallback trigger. |
| Helper invoked with invalid version/extra args/bad target | Return `invalid-request`; log sanitized denial; execute nothing. |
| Helper starts without euid 0 | Return `helper-not-root`; log; never self-elevate. |
| Elevation policy denies caller | Return `not-authorized`; do not attempt a second mechanism or prompt with another tool. |
| Authentication canceled, timed out, or failed | Return `auth-canceled`/`auth-failed`; no automatic retry and no fallback after a prompt. Map pkexec 126 and 127 explicitly; do not treat sudo's exit 1 as proof of pacman failure [9]. |
| Polkit agent/D-Bus unavailable or pkexec unavailable | Return `auth-unavailable` with guidance to configure a working backend or use the administrator's TTY path; no implicit switch to sudo after the user selected/expects pkexec. |
| Pacman path missing or spawn fails | Return `spawn-failed`/`tool-missing`; no shell or PATH fallback; no partial success. |
| Pacman lock/signature/config/sandbox failure | Surface pacman's error and exit status; keep the lock/signature/sandbox settings; no automatic lock deletion, `--overwrite`, `--disable-sandbox*`, `--nodeps`, or config edits [1][2][25]. |
| Transaction already started, then caller disappears/cancels | Do not launch a second transaction or retry; report pacman's eventual exit/signal where possible and preserve its diagnostics. Never interpret wrapper cancellation as success. |
| Normal pscku started as euid 0 for mutation/build | Refuse with `root-orchestration-refused`; direct administrator to run unprivileged and use the helper only for package operations. |

This is intentionally conservative. A user who genuinely wants unrestricted `pacman` can use
their own administrator-configured `sudo` policy directly; that is not pscku's supported
boundary, is not used as a fallback, and must not be implied by pscku's setup instructions.

## 8. Proposed test and acceptance requirements (not run here)

These are requirements for implementation; no tests were run for this research task. The
default test suite must remain non-root, offline, and free of real package transactions,
sudo/pkexec prompts, and host changes [25][27].

1. **Pure validator tests.** Table-driven/fuzz tests for the closed action and target grammar:
   accept documented package names/repo qualifiers/version constraints; reject leading `-`/`.`,
   bare `-`, control/NUL/CR/LF/whitespace, paths, URLs, `..`, extra slash, shell metacharacters,
   unknown action/version, missing/extra operands, oversized input, and malformed structured
   requests. Assert the helper rejects even if the unprivileged validator is bypassed.
2. **Argument-construction tests with a fake pacman.** Capture exact argv/env/cwd/stdio on a
   fake absolute pacman path. Assert no shell, `--` before targets, fixed flags only, forbidden
   flags absent (`--overwrite`, `--nodeps`, `-U`, `--config`, `--hookdir`, `--gpgdir`,
   `--disable-sandbox*`, `-Sy` without full upgrade), absolute executable path, fixed minimal
   env, no inherited `LD_*`/`BASH_ENV`/`SUDO_*`/`PKEXEC_UID`/`SUDO_ASKPASS`, cwd `/`, and no
   extra file descriptors.
3. **Fake elevation tests.** Use fakebin sudo/doas/pkexec scripts in a sanitized `PATH`:
   read-only operations make zero elevation calls; helper missing/denied/canceled/127 never
   falls back; sudo/pkexec exit codes map distinctly; no password appears in argv/env/logs;
   no second auth prompt after cancel; helper not rooted refuses; policy file examples are
   documentation-only and not written by pscku.
4. **Helper audit tests.** Assert structured events for accepted and denied invocations,
   bounded/sanitized fields, no secret/proxy-userinfo leakage, no log injection with control
   characters, root-owned fixed sink, and fail-closed behavior on an audit-sink write failure
   before launch. Test rotation/oversize policy separately if implemented.
5. **Policy and integration tests (opt-in only).** Sudoers/polkit/doas parsing and real
   authentication require manual or disposable VM/container testing; they are not default
   tests. Use `visudo -c` on a copy, `pkcheck`/`pkaction` in a disposable environment, and
   fixture packages only in a disposable root, with no host pacman paths or network. Manual
   checks must verify that the helper path, ownership/modes, policy action selection, and
   authentication behavior match the documentation. No real sudo/pkexec prompt is part of
   automatic tests [26][27].
6. **Boundary regression tests.** If the implementation separates the helper package from
   orchestration, add an import/build guard that the helper does not import AUR/network/build/
   GUI packages and that setuid bits are absent in build artifacts. Any change to the helper
   grammar or policy examples requires matching negative tests and security review.

## 9. Limitations and open questions

- **Narrowed implementation, no live policy validation.** v0.2.0 implements the fixed helper
  boundary noted in the status header with repository tests, but no live sudoers/doas/polkit
  policy has been validated and no real authentication, setuid behavior, polkit agent, package
  transaction, or filesystem effect was executed. Sudoers/doas/polkit examples remain
  illustrative and must be validated with the target tool versions and `visudo`/`doas -C`/
  `pkcheck` before use.
- **Root `pacman` remains root-equivalent for package content.** The helper cannot prevent a
  malicious signed package or maintainer script/hook from compromising the host. Official
  signature policy, repository trust, AUR review, and explicit confirmation remain essential;
  the helper must not be described as a sandbox.
- **Local/AUR installation is intentionally deferred.** A safe local package action needs
  root-side staging and signature verification, a separate design, and privileged tests. The
  current v1 recommendation denies it rather than accepting an unsafe user path.
- **UX tradeoffs.** Keeping pacman interactive and refusing `--noconfirm` from the caller means
  non-interactive/GUI front ends need a separately designed, admin-approved interaction for
  prompts; `pkttyagent`/polkit agent availability varies by desktop, and minimal XFCE may lack
  a graphical polkit agent [13]. Sudo askpass is deterministic on X11/XFCE only when a trusted
  fixed helper is configured; doas is TTY-oriented.
- **Host policy configuration is outside pscku.** Administrators may already have broad
  sudo/root access; pscku cannot and should not try to curtail that. The safe configuration is
  a narrow helper rule, not a guarantee about users who already have `ALL` or can edit system
  policy.
- **Tool version/derivative drift.** Sudo, sudo-rs, OpenDoas, polkit, pacman, and desktop
  authentication agents differ across Arch-based systems and versions. The design relies only
  on documented behavior and helper-side enforcement; exact policy syntax must be verified on
  the target host. A future non-systemd derivative without D-Bus/polkit should still support
  the unprivileged core and the TTY sudo/doas helper path.
- **Audit sink choice.** Root-owned file, syslog/journal, or remote logging each has
  availability and tamper tradeoffs. The implementation must decide the default sink and its
  fail-closed behavior; this document only requires that a privileged action not silently run
  without its configured audit record.

## 10. Sources

All URLs accessed **2026-12-20** unless otherwise stated. ArchWiki pages are community
documentation; man pages, upstream manuals, Go documentation, CWE, OWASP, and NIST are treated
as primary/authoritative for the cited behavior.

1. Arch Linux manual, **pacman(8)** (Pacman 7.1.0; operations, options, `--print`, `--config`,
   `--root`, `--dbpath`, `--hookdir`, `--gpgdir`, `--logfile`, `--sysupgrade`, `--print-format`,
   target handling including stdin `-`): <https://man.archlinux.org/man/pacman.8.en>.
2. Arch Linux manual, **pacman.conf(5)** (configuration, `SigLevel`, `HookDir`, `GPGDir`,
   `LogFile`, `UseSyslog`, `DownloadUser`, repository `Usage`, sandbox options):
   <https://man.archlinux.org/man/pacman.conf.5.en>.
3. Arch Linux manual, **PKGBUILD(5)** (package-name characters and restrictions, version and
   dependency constraint grammar, install scripts):
   <https://man.archlinux.org/man/PKGBUILD.5.en>.
4. Arch Linux manual, **makepkg(8)** (root refusal/exit 10, `--install`/`--syncdeps`,
   environment variables, build/package functions):
   <https://man.archlinux.org/man/makepkg.8.en>.
5. Arch Linux manual, **sudo(8)** (setuid requirement, `-A` askpass, `-S`, `-i`/`-s` shell
   behavior, security notes, exit/status):
   <https://man.archlinux.org/man/sudo.8.en>.
6. Sudo Project, **sudoers(5)** (argument matching and wildcards, `env_reset`, `secure_path`,
   `SETENV`/`NOSETENV`, logging, `fdexec`, digest/TOCTOU notes, event log format):
   <https://www.sudo.ws/docs/man/sudoers.man/>.
7. Arch Linux manual, **doas(1)** (new target environment, authentication, `-n`, `-s`, exit
   status): <https://man.archlinux.org/man/doas.1.en>.
8. Arch Linux manual, **doas.conf(5)** (`permit`/`deny`, `nopass`, `nolog`, `persist`,
   `keepenv`, `setenv`, `args`, last-match/default-deny):
   <https://man.archlinux.org/man/doas.conf.5.en>.
9. Arch Linux manual, **pkexec(1)** (no argument validation, action/path/argv1 annotations,
   minimal environment, `--keep-cwd`, internal/textual agent, 126/127 exit values):
   <https://man.archlinux.org/man/pkexec.1.en>.
10. Arch Linux manual, **polkit(8)** (mechanism/subject model, actions, rules, `auth_admin` and
    `*_KEEP`, action lookup variables, `polkit.log()`/logging, D-Bus architecture):
    <https://man.archlinux.org/man/polkit.8.en>.
11. ArchWiki, **Security** (least privilege, defense in depth, root account, SUID/SGID risks,
    sudo guidance): <https://wiki.archlinux.org/title/Security>.
12. ArchWiki, **Sudo** (usage, sudoers permissions `root:root 0440`, `visudo`, environment,
    password/askpass notes, logs): <https://wiki.archlinux.org/title/Sudo>.
13. ArchWiki, **Polkit** (actions/rules, authentication agents, administrator identity `wheel`,
    scope versus sudoers): <https://wiki.archlinux.org/title/Polkit>.
14. ArchWiki, **AUR helpers** (AUR helpers unsupported, file-review/source risks, pacman
    wrapper unsafe flags): <https://wiki.archlinux.org/title/AUR_helpers>.
15. Go documentation, **os/exec** (does not invoke a shell, explicit argv, `LookPath`/`ErrDot`,
    environment/cwd behavior): <https://pkg.go.dev/os/exec>.
16. MITRE CWE, **CWE-78: Improper Neutralization of Special Elements used in an OS Command**
    (OS command injection consequences and mitigations; page updated 2026-12-16):
    <https://cwe.mitre.org/data/definitions/78.html>.
17. MITRE CWE, **CWE-88: Improper Neutralization of Argument Delimiters in a Command**
    (argument injection, validation/parameterization mitigations; page updated 2026-12-16):
    <https://cwe.mitre.org/data/definitions/88.html>.
18. MITRE CWE, **CWE-426: Untrusted Search Path** (PATH/library search path attacks and
    absolute-path/minimal-environment mitigations; page updated 2026-12-16):
    <https://cwe.mitre.org/data/definitions/426.html>.
19. MITRE CWE, **CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition** (race between
    check and use, symlink/file replacement; page updated 2026-12-16):
    <https://cwe.mitre.org/data/definitions/367.html>.
20. MITRE CWE, **CWE-117: Improper Output Neutralization for Logs** (log forging via CR/LF and
    control characters; page updated 2026-12-16):
    <https://cwe.mitre.org/data/definitions/117.html>.
21. MITRE CWE, **CWE-269: Improper Privilege Management** (privilege-management weaknesses,
    least-privilege/separation-of-privilege mitigations; page updated 2026-12-16):
    <https://cwe.mitre.org/data/definitions/269.html>.
22. OWASP Cheat Sheet Series, **OS Command Injection Defense Cheat Sheet** (avoid shell,
    parameterized argv, allowlist validation, `--`, argument injection, least privilege):
    <https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html>.
23. OWASP Cheat Sheet Series, **Logging Cheat Sheet** (log validation failures/denials and
    administrative actions, excluded sensitive data, log injection and protection):
    <https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html>.
24. NIST, **SP 800-53 Rev. 5: Security and Privacy Controls for Information Systems and
    Organizations** (including AC-6 Least Privilege and AU audit/accountability controls):
    <https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final>.
25. Repository research, **`docs/research/pacman-backend.md`** (verified pacman 7.1.0 command
    mapping, root checks, elevation seam, forbidden flags, config/signature constraints;
    read 2026-12-20).
26. Repository research, **`docs/research/aur-workflow.md`** and **`docs/research/x11-xfce.md`**
    / **`docs/research/wayland.md`** (non-root build/install separation, askpass/secret handling,
    desktop helper fallback and fakebin contracts; read 2026-12-20).
27. Repository research, **`docs/research/test-strategy.md`** (fake-runner/elevation seams,
    non-root default tests, opt-in disposable privileged tests; read 2026-12-20).
