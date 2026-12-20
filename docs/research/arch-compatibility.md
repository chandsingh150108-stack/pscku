# Arch Linux compatibility and portability constraints for pscku

**Status:** Research and design guidance, dated 2026-12-20, historically retained below. **v0.2.0 partial implementation:** the pure Go stdlib `CGO_ENABLED=0` CLI targets Linux/Arch conventions; host/tool checks in `doctor` and fixed-bwrap build preflight probe user namespaces, seccomp, overlayfs, capability/tool paths, and rootfs/architecture support, failing closed when required capabilities are unavailable. Non-Arch/cross-distro matrices, alternative package managers, and the full compatibility test matrix below are not implemented or verified; no non-Arch support is claimed. No package installation, package transaction, or host configuration change was performed for the research. See [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).

**Scope:** What environments pscku can reasonably support, how it should detect the
kernel/userspace capabilities it depends on, and where Arch-specific behavior makes
binary, package, build, init-system, filesystem, or cross-distribution assumptions
unsafe. Core package operations via the host `pacman` and AUR builds via the host
`makepkg` are the reference use cases. Companion design documents cover the detailed
pacman adapter, AUR workflow, build sandbox, desktop integrations, minimal runtime, and
test strategy; this document supplies the platform boundaries those designs must honor.

**Method and source quality:** Primary references are Arch Linux manual pages, pacman
and devtools upstream source/NEWS, Arch Linux package metadata and news, Linux kernel
documentation, GNU Binutils documentation, and Go documentation. ArchWiki pages are
community-maintained and are used for Arch operational practice and cross-checks, not as
proof of source-code behavior. All URLs are listed in [Sources](#sources); every URL was
accessed on 2026-12-20 unless stated otherwise.

## 1. Recommended posture

1. **Define support by capabilities and tested environments, not by an "Arch version."**
   Arch is a rolling release with no fixed OS release version; the monthly ISO is an
   installation/rescue image, not a compatibility baseline [1][2][24]. Release artifacts
   should pin a date, host tool versions, and test images instead.
2. **Treat the host's installed `pacman`, `makepkg`, `pacman.conf`, `makepkg.conf`, and
   kernel as authoritative.** Do not hardcode Arch repository names, default paths,
   signature settings, architecture, or sandbox policy. Resolve configuration through the
   host tools where available and fail clearly when a required tool is missing [26][28][29].
3. **Make current Arch Linux x86_64 with systemd and glibc the only release-gated target.**
   Arch-based distributions are explicitly not supported by Arch; other init systems,
   architectures, libcs, read-only roots, and non-Arch hosts are best-effort or
   unsupported [2][3][5][22].
4. **Keep the core independent of systemd and D-Bus.** Arch officially supports only
   systemd as init, and its packages use systemd-provided hook helpers and services
   [5][13][14]. That makes systemd integration useful on Arch but unsuitable as a hard
   requirement for a package-manager front end on non-systemd derivatives.
5. **Probe kernel and filesystem features at runtime in disposable child processes.**
   Kernel version checks are too coarse: LSM enablement, sysctls, user-namespace
   restrictions, filesystem mount flags, and seccomp policies change independently of the
   kernel version [46]-[51].
6. **Degrade optional features; fail closed for untrusted AUR builds.** Missing graphical
   helpers, systemd integration, devtools, or optional tools are normal degradations.
   Missing isolation capabilities must not silently fall back to unsandboxed host
   `makepkg` or plain `chroot` for untrusted package content, consistent with
   `docs/research/build-sandbox.md`.
7. **Never repair the host automatically.** pscku must not install packages/toolchains,
   remount filesystems, change sysctls, edit pacman/makepkg configuration, add the user to
   groups, delete stale pacman locks, or pass pacman's sandbox-disable flags. Surface the
   host error and leave remediation to the administrator.

## 2. Proposed supported-environment matrix

Support tiers are proposed product policy:

- **Tier 1 (supported, release gate):** Expected to work and must be exercised in
  disposable integration tests before release. This is current Arch Linux, x86_64,
  glibc, systemd, official repositories, and a current supported kernel.
- **Tier 2 (best effort, probe-gated):** May work when the host supplies compatible
  tools and capabilities, but is not guaranteed by Arch or pscku. Warnings must identify
  the deviation; no systemd-only feature may be required for core operations.
- **Unsupported:** Refuse the operation with an actionable diagnostic (or restrict to
  non-mutating diagnostics where explicitly designed). Do not attempt workarounds that
  weaken signatures, sandboxing, ownership, or host integrity.

| Area | Tier 1: supported target | Tier 2: best effort | Unsupported / refused |
| --- | --- | --- | --- |
| Base OS and release model | Current Arch Linux x86_64 using official repositories, kept on a full-upgrade track [1][2][4] | Arch-based glibc derivative with compatible `pacman`/`makepkg`, merged `/usr`, and standard paths; clearly labeled as derivative [3] | Non-Arch distributions (including musl systems), WSL1, unknown layouts, old unupgraded snapshots, or `pacman` present only for bootstrapping Arch [3][22][56] |
| Architecture | `x86_64` only [2] | Another architecture only after a dedicated build and test matrix, using that host's `CARCH` and packages; Arch Linux ARM and Arch Linux 32 are separate projects | Treating an x86_64 binary or package as portable to another architecture; assuming 32-bit behavior |
| Init / service manager | systemd as PID 1, the only Arch-supported init [5] | Non-systemd derivative for core `pacman`/`makepkg` operations where those tools and hooks work; systemd-only features disabled | Requiring `logind`, `systemd-run`, journald, or D-Bus for core package operations; enabling services on the user's behalf [13][14] |
| Kernel | Officially supported Arch kernels (`linux`, `linux-lts`, `linux-zen`); `linux-hardened` core-only, with unprivileged isolation degraded by default [10][19] | Custom or derivative kernel implementing every feature probed for the requested operation | Missing required namespace, seccomp, filesystem, or syscall support; kernel older than the Go/toolchain minimum [56] |
| Package tools | Host `pacman`, `pacman-conf`, and `makepkg` from the same current Arch generation, plus `base-devel`/`fakeroot` for builds [8][25][43] | Older or derivative `pacman`/`makepkg` supporting only long-standing flags; missing optional helpers degrade individually | Linking against a fixed `libalpm` ABI; auto-installing toolchain packages; passing unknown flags; running `makepkg` as root [25] |
| Build isolation | Explicitly selected, administrator-provisioned backend (for example a hardened external `systemd-nspawn`/devtools or rootless sandbox) per `build-sandbox.md` | Local non-root `makepkg` only under an explicit trusted-code profile with sanitized workspace; devtools only when detected and configured | Default unsandboxed `makepkg` for untrusted AUR code; plain `chroot` or `fakeroot` treated as a sandbox; automatic elevation [8][25][32] |
| Filesystems | Local POSIX filesystem (tested ext4/XFS/Btrfs/F2FS), case-sensitive paths, merged `/usr`, executable build workspace, writable package DB/cache/root for mutations [2][8][14] | Other local POSIX filesystem after probes; tmpfs or Btrfs subvolumes with capacity, `exec`, and snapshot consistency checked by the administrator [8][9] | Read-only root; `noexec` workspace with no alternate; FAT/exFAT/vfat root or workspace; case-insensitive root; NFS/SMB/FUSE root for package DB/build state; mixing an old snapshot with current mirrors [15][16][17] |
| Privilege and desktop | Explicit administrator elevation (`sudo`, `doas`, or configured `pkexec`) for transactions; builds as an unprivileged user; desktop helpers optional with TTY/no-op fallback | Derivative elevation/polkit/elogind setup; any subset of `notify-send`, `zenity`, `kdialog`, askpass helpers | Automatic privilege escalation; root builds; treating a GUI session, polkit agent, or D-Bus session bus as guaranteed |
| Upgrade policy | Full system upgrades (`pacman -Syu`) with user review; honor `IgnorePkg`, `HoldPkg`, and repository order [1][14] | Derivative branches and repositories used exactly as configured, without assuming Arch freshness | Isolated database refresh (`-Sy`), partial upgrades, automatic downgrades, or mixing Arch Linux Archive and current mirrors [1][15] |

### 2.1 Host classification

Before mutation, classify the host from evidence rather than a single string:

- **Official Arch:** `/etc/os-release` reports `ID=arch` (rolling), `/usr` is merged,
  `pacman` is present, and the host looks like a standard Arch installation. The verified
  host reports `ID=arch` and `BUILD_ID=rolling`.
- **Arch-like:** `/etc/os-release` has `ID_LIKE` containing `arch`, or `pacman.conf` and
  `pacman` exist without an official Arch identity. This covers Arch-based derivatives
  such as those listed by ArchWiki [3], but also non-Arch systems where `pacman` was
  installed for bootstrapping or experimentation [22].
- **Other/unsupported:** neither of the above, or missing baseline layout/tools.

`os-release` and tool presence are policy inputs, not capability proof: a derivative can
remove systemd, lag packages, add architecture-specific repositories, or ship a different
libc. A host with `pacman` on Alpine or Fedora is not an Arch environment and must not be
silently treated as one [3][22]. Proposed behavior: allow read-only diagnostics on
Arch-like hosts with a visible warning; require an explicit unsupported-host opt-in
before mutations; refuse `Other` hosts for package/AUR mutation. The exact CLI flag names
are left to the CLI contract.

## 3. Rolling release, glibc, and binary/package compatibility

### 3.1 There is no fixed Arch version to target

Arch is a rolling-release distribution that ships current upstream software and does not
keep old library versions alongside new ones [2][4]. Official releases are monthly ISO
images intended for new installations; existing systems update with `pacman -Syu`
[2][24]. Consequently:

- A pscku release cannot declare "supports Arch 2026.x." It must be tested against a
  snapshot of the rolling repositories and record the date, package versions, and image
  digest.
- Arch supports only full upgrades. Partial upgrades are unsupported: do not run
  `pacman -Sy package`, `pacman -Sy` before an install, or `pacman -Syuw` as a shortcut;
  always use a full upgrade, and if a full upgrade fails after refreshing databases, the
  failure must be resolved before unrelated package operations [1][14]. Respect
  `IgnorePkg`/`IgnoreGroup` as partial-upgrade hazards rather than blindly overriding
  them.
- AUR packages must be rebuilt when shared-library dependencies change (soname bumps) or
  the package may fail to load [1]. The Arch FAQ warns against "fixing" missing libraries
  by symlinking a newer library over an older one; it recommends a compatibility package
  instead [2].
- The Arch Linux Archive provides historical packages and daily repository snapshots for
  recovery/downgrade, but mixing it with current mirrors can produce a mixed-epoch,
  partial-upgrade state; it is not a supported way to run a normal installation [15].
- Upgrades do not update already-running processes; services and applications should be
  restarted after upgrades [1]. pscku should remain a short-lived CLI: after a
  self-upgrade, the running binary may still be the old image, and new behavior applies
  after restart.

### 3.2 glibc and ELF symbol versions

Arch ships only the current packaged glibc and rebuilds dependent packages when a new
shared library is introduced [2]. On the verified host on 2026-12-20, `getconf
GNU_LIBC_VERSION` reported `glibc 2.44`; the shipped `/etc/pacman.conf` protects `glibc`
and `pacman` through `HoldPkg = pacman glibc` [42]. Do not hardcode either the version or
the hold policy; a derivative or administrator configuration can differ.

The compatibility consequence is standard ELF symbol versioning:

- ELF symbol versions let the dynamic linker select the interface version a program was
  linked against and detect when a shared library is too old [52]. A binary built against
  a newer glibc can therefore require symbol versions absent from an older glibc and fail
  at startup with an unresolved-version error; newer glibc generally preserves old
  interfaces, but forward compatibility is not guaranteed.
- Because Arch supports only the latest packaged versions and rebuilds against new
  libraries, a binary built on current Arch must not be assumed to run on an older Arch
  snapshot, an older derivative, or a non-Arch distribution [1][2][52].
- `glibc` is an `HoldPkg` item in the default Arch configuration; pscku must not remove it
  or bypass pacman's protection [28][42].
- A package built with local `makepkg` inherits the host's glibc, libraries, architecture,
  and `makepkg.conf` flags. It is not portable to another ABI/glibc baseline merely
  because the filename ends in `.pkg.tar.zst`. `-march=native`, custom CPU baselines, and
  optimized third-party repositories can further restrict the CPUs on which the result
  runs [8][20].

### 3.3 pscku's own binary baseline

The repository currently declares `go 1.23` in `go.mod`; the verified host had Go
1.27.5 with `CGO_ENABLED=1`, `GOOS=linux`, and `GOARCH=amd64`. Native Go builds enable
cgo by default where a C compiler is available and can be disabled with `CGO_ENABLED=0`
[53]. Two release variants have different compatibility properties:

- **Dynamic PIE / cgo build (the likely Arch package):** links the host glibc and follows
  Arch hardening flags, but inherits a minimum glibc symbol-version baseline and requires
  a C toolchain at build time. It is suitable for Arch/glibc but should be built against
  the oldest supported glibc baseline if it is meant to run on older glibc derivatives.
- **Pure-Go static build (`CGO_ENABLED=0`):** avoids a glibc runtime dependency, but
  changes DNS and user/group lookup behavior. With cgo available, Go's `net` package may
  use the C resolver for `nsswitch` features that the pure-Go resolver does not
  implement; `os/user` uses libc-backed NSS lookups when cgo is available and otherwise
  parses `/etc/passwd` and `/etc/group` [54][55]. A static build is a separate variant
  with its own security and resolver tradeoffs, not a silent replacement.
- **Go microarchitecture and kernel minima:** Go's default `GOAMD64=v1` targets baseline
  x86-64; setting `v2`, `v3`, or `v4` can make binaries fail on older CPUs [56]. For
  Go 1.24 and later, the documented minimum Linux kernel is 3.2, and WSL1 is unsupported
  [56]. Release metadata should record the Go toolchain, `CGO_ENABLED`, `GOAMD64`,
  minimum kernel, and dynamic library dependencies; tests must use the actual artifact,
  not only a developer build.

At minimum, test both build variants if both are shipped, verify dynamic dependencies
with `readelf`/`objdump` or package tooling rather than running untrusted binaries under
`ldd`, and document the supported baseline. `ldd(1)` warns that on some systems it may
execute a program to determine dependencies; never use it on an untrusted executable
[39].

## 4. Kernel and userspace capability requirements

There is no single "minimum kernel" that captures pscku's platform needs. The kernel
must support the Go runtime and the host tools, and specific features must be enabled by
kernel configuration, LSM ordering, mount state, and policy.

### 4.1 Required and optional capabilities

| Capability / consumer | Baseline and source facts | Detection expectation | Fallback / outcome when unavailable |
| --- | --- | --- | --- |
| Linux kernel + Go runtime | Go 1.24+ documents Linux kernel 3.2+ and no WSL1 support [56]; Arch official kernels are far newer and are the supported kernel set [19] | Record `uname` release and artifact minimums; do not infer feature support from release number | Unsupported host; fail with a clear message before invoking missing syscalls |
| Landlock LSM (pacman downloader sandbox; optional pscku sandbox) | Introduced in Linux 5.13 and must be configured/enabled; query ABI with `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`; unsupported/disabled returns `ENOSYS`/`EOPNOTSUPP` [46]. pacman 7.x uses Landlock for filesystem write restrictions when its download sandbox is active, and exposes `DisableSandboxFilesystem` for Landlock failures [29][40][41] | Preflight may query the ABI in a child for diagnostics; treat the syscall result, not `uname`, as truth. ABI capabilities vary; do not assume the newest ABI | Let pacman report its error. pscku must not add `--disable-sandbox`/`--disable-sandbox-filesystem` or edit config; the administrator decides whether to use the documented pacman.conf escape hatch [28][29]. For pscku's own sandbox, fail closed for untrusted builds |
| Seccomp filter + `no_new_privs` (pacman downloader syscall filtering; sandbox) | `no_new_privs` exists since Linux 3.5 and is required before an unprivileged seccomp filter [47][48]; seccomp filter mode requires kernel configuration (`CONFIG_*`/`HAVE_ARCH_SECCOMP_FILTER`) [47]. pacman 7.1 restricts syscalls and sets `NO_NEW_PRIVS` [40][41] and exposes `DisableSandboxSyscalls` for kernel failures [29] | Probe by installing a minimal filter in a disposable child (or use an explicit helper API); handle `ENOSYS`, `EINVAL`, `EACCES`. One probe cannot prove a later, stricter filter will work | Same as Landlock: preserve pacman configuration and surface failure; no automatic disable flags. A pscku build sandbox fails setup if required seccomp cannot be loaded |
| Unprivileged user namespaces (rootless `bwrap`/`unshare`, `arch-chroot -N`) | User namespaces are available to unprivileged processes since Linux 3.8, subject to per-user limits (`/proc/sys/user/max_user_namespaces`) [49][51]. Arch official kernels ship `CONFIG_USER_NS`; Arch applies `kernel.unprivileged_userns_clone` and `linux-hardened` disables it for non-root users by default [10][11]. OverlayFS in unprivileged user namespaces is not supported in the current mainline Arch kernel [11][12] | Try `unshare(CLONE_NEWUSER)` or the actual sandbox constructor in a short-lived child; inspect that syscall result and errno. Read `/proc/sys/kernel/unprivileged_userns_clone` and `/proc/sys/user/max_user_namespaces` for diagnostics, remembering that root may still create namespaces even when the unprivileged sysctl is 0 and that limits are per-user/per-namespace [10][49][51] | Disable unprivileged rootless builder paths. For untrusted AUR builds, fail closed or require a separately configured privileged/external backend; do not silently use host `makepkg`, plain `chroot`, or auto-elevate. For `arch-chroot`, `-N` is unavailable to unprivileged users |
| Mount/PID/IPC/UTS/net namespaces + `CAP_SYS_ADMIN` (devtools/systemd-nspawn clean chroot, unshare-based chroot) | Creating non-user namespaces generally requires `CAP_SYS_ADMIN` in the relevant user namespace; user namespaces are the exception [50][38]. `systemd-nspawn` / `arch-nspawn` / devtools clean chroot rely on namespace containers and mounts [32][35][45] | Probe in a disposable child: user namespace if applicable, then mount/PID creation; inspect effective capabilities (`/proc/self/status` `CapEff`) as a diagnostic, not a substitute for the operation. Root in a container may lack initial-namespace capabilities [38] | Mark devtools/clean-chroot backend unavailable. Do not create a false sandbox from a plain chroot; follow the fail-closed policy for untrusted builds. Privileged operations still require an explicitly authorized administrator path |
| `systemd-nspawn` / devtools clean-chroot backend | `systemd-nspawn` full functionality is privileged; unprivileged mode has significant restrictions (for example directory trees only if foreign-owned, limited networking, helper services) [35]. Devtools `arch-nspawn`/`archbuild` require root and invoke `systemd-nspawn`; on non-systemd hosts the tool may be absent or unsuitable [5][32][45] | Check for `pkgctl`, `makechrootpkg`, `mkarchroot`, `arch-nspawn`, and `systemd-nspawn`; verify privilege and pre-provisioned chroot; use a disposable smoke test. Do not auto-install devtools [44] | Keep clean-chroot unavailable; do not silently substitute it for a required sandbox. If a trusted administrative build is explicitly chosen, disclose that the clean chroot is not a hostile-code boundary [9][30][45] |
| cgroup v2 and delegation (systemd resource limits / managed services; optional) | systemd uses Linux control groups; systemd resource control is cgroup-based. Arch uses systemd as the default cgroup interface [13][23] | Detect `/sys/fs/cgroup` as cgroup2 and verify delegation/controllers through a child; do not infer from PID 1 alone | Core package operations do not require cgroups. Omit resource-limit/service features, report reduced capability; do not claim limits that were not enforced |
| systemd boot and optional D-Bus/desktop helpers | `sd_booted()` checks whether `/run/systemd/system` exists [36]. Arch officially supports only systemd [5]; packages do not enable most services by default [13]. Desktop notification/prompt helpers depend on the session, display, D-Bus, and installed tools | Check `/run/systemd/system` for systemd-only optional features; detect helper executables and session environment separately. Never require these for core package operations | Skip systemd service/journal integration; use TTY/no-op fallbacks for desktop features per the desktop research contracts. Do not invoke `systemctl`, `loginctl`, or `machinectl` when unavailable |

### 4.2 Detection and fallback rules

- **Run real probes in a short-lived child before mutation.** A probe may create a
  temporary file/namespace when the operation needs to know whether creation works; it
  must not alter persistent host state, sysctls, mounts, or configuration. Handle
  container seccomp/LSM denials (`EPERM`, `EACCES`, `ENOSYS`) as unavailability, not
  retries with privilege.
- **Do not trust a version check alone.** Kernel version cannot tell whether Landlock is
  enabled in the LSM list, whether `kernel.unprivileged_userns_clone` is 0, whether
  `/tmp` is `noexec`, or whether a container's outer seccomp filter blocks namespace
  creation. Conversely, a sysctl read is not enough to prove a syscall will succeed.
- **Use pacman's documented configuration for pacman's sandbox.** pacman 7.x enables the
  download sandbox only in its own privilege/download-user path; the source shows it is
  used when running privileged with a configured download user and at least one sandbox
  restriction enabled [41]. On kernels without Landlock/seccomp, pacman can fail and has
  explicit administrator escape hatches in `pacman.conf`/CLI [28][29][40]. pscku should
  not preemptively disable restrictions and must preserve the original pacman error.
- **Separate "feature not needed" from "capability missing."** TTY notifications, clean
  chroot, or resource limits being absent should not block a normal official-repository
  transaction. An untrusted build requiring namespace/seccomp/rootfs isolation is
  different: fail closed and direct the user to a supported external backend or
  administrative provisioning (see `docs/research/build-sandbox.md`).

## 5. systemd and non-systemd environments

Arch Linux officially supports only systemd [5]. systemd supplies PID 1 service
management, logind, journald, sysusers, tmpfiles, timers, cgroup management, and D-Bus
activation on a normal Arch installation [13]. Arch packages use pacman hooks that invoke
`systemd-sysusers` and `systemd-tmpfiles`, and Arch does not enable most installed units
by default [13][14].

Operational consequences for pscku:

- **Do not bypass pacman's hooks or emulate its service/account handling.** Let the host
  `pacman` execute configured hooks and report failures; pscku is not a replacement for
  systemd-sysusers, tmpfiles, ldconfig, initramfs, or service management. Do not run
  `systemctl enable`/`start` after installs as an implicit convenience; Arch packages do
  not enable most services automatically [13].
- **No systemd API is required by the pscku core.** Use `/run/systemd/system` only to
  gate optional systemd-specific integrations [36]. Do not call `loginctl`, `systemd-run`,
  `machinectl`, or `systemd-nspawn` as part of a package query/transaction path.
- **Non-systemd derivatives are best-effort for core package operations only.** Artix and
  similar derivatives replace init and sometimes adjust packages/hooks [3]. They may
  still provide `pacman` and `makepkg`; exact tool behavior and hooks must be probed.
  Arch's own Init article notes that `systemd-nspawn` is a tool for systemd systems and
  describes a PID-namespace/chroot workaround for running systemd elsewhere [5], which is
  not a reason for pscku to assume a clean-chroot backend exists.
- **Desktop integration stays optional and session-local.** `notify-send`, `zenity`,
  `kdialog`, polkit agents, and askpass helpers may be absent or unusable; the desktop
  contracts require environment-based detection and TTY/no-op fallback. Neither a
  non-systemd init nor a minimal desktop installation should break a package operation
  or cause silent credential fallback changes.
- **`arch-chroot` and devtools are optional administrative tools, not pscku runtime
  dependencies.** `arch-chroot -S` delegates to a transient systemd service via
  `systemd-run`; `-N` uses `unshare` mount/user namespaces [33]. Devtools `arch-nspawn`
  invokes `systemd-nspawn` and devtools requires root for its chroot workflow
  [30][32][45]. Detect them per operation and never auto-install them [44].

## 6. Filesystem and workspace constraints

### 6.1 Layout and POSIX semantics

Arch uses the systemd file hierarchy with merged `/usr`: `/bin`, `/sbin`, and
`/usr/sbin` are symlinks to `/usr/bin`, and `/lib`/`/lib64` are symlinks to `/usr/lib`
[2]. The verified host matched this layout. Consequently:

- Resolve tools consistently in `/usr/bin` (or via an explicit absolute tool path) and do
  not assume `/bin` and `/usr/bin` are separate filesystems. Do not install package files
  into `/bin`, `/sbin`, `/lib`, service-managed `/run`, or user directories; follow Arch
  package directory guidance [21].
- Package installation and build workspaces require Unix ownership/permissions, symbolic
  links, hard links, and executable files; pacman 6.0 added xattr extraction support [40].
  FAT/vfat/exFAT lacks Linux file permissions and normally presents files as executable
  [17], so it is not a valid root, package database, cache, or build workspace. The EFI
  system partition is commonly vfat and is often mounted `noexec,nodev,nosuid` [18].
- `/usr` merge means path comparisons and containment checks must canonicalize through
  symlinks carefully. A package or workspace path must not escape its root via symlinks
  or hard links; preserving path containment is a pscku responsibility even though
  pacman imposes its own checks.

### 6.2 Mount flags and writable roots

- **Executable workspace is mandatory.** Builds compile and run binaries from `$srcdir`,
  run `configure`/tests, and may use a tmpfs or home directory as `BUILDDIR`. ArchWiki
  explicitly warns that a tmpfs used as `BUILDDIR` must be mounted without `noexec` [8].
  Hardened systems may mount `/tmp`, `/home`, or `/var` with `noexec`; Arch's security
  guide recommends `nodev,nosuid,noexec` on data filesystems [10][18]. Use `statvfs(3)`
  `ST_NOEXEC`/`ST_RDONLY`/`ST_NOSUID` on the actual workspace and package destination as a
  fast check, and if practical verify executability in a private temporary directory;
  `statvfs` notes that flag meanings are not guaranteed on every filesystem [37].
- **Fallback for a non-executable or read-only workspace:** select an explicitly
  configured executable path on a suitable filesystem and inform the user, or fail with
  remediation guidance. Never remount the filesystem, change mount propagation, or use
  `/proc` tricks automatically.
- **Mutation needs writable package-manager paths.** pacman needs its configured
  `DBPath`, `CacheDir`, log, config tree, root tree, and lock location writable as
  appropriate; on the verified host these are `/var/lib/pacman`, `/var/cache/pacman/pkg`,
  `/var/log/pacman.log`, `/etc`, and `/usr` [14][28][29]. A read-only or immutable root
  is expected to fail; report the error instead of attempting to work around it.
- **Respect the download user and filesystem permissions.** On pacman 7.x, the default
  Arch configuration uses `DownloadUser = alpm`; local `file://` repositories may require
  the repository directory to be group `alpm` and traversable (`+x`) by that user [42][57].
  That is an administrator permission fix, not a reason to pass sandbox-disable flags.
  pacman 7.1 also repaired sandbox interaction with non-root and NFS paths [40].
- **Locking and concurrency:** pacman serializes database mutations with
  `/var/lib/pacman/db.lck`; do not run concurrent pacman transactions and never delete a
  stale lock automatically—an administrator must first confirm no pacman process is
  active [14]. pscku's own advisory locks (if any) do not replace pacman's lock and have
  weaker guarantees on network filesystems.

### 6.3 Case sensitivity, snapshots, and network filesystems

- **Case sensitivity:** Arch's common filesystems are case-sensitive. ext4 can enable
  case-insensitive directories via `casefold`, but ArchWiki notes it cannot be safely
  turned off, is incompatible with overlayfs, and has tooling limitations [16]. A
  case-insensitive root or build workspace can turn distinct package paths into collisions
  and is therefore not in Tier 1; detect it (for example with a disposable two-name probe)
  and warn or refuse mutations. Do not assume that comparing strings case-insensitively is
  correct on normal Arch filesystems either.
- **Btrfs subvolumes and snapshots:** devtools creates a Btrfs subvolume for a clean
  chroot on Btrfs [9]. Btrfs snapshots are useful for administrator rollback, but a
  snapshot is not a package transaction. Rolling back `/usr` while leaving `/var/lib/pacman`,
  `/etc`, `/boot`, kernel modules, or caches from another epoch can create an inconsistent
  or unsupported partial-upgrade state; the Arch Linux Archive has a similar warning
  against mixing snapshots and current mirrors [1][15]. pscku should treat the mounted
  filesystem and pacman database as authoritative and never manage snapshots implicitly.
- **Network and FUSE filesystems:** NFS/SMB/FUSE roots, pacman databases, caches, and
  build workspaces are not in Tier 1. Locking, ownership/root-squash, xattr, permission,
  and `noexec` semantics vary by server/mount, and local-repository access already has
  documented pacman 7.x permission pitfalls [40][57]. Allow them only for operations
  whose paths and features have been explicitly verified; do not use them for default
  mutation or untrusted AUR builds.
- **tmpfs:** `/tmp` is commonly tmpfs (the verified host had tmpfs `/tmp`), is volatile,
  and can exhaust RAM. ArchWiki warns against large builds in tmpfs and recommends setting
  `PKGDEST` to persistent storage [8]. Detect free space/inodes and `exec` capability;
  never assume `/tmp` is persistent or large enough.
- **OverlayFS:** OverlayFS is optional build infrastructure, not a core requirement.
  ArchWiki notes that unprivileged overlayfs is not supported in the current mainline
  Arch kernel, and devtools/nspawn should not be assumed to provide it [11][12]. If a
  builder uses overlay layers, probe support and fall back to copying/subvolumes; do not
  weaken the sandbox to obtain copy-on-write.

## 7. Packaging-tool assumptions: pacman, makepkg, and devtools

### 7.1 Host tools and configuration

- On Arch, `makepkg` and `pacman-conf` are shipped by the `pacman` package; the verified
  host confirmed `/usr/bin/makepkg` and `/usr/bin/pacman` are owned by pacman 7.1.0.
  Do not assume they are always separate packages on derivatives—probe each executable [8][25][43].
- The Arch `pacman` package depends on `glibc` and `systemd` [43], but pscku should wrap
  the `pacman` CLI rather than bind to a fixed `libalpm` ABI. The CLI owns config
  parsing, repository order, hooks, signature policy, and locking; using it avoids a
  hard coupling to a particular `libalpm.so` soname [28].
- Resolve effective config with `pacman-conf` when available (it understands `Include`
  and interpolation) rather than writing another parser [28][29]. `pacman-conf` may be
  missing on older/minimal derivatives; degrade only features that truly need resolved
  config and never silently substitute Arch defaults. Never override admin policy such
  as `SigLevel`, `DownloadUser`, `HoldPkg`, `IgnorePkg`, or sandbox settings.
- Use long-standing pacman flags and parse localizable output only with a controlled
  locale. Do not assume pacman 7.x-only flags exist on derivative/older tools; existing
  `docs/research/pacman-backend.md` defines the allowed command surface. In particular,
  never add `--disable-sandbox*`, `--overwrite`, `-dd`, `--dbonly`, or `--noscriptlet` as
  defaults [28].

### 7.2 `makepkg` assumptions

- `makepkg` is a Bash build utility; `PKGBUILD` is a Bash script whose top-level code and
  functions are executed, with `package()` under `fakeroot` and most build functions as
  the invoking user [8][25][27]. AUR packages are untrusted and Arch does not support AUR
  helpers; users must be able to understand and vet the manual build process [6][7].
- ArchWiki instructs users to install `base-devel` before using `makepkg`; packages in the
  AUR assume `base-devel` is present [6][8]. `makepkg` refuses to run as root and uses
  exit code 10 for that condition [25]. `fakeroot` is required for packaging, and missing
  build programs can produce exit code 15 [25]. These are preflight facts, not something
  to fix by installing packages from pscku automatically.
- Dependency resolution (`--syncdeps`) and installation (`--install`) invoke `pacman`
  and require configured authorization such as `sudo` or `PACMAN_AUTH`; keep them
  separate from search/review/build, and never pass `--skipinteg`, `--skipchecksums`, or
  `--skippgpcheck` automatically [8][25][26]. `makepkg` signature checking uses the
  user's GnuPG keyring, not pacman's keyring; missing keys cause failure rather than an
  invitation to skip checks [8].
- Configuration is layered: `/etc/makepkg.conf`, `/etc/makepkg.conf.d/*.conf`,
  `$XDG_CONFIG_HOME/pacman/makepkg.conf`, and `~/.makepkg.conf`; `MAKEPKG_CONF`,
  `PKGDEST`, `SRCDEST`, `BUILDDIR`, `PKGEXT`, and related variables can override paths
  and output format [8][26]. The verified host's `/etc/makepkg.conf` uses
  `CARCH="x86_64"`, `CHOST="x86_64-pc-linux-gnu"`, and `PKGEXT='.pkg.tar.zst'`; do not
  assume those values on another host or in a build template.
- Compression is configurable (`PKGEXT` and `COMPRESS*`); the default `.pkg.tar.zst`
  requires a zstd-capable toolchain, while other configurations may require xz, gzip,
  lz4, or bzip2 [8][26]. If the configured compressor is missing, surface `makepkg`'s
  failure instead of changing `PKGEXT` behind the user's back.
- `PKGBUILD` declares supported architectures through `arch=()` (`x86_64`, `any`, etc.);
  `CARCH` comes from `makepkg.conf` [27]. Never pass `--ignorearch` automatically.
  pacman 7.1 added architecture-specific split packages and `options_$arch`/`xdata`
  support [40]; older derivative `makepkg` versions may reject newer metadata. Keep
  `.SRCINFO`/PKGBUILD parsing forward-compatible and clearly report tool-version skew.
- `makepkg` normally uses the current locale; use an explicit controlled locale (for
  example `LC_ALL=C`) when capturing output for parsing and record the build locale for
  reproducible builds [25].
- `SOURCE_DATE_EPOCH` is honored for reproducible timestamps when set; otherwise
  `makepkg` uses its own start time data internally but does not unify source timestamps
  [25]. This affects artifact reproducibility, not host compatibility, and should be
  recorded in build results.

### 7.3 `devtools` and clean chroots

`devtools` is the Arch packaging toolkit for clean-chroot builds; current package
`devtools` 1.5.3 is in `extra` and its upstream tools include `pkgctl`, `mkarchroot`,
`makechrootpkg`, and `arch-nspawn` [9][30]-[32][34][44]. Important portability and
compatibility facts:

- **Optional, administrator-managed dependency.** `devtools` is not installed on the
  verified host (`pacman -Q devtools` reported not found); absence is normal. It requires
  root/privilege for the normal chroot workflow: `arch-nspawn` and the build scripts
  check for root and invoke `systemd-nspawn` and `setarch`; neither devtools nor its
  chroot is created automatically by pscku [32][44][45].
- **Systemd dependency and non-systemd hosts.** `devtools` is built for Arch packaging
  and wraps `systemd-nspawn`; Arch's `systemd` package provides `systemd-nspawn`, and
  Arch's Init article treats it as a systemd-system tool with caveats for non-systemd
  hosts [5][12][35][44]. If `systemd-nspawn` or the devtools scripts are absent, the
  clean-chroot backend is unavailable; do not install packages to make it appear.
- **Matrix and filesystem assumptions.** `pkgctl build`/`archbuild` use a clean chroot
  matrix under `/var/lib/archbuild`, with `base-devel` installed and separate devtools
  `makepkg.conf.d/<arch>.conf`/pacman configs [9][34][45]. On Btrfs, the chroot is a
  subvolume; on other filesystems it is an ordinary directory tree [9]. The chroot and
  its working copies require substantial writable space, and `makechrootpkg -c` cleans
  the working copy [9][30].
- **Clean chroot is not a hostile-code sandbox.** Upstream `makechrootpkg` downloads and
  verifies sources and sources `PKGBUILD` on the host as the build user before
  entering the chroot (`makepkg --verifysource`, then `source PKGBUILD` for metadata), and its default makepkg args are
  `--syncdeps --noconfirm --log --holdver --skipinteg`; the inner `--skipinteg` follows
  the separate host-side verification step [30][45]. User-supplied `--skip*` flags are
  forwarded to verification too, so they must not be added implicitly [45]. Its default
  nspawn invocation does not enable private users/network [45]. Treat devtools as a
  reproducibility/clean-environment backend for trusted content or an administrator-
  hardened policy, not as the default isolation boundary for untrusted AUR builds; see
  `docs/research/build-sandbox.md`.
- **Do not use host-mutating devtools options by default.** `pkgctl build --install-to-host`
  can install built packages on the host; keep installation as a separate, explicit
  operation [34].

## 8. Cross-distribution boundaries

- **Official Arch scope is narrow.** Arch officially supports only x86_64 and systemd
  [2][5]. Arch-based distributions are not supported by the Arch community or developers
  and vary in repositories, branch freezes, init systems, architecture, libc, and
  immutable/read-only designs [3]. Use host tool/config evidence, not the Arch name.
- **Derivatives are not binary-compatible by association.** Manjaro, CachyOS, EndeavourOS,
  Arch Linux ARM/32, Artix, and others listed by ArchWiki have separate release and
  package policies [3]. A derivative may lag libraries (so current AUR PKGBUILDs fail),
  use different repo names/usage, ship a different init, or require CPU features through
  optimized repositories (for example ALHP's x86-64-v3 variants); its packages and
  upgrades are its own responsibility [20]. Support only the Tier 2 capability-probed
  subset; never copy Arch repository defaults or assume `pacman` version behavior.
- **Non-Arch systems are not supported package hosts.** ArchWiki documents that pacman
  can be compiled on most Linux distributions and that Alpine and Fedora historically
  provide packages for bootstrapping Arch [22]. That is a bootstrap mechanism, not a
  supported runtime for pscku: Alpine is musl-based, Fedora uses a different init/policy/
  layout, and neither provides Arch's repository/config/hooks semantics. A static pscku
  binary may execute on another Linux kernel, but package/AUR operations remain
  unsupported unless the host satisfies the Arch-like Tier 2 conditions.
- **Containers, WSL, and read-only images.** Rootless containers often lack the
  capabilities needed for pacman transactions or directory-based `systemd-nspawn`, and
  may block namespace creation; WSL1 is unsupported by Go [56]; read-only/image-based
  roots cannot satisfy pacman's writable-path requirements. These are refused or
  restricted to read-only diagnostics, not worked around by privilege tricks.
- **Old systems and snapshots.** An old Arch snapshot, a partial-upgrade system, or a
  derivative several library generations behind is not a supported target; Arch assumes
  full upgrades and current libraries [1][2]. Do not promise compatibility with an
  unknown older glibc or pacman by weakening flags. Use explicit tests and documented
  minimum versions if a compatibility branch is ever offered.

## 9. Compatibility test matrix

All tests are proposals; none were executed for this research task. Default tests must
be hermetic, non-root, offline, and fake external tools. Real compatibility tests run
only in disposable VMs/containers with pinned images and never against a developer's
host package manager or filesystem. Build tags, runtime guards, and host-mutation
canaries should follow `docs/research/test-strategy.md`.

| ID | Environment / setup | What to verify | Expected result |
| --- | --- | --- | --- |
| C0 | Any non-root Linux host; fake `pacman`/`makepkg`/kernel probes | Host classification, capability decisions, error mapping, unsupported-path diagnostics; no real host tools used | All unit/contract tests pass without Arch, root, network, or mutations |
| C1 | Current Arch x86_64 VM or disposable container with systemd boot, current glibc, `pacman`, `makepkg`, `base-devel`, `fakeroot`, `pacman-conf` | Preflight reports and version capture; pacman query/dry-run; full-upgrade plan behavior; AUR non-root build in a controlled workspace; config resolution | Tier 1 baseline passes; no automatic installs/elevation; `LC_ALL=C` parsing stable |
| C2 | Arch with `linux`, `linux-lts`, and `linux-zen`; then `linux-hardened` | Same core checks; unprivileged-userns probe and builder policy | Core passes on supported kernels; `linux-hardened` reports degraded unprivileged isolation and follows fail-closed build policy [10][19] |
| C3 | Disposable Arch VM with `kernel.unprivileged_userns_clone=0` (and/or `max_user_namespaces=0`) | User-namespace probe, sandbox/devtools eligibility, diagnostics | Probe reports unavailable; no unsandboxed fallback for untrusted code; no sysctl writes [10][49][51] |
| C4 | Disposable kernel/LSM configuration without Landlock, and separately with seccomp filter unavailable; local/remote repo with `DownloadUser=alpm` | pacman downloader behavior and error propagation; check no sandbox-disable flags | pacman error is surfaced unchanged; pscku does not edit config or pass `--disable-sandbox*`; admin-config escape hatch remains outside pscku [29][40][41] |
| C5 | Disposable Arch systemd VM with devtools installed; then without devtools | Tool detection, non-root refusal, privilege boundary, clean-chroot invocation rejection/requirements | Clean-chroot offered only when configured and privileged; no auto-install; absence is a normal unavailable feature [30][32][44] |
| C6 | Real non-systemd derivative VM (for example Artix) with compatible pacman/makepkg; no systemd `systemd-nspawn` guaranteed | Core query/transaction feasibility, hooks, optional systemd/D-Bus features, clean-chroot detection | Core works only through probed tools; systemd-only features are disabled; no missing `systemctl` failures; clean-chroot unavailable unless independently available [3][5] |
| C7 | Disposable filesystems: ext4 baseline; Btrfs subvolume; XFS/F2FS; workspace on `noexec` tmpfs; read-only root; casefolded directory; vfat not used as root | `statvfs`/exec probes, alternate workspace selection, fail-fast for read-only/non-POSIX/casefold collision, build under Btrfs | Valid combinations work; invalid ones fail with actionable errors and no remount/config edits [8][16][17][37] |
| C8 | Unprivileged container with dropped capabilities, no host package paths, no host network; rootless userns unavailable | Read-only query vs mutation refusal, namespace/capability probes, elevation policy | Mutations and chroot builds refused cleanly; no implicit `sudo`, `systemd-run`, or plain-chroot fallback [32][38][50] |
| C9 | Pinned older Arch snapshot/derivative (opt-in, non-support baseline) with older pacman/makepkg; fake old CLI fixtures for unit layer | Long-standing flag compatibility, missing `pacman-conf`, unknown/new PKGBUILD fields, config differences | Supported subset degrades with clear diagnostics; unsupported metadata/tools fail rather than being guessed [27][28][40] |
| C10 | Release artifacts: dynamic PIE/cgo build and `CGO_ENABLED=0` build; inspect with `readelf`/`objdump`; run on current Arch and an older-glibc disposable container | Minimum kernel/glibc/CPU baseline, NSS/resolver behavior, documentation accuracy | Each artifact passes only its documented baseline; dynamic artifact's older-glibc failure is expected and clearly documented [53]-[56] |
| C11 | Unsupported-host images: Alpine/musl, Fedora with no Arch layout, no-pacman host, WSL1 where applicable; plus fake unsupported `os-release` | Host classification and refusal path; no accidental package operation | Mutations refused or explicitly opt-in with warning; no package installs attempted [3][22][56] |
| C12 | Custom `pacman.conf`/`makepkg.conf`: nonstandard `DBPath`/`CacheDir`/`RootDir`/`Usage`/compression/`BUILDDIR`; non-English locale; proxy/umask cases | All config/path behavior comes from host tools; locale-pinned parsing; no hardcoded Arch defaults | Behavior follows resolved config; unsupported/missing helpers produce typed errors without fallback to hardcoded assumptions [26][28][29] |

## 10. Known risks and unknowns

- **Rolling-release drift:** "current Arch" changes continuously. Any matrix, fixture, or
  package version in this document is a 2026-12-20 observation, not a compatibility
  guarantee. CI must pin dates/image digests and refresh intentionally.
- **Limited real environment coverage:** the verified host is one Arch system without
  `devtools` installed; no derivative, non-systemd, Btrfs/XFS/F2FS, noexec, read-only,
  container, older-snapshot, or non-x86_64 test was run here. Tier 2 remains a proposal
  until tested.
- **glibc/cgo/static release decision is open:** dynamic PIE follows Arch hardening but
  adds a glibc baseline; static pure-Go improves portability but changes resolver/NSS
  behavior and hardening. The repository's `go 1.23` module line does not by itself define
  release toolchain or binary minimums; actual artifacts must declare them.
- **Kernel probing can be blocked or misleading:** outer container seccomp profiles, LSM
  ordering, AppArmor/SELinux restrictions, namespace limits, and per-user limits can make
  a feature fail despite a new kernel version; old Landlock ABI support differs from the
  latest ABI; `landlock` errata and seccomp user notification add complexity. Report
  errno and degrade; do not claim a probe proves more than the tested operation [46]-[51].
- **systemd/non-systemd uncertainty:** Arch does not support non-systemd installations
  [5]; Artix and other derivatives may change hooks and tool availability. `systemd-nspawn`
  behavior on a non-systemd host is not guaranteed, and rootless nspawn has significant
  limitations [12][35].
- **Filesystem edge cases:** xattr/ACL preservation, NFS root squash/locking, FUSE
  semantics, ext4 casefold/overlay incompatibility, tmpfs capacity, and snapshot/DB epoch
  mismatch are easy to miss. No filesystem probe can guarantee behavior for every
  kernel/server combination; tests must cover the chosen support profile.
- **Clean-chroot and devtools are not a complete trust boundary:** source retrieval and
  `makepkg --verifysource` run on the host before the chroot build, default args include
  `--skipinteg` inside after host verification, and nspawn defaults do not enable private
  users/network [30][45]. Administrators must configure any stronger policy; pscku must
  not silently equate clean chroot with containment.
- **`pacman`/`makepkg` CLI and config evolution:** future versions can alter output,
  flags, sandbox behavior, architecture-specific PKGBUILD fields, or default keyring
  handling. Derivative versions may lag or patch behavior. Use capability probes,
  `LC_ALL=C`, long-standing flags, and fixture tests; never weaken a security check to
  accommodate an unknown version.
- **Untrusted-binary inspection hazard:** `ldd` can execute an untrusted executable in
  some circumstances; use non-executing ELF inspection or a sandbox for untrusted
  artifacts [39]. A compatibility check must not become code execution.
- **Arch package/AUR ecosystem assumptions:** AUR packages assume `base-devel`, may need
  network, multiple UIDs, kernel modules, devices, or filesystem features not available
  in a rootless sandbox. Such packages need explicit compatibility profiles or an
  administrative backend; they cannot justify weakening the default sandbox.
- **At the 2026-12-20 research baseline there was no compatibility implementation to validate.** v0.2.0 now contains the narrowed Linux/Arch host/tool probes and fail-closed sandbox preflight noted in the status header, while the cross-distribution matrix below remains a proposal. Local observations remain read-only baseline evidence, not compatibility test results.

## 11. Local evidence baseline (read-only)

All observations below were collected on the current host on 2026-12-20 using read-only
commands only; they are host-specific and not asserted as minimum requirements.

| Check | Command | Observed result |
| --- | --- | --- |
| OS/kernel | `cat /etc/os-release`; `uname -r` | Arch Linux, `ID=arch`, `BUILD_ID=rolling`; `7.3.8-arch1-1` |
| glibc | `getconf GNU_LIBC_VERSION`; `ldd --version` | `glibc 2.44` |
| Package versions | `pacman -Q glibc pacman systemd linux fakeroot base-devel` | `glibc 2.44+r95+ga19add984c22-1`, `pacman 7.1.0.r9.g54d9411-4`, `systemd 262.2-1`, `linux 7.3.8.arch1-1`, `fakeroot 2:1.37.2-1`, `base-devel 1-2`; `devtools` not installed |
| Tool ownership | `pacman -Qo /usr/bin/makepkg /usr/bin/pacman`; `pacman -Ql pacman` | Both owned by `pacman 7.1.0...`; `pacman-conf` and `makepkg` are in the pacman package |
| Effective pacman config | `pacman-conf Architecture DBPath CacheDir SigLevel DownloadUser`; `grep` of `/etc/pacman.conf` | `Architecture = x86_64`; `/var/lib/pacman/`; `/var/cache/pacman/pkg/`; package required/database optional; `DownloadUser = alpm`; `HoldPkg = pacman glibc`; `DisableSandbox*` commented |
| Merged `/usr` | `ls -ld /bin /sbin /lib /lib64` | All are symlinks into `/usr/bin` or `/usr/lib` |
| Root mounts | `mount` | `/` is ext4 `rw,relatime`; `/tmp` is tmpfs (no `noexec`); `/boot` is vfat |
| userns / LSM | `cat /proc/sys/kernel/unprivileged_userns_clone`; `cat /proc/sys/user/max_user_namespaces`; `cat /sys/kernel/security/lsm`; `zgrep ... /proc/config.gz` | userns clone `1`; max namespaces `60483`; LSMs include `landlock`; kernel config shows `CONFIG_USER_NS`, PID/IPC/NET/UTS namespaces, `CONFIG_SECCOMP_FILTER`, `CONFIG_SECURITY_LANDLOCK`, cgroups, ext4/btrfs/xfs/f2fs/overlay/NFS |
| systemd / devtools | `systemctl is-system-running`; `command -v systemd-nspawn`; `pacman -Q devtools` | `running`; `/usr/sbin/systemd-nspawn` present; devtools package not installed |
| makepkg config | `grep` of `/etc/makepkg.conf`; `makepkg --version` | `CARCH="x86_64"`, `CHOST="x86_64-pc-linux-gnu"`, `PKGEXT='.pkg.tar.zst'`, debug/lto options enabled; makepkg 7.1.0 |
| Go baseline | `go version`; `go env CGO_ENABLED GOOS GOARCH`; `go.mod` | `go1.27.5`; `CGO_ENABLED=1`, `linux/amd64`; module declares `go 1.23` |

No `sudo`, package transaction, install, remount, sysctl change, or repository file was
modified. Only `docs/research/arch-compatibility.md` was created for this task.

## Sources

All URLs accessed **2026-12-20**. ArchWiki pages are community-maintained; manual pages,
upstream source, package metadata, and Arch news are the primary references for behavior.

1. ArchWiki, **System maintenance** (last edited 2026-11-14; rolling release, partial upgrades, upgrades and process restarts): <https://wiki.archlinux.org/title/System_maintenance>
2. ArchWiki, **Frequently asked questions** (x86_64-only Arch, i686 removal, merged `/usr`, ISO release meaning, only latest packaged library versions supported): <https://wiki.archlinux.org/title/Frequently_asked_questions>
3. ArchWiki, **Arch-based distributions** (warning that derivatives are not supported by Arch; list of derivatives): <https://wiki.archlinux.org/title/Arch-based_distributions>
4. ArchWiki, **Arch Linux** (rolling release, latest stable software and kernels, systemd): <https://wiki.archlinux.org/title/Arch_Linux>
5. ArchWiki, **Init** (Arch officially supports only systemd; non-systemd `systemd-nspawn` caveat): <https://wiki.archlinux.org/title/Init>
6. ArchWiki, **Arch User Repository** (AUR packages are unofficial/unreviewed, review requirements, `base-devel`, manual build flow): <https://wiki.archlinux.org/title/Arch_User_Repository>
7. ArchWiki, **AUR helpers** (AUR helpers are not supported by Arch; pacman wrapper warnings): <https://wiki.archlinux.org/title/AUR_helpers>
8. ArchWiki, **Makepkg** (base-devel, `makepkg` root restriction, config precedence, tmpfs `noexec`, generic vs optimized binaries, compression): <https://wiki.archlinux.org/title/Makepkg>
9. ArchWiki, **DeveloperWiki: Building in a clean chroot** (devtools, `mkarchroot`/`makechrootpkg`, Btrfs subvolume, clean chroot purpose): <https://wiki.archlinux.org/title/DeveloperWiki:Building_in_a_clean_chroot>
10. ArchWiki, **Security** (officially supported kernels, Arch `kernel.unprivileged_userns_clone` patch, linux-hardened defaults, mount hardening recommendations): <https://wiki.archlinux.org/title/Security>
11. ArchWiki, **Linux Containers** (unprivileged container user-namespace support by Arch kernels; overlayfs limitation): <https://wiki.archlinux.org/title/Linux_Containers>
12. ArchWiki, **Systemd-nspawn** (unprivileged containers require user namespaces; non-systemd note; Btrfs templates): <https://wiki.archlinux.org/title/Systemd-nspawn>
13. ArchWiki, **Systemd** (systemd services, cgroups, sysusers/tmpfiles, services not enabled by default): <https://wiki.archlinux.org/title/Systemd>
14. ArchWiki, **Pacman** (transaction sequence, hooks using systemd-sysusers/tmpfiles, database lock): <https://wiki.archlinux.org/title/Pacman>
15. ArchWiki, **Arch Linux Archive** (daily snapshots; warning against mixing archive and current mirrors): <https://wiki.archlinux.org/title/Arch_Linux_Archive>
16. ArchWiki, **Ext4** (casefold limitations and overlayfs incompatibility): <https://wiki.archlinux.org/title/Ext4>
17. ArchWiki, **FAT** (FAT lacks Linux permissions; files appear executable): <https://wiki.archlinux.org/title/FAT>
18. ArchWiki, **Fstab** (ESP mount options including `noexec,nodev,nosuid`): <https://wiki.archlinux.org/title/Fstab>
19. ArchWiki, **Kernel** (officially supported kernels): <https://wiki.archlinux.org/title/Kernel>
20. ArchWiki, **Unofficial user repositories** (ALHP x86-64-v3 CPU-support warning and partial-upgrade risk): <https://wiki.archlinux.org/title/Unofficial_user_repositories>
21. ArchWiki, **Arch package guidelines** (architecture fields, package directory rules, dependency and reproducibility guidance): <https://wiki.archlinux.org/title/Arch_package_guidelines>
22. ArchWiki, **Install Arch Linux from existing Linux** (pacman buildable on other distributions; bootstrap use; package availability on Alpine/Fedora): <https://wiki.archlinux.org/title/Install_Arch_Linux_from_existing_Linux>
23. ArchWiki, **Cgroups** (cgroups and systemd control): <https://wiki.archlinux.org/title/Cgroups>
24. Arch Linux, **Downloads** (current ISO is for new installations; existing systems update with `pacman -Syu`): <https://archlinux.org/download/>
25. Arch Linux manual, **makepkg(8)** (makepkg behavior, root refusal, env vars, reproducibility, locale, options): <https://man.archlinux.org/man/makepkg.8.en>
26. Arch Linux manual, **makepkg.conf(5)** (config layers, `BUILDENV`, paths, flags, compression): <https://man.archlinux.org/man/makepkg.conf.5.en>
27. Arch Linux manual, **PKGBUILD(5)** (Bash build script model, `arch`, architecture-specific fields): <https://man.archlinux.org/man/PKGBUILD.5.en>
28. Arch Linux manual, **pacman(8)** (operations, `--sysroot`, `--dbpath`, sandbox-disable options, query/transaction behavior): <https://man.archlinux.org/man/pacman.8.en>
29. Arch Linux manual, **pacman.conf(5)** (`Architecture`, `SigLevel`, `DownloadUser`, `DisableSandbox*`, config precedence): <https://man.archlinux.org/man/pacman.conf.5.en>
30. Arch Linux manual, **makechrootpkg(1)** (clean chroot build, default makepkg args including `--skipinteg`, options): <https://man.archlinux.org/man/makechrootpkg.1.en>
31. Arch Linux manual, **mkarchroot(1)** (chroot creation with specified packages): <https://man.archlinux.org/man/mkarchroot.1.en>
32. Arch Linux manual, **arch-nspawn(1)** (wrapper around `systemd-nspawn` for clean build environments): <https://man.archlinux.org/man/arch-nspawn.1.en>
33. Arch Linux manual, **arch-chroot(8)** (`-S` systemd mode via `systemd-run`; `-N` unshare mount/user namespace mode): <https://man.archlinux.org/man/arch-chroot.8.en>
34. Arch Linux manual, **pkgctl-build(1)** (clean-chroot build, `/var/lib/archbuild`, install-to-host option): <https://man.archlinux.org/man/pkgctl-build.1.en>
35. Arch Linux manual, **systemd-nspawn(1)** (privileged vs unprivileged operation, private users, namespace sandbox caveats): <https://man.archlinux.org/man/systemd-nspawn.1.en>
36. Arch Linux manual, **sd_booted(3)** (`/run/systemd/system` check for systemd-booted systems): <https://man.archlinux.org/man/sd_booted.3.en>
37. Arch Linux manual, **statvfs(3)** (`ST_NOEXEC`, `ST_RDONLY`, `ST_NOSUID`, filesystem flag caveats): <https://man.archlinux.org/man/statvfs.3.en>
38. Arch Linux manual, **capabilities(7)** (`CAP_SYS_ADMIN`, `CAP_SYS_CHROOT`, namespace capability checks): <https://man.archlinux.org/man/capabilities.7.en>
39. Arch Linux manual, **ldd(1)** (dynamic dependency output; security warning about executing untrusted programs): <https://man.archlinux.org/man/ldd.1.en>
40. pacman upstream, **NEWS for v7.1.0** (sandbox syscall restriction, `NO_NEW_PRIVS`, Landlock ABI fixes, NFS/local-repo fixes, makepkg features, xattr extraction in 6.0.0): <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/NEWS>
41. pacman upstream, **lib/libalpm/sandbox.c, v7.1.0** (when the download sandbox is active; Landlock/seccomp setup and failure behavior): <https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/sandbox.c>
42. Arch packaging, **default pacman.conf** (`HoldPkg = pacman glibc`, `DownloadUser = alpm`, repository config, commented sandbox options): <https://gitlab.archlinux.org/archlinux/packaging/packages/pacman/-/raw/main/pacman.conf>
43. Arch Linux package database, **pacman** in `core` (metadata and dependencies `glibc`, `systemd`): <https://archlinux.org/packages/core/x86_64/pacman/>
44. Arch Linux package database, **devtools** in `extra` (version 1.5.3-1 and dependencies): <https://archlinux.org/packages/extra/x86_64/devtools/>
45. devtools upstream, **repository source** (`README.md`, `Makefile`, `src/makechrootpkg.in`, `src/arch-nspawn.in`, `src/archbuild.in`; inspected 2026-12-20): <https://gitlab.archlinux.org/archlinux/devtools>
46. Linux kernel documentation, **Landlock: unprivileged access control** (ABI query, availability, best-effort compatibility): <https://docs.kernel.org/userspace-api/landlock.html>
47. Linux kernel documentation, **Seccomp BPF** (filter mode requirements, `PR_SET_NO_NEW_PRIVS`, architecture/configuration caveats): <https://docs.kernel.org/userspace-api/seccomp_filter.html>
48. Linux kernel documentation, **No New Privileges Flag** (introduced Linux 3.5; persistence and limits): <https://docs.kernel.org/userspace-api/no_new_privs.html>
49. Linux manual page, **user_namespaces(7)** (unprivileged creation since Linux 3.8, limits, mapping, ownership): <https://man.archlinux.org/man/user_namespaces.7.en>
50. Linux manual page, **namespaces(7)** (namespace types, creation requirements, `/proc/<pid>/ns`, per-user limits): <https://man.archlinux.org/man/namespaces.7.en>
51. Linux kernel documentation, **/proc/sys/user/** (per-user, per-user-namespace limits including `max_user_namespaces`): <https://docs.kernel.org/admin-guide/sysctl/user.html>
52. GNU Binutils manual, **VERSION command / symbol versioning** (how ELF binaries record required symbol versions and the dynamic loader detects old libraries): <https://sourceware.org/binutils/docs/ld/VERSION.html>
53. Go documentation, **cmd/cgo** (`CGO_ENABLED`, default enablement, build constraints): <https://pkg.go.dev/cmd/cgo>
54. Go documentation, **net** (pure-Go vs cgo resolver, NSS/resolv.conf differences): <https://pkg.go.dev/net>
55. Go documentation, **os/user** (pure-Go vs libc/NSS user and group lookup): <https://pkg.go.dev/os/user>
56. Go Wiki, **Minimum Requirements** (Linux kernel minimum for Go 1.24+, WSL1 unsupported, `GOAMD64` levels): <https://go.dev/wiki/MinimumRequirements>
57. Arch Linux news, **Manual intervention for pacman 7.0.0 and local repositories required** (2024-09-14; local repository access for the `alpm` download user and related guidance): <https://archlinux.org/news/manual-intervention-for-pacman-700-and-local-repositories-required/>
