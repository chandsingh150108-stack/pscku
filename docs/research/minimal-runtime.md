# Minimal runtime architecture for pscku

**Status:** Research complete (recommendation for implementation), dated 2026-12-20, historically retained below. **v0.2.0 partial implementation:** pscku is a one-shot, daemonless `CGO_ENABLED=0` stdlib-only Go CLI using fixed external `/usr/bin/sudo`/helper, `pacman`/`pacman-conf`, `/usr/bin/gpg`, `/usr/bin/git`, and `/usr/bin/bwrap`; `make build` produces the CLI and helper, and no daemon/listener/user service is installed. Desktop/askpass/polkit/telemetry and host package installs remain unimplemented; packaging/runtime budgets and the full verification plan below remain recommendations. No production code or host configuration changes were included in the 2026-12-20 research. See [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).
**Scope:** Runtime architecture for `pscku` as a Linux/Arch package manager CLI: runtime
dependencies, process boundaries, lifecycle, concurrency/resource ownership, startup and
performance budgets, failure handling, and packaging constraints. Feature behavior and
security contracts for particular subsystems are defined in the other research documents
and are referenced rather than duplicated here.  
**Date verified:** 2026-12-20  
**Evidence labels used below:**

- **Verified:** observed in this repository or on the local Arch host on 2026-12-20 with
  read-only commands, or stated by a cited primary source.
- **Assumption / target:** a design choice or measurable budget that has not yet been
  validated against an implemented `pscku` binary.

## Recommendation

**Use one unprivileged, one-shot Go CLI process per invocation, with all external actions
in separate, directly executed child processes and no daemon.**

The recommended `pscku` architecture is:

1. **One primary executable** (`/usr/bin/pscku`) built from Go, using the Go standard
   library only (no third-party Go modules and no application `import "C"`).
2. **No long-lived daemon, no IPC socket, no setuid/setgid binary, no capabilities, and no
   systemd unit requirement.** Each command has a complete lifecycle from argument
   parsing to exit and cleans up its children and temporary files.
3. **System tools are process boundaries, not libraries:**
   - `pacman` (and `pacman-conf` when available) for official-repository queries and
     transactions. Privilege elevation happens only around the `pacman` child through a
     configured `sudo`, `doas`/`opendoas`, or `pkexec` boundary; `pscku` itself stays
     unprivileged.
   - `git` and `makepkg` for AUR retrieval/builds as the invoking user, in a fresh
     workspace, never as root and never through a shell.
   - `notify-send`, `zenity`, and `pkexec` as short-lived, bounded desktop helpers with
     the failure and sanitization rules from `docs/research/x11-xfce.md` and
     `docs/research/wayland.md`.
   - A root-owned, non-user-writable askpass helper path (`/usr/lib/pscku/pscku-askpass`
     proposed in the X11 research) reached only through the fixed sudo askpass contract.
     It may be a separate build output or an argv[0]-dispatched symlink to the main
     binary; it is not setuid and never receives a secret through argv, environment,
     files, or logs.
4. **In-process Go code owns parsing, planning, HTTP/TLS, archive streaming, state, and
   output.** Network bodies, archives, and child output are bounded and streamed; no
   package index or artifact is loaded without a limit.
5. **User state is advisory and local.** Config, cache, and state live under the XDG
   directories (`XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_STATE_HOME` or their defaults).
   The installed-package database and `/var/lib/pacman/db.lck` remain owned by `pacman`;
   `pscku` never edits them directly and never removes a lock.
6. **Packaging builds one binary for the target architecture.** For an Arch Linux package,
   the recommended build follows the current Arch Go package guidelines: PIE with
   external linking and hardening flags (`-buildmode=pie -trimpath -mod=readonly`,
   `-ldflags=-linkmode=external`, distro `CFLAGS`/`LDFLAGS`), which adds only a build-time
   C linker dependency and a runtime `glibc` dependency already present on Arch through
   `pacman`. A pure `CGO_ENABLED=0` static build remains a documented portable/fallback
   variant (no glibc runtime dependency, but without those distro hardening flags and with
   the pure-Go resolver behavior described below).

The main rejected alternatives are a persistent privileged helper/daemon over IPC and a
setuid/root-owned privileged operations helper. Both add attack surface, lifecycle,
packaging, and test complexity for no requirement that the one-shot CLI cannot meet.

## Verified context (2026-12-20)

### Repository state

- The module is `pscku` with one `go` directive (`go 1.23`); there are no `require`
  entries, no `go.sum`, and no Go implementation packages yet at tracked commit
  `e558139` (research baseline). Planned work from research references a Go
  standard-library-only implementation and fake-runner testing.
- Existing research documents establish the relevant subsystem decisions:
  - `docs/research/pacman-backend.md`: wrap the `pacman` CLI, not `libalpm`; run
    unprivileged and elevate only the `pacman` child; fake runner in tests.
  - `docs/research/aur-workflow.md`: stdlib-only AUR client/build adapter, review gate,
    non-root `makepkg`, isolated workspace.
  - `docs/research/external-sources.md`: signed manifest v1, strict validation, SSRF and
    archive safety, user-local cache/state.
  - `docs/research/x11-xfce.md` and `docs/research/wayland.md`: short-lived desktop
    helpers, fixed helper paths, secret confinement, no credential-backend fallback.
- Note on the earlier `pacman-backend.md` CLI-vs-libalpm table: its `CGO_ENABLED=0`
  static-binary assumption is a reasonable portable build, but current Arch Go package
  guidelines recommend PIE/external-link hardening for packaged binaries. The
  recommendation here keeps the application code pure Go while following the Arch
  package build guidance for official/repository packaging; this is a build-mode choice,
  not an application cgo dependency.

### Local host and toolchain probes (read-only)

Commands run on the current host; no `sudo`, package transactions, installs, or host
edits were performed:

- `uname -a`: Linux `x86_64` host, kernel `7.3.8-arch1-1`.
- `pacman --version`: `Pacman v7.1.0 - libalpm v16.0.1`; `pacman-conf --version`:
  `v1.0.0`; `pacman-conf --repo-list`: `core`, `extra`.
- `pacman -Qi pacman`: `pacman` `7.1.0.r9.g54d9411-4`; `Depends On` includes `glibc`
  and `systemd`; `Optional Deps` includes `base-devel: required to use makepkg`
  (installed on this host). `pacman -Qo` showed `/usr/bin/pacman`,
  `/usr/bin/pacman-conf`, and `/usr/bin/makepkg` are owned by `pacman`.
- `pacman -Q go base base-devel`: `go 2:1.27.5-1`, `base 3-3`, `base-devel 1-2`.
  `gcc --version`: GCC 16.2.1; `/usr/bin/ld` owned by `binutils`.
- `go version`: `go1.27.5-X:nodwarf5 linux/amd64`; `go env GOTOOLCHAIN GOOS GOARCH
  CGO_ENABLED`: `auto`, `linux`, `amd64`, `1`.
- Package ownership: `/usr/bin/git` -> `git`; `/usr/bin/sudo` -> `sudo`;
  `/usr/bin/notify-send` -> `libnotify`; `/usr/bin/zenity` -> `zenity`;
  `/usr/bin/pkexec` -> `polkit`; `/usr/bin/doas` was absent; `pacman -Ss '^opendoas$'`
  showed `extra/opendoas 6.8.2-3` in the local sync DB (not installed).
- `pacman -Qi ca-certificates` showed `ca-certificates 20240618-1` installed, depending on
  `ca-certificates-mozilla`; `/etc/ssl/certs/ca-certificates.crt` is a symlink into the
  `ca-certificates` bundle. `git 2.56.1-1` is installed.
- `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_STATE_HOME`, and `TMPDIR` were unset in the
  probe shell; XDG defaults apply (`$HOME/.config`, `$HOME/.cache`, `$HOME/.local/state`).
- Profiling tools and fixtures: `hyperfine`, `strace`, and `perf` were not found;
  `/usr/bin/time` was not present (only the shell `time` keyword). No `pscku` binary
  exists, so no `pscku` startup/performance measurement was possible.

### Measured subprocess baseline (host evidence, not a pscku benchmark)

A small Python harness used `subprocess.run` with stdout/stderr redirected to
`/dev/null`, one warm-up run, then `time.perf_counter_ns` around each spawn. It ran on
the shared host without CPU pinning, cache warming, or load isolation, and includes the
Python fork/exec harness overhead (visible in the `/bin/true` row). Treat these as rough
orders of magnitude, not rigorous benchmark results.

| Command | n | p50 (ms) | p95 (ms) | max (ms) |
| --- | ---: | ---: | ---: | ---: |
| `/bin/true` | 60 | 1.47 | 4.00 | 4.36 |
| `git --version` | 60 | 3.83 | 7.96 | 8.21 |
| `go version` | 25 | 8.42 | 17.09 | 33.26 |
| `pacman --version` | 60 | 32.59 | 33.17 | 34.32 |
| `pacman-conf --repo-list` | 60 | 32.69 | 33.81 | 34.67 |
| `pacman -Q` | 25 | 64.72 | 65.27 | 65.51 |

Interpretation (design input, not a normative claim): spawning `pacman` or
`pacman-conf` is on the order of tens of milliseconds on this host, while a trivial
process is ~1.5 ms in this harness. Therefore `pscku` startup must not spawn `pacman`,
`pacman-conf`, or network requests for `--help`/`--version`, must batch resolved
configuration queries, and must not spawn one child per package or per field. One
`pacman` query is expected to dominate the `list`/`search`/`info` command wall time.

## Scope, constraints, and assumptions

### In scope

- Runtime form factor and process topology: single CLI vs daemon vs privileged helper.
- Runtime dependency classification (mandatory, optional per feature, build-time).
- Process ownership, child spawning/cancellation, signal and I/O policy, locking, atomic
  state/cache updates, and crash/partial-failure behavior.
- Startup, memory, subprocess-count, and timeout budgets, with a validation method.
- Arch packaging constraints: paths, permissions, PKGBUILD fields, build flags,
  optional dependencies, no setuid/systemd, reproducibility, and test isolation.
- Portability limits across Arch Linux and Arch-based derivatives.

### Out of scope

- Full CLI flag/JSON contract (owned by CLI design), detailed planner algorithm,
  transaction journal design, signing/key management, exact desktop UX, and legal
  licensing analysis. Those documents may refine interfaces while preserving the
  invariants below.
- Implementing code, changing `go.mod`, installing packages, or modifying host files.

### Hard constraints

1. **Linux/Arch target.** The runtime relies on Linux process/signal/file-lock behavior
   (`os/exec`, `syscall.Flock`, `/dev/tty`, `/proc`-visible process semantics) and on the
   host `pacman` configuration and database. Non-Linux platforms are out of scope.
2. **Unprivileged main process.** `pscku` must run as the invoking user, must not be
   installed setuid/setgid, must not hold capabilities, and must not require root for
   read-only queries, previews, AUR fetching, or local builds. Mutating package
   operations are performed by an elevated `pacman` process through the configured
   elevation boundary (established in `pacman-backend.md` and `x11-xfce.md`).
3. **No shell.** No `sh -c`, `bash -c`, command concatenation, glob expansion, or
   argument interpolation. All children receive an explicit argv slice via `os/exec`;
   Go's `os/exec` package intentionally does not invoke a shell
   ([os/exec docs](https://pkg.go.dev/os/exec)). Tests assert exact argv.
4. **No external Go modules in v1.** The planned packages use the Go standard library
   only. If a dependency is added later, packaging and supply-chain policy must be
   revisited; the current design has no module download step.
5. **No direct writes to pacman-owned state.** Never create, modify, or delete
   `/var/lib/pacman` files or `/var/lib/pacman/db.lck`; only `pacman` does that. Never
   modify `/etc/pacman.conf`, keyrings, mirrors, or sudoers/polkit policy.
6. **Secret confinement.** Passwords never appear in argv, environment variables, logs,
   notifications, temporary files, or error messages; the existing desktop research
   rules remain normative.
7. **No implicit credential/backend fallback.** A cancelled prompt stops; missing
   desktop helpers degrade per the desktop contract; notification failure is never fatal
   to a package operation.

### Assumptions (to validate during implementation)

- `pscku` v1 is a one-shot CLI, not a tray app or background update service; any future
  background feature would require a new lifecycle/security review and packaging design.
- `pacman` is installed and is the authority for official repository state and
  transactions. `pacman-conf` is present on Arch (verified on this host as part of the
  `pacman` package) but remains a probed optional capability on derivatives, as required
  by `pacman-backend.md`.
- Core functionality may need HTTPS for AUR and external sources; `ca-certificates` is a
  package dependency for the system trust store. If absent, TLS fails closed with an
  actionable error rather than disabling verification.
- `sudo`, `doas`/`opendoas`, `pkexec`, `git`, `base-devel`, `libnotify`, and `zenity`
  are optional feature dependencies, not mandatory runtime dependencies.
- User config/cache/state directories are local-enough for advisory `flock` locking;
  cross-machine network filesystems may have weaker lock semantics (see limitations).
- Builds follow Arch Go package guidelines for repository packaging; a static
  `CGO_ENABLED=0` build is optional for portable/standalone artifacts.
- Exact environment/config names (`PSCKU_*`, CLI flags, helper path) are owned by the
  CLI/config contracts; the process, privilege, and secret invariants do not depend on
  those names.

## Runtime approaches compared

| Criterion | A. One-shot unprivileged CLI + subprocess adapters (recommended) | B. CLI + persistent privileged helper/daemon over IPC | C. Split root-owned privileged operations helper (setuid or sudo-called) |
| --- | --- | --- | --- |
| Process topology | One short-lived CLI plus short-lived `pacman`/`git`/`makepkg`/GUI children | CLI client + long-lived root service (systemd unit/socket) + pacman children | CLI + privileged helper binary + pacman children |
| Privilege boundary | `pacman` itself via explicit `sudo`/`doas`/`pkexec`; `pscku` never privileged | Daemon is root (or privileged broker); must authenticate IPC peers and validate requests | Helper runs privileged; must validate all arguments and avoid being a confused deputy |
| Runtime dependency set | `pacman`, `ca-certificates`, glibc (if PIE build); optional tools only for their features | Same plus daemon unit/socket, IPC protocol, service supervision; likely systemd/polkit policy | Same plus a second installed privileged binary and sudoers/policy configuration |
| Security surface | Smallest: no IPC parser, no long-lived root process, no setuid Go binary; uses pacman's battle-tested frontend | Larger: root daemon, socket permissions/peer credentials, request validation, version skew, DoS, service compromise | Larger and risky: Go runtime is not designed for setuid safety; strict argv whitelist and privilege dropping required; duplicates pacman policy |
| Failure containment | CLI crash ends process; child status and stderr are local; kernel releases `flock` | Daemon crash/restart affects all sessions; stale sockets; must recover/queue state; harder crash consistency | Helper crash/version mismatch; privilege escalation bugs persist across invocations |
| Packaging | One binary + optional fixed helper link/binary; no units or `/etc` | Package must install/enable service, socket/polkit/D-Bus policy; conflicts with non-systemd derivatives | Extra privileged file, ownership, sudoers/polkit integration; distro policy review |
| Testability | Fake `Runner`/`LookPath` injects argv/env/exit; no root, network, GUI, or daemon needed | Requires IPC integration tests, daemon harness, auth tests, systemd or fake broker | Requires privileged-path tests and privilege regression tests; hard to test safely |
| Performance | One extra `pacman` spawn per operation (tens of ms baseline); no idle footprint; no IPC | Could amortize metadata/cache work, but introduces IPC and service lifecycle cost | Similar to A; avoids sudo process but adds helper spawn and policy machinery |
| Portability | Works on Arch and derivatives regardless of init system; optional capabilities degrade | Requires systemd (or equivalent) and service installation; non-systemd derivatives problematic | Requires root-owned helper packaging and elevation policy on each derivative |
| Fit for pscku | **Best:** minimal, auditable, aligns with pacman ownership and fake-runner research | Unjustified for MVP; adds privileged attack surface and non-systemd constraints | Unjustified; `pacman` is already the privileged package operation, so no second privileged helper is needed |

**Decision:** choose **A**. It is the only approach whose privilege surface is already
required for package operations (the system `pacman` and the system's configured
elevator), whose packaging has no service-manager dependency, and whose behavior can be
tested entirely with fake child processes. A future background update checker or UI
service would be an additional optional unprivileged component, not a replacement for the
one-shot CLI and not a privileged daemon.

### Build/packaging variants within approach A

| Aspect | Arch-recommended PIE build (recommended for Arch packaging) | `CGO_ENABLED=0` static build (portable/fallback) |
| --- | --- | --- |
| Source imports | Same pure Go/stdlib code; no application cgo imports | Same pure Go/stdlib code |
| Build environment | Go >= module `go` line (1.23) but use a currently supported Go (1.26/1.27 as of 2026-12-20); C linker from `base-devel`/`gcc` | Go toolchain only; no C linker; cross-compiles easily |
| Flags | Follow Arch Go guidelines: `CGO_CPPFLAGS/CFLAGS/CXXFLAGS/LDFLAGS`, `GOFLAGS="-buildmode=pie -trimpath -ldflags=-linkmode=external -mod=readonly -modcacherw"`; add `GOTOOLCHAIN=local` and deterministic version stamping | `CGO_ENABLED=0`, `-trimpath`, `-buildmode=pie` where supported, `-mod=readonly`, deterministic version stamping |
| Runtime libraries | glibc (PIE dynamic executable) — already present on Arch because `pacman` depends on glibc; verify with `ldd`/`namcap`/`find-libdeps` at package time | No glibc runtime dependency; single static executable |
| Hardening | PIE + RELRO/external-link system flags per Arch guidelines | Go memory safety and runtime checks; no distro external-link/RELRO flags; review policy if distributing as an official/CVE-sensitive package |
| DNS/user lookup | cgo-enabled Go resolver may select glibc resolver for `nsswitch`/resolv features unsupported by pure Go (per Go `net` docs) | Pure Go resolver reads `/etc/resolv.conf` directly; different NSS behavior for special configs |
| Portability | Native build per target arch; assumes glibc-based Arch/derivatives | Broad Linux portability; useful for musl/unknown derivatives or standalone artifacts |
| Decision | **Default for Arch package**: matches current Arch package guidelines and adds no new runtime package beyond `glibc` already required by `pacman` | **Supported fallback**: document reduced hardening and resolver differences; do not silently swap it into an Arch package without packaging review |

Note on Go versions: `go.mod`'s `go 1.23` is a **minimum language version** under Go
toolchain rules, not a requirement to compile with the obsolete Go 1.23 toolchain
(Go toolchain selection: <https://go.dev/doc/toolchain>). Go's release policy supports
the two most recent major releases; the release history on 2026-12-20 shows Go 1.27.5
(released 2026-12-08) and Go 1.26.x as the recent releases, while Go 1.23 is no longer
supported for security fixes. Package/CI builds should therefore use a currently
supported distro Go toolchain (verified host: 1.27.5) and should not download a
toolchain during build.

## Recommended architecture

### Process boundaries

```text
pscku main process (unprivileged, Go stdlib, one-shot)
├── in-process: argv/config/flags, capability planning, parsers, planner,
│               HTTP/TLS clients, archive streaming, XDG state/cache, output
├── pacman / pacman-conf child (unprivileged read-only query/preview)
├── git child (unprivileged, isolated AUR fetch workspace)
├── makepkg child (unprivileged, fresh 0700 workspace; never root)
├── desktop helpers (unprivileged, short-lived, bounded):
│   ├── notify-send (failure non-fatal)
│   └── zenity --password (stdout-only secret capture)
├── password askpass helper (short-lived, unprivileged; invoked by sudo via fixed path)
└── elevated transaction boundary:
    └── sudo/doas/pkexec ──exec──> /usr/bin/pacman ... (system TTY or askpass)

persistent state: nothing running; only user XDG files, atomically updated
                 (pacman owns /var/lib/pacman/db.lck and its database)
```

Boundary rules tied to pscku:

- **Official backend boundary:** use `/usr/bin/pacman` (or resolved absolute path)
  with fixed argv, `--` before targets, `LC_ALL=C`/`LANG=C`, `--color never`, and
  `--noprogressbar` where captured. Never link `libalpm`; never expose arbitrary flags;
  use `--print` previews before mutation. See `pacman-backend.md`.
- **Elevation boundary:** `pscku` does not elevate itself. For mutations it selects one
  configured elevator (`sudo --`, `doas --`, or `pkexec --disable-internal-agent` with
  fixed absolute program path) and passes env sanitized per the desktop/privilege
  contracts. Interactive confirmation uses the controlling TTY when no explicit
  `--yes`/`--noconfirm` is requested; `--noconfirm` is only passed after explicit user
  consent. Never run `sudo -S` with a secret from pscku in this architecture; use the
  fixed askpass helper or TTY path, and never chain credential backends after a prompt.
- **AUR/build boundary:** `git` and `makepkg` are unprivileged children in a fresh
  workspace; `makepkg` rejects root (`os.Geteuid() != 0` check and its own exit code 10).
  Building and installation are separate; installation is a separate elevated `pacman`
  boundary. Keep the AUR review gate in the main process before any `makepkg` spawn.
- **Desktop boundary:** helpers use fixed paths/allowlisted env and bounded contexts;
  `notify-send` is best-effort; `zenity`/askpass capture only stdout with a byte cap and
  never log it. No D-Bus portals or daemon introspection in the runtime path.
- **Network boundary:** Go standard library HTTP/TLS runs in-process; it does not spawn
  curl/wget. DNS/TLS timeouts and bounded body reads are mandatory; TLS verification is
  never disabled. External-source URL/origin/SSRF rules remain those in
  `external-sources.md`.
- **No `.` or relative-PATH helper hijacking:** resolve optional helpers with sanitized
  absolute path rules; Go `os/exec` has refused current-directory-relative lookup since
  Go 1.19 (`ErrDot`), and `pscku` should reject relative/empty PATH entries rather than
  rely on that alone. For elevated/root contexts, use fixed compiled paths, not user
  PATH.

### Runtime dependency inventory

**Mandatory (for the full pscku feature set):**

| Dependency | Why | Verification / notes |
| --- | --- | --- |
| Linux kernel + glibc (for Arch PIE build) | Process/signal/flock semantics; PIE binary links glibc; Arch `pacman` already depends on glibc | Verified on host; check with `ldd`/`find-libdeps` and `namcap` per Arch package guidelines. Static variant may omit glibc runtime use. |
| `pacman` | Official-repo query/transaction backend; ships `pacman` (and on Arch, `pacman-conf` and `makepkg`) | Verified `/usr/bin/pacman` owned by `pacman`; `pacman -Qi pacman` shows `glibc` dependency. Probe for missing binary and report clearly. |
| `ca-certificates` | System TLS trust store used by Go `crypto/x509` for AUR/external HTTPS | Verified installed and `/etc/ssl/certs/ca-certificates.crt` symlink; Go `SystemCertPool` documents system pool/`SSL_CERT_FILE`/`SSL_CERT_DIR` overrides ([crypto/x509](https://pkg.go.dev/crypto/x509#SystemCertPool)). Missing/broken trust fails closed with diagnostics. |
| No third-party Go runtime libraries | Stdlib-only design; no `require` in `go.mod` | Verified current `go.mod`; keep module graph empty or review any future addition as a packaging/supply-chain change. |

**Optional, feature-gated (declare as `optdepends`, never hard-require):**

| Tool / package | Feature | Host evidence / notes |
| --- | --- | --- |
| `git` | AUR clone/fetch/update and review diffs | Verified installed, `/usr/bin/git` owned by `git`. |
| `base-devel` (build toolchain; `makepkg` itself is in `pacman` on host) | AUR `makepkg` builds; `makepkg` needs build tools | Verified host `pacman` optional dep says base-devel required to use makepkg; `base-devel 1-2` installed. |
| `sudo` | Default elevation via `sudo --` / `sudo -A` | Verified installed. |
| `opendoas` (`doas`) | Alternative elevation if configured | `doas` binary absent; `extra/opendoas` present in local sync DB (not installed). |
| `polkit` (`pkexec`) | Explicit opt-in elevation backend; requires a working polkit agent in the session | Verified `/usr/bin/pkexec` owned by polkit; XFCE minimal install may lack agent per `x11-xfce.md`. |
| `libnotify` (`notify-send`) | Best-effort desktop notifications | Verified `/usr/bin/notify-send` owned by `libnotify`; absence is normal and non-fatal. |
| `zenity` | Graphical password prompt and fallback notification backend | Verified `/usr/bin/zenity` owned by `zenity`; absence degrades per desktop contract. |
| `pacman-conf` | Resolved config queries (`Include`, `DBPath`, `CacheDir`, `Architecture`) | Owned by `pacman` on host; treat as probed optional capability on derivatives per `pacman-backend.md`. |
| `tzdata` | Only needed if local time zone rendering is required; state timestamps should be UTC | Not required if timestamps are stored/rendered in UTC; no runtime requirement added. |

**Build-time only:** Go compiler/toolchain (currently supported Go; at least the module
`go` line), and for the Arch PIE/external-link build a C linker/toolchain from
`base-devel`/`gcc`. The runtime package must not depend on `go`, `gcc`, or headers.

### Lifecycle and ownership

1. **Process start:** `main` parses only the command-line and minimal config needed for
   that command. `--help`/`--version` exit without loading package databases, spawning
   children, touching network, or writing state. No goroutines/background workers are
   started unless the selected operation needs them.
2. **Preflight (capability resolution):** Resolve required executables once and cache
   them in process memory; verify the current session/elevation/desktop capabilities
   without probes that launch GUI dialogs or access the network. Missing optional tools
   produce typed degradations; missing required tools produce actionable errors before
   any mutation. `pscku` does not auto-install its own dependencies.
3. **Read-only command path:** Spawn at most one `pacman` query child (or one batched
   `pacman-conf` invocation if resolved config is needed) via direct argv, captured with
   bounded output, parse with locale pinned, and exit. No elevation, no host writes, no
   state lock needed.
4. **Network/cache path:** Use Go `net/http` with context deadlines, bounded response
   reads, streaming hashing of artifacts, and atomic cache writes under `XDG_CACHE_HOME`;
   no privilege change. Validate signatures/hashes as required by external-source and
   signature designs before use.
5. **AUR build path:** Resolve/plan and present review gate before any execution;
   create a fresh `0700` workspace; run `git`/`makepkg` as the invoking user with
   allowlisted environment and controlled directories; verify approved commit/worktree;
   capture logs to controlled paths; remove workspace on exit unless explicitly retained
   for review. Never install implicitly; installation is a separate mutation path.
6. **Mutation path (the only elevated path):**
   `preflight -> plan/preview (unprivileged) -> explicit user consent or --yes ->
   spawn configured elevator with fixed pacman argv -> wait for pacman ->
   record advisory state (short locked atomic write) -> exit with mapped status`.
   The parent keeps the interactive TTY attached for pacman prompts; it does not parse
   or replace pacman's confirmation prompts. For non-interactive JSON mode, child human
   output/diagnostics must not corrupt the JSON stream; the CLI contract decides how to
   route human output, and mutations requiring a TTY must fail cleanly instead of
   hanging when no TTY/consent is available.
7. **Shutdown/cleanup:** Reap every child; close pipes/files; release locks; remove
   temporary workspaces; flush/close logs; exit with a typed status. There is no daemon
   to stop and no background process to leave behind. `pscku` must not `SIGKILL` a
   package transaction merely because its own context was cancelled.

### Concurrency, locking, and resource ownership

- **One invocation owns only its own resources.** Each invocation has its own child
  processes, pipes, temporary files, and memory. No cross-invocation goroutine/channel
  or shared memory exists. `pscku` does not listen on sockets.
- **Pacman transaction authority:** `pacman` acquires `/var/lib/pacman/db.lck` for
  modifying transactions. If a lock error occurs, `pscku` reports it and exits without
  deleting the lock or running `-Sy` to "fix" it; concurrent pscku mutations fail
  cleanly while one holds the pacman lock. Read-only queries may run concurrently.
- **Advisory user state lock:** `XDG_STATE_HOME/pscku/` state updates use an exclusive
  `flock` lock file plus a short critical section: reload under lock, validate/mutate,
  write temp file in same directory with mode `0600`, `fsync` file, atomic `rename`, and
  release. Acquire the lock with a bounded wait (for example `LOCK_NB` with a short
  retry/context deadline) so a wedged peer cannot hang the CLI indefinitely. Do not hold
  this lock across interactive prompts, network waits, or the elevated `pacman`
  transaction; otherwise a long transaction blocks unrelated state
  updates. `flock` locks are associated with an open file description and released
  when all copies of that descriptor close ([flock(2)](https://man7.org/linux/man-pages/man2/flock.2.html));
  ensure the lock fd is not inherited by children (close-on-exec; do not pass in
  `ExtraFiles`), and avoid `flock` on unreliable network filesystems.
- **Crash-safe state/cache writes:** Never truncate/write the live JSON file in place.
  If JSON is corrupt, return an error and preserve the file rather than overwriting it.
  Temp files are removed on error; a failed cache verification never commits a
  corrupt/partial artifact. Cache writes are content-addressed/namespaced and atomic;
  re-verify cached artifacts before use.
- **Build workspaces:** Unique `0700` directories per invocation (not predictable shared
  `/tmp` names), owned by the invoking user, cleaned on completion; never shared between
  concurrent builds. Git uses controlled config/environment and no submodules/hooks.
- **File descriptors and secrets:** Set explicit `Stdin`/`Stdout`/`Stderr` for every
  child (`/dev/null` for helpers unless a documented contract needs otherwise; direct
  `*os.File` TTY descriptors for interactive pacman; private bounded pipe for password
  stdout only). Do not leak unrelated fds (`ExtraFiles` only when required). Wipe
  temporary password buffers best-effort, never log them, and keep helper lifetimes
  minimal (Go GC may retain copies; see `x11-xfce.md` limitation).
- **Process groups:** For non-interactive captured children (`pacman` queries, Git,
  `makepkg`, notifications), consider `Setpgid` so timeout/cancel can terminate the
  whole tree without hitting pscku's process group. For interactive terminal children
  (elevator + pacman), **do not** place them in a separate background process group
  without handing them the controlling terminal; otherwise terminal reads can raise
  `SIGTTIN`/stop. Keep them in the terminal's foreground group and let pacman handle
  terminal signals.
- **Ownership of paths:** The package installs root-owned immutable binaries/helpers
  under `/usr`; runtime never writes there. Runtime config is read-only under
  `XDG_CONFIG_HOME`; cache/state/temp are user-owned with restrictive modes; no root
  writes to user state and no user writes to pacman DB except through elevated
  `pacman`. `pscku` must not read or write user secrets from the environment in child
  environments.

### Failure handling

| Failure class | Runtime behavior |
| --- | --- |
| Missing required capability (`pacman` missing, no usable elevator for mutation) | Fail before mutation with an actionable typed error; do not attempt shell fallback or auto-install. Missing optional tools degrade per feature (`git`/`makepkg` unavailable -> AUR feature error; no GUI -> TTY/silent per desktop contract). |
| Child spawn failure (ENOENT/EACCES/ENOEXEC, LookPath error) | Distinguish from child exit status; preserve the executable/path and OS error for diagnostics; no blind retry; elevation spawn failure does not silently try a different credential backend. |
| Child non-zero exit | Preserve raw exit code, stdout/stderr context, and operation; do not collapse all failures into one message. Remember pacman exit `1` is broad/ambiguous, `pacman -T` uses `127` for unsatisfied dependencies, `makepkg` uses codes such as `10` (root) and `12` (PKGBUILD parse error), and `pkexec` uses `126`/`127` for dismissal/authorization failures (see `x11-xfce.md`). |
| Child signal termination | Inspect `ExitError`/`ProcessState` and report signaled status distinctly from a numeric exit code; preserve stderr. Do not treat signal death as success even if cleanup output says otherwise. |
| Timeout/cancellation of read-only query, helper, network, or build | Cancel via context, send termination to the child/process group, wait with a grace period, then kill and reap; bound captured output; delete temporary workspace/partial files; return a typed timeout/cancel error. `os/exec` `CommandContext` defaults to `Process.Kill` and `WaitDelay` can bound pipe hangs, so use custom `Cancel`/`WaitDelay` intentionally where graceful termination matters ([os/exec](https://pkg.go.dev/os/exec)). |
| Cancellation or signal during a mutating transaction | Do not use default `CommandContext` kill behavior for `pacman`. For terminal-attached interactive children, let the terminal deliver the interrupt to the foreground group and/or forward a single signal; wait for `pacman` to finish its own signal handling and exit, then report its status. Never send `SIGKILL` to an active package transaction from pscku. For explicit `--yes`/non-interactive mutations, still avoid force-killing; document that interruption may leave a partial transaction. |
| User cancels elevation/password prompt | Stop immediately; no second prompt/backend after cancellation. `pkexec` 126/127 and zenity cancel/timeout map to typed errors; no secret is echoed or logged. |
| Pacman lock held / concurrent transaction | Report the lock/error output, advise checking for another package manager, exit nonzero; never delete `/var/lib/pacman/db.lck`, never retry with `-Sy`, and never bypass locking. |
| Partial or failed transaction / `-Syu` failure after refresh | Treat pacman/host state as authoritative; do not claim rollback or automatic recovery. Surface pacman's error and partial-upgrade warning; for a failed `-Syu` after refresh, the user must complete the full upgrade before unrelated operations (`pacman-backend.md`; ArchWiki system maintenance). Do not automatically retry mutations. |
| Advisory state or cache failure | A failed state write after a successful pacman transaction is reported as a warning/separate diagnostic (do not claim the package operation failed if pacman succeeded; do not claim state was recorded if it was not), and the next run reconciles from `pacman -Q`/queries. Corrupt state/cache is preserved/quarantined for diagnosis, never silently replaced with empty success; cache corruption causes download/re-verification, never installation from unverified bytes. |
| Network/TLS failure or malformed response | Fail closed with typed transport/validation error; enforce connect/TLS/response timeouts and body caps; retry only idempotent requests with bounded backoff/context cancellation; do not retry RPC application errors or mutations; never disable certificate verification; preserve raw errors safely. |
| Unexpected child/parser output | Fail closed with a diagnostic containing bounded raw output reference; do not guess or partially apply parsed state; keep versioned golden fixtures and narrow parsing (`pacman-backend.md`). |
| Desktop notification failure | Non-fatal: log/diagnostic only, continue and preserve the package/command exit status; no retries, no alternate notification binary unless explicitly selected. |
| Parent dies unexpectedly (crash/SIGKILL) | No daemon state to repair; atomic temp+rename prevents partial JSON cache/state; kernel closes fds and releases `flock`; elevated pacman may continue or be terminated by the terminal/user, so next run reconciles host state via pacman. Stale build temp dirs should be cleaned on next run by age/ownership checks without following symlinks. |

Retry policy summary: mutations and user cancellations are **never** retried
automatically; read-only network GETs may use bounded retries for transient transport
failures/429/5xx with `Retry-After`/backoff and context cancellation, but not for RPC
`type=error`, validation failures, or signature failures; desktop notifications are
best-effort and never retried in a loop.

### Startup and performance budget

All numbers below are **targets to validate after implementation**, not measured
`pscku` results. The local baseline in this document provides the subprocess-cost
context only (host had no `pscku` binary and no `perf`/`strace`/`hyperfine`).

| Path | Target (to validate) | Method / rationale |
| --- | --- | --- |
| `pscku --help`, `pscku --version` | p95 <= 25 ms wall, <= 16 MiB max RSS on reference host; 0 child processes, 0 network calls, no state writes | Avoid eager config/pacman/network initialization. Host `go version` (Go-built tool, not pscku) measured p50 8.42 ms / p95 17.09 ms in the rough harness; a simple static/pie CLI should fit the target with margin. |
| Read-only official command orchestration overhead | <= 10 ms p95 beyond the one child process; end-to-end `list` target p95 <= 100 ms on this reference host with typical local DB | Host `pacman -Q` baseline p95 was 65.27 ms and `pacman --version` ~33 ms; avoid extra capability/probe spawns and batch `pacman-conf` queries. Larger package sets/DBs scale with pacman, not pscku. |
| Subprocess count | Exactly 1 `pacman` child for a read-only operation; 1 `pacman-conf` call only if resolved config is genuinely required (batch fields); 1 preview and 1 elevated `pacman` for a mutation (elevator `exec`s pacman); 1 `git` + 1 `makepkg` for a build plus makepkg's inherent children; no shell wrapper processes and no per-package spawns | Assert with fake runner/harness; use wrapper-free `exec`. |
| Memory | Read-only commands <= 32 MiB p95 RSS; network/streaming/archive commands <= 64 MiB p95 RSS under documented limits, with bounded child-output buffers and streaming body/archive readers | Avoid unbounded `CombinedOutput`, loading large metadata/archives into memory, or accumulating all package output; use Go benchmarks with `-benchmem` and `pprof` once code exists. |
| Timeouts | Bounded connect/TLS/header/read-idle timeouts for network (configurable, documented); short bounded timeouts for notifications/password helpers; no arbitrary total timeout for interactive pacman transactions or user-reviewed builds | Interactive operations must not hang indefinitely but also must not be killed mid-transaction; use context deadlines for non-interactive calls and user cancellation for interactive ones. |
| Idle footprint | 0 processes, 0 sockets, 0 timers when not running; no startup update/network check | Consequence of one-shot, no-daemon architecture. |
| Startup work | No package DB reads, capability spawns, or cache writes for help/version; lazy initialization per command; single capability resolution per invocation | Keeps interactive commands responsive and makes startup deterministic/offline-safe. |

**Validation plan (required when implementation exists):**

1. Use `go test -bench` with `testing.B.Loop`/`-benchmem` for pure parsers, planners,
   argv/env builders, and archive/hash helpers; `go test` benchmark docs:
   <https://pkg.go.dev/testing#hdr-Benchmarks>. Use `go test -cpuprofile`/
   `-memprofile` plus `go tool pprof` (stdlib) for profiles; add no runtime profiling
   endpoint to production by default.
2. Build the real binary and run repeated executions of `pscku --version`, `--help`, and
   read-only commands with a fake `pacman`/`pacman-conf` (to isolate pscku overhead) and
   with the real read-only `pacman` commands (to measure end-to-end). Record p50/p95/max
   and RSS; compare to the baseline above. Run on a quiet reference host if possible.
3. When available, use `strace -c`/`perf stat` to confirm process/exec count and syscall
   overhead, and `pprof` for CPU/heap; the current host lacks `perf`, `strace`, and
   `hyperfine`, so the initial validation must use the portable harness and Go tooling
   and record that limitation.
4. Failure/leak tests with fake runners and short contexts: hang -> timeout -> kill/reap;
   huge output -> bounded/truncated; signal during query/build -> group cleanup; state
   lock concurrency; no leaked goroutines/fds/child processes; permission/read-only
   directories; cancel during password/notification helper.

### Packaging constraints

1. **Package identity and layout (Arch):**
   - Package name `pscku` (application, not a Go library; Arch Go guidelines use
     `go-modulename` only for strongly Go-ecosystem packages). Lowercase Arch package
     naming/charset rules apply.
   - Install main binary at `/usr/bin/pscku` with mode `0755`; optional askpass path at
     `/usr/lib/pscku/pscku-askpass` (Arch guidelines say avoid `/usr/libexec/` and use
     `/usr/lib/$pkgname/`). The askpass path must be root-owned and not writable by
     unprivileged users; never setuid/setgid and never user-writable. If using a symlink
     to the main binary, verify ownership and the argv[0] dispatch behavior during
     packaging tests; otherwise install a separate small binary built from the same
     module/source.
   - Optional man page under `/usr/share/man/`, docs under `/usr/share/doc/pscku/`,
     license under `/usr/share/licenses/pscku/` (per Arch package guidelines). Do not
     install into `/usr/local`, `/opt`, `/home`, or package `/etc`, `/var`, `/run`,
     `/tmp` content for this architecture.
   - **No systemd unit/timer/socket, no D-Bus service, no polkit policy of our own, no
     daemon user, no runtime directory socket.** This preserves compatibility with
     non-systemd Arch derivatives and keeps the runtime one-shot.
2. **PKGBUILD dependency shape (recommended dynamic PIE build):**
   - `depends=('glibc' 'pacman' 'ca-certificates')` is the recommended starting point;
     verify actual shared library needs with `ldd`/`find-libdeps` and package contents
     with `namcap` per Arch guidelines. Do not rely on transitive dependencies.
   - `makedepends=('go')` (plus the normal base-devel build environment, which provides
     the C linker needed by external-link PIE per Arch Go guidelines). Require a
     currently supported Go toolchain and satisfy `go.mod`'s minimum `go` line.
   - `optdepends` for feature tools, e.g. `'git: AUR source retrieval'`,
     `'base-devel: AUR builds with makepkg'`, `'sudo: elevation for package transactions'`,
     `'opendoas: alternative doas elevation'`, `'polkit: pkexec elevation backend'`,
     `'libnotify: desktop notifications'`, `'zenity: graphical password prompts'`.
     Verify package names/ownership on the target (`notify-send` is owned by `libnotify`
     on the verified host; `pkexec` by `polkit`). Do not place optional desktop/git/build
     tools in `depends`; Arch guidelines require `optdepends` for non-essential features.
   - If a static `CGO_ENABLED=0` build is shipped instead, re-run `ldd`/`namcap` and
     adjust `glibc` dependency only if the resulting binary truly has no glibc dynamic
     dependency; document the hardening/resolver tradeoff in package metadata/README.
3. **Build flags and reproducibility:**
   - Follow current Arch Go package guidelines for packaged builds:
     export `CGO_CPPFLAGS`/`CGO_CFLAGS`/`CGO_CXXFLAGS`/`CGO_LDFLAGS` from distro
     `CPPFLAGS`/`CFLAGS`/`CXXFLAGS`/`LDFLAGS`, and use `-buildmode=pie -trimpath`,
     `-mod=readonly`, `-modcacherw`, and external linking (`-linkmode=external`) where
     required for RELRO/hardening. Verify the flags actually reach the compiler/linker.
   - Set `GOTOOLCHAIN=local` so a package build never downloads a Go toolchain; with a
     stdlib-only module and no `require`, `GOPROXY=off` (or equivalent no-network build
     environment) should work. Keep `go.mod` unmodified during build (`-mod=readonly`).
   - Use `-buildvcs=false` or an explicit deterministic version ldflag for
     reproducible builds, and avoid baking absolute build paths (`-trimpath`); if
     debug packages are needed, follow the Arch Go guidelines' debug-package caveats.
   - Build in a clean chroot/devtools environment per normal Arch packaging practice,
     run hermetic `go test ./...` in `check()` only if tests require no root, network,
     real pacman, or GUI; default unit tests use fake runners/fixtures. Do not run
     privileged integration tests in packaging.
4. **Runtime data placement:** Config/cache/state belong to the invoking user under XDG
   directories (`XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_STATE_HOME` or defaults from
   the XDG Base Directory Specification, which requires absolute paths and defaults
   `$HOME/.config`, `$HOME/.cache`, `$HOME/.local/state`). Distro package owns only
   immutable `/usr` files; no `/var/lib/pscku` global state and no pacman DB ownership.
   Create user directories `0700` and files `0600`; refuse to trust group/world-writable
   config/trust material.
5. **Architectures/derivatives:** Build per target architecture/package; do not publish
   one binary as universal across different libc/architecture systems. Dynamic PIE is
   appropriate for Arch/glibc-based derivatives; static `CGO_ENABLED=0` helps crossing
   to minimal/other-libc environments but must be labeled as a distinct build variant.
   Do not assume systemd, polkit agents, X11/Wayland tools, or `pacman-conf` exist;
   feature-gate and degrade per existing research contracts.

## Risks, limitations, and deferred decisions

- **At the 2026-12-20 research baseline no `pscku` implementation existed in the repository.** v0.2.0 now contains the narrowed CLI/helper implementation noted in the status header, but the performance numbers above are host subprocess measurements, not a `pscku` benchmark; all pscku budgets are targets requiring measurement against the implementation. The host
  lacks `perf`, `strace`, and `hyperfine`; only a rough Python harness and local Go tools
  were available. Server load/CPU pinning/cold-vs-warm cache were not controlled.
- **Arch package hardening vs static portability is a real tradeoff.** Arch Go package
  guidelines prefer PIE/external linking with distro hardening flags, which brings glibc
  and a build-time C linker; `CGO_ENABLED=0` removes those dependencies but also removes
  those hardening flags and changes DNS/NSS behavior for unusual configurations. The
  packaging owner should make this choice explicitly and document it; do not mix the two
  silently.
- **`pacman`/`pacman-conf` startup is tens of milliseconds on this host.** The budget
  depends on avoiding redundant child spawns; batching `pacman-conf` fields and not
  probing versions/config eagerly is essential. Query latency also depends on host
  package DB size, disk, and pacman version; only orchestration overhead is under
  pscku's control.
- **Advisory locks are not a distributed transaction system.** `flock` works on local
  filesystems and has semantics mitigated/emulated differently on NFS/SMB; state is
  advisory, not a substitute for pacman's lock or filesystem transaction. Deleting or
  corrupting user state loses audit convenience, not package-install truth; reconcile
  with pacman queries.
- **Interactive cancellation cannot undo a package transaction.** `pscku` deliberately
  does not force-kill pacman; a user interrupt or terminal loss may leave partial
  changes that only pacman/user recovery can resolve. `-Syu` refresh/failure and partial
  upgrade hazards remain as described in `pacman-backend.md`.
- **Helper and desktop behavior is platform-dependent.** `sudo` may reset locale/TTY
  behavior; `pkexec` agent availability varies; minimal XFCE may lack polkit agent;
  `notify-send`/`zenity` may be absent or fail without a session bus/display. The runtime
  treats these as feature degradations per the desktop research, never as reasons to
  weaken validation or try another credential backend silently.
- **Future scope changes:** a background update checker, tray app, persistent metadata
  server, or plugin/extension mechanism would need its own lifecycle, IPC/auth, socket,
  and packaging design. Do not add a daemon incrementally under the one-shot CLI contract.
- **Version/flag evolution:** current host is pacman 7.1.0 / go1.27.5. `pacman-backend.md`
  already limits pscku to long-standing flags and treats text parsing as a versioned,
  fixture-tested interface; runtime should preserve that posture and keep capability
  probes shallow. The module `go 1.23` line should not be used to justify building
  security-sensitive release artifacts with an unsupported Go toolchain.

## Sources

All URLs accessed **2026-12-20**. Primary/upstream documentation and local host probes
are distinguished from community-maintained ArchWiki pages; local package versions and
permission/average measurements were verified on this host on the date above.

### Go language, toolchain, and standard library

1. Go toolchain selection, `go`/`toolchain` lines, `GOTOOLCHAIN`, toolchain downloads:
   <https://go.dev/doc/toolchain>.
2. Go release policy and release history (supported releases; Go 1.27.5 released
   2026-12-08): <https://go.dev/doc/devel/release#policy>.
3. `go` command environment variables including `CGO_ENABLED` (also confirmed locally
   with `go help environment`): <https://pkg.go.dev/cmd/go#hdr-Environment_variables>.
4. `os/exec`: no implicit shell; `CommandContext` default kill; custom `Cancel`;
   `WaitDelay`; `ErrDot` current-directory protection:
   <https://pkg.go.dev/os/exec>.
5. `os/signal.NotifyContext` for graceful signal-derived cancellation:
   <https://pkg.go.dev/os/signal#NotifyContext>.
6. `crypto/x509` system certificate pool, `SSL_CERT_FILE`/`SSL_CERT_DIR`, and fallback
   roots: <https://pkg.go.dev/crypto/x509#SystemCertPool>.
7. `net` name resolution: pure Go resolver vs cgo resolver conditions:
   <https://pkg.go.dev/net#hdr-Name_Resolution>.
8. `testing` benchmarks (`testing.B`, `b.Loop`, `-bench`, `-benchmem`, profiling
   workflow): <https://pkg.go.dev/testing#hdr-Benchmarks>.

### Arch packaging and platform references

9. Arch package guidelines (directory layout, `/usr/lib/$pkgname`, dependency
   verification with `ldd`/`find-libdeps`, `optdepends`, reproducible builds, no
   `/usr/local`, no `/usr/libexec`): <https://wiki.archlinux.org/title/Arch_package_guidelines>.
10. Go package guidelines (Arch Developer Manual/Wiki: `makedepends=('go')`, PIE,
    `-trimpath`, external link/hardening flags, `-mod=readonly`, output/install
    examples; last modified 2026-07-22): <https://wiki.archlinux.org/title/Go_package_guidelines>.
11. Arch `PKGBUILD(5)` manual:
    <https://man.archlinux.org/man/PKGBUILD.5.en>.
12. Arch `makepkg(8)` manual:
    <https://man.archlinux.org/man/makepkg.8.en>.
13. Arch `pacman(8)` and `pacman.conf(5)` manuals (transaction/lock/config behavior):
    <https://man.archlinux.org/man/pacman.8.en>,
    <https://man.archlinux.org/man/pacman.conf.5.en>.
14. Arch `sudo(8)` and `pkexec(1)` manuals (elevation/askpass/exit behavior):
    <https://man.archlinux.org/man/sudo.8.en>,
    <https://man.archlinux.org/man/pkexec.1.en>.
15. ArchWiki: System maintenance (partial upgrades unsupported):
    <https://wiki.archlinux.org/title/System_maintenance#Partial_upgrades_are_unsupported>.
16. ArchWiki: Arch-based distributions (derivative support/portability caveats):
    <https://wiki.archlinux.org/title/Arch-based_distributions>.
17. ArchWiki: Makepkg and clean-chroot/devtools build references:
    <https://wiki.archlinux.org/title/Makepkg>,
    <https://wiki.archlinux.org/title/DeveloperWiki:Building_in_a_clean_chroot>.

### Operational standards and system calls

18. XDG Base Directory Specification v0.8 (`XDG_CONFIG_HOME`, `XDG_CACHE_HOME`,
    `XDG_STATE_HOME`, defaults, absolute-path rule, `0700` directory creation):
    <https://specifications.freedesktop.org/basedir-spec/latest/>.
19. `flock(2)` Linux man page (advisory lock semantics; release on close; NFS/SMB
    caveats): <https://man7.org/linux/man-pages/man2/flock.2.html>.

### Repository design context (not external sources)

20. `docs/research/pacman-backend.md` (pacman CLI wrapper, elevation boundary, fake
    runners, exit code and partial-upgrade constraints).
21. `docs/research/aur-workflow.md` (Git/makepkg boundaries, review gate, non-root
    builds, testability).
22. `docs/research/external-sources.md` (signed manifest, network/SSRF/archive limits,
    cache/state integrity).
23. `docs/research/x11-xfce.md` and `docs/research/wayland.md` (desktop helper
    boundaries, fixed paths, secret confinement, fallback/error rules).
