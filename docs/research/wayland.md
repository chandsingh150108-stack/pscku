# Wayland desktop support research (second desktop milestone)

**Status:** Research and implementation guidance, dated 2026-12-20, historically retained below. **v0.2.0 implementation status:** no Wayland session detection, notification backend, password-prompt backend, askpass integration, or TTY password fallback is exposed by the v0.2 CLI; only fixed `/usr/bin/sudo`/helper elevation and TTY review/consent prompts exist, with no password handling. The recommended backends and deterministic test matrix below remain proposals/deferred; see [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).

Scope: session detection, notification and password-prompt backend selection,
differences from X11/XFCE, TTY fallback, secret-handling constraints, and a
deterministic test matrix. No real compositor, desktop session, D-Bus daemon, or
GUI helper is required by the test matrix.

## Summary of recommendations

- Detect the session from environment variables only. Do not query D-Bus,
  `loginctl`, or connect to a compositor during detection.
- Treat `WAYLAND_DISPLAY` as the strongest Wayland signal, but understand that
  `DISPLAY` can also be set under Wayland because of XWayland. Do not classify a
  process as native X11 just because `DISPLAY` is present.
- Use command-line helpers resolved against an explicit, sanitized `PATH`:
  - Notifications: `notify-send` -> `zenity --notification` ->
    `kdialog --passivepopup` -> silent no-op.
  - Password prompt: explicit override -> `zenity --password` ->
    `kdialog --password` -> explicitly configured askpass helper -> TTY
    (`/dev/tty`).
- `kdialog` may be absent on the target XFCE host. Its absence is a normal
  availability result and must not be treated as an error.
- XDG Desktop Portals are not a general password-prompt mechanism. The
  Notification portal is aimed at sandboxed applications and is not a drop-in
  replacement for a desktop notification daemon. Do not add portals to the
  default fallback chain.
- Never put a password in argv, environment variables, logs, notification text,
  temporary files, or error messages. Prompt as the invoking user, before
  privilege escalation. Use pipes/stdout only.
- Fall back to the controlling terminal (`/dev/tty`) when no graphical prompt
  is usable. If there is no controlling terminal and the invocation is
  non-interactive, fail clearly instead of hanging.

## 1. Session detection

### 1.1 Inputs and their meaning

| Variable / input | Meaning | Important caveats |
| --- | --- | --- |
| `WAYLAND_DISPLAY` | Name or path of the Wayland compositor socket, set by the compositor/session. A relative value is resolved under `XDG_RUNTIME_DIR`; an absolute path is used as-is (supported since Wayland 1.15). If unset, libwayland clients default to `wayland-0` [1][4]. | Non-empty presence indicates a Wayland display endpoint hint. It can be stale when inherited through tmux/screen, sudo, ssh, or a service. It may coexist with `DISPLAY` under XWayland. |
| `WAYLAND_SOCKET` | File descriptor number for an already-open Wayland socket, used instead of a named socket by libwayland [1]. | This is an inherited-fd transport, not a path. Detection and spawned helpers cannot assume that arbitrary children inherit or may keep that fd. Treat named `WAYLAND_DISPLAY` as the normal case and document this as a separate edge case if ever supported. |
| `XDG_SESSION_TYPE` | Login session type initialized by `pam_systemd`/logind. Documented values include `unspecified`, `tty`, `x11`, `wayland`, `mir`, and `web` (older documentation lists a smaller set) [2]. | Describes the login session, not necessarily the process's current display connection. Can be stale or absent in nested compositors, services, containers, cron jobs, or stripped environments. |
| `DISPLAY` | X11 display specification (`hostname:display.screen`) [3]. | Presence does not prove a native X11 session: XWayland provides an X server under Wayland, and X11 apps use `DISPLAY` through it [4][5]. It can also be an SSH-forwarded display. |
| `XDG_RUNTIME_DIR` | User-private runtime directory created/owned by the login manager; Wayland relative sockets live here (for example `$XDG_RUNTIME_DIR/wayland-0`) [1][2]. | Not set in all contexts (for example when the process user is not the original session user) [2]. Do not require it for syntactic detection. |
| `XDG_CURRENT_DESKTOP`, `XDG_SESSION_DESKTOP` | Desktop identity hints (for example `XFCE`, `KDE`, `GNOME`); `XDG_CURRENT_DESKTOP` is a colon-separated list of identifiers [3]. | They identify a desktop, not a display protocol. `XDG_CURRENT_DESKTOP=XFCE` does not tell you whether the session is X11 or Wayland, and should not drive backend selection. |

### 1.2 Detection precedence

An explicit user override (CLI/config, interface to be defined by the CLI
contract) should take precedence over environment inference. An invalid
explicit override is a configuration error and should be reported, not silently
replaced by auto-detection.

Otherwise, inspect the process environment in this order (values and XWayland
coexistence per [1]-[5]):

| Priority | Condition | Detected session | Display endpoint notes |
| --- | --- | --- | --- |
| 0 | Valid explicit override | Overridden value | Validate and fail clearly if unusable. |
| 1 | `WAYLAND_DISPLAY` is set and non-empty | `wayland` | `x11_compat = DISPLAY` is non-empty. Prefer Wayland-native tools; X11 helpers may still work through XWayland. This also handles a nested Wayland compositor inside an X11/TTY login. |
| 2 | `XDG_SESSION_TYPE == "wayland"` (and priority 1 did not apply) | `wayland` (degraded: `WAYLAND_DISPLAY` unset) | Record `x11_compat = DISPLAY` non-empty. A Wayland helper may still connect to the default `wayland-0`; if it fails, try an available X11 path when `DISPLAY` exists, otherwise fall through to TTY. |
| 3 | `DISPLAY` is set and non-empty | `x11` | May be native X11, XWayland with stripped Wayland variables, or forwarded X11. Preserve `DISPLAY`. |
| 4 | `XDG_SESSION_TYPE == "x11"` (and no display variable was set) | `x11` (degraded: display endpoint missing) | This is only a session hint; GUI helpers are expected to fail to open a display, so runtime failure should fall through to the next backend/TTY. |
| 5 | Everything else (`tty`, `unspecified`, `mir`, `web`, unknown, or empty) | `tty` | No recognized graphical endpoint. Use TTY fallback. If `DISPLAY` was set, priority 3 already classified the process as X11-compatible. |

Rules and rationale:

- Compare `XDG_SESSION_TYPE` values as the documented lowercase tokens; unknown
  or empty values are not Wayland/X11. Treat nonzero-length checks for
  `WAYLAND_DISPLAY` and `DISPLAY`, not merely "variable exists".
- Preserve inherited environment variables when spawning GUI helpers. Do not
  unset `DISPLAY` to "force Wayland" or unset `WAYLAND_DISPLAY` to "force X11";
  toolkits and XWayland fallback depend on those variables.
- Detection is intentionally syntactic. It does not check whether
  `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY` exists, connect to the compositor, or
  inspect D-Bus. Those checks are non-deterministic, unnecessary for selection,
  and would make the fakebin/env test matrix impossible. A stale variable is
  handled by backend failure and fallback at prompt time.
- Refer to the compositor socket only for diagnostics. If an implementation
  later checks it, remember relative names resolve under `XDG_RUNTIME_DIR`,
  absolute names are valid, and the runtime directory is user-private session
  state that pscku must not modify.
- A process started by a systemd user service or cron may have none of these
  variables even in a graphical login. That correctly yields `tty`; there is no
  attempt to "find the user's compositor" behind the caller's back.

## 2. Backend priority and availability detection

### 2.1 Availability detection contract

Availability means "an executable helper exists and is safe to try", not "the
helper will succeed":

1. Resolve each candidate with `exec.LookPath` (or equivalent) against the
   process `PATH`. Do not invoke a shell (`sh -c`, `command -v`) to test or run
   helpers. Pass arguments as an argv vector, never through shell
   interpolation.
2. Use only absolute entries in `PATH`; ignore empty entries and relative
   entries such as `.` or `bin`. Require a regular executable file for an
   explicitly configured path. This prevents current-directory or relative-PATH
   confusion and keeps tests deterministic with `PATH=<absolute fakebin dir>`.
3. Presence of a file named like a helper in the path is all selection needs.
   Do not run `--version`, D-Bus introspection, or a test dialog during
   selection: that could open a window, hang, or require a daemon. Runtime
   failures are handled by the fallback policy below.
4. A candidate is "absent" when lookup fails or the path is rejected. Absence is
   normal, not an error. In particular, `kdialog` is expected to be absent on
   the target XFCE host.
5. Never elevate privileges around helper lookup or execution. Resolve and run
   GUI helpers as the invoking user. If a future pscku mode is already running
   as root or with elevated privileges, it must not search user-controlled
   `PATH` for GUI helpers; use a preconfigured absolute root-owned path or the
   TTY/no-prompt path.

### 2.2 Notification backends

Notifications are best-effort and must never block or fail the main package
operation. A notification failure is non-fatal.

| Priority | Backend | Selection condition | Invocation shape | Runtime / protocol notes |
| --- | --- | --- | --- | --- |
| 0 | Explicit override (future CLI/config) | Configured and valid | Defined by CLI/config | Invalid configuration is reported; it does not silently select a different notification backend. |
| 1 | `notify-send` | Executable found in sanitized `PATH` | `notify-send [--app-name=...] [--urgency=...] <summary> [body]` | Standard CLI for sending to the desktop notification daemon over the freedesktop.org notification protocol [6][7]. Protocol-neutral with respect to X11 vs Wayland; the daemon must be running and reachable on the session D-Bus. |
| 2 | `zenity --notification` | `notify-send` unavailable or failed, and `zenity` found | `zenity --notification --text=<text>` (optional fixed icon) | GTK dialog helper; on a Wayland session GTK defaults to its Wayland backend unless the environment forces X11 [4]. `zenity` uses stdout/return codes for its script interface; notification mode stays display-only [8]. |
| 3 | `kdialog --passivepopup` | Earlier backends unavailable or failed, and `kdialog` found | `kdialog --passivepopup <text> <timeout-seconds>` [9] | KDE helper; may be absent on the target XFCE host. Qt 6 defaults to Wayland in Wayland sessions; Qt 5 needs its Wayland platform package/configuration and may fall back to X11/XWayland [4]. |
| 4 | Silent no-op | No helper chosen or all attempts failed | No process spawned | Record only a non-secret diagnostic if needed; do not make notification failure fatal. |
| Not selected by default | XDG Desktop Portal Notification (`org.freedesktop.portal.Notification`) | Only as a deliberate future sandboxed-app integration | D-Bus API | Documented as an interface for sandboxed applications to send/withdraw notifications; applications cannot learn whether the notification was presented, and it has no user interaction [13]. It is not a drop-in replacement for the desktop notification daemon path used by `notify-send`. |

Do not put secrets in notification text. Notification content may appear on a
lock screen or in notification history; package/operation status should be
non-secret text.

### 2.3 Password prompt backends

Prompting requires an interactive context. A non-interactive invocation, an
explicitly requested non-GUI mode, or a session detected as `tty` with no
controlling terminal must not silently pop a dialog.

| Priority | Backend | Selection condition | Invocation shape | Runtime notes |
| --- | --- | --- | --- | --- |
| 0 | Explicit override / configured helper path | Configured and valid, executable regular file | Path + pscku-defined prompt argument, or pscku's configured helper interface | Wins over auto-detection. Validate executable and fail clearly if missing or invalid. Do not accept a relative path or rely on shell parsing. |
| 1 | `zenity --password` | Graphical session hint (`wayland` or `x11`), not non-interactive/non-GUI, not overridden, `zenity` found | `zenity --title=<fixed title> --password` (optional `--username` only if intentionally needed) [8] | The password is returned on standard output [8]; capture it from a private pipe. GTK defaults to Wayland under Wayland unless forced to X11; works under X11/XWayland when `DISPLAY` is valid [4]. |
| 2 | `kdialog --password` | Earlier password backend not selected/available/failed, `kdialog` found | `kdialog --title "<fixed title>" --password "<fixed prompt>"` [9] | Password is returned on standard output [9]. Expected absent on target XFCE host; skip normally. Qt toolkit/platform availability can still cause runtime failure, in which case continue fallback [4]. |
| 3 | Configured askpass helper | Explicitly configured askpass executable (for example a configured path to `x11-ssh-askpass`), or in a sudo-delegated mode a valid `SUDO_ASKPASS`/`sudo.conf` helper [10] | Helper + prompt argument; read secret from stdout | Helpers such as `x11-ssh-askpass` take a prompt label argument, print the accepted passphrase to stdout, and exit nonzero on cancel [11]. It is X11-based and requires XWayland under Wayland, so binary presence alone does not guarantee availability [4][11]. Do not auto-hijack `SSH_ASKPASS`; it is OpenSSH's convention. |
| 4 | TTY fallback | No graphical backend selected/succeeded, or TTY/non-GUI mode was chosen | Read from `/dev/tty` with echo disabled | See section 4. If no controlling terminal can be opened, fail clearly. |

Portal and systemd-ask-password notes:

- **XDG Desktop Portals:** the documented portal API index includes services
  such as Secret and an experimental Credential interface, but no general
  "prompt the user for a password and return it" CLI-style portal interface
  [13]. Do not depend on a portal for password entry. Portals are designed for
  sandboxed applications and their interfaces are specific capabilities, not a
  generic password field.
- **`SUDO_ASKPASS` / `sudo -A`:** with `sudo -A`, sudo runs a helper that reads
  the password and writes it to standard output. If `SUDO_ASKPASS` is set it
  names the helper path; otherwise sudo may use `Path askpass` from
  `sudo.conf`; if no helper is available sudo exits with an error [10]. In a
  sudo-delegated mode pscku should respect that configured helper rather than
  prompt a second time. In the recommended pscku-owned-prompt mode, pscku can
  obtain the secret with the GUI/TTY chain and deliver it to `sudo -S` over
  stdin (sudo writes its prompt to stderr and reads the password from stdin
  [10]) so the secret is never placed in argv, environment, or a helper script.
- **`systemd-ask-password`:** coordinates with TTY or system-wide/per-user
  ask-password agents, can use an icon, and otherwise reads on a TTY and prints
  to stdout [12]. It introduces agent/D-Bus/keyring considerations and is not
  required for pscku's normal desktop prompt. Treat it as out of the default
  chain unless a concrete requirement justifies an explicitly configured
  backend.

### 2.4 Failure, cancellation, and fallback policy

- **Notifications:** absence, spawn failure, or nonzero exit of one backend
  should move to the next available notification backend. If all fail, silently
  degrade; the main operation continues.
- **Password prompts:**
  - Skip candidates that are not found in the sanitized `PATH`.
  - If a selected helper fails before presenting a usable prompt (for example,
    cannot open display, missing toolkit plugin, or launch error), treat it as
    backend failure and try the next available backend (including the X11
    compatibility path when Wayland is degraded and `DISPLAY` is set).
  - If the user cancels the prompt, stop and return a cancelled/authentication
    failure. Do not pop a second dialog from another backend. Zenity and
    kdialog document `1` for Cancel in their dialog exit conventions; helpers
    also have other nonzero/negative failure statuses [8][9]. The implementation
    must classify documented cancel statuses separately from launch/failure
    statuses and must not loop indefinitely retrying prompts.
  - Bound helper output size and runtime; close inherited/sensitive descriptors
    not needed by the helper; send helper stdin from `/dev/null` unless the
    helper contract requires otherwise.
  - When the chain reaches TTY, use `/dev/tty` only. Do not read a password from
    redirected stdin or environment variables.

Fallback path summary:

```text
session detection (env only)
├─ graphical hint (wayland or x11)
│  password:
│    explicit override -> zenity --password -> kdialog --password
│    -> configured askpass helper -> TTY
│    (absent: skip; launch/display failure: next; user cancel: stop/abort)
│  notification:
│    explicit override -> notify-send -> zenity --notification
│    -> kdialog --passivepopup -> silent no-op
└─ tty / no usable GUI / all GUI backends failed
   password: /dev/tty controlling terminal
             if unavailable: clear non-interactive error, no hang
   notification: silent no-op (diagnostic on stderr only if appropriate)
```

## 3. Differences from X11/XFCE

| Concern | X11/XFCE baseline | Wayland considerations |
| --- | --- | --- |
| Display endpoint | `DISPLAY` identifies the X server; `DISPLAY` is the primary session hint [3]. | `WAYLAND_DISPLAY` names the compositor socket, resolved under `XDG_RUNTIME_DIR` when relative or used as an absolute path; libwayland defaults to `wayland-0` when unset [1][4]. `DISPLAY` may also exist through XWayland [5]. |
| XWayland coexistence | Not present as a Wayland-to-X bridge. | XWayland is an X server running as a Wayland client for X11 apps [4][5]. Both `WAYLAND_DISPLAY` and `DISPLAY` can be set. Preserve both; prefer Wayland-native helpers but allow X11 helpers through XWayland. |
| Toolkit backend selection | GTK/Qt use their X11 backends. | GTK 3/4 default to Wayland when available and can be forced with `GDK_BACKEND=x11`; Qt 6 defaults to Wayland in Wayland sessions, while Qt 5 requires its Wayland platform support and can be forced to `xcb` [4]. An inherited environment may force a toolkit to X11/XWayland, so do not assume a helper is Wayland-native solely from its package/name. |
| Notifications | Freedesktop notification daemon over D-Bus via `notify-send` or toolkit fallback [6][7]. | Same D-Bus notification model; display protocol does not change the notification API [6]. Availability of the notification daemon and the helper binary is independent of X11 vs Wayland. |
| Password dialogs | `zenity`/`kdialog` work through X11 [8][9]; askpass binaries such as `x11-ssh-askpass` are X11-native [11]. | `zenity` and `kdialog` depend on their toolkit Wayland/XWayland support [4][8][9]. `x11-ssh-askpass` and other X11-only askpass helpers require XWayland; without XWayland or a working `DISPLAY` they fail even if present [4][11]. |
| XFCE host specifics | Target XFCE host may provide `zenity` and/or `notify-send`, and should not be assumed to provide `kdialog`. | Keep the same availability-driven priority on Wayland. `XDG_CURRENT_DESKTOP=XFCE` is not a protocol detector; skip absent `kdialog` normally. A minimal Wayland compositor may omit both `zenity` and `notify-send`, leading to askpass/TTY prompt and silent notifications. |
| Session environment propagation | X session startup scripts (`~/.xprofile`, `~/.xinitrc`, etc.) configure the graphical environment [3]. | Wayland sessions commonly use systemd user environment files (for example `~/.config/environment.d/*.conf`) and display managers may not source X11 startup scripts [3]. Processes launched from services may lack `WAYLAND_DISPLAY`/`DISPLAY`; detection then yields TTY or degraded behavior rather than guessing. |
| Input/security model | X11 server model has weaker client isolation; note XWayland itself is an X server without Wayland's security features [5]. | A Wayland compositor mediates input and window access [4]; prefer native Wayland helpers to stay within that model. Wayland isolation does not protect against a compromised helper binary, same-user process inspecting `/proc`, leaked secrets in argv/env/logs, or a malicious session bus/daemon. |

## 4. TTY fallback

TTY is the final interactive backend, and is selected when:

- detected session is `tty`, or
- no graphical password helper is available or usable, including stale Wayland
  or X display variables, or
- the invocation explicitly requires non-GUI/terminal interaction.

Required behavior:

1. Open `/dev/tty` for reading and writing. Do **not** read from stdin, which may
   be a pipe, file, or script input, and do not print prompts to stdout where
   they could contaminate machine-readable output.
2. Prompt on the controlling terminal with echo disabled (termios directly or a
   terminal-safe helper). Restore terminal mode on success, error, interrupt,
   and signals; emit a newline after input; accept only a single bounded line.
3. Never echo, log, include in errors, or store the entered secret. Clear any
   temporary byte buffers where practical; avoid constructing debug strings
   containing the secret.
4. Handle EOF, interrupt, and terminal read failure as cancellation/failure.
5. If there is no controlling terminal (for example a non-interactive service or
   CI job), do not hang and do not fall back to reading stdin/environment.
   Return a clear actionable error (or allow a non-interactive authentication
   path such as already-valid sudo credentials/policy).
6. TTY fallback for notifications does not exist: notifications stay silent
   when no GUI notification backend works. Only non-secret diagnostics may go
   to stderr.

## 5. Environment and security constraints

These constraints are mandatory for both X11 and Wayland, with Wayland-specific
notes where relevant.

- **Secret confinement:** A password must exist only in process memory and a
  private pipe/stdout stream from the prompt helper to the authenticating
  process. Never place it in:
  - command-line arguments (visible in process listings and logs),
  - environment variables (inherited by children and readable in
    `/proc/<pid>/environ` [3]),
  - shell command strings, `eval`, or environment assignments,
  - pscku logs, debug dumps, error messages, telemetry, notifications, or
    filenames,
  - persistent files or world-readable temporary files.
- **Sudo handoff:** Prefer prompting as the invoking user before escalation,
  then writing the secret to `sudo` over a stdin pipe with `sudo -S` rather than
  putting it in argv/env. If delegating to `sudo -A`, let sudo invoke the
  configured askpass helper (`SUDO_ASKPASS` or `sudo.conf`); do not copy or log
  the helper's stdout. Never create a temporary helper script containing a
  secret; never make a helper world-writable.
- **No shell or PATH hijacking:** Execute helpers with an explicit argv vector.
  Resolve with `exec.LookPath` over absolute `PATH` entries and reject relative
  or empty entries. Do not execute GUI or askpass helpers from a user-writable
  path while privileged. Do not use `.` or current directory lookup.
- **Child environment:** Inherit only the session environment needed for display
  and toolkit operation (`WAYLAND_DISPLAY`, `DISPLAY`, `XDG_RUNTIME_DIR`,
  `XDG_SESSION_TYPE`, desktop/session identifiers, `XAUTHORITY`, D-Bus/session
  address if present, locale, and any user-selected toolkit platform variable).
  Because pscku must never put secrets in its environment, children cannot
  receive them via inherited environment; still avoid attaching unrelated
  pscku configuration or secret material to helper environments and close
  unnecessary file descriptors.
- **Environment variables are untrusted hints:** They may be stale, inherited
  from another session, or attacker-influenced by a caller. Use them for
  selection only; validate explicit configured executable paths; never
  construct shell commands from variable values. Do not modify `XDG_RUNTIME_DIR`
  or the runtime socket; only read session hints.
- **Wayland vs XWayland isolation:** On Wayland, prefer Wayland-native helpers
  so the compositor mediates their windows/input. Under X11 or XWayland, the X
  server's weaker security model applies (the ArchWiki explicitly notes that
  XWayland is an X server and does not have Wayland's security features [5]).
  `x11-ssh-askpass` runs as an X client [11] and therefore has X11/XWayland
  trust characteristics; an X11/XWayland prompt is still user-visible, but do
  not describe it as having Wayland isolation. Wayland does not protect against
  a malicious helper binary, a compromised user session/bus, or a same-user
  process reading leaked argv/env/log/files [3][5].
- **Notification secrecy:** Notification text can be persisted or shown on a
  lock screen; treat it as public to the local session. Never include secrets,
  full command output containing credentials, or URL credentials. Keep summary
  and body strings controlled by pscku rather than interpolating untrusted
  shell syntax.
- **TOTP/ANS prompt and helper output:** Treat every byte from a helper's stdout
  as a secret. Trim only the single trailing newline; do not include the raw
  buffer in error formatting. Limit bytes read and timeouts to avoid a hung or
  malicious helper holding the operation indefinitely. Send `/dev/null` to
  helper stdin so it cannot consume pscku's input streams.
- **Privilege boundary:** Prompt and helper execution happen at the invoking
  user's privilege. Any root-only filesystem/package operations happen after
  authentication through the normal privileged channel; do not pass the
  password through a root helper's argv/env/log or let root search user PATH.
- **Core dump / debug hygiene:** Do not enable verbose debug logging of helper
  commands that could capture stdin/stdout secrets; keep environment dumps out
  of error paths and logs. Avoid writing prompt secrets to disk or swap where
  operations can keep them in pipes/memory.

## 6. Deterministic test matrix (fakebin + environment only)

All rows below run with no real compositor, X server, D-Bus, notification
daemon, portal, or GUI helper. Tests must pass if run on a headless host with
no graphical session.

### 6.1 Harness contract

- Start every case from an explicit minimal environment (for example
  `env -i`/Go `Cmd.Env` with an allowlist), not the developer's host
  environment. Explicitly unset `WAYLAND_DISPLAY`, `WAYLAND_SOCKET`, `DISPLAY`,
  `XDG_SESSION_TYPE`, `XDG_RUNTIME_DIR`, `XDG_CURRENT_DESKTOP`, `XDG_SESSION_DESKTOP`,
  `SUDO_ASKPASS`, `SSH_ASKPASS`, and any session D-Bus variables unless the row
  sets them. Set `LC_ALL=C`, `HOME=<temp>`, and a temp log path.
- `PATH` contains **only** one test-owned absolute directory `fakebin/`.
  Populate it only with fake helper executables for that row. Use
  `/bin/sh` shebang scripts with shell built-ins only (for example `printf`,
  `read`, built-in `exit`), no reliance on host utilities. Omit a binary to
  simulate "not installed". Mark test fixtures executable; a case with a
  non-executable file checks that availability lookup rejects it.
- Each fake helper appends its `argv[0]` and arguments to a log file, and can
  append its environment keys/values when checking for secret leakage. Make
  behavior deterministic with environment variables such as
  `FAKE_EXIT=<code>` and `FAKE_OUT=<fixture>`, or encode the behavior in the
  fixture script; never use sleeps, real timeouts, network, or randomness.
  `zenity`/`kdialog` emit a fixed nonce secret fixture on stdout for success;
  `notify-send` exits 0; failure and cancel cases use documented nonzero codes
  (for example 1 for cancel, another code such as 2/5 for failure/timeout as
  selected by the test contract).
- Assert call order and exact absence of other helper invocations from the log.
  Assert that the fixture secret does not appear in argv logs, environment
  logs, captured pscku stderr/log output, or any temp file created by pscku; it
  must only be observed by the test's authenticating sink/pipe.
- For session-detection-only rows, an empty `fakebin/` is fine; detection must
  not spawn anything.

### 6.2 Session detection rows

| ID | Environment (others explicitly unset) | Expected session | Expected details / assertion |
| --- | --- | --- | --- |
| D1 | `WAYLAND_DISPLAY=wayland-0`, `XDG_SESSION_TYPE=wayland`, `XDG_RUNTIME_DIR=/run/user/1000` | `wayland` | `x11_compat=false`; no process spawned. |
| D2 | `WAYLAND_DISPLAY=wayland-0`, `DISPLAY=:0`, `XDG_SESSION_TYPE=wayland` | `wayland` | `x11_compat=true`; both variables preserved for children. |
| D3 | `DISPLAY=:0`, `XDG_SESSION_TYPE=x11`, no Wayland variables | `x11` | Not `wayland`; no process spawned. |
| D4 | `DISPLAY=:0` only (simulating stripped/XWayland environment, no `XDG_SESSION_TYPE`) | `x11` | `x11_compat`/compat path allowed; classification is X11-compatible, not native-Wayland. |
| D5 | `XDG_SESSION_TYPE=wayland`, `DISPLAY=:0`, no `WAYLAND_DISPLAY` | `wayland` | Degraded Wayland (`WAYLAND_DISPLAY` unset), `x11_compat=true`; helper failure can use X11 fallback. |
| D6 | `XDG_SESSION_TYPE=wayland` only, no `WAYLAND_DISPLAY`, no `DISPLAY` | `wayland` | Degraded Wayland, `x11_compat=false`; helper failure ends in TTY/selection error. |
| D7 | `XDG_SESSION_TYPE=tty`, no display variables | `tty` | Password backend selection is TTY; notification backend silent. |
| D8 | All graphical/session variables unset | `tty` | Default is TTY; no process spawned. |
| D9 | `XDG_SESSION_TYPE=tty`, `DISPLAY=:0` | `x11` | Priority 3 display hint wins; if helper cannot display, fallback reaches TTY. |
| D10 | `XDG_SESSION_TYPE=x11`, no `DISPLAY` | `x11` | Degraded (missing display endpoint); GUI helper failure must end in TTY fallback. |
| D11 | `XDG_SESSION_TYPE=mir` (or `web`), no display variables | `tty` | Unsupported non-X11/Wayland hint treated as no usable GUI. |
| D12 | `WAYLAND_DISPLAY=/tmp/wl-absolute-test`, no `XDG_SESSION_TYPE` | `wayland` | Absolute path string is accepted syntactically; no socket/file is created or required. |
| D13 | `WAYLAND_DISPLAY=wayland-0`, `XDG_SESSION_TYPE=x11` | `wayland` | Priority 1 wins over stale login-session type (nested/forwarded Wayland hint). |
| D14 | `XDG_CURRENT_DESKTOP=XFCE`, `XDG_SESSION_TYPE=wayland`, `WAYLAND_DISPLAY=wayland-0` | `wayland` | Desktop identity does not override protocol; `XFCE` alone is not treated as X11. |

### 6.3 Notification backend rows

| ID | `fakebin/` contents (behavior) | Environment | Expected backend/behavior |
| --- | --- | --- | --- |
| N1 | `notify-send` (exit 0), `zenity`, `kdialog` | Wayland or X11 graphical env | Only `notify-send` invoked once; no fallback helpers invoked; operation succeeds. |
| N2 | `zenity` (exit 0), `kdialog` | Graphical env | `zenity --notification` invoked (no `--password`); `kdialog` not invoked. |
| N3 | `kdialog` (exit 0) | Graphical env | `kdialog --passivepopup` invoked once (synthetic KDE host). |
| N4 | `zenity` (exit 0), no `kdialog`, no `notify-send` (target-XFCE-like) | X11/XFCE env (e.g. `DISPLAY=:0`, `XDG_CURRENT_DESKTOP=XFCE`) | `zenity --notification` invoked; absence of `kdialog` is normal, no error. |
| N5 | Empty `fakebin/` | Any env | No process spawned; notification result is non-fatal/silent; main operation still succeeds. |
| N6 | `notify-send` (exit 2), `zenity` (exit 0), `kdialog` | Graphical env | `notify-send` attempted, then `zenity --notification` attempted; result succeeds after fallback; `kdialog` not invoked. |
| N7 | `notify-send` (exit 2), `zenity` (exit 2), `kdialog` (exit 2) | Graphical env | Each present helper attempted in order once; no hang; notification is silent/non-fatal. |
| N8 | `notify-send` non-executable file; `zenity` (exit 0) | Graphical env | Non-executable `notify-send` is rejected by lookup; `zenity` chosen. |
| N9 | `notify-send` script that logs args/env | Graphical env, notification text fixture | Args/env contain no password-secret fixture; no shell metacharacter injection (assert literal argument received). |

### 6.4 Password prompt and fallback rows

| ID | `fakebin/` contents (behavior) | Environment / mode | Expected behavior and assertions |
| --- | --- | --- | --- |
| P1 | `zenity` (prints fixture secret on stdout, exits 0), `kdialog`, `notify-send` | Wayland native (`WAYLAND_DISPLAY=wayland-0`, `XDG_SESSION_TYPE=wayland`, no `DISPLAY`) | `zenity --password` selected; fixture returned intact; `kdialog` not invoked; argv/env/logs contain no fixture; `WAYLAND_DISPLAY` preserved for child. |
| P2 | `zenity` (exit 1 cancel), `kdialog` (would succeed) | Wayland native | User cancel is detected; no second dialog/backend invocation; authentication returns cancelled/failure. |
| P3 | `zenity` (exit 2 failure), `kdialog` (prints fixture, exits 0) | Wayland native | `zenity` attempted once, launch/display failure triggers fallback to `kdialog --password`; fixture captured from stdout only. |
| P4 | `zenity` absent, `kdialog` (prints fixture, exits 0) | Wayland native | `kdialog --password` selected; no `zenity` attempt. |
| P5 | `zenity` (prints fixture, exits 0), no `kdialog`, `notify-send` absent | X11/XFCE env (`DISPLAY=:0`, `XDG_SESSION_TYPE=x11`, `XDG_CURRENT_DESKTOP=XFCE`) | `zenity --password` selected; absence of `kdialog` never probed as an error. |
| P6 | Empty `fakebin/` | Graphical env, no configured askpass | TTY backend selected (no external helper spawned); in a no-controlling-terminal test process, prompt API returns a clear non-interactive error rather than reading stdin or hanging. |
| P7 | Configured askpass helper file in fakebin (absolute path configured; prints fixture, exits 0); `zenity`/`kdialog` absent | Graphical env, explicit configured helper | Helper invoked with prompt argument (not secret); fixture read from stdout; argv/env/log assertions pass. |
| P8 | `SUDO_ASKPASS` points to fake askpass helper; fake `sudo` records argv/env and reads stdin | Graphical env, sudo-delegated mode using `sudo -A` | `SUDO_ASKPASS` path respected; helper invoked by sudo path; pscku does not prompt a second time or log fixture. |
| P9 | Same as P1 with fake `sudo` recording argv/env and reading stdin | pscku-owned prompt, Wayland native | Fixture supplied to sudo over stdin only; absent from sudo argv/env/logs; `sudo -S` invocation shape verified. |
| P10 | `zenity` (exit 2 failure), no `kdialog`, no configured askpass | Wayland native (`WAYLAND_DISPLAY=wayland-0`) | `zenity` attempted once, then TTY backend selected (or non-interactive error if no tty); no repeated prompting loop. |
| P11 | `zenity` (exit 2 failure), `kdialog` (prints fixture, exits 0) | Degraded Wayland (`XDG_SESSION_TYPE=wayland`, no `WAYLAND_DISPLAY`, `DISPLAY=:0`) | Wayland helper failure falls back; X11 compatibility via `DISPLAY` permits `kdialog` success; both environment variables preserved. |
| P12 | `zenity` absent, `kdialog` absent, helper present but not executable | Graphical env | Non-executable helper ignored; backend falls to TTY/non-interactive error, no exec attempt logged. |
| P13 | Fake helper scripts that dump full environment and arguments | Graphical env | Secret fixture appears only on captured helper stdout; no child env contains fixture; pscku logs/stderr contain no fixture. |
| P14 | `PATH` contains an absolute `fakebin/` plus a relative directory containing a shadowing helper; only absolute `fakebin/` is intended | Graphical env | Relative `PATH` entry ignored; only sanitized absolute helper is selected. |
| P15 | No password helper; `zenity` present but env `XDG_SESSION_TYPE=tty`, no display vars | TTY env | TTY selected; no helper spawn even though `zenity` is on PATH (non-GUI session/session hint respected). |

### 6.5 Test determinism checklist

- No real `/usr/bin` lookup: `PATH` is replaced with a single temp fakebin
  directory; host may have none of `notify-send`, `zenity`, `kdialog`, or
  `x11-ssh-askpass` installed.
- No GUI tool is executed; all helpers are test-owned scripts with fixed
  outputs and exit codes.
- No D-Bus, portal, socket, display server, or filesystem socket existence check
  is required for selection. Tests run identically with no `XDG_RUNTIME_DIR`,
  no `DISPLAY`, and no Wayland session.
- Cancel, backend failure, and timeout are represented by deterministic exit
  codes, not real timeouts or sleeps.
- Secret-leak assertions log argv, env, stderr/log output, and any pscku-created
  temp paths, proving the fixture is absent everywhere except the intended
  stdout/stdin pipe.

## 7. Open implementation items and limitations

- This research was verified against official manuals/specifications and
  ArchWiki documentation on 2026-12-20; it was not executed against a live
  Wayland compositor or real GUI helpers. Exact exit-code behavior of
  `zenity --password` and `kdialog --password` on every toolkit version should
  be confirmed during implementation, while preserving the cancel-vs-failure
  contract in section 2.4.
- The CLI/config surface for an explicit backend override, non-GUI mode, and
  configured askpass helper is intentionally unspecified here; it belongs to
  the CLI contract. Do not invent environment-variable overrides in code without
  documenting them there.
- Portal behavior may evolve (including experimental portal interfaces). Keep
  portals out of the default chain unless a new, documented requirement adds a
  specific portal capability.
- `WAYLAND_SOCKET` inherited-fd transport is noted for completeness; supporting
  it correctly requires careful fd inheritance/ownership handling and is not
  required for the normal environment-detection milestone.
- `kdialog` is assumed to be potentially absent on the target XFCE host per the
  task premise. The test matrix covers both absence and synthetic presence
  without requiring the package to be installed.

## Sources

Accessed 2026-12-20. Citations in the text use these numbers.

1. Wayland client API, `wl_display_connect` and `WAYLAND_DISPLAY`/`WAYLAND_SOCKET`
   resolution rules:
   <https://wayland.freedesktop.org/docs/html/apb.html>.
   Also Wayland protocol/model of operation:
   <https://wayland.freedesktop.org/docs/html/ch04.html>.
2. `pam_systemd(8)` — session type values and environment variables
   (`XDG_SESSION_TYPE`, `XDG_RUNTIME_DIR`): Arch Linux manual pages,
   <https://man.archlinux.org/man/pam_systemd.8.en>.
3. ArchWiki, "Environment variables" — `DISPLAY`, `WAYLAND_DISPLAY`,
   `XDG_CURRENT_DESKTOP`, `/proc/$PID/environ`, and session environment
   propagation: <https://wiki.archlinux.org/title/Environment_variables>.
4. ArchWiki, "Wayland" — Wayland/Xwayland overview, Wayland session detection,
   GTK/Qt backend selection, and XWayland security note:
   <https://wiki.archlinux.org/title/Wayland>.
5. ArchWiki, "Wayland § Xwayland" — Xwayland runs an X server under Wayland
   for X11 applications and does not have Wayland's security features:
   <https://wiki.archlinux.org/title/Wayland#Xwayland>.
6. Freedesktop.org, "Desktop Notifications Specification":
   <https://specifications.freedesktop.org/notification-spec/latest/>.
7. `notify-send(1)` — sends desktop notifications via a notification daemon:
   Arch Linux manual pages, <https://man.archlinux.org/man/notify-send.1.en>.
8. `zenity(1)` — GTK dialog helper, `--notification`, `--password`,
   stdout/return-code interface: Arch Linux manual pages,
   <https://man.archlinux.org/man/zenity.1.en>.
9. KDE Developer, "Shell scripting with KDE dialogs" — `kdialog --password`
   stdout/exit conventions and `--passivepopup`:
   <https://develop.kde.org/docs/administration/kdialog/>.
10. `sudo(8)` — `-A`/`-S` password mechanisms, `SUDO_ASKPASS`, cancellation and
    errors: Arch Linux manual pages,
    <https://man.archlinux.org/man/sudo.8.en>.
11. `x11-ssh-askpass(1)` — prompt argument, stdout secret, cancel exit status,
    requires stock X11 libraries: Arch Linux manual pages,
    <https://man.archlinux.org/man/ssh-askpass.1.en>.
12. `systemd-ask-password(1)` — TTY/agent password query, timeout, icon,
    keyring caching: Arch Linux manual pages,
    <https://man.archlinux.org/man/systemd-ask-password.1.en>.
13. XDG Desktop Portal documentation index and Notification portal:
    <https://flatpak.github.io/xdg-desktop-portal/docs/> and
    <https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Notification.html>.
