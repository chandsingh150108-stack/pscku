# X11/XFCE Desktop Support (Milestone 1 Research)

**Status:** Research / proposed contract for implementation, historically retained below. **v0.2.0 implementation status:** the v0.2 CLI implements no desktop session detection, notifications (`notify-send`), password prompts (`zenity --password`), askpass/sudo-askpass integration, or desktop helper execution; it uses fixed `/usr/bin/sudo --`/fixed helper only, never reads passwords, and emits no GUI notifications. Internal desktop helper code/tests are not wired into any v0.2 CLI command; the proposed contracts and test matrix below remain deferred. No production desktop code or host configuration changes were included in the 2026-12-20 research; see [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).

## Scope

This document specifies the first pscku desktop integration milestone: an X11/XFCE
adapter that can:

1. Decide whether the current session is a supported X11/XFCE session.
2. Send a best-effort notification using `notify-send`.
3. Support graphical password prompting through `zenity --password` for a `sudo`
   askpass flow, without ever putting a password in argv, environment variables,
   temporary files, or logs.
4. Offer `pkexec` as an explicit alternative elevation mechanism, with clear
   tradeoffs and failure mapping.

Interactive notification buttons, native Wayland support, XDG desktop portals, and
changes to polkit/sudoers/XFCE configuration are out of scope. The desktop adapter
is an integration layer; it must not become a reason for the core package-manager
operation to hang or silently change privilege behavior.

All environment variable names and helper paths below are proposals to coordinate
with the CLI/planning contracts. The security and precedence rules are the
normative parts of this document.

## Local observations used as evidence

Verified on the current Arch Linux host (2026-12-20) with the installed tools:

| Item | Observation |
| --- | --- |
| Session | `XDG_SESSION_TYPE=x11`, `DISPLAY=:0.0`, `XDG_CURRENT_DESKTOP=XFCE`, `DESKTOP_SESSION=xfce` |
| Versions | `notify-send 0.8.9` (libnotify 0.8.9-1), `zenity 4.2.2-1`, `pkexec 128-1`, `sudo 1.9.17p2`, `xfce4-session 4.20.4-1`, `xfce4-notifyd 0.9.7-3` |
| XFCE notification service | `/usr/share/dbus-1/services/org.xfce.xfce4-notifyd.Notifications.service` registers `org.freedesktop.Notifications` with Exec `/usr/lib/xfce4/notifyd/xfce4-notifyd` |
| `notify-send --` | With a nonexistent session bus, `notify-send -- --help` reached the send/connect stage (`Failed to show notification: Could not connect...`, exit 1), while `notify-send --help` printed usage and exited 0. Option parsing stops at `--`. |
| `notify-send --urgency` | `--urgency=bogus` exited 1 with `Unknown urgency bogus specified. Known urgency levels: low, normal, critical.` The valid levels `low`, `normal`, `critical` passed parsing. |
| `notify-send` other flags | `--app-name=pscku`, `--expire-time=5000`, and `--icon=dialog-information` passed parsing. |
| `zenity` password options | With `DISPLAY` emptied, `zenity --password --title=... --text=... --timeout=120` failed only when opening the display (exit 1); `--unknown-option` exited 255 with `This option is not available`. The options are accepted by zenity 4.2.2. |
| `pkexec` | Help lists `--disable-internal-agent`, `--keep-cwd`, `--user`, and `PROGRAM [ARGUMENTS...]`. The man page documents exit 126 for dismissed authentication and 127 for denial/authentication error/other errors; a successful program's own return value is propagated. |
| `xfce-polkit` | The package `xfce-polkit` is not installed on this host, so a minimal XFCE installation cannot be assumed to have a graphical polkit agent. |

The live password dialog, password-on-stdout behavior, and real notification delivery
were intentionally not exercised on the host. Those behaviors are to be verified by
the deterministic fakebin tests specified below, not by manual GUI tests.

## 1. Session detection

### Inputs

Read only the process environment; never execute a shell or probe X11/DBus to make
the initial classification.

- `DISPLAY`: non-empty X11 display name. Values must be non-empty after trimming, at
  most 256 bytes, and contain no C0/DEL control characters. Do not otherwise rewrite
  the value; it is passed to child processes only through the environment.
- `WAYLAND_DISPLAY`: any non-empty value is a Wayland marker.
- `XDG_SESSION_TYPE`: normalize ASCII case and surrounding whitespace. Recognize
  `x11`, `wayland`, `tty`; other values are treated as unknown.
- `XDG_CURRENT_DESKTOP`: colon-separated desktop tokens, compared
  case-insensitively after trimming.
- `DESKTOP_SESSION`: fallback desktop identifier, compared case-insensitively.
- `PSCKU_DESKTOP_OVERRIDE` (proposed; exact values after trimming): `auto` (default
  when unset/empty), `x11`, `none`. Any other non-empty value is invalid and must
  fail closed as disabled. A future `wayland` value belongs to the Wayland milestone
  and is not supported here.

### Detection result

The adapter returns a structured result rather than a bare boolean:

- `mode`: `x11-xfce` (supported milestone path), `x11-forced` (explicit override),
  or `disabled`.
- `reason`: stable machine-readable reason, e.g. `ok`, `override-none`,
  `override-invalid`, `wayland-excluded`, `no-display`, `desktop-unsupported`.
- `desktop`: `xfce`, `other`, or `unknown` (diagnostic).
- `override`: whether an explicit override was applied (for debug logging only).

A valid `DISPLAY` is always required for any enabled X11 result, including forced
mode. Having `XDG_SESSION_TYPE=x11` without `DISPLAY` is not enough to show UI.

### Precedence and decision table

Rules are evaluated in this order:

1. **Explicit disable/override.**
   - `PSCKU_DESKTOP_OVERRIDE=none` -> `disabled`, reason `override-none`.
   - Invalid non-empty override value -> `disabled`, reason `override-invalid`
     (fail closed; do not fall back to auto).
2. **Forced X11 (`PSCKU_DESKTOP_OVERRIDE=x11`).**
   - If `DISPLAY` is valid -> `x11-forced`, reason `ok`. This deliberately skips the
     Wayland and desktop checks, but does not synthesize a missing `DISPLAY`.
   - If `DISPLAY` is missing/invalid -> `disabled`, reason `no-display`.
3. **Automatic Wayland exclusion.** If either `XDG_SESSION_TYPE` is `wayland` or
   `WAYLAND_DISPLAY` is non-empty -> `disabled`, reason `wayland-excluded`. This
   wins even when `DISPLAY` is set, because `DISPLAY` may come from XWayland and the
   native Wayland milestone is out of scope. It also wins when
   `XDG_CURRENT_DESKTOP=XFCE`.
4. **Automatic X11 evidence.** Require a valid `DISPLAY`. If it is absent/invalid ->
   `disabled`, reason `no-display`. Otherwise the session is an X11 candidate.
   (`XDG_SESSION_TYPE=x11` strengthens the classification but a missing/unknown
   value with a valid `DISPLAY` is accepted for legacy/SSH-forwarded X11.)
5. **Desktop classification (automatic mode only).**
   - If `XDG_CURRENT_DESKTOP` has any token equal to `XFCE`, desktop is `xfce`.
   - Otherwise, if `XDG_CURRENT_DESKTOP` is unset/empty and `DESKTOP_SESSION` is
     `xfce` or `xfce4` (case-insensitive), desktop is `xfce`.
   - Otherwise desktop is `other` when `XDG_CURRENT_DESKTOP` is non-empty (do not
     let a conflicting fallback override it), or `unknown` when both are absent.
   - `desktop=xfce` -> `x11-xfce` (supported). `other`/`unknown` -> `disabled`,
     reason `desktop-unsupported`; an operator who explicitly wants best-effort X11
     can set `PSCKU_DESKTOP_OVERRIDE=x11` and is responsible for tool availability.

| # | `DISPLAY` | `WAYLAND_DISPLAY` | `XDG_SESSION_TYPE` | `XDG_CURRENT_DESKTOP` / `DESKTOP_SESSION` | Override | Result (reason) |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `:0` | unset | `x11` | `XFCE` | unset | `x11-xfce` (`ok`) |
| 2 | `:0` | unset | unset | `XFCE` | `auto` | `x11-xfce` (`ok`) |
| 3 | `:0` | unset | `x11` | unset / `xfce` | unset | `x11-xfce` (`ok`) |
| 4 | `:0` | unset | `x11` | `XFCE:GNOME` | unset | `x11-xfce` (`ok`) |
| 5 | `:0` | unset | `x11` | `GNOME` / `xfce` | unset | `disabled` (`desktop-unsupported`; current desktop wins) |
| 6 | unset | unset | `x11` | `XFCE` | unset | `disabled` (`no-display`) |
| 7 | `:0` | `wayland-0` | `wayland` | `XFCE` | unset | `disabled` (`wayland-excluded`; XWayland case) |
| 8 | `:0` | `wayland-1` | `x11` | `XFCE` | unset | `disabled` (`wayland-excluded`; Wayland marker wins) |
| 9 | `:0` | `wayland-0` | `wayland` | `XFCE` | `x11` | `x11-forced` (`ok`; unsupported XWayland opt-in) |
| 10 | unset | `wayland-0` | `wayland` | `XFCE` | `x11` | `disabled` (`no-display`) |
| 11 | `:0` | unset | `x11` | `XFCE` | `none` | `disabled` (`override-none`) |
| 12 | `:0` | unset | `x11` | `XFCE` | `bogus` | `disabled` (`override-invalid`) |
| 13 | `:0` | unset | `tty` | unset / unset | unset | `disabled` (`desktop-unsupported`; unknown desktop) |
| 14 | `:0` | unset | `wayland` | `XFCE` | unset | `disabled` (`wayland-excluded`) |
| 15 | `:0` | unset | `x11` | `XFCE` | `auto` | `x11-xfce` (`ok`) |

Detection runs once per process invocation from the environment snapshot. It does
not modify the parent environment, and disabling desktop integration never changes
privilege or package-manager behavior by itself.

### X11 override behavior

When `x11-forced` is used under an otherwise Wayland-marked environment, children
must not be allowed to accidentally choose Wayland: remove inherited
`WAYLAND_DISPLAY`, set `GDK_BACKEND=x11` for `zenity`, and otherwise retain only the
sanitized X11 variables in the child environment. This is an explicit, documented
opt-in for XWayland/unsupported desktops, not an automatic fallback from a Wayland
session.

## 2. Notification action (`notify-send`)

### Tool resolution

Resolve the helper to an absolute path and never through an inherited `PATH` in
production. On Arch, use `/usr/bin/notify-send` (merge-usr makes `/usr/sbin/notify-send`
the same file; use `/usr/bin` consistently). Tests inject a fakebin path through the
adapter's internal tool-path configuration; the production environment must not have
a variable that redirects helper binaries.

### Command specification

`notify-send` options must all precede `--`. The only user/package-derived values are
positional arguments after `--`; they must never be interpolated into an option or a
shell command.

```
/usr/bin/notify-send \
  --app-name=pscku \
  --urgency=<low|normal|critical> \
  --expire-time=<milliseconds> \
  --icon=<fixed-stock-name> \
  -- \
  <sanitized-summary> \
  [<sanitized-body>]
```

Ordering and argument rules:

1. All option arguments are constructed from fixed code constants. Urgency is an
   internal enum, never a raw string from package metadata, config, or a user-supplied
   title.
2. `--` is always emitted immediately before positional arguments. This was verified
   to terminate option parsing in `notify-send 0.8.9`, preventing a summary/body that
   starts with `-` or `--` from becoming an option.
3. Pass arguments as separate `execve` arguments. Never use `sh -c`, never concatenate
   summary and body into argv, and never perform shell expansion.
4. Omit the body argument when empty; do not pass an empty summary (substitute the
   fixed literal `pscku`).

### Urgency and expiry limits

| Event class | `--urgency` | `--expire-time` | `--icon` | Notes |
| --- | --- | --- | --- | --- |
| Informational | `low` | `4000` | `dialog-information` | Default for non-failing background completion. |
| Warning / failure | `normal` | `6000` | `dialog-warning` or `dialog-error` | Default maximum for normal operation. |
| Critical | `critical` | `10000` | `dialog-error` | Only for an interrupted/failed privileged transaction that requires user attention; at most one per transaction. Never derived from package names or update metadata. |

Unknown/out-of-range urgency values are rejected by the internal API and fall back
to `normal` with a debug diagnostic (never passed through to `notify-send`). Expiry
values are bounded to 1000-30000 ms; servers such as xfce4-notifyd may apply user
configuration and are not required to honor the requested timeout, so pscku must not
use notification visibility as an operation-completion signal.

### Sanitization and process behavior

- Normalize line endings and replace C0/DEL controls (except permitted body line
  breaks) with spaces; cap summary at 128 bytes and body at 1024 bytes on valid UTF-8
  boundaries, appending `...` if truncated. Never include a password or credential in
  any notification field.
- Run the helper with a bounded context (proposed 3 seconds) and `Stdin` set to
  `/dev/null`; discard or bound captured output. Treat non-zero exit, missing helper,
  absent notification daemon, or timeout as a non-fatal notification failure.
- Do not use `--wait` or `--action` in milestone 1. The installed help and man page
  state that notification actions imply waiting; blocking a transaction on a desktop
  notification is unnecessary and cannot be tested without a daemon. `notify-send`
  exit 0 only means the request was accepted by the notification service, not that
  the user saw it.
- At most one summary notification per transaction; do not emit one per package.

## 3. Password prompting (`zenity --password`)

### Command specification

Use the fixed absolute `/usr/bin/zenity` path. Only fixed constants are passed as
arguments; there are no positional/user arguments:

```
/usr/bin/zenity \
  --password \
  --title='pscku authentication' \
  --text='pscku needs administrator privileges' \
  --timeout=120
```

(Equivalent argv elements: `["/usr/bin/zenity", "--password", "--title=pscku authentication",
"--text=pscku needs administrator privileges", "--timeout=120"]`; quotes above are only
shell notation.)

- `--password` displays a masked password dialog. `--title` and `--text` are fixed
  strings; do not insert sudo's prompt, package names, user-controlled text, or
  Pango markup. The fixed text avoids option-like or markup injection.
- `--timeout=120` bounds an unattended dialog (zenity returns exit 5 on timeout,
  according to its man page). Tests can use a shorter effective timeout only by
  injecting a fake helper; production remains bounded.
- Never use `--username`, `--entry`, or `--entry-text` as a password substitute in
  milestone 1.

### Capturing and handling the secret

- Capture the child's stdout through a pipe with a bounded read (proposed 4096-byte
  maximum plus one byte to detect overflow). Do not inherit or tee stdout to a
  terminal/log. Never log the command environment's secret values, and never log the
  stdout buffer.
- Require a single newline-terminated line: require exactly one trailing `\n`, strip
  that one terminator, preserve all other bytes (including spaces), reject embedded
  `\n`/`\r`/NUL, reject output exceeding the cap, and treat an empty result as an
  authentication error rather than an empty password. Missing trailing newline is
  treated as malformed output, not as a password.
- Keep the password only in a mutable `[]byte` in the askpass helper process, write
  it to the askpass stdout pipe with a single newline, then overwrite the buffer with
  zeroes before exit. Do not place it in `exec.Command` argv, environment variables,
  files, temp files, shell history, errors, structured logs, or notification bodies.
  Note the Go limitation that the runtime/GC may have made copies; the explicit zeroing
  is best-effort and the design must minimize copies and process lifetime.
- On zenity exit 1 (cancel), 5 (timeout), 126/127/255 (tool incompatibilities or
  execution failure), missing binary, display-open failure, malformed/oversized
  output, or empty password: return a typed error, emit no secret to stdout, and do
  not retry automatically in a loop.

### Sudo askpass integration

The recommended `sudo` path is an askpass helper installed at a fixed root-owned,
non-user-writable absolute path (proposed `/usr/lib/pscku/pscku-askpass`, either a
separate helper or a pscku symlink dispatched by argv[0]). The helper uses the same
`zenity --password` capture function above and writes the captured one-line secret
to its own stdout; it never logs it.

Parent behavior:

1. Build a sanitized child environment (see section 5) and discard any inherited
   `SUDO_ASKPASS`. Set `SUDO_ASKPASS` to the fixed trusted helper path.
2. Invoke:
   ```
   /usr/bin/sudo -A -p "pscku authentication required" -- /usr/bin/pacman ...
   ```
   `-A` explicitly uses the askpass helper, `-p` supplies a fixed prompt (which sudo
   passes to the helper as an argument; the helper ignores it and still shows fixed
   zenity text), and `--` terminates sudo options before the absolute program path.
3. Pass the program and its arguments as separate argv elements. Never invoke a shell,
   never preserve the user's environment (`-E`), and never place a secret in sudo's
   argv or stdin. Sudo reads the password from the askpass helper's stdout pipe.
4. The helper is not given the parent's secret: it prompts directly through zenity.
   If sudo has a valid timestamp cache and does not need a password, avoid proactively
   requiring zenity; the helper is only run by sudo if authentication is needed.
5. If the helper or zenity is missing, authentication cannot proceed: map sudo's
   failure to a typed unavailable/auth error with actionable guidance. Do not fall
   back to a TTY prompt, `xterm`, clipboard, or another GUI tool inside this adapter.
   If a password was captured but sudo rejects it, return auth failure without echoing
   or saving it.

The askpass helper's argv contains only sudo's prompt argument, never the password.
Sudo's prompt should be fixed so untrusted strings never appear in helper argv.

## 4. `pkexec` versus `sudo` askpass

| Dimension | `pkexec` | `sudo` askpass (`SUDO_ASKPASS` + zenity) |
| --- | --- | --- |
| Credential UI | Existing polkit authentication agent in the session; polkit controls dialog/retries | pscku's fixed zenity dialog through sudo's askpass contract |
| Password exposure to pscku | None; polkit agent handles credentials | Secret is captured in the askpass helper and sent via stdout pipe to sudo; parent never handles it |
| Requires graphical agent/tool | Polkit agent (e.g. an XFCE polkit authentication agent). `xfce-polkit` is not guaranteed on minimal XFCE; without one, pkexec may use a textual agent/TTY path | `zenity` plus trusted askpass helper, and sudo configuration allowing the user to run pacman as root |
| Determinism and testability | Fake `pkexec` can test argv/env/exit mapping, but real agent availability is environment-dependent | Fully deterministic with fakebin `sudo` and `zenity` shims; one helper captures stdout |
| Environment handling | pkexec resets the target program environment to a safe minimal set; GUI variables are intentionally not forwarded to the root program | pscku must build a minimal sanitized env for sudo and its helper; never use `-E` |
| Authentication failure semantics | 126 = dismissed, 127 = denied/authentication unavailable/error; success returns program exit code | Non-zero sudo failure must be mapped; never treat it as program success; askpass cancel/timeout returned by helper |
| Configuration/policy dependency | Polkit policy/rules; `--disable-internal-agent` avoids the internal textual agent | Sudoers/wheel membership; sudo timestamp caching may skip prompting |
| Recommendation for milestone 1 | Explicit opt-in elevation backend for XFCE systems known to have a working graphical polkit agent | Default recommended elevation backend because zenity askpass behavior is deterministic and testable |

Additional rules for both:

- Never select an elevation backend based on package metadata or untrusted input.
  Selection is an explicit CLI/config policy (proposed `PSCKU_ELEVATE=sudo-askpass|pkexec`;
  default recommendation: `sudo-askpass` when GUI password support is needed and sudo
  is available). Do not silently chain backends after an authentication prompt, which
  could prompt twice or mask a dismissal.
- For `pkexec`, invoke `/usr/bin/pkexec --disable-internal-agent /usr/bin/pacman ...`
  with separate arguments. `--disable-internal-agent` is present in pkexec 128 and
  avoids an unexpected textual/tty agent when no session agent exists. The absolute
  program path is the first non-option token; do not use `sh -c` and do not rely on
  forwarding a password. Map exit 126 to canceled/dismissed and 127 to
  denied/unavailable; otherwise propagate the program's exit status.
- Root programs receive no password, no `SUDO_ASKPASS`, and no GUI session variables
  (`DISPLAY`, `XAUTHORITY`, `WAYLAND_DISPLAY`). They receive only fixed argv, a
  controlled working directory, and a sanitized environment.
- `sudo -S` (password on stdin) is not the milestone contract: it is terminal-oriented,
  does not use the askpass separation, and is unnecessary when the helper/sudo pipe
  already keeps secrets out of argv. Do not mix `-S` with `-A`.

## 5. Environment sanitization

Build child environments from an allowlist rather than filtering a copy of the parent.
Reject/drop variables whose values contain control characters or exceed a reasonable
bound (e.g. 4096 bytes), and never pass a variable merely because it exists.

Allowlist for GUI helpers (`notify-send`, `zenity`/askpass):

- Display/session: `DISPLAY`, `XAUTHORITY` (optional), `DBUS_SESSION_BUS_ADDRESS`,
  `XDG_RUNTIME_DIR`.
- Locale/formatting: `LANG`, `LC_ALL`, `LC_MESSAGES`, `LC_CTYPE`, `TZ`.
- User/desktop context: `HOME` (the invoking user's home, not root's),
  `XDG_CURRENT_DESKTOP`, `XDG_SESSION_TYPE`, `DESKTOP_SESSION`.
- In `x11-forced` mode, explicitly omit `WAYLAND_DISPLAY` and set `GDK_BACKEND=x11`
  for zenity; in normal X11 mode also omit inherited `WAYLAND_DISPLAY` from the
  child. The adapter controls these values after sanitization.
- Use a fixed child `PATH` (or none, since helpers are invoked by absolute path) and
  never inherit sudo/polkit/askpass variables.

Explicitly exclude from all child environments:

- Code-loading and runtime-injection variables: `LD_PRELOAD`, `LD_LIBRARY_PATH`,
  `LD_AUDIT`, `GTK_MODULES`, `GTK_PATH`, `GIO_EXTRA_MODULES`, `GCONV_PATH`,
  `LOCPATH`, `NLSPATH`, `PYTHON*`, `PERL*`, `BASH_ENV`, `ENV`.
- Credential/elevation variables: inherited `SUDO_ASKPASS`, `SUDO_PROMPT`,
  `PSCKU_*` test hooks, and any password/secret variable. The parent's
  `SUDO_ASKPASS` is never trusted; only the compiled trusted helper path is set.
- `WAYLAND_DISPLAY` in X11 child environments as described above.

For launch of `sudo`, start from the GUI allowlist needed for the askpass helper plus
only variables sudo/the invoking user needs (e.g. locale), add the fixed
`SUDO_ASKPASS`, and never add `-E`. Set child `Stdin` to `/dev/null`; sudo's
interactive password path is the askpass pipe, not the parent's terminal. For `pkexec`,
launch with a minimal non-GUI environment (remove display, Wayland, D-Bus session, and
askpass variables); polkit's session agent, not the root command, provides the UI.

Helper code must not read values from untrusted environment variables to choose a
different binary, shell, or extra option. Tool paths are compiled/injected at the
package boundary, not selected by inherited `PATH`.

## 6. XFCE-specific behavior

- XFCE sessions commonly expose `XDG_CURRENT_DESKTOP=XFCE` and
  `DESKTOP_SESSION=xfce`; treat token matching as case-insensitive and colon-aware.
- Notifications are delivered through the freedesktop notification service. On XFCE
  this is normally `xfce4-notifyd`, whose D-Bus service file registers
  `org.freedesktop.Notifications` on this host. Do not call the daemon directly or
  mutate xfconf settings; `notify-send` is the stable interface. The daemon may
  suppress or expire notifications according to user preferences, so delivery failure
  is non-fatal and never observable as a package-manager result.
- A minimal XFCE installation may not include a graphical polkit authentication agent
  (`xfce-polkit` was absent on the host). Therefore `pkexec` cannot be assumed to
  work out of the box; the default sudo-askpass path using zenity is the more
  deterministic choice, with pkexec explicit/optional.
- XFCE is an X11 target for this milestone: require `DISPLAY`, preserve `XAUTHORITY`,
  and do not depend on Wayland or XDG portals. `zenity` must be given X11 backend
  selection when an override forces X11 in a Wayland-marked environment.
- Do not require or invoke `xfce4-terminal`, `xmessage`, `xfce4-notifyd-config`,
  `notify-send` actions, or session logout/relogin behavior. All UI interactions are
  short-lived helpers with bounded timeouts.

## 7. Fallback and error handling

| Situation | Behavior |
| --- | --- |
| Detection returns `disabled` | Do not spawn notify-send/zenity/sudo/pkexec for GUI actions. Callers receive a typed `desktop-unavailable` result with reason; core package operations are not blocked by the detector itself. |
| Wayland markers set with XWayland `DISPLAY` | Excluded as `wayland-excluded` unless explicit `PSCKU_DESKTOP_OVERRIDE=x11`; never auto-fallback to X11. |
| `notify-send` missing or not executable | Treat notification as skipped; return typed `tool-missing` to caller, log once at debug/verbose level, continue operation. |
| `notify-send` non-zero, no session bus/daemon, invalid display, or timeout | Kill at the bounded deadline if still running, ignore notification, do not retry, do not alter the transaction's exit code. |
| `zenity` missing/incompatible flags/display unavailable | Privileged authentication fails with typed `tool-missing`/`display-unavailable` error; no plaintext TTY/xterm/clipboard fallback and no alternate helper from untrusted env. Avoid invoking sudo if preflight already knows the selected askpass prerequisite is absent, unless sudo has cached credentials and the caller chooses to let sudo decide. |
| User cancels zenity (exit 1) or dialog times out (exit 5) | Return `auth-canceled`/`auth-timeout`; emit no secret; do not loop or retry automatically. |
| Zenity output empty, oversized, or malformed (embedded newline/NUL) | Fail closed with typed `malformed-password-output`, do not write partial secret, zero buffer; do not prompt again unless a higher-level explicit retry policy asks. |
| Sudo askpass option aborted/auth rejected | Map to `elevation-failed`/`auth-failed`; never expose/echo password; no fallback to another elevation method after a prompt. |
| `pkexec` returns 126 | Map to `auth-canceled`/dismissed; do not claim command failure code from the root program. |
| `pkexec` returns 127 | Map to `auth-denied-or-unavailable` (denied, no agent/auth could not be obtained, or pkexec error); surface fixed actionable guidance, not raw secrets. |
| Elevation command returns another non-zero code | Propagate the program's exit status through the normal backend transaction path after sanitizing any diagnostics. |
| Root command/tool missing or spawn fails | Return typed `spawn-failed`/`tool-missing`; no shell fallback and no secret-bearing error text. |
| Notification helper hangs | Context timeout kills the child and reaps it; command result proceeds. |

No automatic fallback exists between `notify-send` and other notification tools, or
between `zenity`, `pkexec`, `sudo -S`, and terminal prompting. A fallback that changes
credential handling is especially forbidden without an explicit user/operator choice.

## 8. Deterministic fakebin test strategy

### Test harness design

All desktop tests must run without a real X server, Wayland compositor, D-Bus session,
notification daemon, or password dialog. The package exposes internal seams for:

- The detected environment snapshot (map of only the variables under test).
- A tool-path set / runner injected by tests. In-process tests pass absolute paths to
  fakebin scripts in `t.TempDir()`; production compiles/uses fixed absolute paths and
  never consults inherited `PATH` for helper selection. If a future black-box test
  starts the real binary, any test-only override must be guarded by a test build tag
  or internal test entry point, not a documented production environment variable.
- A clock/context timeout used to test hangs without waiting for production defaults.

Each test creates an executable fakebin directory containing scripts for the tools
needed by that case (`notify-send`, `zenity`, `sudo`, `pkexec`, and optionally the
askpass helper entry point). Scripts are self-contained POSIX shell scripts with
absolute temp paths baked in for their config and log files, so they still work when
pscku passes a sanitized child environment:

```
#!/bin/sh
# test-generated fake notify-send, with LOG/CONFIG paths baked in
{
  printf 'argv:'
  for arg in "$@"; do printf ' <%s>' "$arg"; printf '\0' >> "$ARGV_LOG"; done
  printf '\n'
  env | LC_ALL=C sort > "$ENV_LOG"
} >> "$LOG"
exit "$(cat "$CONFIG")"
```

For argv assertions, log both a human-readable form and a NUL-delimited argument
record (or, preferably, a small compiled Go fake helper that writes `%q`/NUL records)
so arguments containing spaces, newlines, and dashes are unambiguous. Embed the
expected test secret in a test-owned file baked into the fake `zenity` script, not in
an environment variable that reaches pscku or its sanitized children.

Fake `sudo` behavior for the askpass flow:

1. Record its argv, environment, and stdin metadata to its log, then validate that
   `SUDO_ASKPASS` is the injected trusted helper path (not the malicious parent value).
2. When the test wants a password attempt, execute `"$SUDO_ASKPASS" "pscku prompt"`
   with stdout captured by a pipe. Read the helper's stdout, compare it against the
   expected secret in a test-owned file, and record only `password_ok=true/false` in
   the log. Never write the secret itself to any test argv/env/stdout/stderr log.
3. Exit with the scripted status (0, auth failure, etc.) without contacting the real
   sudo or system daemons.

Fake `zenity` logs only its argv and environment, then emits the scripted output bytes
(`pw\n`, empty, over-cap data, embedded newline) to stdout and exits with the scripted
status. Fake `pkexec` logs argv/env and exits with scripted status; it never runs a
root program. The fake notification helper never contacts D-Bus. Tests assert that
each invoked executable path starts with the temp fakebin directory, proving no real
`/usr/bin` GUI binary was called.

### Matrix

| ID | Session env / override | Fakebin setup | Expected behavior and assertions |
| --- | --- | --- | --- |
| D1 | `DISPLAY=:0`, `XDG_SESSION_TYPE=x11`, `XDG_CURRENT_DESKTOP=XFCE` | none needed | `x11-xfce`, reason `ok`; no helper spawned by detection. |
| D2 | `DISPLAY=:0`, `XDG_SESSION_TYPE` unset, `XDG_CURRENT_DESKTOP=XFCE` | none | `x11-xfce`, reason `ok`. |
| D3 | `DISPLAY=:0`, `XDG_SESSION_TYPE=x11`, `XDG_CURRENT_DESKTOP` unset, `DESKTOP_SESSION=xfce` | none | `x11-xfce`, reason `ok` (fallback desktop token). |
| D4 | `DISPLAY=:0`, `XDG_SESSION_TYPE=x11`, `XDG_CURRENT_DESKTOP=xfce:other` | none | `x11-xfce` (colon tokens, case-insensitive). |
| D5 | `DISPLAY=:0`, `XDG_SESSION_TYPE=x11`, `XDG_CURRENT_DESKTOP=GNOME`, `DESKTOP_SESSION=xfce` | fake notify/zenity present | `disabled`/`desktop-unsupported`; neither helper invoked. |
| D6 | `DISPLAY` unset, `XDG_SESSION_TYPE=x11`, `XDG_CURRENT_DESKTOP=XFCE` | fake helpers present | `disabled`/`no-display`; no helper invoked. |
| D7 | `DISPLAY=:0`, `WAYLAND_DISPLAY=wayland-0`, `XDG_SESSION_TYPE=wayland`, `XDG_CURRENT_DESKTOP=XFCE` | fake helpers present | `disabled`/`wayland-excluded`; XWayland `DISPLAY` does not enable X11. |
| D8 | `DISPLAY=:0`, `WAYLAND_DISPLAY=wayland-1`, `XDG_SESSION_TYPE=x11`, `XDG_CURRENT_DESKTOP=XFCE` | fake helpers present | `disabled`/`wayland-excluded`. |
| D9 | D7 env + `PSCKU_DESKTOP_OVERRIDE=x11` | fake notify/zenity | `x11-forced`; helper invoked; child env has no `WAYLAND_DISPLAY` and zenity has `GDK_BACKEND=x11`. |
| D10 | `DISPLAY` unset + `PSCKU_DESKTOP_OVERRIDE=x11` | none | `disabled`/`no-display`; override does not invent a display. |
| D11 | D1 env + `PSCKU_DESKTOP_OVERRIDE=none` | none | `disabled`/`override-none`. |
| D12 | D1 env + `PSCKU_DESKTOP_OVERRIDE=bogus` | none | `disabled`/`override-invalid` (fail closed). |
| N1 | D1 env | fake notify exit 0 | Exact argv starts with fixed options, contains `--`, then summary/body; `--app-name=pscku`; correct urgency mapping; exit status of core operation unaffected. |
| N2 | D1 env; summary/body containing spaces, `$(touch ...)`, newlines, leading `--urgency=critical` | fake notify exit 0 | Values appear only after `--` as separate literals; no shell executes; no side-effect file; summary/body sanitized/truncated; no option injection. |
| N3 | D1 env; exercise info/warning/critical event classes | fake notify exit 0 | Only `low`/`normal`/`critical` ever appear with the fixed expiry/icon table; at most one critical per transaction; unknown enum rejected before spawn. |
| N4 | D1 env | fake notify exits 1 / script sleeps past test timeout | Operation still succeeds; timeout kills/reaps child; no retry storm; notification error is typed/suppressed as designed. |
| N5 | D1 env | fake notify missing from tool path | Typed `tool-missing`, operation continues; no alternate notification binary invoked. |
| P1 | D1 env; askpass helper direct | fake zenity exit 0 outputs test secret line; fake sudo invokes helper | Helper stdout equals one secret line; fake zenity argv is exact fixed flags (`--password`, fixed title/text, timeout), no secret in any argv/env/log; helper log files do not contain secret; fake sudo records `password_ok=true` without logging secret. |
| P2 | D1 env | fake zenity exits 1 (cancel) | Typed `auth-canceled`, helper stdout empty, no retry, no secret logged. |
| P3 | D1 env | fake zenity exits 5 (timeout) | Typed `auth-timeout`, helper stdout empty, bounded execution. |
| P4 | D1 env | fake zenity absent and fake sudo present | Typed tool/display unavailable; sudo not silently retried with another helper or TTY; no real zenity invoked. |
| P5 | D1 env | fake zenity outputs empty / over-cap / embedded newline / no trailing newline | Empty/malformed/oversized maps to typed error; no partial secret written; buffer zeroed (unit assertion where observable); newline-only-output behavior per contract. |
| P6 | D1 env; malicious parent `SUDO_ASKPASS=/tmp/evil`, `LD_PRELOAD`, `BASH_ENV`, `GTK_MODULES`, `WAYLAND_DISPLAY`, newline/control values in display/auth vars | fake zenity, fake sudo, fake askpass record logs | Parent env values are absent from child logs; sudo gets fixed `-A`, fixed prompt, `--`, absolute program path, only our `SUDO_ASKPASS`; no secret in sudo/askpass/zenity argv/env/stdin; child `PATH` controlled/absent. |
| P7 | D1 env | fake sudo exits auth failure (e.g. 1) | Typed elevation/auth failure; secret not echoed/logged; no fallback to pkexec. |
| P8 | D1 env | fake pkexec exits 0, 1, 126, 127 in separate cases | 0/1 propagated as program status; 126 mapped canceled/dismissed; 127 mapped denied/unavailable; argv contains `--disable-internal-agent` and absolute program path with separate args (no shell); no password helper invoked; root-child env has no GUI/askpass variables. |
| P9 | X11 mode with malicious env plus D9 forced mode | fake zenity/notify | Child env contains only allowlisted variables (plus fixed `GDK_BACKEND=x11` in forced mode); no secrets, no test hooks, no wayland display variable; oversized/control values dropped. |
| P10 | Entire suite | Assert fakebin paths used and no real helper path called | Tests pass with `DISPLAY` pointing at a nonexistent display and no D-Bus/X server; no GUI/D-Bus dependency; no host state changed. |

### Verification expectations

Implementation must run these cases through `go test` in an environment without a
live X server (for example a clean shell with `DISPLAY`/`DBUS_SESSION_BUS_ADDRESS`
unset or pointed at nonexistent paths), and must not require `dbus-run-session`,
`xvfb`, root privileges, or a polkit agent. The fakebin scripts must be created with
`0700` permissions and removed with the test temp directory. Tests should assert the
exact argv vectors, not just substring matches, and should scan all captured logs,
stderr, and output files for the test secret to enforce the no-password-leak rule.

## 9. Open questions and limitations

- The exact environment-variable names (`PSCKU_DESKTOP_OVERRIDE`, `PSCKU_ELEVATE`) and
  helper installation path/ownership belong to the CLI and packaging tasks. Security
  invariants (fail-closed override parsing, fixed absolute helper resolution, no
  inherited `SUDO_ASKPASS`/`PATH` trust) must remain even if names change.
- The askpass helper installation method (standalone binary versus argv[0]-dispatched
  pscku symlink) needs packaging coordination; whichever is chosen must be root-owned
  and not user-writable, with production path hardcoded.
- Live XFCE integration behavior of sudo passing display variables to the askpass
  helper, zenity password stdout encoding, and xfce4-notifyd urgency/timeout handling
  remain to be verified in an integration test on a real XFCE session; the fakebin
  suite is the required deterministic default.
- Password zeroing in Go is best-effort because the runtime and OS may retain copies;
  the design avoids parent-process handling, argv, env, files, and logs, but cannot
  guarantee physical memory erasure.
