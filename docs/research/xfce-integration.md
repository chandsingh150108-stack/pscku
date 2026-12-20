# XFCE and freedesktop Desktop Integration Research

**Status:** Research / proposed integration contract, dated 2026-12-20, historically retained below. **v0.2.0 implementation status:** none of the proposed XFCE/freedesktop desktop integrations (notifications, progress, tray/status, polkit prompts, desktop entries/file association, theming/icons, accessibility surfaces) are exposed or installed by the v0.2 CLI; there is no desktop/D-Bus/polkit/password-helper behavior, and elevation is fixed `/usr/bin/sudo` to the fixed helper only. The proposals and verification plans below remain deferred design guidance. No production code, package installation, package transaction, or host configuration change was performed for the 2026-12-20 research; local observations are read-only unless explicitly noted. See [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).

Scope: XFCE and freedesktop desktop integration for pscku covering notifications,
progress reporting, tray/status surfaces, polkit prompts, desktop entries and
file-manager association, theming/icons, accessibility, and headless/non-XFCE
fallbacks. This document complements and references the existing contracts in
`docs/research/x11-xfce.md`, `docs/research/wayland.md`, and
`docs/research/minimal-runtime.md` rather than restating their security details.

## 1. Summary and recommendations

1. **Keep the one-shot, unprivileged CLI architecture.** There is no pscku daemon,
   tray icon, StatusNotifierItem, panel plugin, custom D-Bus service, or polkit
   action in the MVP. Desktop integration is an optional, best-effort side channel;
   the terminal/exit status remains authoritative and notification failure never
   changes a package operation result.
2. **Use the freedesktop Desktop Notifications service through `notify-send`.** On
   XFCE this normally reaches `xfce4-notifyd` on the session D-Bus
   (`org.freedesktop.Notifications`) [1][2][3]. Pass `--app-name=pscku`, a
   `desktop-entry` hint matching the installed desktop file ID, standard icon
   names, and fixed urgency/expiry policy. Do not call the daemon directly, do not
   mutate xfconf, and do not add XDG portals to the default chain [1][2][4].
3. **Treat progress as terminal-first.** The standard notification protocol has no
   progress hint [1][5]. `xfce4-notifyd` adds an `int32` `value` hint (0-100) that
   renders a progress bar, but hides summary/body by default and does not advertise
   the extension through `GetCapabilities` [2][3][6]. Use a single notification
   lifecycle (start/replace/complete) in the MVP; make `value`-based progress an
   optional, explicitly tested enhancement.
4. **Rely on the session's existing polkit authentication agent when `pkexec` is
   selected, and keep the deterministic `sudo` askpass/`zenity` path as the
   existing default recommendation.** Do not spawn or register a pscku
   authentication agent, and do not ship a custom polkit policy file in the MVP.
   On the verified Arch host, `xfce4-session` depends on `polkit-gnome` and
   autostarts its agent; that packaging relationship is not guaranteed on every
   XFCE installation [7][8][9].
5. **Ship standard XDG desktop assets, not XFCE-private configuration:** one
   reverse-DNS `.desktop` file with `Terminal=true`, a `System;PackageManager;`
   category pair, and a `pscku` icon in the `hicolor` theme [10][11][12][13].
   Thunar and XFCE launchers consume these through freedesktop/MIME associations;
   pscku must not edit user `mimeapps.list`, Thunar `uca.xml`, or xfconf channels
   [12][14][15][16].
6. **Accessibility comes from using GTK/polkit helpers rather than custom
   widgets.** Preserve the session bus/runtime environment needed by AT-SPI2,
   never set `NO_AT_BRIDGE=1`, use text labels and standard icons (never
   color/icon-only status), and review timeout behavior for users who need more
   time [17][18][19][20].
7. **Missing services and non-XFCE/headless sessions degrade cleanly:** skip
   notifications silently, return typed desktop/auth errors, keep package operations
   independent of the desktop, use `/dev/tty` only through the CLI-level fallback
   contract (not silently inside the X11 adapter), and never probe D-Bus or launch
   alternate credential backends during session detection [21][22].

## 2. Verified local baseline (2026-12-20, read-only)

The host is an Arch Linux X11/XFCE session. These observations are point-in-time
evidence, not assumptions about all XFCE installations.

| Item | Observation / command result |
| --- | --- |
| Session environment | `XDG_SESSION_TYPE=x11`, `DISPLAY=:0.0`, `XDG_CURRENT_DESKTOP=XFCE`, `DESKTOP_SESSION=xfce`, `XDG_SESSION_DESKTOP=XFCE`, `DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus`, `XDG_RUNTIME_DIR=/run/user/1000` |
| XFCE/desktop packages | `xfce4-session 4.20.4-1`, `xfce4-settings 4.20.5-1`, `xfce4-panel 4.20.8-1`, `xfce4-notifyd 0.9.7-3`, `thunar 4.20.11-1`, `exo 4.20.0-2`, `garcon 4.20.0-2`, `xfconf 4.20.0-2`, `libnotify 0.8.9-1`, `zenity 4.2.2-1`, `polkit 128-1`, `xdg-utils 1.2.1-2`, `desktop-file-utils 0.29-1`, `shared-mime-info 2.5.1-2`, `at-spi2-core 2.62.2-1` |
| `xfce4-notifyd` service ownership | `/usr/share/dbus-1/services/org.xfce.xfce4-notifyd.Notifications.service` registers `Name=org.freedesktop.Notifications`, `Exec=/usr/lib/xfce4/notifyd/xfce4-notifyd`, `SystemdService=xfce4-notifyd.service`; a second service file registers `org.xfce.Notifyd`. `busctl --user status org.freedesktop.Notifications` showed the daemon running. No test notification was sent. |
| Notification helper | `/usr/bin/notify-send` is libnotify `0.8.9`; `--help` lists `--urgency`, `--expire-time`, `--app-name`, `--icon`, `--app-icon`, `--category`, `--transient`, `--hint=TYPE:NAME:VALUE`, `--print-id`, `--replace-id`, `--wait`, and `--action`. With a deliberately nonexistent session-bus address, `-h string:desktop-entry:org.example.pscku` and `-h int:value:50` passed option parsing and reached the connect stage (exit 1); no notification was displayed. |
| xfce4-notifyd features | XFCE documentation reports implementation of most Notification Spec 1.3 [2]; `xfce4-notifyd` preferences include Do Not Disturb, notification log, per-application mute/urgent/log settings, honor application timeout, "Show text with percent values", and a panel plugin [3][6]. |
| Icons/themes | `xfconf-query -c xsettings -p /Net/ThemeName` returned `Adwaita`; `/Net/IconThemeName` returned `elementary`. `elementary` inherits `Adwaita`; `Adwaita` inherits `AdwaitaLegacy,hicolor`. Standard names (`dialog-information`, `dialog-warning`, `dialog-error`, `dialog-password`, `system-software-install`, `system-software-update`, `package-x-generic`) were present in installed themes (including AdwaitaLegacy, elementary, HighContrast). |
| Panel tray | `xfce4-panel` includes `systray` (`libsystray.so`); XFCE documentation says StatusNotifier support was integrated into the panel systray for XFCE 4.15 and the standalone statusnotifier plugin is deprecated [23]. Local strings in `libsystray.so` include `org.kde.StatusNotifierItem` and `StatusNotifierWatcher`. The `xfce4-notifyd` panel plugin (`libnotification-plugin.so`) is separate. |
| Polkit agent | `xfce4-session 4.20.4-1` depends on `polkit-gnome 0.105-12` on this Arch host and owns `/etc/xdg/autostart/xfce-polkit-gnome-authentication-agent-1.desktop` (`OnlyShowIn=XFCE`, `Exec=/usr/lib/polkit-gnome/polkit-gnome-authentication-agent-1`, `NoDisplay=true`). A `polkit-gnome` agent process was running. `xfce-polkit` was absent and not found in the local sync database; no custom policy was installed for pscku. `/usr/share/polkit-1/actions/org.freedesktop.policykit.policy` contains `org.freedesktop.policykit.exec`. |
| Desktop/MIME/accessibility | `/usr/share/applications`, `/usr/share/mime`, `/usr/share/icons/hicolor` exist; `desktop-file-validate` supports Desktop Entry 1.5. `at-spi2-core` is installed and `/usr/share/dbus-1/services/org.a11y.Bus.service` registers `org.a11y.Bus`. No existing `pscku` desktop entry or icon was present. A search of `/usr/share/mime` found no Arch package MIME rule (only `application/x-xar:*.pkg`). |

The host also has non-XFCE test/other-session packages (for example
`polkit-kde-agent`, `hyprpolkitagent`, `xdg-desktop-portal-hyprland`). Those were
not treated as XFCE defaults; the XFCE-specific findings above rely on the
`xfce4-*` packages and their own files.

## 3. Integration touchpoints

### 3.1 Session identity and environment

- Existing X11/XFCE detection logic remains authoritative: read process
  environment only; require a valid `DISPLAY`; recognize XFCE in colon-separated
  `XDG_CURRENT_DESKTOP` tokens or fallback `DESKTOP_SESSION=xfce`; exclude Wayland
  markers unless explicitly overridden [21]. `XDG_CURRENT_DESKTOP` is defined as
  a colon-separated desktop list by the Desktop Entry and MIME Apps specifications
  [10][12].
- XFCE uses the XDG Base Directory Specification for data/configuration and
  `$XDG_CONFIG_DIRS/autostart/` for session autostart entries [16]. `XDG_DATA_DIRS`
  supplies installed desktop entries, icons, MIME files, and D-Bus service files;
  `XDG_CONFIG_HOME` is the user override location [24].
- D-Bus session connectivity is represented by `DBUS_SESSION_BUS_ADDRESS`; the
  notification daemon is a well-known name on the session bus, and the system bus
  carries polkit authority/agent-helper traffic [7][25]. Do not connect to or
  introspect either bus during environment-only session detection; a stale or
  missing bus is handled as a runtime helper failure [22].
- `XDG_RUNTIME_DIR` is a user-private `0700` runtime directory; forward it (and the
  session bus address) to GUI helpers, but never create/replace sockets or files in
  it [24].

### 3.2 Notifications (`org.freedesktop.Notifications`)

The stable integration is the freedesktop Desktop Notifications D-Bus interface
at `org.freedesktop.Notifications`; `notify-send` is the CLI client used by pscku
[1][2][26]. On the verified host, `xfce4-notifyd` registers that name via a D-Bus
service file and a systemd user unit [2][25].

Concrete touchpoints and constraints:

- **Application identity:** set `--app-name=pscku` and pass the standard
  `desktop-entry` hint identifying the installed desktop file ID (without the
  `.desktop` suffix) [1][2][10]. `xfce4-notifyd` uses `desktop-entry` to identify
  the application in settings/log and to retrieve its icon when no icon is
  supplied [2]. Exact desktop ID must be finalized with the desktop entry (for
  example a reverse-DNS ID such as `org.example.pscku`); keep the two values
  identical.
- **Icons:** use either the installed `pscku` hicolor icon or standard freedesktop
  icon names from the Icon Naming Specification, such as `dialog-information`,
  `dialog-warning`, `dialog-error`, and `dialog-password` [1][27][28]. Do not use
  GTK stock IDs as notification icon names; the spec expects a theme icon name,
  `file://` URI, or (per xfce4-notifyd) an absolute path [1][2].
- **Urgency and expiry:** use the urgency values 0/1/2 (`low`/`normal`/`critical`)
  [1]. `xfce4-notifyd` treats low and normal the same, makes critical
  non-expiring and shown even during Do Not Disturb unless disabled per
  application, and only honors the client `expire_timeout` when the user enables
  that preference [2][3]. Therefore notification visibility is never a completion
  or acknowledgement signal; retain existing pscku caps and one-critical-per-
  transaction rule [21].
- **Transient vs logged:** the `transient` hint means “do not store in the
  notification log” on `xfce4-notifyd` [2]. Use it for intermediate/progress
  updates only; final completion and error notifications should remain non-
  transient so XFCE users who enable the notification log can review them [3].
- **Unsupported/optional features:** `xfce4-notifyd` does not support the
  `category`, `resident`, `x`/`y`, `body-images`, or `persistence` features;
  `actions` and `body-markup` are supported, but notification actions require
  `notify-send --wait`/`--action` and block until user action [1][2][26]. The
  existing contract deliberately excludes actions and `--wait`; keep that for the
  MVP and never use `--wait` as a completion mechanism [21].
- **Body markup:** `xfce4-notifyd` interprets markup in the body (summary is plain
  text) and strips unsupported tags [2]. Prefer plain text and escape/neutralize
  markup-significant characters in package-derived text so arbitrary package
  metadata cannot change rendering; sanitize control characters and truncate as
  required by the existing contract [21].
- **Privacy/persistence:** `xfce4-notifyd` can persist notifications in its log and
  display them on screen/lock screen. Treat notification text as public session
  data; never include passwords, credentials, full environment dumps, or
  unsanitized stderr in summary/body [2][21][22].

### 3.3 Progress reporting

- **Standard protocol:** Notification Spec 1.3 defines no progress/value hint
  [1][5]. `xfce4-notifyd` documents an additional `int32` hint named `value`
  (percentage 0-100) that renders a progress bar; action buttons are not shown with
  it, and summary/body are shown only when “Show text with percent values” is
  enabled [2][3][6]. This is an XFCE daemon extension, not a freedesktop guarantee.
- **Shell shape verified by docs:** `notify-send -h int:value:50 -i <icon>
  "Summary"` is the documented XFCE example [6]; libnotify 0.8.9 accepted
  `-h int:value:50` up to the D-Bus connect stage on this host.
- **Recommended progress contract:** primary progress is the CLI's normal terminal
  output. For the desktop, maintain at most one notification per transaction,
  using `--print-id` (or equivalent captured ID) and `--replace-id` to update it
  [1][26]; use `--transient` for progress updates and bounded `--expire-time`;
  throttle updates (for example, not more than once per second or per meaningful
  percent change) and never spawn `notify-send` once per package. Emit only
  progress that is actually known; if pacman progress cannot be parsed reliably,
  emit start and final states rather than synthetic percentages.
- **Important XFCE caveat:** when the `value` hint is active, `xfce4-notifyd` may
  display only an icon and a progress bar (hiding the summary/body) unless the user
  enabled “Show text with percent values” [2][3]. That is both an information and
  accessibility risk. Prefer a text-based lifecycle notification by default and
  enable `value` progress only as a tested, opt-in enhancement (see MVP list).
- **Closing/withdrawing:** the protocol defines `CloseNotification` [1], but
  `notify-send 0.8.9` exposes no close-by-id option (help lists `--replace-id`,
  `--print-id`, `--id-fd`, not close) [26]. A stdlib-only Go design has no D-Bus
  client, so MVP cancellation/cleanup relies on bounded expiry or replacing the
  notification with a final state; a direct D-Bus client is not in the MVP.
- **Avoid `zenity --progress`:** zenity 4.2.2 lists `--progress` [29], but a
  separate long-lived progress window duplicates helper lifecycle, can steal focus,
  and introduces another failure path. Do not use it as the default desktop
  progress mechanism.

### 3.4 Key user-experience flows

All flows assume the desktop adapter is enabled and helpers are present; on any
desktop failure, package behavior and CLI exit status are unchanged [21][22].

| Flow | Proposed UX and touchpoints |
| --- | --- |
| **Progress (long operation)** | Terminal shows normal pacman/pscku progress. Optionally show one `transient` desktop notification with a stable title and phase-level text; if using the XFCE `value` extension, update via `--replace-id` and throttle. Do Not Disturb/mute may hide it; critical urgency is not used for ordinary progress [2][3]. |
| **Completion (success)** | CLI prints authoritative result and exits 0. Send one best-effort, non-transient notification with `dialog-information`, low/normal urgency, fixed expiry, `desktop-entry` hint, and sanitized summary/body (for example “pscku: upgrade complete” plus counts/duration that are known). It can be retained in the XFCE notification log if enabled [2][3]. Do not require user interaction or treat display as acknowledgement [1][21]. |
| **Error (package/transaction failure)** | CLI reports full error to terminal/stderr and exits nonzero. Send one non-transient notification with `dialog-error` and normal urgency, containing a bounded, sanitized summary and error classification/exit code. Reserve `critical` urgency for a failed/interrupted privileged transaction that needs immediate attention (at most one per transaction); on XFCE critical can bypass Do Not Disturb and does not expire, so use sparingly [1][2][21]. Never paste raw stderr that may contain secrets or terminal escape sequences. |
| **Authentication (elevation)** | With the recommended `sudo -A` askpass path, pscku sets its fixed trusted `SUDO_ASKPASS` helper, which calls fixed `zenity --password`; the password travels only over the helper/sudo pipe, never argv/env/log/notification [21]. With the opt-in `pkexec` path, the session's polkit agent (on this host `polkit-gnome`, autostarted by `xfce4-session`) displays the authentication dialog; `pkexec --disable-internal-agent` avoids an unexpected text agent [7][8][21]. Prompt once; do not chain backends or retry automatically after cancel. |
| **Authentication canceled/timeout** | zenity cancel (exit 1) and timeout (exit 5) or polkit dismissal (`pkexec` 126) map to typed canceled/auth errors; no second prompt, no secret emitted, no elevation fallback [21][29][30]. If a progress notification existed, replace it with a final “canceled” state or let it expire; never claim success. |
| **Cancellation during mutation** | User interrupt/terminal signal is handled through the terminal/pacman foreground process per the runtime contract; pscku does not `SIGKILL` an active package transaction [22]. Update/close the desktop notification best-effort with “canceled/interrupted” and preserve pacman's status; notifications themselves are passive and dismissing a bubble is not an operation-cancel control. |
| **Missing desktop service** | No `notify-send`, no session bus, no daemon, timeout, or nonzero helper status silently skips the notification/diagnostic only; package operation continues and CLI output remains complete [21][22]. No fallback to `xmessage`, `zenity --notification`, or other daemons inside the X11 milestone unless the separate Wayland fallback contract is explicitly selected [21][22]. |

### 3.5 Tray/status surfaces

- XFCE's panel systray now includes StatusNotifierItem/AppIndicator support
  integrated since XFCE 4.15 (the old `xfce4-statusnotifier-plugin` is deprecated)
  [23]; the local `libsystray.so` contains the `org.kde.StatusNotifierItem` /
  `StatusNotifierWatcher` interface strings. `xfce4-notifyd` also ships a panel
  plugin for Do Not Disturb and the notification log [2].
- **MVP decision:** pscku does not create a StatusNotifierItem, tray icon, panel
  plugin, or D-Bus service. A persistent item requires a long-lived process/D-Bus
  service and is outside the one-shot CLI lifecycle and no-daemon architecture
  [22]. The notification log and terminal/exit status are the status surfaces in
  the MVP.
- A future tray/status feature would require a separate unprivileged component,
  D-Bus object lifetime, icon/menu theming, and a lifecycle/security review; it
  must not be added incrementally to the one-shot command [22]. `org.freedesktop.portal.Notification`
  is aimed at sandboxed apps, cannot tell the sender whether a notification was
  presented, and is not a replacement for the notification daemon or a tray
  [31][22].

### 3.6 Polkit prompts and elevation

- Polkit separates the system-bus Authority (`polkitd`), per-session
  Authentication Agents (normally supplied by the desktop environment), actions
  declared in `/usr/share/polkit-1/actions/*.policy`, and authorization rules
  [7]. Applications without a desktop session may use a text listener or
  `pkttyagent` [7]; pscku does not auto-launch an agent or silently switch to a
  text prompt inside the X11 adapter.
- On this Arch/XFCE host, `xfce4-session` requires `polkit-gnome` and autostarts
  `/usr/lib/polkit-gnome/polkit-gnome-authentication-agent-1` with `OnlyShowIn=XFCE`
  [8]; the agent was running. `xfce-polkit` is an alternative package and was
  absent on this host; no assumption should be made that every minimal/derivative
  XFCE install has any particular agent [7][21]. Do not hardcode
  `polkit-gnome` in pscku; let polkit routing select the registered session agent.
- `pkexec` invokes the `org.freedesktop.policykit.exec` action present on the host;
  exit `126` means authentication was dismissed and `127` means denied/agent or
  authentication unavailable/other error, while success propagates the program's
  exit code [21][30]. If no agent is usable, fail with typed actionable guidance;
  never retry through another credential mechanism after a prompt or dismissal
  [21].
- **No custom pscku polkit action in the MVP.** A custom action would require
  installing a root-owned namespaced `.policy` file with localized message,
  defaults, and an icon name [7]; it is unnecessary for the `pkexec` path and
  adds packaging/policy surface. Revisit only if a dedicated privileged mechanism
  is introduced and reviewed separately [22].
- Authentication dialogs are owned by zenity or the session agent; their GTK/Qt
  theme, keyboard behavior, and accessibility follow that implementation, not
  pscku. pscku must not inject `GTK_THEME`, `QT_STYLE_OVERRIDE`, or accessibility
  disabling variables to alter them (the only documented exception is the forced
  X11 `GDK_BACKEND=x11` behavior from the X11 contract) [21].

### 3.7 Desktop entry and file-manager integration

**Desktop entry (installation-time asset, not created in this task):**

- Install under `/usr/share/applications/<desktop-id>.desktop`, following Desktop
  Entry Specification file naming: use a reverse-DNS filename such as
  `org.example.pscku.desktop`; the desktop file ID is the path relative to the
  applications directory with `/` converted to `-` (for example
  `org.example.pscku.desktop`, or `vendor/pscku.desktop` becoming
  `vendor-pscku.desktop`) [10]. Use the same ID (without
  `.desktop`) for the notification `desktop-entry` hint and for any future
  D-Bus activation name [1][10].
- Recommended baseline keys (to be finalized with the CLI contract):
  `Type=Application`, `Version=1.5`, localized `Name`/`Comment`/`GenericName`,
  `TryExec=/usr/bin/pscku`, `Exec=/usr/bin/pscku`, `Icon=pscku`,
  `Terminal=true`, `Categories=System;PackageManager;`, and `Keywords`.
  `PackageManager` is an additional category related to `Settings`; `System` is a
  main category, so `System;PackageManager;` is valid [11].
- **`Terminal=true`** means the launcher is responsible for starting the user's
  preferred terminal; on XFCE this is handled by the desktop/exo/garcon
  infrastructure, not by hardcoding `xfce4-terminal` [10][32]. The desktop file
  should still have a sane default invocation once the CLI defines its
  no-argument interactive behavior; until then a visible menu entry may show help
  and exit immediately, so coordinate the entry's visibility/`NoDisplay` with the
  CLI contract.
- **Do not set `DBusActivatable=true`** unless pscku later implements a
  long-lived `org.freedesktop.Application` service named by the reverse-DNS
  desktop ID at the corresponding object path [10]. A one-shot CLI without that
  service should keep the default (`false`) and provide `Exec=`.
- **Optional desktop actions** (`Actions=...`, `[Desktop Action ...]` with
  `Name`/`Exec`) are only appropriate for general, safe launcher actions that make
  sense outside the application; destructive/package-mutating actions should not
  be exposed as quicklist actions without explicit confirmation [10]. Field codes
  (`%f`, `%U`, `%i`, `%c`, `%k`, etc.) are expanded by the launcher; use them only
  where the CLI genuinely handles file/URL arguments, never inside quoted
  arguments, and never embed user data in `Exec` [10].
- Validate the installed file with `desktop-file-validate` (available, supports
  Desktop Entry 1.5 on the host) and refresh desktop/icon caches through normal
  packaging hooks at build/install time; these are implementation steps, not
  performed here [10][13].

**File-manager/Thunar association:**

- Thunar, XFCE launchers, and Application Finder use `.desktop` files and XDG MIME
  associations; `.desktop` files can be dragged to XFCE panel launchers and field
  codes are expanded by the launcher [32][33]. Package installation should only
  install static data under `/usr/share`; do not write user configuration.
- MIME associations are resolved by the MIME Apps Specification across
  `$XDG_CONFIG_HOME/<desktop>-mimeapps.list`, `$XDG_CONFIG_HOME/mimeapps.list`,
  `$XDG_CONFIG_DIRS/...`, and `$XDG_DATA_DIRS/applications/...`; the default
  application is chosen from `[Default Applications]` and only if the desktop file
  is associated with that type [12]. For XFCE, the desktop-specific file is
  `$XDG_CONFIG_HOME/xfce-mimeapps.list` [12]. Users can change defaults via XFCE
  Preferred Applications or their MIME-apps configuration; pscku must not silently
  claim the default handler or rewrite `mimeapps.list`.
- **Local package files are deferred.** The host's shared-mime-info `2.5.1` has no
  Arch package MIME type/glob (only `application/x-xar:*.pkg`); if a later CLI
  feature opens/installs local `.pkg.tar.*` files, the package must add a
  shared-mime-info definition and declare `MimeType=` in the desktop entry, with
  the type name coordinated as a static application MIME type [14][10]. No MIME
  XML is proposed as an MVP asset.
- **Thunar custom actions are user-owned.** XFCE custom actions are configured
  through the Thunar `thunar-uca` dialog and stored in the user's configuration
  [15]; pscku should document optional examples (if useful) but never install or
  modify `uca.xml`. Prefer a standard desktop entry/MIME association so the same
  integration works across file managers.
- **Opening a file manager/log folder** should happen only on an explicit user
  action. `xdg-open`/`exo-open` can open a validated local path or URL with the
  preferred handler (local `exo-open --launch` supports WebBrowser, MailReader,
  FileManager, TerminalEmulator) [32], but pscku should not automatically launch a
  browser/file manager as a side effect of a package operation. The freedesktop
  `org.freedesktop.FileManager1` interface (`ShowFolders`, `ShowItems`,
  `ShowItemProperties` at `/org/freedesktop/FileManager1`, `file://` URIs) is an
  optional future integration [34]; its spec implementation list only names
  Nautilus and Dolphin, although the local Thunar binary contains interface
  strings. Treat it as best-effort/optional, not an MVP dependency, and be aware
  that a stdlib-only Go client would need a D-Bus implementation or an external
  helper.

### 3.8 Theming and icon portability

- **Icon lookup:** the Icon Theme Specification searches the current theme,
  inherits parent themes, then falls back to `hicolor`; application icons belong
  in `hicolor` (at least a 48x48 PNG, optionally SVG and other sizes) [13]. Install
  `pscku` in `$XDG_DATA_DIRS/icons/hicolor/.../apps` and use `Icon=pscku` in the
  desktop entry and notification `--icon=pscku` where a brand icon is desired
  [1][10][13]. For semantic status, use standard Icon Naming names such as
  `dialog-information`/`dialog-warning`/`dialog-error`/`dialog-password`
  [27][28].
- **Theme inheritance is expected to vary.** On the host, `elementary` inherits
  `Adwaita`, which inherits `AdwaitaLegacy,hicolor`; the standard dialog icons
  were found in installed themes. Do not assume a specific theme is present or
  copy icons into a private theme; the fallback chain and `hicolor` are the
  contract [13].
- **GTK/notification theming:** `zenity` and `xfce4-notifyd` use the active GTK
  theme; `xfce4-notifyd`'s `Default` notification theme takes its style from the
  GTK theme, while user-selected/third-party notification themes can override
  colors [6]. pscku must not ship a notification theme or write xfconf/xsettings
  (`/Net/ThemeName`, `/Net/IconThemeName` are read-only user settings on this host
  [35]) or hardcode colors in desktop markup. Use the helpers' native theme and
  standard widgets.
- **Dark/high-contrast and symbolic icons:** standard themes (including
  HighContrast on this host) supply contrast-appropriate versions; because
  notification icons are theme references, do not resolve them to arbitrary paths
  or assume a fixed palette [13][28]. Urgency/status must remain understandable
  from text, not solely from icon color.
- **CLI output:** terminal colors/ANSI styling should be disabled when not a TTY,
  respect `TERM=dumb` and the no-color convention where applicable, and never be
  the only indicator of success/failure; this is separate from GTK helper theming.

### 3.9 Accessibility

- **Use accessible toolkit components:** zenity (GTK) and the session's polkit
  agent expose GTK/Qt accessibility through the freedesktop AT-SPI2 stack; on this
  host `at-spi2-core` and the `org.a11y.Bus` session service are present [17][18].
  XFCE's Accessibility settings can enable Assistive Technologies so
  `xfce4-session` loads the required GTK modules for communication with Orca
  [19][20]. pscku should not build custom non-toolkit dialogs for MVP.
- **Preserve the environment needed for AT-SPI:** keep the session D-Bus address
  and runtime directory in sanitized helper environments [21][24]; do not set
  `NO_AT_BRIDGE=1` or strip accessibility-related session variables. The existing
  contract deliberately drops `GTK_MODULES` from sanitized child environments for
  code-injection hardening [21]; modern GTK3 integrates its AT-SPI bridge in the
  toolkit stack, but legacy setups may still rely on the `GTK_MODULES` workaround.
  Verify helper accessibility
  with Orca/AT-SPI in an integration test before expanding or narrowing the
  allowlist, and document the tradeoff [17][21].
- **Notification content:** keep summary/body meaningful without the icon; avoid
  icon-only notifications (`x-canonical-private-icon-only` is an xfce4-notifyd
  extension and is not appropriate for status/errors) [2]. Avoid `value`-only
  progress where summary/body are hidden unless the user enabled text with
  percent values; provide a text final notification [2][3]. If actions are ever
  added, the Notification Spec says action icons use localized labels for
  accessibility and require server capability checks [1].
- **Keyboard and timing:** zenity and polkit agent dialogs support keyboard
  dismissal/entry; do not add global grabs or focus-stealing windows. Review the
  proposed 120-second `zenity --timeout` against users needing more time
  (slow keys/switch access); make timeout behavior configurable or generous rather
  than surprising users with automatic cancellation [19][21]. Do not auto-retry
  after cancel/timeout [21].
- **Localization and motion:** forward locale variables in helper environments
  [21]; GTK handles RTL/translations. pscku adds no animations; `xfce4-notifyd`
  animations depend on the user's compositor/preferences/theme and remain under
  user control [3][6].

### 3.10 Missing-service behavior and headless/non-XFCE fallbacks

| Situation | Required behavior |
| --- | --- |
| No X11/XFCE session detected (TTY, SSH, CI, service, non-XFCE desktop) | Existing X11 adapter stays disabled unless explicitly overridden (`desktop-unsupported`, `no-display`, `wayland-excluded`, etc.) [21]. Notifications become silent no-ops; no D-Bus probing during detection; package operations proceed. |
| `DISPLAY` missing or invalid | No GUI helper spawn; CLI/TTY operation continues; never hang waiting for a dialog [21][22]. |
| No `DBUS_SESSION_BUS_ADDRESS` or unreachable session bus | `notify-send`/notification attempt fails; treat as skipped/non-fatal, do not attempt to start a bus, daemon, or portal [21][22]. |
| `xfce4-notifyd` not installed or D-Bus name unowned | Notification helper fails or bus activation fails; skip notification. Do not call `/usr/lib/xfce4/notifyd/xfce4-notifyd` directly, do not run `systemctl --user start`, and do not mutate xfconf [2][3]. |
| `notify-send` missing/non-executable | Typed `tool-missing` diagnostic at debug level; no alternate notification binary in the X11 milestone [21]. |
| `zenity` missing or cannot open display | Authentication via the sudo-askpass/zenity path fails with a typed `tool-missing`/`display-unavailable`/spawn error; no xterm, clipboard, shell, or automatic backend fallback inside the X11 adapter [21]. |
| No graphical polkit agent when `pkexec` selected | `pkexec` failure maps to typed auth unavailable/denied (exit 127); do not spawn a pscku agent or switch credential backend after an authentication attempt [7][21]. |
| Non-XFCE X11 (GNOME, KDE, i3, etc.) | Generic freedesktop assets (notify-send, desktop entry, hicolor icon, zenity) remain portable, but XFCE-specific assumptions (xfconf/xfsettings, Thunar, notifyd extensions) must not be used. X11-XFCE auto-detection remains disabled unless explicitly overridden [21]. |
| Wayland/XWayland | Covers the separate Wayland milestone and its fallback chain [22]; `XDG_CURRENT_DESKTOP=XFCE` is not a protocol detector, and XWayland `DISPLAY` does not make the session native X11 [22]. |
| Headless interactive auth | If a CLI-level TTY fallback is selected, it uses `/dev/tty` only, with echo disabled and no stdin/environment password read; if no controlling terminal exists, fail clearly instead of hanging [22]. This is distinct from the X11 milestone's no-fallback adapter rule [21]. |
| Malformed/stale session variables | Treat environment variables as untrusted hints; runtime helper failure leads to degradation per the rules above; never trust `PATH`, inherited `SUDO_ASKPASS`, `LD_PRELOAD`, or other injection variables [21][22]. |
| User Do Not Disturb / muted application | Operation still succeeds; notification may be hidden (except `critical` when allowed by `xfce4-notifyd`) [2][3]; terminal output and exit status remain authoritative. |

## 4. Priority list for implementation

### P0 — MVP (required for XFCE/freedesktop baseline)

1. **Keep desktop behavior side-channel only:** no new daemon, tray/StatusNotifier
   item, panel plugin, D-Bus service, portal dependency, custom polkit action, or
   new runtime package requirement; capability failures never change package
   results [21][22].
2. **Notification helper contract:** fixed `/usr/bin/notify-send` resolution (or
   injected test path in tests only), sanitized child environment, separate argv
   (no shell), `--` before user/package positional arguments, `--app-name=pscku`,
   fixed urgency/expiry mapping, bounded timeout, `desktop-entry` hint aligned with
   the installed desktop ID, standard icon names/`pscku`, plain-text sanitization,
   and no `--wait`/`--action` [1][2][21][26].
3. **Notification state UX:** completion, error, cancellation/timeout, and optional
   start messages as defined in section 3.4; progress updates transient and
   non-transient final messages; no synthetic progress; dismiss/notification
   failure is not cancellation or success [1][2].
4. **Elevation integration:** retain the deterministic `sudo` askpass + zenity
   default and explicit `pkexec` option from the X11 contract; rely on the
   session's polkit agent for `pkexec`; map cancel/timeout/126/127 and never
   chain credential backends or spawn an agent [7][21][30].
5. **Desktop entry + icon asset plan:** reverse-DNS desktop file with
   `Terminal=true`, `Categories=System;PackageManager;`, `Icon=pscku`;
   `pscku` in `hicolor` at 48x48 and scalable sizes; validate/refresh caches at
   packaging time; ensure notification `desktop-entry` hint matches the desktop
   ID [1][10][11][13].
6. **Theme/accessibility invariants:** use GTK helpers and standard icon names,
   no custom notification theme, no xfconf writes, plain text plus meaningful
   summary/body, preserve session-bus/runtime env for AT-SPI, never set
   `NO_AT_BRIDGE=1`, and review dialog timeouts [6][13][19][21].
7. **Degradation/fallback tests:** extend the existing fakebin matrix with
   missing `notify-send`, failing/nonexistent D-Bus, missing daemon, missing
   `zenity`, missing agent (pkexec 127), headless/no terminal, non-XFCE detection,
   and sanitization/secret-leak assertions. Tests must run without X, D-Bus, or GUI
   helpers [21].

### P1 — Next, after MVP verification

1. **Optional XFCE `value` progress:** only when real progress is available and
   after testing the `xfce4-notifyd` preference behavior (hidden text/accessibility
   impact, `transient`/log behavior, replace-id throttling); keep terminal
   progress authoritative and fall back to text notifications on other daemons
   [1][2][3][6].
2. **Local package MIME association:** if the CLI supports opening local package
   files, add a shared-mime-info definition plus desktop `MimeType=`/argument
   handling and verify Thunar/`gio mime` behavior without touching user
   `mimeapps.list` [10][12][14].
3. **Optional safe desktop actions:** only after CLI actions are defined and
   non-destructive/general-purpose; validate quoting/field codes and
   `desktop-file-validate` [10].
4. **Explicit “open log/folder” action:** invoke `xdg-open`/`exo-open` only on
   explicit user request with validated arguments, or optionally probe
   `org.freedesktop.FileManager1` support without requiring it [32][34].
5. **Accessibility verification enhancement:** run helper/polkit/notifyd checks
   under Orca/AT-SPI if a test environment is available; review whether any
   accessibility-critical variable beyond the current allowlist is needed [17][21].

### P2 — Deferred / out of scope for one-shot CLI

1. **Tray icon / StatusNotifierItem / panel plugin / background update
   checker/daemon:** requires a long-lived component, D-Bus object, lifecycle and
   security review; does not fit the one-shot architecture [22][23].
2. **Direct D-Bus client (Go) for notifications/FileManager1/GetCapabilities/
   CloseNotification:** would break the stdlib-only constraint or require a
   vetted dependency/helper; revisit only with measured benefit and packaging
   review [22].
3. **XDG Desktop Portal integration (Notification/OpenURI/FileChooser/Settings):**
   not needed for an unsandboxed CLI and not a password-prompt mechanism; keep
   out of the default path [22][31].
4. **Custom pscku polkit action/policy:** only with a separately reviewed
   privileged mechanism; `pkexec`'s built-in exec action is sufficient for the
   current design [7][22].
5. **Notification actions / interactive buttons / custom themes:** `--wait` and
   actions introduce blocking/interaction and activation-token requirements; user
   themes are user-controlled and should not be overridden [1][2][6].

## 5. Open questions and limitations

- **At the 2026-12-20 research baseline the repository was research-only and contained no pscku product code.** v0.2.0 implements only the narrowed CLI subset in the status header and no desktop integration, so all UX flows, helper shapes, and priorities remain proposals; no desktop integration was compiled, installed, or exercised.
- **No live GUI or D-Bus notification was sent.** The running `xfce4-notifyd`
  daemon was observed only through read-only service/process checks and XFCE
  documentation; `notify-send` hint syntax was checked only up to a deliberately
  nonexistent session bus (no user-visible notification). Actual XFCE rendering,
  notification log, Do Not Disturb, and progress-bar preferences remain to be
  verified in an isolated integration test/session.
- **XFCE packaging varies.** On this Arch host `xfce4-session` depends on
  `polkit-gnome`, but minimal/other distributions may have no graphical agent or
  may use `xfce-polkit`/another agent; `xfce-polkit` was not present and was not
  available in the local sync database. Do not bake this host's package graph into
  pscku.
- **The XFCE `value` progress hint is non-standard and presentation-dependent.**
  It is not advertised through `GetCapabilities`, hides summary/body by default
  unless “Show text with percent values” is enabled, and is not available on other
  notification servers; progress calculations elsewhere in the implementation may
  not be reliable from pacman output.
- **`notify-send` limitations:** no close-by-id option is exposed by the installed
  CLI; `--wait`/`--action` imply waiting and are excluded; a direct D-Bus client
  is outside the stdlib-only v1 design. Cancellation therefore replaces/expires
  notifications rather than guaranteeing immediate withdrawal.
- **Exact desktop ID and `desktop-entry` hint spelling** depend on the project's
  chosen reverse-DNS identifier and CLI packaging, and must be kept consistent
  across the `.desktop` file, notification hints, and any future D-Bus activation
  [1][10]. The `-h string:desktop-entry:<id>` form was accepted by libnotify's
  option parser on the host but has not been validated against a live daemon here.
- **Desktop entry default invocation** depends on the CLI contract: a menu entry
  that opens a terminal and immediately exits is poor UX unless the CLI defines a
  sensible no-argument interactive action. Keep the entry's `NoDisplay`/command
  decision coordinated with that contract.
- **Accessibility was not tested with Orca/AT-SPI.** The existing security
  sanitization drops `GTK_MODULES`; modern GTK uses a built-in AT-SPI bridge, but
  legacy accessibility setups need an integration check before changing the
  allowlist [17][21].
- **File-manager MIME type naming** for Arch packages is deferred; the host's
  shared-mime-info database has no existing Arch package type to reuse, and
  inventing a public MIME type requires coordination with shared-mime-info naming
  conventions [14].

## 6. Sources

All web sources accessed **2026-12-20**. Local package/file/command observations are
from the same date and are marked as such in sections 2 and 3; they are not
substitutes for the normative specifications.

1. Freedesktop.org, *Desktop Notifications Specification*, Version 1.3
   (2024-08-18): introduction, categories, urgency, hints, icons/images, and
   D-Bus protocol (`org.freedesktop.Notifications`):
   <https://specifications.freedesktop.org/notification-spec/latest/> and
   <https://specifications.freedesktop.org/notification-spec/latest/protocol.html>
   (accessed 2026-12-20).
2. XFCE Documentation, *xfce4-notifyd — Specification implementation* (server
   capabilities, hints including the `value` extension and `desktop-entry`,
   markup, methods/signals):
   <https://docs.xfce.org/apps/xfce4-notifyd/spec> (accessed 2026-12-20).
3. XFCE Documentation, *xfce4-notifyd — Settings Dialog* (Do Not Disturb,
   percent-value behavior, log, per-application settings):
   <https://docs.xfce.org/apps/xfce4-notifyd/preferences> (accessed 2026-12-20).
4. XFCE Documentation, *xfce4-notifyd — Xfce Notification service* (daemon
   overview, panel plugin, log/DND):
   <https://docs.xfce.org/apps/notifyd/start> (accessed 2026-12-20).
5. Freedesktop.org, *Desktop Notifications Specification — Hints* (standard hints
   table; no standard progress hint):
   <https://specifications.freedesktop.org/notification-spec/latest/hints.html>
   (accessed 2026-12-20).
6. XFCE Documentation, *xfce4-notifyd — Creating a Notification Theme*
   (`Default` theme/GTK theme relationship, `notify-send -h int:value:50`
   example, CSS selectors):
   <https://docs.xfce.org/apps/xfce4-notifyd/theming> (accessed 2026-12-20).
7. Freedesktop.org Polkit manual, `polkit(8)` (authority, per-session
   authentication agents, actions/policy XML, non-desktop text listener):
   <https://polkit.pages.freedesktop.org/polkit/polkit.8.html> (accessed
   2026-12-20).
8. Local Arch Linux package metadata/files (read-only): `pacman -Qi xfce4-session`,
   `pacman -Ql xfce4-session`, and
   `/etc/xdg/autostart/xfce-polkit-gnome-authentication-agent-1.desktop`; verified
   2026-12-20.
9. Local Arch Linux package/process observations (read-only): `polkit-gnome` agent
   process, `/usr/lib/polkit-gnome/polkit-gnome-authentication-agent-1`,
   `xfce4-session` dependency `polkit-gnome`, and absence of `xfce-polkit` in the
   local sync database; verified 2026-12-20.
10. Freedesktop.org, *Desktop Entry Specification*, Version 1.5 (2020-04-27):
    file naming/desktop file IDs, recognized keys (`Terminal`, `Icon`, `MimeType`,
    `Categories`, `Actions`, `DBusActivatable`, `StartupNotify`), `Exec` field
    codes, MIME type registration, additional actions, and D-Bus activation:
    <https://specifications.freedesktop.org/desktop-entry-spec/latest/>,
    <https://specifications.freedesktop.org/desktop-entry-spec/latest/file-naming.html>,
    and <https://specifications.freedesktop.org/desktop-entry-spec/latest/exec-variables.html>
    (accessed 2026-12-20).
11. Freedesktop.org, *Desktop Menu Specification*, Version 1.1 (2016-08-20),
    main and additional categories (`System`, `PackageManager`, `Settings`):
    <https://specifications.freedesktop.org/menu-spec/latest/> and
    <https://specifications.freedesktop.org/menu-spec/latest/additional-category-registry.html>
    (accessed 2026-12-20).
12. Freedesktop.org, *Association between MIME types and applications*
    (mimeapps.list lookup order including `$desktop-mimeapps.list`, default
    application algorithm), Version 1.0.1:
    <https://specifications.freedesktop.org/mime-apps-spec/latest/>,
    <https://specifications.freedesktop.org/mime-apps-spec/latest/file.html>, and
    <https://specifications.freedesktop.org/mime-apps-spec/latest/default.html>
    (accessed 2026-12-20).
13. Freedesktop.org, *Icon Theme Specification*, Version 0.13 (2013-07-02)
    (lookup/inheritance, `hicolor` fallback, application icon installation):
    <https://specifications.freedesktop.org/icon-theme-spec/latest/> (accessed
    2026-12-20).
14. Freedesktop.org, *Shared MIME-info Database Specification*, Version 0.21
    (2018-10-02), and local `/usr/share/mime` inspection:
    <https://specifications.freedesktop.org/shared-mime-info-spec/latest/>
    (accessed 2026-12-20).
15. XFCE Documentation, *Thunar — Custom Actions* (user-configured `thunar-uca`
    actions and field codes):
    <https://docs.xfce.org/xfce/thunar/custom-actions> (accessed 2026-12-20).
16. XFCE Documentation, *xfce4-session — Advanced Topics* (XDG Base Directory
    behavior, `$XDG_CONFIG_DIRS/autostart/`):
    <https://docs.xfce.org/xfce/xfce4-session/advanced> (accessed 2026-12-20).
17. Freedesktop.org Wiki, *Accessibility* (AT-SPI2, GTK/ATK/at-spi stack):
    <https://www.freedesktop.org/wiki/Accessibility/> (accessed 2026-12-20).
18. Local Arch Linux observation (read-only): `at-spi2-core 2.62.2-1` and
    `/usr/share/dbus-1/services/org.a11y.Bus.service`; verified 2026-12-20.
19. XFCE Documentation, *xfce4-settings — Accessibility* (Assistive Technologies
    enables toolkit/Orca modules; keyboard accessibility options):
    <https://docs.xfce.org/xfce/xfce4-settings/accessibility> (accessed
    2026-12-20).
20. XFCE Documentation, *xfce4-settings — Appearance* (GTK theme, icon theme,
    icon cache, event sounds, window scaling):
    <https://docs.xfce.org/xfce/xfce4-settings/appearance> (accessed 2026-12-20).
21. Repository research, `docs/research/x11-xfce.md` (X11/XFCE desktop contract:
    session detection, notify-send/zenity/pkexec/sudo askpass, sanitization,
    fakebin matrix, no-fallback rules), dated 2026-12-20.
22. Repository research, `docs/research/wayland.md` and
    `docs/research/minimal-runtime.md` (Wayland/TTY fallback contract, one-shot
    architecture, no daemon, dependency/packaging constraints), dated 2026-12-20.
23. XFCE Documentation, *xfce4-panel* and *Notification Area* / deprecated
    *Status Notifier Plugin* (systray includes StatusNotifier support since XFCE
    4.15; standalone plugin deprecated):
    <https://docs.xfce.org/xfce/xfce4-panel/start>,
    <https://docs.xfce.org/xfce/xfce4-panel/systray>, and
    <https://docs.xfce.org/panel-plugins/xfce4-statusnotifier-plugin/start>
    (accessed 2026-12-20). Local `strings` inspection of
    `/usr/lib/xfce4/panel/plugins/libsystray.so` (read-only) also showed
    `org.kde.StatusNotifierItem`/`StatusNotifierWatcher`; verified 2026-12-20.
24. Freedesktop.org, *XDG Base Directory Specification*, Version 0.8 (2021-05-08)
    (`XDG_DATA_*`, `XDG_CONFIG_*`, `XDG_STATE_HOME`, `XDG_RUNTIME_DIR` rules):
    <https://specifications.freedesktop.org/basedir-spec/latest/> (accessed
    2026-12-20).
25. Freedesktop.org, *D-Bus Specification*, Version 0.43 (session/system buses,
    bus names, service activation, message types):
    <https://dbus.freedesktop.org/doc/dbus-specification.html> (accessed
    2026-12-20). Local D-Bus service files under `/usr/share/dbus-1/services/`
    and `/usr/lib/systemd/user/xfce4-notifyd.service` verified 2026-12-20.
26. Local Arch Linux `notify-send 0.8.9` (`libnotify 0.8.9-1`) `--help` output and
    option-parsing probes against a nonexistent session-bus address; verified
    2026-12-20. Also `zenity 4.2.2` `--help` option list (`--notification`,
    `--progress`, `--password`); verified 2026-12-20.
27. Freedesktop.org, *Icon Naming Specification*, Version 0.8.90 (2007-08-09)
    (standard status/dialog/application/mime icon names):
    <https://specifications.freedesktop.org/icon-naming-spec/latest/> (accessed
    2026-12-20).
28. Local icon inventory (read-only `find /usr/share/icons`), showing standard
    names in installed themes including `AdwaitaLegacy`, `elementary`,
    `HighContrast`, and `hicolor` inheritance; verified 2026-12-20.
29. Local `zenity 4.2.2` help and the existing X11/XFCE contract (`zenity` exit 1
    cancel, exit 5 timeout, `--timeout` behavior) [21]; verified 2026-12-20.
30. Existing X11/XFCE research's `pkexec`/polkit exit-code contract (126 dismissed,
    127 denied/unavailable/error) [21], consistent with Polkit manual [7] and
    `org.freedesktop.policykit.policy` on the host; verified 2026-12-20.
31. XDG Desktop Portal documentation, *Notification* portal (sandboxed-app
    notification interface, no presentation feedback):
    <https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Notification.html>
    (accessed 2026-12-20).
32. Local `exo-open --help` output (`--launch WebBrowser|MailReader|FileManager|TerminalEmulator`,
    URL handling) and `xdg-open --help`; XFCE launcher/desktop-entry behavior:
    <https://docs.xfce.org/xfce/xfce4-panel/launcher> (accessed 2026-12-20).
33. XFCE Documentation, *xfce4-panel — Launcher* (`.desktop` drag/drop, field-code
    expansion):
    <https://docs.xfce.org/xfce/xfce4-panel/launcher> (accessed 2026-12-20).
34. Freedesktop.org Wiki, *File Manager DBus Interface* (`org.freedesktop.FileManager1`
    methods/object path and listed implementations):
    <https://www.freedesktop.org/wiki/Specifications/file-manager-interface/>
    (accessed 2026-12-20). Local `strings /usr/bin/thunar` (read-only) showed
    `org.freedesktop.FileManager1`, `ShowFolders`, `ShowItems`,
    `ShowItemProperties`; verified 2026-12-20.
35. Local read-only `xfconf-query -c xsettings` observations (`/Net/ThemeName=Adwaita`,
    `/Net/IconThemeName=elementary`) and XFCE `xfconf-query` documentation:
    <https://docs.xfce.org/xfce/xfconf/xfconf-query> (accessed 2026-12-20).
