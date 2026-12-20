# Freedesktop/XFCE Desktop Metadata Research for pscku

**Status:** Research and proposed metadata contract, dated 2026-12-20, historically retained below. **v0.2.0 implementation status:** the v0.2 CLI ships no desktop metadata/assets, `.desktop` entries, icons, AppStream metainfo, D-Bus services, polkit actions, tray/notifications, or GUI/password helpers; it remains a one-shot unprivileged CLI using fixed `/usr/bin/sudo` only. All proposed files and checks below remain deferred design proposals, not installed assets or implemented behavior. No production desktop code, package installation, package transaction, or host configuration change was performed for this research. See [`../usage.md`](../usage.md) for the actual v0.2 CLI surface.

**Scope:** Application identity and reverse-DNS naming, `.desktop` entries and
actions, icons and theming metadata, XDG base-directory placement, AppStream
metainfo, D-Bus service/activation metadata where relevant, polkit policy/action
metadata for a future privileged helper, localization, accessibility metadata, and
deterministic validation/fixture checks.

**Relationship to companion documents:** This document complements
[`xfce-integration.md`](xfce-integration.md), [`x11-xfce.md`](x11-xfce.md),
[`privilege-boundary.md`](privilege-boundary.md), [`config-format.md`](config-format.md),
and [`minimal-runtime.md`](minimal-runtime.md). In particular, it keeps the existing
one-shot, unprivileged CLI architecture: **no pscku daemon, tray item, custom D-Bus
service, or custom polkit action is part of the MVP**. The D-Bus and polkit material
below is a conditional, separately reviewed future contract, not an MVP deliverable.

## 1. Summary and recommendations

1. **Use one owned reverse-DNS application ID everywhere.** The current repository
   does not demonstrate ownership of a project domain. All samples/fixtures here use
   the reserved documentation ID `org.example.pscku`; it must never ship. Before
   release, select one production ID under a domain actually controlled by the
   project. A concrete candidate, **only if `pscku.org` is controlled**, is
   `org.pscku.pscku` (desktop file `org.pscku.pscku.desktop`, notification
   `desktop-entry` hint `org.pscku.pscku`). [1][2][7]
2. **Install static system metadata root-owned under `/usr/share`; never write user
   configuration from packages or package operations.** Do not edit user
   `mimeapps.list`, Thunar `uca.xml`, autostart entries, or xfconf channels. User
   overrides remain the user's responsibility under the XDG Base Directory rules.
   [3][6][12]
3. **Ship one portable `.desktop` entry in the MVP** with `Type=Application`,
   `Version=1.5`, localized `Name`/`GenericName`/`Comment`/`Keywords`, absolute
   `TryExec`/`Exec`, `Icon=pscku`, `Terminal=true`,
   `Categories=System;PackageManager;`, and no `DBusActivatable=true` or `Actions`
   unless the corresponding implementation exists. [1] Coordinate visibility with
   the CLI's no-argument behavior so a menu launch does not just flash a terminal
   and exit.
4. **Install `pscku` in the `hicolor` icon theme** with at least a 48x48 PNG and
   optionally a scalable SVG and other sizes; use standard semantic icon names for
   status/dialogs and never an absolute path in shipped `Icon=` metadata.
   [1][4][5]
5. **Provide AppStream metainfo as `console-application`**, installed at
   `/usr/share/metainfo/<component-id>.metainfo.xml`, with the required `id`,
   `metadata_license`, `name`, `summary`, and `provides/binary`, plus `description`,
   `<launchable type="desktop-id">`, `developer`, `url`, `keywords`, and releases.
   Do not describe a terminal CLI as a GUI `desktop-application`. [7]
6. **Do not ship a D-Bus service file in the MVP.** A future session-bus activation
   file is appropriate only for a long-lived unprivileged component implementing
   `org.freedesktop.Application`; its well-known name must equal the desktop ID
   without `.desktop`. System-bus activation/root daemons are deferred and require
   `User=`, a restrictive bus policy, and a separate privilege review.
   [8][9][10]
7. **Do not ship a custom polkit policy or `.rules` file in the MVP.** Use the
   existing session polkit agent for the opt-in `pkexec` path and the fixed
   sudo-askpass path for the default GUI authentication design. [10][12] If a
   dedicated validating helper is introduced later, declare only fixed actions
   (`org.pscku.package.install`, `.remove`, `.upgrade`) with `auth_admin` for
   `allow_any`, `allow_inactive`, and `allow_active`; never `yes`, `auth_self*`, or
   `*_keep`; never ship application `.rules`; never trust pkexec annotation/argument
   selection as validation.
8. **Localize all human-readable metadata with complete fallback strings.** Desktop
   entries use UTF-8 `localestring` values with `[LOCALE]` suffixes and a base key;
   AppStream uses XML `xml:lang` with untranslated base elements; polkit repeats
   `description`/`message` with `xml:lang` and a base string. Never localize `Exec`
   or use localized text as a command or authorization key. [1][7]
9. **There is no standard `.desktop` or AppStream “screen-reader/accessibility”
   flag.** Accessibility comes from meaningful localized `Name`/`GenericName`/
   `Comment`/`Keywords`, standard semantic icons, theme/high-contrast fallbacks,
   accessible toolkit dialogs, and preserving AT-SPI/session-bus environment. Do not
   misuse the menu `Accessibility` category or AppStream brand colors as a
   conformance claim. [1][4][5][7]
10. **Validate with deterministic fixtures only.** Use `desktop-file-validate`,
    `xmllint` with the installed local polkit DTD, `appstreamcli validate --no-net`
    when available, and strict parsers/cross-file assertions over files in
    `mktemp -d`; never install fixtures into `/usr/share`, `/etc`, or a live bus.
    `appstreamcli` and `polkit-policy-file-validate` are absent on the verified host,
    so those commands were not executed here.

## 2. Evidence baseline and current primary specifications

All web sources below were opened and directly inspected on **2026-12-20**; the
listed URLs returned HTTP 200 on that date. This section records versions as
published by the sources themselves, not assumptions about the host.

| Ref | Primary specification | Published version/date | URL/access |
| --- | --- | --- | --- |
| [1] | Desktop Entry Specification | 1.5, 2020-04-27 | <https://specifications.freedesktop.org/desktop-entry-spec/latest/> and subpages `file-naming.html`, `basic-format.html`, `value-types.html`, `localized-keys.html`, `recognized-keys.html`, `exec-variables.html`, `dbus.html`, `mime-types.html`, `extra-actions.html` (accessed 2026-12-20) |
| [2] | Desktop Menu Specification | 1.1, 2016-08-20 | <https://specifications.freedesktop.org/menu-spec/latest/> plus `paths.html`, `category-registry.html`, `additional-category-registry.html` (accessed 2026-12-20) |
| [3] | XDG Base Directory Specification | 0.8, 2021-05-08 | <https://specifications.freedesktop.org/basedir-spec/latest/> (accessed 2026-12-20) |
| [4] | Icon Theme Specification | 0.13, 2013-07-02 | <https://specifications.freedesktop.org/icon-theme-spec/latest/> (accessed 2026-12-20) |
| [5] | Icon Naming Specification | 0.8.90, 2007-08-09 | <https://specifications.freedesktop.org/icon-naming-spec/latest/> (accessed 2026-12-20) |
| [6] | MIME Apps Specification | 1.0.1, 2014-09-07 | <https://specifications.freedesktop.org/mime-apps-spec/latest/> (accessed 2026-12-20) |
| [7] | AppStream documentation | AppStream 1.2, published 2026-11-10 on docs index | <https://www.freedesktop.org/software/appstream/docs/> plus `chap-Metadata.html`, `sect-Metadata-Application.html`, `sect-Metadata-ConsoleApplication.html`, `sect-Metadata-Localization.html`, `chap-Validation.html`, `chap-Quickstart.html`, `sect-Quickstart-Translation.html`, `re01.html` (accessed 2026-12-20) |
| [8] | D-Bus Specification | Version 0.43, revision 2024-10-29 | <https://dbus.freedesktop.org/doc/dbus-specification.html> (accessed 2026-12-20) |
| [9] | `dbus-daemon(1)` documentation | Web docs for current D-Bus; installed daemon reports 1.16.6 | <https://dbus.freedesktop.org/doc/dbus-daemon.1.html> (accessed 2026-12-20) |
| [10] | Polkit manual pages: `polkit(8)`, `pkexec(1)`, `pkaction(1)` | Polkit 128 on host | <https://polkit.pages.freedesktop.org/polkit/polkit.8.html>, <https://polkit.pages.freedesktop.org/polkit/pkexec.1.html>, <https://polkit.pages.freedesktop.org/polkit/pkaction.1.html> (accessed 2026-12-20) |

### 2.1 Read-only local observations (2026-12-20)

These are point-in-time observations only; they do not establish behavior of other
XFCE installations or replace the specifications.

- `desktop-file-validate --version` reports **0.29**; its `--help` states it validates
  “according to the Desktop Entry specification 1.5” (`desktop-file-utils 0.29-1`).
- `xmllint --version` reports **libxml 2.15.4**; it supports `--nonet`, `--noout`,
  and `--dtdvalid`. `/usr/share/polkit-1/policyconfig-1.dtd` exists and was inspected.
- `pkaction --version` reports **128**; `polkit` package is **128-1**.
- `dbus-daemon --version` reports **1.16.6**. D-Bus service and configuration
  directories exist under `/usr/share/dbus-1`; installed examples include
  `/usr/share/dbus-1/services/org.a11y.Bus.service` and the XFCE notification
  service file from the companion research.
- `appstreamcli` is **not installed** (`command -v appstreamcli` fails; `appstream`
  and `appstream-glib` packages are not installed). `polkit-policy-file-validate` is
  also **not installed**.
- `/usr/share/applications`, `/usr/share/metainfo`, `/usr/share/icons/hicolor`, and
  `/usr/share/polkit-1/actions` exist. No `pscku` desktop entry, metainfo file, icon,
  D-Bus service file, or polkit policy was present. Existing polkit policy files
  include `/usr/share/polkit-1/actions/org.freedesktop.policykit.policy`.
- A read-only `xmllint --nonet --noout --dtdvalid /usr/share/polkit-1/policyconfig-1.dtd`
  check of the existing `org.freedesktop.policykit.policy` and an in-memory sample
  policy exited 0. Because the XML DOCTYPE names the remote HTTP DTD, libxml2 emitted
  an expected “failed to load” warning under `--nonet`; offline validation should
  map that URI to the local DTD via an XML catalog or avoid remote DTD loading.
- No fixture desktop entry, metainfo file, icon, service file, or policy was
  installed or validated against the host directories. No package transaction, D-Bus
  call, polkit action, GUI launch, or host configuration change was performed.

## 3. Application identity and reverse-DNS naming

### 3.1 Name syntax and cross-artifact rule

A single canonical application ID must be used consistently:

- **Desktop file basename / D-Bus well-known name:** Desktop Entry Specification
  requires the part before `.desktop` to be a valid D-Bus well-known name: non-empty
  dot-separated elements, no leading digit in any element, characters
  `[A-Za-z0-9_-]`; reverse-DNS starting with the author's reversed domain is the
  recommended convention, with the application name conventionally CamelCase. [1][8]
- **D-Bus activation:** the well-known bus name is exactly the desktop file basename
  without `.desktop`; the main object path is the name with dots changed to slashes
  and `-` changed to `_` (for example `org.example.pscku` -> `/org/example/pscku`).
  [1]
- **AppStream:** component IDs must be unique reverse-DNS strings; lowercase is
  strongly encouraged, hyphens in the domain part are strongly discouraged and
  should be replaced with underscores, and segments starting with a digit should be
  prefixed with `_`. [7]
- **Polkit action IDs:** actions are namespaced; the manual describes the character
  set as ASCII letters, digits, periods, and hyphens. All actions in one `.policy`
  file must be in the same namespace and the file is named after that namespace.
  Use fixed IDs built from the owned reverse-DNS namespace; avoid underscores and do
  not reuse another project's namespace. [10]
- **Avoid `-` in new IDs.** D-Bus permits it in bus names but discourages it; it is
  not allowed in interface names and complicates common object-path/interface
  conventions. [1][8] If a domain label contains a leading digit, prefix that
  element with `_`; if a domain label contains `-`, replace it with `_` where the
  related D-Bus/AppStream conventions require it. [1][7][8]

**Production gate:** Because no owned project domain is demonstrated in the
repository, **`org.example.pscku` is only a reserved fixture placeholder** (the
`example.org` domain is reserved for documentation). A release must fail if shipped
metadata still contains `org.example` or any unowned domain. The concrete production
candidate, conditional on the project controlling `pscku.org`, is:

| Artifact | Fixture/example ID | Production candidate if `pscku.org` is controlled |
| --- | --- | --- |
| Desktop file | `/usr/share/applications/org.example.pscku.desktop` | `/usr/share/applications/org.pscku.pscku.desktop` |
| Desktop file ID | `org.example.pscku.desktop` | `org.pscku.pscku.desktop` |
| Notification `desktop-entry` hint and `--app-name` | `org.example.pscku` / `pscku` | `org.pscku.pscku` / `pscku` |
| AppStream component ID / file | `org.example.pscku` / `org.example.pscku.metainfo.xml` | `org.pscku.pscku` / `org.pscku.pscku.metainfo.xml` |
| Future D-Bus activation name / file | `org.example.pscku` / `org.example.pscku.service` | `org.pscku.pscku` / `org.pscku.pscku.service` |
| Future D-Bus object path | `/org/example/pscku` | `/org/pscku/pscku` |
| Future polkit actions / policy file | `org.example.pscku.package.{install,remove,upgrade}` / `org.example.pscku.package.policy` | `org.pscku.package.{install,remove,upgrade}` / `org.pscku.package.policy` |

The polkit namespace aligns with the existing proposed
`org.pscku.package.install` / `.remove` / `.upgrade` IDs in
[`privilege-boundary.md`](privilege-boundary.md), replacing only the domain label if
the project does not own `pscku.org`. Do not silently mix namespaces: if the
production ID changes, every file, notification hint, AppStream `<id>`/`<launchable>`,
D-Bus name, and policy namespace must change together.

### 3.2 Identity spoofing and collision considerations

- Reverse-DNS ownership is the uniqueness mechanism; AppStream states that
  distributors may reject conflicting component IDs. [7] Do not invent a domain or
  use another project's reverse-DNS namespace.
- A user-level desktop entry in `$XDG_DATA_HOME/applications/` can shadow a system
  entry with the same desktop file ID because user data directories have higher
  priority. [1][3] This is normal user override behavior, not an integrity boundary.
  pscku must never use desktop-entry visibility, displayed name, or notification
  `desktop-entry` identity as an authorization decision.
- D-Bus session service files in user-writable locations can similarly shadow or
  provide session services. Session-bus name ownership is within the same user's
  security domain; it is not a privilege boundary. [8][9][10]

## 4. XDG base directories and installation locations

### 4.1 Environment defaults and validity

Per the XDG Base Directory Specification [3]:

| Variable | Default if unset/empty | Meaning and pscku use |
| --- | --- | --- |
| `XDG_DATA_HOME` | `$HOME/.local/share` | User data; user-level overrides, not package install destination. |
| `XDG_DATA_DIRS` | `/usr/local/share:/usr/share` | Preference-ordered system data directories (colon-separated); system packages install under `/usr/share` by default. |
| `XDG_CONFIG_HOME` | `$HOME/.config` | User configuration; pscku config is `$XDG_CONFIG_HOME/pscku/config.json` per [`config-format.md`](config-format.md). |
| `XDG_CONFIG_DIRS` | `/etc/xdg` | Preference-ordered system config search; pscku v1 deliberately uses fixed `/etc/pscku/config.json`, not this variable. |
| `XDG_STATE_HOME` | `$HOME/.local/state` | Persistent logs/history/state, not portable user data. |
| `XDG_CACHE_HOME` | `$HOME/.cache` | Non-essential cached data; deletable. |
| `XDG_RUNTIME_DIR` | no default; must be valid user-private runtime dir | User-owned runtime files/sockets; must be `0700` and tied to login; do not write system metadata there. |

Paths in these variables must be absolute; relative values are invalid and must be
ignored. [3] If a user-specific destination directory does not exist when an
application writes, the specification calls for creating it with mode `0700`; a
package or root helper must never create or write user-owned config on the user's
behalf. [3]

### 4.2 Proposed artifact map

| Artifact | System installation location (root-owned) | User/search notes |
| --- | --- | --- |
| Desktop entry | `/usr/share/applications/<desktop-file-id>` (typically `/usr/share/applications/<app-id>.desktop`) | Applications are discovered under `$XDG_DATA_DIRS/applications/`; user overrides may live in `$XDG_DATA_HOME/applications/`. Desktop file ID is the path relative to an applications directory in a data-dir component with `/` changed to `-`; avoid subdirectories to prevent collisions. [1][2][3] |
| Application icon | `/usr/share/icons/hicolor/48x48/apps/pscku.png` (plus optional sizes/SVG) | `hicolor` is the required fallback theme and is searched under icon base directories (`$XDG_DATA_DIRS/icons`, plus user/legacy locations). [4] |
| AppStream metainfo | `/usr/share/metainfo/<component-id>.metainfo.xml` | Use `.metainfo.xml`; legacy `.appdata.xml` is accepted for historical desktop applications and `/usr/share/appdata/` is legacy-only. [7] |
| D-Bus session service (future only) | `/usr/share/dbus-1/services/<well-known-name>.service` | The session bus searches `$XDG_DATA_DIRS/dbus-1/services`; user/transient locations include `$XDG_DATA_HOME/dbus-1/services` and the reference daemon's `$XDG_RUNTIME_DIR/dbus-1/services` extension. [8][9] Do not ship for the one-shot CLI. |
| D-Bus system service (future root service, deferred) | `/usr/share/dbus-1/system-services/<well-known-name>.service` | Standard system-bus service directories include `/usr/share`, `/usr/local/share`, `/run`, and admin `/etc` paths; system service files require `User=`. [8][9] Not proposed for pscku MVP. |
| D-Bus system bus policy (only with system service) | `/usr/share/dbus-1/system.d/<well-known-name>.conf` | Third-party default policy files belong under `/usr/share/dbus-1/system.d`; `/etc/dbus-1/system.d` is for administrator overrides. [9] |
| Polkit action policy (future only) | `/usr/share/polkit-1/actions/<namespace>.policy` | Mechanism-declared actions; all actions in the file share one namespace and the file is named after the namespace. [10] |
| Polkit authorization rules | **Do not ship in pscku** | Rules are for system administrators/special-purpose OSes; application/mechanism packages must not include `.rules` files. [10] Admin rules may live in `/etc/polkit-1/rules.d` or distro rules in `/usr/share/polkit-1/rules.d`. |
| pscku config/state/cache | System config fixed at `/etc/pscku/config.json` per config contract | User config `$XDG_CONFIG_HOME/pscku/config.json`; state/cache are user-owned and must not be read or written by privileged helpers. |

**Do not modify:** user `mimeapps.list` or `xfce-mimeapps.list`, Thunar `uca.xml`,
`~/.config/autostart`, or xfconf channels. If file association support is added
later, the package should declare static `MimeType=`/shared-mime-info files and let
the user select defaults under the MIME Apps Specification. [1][6]

## 5. `.desktop` entry and actions

### 5.1 Recommended MVP entry

Recommended file: `/usr/share/applications/org.example.pscku.desktop` (placeholder;
replace with the production ID before release). This is complete proposed fixture
content, not an installed file:

```ini
[Desktop Entry]
Type=Application
Version=1.5
Name=pscku
Name[de]=pscku
GenericName=Package Manager
GenericName[de]=Paketverwaltung
Comment=Manage Arch Linux packages from the terminal
Comment[de]=Arch-Linux-Pakete im Terminal verwalten
TryExec=/usr/bin/pscku
Exec=/usr/bin/pscku
Icon=pscku
Terminal=true
Categories=System;PackageManager;
Keywords=arch;pacman;package;manager;upgrade;aur;
Keywords[de]=arch;pacman;paketverwaltung;aktualisierung;aur;
StartupNotify=false
```

Key decisions and spec basis:

- `Type=Application` and `Version=1.5` are the current Desktop Entry format; required
  `Name` is present and every localized key has its untranslated base key. [1]
- `Exec` and `TryExec` are fixed absolute paths under `/usr/bin`; do not rely on
  inherited `PATH`. `TryExec` only controls whether the entry is considered
  installed, not privilege or security. [1]
- `Terminal=true` tells the launcher to run the command in the user's preferred
  terminal; it does not hardcode `xfce4-terminal` or start a terminal itself.
  [1][12]
- `Categories=System;PackageManager;` uses a registered main category (`System`) and
  an additional category (`PackageManager`, listed as related to `Settings`); both
  are valid menu categories. [2] Add `Settings` only if product placement warrants
  it.
- `Keywords` is a semicolon-delimited `localestring(s)` value and must not repeat
  `Name`/`GenericName`; a trailing semicolon is used here for readability and list
  termination. [1]
- `Icon=pscku` is a theme icon name, not an absolute path; see Section 6.
  [1][4]
- `StartupNotify=false` is appropriate because pscku is a terminal application and
  does not claim the desktop startup-notification protocol. If a future GUI
  implements startup notification, revisit this key. [1]
- Omit `DBusActivatable` (default `false`) and `Actions` in the MVP. Do not set
  `NoDisplay=true`: the entry is meant to appear in application menus. If the CLI's
  no-argument behavior only prints help and exits, either implement a useful
  interactive default or hold the visible launcher until that behavior exists; a
  visible launcher that flashes a terminal is poor UX.
- Do not use `OnlyShowIn`/`NotShowIn` for portability; the entry is generic
  freedesktop metadata and should work across XFCE and other desktops. `NoDisplay`
  and `Hidden` are visibility controls, not access controls. [1]
- Do not add `X-AppStream-Ignore=True` unless the component should be excluded from
  desktop-entry-derived AppStream metadata; pscku supplies its own metainfo file.
  [7]

### 5.2 Desktop actions (future/conditional)

The MVP should not include `Actions=`. If a future CLI action is safe as a
general application launcher (non-destructive, no implicit privilege escalation, no
unconfirmed package mutation), use the Desktop Entry additional-actions schema [1]:

```ini
[Desktop Entry]
# ... main entry above ...
Actions=Help;

[Desktop Action Help]
Name=Open pscku help
Name[de]=pscku-Hilfe öffnen
Exec=/usr/bin/pscku help
Icon=help-contents
```

Rules for actions:

- Every action identifier listed in `Actions=` must have a matching
  `[Desktop Action <id>]` group. An action group not listed in `Actions=` is ignored;
  every action group requires `Name`; `Exec` and `Icon` are optional in general but
  a launcher action without a runnable `Exec` is useless here. [1]
- Action `Name` is a `localestring` and is unambiguous within the application; do
  not include the application name. It and its icon are shown in the application's
  context menu, so localized accessible text is required. [1]
- Actions are exposed outside the main application's normal confirmation flow.
  Never expose `install`, `remove`, `upgrade`, or any `pkexec`/root helper as a
  quicklist action. Mutating operations must remain terminal prompts with explicit
  confirmation and plan review.
- Do not copy `Exec` examples that use field codes (`%f`, `%U`, `%i`, `%c`, `%k`,
  `%F`, `%u`, etc.) unless the CLI truly accepts file/URL arguments and the launcher
  semantics are tested. Field codes are expanded by the launcher; they must not be
  placed inside quoted arguments, only at most one of `%f`/`%u`/`%F`/`%U` is allowed,
  and unknown field codes make the command invalid. [1]

### 5.3 `Exec` quoting and field-code constraints

Desktop Entry `Exec` is not a shell script. The specification defines quoting with
double quotes and escaping of `"`, backtick, `$`, and `\`; reserved characters must
be quoted; field codes are expanded once after unquoting. [1] For pscku:

- Use a fixed absolute executable path and fixed arguments from constants; never
  interpolate package names, user input, URLs, environment variables, or localized
  labels into `Exec`.
- Do not call `sh -c`, `pkexec`, `sudo`, or another shell/elevator from a `.desktop`
  `Exec` line.
- Do not rely on `%i`/`%c`/`%k` or file/URL field codes for the CLI launcher; the
  baseline entry needs no field codes.
- Do not put `Path=` in the shipped entry. If a future entry needs a working
  directory, use a fixed root-owned directory, never `$HOME`, `/tmp`, or a
  user-writable location. [1]
- The `Exec` executable name/path must not contain `=`; reserved characters and
  spaces require the specification's quoting rules. [1]

## 6. Icons and theming metadata

### 6.1 Required asset layout

Install a neutral application icon in the standard `hicolor` fallback theme [4]:

```text
/usr/share/icons/hicolor/48x48/apps/pscku.png
/usr/share/icons/hicolor/scalable/apps/pscku.svg       # optional scalable
/usr/share/icons/hicolor/256x256/apps/pscku.png        # optional larger bitmap
```

- Minimum recommended application icon is a 48x48 PNG in `hicolor`. [4] SVG is
  optional in the Icon Theme Specification; if used, also keep a bitmap fallback
  where older implementations may not support SVG. [4]
- `Icon=pscku` in the desktop entry and AppStream `<icon type="stock">pscku</icon>`
  must be an icon name without extension/path; AppStream `stock` icons explicitly
  must not include a URL, path, or extension. [4][7]
- Theme lookup searches the selected theme, inherited themes, then `hicolor`
  last; do not ship a private theme copy or assume a specific XFCE/GTK theme.
  [4][12] The icon must remain legible in light/dark and high-contrast themes; do
  not rely on color alone to convey status.
- Use standard Icon Naming names for semantic notification/dialog icons:
  `dialog-information`, `dialog-warning`, `dialog-error`, `dialog-password`,
  `system-software-install`, `system-software-update`, `package-x-generic`, and
  `help-contents` where applicable. [5] Do not use a custom brand icon as the sole
  indicator of warning/error/authentication state.
- Icon names are lowercase ASCII `[a-z0-9_.-]`; spaces, colons, slashes, and
  backslashes are not allowed. Do not invent an icon name in a theme where it will
  not resolve; verify the `hicolor` file exists in the fixture before referencing it.
  [4][5]

### 6.2 Theming and accessibility notes

- Do not set user theming via xfconf/xsettings, and do not ship a notification
  theme or override `GTK_THEME`/`QT_STYLE_OVERRIDE`; the session theme and icon
  theme are user-controlled. [12]
- Notification icon names remain semantic theme references; never resolve an icon
  from untrusted package metadata to an arbitrary path. SVG assets should be static,
  with no scripts, external resource references, or embedded HTML; validate them as
  static image assets during packaging.
- High-contrast and dark themes rely on the current theme inheritance; the neutral
  `hicolor` fallback must not hardcode a single background color. [4][5]

## 7. AppStream metainfo

### 7.1 Component type and placement

pscku is a terminal package-manager front end, not a GUI application. AppStream
defines `console-application` for an application with a command-line/text interface
intended for use by a human on the command line; it must be present in standard
`PATH` and requires `id`, `metadata_license`, `name`, `summary`, and at least one
`provides/binary`. [7] Use:

```text
/usr/share/metainfo/<component-id>.metainfo.xml
```

Do not use `/usr/share/appdata/` or duplicate `*.appdata.xml` for new files; those
are legacy paths/names accepted for historical desktop-application metadata.
[7] If a future separate GUI is added, give it a distinct component type/ID rather
than changing the meaning of the CLI component in place.

### 7.2 Recommended fixture content

Placeholder values are marked; replace the ID, URLs, developer identity, licenses,
version/date, and screenshots with actual project facts before shipping. The
`project_license` value below is only an illustrative placeholder because the
project has not yet chosen its own license; `FSFAP` is the sample metadata-content
license recommended by AppStream for simple, permissively combinable metadata. [7]

```xml
<?xml version="1.0" encoding="UTF-8"?>
<component type="console-application">
  <id>org.example.pscku</id>
  <metadata_license>FSFAP</metadata_license>
  <project_license>MIT</project_license>
  <name>pscku</name>
  <summary>Terminal package manager for Arch Linux</summary>
  <summary xml:lang="de">Paketverwaltung für Arch Linux im Terminal</summary>

  <description>
    <p>pscku is a terminal front end for managing packages on Arch Linux systems.</p>
    <p xml:lang="de">pscku ist eine Terminal-Oberfläche zur Paketverwaltung auf Arch-Linux-Systemen.</p>
  </description>

  <developer id="org.example">
    <name>pscku contributors</name>
  </developer>

  <launchable type="desktop-id">org.example.pscku.desktop</launchable>

  <provides>
    <binary>pscku</binary>
  </provides>

  <categories>
    <category>System</category>
    <category>PackageManager</category>
  </categories>

  <keywords>
    <keyword>Arch Linux</keyword>
    <keyword>pacman</keyword>
    <keyword translate="no">AUR</keyword>
  </keywords>

  <icon type="stock">pscku</icon>

  <url type="homepage">https://example.org/pscku</url>
  <url type="bugtracker">https://example.org/pscku/issues</url>

  <releases>
    <release version="0.2.0" date="2026-12-20">
      <description>
        <p>Initial release.</p>
      </description>
    </release>
  </releases>
</component>
```

Schema notes:

- Keep no XML namespace: AppStream metainfo does not require one, and adding one is
  generally discouraged. [7]
- Required desktop-application fields include `id`, `name`, `summary`,
  `description`, `metadata_license`, and `launchable`; for `console-application`,
  `provides/binary` is specifically required. [7] The sample includes both for
  compatibility with consoles and desktop launchers.
- `<launchable type="desktop-id">` must match the installed desktop file's basename,
  including `.desktop`. AppStream warns that if an explicit `<icon>` is present,
  metadata may be treated as self-sufficient and not merged with the desktop file;
  the sample therefore includes categories, name, summary, description, icon, and
  launchable consistently. [7]
- `metadata_license` is the license for the metainfo content, not the project code
  license. It must be a permissive SPDX identifier/expression accepted by AppStream
  (for example `FSFAP`, `MIT`, `0BSD`, `CC0-1.0`); omitting it makes the data
  unusable to distributors. [7] `project_license` should state the actual project
  license in SPDX form once chosen.
- `releases` should reflect actual released versions and dates; external release
  metadata is allowed by the spec only with a local `/usr/share/metainfo/releases/`
  copy, and external release data/artifacts are not signed/trusted by default.
  [7]
- Optional `<screenshots>` should contain actual application UI screenshots and
  localized captions, not fabricated mockups. If no screenshots are available, omit
  the tag rather than pointing at nonexistent URLs. Use HTTPS URLs and never
  include personal data or tracking tokens in metadata URLs.
- Optional `<branding>` accent colors support `light` and `dark`
  `scheme_preference` children; if used, supply both variants and verify contrast
  in the UI where the color is applied. [7]
- AppStream `<supports><control>...</control></supports>` relations describe input
  methods (`keyboard`, `pointing`, `console`, `touch`, `gamepad`, `voice`,
  `vision`, etc.); they are not an accessibility conformance claim. A
  `console-application` implicitly supports `console`, and a desktop application
  implicitly supports `pointing`/`keyboard`; declare only real capabilities and do
  not place `control` in `<requires>` unless installation should actually fail
  without it. [7]

## 8. D-Bus service and activation metadata (deferred)

### 8.1 MVP decision

**Ship no D-Bus `.service` file and no D-Bus system policy in the MVP.** pscku is a
one-shot CLI; D-Bus activation is for services that own a well-known name and
respond to messages. Adding a service solely for desktop metadata would create a
long-lived process, lifecycle, and security surface outside the CLI architecture.
[8][12] The existing XFCE notification integration uses the system-installed
`org.freedesktop.Notifications` service via `notify-send`; pscku does not own that
name and must not install or replace its service file. [12]

### 8.2 Future session-bus activation contract

If a long-lived unprivileged GUI/session component is introduced later, the
Desktop Entry D-Bus Activation section requires:

- Well-known bus name = desktop file basename without `.desktop` (for example
  `org.example.pscku` for `org.example.pscku.desktop`).
- Object path derived by replacing dots with slashes and `-` with `_`
  (`/org/example/pscku` for the example).
- Implement the `org.freedesktop.Application` interface methods `Activate`,
  `Open`, and `ActivateAction` at that object path, with the documented
  `platform_data` fields (`desktop-startup-id`, `activation-token`). [1]
- `DBusActivatable=true` in the desktop entry tells launchers to ignore `Exec` and
  send a D-Bus message; include `Exec=` anyway for implementations that do not
  understand `DBusActivatable`. [1]

A session service file format per D-Bus Specification [8][9]:

```ini
# FUTURE/DEFERRED ONLY: do not ship until an activatable service exists.
# File: /usr/share/dbus-1/services/org.example.pscku.service
[D-BUS Service]
Name=org.example.pscku
Exec=/usr/lib/pscku/pscku-session-service
SystemdService=pscku-session.service
```

- Service files are UTF-8, use the `[D-BUS Service]` group, and require at least
  `Name` (well-known name) and `Exec` (command to execute). `SystemdService` is
  optional and, if present, the named systemd user unit or alias must exist;
  `AssumedAppArmorLabel` is optional and only affects AppArmor auto-start mediation.
  [8][9]
- Name session service files `<well-known-name>.service` to avoid the undefined
  collision behavior when two files in one directory offer the same name. [8]
- Session service directories include `$XDG_DATA_DIRS/dbus-1/services`; do not rely
  on user/transient directories for system-installed services. [8][9]
- A session service runs as the invoking user. It is not a privilege boundary and
  must not be used to perform root package operations. [10][12]

### 8.3 Future system-bus service (not recommended for pscku)

A system-bus service would add a persistent privileged or service-user daemon,
which is outside the current one-shot design. If ever justified separately:

```ini
# FUTURE/DEFERRED ONLY: system bus service; requires security review.
# File: /usr/share/dbus-1/system-services/org.example.pscku.Helper.service
[D-BUS Service]
Name=org.example.pscku.Helper
User=_pscku
Exec=/usr/lib/pscku/pscku-dbus-service
SystemdService=dbus-org.example.pscku.Helper.service
```

A minimal default bus policy would need to allow only the service's dedicated
account to own its name and allow clients to send messages to it; actual
authorization must still be enforced by the service (for example via polkit), not
by bus routing alone. [8][9][10]

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE busconfig PUBLIC
 "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <policy user="_pscku">
    <allow own="org.example.pscku.Helper"/>
  </policy>
  <policy context="default">
    <allow send_destination="org.example.pscku.Helper"/>
  </policy>
</busconfig>
```

Do not copy this as an MVP artifact. The system service needs a dedicated
non-root account where feasible, root-owned files, an audit/lifecycle design, and
independent security review; bus policy does not implement package-manager
authorization.

## 9. Polkit action/policy metadata (future only)

### 9.1 MVP decision and security boundary

The MVP should not ship any custom polkit `.policy` or `.rules` file:

- The recommended GUI authentication design is the fixed sudo-askpass path; the
  opt-in `pkexec` path uses the existing generic
  `org.freedesktop.policykit.exec` action and the session's authentication agent.
  [10][12]
- A custom action is useful only when a dedicated validating helper is introduced
  and separately reviewed, matching [`privilege-boundary.md`](privilege-boundary.md).
  That helper must be root-owned, non-setuid, accept a closed request grammar,
  repeat all validation itself, and execute a fixed absolute `pacman` path with no
  shell. [12]
- `pkexec(1)` explicitly performs **no validation of the program's arguments**;
  pkexec action selection/annotations are authentication and UI routing, never
  argument validation. It returns 126 when authentication was dismissed and 127
  when authorization was denied/unavailable or another error occurred; a successful
  program's own status is propagated. Map these to typed errors and never retry
  automatically through another backend. [10]

### 9.2 Policy file schema and sample

Location: `/usr/share/polkit-1/actions/<namespace>.policy` (root-owned). The XML
must use the polkit `policyconfig` root and DTD shown in `polkit(8)` [10]; the
installed local DTD `/usr/share/polkit-1/policyconfig-1.dtd` defines the allowed
elements and attributes (`action id` required; at least one `description` and
`message`; `defaults`; optional `annotate key="..."`).

Conditional future sample using the placeholder namespace:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD polkit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/software/polkit/policyconfig-1.dtd">
<policyconfig>
  <vendor>pscku</vendor>
  <vendor_url>https://example.org/pscku</vendor_url>
  <icon_name>system-software-install</icon_name>

  <action id="org.example.pscku.package.install">
    <description>Install packages</description>
    <description xml:lang="de">Pakete installieren</description>
    <message>Authentication is required to install packages</message>
    <message xml:lang="de">Zum Installieren von Paketen ist eine Authentifizierung erforderlich</message>
    <icon_name>system-software-install</icon_name>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/lib/pscku/pscku-helper</annotate>
    <annotate key="org.freedesktop.policykit.exec.argv1">install</annotate>
  </action>
</policyconfig>
```

Do not include this file in the MVP. If introduced, apply the same structure to
fixed action IDs:

| Action ID (production candidate) | `exec.argv1` token | Defaults |
| --- | --- | --- |
| `org.pscku.package.install` | `install` | `allow_any=auth_admin`, `allow_inactive=auth_admin`, `allow_active=auth_admin` |
| `org.pscku.package.remove` | `remove` | same |
| `org.pscku.package.upgrade` | `upgrade` | same |

Notes and constraints:

- `org.freedesktop.policykit.exec.path` selects the fixed root-owned helper path;
  `org.freedesktop.policykit.exec.argv1` optionally requires the first argument to
  match the action token. Use these only to route to a fixed helper, not as the
  helper's security check. [10]
- Do not add `org.freedesktop.policykit.exec.allow_gui`; pkexec strips GUI
  environment by default and enabling GUI retention is discouraged by the manual.
  [10]
- Do not declare `org.freedesktop.policykit.exec` or another project's action ID in
  pscku's policy file. Keep action IDs under pscku's owned namespace and keep all
  actions in one policy file in the same namespace. [10]
- Do not use `allow_any=yes`, `allow_active=yes`, `auth_self`, `auth_self_keep`, or
  `auth_admin_keep` for package mutations. `*_keep` caches authorization for the
  action and subject even when lookup variables/arguments differ; use `auth_admin`
  for all three defaults to require administrator authentication each time.
  [10][12]
- Do not ship `.rules` files. Polkit documentation reserves authorization rules
  for system administrators and special-purpose operating systems; application
  packages must never include them. [10] If an administrator writes a rule, it
  should be audited and must not turn variable-target actions into blanket `YES`
  rules.
- Policy messages must be fixed human-readable strings: no untrusted package names,
  paths, URLs, or shell/format expansions. The pkexec `command_line` variable is
  explicitly documented as not safe for security checks. [10]
- The helper remains authoritative for allowlisting actions/targets, rejecting
  control characters/options/paths, and executing pacman directly with `--` before
  operands. Do not use policy XML to encode package targets.
- Admin/package install must ensure the policy and helper are root-owned and not
  writable by unprivileged users; `/usr/share/polkit-1/actions` is the mechanism
  location, and `/etc/polkit-1/rules.d`/`/usr/share/polkit-1/rules.d` are
  admin/system rule locations, not application packaging targets. [10][12]

## 10. Localization requirements

### 10.1 Desktop entries

- Files are UTF-8. `localestring` and `iconstring` keys may be postfixed with
  `[LOCALE]` where `LOCALE` has the form
  `lang_COUNTRY.ENCODING@MODIFIER` (all components after `lang` optional); a
  postfixed key must be accompanied by the same key without a postfix as the
  fallback. [1]
- Lookup matches the current POSIX `LC_MESSAGES` category with `.ENCODING`
  stripped, trying the most specific locale, then shorter fallbacks, then the
  base key. For example `sr_YU@Latn` may try `Name[sr_YU@Latn]`,
  `Name[sr_YU]`, `Name[sr@Latn]`, `Name[sr]`, then `Name`. [1]
- Localize `Name`, `GenericName`, `Comment`, `Keywords`, and action `Name`; keep the
  default/English value present. `Keywords` is a localized list; `;` separates
  values and semicolons inside a value must be escaped as `\;`. [1]
- Do not localize `Exec`, `TryExec`, `Path`, action IDs, or other machine-readable
  values. Do not put localized strings into command arguments or privilege
  decisions.
- Use UTF-8 and proper desktop-entry escape sequences (`\s`, `\n`, `\t`, `\r`,
  `\\`) where needed; avoid unnecessary control characters/newlines in launcher
  labels.

### 10.2 AppStream metainfo

- AppStream metadata is translatable XML using `xml:lang`. A base (typically
  English) element must exist; localized alternatives use BCP 47-style language
  tags in examples such as `de`, `pt-BR`, `zh-Hant-TW`. [7]
- In metainfo files, localize `name` where appropriate, `summary`, `description`
  paragraphs/list items/headings individually, `keywords` entries, screenshot
  captions, and developer names as allowed. Do **not** put `xml:lang` on the
  whole `<description>` element in upstream metainfo; localize individual `<p>`,
  `<heading>`, and `<li>` children instead. The whole-description form is for
  catalog metadata, not upstream metainfo. [7]
- Use `translate="no"` on brand/product/command strings that must not be
  translated (for example `AUR`, `pacman`) when generating translation templates.
  Use gettext/itstool workflows (`itstool -o ...pot ...metainfo.xml`, then join
  translated `.mo` files back into XML) as documented by AppStream. [7]
- Keep summaries concise (AppStream validation recommends <= 90 characters), avoid
  raw URLs in descriptions, escape XML metacharacters, and do not use HTML tags
  outside the supported description subset. [7]
- `metadata_license` must be a permissive license suitable for combining metadata;
  this is separate from the project's own license and must not be omitted. [7]

### 10.3 Polkit and D-Bus

- Polkit `<description>` and `<message>` may each appear multiple times with
  different `xml:lang` values; provide the untranslated base plus translations.
  Keep text plain, concise, and free of variable interpolation from untrusted
  metadata; `gettext-domain` is an optional pairing attribute in the DTD, not a
  substitute for `xml:lang` entries. [10]
- D-Bus service files have no localization fields; `Name`/`Exec`/`User` are
  machine-readable identifiers and must not be translated. [8][9]

## 11. Accessibility metadata and requirements

There is no standardized Desktop Entry 1.5 key or AppStream metainfo tag that
certifies screen-reader or general accessibility support. The following are the
metadata-level requirements and limitations:

1. **Provide meaningful localized text.** `Name`, `GenericName`, `Comment`, action
   `Name`, AppStream `summary`, `description`, keywords, and screenshot captions
   must be human-readable and localized with complete base fallbacks. Do not leave
   alt/description fields empty or icon-only. [1][7]
2. **Use standard semantic icons and theme fallback.** `Icon=pscku` points to a
   neutral `hicolor` icon; status uses standard names such as `dialog-information`,
   `dialog-warning`, `dialog-error`, and `dialog-password`. [4][5] Meaning must
   remain understandable from text when the icon is unavailable or unrecognized;
   never use color or icon alone to communicate success/failure.
3. **Respect high-contrast/dark themes.** Do not ship a private theme, force
   hardcoded colors, or override user theme settings. AppStream branding colors, if
   used, should include both `scheme_preference="light"` and
   `scheme_preference="dark"` and be checked for visual contrast in the consuming
   UI; they are presentation hints, not an accessibility certification. [4][7][12]
4. **Do not misuse categories.** `Accessibility` is a menu category for
   accessibility-related tools, not a label asserting that pscku is accessible;
   `PackageManager`/`System` describe the application's function. [2]
5. **Do not disable toolkit accessibility.** The metadata and runtime environment
   must preserve session D-Bus/AT-SPI availability and must not set
   `NO_AT_BRIDGE=1`; GUI helpers should use accessible toolkit dialogs (zenity and
   the session polkit agent) rather than custom non-toolkit widgets. [12] The
   system-provided `org.a11y.Bus` service is part of the desktop/AT-SPI stack, not
   pscku metadata; do not ship or replace it. Existing desktop integration
   documents cover the helper environment and timeout policy.
6. **`Terminal=true` delegates terminal choice.** Let the desktop launch the user's
   preferred terminal rather than hardcoding a terminal binary; the terminal's
   accessibility settings remain under user control. [1][12]
7. **Validation limitation.** Static metadata checks can assert localized text
   presence, standard icon names, and no color-only fields, but actual screen-reader
   behavior, keyboard operation, and AT-SPI roles must be tested manually or in an
   accessible desktop integration environment; they are not proven by
   `desktop-file-validate` or XML well-formedness checks.

## 12. Security considerations for privileged actions and user-controlled metadata

### 12.1 Threat and risk matrix

| Risk | Scenario | Required control / secure default |
| --- | --- | --- |
| Reverse-DNS spoofing / ID collision | A package or user file uses a similar or unowned namespace, or two components share an AppStream ID/action ID; menus, software centers, or polkit show the wrong identity. | Use one owned reverse-DNS ID across artifacts; reject `org.example`/unowned domains in release checks; do not reuse another project's namespace; rely on root-owned `/usr/share` installs and file ownership checks. [1][7][10] |
| User `.desktop` shadowing | A user creates `$XDG_DATA_HOME/applications/<same-id>.desktop` to change labels or `Exec`; desktop menus show the user's version. | Treat user metadata as untrusted user preference; never use desktop entry fields, visibility, or notification hint identity for authorization or privileged execution. Never launch package operations from an unverified desktop file. [1][3][8] |
| Malicious `Exec`/actions/field codes | A crafted desktop file embeds shell metacharacters, option-like values, or unknown field codes; a quicklist action invokes a mutating command without confirmation. | Ship fixed absolute `/usr/bin/pscku`, no field codes in MVP, no mutating `Actions`; use fixed argv/constants in the CLI, never shell interpolation; validate desktop files at build time. [1][12] |
| Icon path / active SVG | `Icon=/path` or a user-controlled SVG points at arbitrary files or contains scripts/external resources. | Use theme name `pscku` and icon files in root-owned hicolor; no absolute paths or URLs in shipped `Icon`/AppStream `<icon>`; use static sanitized SVG/PNG assets. [1][4][7] |
| XDG environment injection into privileged code | User sets `XDG_DATA_DIRS`, `HOME`, `XDG_CONFIG_HOME`, `XDG_RUNTIME_DIR`, or relative paths to make root code read attacker metadata. | Root helper ignores user XDG/HOME and uses fixed root-owned paths; only user-facing unprivileged helpers may consult user environment; relative XDG paths are ignored per spec. [3][12] |
| AppStream content spoofing / unsafe XML or URLs | Untrusted/invalid metainfo claims a false component ID, references a wrong desktop ID, external release URL, or arbitrary URL; XML parser resolves external entities; screenshots leak tracking data. | Validate with `appstreamcli`; use `--no-net`/`AS_VALIDATE_NONET`; disable external entities/DTD fetching in metadata parsers; use owned ID, HTTPS URLs, no secrets/personal data; treat AppStream as descriptive data, never an authorization signal. [7] |
| D-Bus session-bus identity | Any same-user process can own a session bus name or edit user service files; another process claims to be the notification/helper service. | Never treat session-bus name ownership or desktop-entry notification hints as proof of privilege or integrity; D-Bus session services run with user's authority only. [8][9] |
| D-Bus system service metadata | System service file has relative `Exec`, wrong `Name`, missing `User=`, or overly broad bus policy; attacker-owned file or unit shadows name. | Ship no system service in MVP; if added, install root-owned files in `/usr/share/dbus-1/system-services` and `/usr/share/dbus-1/system.d`, require non-root `User=`, exact `<Name>.service` naming, absolute root-owned `Exec`, restrict `<allow own/send_destination>`, validate `SystemdService` unit/alias. Do not trust `AssumedAppArmorLabel` unless profile is enforced. [8][9] |
| Polkit action spoofing / unsafe target policy | A policy uses a broad action (`org.freedesktop.policykit.exec`), `command_line` lookup, `allow_active=yes`, `*_keep`, or lets the UI select arbitrary helper/targets; user replays cached auth for another package operation. | Dedicated actions per fixed verb only; `auth_admin` for all defaults; no `*_keep`; no `yes`/`auth_self*`; no `.rules` shipped; fixed `exec.path` + `argv1`; helper validates all package targets/flags itself; never trust pkexec argument validation. [10][12] |
| Polkit/dialog text injection | Localized or policy text interpolates package names, paths, or control sequences; log/terminal injection or misleading prompts. | Fixed messages, plain text, no untrusted variables in messages; localize only description/message; sanitize any diagnostics/log fields separately. [10][12] |
| Permissions/symlink tampering | Package install writes policy/service/helper into a path writable by non-root or follows a user-controlled symlink; user modifies privileged metadata. | Install helper/policy/service/desktop/icon root-owned under system paths with restrictive modes; package manager verifies ownership/modes; no root writes to user directories; no setuid/setgid helper by default. [12] |

### 12.2 Secure defaults checklist

- [ ] No custom D-Bus service or polkit policy in the default MVP package.
- [ ] No setuid/setgid helper; future helper is root-owned, non-setuid, and validates
      its own arguments.
- [ ] No `NOPASSWD`, polkit `yes`, `auth_self`, or `*_keep` defaults; no `.rules`
      files shipped by pscku.
- [ ] No user-owned paths or `$HOME`/`$XDG_*` metadata read by a privileged helper.
- [ ] Desktop/AppStream/polkit metadata only describes identity and presentation;
      none is an authorization source.
- [ ] All shipped files are static, UTF-8/text or static image inputs, installed
      root-owned under `/usr/share` (except optional admin-managed `/etc` config).
- [ ] No absolute icon paths, no shell metacharacters in `Exec`, no untrusted
      interpolation in labels/messages/URLs.
- [ ] Release check fails on placeholder `org.example`, missing locale fallback,
      missing icon/desktop/AppStream linkage, or unexpected D-Bus/polkit artifacts.

## 13. Validation tooling and deterministic fixture checks

### 13.1 Available tooling on the authoring host (read-only check)

| Tool | Status on 2026-12-20 | Relevant capability |
| --- | --- | --- |
| `desktop-file-validate` | `/usr/sbin/desktop-file-validate`, `desktop-file-utils 0.29-1` | Help states validation against Desktop Entry Spec 1.5; supports `--warn-kde`, `--no-hints`, `--no-warn-deprecated`, `--version`. |
| `xmllint` | `/usr/sbin/xmllint`, libxml2 2.15.4-1 | Supports `--nonet`, `--noout`, `--dtdvalid`; local DTD at `/usr/share/polkit-1/policyconfig-1.dtd`. |
| `pkaction` / `pkcheck` / `pkexec` | present; polkit 128-1 / `pkaction version 128` | Disposable-environment verification only; `pkaction` queries installed actions, `pkcheck` checks authorization. |
| `dbus-daemon` | present; 1.16.6 | Can validate/run a private test bus if an isolated D-Bus integration test is later approved. |
| `appstreamcli` | **missing** (`appstream`/`appstream-glib` not installed) | AppStream validation commands are proposals and were not run here. |
| `polkit-policy-file-validate` | **missing** | Use DTD validation plus custom schema checks; do not claim this tool exists. |

### 13.2 Fixture isolation contract

All metadata checks must be deterministic, offline, unprivileged, and disposable:

```sh
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
umask 077
mkdir -p "$tmp/home/share" "$tmp/home/config" "$tmp/home/cache" \
         "$tmp/home/state" "$tmp/etc/xdg" "$tmp/data/applications" \
         "$tmp/data/icons/hicolor/48x48/apps" "$tmp/data/metainfo" \
         "$tmp/data/dbus-1/services" "$tmp/etc/polkit-1/actions" \
         "$tmp/runtime" "$tmp/log"
chmod 700 "$tmp" "$tmp/runtime"
export XDG_DATA_HOME="$tmp/home/share"
export XDG_DATA_DIRS="$tmp/data"
export XDG_CONFIG_HOME="$tmp/home/config"
export XDG_CONFIG_DIRS="$tmp/etc/xdg"
export XDG_CACHE_HOME="$tmp/home/cache"
export XDG_STATE_HOME="$tmp/home/state"
export XDG_RUNTIME_DIR="$tmp/runtime"
export AS_VALIDATE_NONET=1
export PATH="/usr/bin:/usr/sbin:/bin:/sbin"
# Run validation commands only against files under "$tmp".
```

Do not set `DISPLAY` or call a live session/system bus; if an integration test needs
D-Bus, start a private `dbus-daemon --session --config-file="$tmp/bus.conf"` with
`--print-address` and fake service executables, never connect to the host bus. Do not
run `pacman`, `makepkg`, `sudo`, `pkexec`, `systemctl`, `xfconf`, or package
installation from metadata checks.

### 13.3 Deterministic checks by artifact

| Artifact | Positive check | Required negative fixtures / assertions |
| --- | --- | --- |
| `.desktop` | `desktop-file-validate --warn-kde "$tmp/data/applications/org.example.pscku.desktop"` exits 0; header and keys match Section 5; custom cross-file checker asserts basename ID matches notification hint/AppStream launchable (and future D-Bus name). | Missing `Name`, invalid boolean/value type, unknown field code, duplicate key/group, relative or shell-bearing `Exec`, action group not listed in `Actions`, localized key without base key, missing `Icon` file, `DBusActivatable=true` without implemented service. Expect validator/custom checker nonzero. |
| Desktop actions | Only if implemented: every `Actions=` ID has a matching `[Desktop Action ID]` with localizable `Name`; `desktop-file-validate` exits 0. | Action ID listed with no group, group present but unlisted, empty `Name`, localizable `Exec`, mutating/privileged `Exec`. Reject in review/checker. |
| Icon | Assert `usr/share/icons/hicolor/48x48/apps/pscku.png` exists in fixture with PNG signature and IHDR dimensions 48x48; optional SVG is well-formed XML and contains no script/external URL. | Missing icon, wrong dimensions, absolute `Icon=/...`, extension in `Icon=pscku.png`, SVG with `<script>`/external `href`, icon-only-required status without text. |
| AppStream metainfo | When installed in CI: `AS_VALIDATE_NONET=1 appstreamcli validate --no-net --pedantic "$tmp/data/metainfo/org.example.pscku.metainfo.xml"` exits 0; `appstreamcli validate-tree "$tmp/data"` exits 0 if the available version supports it. Also assert XML is well-formed and has required console-app tags, base+`xml:lang` pairs, matching `desktop-id`. | Remove required `id`/`metadata_license`/`name`/`summary`/`provides/binary`; use non-rDNS ID; missing base English string; `xml:lang` on whole `<description>`; invalid license; wrong/missing desktop launchable; duplicate IDs; external URL/network attempted. Expect nonzero/validator error. |
| D-Bus service | Strict case-sensitive INI checker: one `[D-BUS Service]` group; `Name` valid well-known name and equals filename minus `.service`; `Exec` absolute; optional `SystemdService` is a valid unit/alias; system-bus fixture has `User=` and no root default unless explicitly justified. | Missing `Name`/`Exec`, relative or user-writable `Exec`, mismatched filename/`Name`, duplicate keys, shell-style `Exec`, system service missing `User=`, session service unexpectedly requesting root privileges. No official standalone validator exists; custom checks are required. |
| Polkit policy | `xmllint --nonet --noout --dtdvalid /usr/share/polkit-1/policyconfig-1.dtd` exits 0 (with a local XML catalog mapping the DOCTYPE URL to the local DTD to avoid network); custom checker verifies unique action IDs, owned namespace, exact `auth_admin` defaults, base+locale strings, fixed `exec.path`/`argv1`, no `allow_gui`. | Missing/duplicate action ID, action ID from another namespace, `yes`/`auth_self*`, `*_keep`, `allow_gui`, malformed DTD child, untranslated base missing, user-writable helper path, `.rules` file shipped, or DTD remote fetch attempted. Expect nonzero checker. |
| Cross-artifact identity/locale/accessibility | Assert exact equality of desktop basename ID, AppStream `<launchable>` basename, notification `desktop-entry` constant in implementation tests, and future D-Bus `Name`; assert every localized key has base; assert no `org.example` in release artifacts; assert human-facing labels exist. | Mismatched IDs between artifacts; placeholder shipped; missing locale fallback; AppStream summary/description absent; any status conveyed only by icon/color. |
| Polkit/pkexec runtime | Only in a disposable VM/container with fixture policy installed: `pkaction --action-id <id> --verbose` lists expected defaults; `pkcheck` behavior matches policy; no host install. | Policy not registered, wrong defaults, auth cached with `*_keep`, unexpected action exposed, root helper runnable without authentication. Never run these against host in metadata unit tests. |

### 13.4 Tool notes and non-claims

- `desktop-file-validate 0.29` support for Desktop Entry 1.5 was confirmed from
  its help/version output; it does **not** replace cross-file identity checks,
  localization-completeness checks, icon-dimension checks, or security review.
- The local polkit DTD validation command was checked read-only against an existing
  policy and succeeds with exit 0, but under `--nonet` libxml2 warns when the
  XML DOCTYPE's HTTP system identifier cannot be fetched. A deterministic offline
  check should provide a local XML catalog or otherwise map
  `http://www.freedesktop.org/software/polkit/policyconfig-1.dtd` to
  `/usr/share/polkit-1/policyconfig-1.dtd`.
- `appstreamcli` is not installed on the authoring host, so no AppStream validation
  was executed here. Its commands above are proposed CI/package-build checks based
  on the AppStream manual page [7].
- No fixture validation, icon/graphics inspection in a live desktop, Orca/AT-SPI
  session, D-Bus activation, or pkexec authorization test was executed for this
  document. Do not claim those checks passed.

## 14. Open questions and limitations

- **Owned domain / final production ID:** The repository has no evidence of domain
  ownership. `org.example.pscku` is a documentation placeholder and
  `org.pscku.pscku` is conditional on controlling `pscku.org`. Finalize and record
  the owned domain before producing any installed metadata.
- **Project license:** The repository has no root `LICENSE`; the AppStream sample's
  `project_license` is illustrative and must be replaced with the actual SPDX
  expression once chosen. `metadata_license` should likewise be chosen by the
  project (FSFAP is a suggested permissive default).
- **Desktop entry default invocation:** A visible `Terminal=true` launcher needs a
  meaningful no-argument CLI experience; if the CLI only prints help and exits,
  coordinate `NoDisplay`/launcher behavior with the CLI contract.
- **AppStream tool availability:** `appstreamcli` is absent on the current host;
  AppStream metadata cannot be validated here without installing tooling (not done)
  or using a separate CI container. The sample is schema-shaped from the current
  AppStream 1.2 documentation but was not machine-validated with `appstreamcli`.
- **No D-Bus/polkit implementation:** pscku currently ships no D-Bus service,
  helper, or polkit action; future paths, action annotations, and bus policy need
  separate security and lifecycle review as stated in the companion documents.
- **Accessibility verification:** This research defines metadata/content checks,
  not a screen-reader or keyboard accessibility test; actual AT-SPI/Orca behavior
  and focus/keyboard timing depend on the toolkit and desktop session.
- **Other desktop/file associations:** This document does not add MIME definitions
  for Arch package files, modify `mimeapps.list`, or define Thunar custom actions;
  those remain deferred per [`xfce-integration.md`](xfce-integration.md).
- **Specification evolution:** Versions above are current as accessed on 2026-12-20;
  AppStream 1.2 validation rules and desktop-entry/XDG specs can change. Re-check
  the primary URLs before release.

## 15. Sources

All web sources accessed **2026-12-20**; each listed URL returned HTTP 200 on that
date. Local observations are read-only from the same date.

1. Freedesktop.org, *Desktop Entry Specification*, Version 1.5 (publication
   2020-04-27). Main document and subpages: file naming, basic format, value types,
   localized values, recognized keys, `Exec` key and field codes, D-Bus activation,
   MIME type registration, additional actions:
   <https://specifications.freedesktop.org/desktop-entry-spec/latest/> and the
   same-directory subpages `file-naming.html`, `recognized-keys.html`,
   `exec-variables.html`, `dbus.html`, `extra-actions.html`, `localized-keys.html`,
   and `value-types.html` (accessed 2026-12-20).
2. Freedesktop.org, *Desktop Menu Specification*, Version 1.1 (publication
   2016-08-20), including file paths and registered/additional categories:
   <https://specifications.freedesktop.org/menu-spec/latest/>,
   <https://specifications.freedesktop.org/menu-spec/latest/paths.html>,
   <https://specifications.freedesktop.org/menu-spec/latest/category-registry.html>,
   <https://specifications.freedesktop.org/menu-spec/latest/additional-category-registry.html>
   (accessed 2026-12-20).
3. Freedesktop.org, *XDG Base Directory Specification*, Version 0.8 (publication
   2021-05-08): <https://specifications.freedesktop.org/basedir-spec/latest/>
   (accessed 2026-12-20).
4. Freedesktop.org, *Icon Theme Specification*, Version 0.13 (publication
   2013-07-02), including `hicolor` requirement, lookup/inheritance, and
   application-icon installation: <https://specifications.freedesktop.org/icon-theme-spec/latest/>
   (accessed 2026-12-20).
5. Freedesktop.org, *Icon Naming Specification*, Version 0.8.90 (publication
   2007-08-09), including naming constraints and standard action/application/MIME/
   status icon names: <https://specifications.freedesktop.org/icon-naming-spec/latest/>
   (accessed 2026-12-20).
6. Freedesktop.org, *Association between MIME types and applications* (MIME Apps
   Specification), Version 1.0.1 (publication 2014-09-07):
   <https://specifications.freedesktop.org/mime-apps-spec/latest/> (accessed
   2026-12-20).
7. AppStream Project / Matthias Klumpp, *AppStream 1.2 documentation* (docs index
   published 2026-11-10), including generic component, desktop/console application
   metadata, localization, quickstart/translation, validation issues, and
   `appstreamcli` manual page:
   <https://www.freedesktop.org/software/appstream/docs/>,
   <https://www.freedesktop.org/software/appstream/docs/chap-Metadata.html>,
   <https://www.freedesktop.org/software/appstream/docs/sect-Metadata-Application.html>,
   <https://www.freedesktop.org/software/appstream/docs/sect-Metadata-ConsoleApplication.html>,
   <https://www.freedesktop.org/software/appstream/docs/sect-Metadata-Localization.html>,
   <https://www.freedesktop.org/software/appstream/docs/chap-Validation.html>,
   <https://www.freedesktop.org/software/appstream/docs/chap-Quickstart.html>,
   <https://www.freedesktop.org/software/appstream/docs/sect-Quickstart-Translation.html>,
   <https://www.freedesktop.org/software/appstream/docs/re01.html> (accessed
   2026-12-20).
8. Freedesktop.org, *D-Bus Specification*, Version 0.43 (revision 2024-10-29),
   including names, object paths, service files, activation, and systemd activation:
   <https://dbus.freedesktop.org/doc/dbus-specification.html> (accessed 2026-12-20).
9. Freedesktop.org, `dbus-daemon(1)` documentation (service-file syntax, session/
   system search directories, system bus policy locations):
   <https://dbus.freedesktop.org/doc/dbus-daemon.1.html> (accessed 2026-12-20);
   local `dbus-daemon --version` reported 1.16.6 on 2026-12-20.
10. Freedesktop.org Polkit documentation: `polkit(8)` (actions, defaults,
    annotations, rules), `pkexec(1)` (action selection, no argument validation, GUI
    environment note), `pkaction(1)` (installed-action inspection):
    <https://polkit.pages.freedesktop.org/polkit/polkit.8.html>,
    <https://polkit.pages.freedesktop.org/polkit/pkexec.1.html>,
    <https://polkit.pages.freedesktop.org/polkit/pkaction.1.html> (accessed
    2026-12-20).
11. Local read-only host observations on 2026-12-20: `desktop-file-validate 0.29`
    help/version (Desktop Entry 1.5), `xmllint` / libxml2 2.15.4-1, `polkit` 128-1
    and `pkaction version 128`, `dbus-daemon 1.16.6`, `/usr/share/polkit-1/policyconfig-1.dtd`,
    `/usr/share/polkit-1/actions/org.freedesktop.policykit.policy`, existing
    `/usr/share/dbus-1/services/*`, and absence of `appstreamcli` and
    `polkit-policy-file-validate`.
12. Companion pscku research contracts used for normative consistency:
    [`xfce-integration.md`](xfce-integration.md), [`x11-xfce.md`](x11-xfce.md),
    [`privilege-boundary.md`](privilege-boundary.md),
    [`config-format.md`](config-format.md), and [`minimal-runtime.md`](minimal-runtime.md).
