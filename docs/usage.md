# pscku v0.5 usage guide

This guide documents the behavior implemented by the **v0.5.0** CLI. The
normative design documents under [`design/`](design/) and
[`research/`](research/) describe a broader planned surface and carry status
headers identifying the implemented subset; commands or behaviors not listed
here as implemented are not exposed by the v0.5 CLI. v0.5 adds the protected-root
orphan cleanup mode `remove --orphans` with the orphan-only options
`--include-foreign`, `--include-optional`, and repeatable `--keep <pkg>`. Orphan
planning is unprivileged and read-only over strict host pacman configuration
(`pacmanconf.LoadStrict`), fd-based no-follow preflight of existing local/sync
DB files, and the state snapshot parsed from exact read-only
`pacman -Qii --color never` then `pacman -Slq --color never` queries (not direct
local `desc`-file parsing or plain `pacman -Q`); it
never refreshes sync databases, uses the network, rewrites pacman `%REASON%`, or
changes the fixed helper or v0.4 logging schema/events. Every executed
`remove --orphans` invocation including `--dry-run` refuses euid 0; `--root` is
rejected with `--orphans` and alternate/host-root configuration fails closed.
Existing v0.3/v0.4 commands, options, configuration schema, cache/state formats,
helper, logging schema, and historical release notes are unchanged; no new
configuration keys, environment variables, durable requested/keep store,
logging switch, or production config-path override seam are added. The
normative v0.5 orphan contracts are
[`design/orphans-cli-v0.5.md`](design/orphans-cli-v0.5.md),
[`design/orphans-architecture-v0.5.md`](design/orphans-architecture-v0.5.md),
[`design/orphans-test-v0.5.md`](design/orphans-test-v0.5.md),
[`design/orphans-audit-resolutions-v0.5.md`](design/orphans-audit-resolutions-v0.5.md)
(the authoritative normative appendix), with the migration checklist in
[`design/orphans-release-v0.5.md`](design/orphans-release-v0.5.md); the v0.4
logging contracts remain
[`design/logs-cli-v0.4.md`](design/logs-cli-v0.4.md),
[`design/logging-integration-v0.4.md`](design/logging-integration-v0.4.md),
[`design/logging-architecture-v0.4.md`](design/logging-architecture-v0.4.md),
[`design/logging-audit-resolutions-v0.4.md`](design/logging-audit-resolutions-v0.4.md),
and [`design/logging-test-v0.4.md`](design/logging-test-v0.4.md). Release
verification evidence, when recorded, is in [`../CHANGELOG.md`](../CHANGELOG.md)
and the current [`release/v0.5.0.md`](release/v0.5.0.md) release notes; historical
release notes remain at [`release/v0.4.0.md`](release/v0.4.0.md),
[`release/v0.3.0.md`](release/v0.3.0.md),
[`release/v0.2.0.md`](release/v0.2.0.md), and
[`release/v0.1.0.md`](release/v0.1.0.md). This guide does not claim test
results.

## Contents

- [Requirements and build](#requirements-and-build)
- [Building, testing, and release metadata](#building-testing-and-release-metadata)
- [Installation, helper boundary, and admin policy](#installation-helper-boundary-and-admin-policy)
- [Global CLI conventions](#global-cli-conventions)
- [JSON output envelope, freshness, and exit statuses](#json-output-envelope-freshness-and-exit-statuses)
- [Commands](#commands)
- [`remove --orphans`](#remove---orphans)
- [Structured operation logging and eligible mutations](#structured-operation-logging-and-eligible-mutations)
- [Logs commands](#logs-commands)
- [Local structured logs: layout, rotation, privacy, and limits](#local-structured-logs-layout-rotation-privacy-and-limits)
- [AUR metadata cache, layout, and privacy](#aur-metadata-cache-layout-and-privacy)
- [External manifest v1 and source registry](#external-manifest-v1-and-source-registry)
- [Configuration](#configuration)
- [Filesystem paths](#filesystem-paths)
- [Security guarantees and v0.5 limitations](#security-guarantees-and-v05-limitations)
- [Troubleshooting](#troubleshooting)

## Requirements and build

- Linux host with Arch Linux/pacman conventions for useful official package
  queries/mutations and AUR/sandbox operation. State and cache locking assume a
  local filesystem (advisory `flock` semantics are not claimed across network
  filesystems).
- Go 1.23 or newer (the module declares `go 1.23`) and only the Go standard
  library. Builds use `CGO_ENABLED=0`; no new module dependencies are required.
- Bash for `scripts/build-release.sh` and the `Makefile`.
- Host tools used at runtime by the wired commands:
  - `pacman` and `pacman-conf` for official read-only queries, official helper
    execution, and effective pacman path discovery;
  - `/usr/bin/sudo` and the fixed helper for real official package mutations;
  - `/usr/bin/gpg` for `source add` public-key import/verification and for
    verifying external manifest detached signatures (with an isolated private
    keyring copy);
  - `/usr/bin/git` for exact-commit AUR repository retrieval in `aur review` and
    `aur build` (no shell, fixed sanitized environment, fresh private temporary
    workspace per operation);
  - `/usr/bin/bwrap` and Linux user namespaces, seccomp, overlayfs, and the
    probed sandbox capabilities for `aur build`.
- Administrator-provisioned build rootfs template at
  `/usr/lib/pscku/buildroot` for `aur build`: a real directory (not a symlink)
  not writable by group/others, containing an executable regular
  `/usr/bin/makepkg`, a regular `/etc/makepkg.conf`, and a pacman local package
  database at `/var/lib/pacman/local` (per-package `desc` files) with all
  required build/check dependencies. pscku never creates this rootfs or
  auto-installs dependencies into it.

`aur review`/`aur build` require network access (there is no persistent Git
cache) and mutable pscku state/workspace access; `aur review` also requires
interactive stdin and stderr terminals. `aur search`/`aur info` and external
sources require network unless replaying a valid cached AUR snapshot or
verified cached external state offline. The AUR cache and cache commands
assume a local filesystem with atomic same-filesystem rename, fsync, and
advisory `flock`. Browser/desktop/password helpers are never used.

`remove --orphans` requires no new external tools, network, helper, or
persistent Git/artifact/orphan cache or state. It acquires and parses its
read-only state snapshot (installed state via `ParseQii`, literal sync names via
`ParseNameList`) through the single injected runner using the exact fixed
vectors `pacman -Qii --color never` then `pacman -Slq --color never` (fixed
`/usr/bin/pacman`, no shell, no operands, no `--`, no `-Sy`/refresh, no
config/root/dbpath overrides, sanitized `LC_ALL=C`/`LANG=C` environment, bounded
output/deadlines); it does not directly parse local `desc` files or use plain
`pacman -Q`. Host pacman configuration is read through strict
`pacmanconf.LoadStrict` (including `Include`/duplicate-repo rejection,
non-absolute `DBPath`, empty/missing `Architecture` with no host fallback, and
`HoldPkg` patterns compiled with the conservative orphan fnmatch subset; no
production config-path override seam is added). A read-only fd-based
no-follow preflight checks `<DBPath>/local`, `<DBPath>/sync`,
`<DBPath>/local/ALPM_DB_VERSION` (regular readable non-symlink file of size 1..32 bytes containing 1..18 decimal digits, optionally followed by exactly one final LF), and each configured
`<DBPath>/sync/<repo>.db` before either query, creating or changing nothing,
taking no locks, and performing no `db.lck` probes or directory creation. Orphan
planning writes no local DB/`%REASON%` or pscku state/cache/lock files and never
refreshes sync databases or uses the network.

Structured operation logging and the `logs` commands use only the local
`<state>/pscku/logs` directory and require no additional tools, configuration,
network access, or elevation. They assume a local filesystem with advisory
`flock`, dirfd-relative operations, and fsync semantics; no extra packages are
required.

## Building, testing, and release metadata

Exact Makefile targets and commands:

| Target | Command | Result |
| --- | --- | --- |
| `make build` (default) | `CGO_ENABLED=0 bash scripts/build-release.sh` | Builds `dist/pscku`, `dist/pscku-helper`, writes and verifies `dist/SHA256SUMS`. |
| `make test` | `go test -count=1 ./...` | Runs the full Go test suite without test caching. |
| `make vet` | `go vet ./...` | Runs `go vet` over all packages. |
| `make fmt-check` | `gofmt -l` over tracked `*.go` files from `git ls-files` | Fails if any tracked Go file is not gofmt-clean. |
| `make release` | `make test vet fmt-check build` then `cd dist && sha256sum -c SHA256SUMS` | Runs checks, builds, and verifies checksums. |
| `make clean` | `rm -rf -- dist` | Removes only `dist/`. |

The release build script:

- takes no arguments and exits `2` if given any;
- sets `LC_ALL=C`, `TZ=UTC`, `CGO_ENABLED=0`, `GOFLAGS=""`, and `umask 022`;
- builds both binaries with `-trimpath -buildvcs=false` and `-ldflags` metadata;
- writes `SHA256SUMS` with `sha256sum` for `pscku` and `pscku-helper`;
- never pushes, publishes, deploys, or reads credentials.

Build metadata resolution:

- Compiled-in Go default: `internal/buildinfo.Version` is `0.5.0`; commit/date
  are `unknown` unless injected. `pscku --version` prints
  `pscku 0.5.0` (plus `(commit <sha>, built <date>)` when known);
  `pscku --json version` data is only `{"name":"pscku","version":"<version>"}`.
- `scripts/build-release.sh` resolves:
  - Version: `PSCKU_VERSION` (leading `v` stripped) overrides; otherwise
    `git describe --tags --match 'v[0-9]*' --dirty` if inside a git work tree
    and a matching tag/describe is available (its leading `v` is stripped; the
    result can include commit counts and a `-dirty` suffix); otherwise fallback
    `0.5.0-dev`.
  - Commit: `PSCKU_COMMIT`; otherwise `git rev-parse HEAD`; otherwise `unknown`.
  - Date: `PSCKU_BUILD_DATE`; otherwise `SOURCE_DATE_EPOCH` converted to UTC
    `YYYY-MM-DDTHH:MM:SSZ`; otherwise the last git commit timestamp; otherwise
    current UTC time.
- The script always injects the resolved version, so an untagged local build
  reports a described version or `0.5.0-dev`, not the compiled default `0.5.0`.
  To report exactly `0.5.0`, build from a clean tree at tag `v0.5.0` or set
  `PSCKU_VERSION=0.5.0`:

```sh
PSCKU_VERSION=0.5.0 make build
./dist/pscku --version
./dist/pscku --json version
```

CI uses `PSCKU_VERSION=0.5.0` and asserts `pscku 0.5.0` / JSON version `0.5.0`,
alongside the existing format, vet, test, race, build, and checksum checks.
Current release notes are [`release/v0.5.0.md`](release/v0.5.0.md).
Historical release notes remain unchanged at [`release/v0.4.0.md`](release/v0.4.0.md),
[`release/v0.3.0.md`](release/v0.3.0.md),
[`release/v0.2.0.md`](release/v0.2.0.md), and
[`release/v0.1.0.md`](release/v0.1.0.md). Release scope, observed verification
evidence, unverified boundaries, and known limitations for this release line,
where recorded, are in [`../CHANGELOG.md`](../CHANGELOG.md) and release notes;
this guide does not claim verification commands passed. The normative v0.5
orphan contracts are [`design/orphans-cli-v0.5.md`](design/orphans-cli-v0.5.md),
[`design/orphans-architecture-v0.5.md`](design/orphans-architecture-v0.5.md),
[`design/orphans-test-v0.5.md`](design/orphans-test-v0.5.md),
[`design/orphans-audit-resolutions-v0.5.md`](design/orphans-audit-resolutions-v0.5.md)
(the authoritative normative appendix), with the migration checklist in
[`design/orphans-release-v0.5.md`](design/orphans-release-v0.5.md). The v0.4
logging contracts remain unchanged:
[`design/logs-cli-v0.4.md`](design/logs-cli-v0.4.md),
[`design/logging-integration-v0.4.md`](design/logging-integration-v0.4.md),
[`design/logging-architecture-v0.4.md`](design/logging-architecture-v0.4.md),
[`design/logging-audit-resolutions-v0.4.md`](design/logging-audit-resolutions-v0.4.md),
and [`design/logging-test-v0.4.md`](design/logging-test-v0.4.md).

## Installation, helper boundary, and admin policy

`make` does not install either binary, provision the build rootfs, or create or
edit sudoers, polkit, or doas configuration. Installation and provisioning are
administrator actions. v0.5 introduces no helper, install-layout, audit-sink, or
sudoers change and no production config-path override seam; orphan planning is
unprivileged and passes only the exact sorted candidate names to the same
unchanged helper `remove` action. Interactive TTY requirements, pacman/`HoldPkg`
prompts (default **No**), and `.pacsave` behavior are preserved; there is no
`--recursive`, `--no-save`, `--nosave`, or implicit `--noconfirm`.

Recommended root-owned layout:

| Path | Owner | Mode | Notes |
| --- | --- | --- | --- |
| `/usr/bin/pscku` | `root:root` | `0755` | User-facing CLI. This location is a packaging convention; pscku does not hard-code its own path. Run it as an unprivileged user, never with `sudo`. |
| `/usr/lib/pscku/pscku-helper` | `root:root` | `0755` | Fixed helper path hard-coded in the CLI. Must be root-owned, executable, **not setuid/setgid**, and not group/world-writable. |
| `/var/log/pscku` | `root:root` | `0700` | Fixed helper audit directory. The helper creates it if missing only when running as root and validates exact ownership/mode when present. |
| `/var/log/pscku/helper-audit.jsonl` | `root:root` | `0600` | Mandatory helper audit sink (single-link regular file). The helper creates it with `0600` if missing and fails closed if the directory/file is unsafe. |
| `/usr/lib/pscku/buildroot` | `root:root` | root-owned, not group/world-writable, not a symlink | Administrator-provisioned build template for `aur build`. Must contain executable regular `/usr/bin/makepkg`, regular `/etc/makepkg.conf`, and `/var/lib/pacman/local` package metadata with required build/check dependencies. pscku never modifies it; builds mount it through a fresh writable overlay. |

Illustrative manual installation (run as administrator; adjust paths only at the
packaging level, not the helper path):

```sh
sudo install -Dm0755 dist/pscku /usr/bin/pscku
sudo install -Dm0755 dist/pscku-helper /usr/lib/pscku/pscku-helper
sudo install -d -m0700 -o root -g root /var/log/pscku
```

Provision `/usr/lib/pscku/buildroot` separately with `base-devel`/makepkg, a
controlled `makepkg.conf`, and the build/check dependencies needed by the AUR
packages you intend to approve and build. pscku does not install this rootfs or
resolve/install AUR dependencies automatically; if a dependency is missing,
`aur build` fails with `planner.build.dependency_unmet` diagnostics.

Verify the helper path and permissions after installation:

```sh
ls -l /usr/lib/pscku/pscku-helper
stat -c '%U:%G %a' /usr/lib/pscku/pscku-helper
pscku doctor
```

Expected: root-owned mode `755`, no setuid/setgid bits, and `pscku doctor`
reports `helper.capability` as `ok` (or `warn` if the helper is not installed).
`doctor` only inspects the helper path and does not verify sudo policy or the
build rootfs; `aur build` preflight checks the build rootfs and capabilities.

### Administrator sudo policy example

The v0.4/v0.5 production CLI elevates only by running:

```text
/usr/bin/sudo -- /usr/lib/pscku/pscku-helper <action> [operands...]
```

It verifies the fixed absolute `/usr/bin/sudo` and helper paths, uses a fixed
environment (`LC_ALL=C`, `LANG=C`, `PATH=/usr/bin:/bin`) and working directory
`/`, and has no fallback elevator. Authentication is handled solely by the
host's sudo policy.

Create a delegated group (for example `pscku`), add trusted users, and install a
policy allowing only the fixed helper. Example `/etc/sudoers.d/pscku`:

```text
# Illustrative only. Validated with visudo. No NOPASSWD, SETENV, ALL, shell,
# wildcard arguments, or direct /usr/bin/pacman rule.
%pscku ALL=(root) NOSETENV: /usr/lib/pscku/pscku-helper
```

Administrator steps (illustrative):

```sh
sudo groupadd --system pscku
sudo usermod -aG pscku "$USER"   # log in again for the new group
printf '%s\n' '%pscku ALL=(root) NOSETENV: /usr/lib/pscku/pscku-helper' | sudo tee /etc/sudoers.d/pscku >/dev/null
sudo chown root:root /etc/sudoers.d/pscku
sudo chmod 0440 /etc/sudoers.d/pscku
sudo visudo -cf /etc/sudoers.d/pscku
```

Policy requirements and warnings:

- **Allow only the fixed helper path.** Do not allow `/usr/bin/pacman`, a shell,
  `/usr/bin/pscku`, or any wildcard command.
- **Do not use `NOPASSWD`, `SETENV`, or `ALL`.** The helper expects to be run as
  root after sudo authenticates the user. `NOSETENV` and sudo's default
  `env_reset` are defense in depth; the helper independently clears the child
  environment.
- Because the rule does not list arguments, sudo permits arbitrary arguments to
  the helper; that is acceptable only because the helper's own closed grammar
  rejects anything except its three actions and validated package operands.
- Keep `/etc/sudoers` and `/etc/sudoers.d` root-owned and validated with
  `visudo`. pscku never edits policy files or installs a helper automatically.

Helper behavior:

- Refuses to run unless euid is 0; returns helper exit `64` for rejected/policy
  failures, `65` for protocol/spawn failures, `75` when spawn is busy, and `66`
  when a started pacman child fails or is signaled.
- Writes a mandatory `pre_launch` JSONL audit record (`pscku.helper.audit.v1`)
  before launching pacman and a `completion` record after; if the audit sink is
  missing in an unsafe state or cannot be written, the helper fails closed
  without spawning pacman.
- Executes only `/usr/bin/pacman` from `/` with fixed `LC_ALL=C`, `LANG=C`,
  `PATH=/usr/bin:/bin`, and the closed action mappings:
  - `install <targets...>` -> `pacman -S --needed --color never -- <targets...>`
  - `remove <names...>` -> `pacman -R --color never -- <names...>`
  - `full-upgrade` -> `pacman -Syu --color never`
- Maps pacman stdout and stderr to the helper's stderr so pscku stdout remains
  reserved for requested data or a JSON envelope. It preserves pacman's
  interactive prompts and never adds `--noconfirm` or touches `db.lck`.

## Global CLI conventions

Invocation grammar:

```text
pscku [options] <command> [command-arguments and options] [--] [operands...]
pscku remove <pkg>... [options]
pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options]
pscku source <add|list|remove|enable|disable> [options] [--] [operands...]
pscku aur <search|info|review|build|install> [options] [--] [operands...]
pscku cache <status|verify|prune> [options] [--] [operands...]
pscku logs <status|show|purge> [options] [--] [operands...]
pscku help [command...]
```

`remove --orphans` takes **zero operands**; any operand (including after `--`)
is `usage.invalid_argument` (exit 2) at validation step 9 with details
`{"command":"remove","option":"--orphans","argument_index":<first operand 1-based index>}`.
`--orphans` is a boolean flag taking no value (`--orphans=true` is
`usage.invalid_argument`, exit 2). `--include-foreign` and `--include-optional`
are orphan-only opt-in flags; `--keep <pkg>` is repeatable and orphan-only.
`--recursive` and `--no-save` remain unknown flags (`usage.unknown_flag`, exit
2) everywhere, including with `--orphans`.

- Built-in `--help` usage lines use a compact `[options]` placeholder rather
  than enumerating every accepted flag (for example
  `pscku install <target>... [options]`,
  `pscku cache prune [--dry-run] [options]`, and
  `pscku logs purge [--dry-run] [options]`). The per-command synopses below
  expand commonly used flags for readability; both describe the same accepted
  option set documented in this guide.
- Options use `--long` names; `-h` is the only short option. Value options accept
  `--flag value` or `--flag=value`; boolean options take no value (`--json=true`
  is a usage error).
- Options may appear before or after the command path, before `--`. `--` ends
  option parsing.
- Every option is single-occurrence except repeatable `--fingerprint`,
  `--allowed-origin`, and `--key-file` for `source add` and repeatable `--keep`
  for `remove --orphans`. Repeated/conflicting single-occurrence options
  (including repeated `--orphans`, `--include-foreign`, `--include-optional`,
  `--dry-run`, `--yes`, `--plan-digest`, and `--root`) fail with
  `usage.conflict` (exit 2); duplicate `--keep` values are allowed and
  deduplicated only after each value validates. Unknown options/commands fail
  with `usage.unknown_flag`/`usage.unknown_command` (exit 2). `-h`/`--help` after a
  valid command path (including root) prints help and exits `0`, ignoring other
  flags/unknown options and duplicate/conflict checks once the command path is
  valid (`pscku cache prune --help --bogus` is help, exit `0`; `pscku unknown
  --help` remains an unknown command). By contrast, `--version`, the `version`
  command, and the `help` command short-circuit after command resolution but
  still fail on unknown options or earlier syntax errors (`pscku --version
  --bogus`, `pscku version --bogus`, and `pscku help search --bogus` fail
  `usage.unknown_flag`, exit 2).
- `pscku help` and `pscku --help` print root help; `pscku help <command>`,
  `pscku help <group>`, `pscku help source.add`, `pscku help source add`,
  `pscku help cache status`, `pscku help cache.verify`, `pscku help logs`,
  `pscku help logs status`, `pscku help logs.status`, `pscku help logs.show`,
  `pscku help logs.purge`, and `pscku <command> --help` print the requested
  help. `pscku help remove`, `pscku remove --help`, and `pscku remove -h`
  advertise both usage forms:
  `pscku remove <pkg>... [options]` and
  `pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options]`;
  remove help never advertises `--recursive`, `--no-save`, or helper/pacman
  flags. Root help lists groups in order `source`, `aur`, `cache`, `logs`, then
  `repair`/`doctor`/`version`/`help`; `logs` group help advertises only common
  presentation flags (not `--dry-run`), while `logs.purge` help advertises
  `--dry-run` and never `--yes`. Dotted paths are valid help topics only.
  Help/version responses do not load configuration, inspect environment paths,
  or access the cache or logs directory. A bare `pscku` prints help only when
  both stdin and stdout are terminals; otherwise it is `usage.no_command`
  (exit 2). `pscku cache` and `pscku logs` with no help/version request are
  `usage.missing_argument` (exit 2) with command/details `"cache"` or `"logs"`
  (missing `logs` details include `{"command":"logs","argument_index":<n>}`);
  unknown `logs` subcommands and `logs prune` are `usage.unknown_command`
  (exit 2).
- Standard streams are a contract: stdout carries requested data or exactly one
  JSON envelope; stderr carries diagnostics, warnings, prompts, and mutation
  child output. Child output never corrupts JSON stdout. `aur review` renders
  its human presentation to stdout and its JSON-mode presentation to stderr
  before the prompt/handshake; `aur build` discards sandbox child output. Real
  `logs purge` writes its preview and default-**No** prompt to stderr in both
  human and JSON modes; stdout receives the final human summary or one JSON
  envelope only. `logs show` writes one line per validated record (plus any
  truncation line) to stdout in human mode; rejected raw lines/content are
  never emitted.
- Read-only commands (`search`, `info`, `list`, `upgradeable`, `doctor`,
  `source list`, `aur search`, `aur info`, `cache status`, `cache verify`,
  `logs status`, `logs show`, `version`, `help`) never elevate. `--dry-run`
  for official package mutations, `cache prune --dry-run`, and `logs purge
  --dry-run` never elevate or mutate. `cache status` and `cache verify` never
  read config/registry/state; `cache status`, `cache verify`, and `cache prune
  --dry-run` never create or modify the cache root, directories, lock files,
  temp files, or quarantine entries, and `cache prune` (real and `--dry-run`)
  takes only a bounded read-only state-reference snapshot/shared existing state
  lock released before cache scanning and never modifies state. `logs status`
  and `logs show` never create or modify the logs directory, state components,
  files, rotations, lock sidecars, or any other path, and never acquire locks;
  `logs purge --dry-run` is likewise zero-write and never prompts or reads
  stdin. `logs status` never opens log files for reading; `logs show` only
  reads recognized log files. `logs` commands never read config/registry/state/
  cache content or `PSCKU_CONFIG`/`PSCKU_PROFILE`/`PSCKU_OFFLINE`.
- Real package mutations require interactive stdin and stderr TTYs and reject
  `--no-input`; non-TTY/`--no-input` runs fail closed before config/planner
  resolution with `policy.unattended_unsupported` (exit 5). This applies even
  when `--yes` is present and, for real `remove --orphans`, even when the
  candidate set is empty. `--yes` only suppresses pscku's own confirmation
  prompt on an interactive TTY after plan resolution and revalidation; it is
  never passed to pacman as `--noconfirm` and never answers pacman/`HoldPkg`
  prompts. `--yes` has no effect on `--dry-run` or a zero-candidate orphan no-op.
  `--yes` is not accepted by `source`, `aur`, or `repair`.
- Running any mutating command (`install`/`remove`/`upgrade` without
  `--dry-run`, any `source` mutation, `aur review/build/install`, `repair`,
  `cache prune` including `--dry-run`, or `logs purge` including `--dry-run`)
  as euid 0 fails with `policy.root_execution_denied` (exit 5) before side
  effects. **Orphan-only supersession:** every executed `remove --orphans`
  invocation — including `--dry-run`, a zero-candidate no-op, and cases with
  post-syntax operands — refuses euid 0 at validation step 6 with
  `policy.root_execution_denied` (exit 5, details exactly
  `{"command":"remove"}`) before environment lookup, path resolution/stat,
  config load, runner/pacman invocation, prompt, or stdin read. Its error emitter
  is environment-free (no `LookupEnv`, for example no `NO_COLOR`/`TERM` lookup),
  root read-only admission is never used for orphan mode, and root creates no
  logger. Help/version short-circuits still exit 0 before this gate. Ordinary
  commands retain their prior euid rules (including ordinary `remove --dry-run`
  root read-only admission). `source add`/`remove`/`enable`/`disable` and
  `aur *` mutations are also refused as root before config/state reads.
  `cache prune` root refusal happens before any config/path/cache/state read,
  preview scan, lock, prompt, or stdin read. Every executed `logs.*` command
  (`logs status`, `logs show`, `logs purge` including `--dry-run`) refuses euid 0
  with `policy.root_execution_denied` (exit 5, details
  `{"command":"<logs.status|logs.show|logs.purge>"}`) before environment/path
  resolution, stat/open/scan, locking, prompting, or stdin read; root read-only
  path admission is not used for `logs`. Usage/applicability checks precede the
  euid gate: euid-0 `logs status --offline` is `usage.unsupported_flag` (exit 2)
  and `pscku logs` is `usage.missing_argument` (exit 2); the euid gate precedes
  operand rejection, so euid-0 `logs status extra` is
  `policy.root_execution_denied` (exit 5). Similarly euid-0
  `pscku remove --orphans --root /tmp` is `usage.unsupported_flag` (exit 2) at
  applicability step 4, while euid-0 `pscku remove --orphans --dry-run` and
  euid-0 `pscku remove --orphans extra` are `policy.root_execution_denied`
  (exit 5).
- Root read-only invocations (`search`, `info`, `list`, `upgradeable`,
  `doctor`, `source list`, `aur search`, `aur info`, `cache status`,
  `cache verify`, and ordinary `--dry-run` previews) are admitted only when
  every existing component of each accessed path (including `/` and every
  config/registry/keyring/state/cache/alternate-root path) is root-owned, not
  group/world-writable, and not a symlink; root read-only admission is never
  used for `remove --orphans`, which always refuses euid 0. A path whose existing
  ancestors pass
  that check and whose remaining descendant is missing is admitted, because a
  non-root user cannot create it. Otherwise the invocation fails
  `policy.root_execution_denied` (exit 5) before reading file contents or side
  effects. `cache status`/`cache verify` check existing cache paths only (cache
  base/root/v1, `blobs`, `entries`, `entries/aur-rpc`, `tmp`, `quarantine`,
  `locks`, `.lock`, `workspaces`, `git`, and existing lock paths) and never
  config or state paths. AUR metadata read-only admission also checks the cache
  paths the AUR class accesses (plus config paths when config is loaded). Under
  euid 0, AUR metadata runs in no-cache-write mode: a valid cache entry may be
  read in read-only mode and fresh live data may be returned, but no cache/
  state/lock directory, lock file, temp file, entry, blob, touch, or commit is
  created. `version` and `help` never load config or access paths.
- `--no-config` disables config/profile discovery and the source registry; in
  auto search/info it removes external from the effective source order without
  a warning, while explicit `--source external` fails closed with
  `source.unavailable` (exit 3, diagnostic `planner.source.disabled`). For
  `remove --orphans`, `--no-config` affects only pscku config/profile/registry
  discovery and never skips strict host pacman config (`LoadStrict`), `HoldPkg`,
  local DB, or sync DB resolution. Source commands reject
  `--config`/`--no-config`/`--profile`. `cache` and `logs` commands reject
  `--config`, `--no-config`, and `--profile` as `usage.unsupported_flag` (exit 2)
  before any config/profile access.
- `--offline` makes no network attempts for supported commands. Official
  queries use local metadata; external remote sources replay verified cached
  state/blobs (no writes) and local-directory sources re-read verified local
  files without state/cache/lock writes; AUR `search`/`info` replay valid cached
  entries read-only with `offline:true, stale:true` and fail
  `offline.metadata_unavailable` (exit 3) on a missing/corrupt entry; AUR
  `review`/`build` fail `source.unavailable` because there is no persistent Git
  cache; real official mutations (including real `remove --orphans`) fail
  `offline.refused` unless `--dry-run`. `remove --orphans --dry-run` with
  `--offline` is a read-only local/sync DB preview: orphan planning already
  performs no network and never refreshes sync databases; stale/unknown
  freshness is warned as `metadata.stale`, and fail-closed zero-repo/empty-sync
  checks still apply. Cache commands (`cache status|verify|prune`) and all
  `logs` commands reject `--offline` as `usage.unsupported_flag` (exit 2), never
  load config/profile/offline env, and never perform network access.

Common options:

| Option | Applies to | Notes |
| --- | --- | --- |
| `-h`, `--help` | All | Show help for the selected command/group without loading config. |
| `--version` | All | Print version and exit without loading config. |
| `--json` | All | Emit exactly one `pscku.output.v1` envelope on stdout; recognized by pre-scan even for usage errors. |
| `--color <auto\|always\|never>`, `--no-color` | All | Human output color; `--no-color` conflicts with `--color=always`. `NO_COLOR` and `TERM=dumb` are honored in auto mode. |
| `--quiet`, `--verbose` | Commands (ignored by help/version) | Mutually exclusive; `--verbose` diagnostics go to stderr only. |
| `--no-input` | Commands (ignored by help/version) | Disables all prompts; official real mutations (including real `remove --orphans` even with `--yes` or zero candidates) fail with `policy.unattended_unsupported` (5); `aur review` fails `review.required`; confirmations fail `consent.required` (including real `cache prune` and real `logs purge`); network build consent fails `consent.required`. Accepted and has no effect for read-only `cache status`/`cache verify`/`cache prune --dry-run` and `logs status`/`logs show`/`logs purge --dry-run`. |
| `--config <path>`, `--no-config`, `--profile <name>` | Not accepted by `source`, `cache`, or `logs` commands; accepted by `aur review`/`build`/`install`, read-only/AUR metadata commands, and `remove` including `--orphans`; ignored by help/version | Config selection; `--no-config` conflicts with `--config` and `--profile`. For `remove --orphans`, `--no-config` disables only pscku config/profile/registry discovery and does not skip strict host pacman config (`pacmanconf.LoadStrict`), `HoldPkg`, local DB, or sync DB resolution. `cache` and `logs` commands reject these with `usage.unsupported_flag` (exit 2) and never read config/profile env or files. |
| `--offline` | `search`, `info`, `install`, `remove`, `upgrade`, `upgradeable`, `list`, `doctor`, `aur search`, `aur info`, `aur review`, `aur build`, `aur install`; ignored by help/version | No network attempts. AUR `search`/`info` replay valid cached entries read-only or fail `offline.metadata_unavailable`; `aur review`/`build`/`install` fail closed offline/without tooling as described below. Real `remove --orphans` fails `offline.refused` (3); `remove --orphans --dry-run` is a read-only local/sync DB preview with no refresh/network and advisory mtime-only freshness. Not accepted by `source`, `cache`, or `logs` commands (`usage.unsupported_flag`, exit 2); `cache` and `logs` commands never read `network.offline` or `PSCKU_OFFLINE`. |
| `--root <path>` | `search`, `info`, `list`, `upgradeable`, `doctor`, `install`, `remove`, `upgrade`; ignored by help/version | Existing absolute directory for unprivileged read-only alternate-root queries; also used for external `info` installed-version lookup. Real mutations with `--root` fail `policy.root_override_denied` (5). Combined with `--orphans` on `remove`, always pure applicability `usage.unsupported_flag` (exit 2) at step 4 with command `"remove"` and option `"--root"`, before euid/config/alternate DB access, for both `--dry-run` and real; after config resolution raw host `RootDir` must be empty or exactly `/` (aliases rejected) and a non-host `RootDir`/resolved root fails `policy.root_override_denied` (exit 5, details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`) before any query. Ordinary `remove --dry-run --root` is unchanged. Not accepted by `source`, `aur`, `cache`, or `logs` commands. |
| `--source <auto\|official\|external\|aur>` | `search`, `info` | Read-only source selection. External is now supported for signed-manifest metadata. On mutations, valid `--source external`/`--source aur` fail pre-config `policy.source_unsupported` (5); valid `--source auto`/`--source official` fail applicability `usage.unsupported_flag` (2); unknown/invalid enum values fail parser `usage.invalid_argument` (2), and a missing value fails parser `usage.missing_argument` (2). Not accepted by `aur`, `source`, `cache`, or `logs` commands. |
| `--dry-run`, `--yes`, `--plan-digest <sha256:64-hex>` | `install`, `remove` (including `--orphans`), `upgrade`; `--dry-run` only also on `cache prune` and `logs purge` | See [package mutations](#install-remove-and-upgrade), [`remove --orphans`](#remove---orphans), [cache commands](#cache-commands), and [logs commands](#logs-commands). On `remove --orphans`, dry-run is read-only/advisory and never prompts; `--yes` skips only pscku's confirmation for real non-empty plans (never pacman/`HoldPkg` prompts) and has no effect on dry-run/no-op; `--plan-digest` mismatch fails `plan.stale` (`plan_digest_mismatch`, exit 5) even for dry-run/no-op before prompt/second snapshot/elevation/logs. `--dry-run` is accepted only by `cache prune`/`logs purge` (rejected on `cache status`/`cache verify` and `logs status`/`logs show`); `--yes` and `--plan-digest` are not accepted by any `cache` or `logs` command. |
| `--kind`, `--fingerprint`, `--allowed-origin`, `--key-file` | `source add` | See [source commands](#source-commands). |
| `--commit <full-sha>` | `aur review`, `aur build` | Exact 40- or 64-lowercase-hex commit object; validated before any fetch. |
| `--allow-network` | `aur build` | Requests network for one build; requires interactive stdin+stderr TTY confirmation (default No) and recorded consent; refused noninteractively/with `--no-input`. |
| `--checkpoint`, `--quarantine`, `--release-pins`, `--cache-maintenance`, `--acknowledge-operation`, `--resolution` | `repair` | See [repair](#repair). |
| `--orphans` | `remove` only | Selects protected-root orphan cleanup. Takes no value and no operands (any operand including after `--` is `usage.invalid_argument`, exit 2, at validation step 9 with details `{"command":"remove","option":"--orphans","argument_index":<first operand 1-based index>}`). Single-occurrence; repeated is `usage.conflict` (2). `Allowed` only on `remove --orphans`, ignored on help/version, `usage.unsupported_flag` elsewhere. See [`remove --orphans`](#remove---orphans). |
| `--include-foreign` | `remove --orphans` only | Opt-in disabling foreign-root protection (foreign = literal name absent from configured sync DB names, not AUR detection). Requires `--orphans` (`usage.missing_argument` with `missing:"--orphans"` on ordinary `remove`; `usage.unsupported_flag` elsewhere; ignored on help/version). Single-occurrence; emits warning `remove.include_foreign`. |
| `--include-optional` | `remove --orphans` only | Opt-in disabling optional-reference protection (packages matching installed `optdepends`). Requires `--orphans`; single-occurrence; emits warning `remove.include_optional`. |
| `--keep <pkg>` | `remove --orphans` only | Repeatable exact installed package name(s) protected as roots regardless of install reason. Requires `--orphans`. Accepts `--keep <pkg>` or `--keep=<pkg>`. Separate-form value beginning with `-` is `usage.missing_argument`. Empty or control-containing values are `usage.invalid_argument`: empty and ASCII/NUL controls (C0/DEL) are rejected by parser option-value validation, while Unicode control/format characters (categories Cc/Cf, including C1/bidi format controls) and invalid UTF-8 are rejected at validation step 9. Malformed package names are `usage.invalid_target` with details `{"option":"--keep","value_index":<1-based keep occurrence>}`; missing/uninstalled names are `package.not_found` (4) with `{"operation":"remove","targets":[<sorted missing keep names>]}`. Duplicates are deduplicated only after each value validates. Raw bounds: at most 1024 raw occurrences and 256 distinct names (`usage.invalid_argument`, details `{"option":"--keep","reason":"too_many_values"}`) and at most 64 KiB total raw value bytes before dedup (`usage.invalid_argument`, details `{"option":"--keep","reason":"value_bytes_exceeded"}`), enforced at validation step 9. Per-invocation only; no durable keep store. |

Orphan-only options are `Allowed` only on the `remove --orphans` path,
`ApplicabilityIgnored` on help/version, and `Unsupported` elsewhere; on ordinary
`remove` without `--orphans`, the step-5 dependency error
`usage.missing_argument` (`missing:"--orphans"`, earliest offending option with
its `argument_index`) takes precedence over `Unsupported`. Option placement and
duplicate/conflict rules match baseline: options may appear before or after
`remove` and before `--`; repeats/conflicts are errors, not last-one-wins;
options after `--` are operands and are rejected by the no-operand rule. Known
orphan-only options on other commands (including `source`, `aur`, `cache`,
`logs`) are `usage.unsupported_flag` (exit 2). `--recursive` and `--no-save`
remain `usage.unknown_flag` (exit 2) everywhere, including with `--orphans`.
The deterministic `remove --orphans` validation order and precedence are given
under [`remove --orphans`](#remove---orphans).

All `logs` subcommands accept only the common presentation/help/version flags
(`-h`/`--help`, `--version`, `--json`, `--color <auto|always|never>`,
`--no-color`, `--quiet`, `--verbose`, `--no-input`); `--dry-run` is accepted
only by `logs purge`. Every other known option (`--yes`, `--config`,
`--no-config`, `--profile`, `--offline`, `--root`, `--source`,
`--plan-digest`, `--orphans`, `--include-foreign`, `--include-optional`,
`--keep`, `--kind`, `--fingerprint`, `--allowed-origin`, `--key-file`,
`--commit`, `--allow-network`, `--checkpoint`, `--quarantine`,
`--release-pins`, `--cache-maintenance`, `--acknowledge-operation`,
`--resolution`) is rejected with `usage.unsupported_flag` (exit 2); this
includes `--kind pacman-repo` on `logs.*`/`cache.*` (not the pre-config
`policy.source_unsupported` error). Unknown options are `usage.unknown_flag`,
repeated/conflicting options are `usage.conflict`, and any operand on any
`logs` subcommand is `usage.invalid_argument` after the euid gate; all usage
errors exit 2. There is no `--yes`, `--force`, `--all`, `--follow`, `--tail`,
`--lines`, `--stream`, `--file`, `--path`, `logs clear`, or `logs prune`.

## JSON output envelope, freshness, and exit statuses

With `--json`, a structurally parseable invocation emits one line on stdout:

```json
{"schema":"pscku.output.v1","ok":true,"command":"version","data":{"name":"pscku","version":"0.5.0"},"error":null,"warnings":[]}
```

Shape:

- `schema`: always `"pscku.output.v1"`.
- `ok`: `true` on success, `false` on failure.
- `command`: canonical command path such as `"source.add"`, `"aur.review"`,
  `"cache.status"`, `"cache.verify"`, `"cache.prune"`, `"logs.status"`,
  `"logs.show"`, `"logs.purge"`, or `"version"`; `null` when no valid command
  path was identified (for example an unknown command). A missing subcommand
  for a known group (`pscku cache`, `pscku logs`) emits `command:"cache"` or
  `command:"logs"` and details `command:"cache"`/`command:"logs"` (missing
  `logs` details also include `argument_index`), matching `source`.
- `data`: requested data object on success; `null` on failure.
- `error`: `null` on success; on failure `{"code","message","details"}` where
  `details` is always an object. Human hints are printed on stderr and are not a
  separate JSON error field; `details` carries structured context (some errors
  include a `hint` or `details` member inside that object). Diagnostics such as
  external/AUR failures appear as `details.diagnostics` entries with
  `severity`, `code`, `stage`, `message`, `details`, and optional `subject`/
  `hint`/`retryable`. Raw child output, environment dumps, and credentials are
  not included in JSON errors. Logs failures use exact bounded details:
  `logs.corrupt` record-level (`operation`, `stream`, `file`, `line`, `reason`)
  or directory/budget-level (`operation`, `stream:null`, `file:null`, `line:0`,
  `reason:"scan_limit"|"revalidate_limit"`); `environment.permission`
  (`operation`, `reason`); `environment.state_unavailable`
  (`operation`, `reason:"logs_unavailable"`); `environment.lock_busy`
  (`operation`, `reason:"lock_busy"`, `wait_ms`); `io.error` (`operation`);
  `consent.required`/`cancelled` (`operation`, `reason`); and
  `policy.root_execution_denied` (`command`). Logs errors never contain raw log
  content, decoded values, absolute paths, or secrets.
- `warnings`: array of `{"code","message"}` entries (empty array when none).
  Warnings are also written to stderr in the exact format
  `pscku: warning: <message> [<code>]` (one line per warning). Warnings never
  change `ok`, exit status, or `data`, never include package target lists, raw
  paths/environment/child output, or secrets, and on failure only warnings
  produced before the failure are included (`[]` for a failure before
  planning). For successful orphan outcomes the fixed order (each at most once)
  is `metadata.stale`, `remove.include_foreign`, `remove.include_optional`,
  `remove.hold_excluded`, and `remove.backup_files` (last, only when `no_op` is
  false); existing config warnings are prepended in their existing order and
  internal `planner.orphan.*` diagnostics are never user-facing. Exact fixed
  messages are in [`remove --orphans`](#remove---orphans).

Human mode writes requested data to stdout and errors/warnings/prompts to
stderr. JSON failure envelopes are still accompanied by a concise human error
line on stderr.

Freshness entries (`freshness` arrays) use:

```json
{"source":{"kind":"external","id":"example"},"offline":false,"stale":false,"fetched_at":"2026-12-20T09:59:50Z","revision":7,"age_seconds":10}
```

- `source`: `{"kind":"official|external|aur","id":"..."}`. AUR entries always
  use `{"kind":"aur","id":"aur"}`.
- `offline`: true when the data came from an offline/no-network path (external
  cached replay or local-directory offline load, or AUR offline cache replay).
- `stale`: true when data is offline, explicitly marked stale (external or AUR
  online transport fallback, AUR clock rollback), or older than the source
  `staleness_seconds` threshold; AUR cache entries within the fixed 300-second
  online TTL reused online are `offline:false, stale:false`. Failed sources
  report `stale:true` with `fetched_at`, `revision`, and `age_seconds` as
  `null`.
- `fetched_at`: UTC RFC 3339 string or `null`. AUR success always reports a
  stored or new fetch timestamp.
- `revision`: source-provided revision (external manifest integer) or `null`;
  AUR metadata always reports `revision:null`.
- `age_seconds`: non-negative integer age or `null` when unavailable/clock
  rolled back. Offline cached external metadata and AUR offline replay report
  `offline:true`, `stale:true`; online transport fallback reports
  `offline:false`, `stale:true`; AUR clock rollback is never fresh and reports
  `stale:true`, `age_seconds:null`. For multi-term AUR search and multi-batch
  AUR info, one aggregated AUR freshness entry reports the oldest `fetched_at`,
  `stale:true` if offline or any used snapshot was a transport fallback or
  clock-rolled-back, and `age_seconds:null` if any used snapshot rolled back.
  No silent refresh occurs on read commands.
- For `remove --orphans --dry-run`, `freshness` is always present and non-null
  with one entry per configured sync repository in resolved repository order:
  `source` is `{"kind":"official","id":"<repo>"}`, `offline` is the effective
  offline state, `fetched_at` is UTC RFC 3339 from a valid positive sync-DB
  file mtime (or `null` only when the mtime is missing/unknown/invalid),
  `revision` is always `null`, `age_seconds` is computed from the app clock
  `Now` (whole seconds when `now >= mtime`; `null` when the mtime is
  missing/unknown/invalid or `now < mtime`), and
  `stale = effectiveOffline || unknown/invalid mtime || clock rollback (now < mtime) || age > 24h`.
  On clock rollback, `fetched_at` remains the UTC mtime, `age_seconds` is
  `null`, and `stale` is `true`. Any stale entry emits `metadata.stale`; pscku
  never refreshes. The local DB snapshot is acquired at plan/revalidation time
  and bound into the digest; it is not represented as a cached network
  freshness label. Completed orphan output has no `freshness` and no top-level
  `plan_digest`.

Orphan JSON output shapes (`remove --orphans` only):

- Dry-run keeps existing `dryRunData` fields (`dry_run:true`,
  `operation:"remove"`, `plan_digest`, `requires_confirmation` = `!no_op`,
  `requires_review:false`, `changes`, fixed `manual_effect_flags`
  `["hooks","scriptlets",".pacnew","reboot"]`, and non-null `freshness`) and
  adds optional `orphans`. Completed keeps existing `completedData` fields
  (`dry_run:false`, `operation:"remove"`, `completed:true`, `changes`,
  `manual_effect_flags`) with **no `freshness` and no top-level
  `plan_digest`**, and adds optional `orphans`. Ordinary `remove` never has the
  `orphans` field.
- Both modes add `orphans` with exact fields: `include_foreign` and
  `include_optional` booleans; `keep` sorted unique validated keep strings;
  `no_op` true iff `candidates` is empty; `candidates` sorted bytewise by `name`
  with `name`, `version`, `classification` (`seed|cascade|cycle`), `reason`
  always `"dependency"`, `foreign` bool, `optional` bool, `optional_of` sorted
  unique strings, and `required_by` sorted unique strings; `protected` sorted
  bytewise by `name` with `name`, `version`, `reasons` sorted unique tokens from
  `explicit|foreign|hold|keep|optional|required_by`, `required_by` sorted unique
  non-candidate installed names, and `optional_of` sorted unique all-installed
  names. Every array is non-null (empty `[]`), deduplicated, and bytewise
  sorted. `changes.remove` (dry-run) / `changes.removed` (completed) contain the
  sorted candidates as existing package-change entries with `source:null`
  (dry-run `action:"remove"`). `orphans` reflects the final revalidated plan
  even on real execution; `no_op:true` has empty candidates/removed changes
  while `completed:true` still means successful command completion.
- A valid zero-candidate dry-run or real plan is success (exit 0) with
  `orphans.no_op:true`, empty candidate/removed changes, deterministic
  `plan_digest` (dry-run), and applicable stale/opt-in/hold warnings; `remove.backup_files`
  is never emitted on a no-op. A no-op never prompts, reads stdin, takes a
  second snapshot, elevates, or writes logs; a supplied mismatched
  `--plan-digest` still fails `plan.stale` before the success result.

Exit statuses:

| Exit | Meaning | Examples |
| --- | --- | --- |
| `0` | Success, including empty search results and a valid zero-candidate `remove --orphans` no-op. | `version`, `search`, `doctor` with no error checks, `aur review` approved, `remove --orphans` with `orphans.no_op:true`. |
| `1` | Runtime/internal failure, failed package transaction, build failure, corrupt cache/state/logs, cache/logs limit/budget, or `doctor.findings`. | malformed pacman output, helper/pacman child failure, doctor error check, `build.failed`, `state.corrupt`, `cache.corrupt`, `cache.limit`, `logs.corrupt`, logs `io.error`. |
| `2` | Usage/validation error. | unknown command/flag (`--recursive`/`--no-save` included), missing/invalid operand, unsupported flag (`--root` with `--orphans`; orphan-only options elsewhere), invalid manifest target/term, any operand on `logs.*` or `remove --orphans`, `--keep` name/cap errors, `--yes` on `logs purge`. |
| `3` | Configuration/environment/offline/elevation/source-unavailable error. | config syntax/unreadable/permission/schema error (including strict orphan `config.syntax` for unmatched `Include`, duplicate repo sections, non-absolute `DBPath`, empty/missing `Architecture`, invalid/unsupported/over-limit `HoldPkg`, and `config.unreadable` for missing/unreadable host pacman config or loader I/O failures), `offline.refused`, `offline.metadata_unavailable`, `source.unavailable` (including orphan reasons `local_db_unavailable`, `local_db_version_invalid`, `sync_repository_missing`, `sync_db_unavailable`), `elevation.unavailable`, `sandbox.unavailable`, `environment.missing_tool`, `environment.lock_busy` (including real `logs purge` lock wait), `environment.permission` (including unsafe logs layout/entry/lock and orphan preflight reason `orphan_preflight_permission`), `environment.state_unavailable` (including unresolvable logs directory). |
| `4` | Not found. | `package.not_found` (including missing/uninstalled `--keep` names), `source.not_found`, `review.not_found`, `state.operation_not_found`. |
| `5` | Policy/refusal/consent/cancellation/verification error. | `policy.*` (including `policy.root_execution_denied` for any executed `remove --orphans` including dry-run, any euid-0 `logs.*`, euid-0 `cache prune`, and refused mutations; `policy.root_override_denied` for alternate/host-root orphan config; `policy.refused` orphan blockers with reasons `installed_metadata_invalid`, `installed_reason_unknown`, `dependency_preservation_failed`, `graph_limit_exceeded`, `target_limit_exceeded`), `policy.unattended_unsupported`, `review.required`, `consent.required` (including non-TTY/`--no-input` real `cache prune` and real `logs purge`), `cancelled` (including prune/logs-purge decline, `plan_changed`, orphan revalidation/context cancellation, and context cancellation), `plan.stale` (including orphan reasons `plan_digest_mismatch`, `revalidation_failed`, `plan_context_drift`), `verification.failed`, `choice.required`, `source.exists`, `helper.rejected`, `elevation.denied`. |

v0.5 orphan-mode errors use the existing error families and exit statuses with
no new canonical error code. New/exact rows and details:

- `policy.root_execution_denied` (5): every executed `remove --orphans`
  invocation including `--dry-run`, zero-candidate no-op, and post-syntax
  operands, when euid is 0; details exactly `{"command":"remove"}`; emitted at
  validation step 6 before environment/path/config/runner/prompt/stdin access
  by an environment-free emitter.
- `policy.root_override_denied` (5): after config resolution, host config
  raw `RootDir` must be empty or exactly `/` (aliases such as `//`, `/.`,
  `/./`, `/tmp/..` are rejected); if it is not, or the adapted resolved root is
  not host `/` (root identity not `HOST`, `RootPath != "/"`, or
  `AllowsHostMutation != true`);
  details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}` before any
  query; `DBPath` must be absolute and clean.
- `config.syntax` (3): strict orphan pacman config rejects unmatched `Include`
  globs, duplicate repository section names, non-absolute explicit `DBPath`,
  empty/missing `Architecture` (no host fallback), and
  invalid/unsupported/over-limit `HoldPkg` patterns (64 patterns, 256 bytes per
  pattern, 4096 total pattern bytes). Validation is deterministic: `HoldPkg`
  patterns are sorted before compile validation, and both concrete
  `StrictSyntaxError` and bare/joined `ErrStrictSyntax` sentinel errors map to
  `config.syntax` with bounded `reason` and closed `field` details (for example
  `config`, `include`, `repositories`, `db_path`, `architecture`, or
  `HoldPkg`); raw config values, paths, and unwrapped loader errors are never
  echoed, and joined non-strict errors remain `config.unreadable`.
- `policy.refused` (5) reasons: `installed_metadata_invalid` (malformed/
  unparseable installed metadata, unsupported dependency/version/provider
  matching, clean-stderr malformed `-Qii`/`-Slq` output, self-dependency
  including via own `provides`, malformed relation/version/provides/self-edge),
  `installed_reason_unknown` (unknown install reason, never treated as
  dependency or protected success), `dependency_preservation_failed`,
  `graph_limit_exceeded` (derived/output/graph caps), and
  `target_limit_exceeded` (candidate/helper target caps, before dry-run
  success/confirmation/elevation/logs). All blockers yield no executable
  nodes/plan.
- `plan.stale` (5) reasons: `plan_digest_mismatch` (supplied `--plan-digest`
  mismatch, including dry-run/no-op, before prompt/second snapshot/elevation/
  logs), `revalidation_failed` (second-snapshot acquisition/validation
  failure), and `plan_context_drift` (second-digest drift); existing stale shape
  `{"operation":"remove","expected_plan_digest":"<expected>","actual_plan_digest":"<actual when available>","reason":"..."}`
  with optional bounded diagnostics for revalidation failure and no elevation
  or logs on failure.
- Acquisition/environment mappings: `source.unavailable` (3) reasons
  `local_db_unavailable`, `local_db_version_invalid`, `sync_repository_missing`,
  and `sync_db_unavailable`; `environment.permission` (3) reason
  `orphan_preflight_permission`; `environment.missing_tool` (3) for missing
  fixed `/usr/bin/pacman` or missing/nil injected runner; `cancelled` (5) for
  caller context cancellation/deadline (including during revalidation).
- Validation errors: malformed `--keep` is `usage.invalid_target` (2) with
  `{"option":"--keep","value_index":<1-based keep occurrence>}`; empty/control
  keep values are `usage.invalid_argument` (2) (parser option-validation for
  empty/NUL/C0/DEL controls; step 9 for Unicode Cc/Cf controls and invalid
  UTF-8, validated for every occurrence before raw caps/dedup); raw keep caps
  are `usage.invalid_argument` (2) with details
  `{"option":"--keep","reason":"too_many_values"|"value_bytes_exceeded"}`;
  orphan operand is `usage.invalid_argument` (2) with
  `{"command":"remove","option":"--orphans","argument_index":<first operand 1-based index>}`;
  missing keep name is `package.not_found` (4) with
  `{"operation":"remove","targets":[<sorted missing keep names>]}`.
- Fixed orphan caps: `MaxInstalledPackages` 16384,
  `MaxDependencyEdges` 262144, `MaxProvenanceEntries` 262144,
  `MaxRelationEntriesTotal` 131072, `MaxSelectionOutputBytes` 16 MiB
  (`graph_limit_exceeded`); `MaxSelectionTargets` 256,
  `MaxSelectionTargetBytes` 65536 (`target_limit_exceeded`); keep bounds 1024
  raw occurrences, 64 KiB raw `--keep` value bytes before dedup, 256 distinct
  after dedup (`usage.invalid_argument`); `HoldPkg` 64 patterns/256 bytes per
  pattern/4096 total pattern bytes (`config.syntax`); `MaxHoldMatchWork`
  67108864 and `MaxDependencyMatchWork` 67108864 (`graph_limit_exceeded`, fixed
  satisfier-matching work cap, no plan). Satisfier matching is cached per unique
  `(name,constraint)` key shared across `Depends`/`OptionalDeps`; duplicate
  dependency keys are applied once per package, and deterministic pre-check plus
  matching budgets charge candidate scans against `MaxDependencyMatchWork`
  fail-closed before scanning. `MaxRelationEntriesTotal` is additionally
  enforced by snapshot construction (`SnapshotFromRecords`) and snapshot/digest
  validation APIs, not only selection. Parser/acquisition caps:
  `MaxQiiInputBytes` 16 MiB, `MaxQiiRecords` 16384, `MaxQiiLineBytes` 1 MiB,
  `MaxNameListInputBytes` 4 MiB, `MaxNameListRecords` 131072; optional
  description max 4096 bytes and entry max 6144 bytes; runner stdout/stderr
  caps `-Qii` 16 MiB/1 MiB and `-Slq` 4 MiB/1 MiB; per-query deadline 10 s and
  total acquisition deadline 20 s. No derived limit truncates output or lists;
  all fail closed.

## Commands

### version and help

```sh
pscku version
pscku --version
pscku --json version
pscku help
pscku help search
pscku help source.add
pscku source add --help
```

`version` and `help` never load configuration. `version` JSON data is exactly
`{"name":"pscku","version":"<version>"}`. `help` JSON data is
`{"topic":"<dotted-or-group-name>","text":"<help text>"}`. Unknown help topics
are usage errors (exit 2). `--version` is equivalent to the `version` command.
`pscku help remove`, `pscku remove --help`, and `pscku remove -h` show both the
ordinary and orphan usage lines with the orphan-only options described above;
remove help never advertises `--recursive`, `--no-save`, or helper/pacman flags.
Version/help/no-config semantics and version JSON shape are unchanged in v0.5.

### search

```text
pscku search <term>... [--source <auto|official|external|aur>] [options]
```

- Operands: one to sixteen literal search terms. Terms are data, never shell
  fragments or regular expressions. Selected source grammars are all validated
  before I/O: official terms accept literal text; external terms are 1–256-byte
  valid UTF-8 strings without control characters and not starting with `-` or
  `.`; AUR terms are 2–256 bytes using letters, digits, and `@ . _ + -`, not
  starting with `-` or `.`. Because default auto includes AUR, a one-character
  term fails validation even though official/external alone could accept it;
  use `--source official` or `--source external` for shorter terms.
- Default `--source auto` uses `sources.order` from effective config (default
  `["official","external","aur"]`). `--source official`, `--source external`,
  and `--source aur` restrict the query to that class. Auto queries each
  selected class in order without short-circuiting search; results/freshness
  are grouped in class order.
- Official search invokes fixed read-only `pacman -Ss --color never -- <terms>`
  with POSIX ERE metacharacters escaped; all terms must match literally (AND
  semantics). No match is success with empty `items`. Official failure in auto
  search is fatal.
- External search loads enabled registry sources in registry order, verifies
  signed manifests (online or cached replay), and matches all terms as literal
  case-sensitive substrings of the package **name** only (AND semantics across
  terms). External results carry `description: null` because manifest v1 is
  identity-only. No match is success with empty `items`. External sources are
  never queried for mutations.
- AUR search is cache-backed advisory metadata. Each supplied search term
  position has a canonical SHA-256 cache key and normalized snapshot; live
  search calls the AUR RPC v5 client for each supplied term position preserving
  duplicates and order, while cache reads, writes, and touches occur at most
  once per unique cache key. Online reuse is allowed only for a valid entry
  whose `fetched_at` age is `<300s` with no clock rollback (`offline:false,
  stale:false`). A miss/expired/rollback cache key fetches the live AUR RPC v5
  query over HTTPS and commits only a successful non-empty normalized snapshot
  (1..500 items; empty results, errors, HTTP/RPC/API/parse/schema/TLS/limit
  failures are never cached). Multi-term results intersect per-term snapshots
  in memory by package name (AND semantics). A transport-only failure
  (DNS/connect/refused/reset/unreachable/timeout/EOF/body-read before JSON) may
  fall back to an existing valid stale entry with `offline:false, stale:true`,
  preserving the old `fetched_at` and performing no entry rewrite/touch;
  non-transport failures never fall back and fail the whole command. Results
  larger than 500 are rejected, not truncated. In explicit `--source aur`, any
  failure is fatal. In auto mode, upstream AUR query failures become envelope
  warnings/skips and other results still succeed (if no source succeeded and an
  upstream AUR error occurred it is returned), but cache commit/touch errors,
  `cache.limit`, unsafe cache root/layout (`environment.permission`), and
  context cancellation are fatal whole-command errors.
  AUR results always report `"arch":"unknown"` and advisory metadata is never
  approval/build eligibility. `--source official`/`--source external` never
  read or write the AUR cache; the AUR class uses the same cache-backed service
  for explicit `--source aur` and auto mode. Under euid 0, online AUR metadata
  runs in no-cache-write mode: read-only fresh-hit reuse and live fetch are
  allowed without creating any cache/state/lock directory or file and without
  commit/touch.
- `--offline` makes no network calls and performs zero cache/state/lock writes:
  official queries use local pacman data; external remote sources replay
  verified cached state/blobs and local sources re-read verified local files;
  AUR `search` replays valid cached entries read-only with
  `offline:true, stale:true`, TTL ignored, `fetched_at` from the entry and
  `revision:null` (age computed, or `null` on clock rollback), and fails
  `offline.metadata_unavailable` (exit 3, details `operation:"aur.search"`,
  `offline:true`, no query terms) on a missing/corrupt entry. Auto offline
  search contributes valid cached AUR items/freshness and skips AUR with
  warning `source.unavailable` when the cache is missing/corrupt; explicit
  `--source aur` fails. Unsafe cache layout fails closed
  `environment.permission` (exit 3).
- `--root <existing-absolute-dir>` runs official read-only queries against that
  alternate root (prefixes read-only pacman queries with `--root`); it does not
  apply to AUR or external manifest loading.
- JSON `data`:
  `{"items":[{"name","version","arch","description","source":{"kind","id"}}],"freshness":[{"source":{"kind","id"},"offline","stale","fetched_at","revision","age_seconds"}]}`.
  `description` is a string or `null` (always `null` for external items).

External source-selection decision rules:

| Mode/state | Result |
| --- | --- |
| `--source external` + `--no-config` | Fails `source.unavailable` (3) before registry read; `details.source: "external"` and `details.diagnostics` contains `planner.source.disabled` (stage `resolve`, subject `source:external`). |
| `--source external` + missing/empty registry or all sources disabled | Success with `items: []`, `freshness: []`, no warnings; no external loader/factory is invoked. |
| `--source external` + enabled sources (online) | Loads every enabled source in registry order; any source load/verification/state error fails the whole command with no partial items. Failure code uses priority `verification.failed`, `offline.metadata_unavailable`, `source.unavailable`, `state.corrupt`, `environment.lock_busy`, `io.error`, `cancelled`; `details.diagnostics` describes each failed source. Successful remote loads commit `pscku.source.state.v1` state and cache blobs. |
| `--source external` + `--offline` | Remote sources replay verified state + cached manifest/signature blobs with `offline:true, stale:true` and the cached `fetched_at`/`revision`/`age_seconds`; missing/invalid cache fails `offline.metadata_unavailable` (or state/verification code). Local-directory sources read/verify local `manifest.json`/`manifest.json.sig`, enforce revision memory against existing state, and label `offline:true, stale:true`; they perform no state/cache/lock writes. |
| `--source external` online transport failure | Only manifest fetch availability failures (timeout/DNS/transport/response-read) with an existing valid verified cached snapshot fall back to cached metadata with `offline:false, stale:true`; signature fetch failure or integrity/TLS/status/redirect/limit errors never fall back and fail `source.unavailable` or `verification.failed`. Missing/corrupt cache on fallback returns the original availability failure. |
| Auto + `--no-config` | External is removed from the effective order with no warning and no registry access; external freshness/items are absent. Explicit `--source external` still fails as above. |
| Auto + missing/empty registry or all sources disabled | External contributes no items, no freshness, and no warnings; no external loader is constructed; other classes proceed normally. |
| Auto + enabled external source failure | In `search`, source failures become envelope warnings (normalized code/message, one per diagnostic) and failed-source freshness entries with `stale:true` and null fetched/revision/age; successful external sources still contribute, and the overall search succeeds with warnings. In `info`, failures become warnings and are retained as a fallback failure if targets remain unresolved after other classes (see `info`). |
| Auto + external registry corrupt/insecure/unsupported | Registry/config failures fail closed (`config.*` exit 3 or `policy.source_unsupported` exit 5) rather than becoming warnings. |
| Source ordering | External sources are attempted in registry order; auto classes follow `sources.order`, and the same ordering applies to returned search items and resolved `info` targets. Ordering `external` before `official` loads with warning `config.shadowing`. |

Example:

```sh
pscku --json --source official search bash
pscku --json --source external search tool
pscku search --source official --root /mnt/root bash
```

### info

```text
pscku info <target>... [--source <auto|official|external|aur>] [options]
```

- Operands: 1–256 package targets. Official targets are package names or
  `repo/name`; AUR targets are package/pkgbase names (no repository slash);
  external targets are bare package names (slash targets are rejected
  `usage.invalid_target`, exit 2, before external I/O), total operand bytes
  bounded at 64 KiB, matching the package-name grammar.
- `--source` semantics match `search`, including explicit/auto external
  behavior, `--no-config` failure, offline cached replay, and source order.
- Explicit `--source official` returns official metadata from `pacman -Si`
  joined with local installed state (`pacman -Q`). Any missing target fails the
  whole command with `package.not_found` (exit 4) and `data: null`.
- Explicit `--source external` loads the verified external catalog; any source
  diagnostic/error fails the whole command before installed-state lookup. All
  targets must resolve in the external catalog; a missing target fails
  `package.not_found` (exit 4) with `details.targets`, no partial result, and no
  installed lookup. Installed state is resolved by exact package name from the
  local installed package list (`pacman -Q`/injected map, honoring resolved
  `--root`) and reported as `installed`/`installed_version` (the installed
  version string even if it differs from the manifest version); otherwise
  `installed:false`, `installed_version:null`. Descriptions are always `null`.
- Explicit `--source aur` returns cache-backed batched exact AUR metadata
  lookups (deduplicated and sorted into canonical batches of up to 100 names
  and <=4000 encoded query bytes per request/batch; a single valid name always
  makes progress). Each canonical batch has its own cache key/snapshot; all
  batches are fetched and resolved in memory across batch snapshots before any
  commit or touch, and commits occur only after every requested target resolves
  (empty/partial results and errors are never cached). Missing names fail
  `package.not_found` (exit 4) with no partial result; a name mapping to
  multiple package bases fails `choice.required` (exit 5) with ordered
  candidates; rerun with an exact pkgbase. Valid cached snapshots resolve with
  the same `package.not_found`/`choice.required` mappings. Online freshness
  reuses valid entries `<300s` old, refreshes expired/rollback entries, and
  allows transport-only fallback to a valid stale entry (`offline:false,
  stale:true`); non-transport failures never fall back. AUR items always report
  `installed:false`/`installed_version:null`. Under euid 0, online AUR info
  runs in no-cache-write mode (read-only reuse/live fetch, no cache writes).
- In default auto mode, classes are tried in source order for unresolved
  targets: official first for `official` in order; unresolved **bare** targets
  may then be resolved by external and/or AUR in order (slash-qualified targets
  are official-only and a missing slash target fails immediately). External
  and AUR upstream query failures in auto `info` are recorded as warnings and
  as the fallback failure; if external/AUR targets resolve, installed lookup
  runs for external names and unresolved targets continue to later classes.
  Cache commit/touch errors, `cache.limit`, unsafe cache root/layout
  (`environment.permission`), and context cancellation from the AUR class are
  fatal whole-command errors. If targets remain unresolved at the end, the
  recorded fallback failure (if any) is returned; otherwise
  `package.not_found` (exit 4) with unresolved targets. If all targets resolve,
  warnings are retained and the command succeeds.
- `--offline` replays valid cached AUR entries for the AUR class read-only
  with `offline:true, stale:true` and TTL ignored; a missing/corrupt required
  entry fails `offline.metadata_unavailable` (exit 3, details
  `operation:"aur.info"`, `offline:true`, no targets) for explicit
  `--source aur`/`aur info`. Explicit `--source official` can be used for
  local-only official metadata. In auto offline `info`, valid cached entries
  contribute and unresolved targets preserve the existing
  `offline.metadata_unavailable` behavior/details (`operation:"info"`,
  `offline:true`) and warnings. `--root` applies to official queries and
  external installed-state lookup only.
- JSON `data`: `items` entries add `installed` (bool) and `installed_version`
  (string or null); AUR items always report `installed:false` and
  `installed_version:null`; external items add the resolved installed state by
  exact name.

Example:

```sh
pscku info bash
pscku --json --source external info tool
pscku --json --source aur info some-pkgbase
```

### list

```text
pscku list [options]
```

- No operands. Runs fixed read-only `pacman -Q --color never` and returns
  installed packages sorted by name.
- `reason` is always `"unknown"`: a plain `pacman -Q` query does not expose
  explicit/dependency install reason, and pscku does not guess.
- `--root` and `--offline` are accepted; no refresh, network, or elevation.
- JSON `data`: `{"items":[{"name","version","reason"}]}`.

### upgradeable

```text
pscku upgradeable [options]
```

- No operands. Runs fixed read-only `pacman -Qu --color never` over existing
  sync databases. It never runs `-Sy`, never refreshes databases, never uses
  the network, never elevates, and never writes cache/state.
- Official repository upgrades only; AUR/external packages are not included.
- `ignored` preserves pacman's trailing `[ignored]` marker.
- Freshness entries label absent/unknown sync metadata as stale; no silent
  refresh is performed. `--root` and `--offline` are accepted.
- Empty result is success (exit 0).
- JSON `data`: `{"items":[{"name","current_version","candidate_version","source":{"kind":"official","id":"<repo>"},"ignored":bool}],"freshness":[...]}`.

### install, remove, and upgrade

```text
pscku install <target>... [--dry-run] [--yes] [--plan-digest <sha256:64-hex>] [options]
pscku remove <pkg>... [--dry-run] [--yes] [--plan-digest <sha256:64-hex>] [options]
pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [--dry-run] [--yes] [--plan-digest <sha256:64-hex>] [options]
pscku upgrade [--dry-run] [--yes] [--plan-digest <sha256:64-hex>] [options]
```

Targets and scope:

- `install` accepts one or more validated official package targets: `name` or
  `repo/name`. Version constraints, paths, URLs, option-like strings,
  whitespace/control characters, and duplicates are rejected (usage or planner
  validation errors). `install` resolves only configured official pacman
  repositories; it never selects AUR, external, or built AUR artifacts.
- Ordinary `remove` accepts one or more exact installed package names (no
  repository qualifier, path, or option-like string). It maps to `pacman -R`
  and preserves modified files as `.pacsave`.
- `remove --orphans` is the v0.5 protected-root orphan cleanup mode and takes
  **zero operands**; see [`remove --orphans`](#remove---orphans) for grammar,
  protections, caps, output, warnings, errors, and examples. `--recursive`,
  `--no-save`, and `--nosave` are not provided; `--recursive` and `--no-save`
  remain `usage.unknown_flag` (exit 2) everywhere, including with `--orphans`.
- `upgrade` takes no operands and plans/performs a full official system upgrade
  (`pacman -Syu`), never a standalone sync refresh.
- On any mutation, valid `--source external`/`--source aur` fails pre-config
  `policy.source_unsupported` (exit 5) at step 3 before config/planner/side
  effects; valid `--source official`/`--source auto` fails applicability
  `usage.unsupported_flag` (exit 2); unknown/invalid enum values fail parser
  `usage.invalid_argument` (exit 2), and a missing value fails parser
  `usage.missing_argument` (exit 2).
- Real mutations with `--root` fail `policy.root_override_denied` (exit 5).
  `--root` is usable only with read-only/dry-run planning for ordinary
  mutations; combined with `--orphans` it is always pure applicability
  `usage.unsupported_flag` (exit 2) at validation step 4 (`command:"remove"`,
  `option:"--root"`), before euid/config/alternate DB access, for both dry-run
  and real. After config resolution, raw `RootDir` must be empty or exactly `/` (aliases rejected); a non-host `RootDir`/resolved root
  fails `policy.root_override_denied` (exit 5, details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}`) before any
  query.
- Real mutations with `--offline` (CLI or effective config) fail
  `offline.refused` (exit 3). `--dry-run` with `--offline` uses local metadata
  only; `remove --orphans --dry-run --offline` is a read-only local/sync DB
  preview with no sync refresh or network and advisory mtime-only freshness.
- External artifact installation and `aur install` are separate surfaces that
  fail closed; there is no local-package/artifact helper action and no `-U`.

Dry-run path:

```sh
pscku --json --dry-run install bash
pscku --dry-run --plan-digest sha256:<64-hex> install bash
pscku --dry-run remove bash
pscku --dry-run upgrade
```

- `--dry-run` is read-only: it does not prompt, elevate, write cache/state/logs,
  or mutate the package system. It still fails on invalid input, unresolved
  choices, held/blocked policy errors, or a digest mismatch. Official
  sync-database staleness/missing-metadata gating is not fully wired into the
  ordinary v0.4/v0.5 CLI: freshness labels may show unknown/stale metadata, so
  a dry-run is not proof that local sync databases are fresh. For
  `remove --orphans --dry-run`, `orphans` data is added, `plan_digest` and
  non-null per-configured-repository `freshness` are kept, and advisory
  mtime-only staleness emits `metadata.stale` (never a refresh); see
  [`remove --orphans`](#remove---orphans).
- `--plan-digest` on dry-run compares the supplied digest to the newly computed
  plan digest; mismatch fails `plan.stale` (exit 5, orphan reason
  `plan_digest_mismatch` for orphan mode) before prompt/second snapshot/
  elevation/logs.
- JSON `data` shape:

```json
{
  "dry_run": true,
  "operation": "install",
  "plan_digest": "sha256:<64 lowercase hex>",
  "requires_confirmation": true,
  "requires_review": false,
  "changes": {
    "install": [{"name":"example","version":"1.0-1","source":{"kind":"official","id":"core"},"action":"install"}],
    "upgrade": [{"name":"example","from_version":"1.0-1","to_version":"2.0-1","source":{"kind":"official","id":"core"}}],
    "remove": [{"name":"example","version":"1.0-1","source":null,"action":"remove"}]
  },
  "manual_effect_flags": ["hooks","scriptlets",".pacnew","reboot"],
  "freshness": [{"source":{"kind":"official","id":"core"},"offline":false,"stale":false,"fetched_at":null,"revision":null,"age_seconds":null}]
}
```

Values above are illustrative; `plan_digest`, freshness, and changes reflect the
host's actual plan. `requires_confirmation` is `true` for a non-empty change
set and `requires_review` is always `false` (AUR is never part of these
commands). For `remove --orphans`, dry-run data adds the optional `orphans`
object described in [`remove --orphans`](#remove---orphans) (and
`requires_confirmation` is `!no_op`); ordinary `remove` omits `orphans`.

Interactive real mutation path:

1. Requires interactive stdin and stderr TTYs and no `--no-input`. Non-TTY,
   piped, or `--no-input` invocations fail `policy.unattended_unsupported`
   (exit 5) before config/planner resolution or elevation, even with `--yes`
   and (for `remove --orphans`) even with an empty candidate set. Real
   `remove --orphans` additionally refuses euid 0 at validation step 6 before
   this gate; `--dry-run` skips the real mutation gates and never prompts.
2. Resolves the official plan and prints `<command> plan <digest>` plus planned
   actions to stderr (never stdout). For real `remove --orphans` this is the
   exact deterministic orphan preview (including `protected (0):` when no
   package is protected); a zero-candidate orphan plan instead returns the
   exact two-line no-op text as requested output (human stdout) and never
   prompts.
3. Unless `--yes`, prompts on stderr with default **no**:
   `Apply <command> plan <digest>? [y/N]`. Only `y`/`yes` confirms; any other
   answer/EOF cancels with `cancelled` (exit 5). For `remove --orphans`,
   `--yes` skips only this pscku prompt and never answers pacman/`HoldPkg`
   prompts (default **No**).
4. Re-resolves the plan immediately before elevation and re-validates the plan
   digest. Context drift or revalidation failure fails `plan.stale` (exit 5)
   with no elevation. If `--plan-digest` was supplied, it must still match. For
   `remove --orphans`, the digest is domain-separated, cancellation during
   revalidation maps `cancelled` (5), second-snapshot acquisition/validation
   failure maps `plan.stale` reason `revalidation_failed`, and second-digest
   drift maps `plan.stale` reason `plan_context_drift`; failures perform no
   elevation or logging.
5. Launches the fixed helper request (`install <targets...>`,
   `remove <names...>`, or `full-upgrade`) through fixed sudo. Pacman prompts
   are preserved; pscku never passes `--noconfirm`. `remove --orphans` passes the
   exact sorted candidate names via the same unchanged `remove` action
   (`pacman -R --color never -- <names...>`) and preserves pacman's default
   `.pacsave` behavior and `HoldPkg` prompts. Immediately before calling
   elevation (after revalidation/digest checks and request validation), an
   eligible real mutation emits operational structured records
   `command.start` then `transaction.start`; after elevation returns (on
   success, failure, or cancellation) it emits `transaction.finish` then
   `command.finish` with `result`/`error_code`/duration/optional `exit_code`
   and without target names. For `remove --orphans`, logging is unchanged and
   eligible only for real non-empty plans after confirmation, revalidation, and
   elevation request construction; `target_count` equals the exact final helper
   operand count and no package/keep/foreign/optional names are logged. Logging
   is non-fatal and never changes this flow; dry-run (including `remove
   --orphans --dry-run`), zero-candidate no-op, refusals, stale plans, and
   declined confirmations emit nothing and create no logs directory or lock
   artifacts.
6. On success returns completed data (for `remove --orphans`, completed data
   adds optional `orphans` and has no `freshness` and no top-level
   `plan_digest`; a zero-candidate no-op has `completed:true`,
   `orphans.no_op:true`, and empty `changes.removed`):

```json
{
  "dry_run": false,
  "operation": "install",
  "completed": true,
  "changes": {
    "installed": [{"name":"example","version":"1.0-1","source":{"kind":"official","id":"core"}}],
    "upgraded": [],
    "removed": []
  },
  "manual_effect_flags": ["hooks","scriptlets",".pacnew","reboot"]
}
```

`manual_effect_flags` is advisory: package hooks, scriptlets, `.pacnew` files,
and reboot requirements are not automatically handled or rolled back by pscku.
A non-zero helper/pacman outcome maps to `transaction.failed` (exit 1) with a
bounded helper exit detail; raw pacman output is not echoed in JSON.

Examples:

```sh
pscku --dry-run install bash
pscku install bash
pscku --yes install bash          # skips only pscku's confirmation prompt
pscku --dry-run remove bash
pscku remove bash
pscku --dry-run upgrade
pscku upgrade
pscku --dry-run remove --orphans
pscku --json --dry-run remove --orphans --keep keepme --keep keepme
pscku --dry-run remove --orphans --include-foreign --include-optional
pscku remove --orphans
pscku --yes remove --orphans --keep keepme
```

#### remove --orphans

```text
pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [--dry-run] [--yes] [--plan-digest <sha256:64-hex>] [options]
```

`remove --orphans` is a mode of the existing `remove` command (canonical
command/envelope/log operation remains `remove`; there is no `orphans` command,
subcommand, alias, or group). It takes **zero operands**: any operand, including
after `--`, is `usage.invalid_argument` (exit 2) at validation step 9 with
details
`{"command":"remove","option":"--orphans","argument_index":<first operand 1-based index>}`.
`--orphans` is a boolean flag taking no value (`--orphans=true` is
`usage.invalid_argument`, exit 2). `--recursive` and `--no-save` remain unknown
flags (`usage.unknown_flag`, exit 2) everywhere, including with `--orphans`.
Ordinary `remove <pkg>...` behavior, config/parser behavior, helper grammar,
and logging schema are unchanged.

Options and keep bounds:

- `--orphans`: selects protected-root orphan cleanup; single-occurrence
  (repeat is `usage.conflict`, exit 2); `Allowed` only on the `remove --orphans`
  path, ignored on help/version, `usage.unsupported_flag` elsewhere.
- `--include-foreign`: opt-in disabling foreign-root protection; requires
  `--orphans` (`usage.missing_argument` with `missing:"--orphans"` on ordinary
  `remove`; `usage.unsupported_flag` elsewhere; single-occurrence; emits warning
  `remove.include_foreign`).
- `--include-optional`: opt-in disabling optional-reference protection;
  requires `--orphans`; single-occurrence; emits warning
  `remove.include_optional`.
- `--keep <pkg>` (or `--keep=<pkg>`): repeatable exact installed package name(s)
  protected as roots regardless of installed reason; requires `--orphans`.
  Duplicate values are allowed and deduplicated only after each value
  validates. A separate-form value beginning with `-` is parser
  `usage.missing_argument`. Empty or control-containing values are
  `usage.invalid_argument`: empty and ASCII/NUL controls (C0/DEL) are rejected
  by parser option-value validation, while Unicode control/format characters
  (categories Cc/Cf, including C1/bidi format controls) and invalid UTF-8 are
  rejected at validation step 9 before raw occurrence/byte/distinct caps are
  applied. Any other malformed package name (baseline
  1–255 byte grammar `^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$`, no repository
  qualifier/version constraint/group/path/leading `-`/`.`/bare `-`) is
  `usage.invalid_target` with details
  `{"option":"--keep","value_index":<1-based keep occurrence>}`.
  Raw bounds at validation step 9: at most **1024 raw occurrences**, at most
  **64 KiB total raw `--keep` value bytes across occurrences before dedup**,
  and at most **256 distinct names after dedup**. Violations are
  `usage.invalid_argument` (exit 2) with details
  `{"option":"--keep","reason":"too_many_values"}` (raw occurrence or distinct
  count) or `{"option":"--keep","reason":"value_bytes_exceeded"}` (raw byte
  sum). A missing/uninstalled keep name fails `package.not_found` (exit 4) with
  details `{"operation":"remove","targets":[<sorted missing keep names>]}`.
  `--keep` is per-invocation only; no durable requested/keep store exists.
- `--root` combined with `--orphans` is always pure applicability
  `usage.unsupported_flag` (exit 2) at validation step 4 with a valid root value
  (parser syntax/duplicate errors are earlier), command `"remove"`, option
  `"--root"`, before euid/config/alternate-DB access, for both dry-run and real
  modes. Ordinary `remove` keeps its `--root` behavior. After config resolution,
  if host config raw `RootDir` is neither empty nor exactly `/` (aliases such as
  `//`, `/.`, `/./`, `/tmp/..` are rejected), or the adapted resolved root is
  not host `/` (root identity not `HOST`, `RootPath != "/"`, or
  `AllowsHostMutation != true`), pscku fails `policy.root_override_denied`
  (exit 5) with details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}` before any
  query; `DBPath` must be absolute and clean.
- `--dry-run`, `--yes`, `--plan-digest`, `--config`/`--no-config`/`--profile`,
  `--offline`, `--no-input`, `--json`, `--color`/`--no-color`, `--quiet`,
  `--verbose`, `-h`/`--help`, `--version`, and `--source` keep their baseline
  semantics with the orphan-mode rules below. `--no-config` affects only pscku
  config/profile/registry discovery and never skips strict host pacman config
  (`LoadStrict`), `HoldPkg`, local DB, or sync DB resolution. On mutations,
  valid `--source external`/`--source aur` remain pre-config
  `policy.source_unsupported` (exit 5); valid `--source auto`/`--source
  official` are applicability `usage.unsupported_flag` (exit 2); invalid enum
  values are parser `usage.invalid_argument` (exit 2) and missing values are
  parser `usage.missing_argument` (exit 2); `--source` never selects an
  alternate orphan data source.

Deterministic validation order (all executed `remove --orphans` invocations):

| Step | Check | Failure |
| --- | --- | --- |
| 1 | Pure argv/value syntax, unknown commands/options, missing values, boolean `=value`, help/version short-circuit. | `usage.*` (2) or help/version exit 0; no env/path/config access. |
| 2 | Duplicate/conflict checks (including repeated `--orphans`, opt-ins, and single-occurrence options; duplicate `--keep` values are allowed). | `usage.conflict` (2). |
| 3 | Existing pre-config source/kind policy exceptions (`--source external`/`aur`, `--kind pacman-repo`). | `policy.source_unsupported` (5). |
| 4 | Applicability, including `--root` + `--orphans` (`usage.unsupported_flag`, 2). | `usage.unsupported_flag` (2). |
| 5 | Option dependencies: `--include-foreign`/`--include-optional`/`--keep` without `--orphans` on `remove`. | `usage.missing_argument` (2, `missing:"--orphans"`, earliest offending option with its `argument_index`). |
| 6 | euid-0 gate. | `policy.root_execution_denied` (5, details exactly `{"command":"remove"}`). |
| 7 | Real (not `--dry-run`) pre-config mutation gates in existing order: CLI `--offline` (`offline.refused`, 3), non-TTY/`--no-input`/unattended (`policy.unattended_unsupported`, 5), missing elevation boundary (`elevation.unavailable`, 3). | Existing codes/exits; no prompt/elevation/logs. |
| 8 | Config/environment load (strict orphan config; syntax/validation `config.syntax`, missing/unreadable loader `config.unreadable`) and effective-config real offline refusal. | `config.syntax`/`config.unreadable` (3) / `offline.refused` (3). |
| 9 | Operand and keep validation (orphan operand, keep syntax/value validation/dedup/raw caps). | `usage.invalid_argument` / `usage.invalid_target` (2). |
| 10 | Read-only snapshot acquisition + plan + keep-installed lookup. | `source.*`/`config.*`/`policy.refused`/`package.not_found` (4) as specified. |
| 11 | Supplied `--plan-digest` comparison. | `plan.stale` (5, `plan_digest_mismatch`). |
| 12 | Dry-run/no-op return, or real preview -> confirmation unless `--yes` -> second full snapshot/plan revalidation. | `cancelled`/`plan.stale` (5). |
| 13 | Execution and post-boundary logging. | Existing helper/elevation/transaction mappings. |

Real non-TTY/euid gates (steps 6–7) precede step 9; dry-run config errors (step
8) precede step 9; supplied-digest mismatch (step 11) precedes prompt, second
snapshot, elevation, and logs. Precedence examples:

- euid-0 `remove --orphans --root /tmp` -> `usage.unsupported_flag` (2, step 4,
  command `"remove"`, option `"--root"`); euid-0 `remove --orphans --dry-run`
  and euid-0 `remove --orphans extra` -> `policy.root_execution_denied` (5).
- non-root `remove --keep foo` (without `--orphans`) ->
  `usage.missing_argument` (2, step 5); non-root
  `remove --orphans extra --dry-run` -> `usage.invalid_argument` (2, step 9
  after strict config loading); real non-TTY `remove --orphans extra` ->
  `policy.unattended_unsupported` (5, step 7).
- `remove --orphans --keep missing --dry-run` -> `package.not_found` (4) after
  snapshot/keep validation; invalid strict config fails `config.syntax` (3)
  first at step 8 (missing/unreadable host config or loader I/O failure fails
  `config.unreadable`, 3).
- `remove --orphans --plan-digest <wrong> --dry-run` -> `plan.stale` (5,
  `plan_digest_mismatch`) at step 11 before prompt, second snapshot, elevation,
  or logs.
- `remove --orphans --recursive` -> `usage.unknown_flag` (2) always.

Euid-0, root, offline, TTY, and confirmation gates:

- Every executed `remove --orphans` invocation, including `--dry-run`, a
  zero-candidate no-op, and cases with post-syntax operands, refuses euid 0 at
  step 6 with `policy.root_execution_denied` (exit 5, details exactly
  `{"command":"remove"}`) before environment lookup, path resolution/stat,
  config load, runner/pacman invocation, prompt, or stdin read. The emitter is
  environment-free (no `LookupEnv`, for example no `NO_COLOR`/`TERM` lookup);
  root read-only admission is never used for orphan mode and root creates no
  logger. Help/version short-circuits still exit 0. Ordinary commands retain
  their prior root rules.
- Real (`!DryRun`) `remove --orphans` requires interactive stdin+stderr TTYs,
  rejects `--no-input`/non-TTY with `policy.unattended_unsupported` (exit 5)
  even with `--yes` or zero candidates, refuses CLI `--offline` pre-config and
  effective config/`PSCKU_OFFLINE` offline post-config with `offline.refused`
  (exit 3), checks the fixed elevation boundary (`elevation.unavailable`,
  exit 3), loads strict orphan config, applies host-root identity denial
  (`policy.root_override_denied`, exit 5), then validates operands/keep and
  plans. `--dry-run` skips real mutation gates and remains non-interactive and
  offline-capable while still loading strict config.
- Real non-empty plans write the deterministic preview to stderr and, unless
  `--yes`, prompt default **No** on stderr; only explicit `y`/`yes` confirms,
  and empty/EOF/invalid/decline fails `cancelled` (exit 5) with no elevation,
  mutation, or logs. `--yes` skips only pscku's confirmation and never answers
  pacman prompts (including `HoldPkg`, default **No**). After confirmation,
  pscku performs an immediate second full read-only snapshot/plan/digest
  revalidation before elevation.

Read-only acquisition, strict config, and preflight:

- Acquisition uses the single injected `Runner` in exact order and argv:
  `pacman -Qii --color never` then `pacman -Slq --color never`. Same runner for
  both; first failure prevents the second call. No shell, no operands, no `--`,
  no `-Sy`/refresh, no network, and no config/root/dbpath overrides. Production
  `LimitedExecRunner` executes fixed `/usr/bin/pacman` (never PATH lookup) with
  `cwd` `/`, stdin `nil`, environment allowlist only `LC_ALL=C` and `LANG=C`
  (no `PATH`, `LD_*`, `BASH_ENV`, `PACMAN_AUTH`, `SUDO_*`, `PSCKU_*`, proxies,
  secrets, or `COLUMNS`), bounded stdout/stderr (`-Qii` stdout 16 MiB / stderr
  1 MiB; `-Slq` stdout 4 MiB / stderr 1 MiB), per-query deadline 10 s and total
  acquisition deadline 20 s. On cap overflow/timeout, bounded data is drained/
  discarded, the child is killed, and it is waited with `WaitDelay`; caller
  context cancellation maps `cancelled` (exit 5).
- Non-empty stderr **or** nonzero exit **or** runner error fails the query even
  on exit 0; no stderr text is parsed, echoed, or logged. `-Qii` failure maps
  `source.unavailable` (3) reason `local_db_unavailable`; `-Slq` failure maps
  `source.unavailable` (3) reason `sync_db_unavailable`; missing fixed binary/
  nil runner maps `environment.missing_tool` (3); clean-stderr malformed
  `-Qii`/`-Slq` output maps `policy.refused` (5) reason
  `installed_metadata_invalid`.
- Strict host pacman config uses additive `pacmanconf.LoadStrict` (existing
  `pacmanconf.Load` and ordinary planner `path.Match` behavior are unchanged).
  Strict parse/validation failures (`pacmanconf.StrictSyntaxError`/`ErrStrictSyntax`:
  unmatched `Include` globs, duplicate repository section names, non-absolute
  explicit `DBPath`, empty/missing `Architecture` with no host fallback, and
  invalid/unsupported/over-limit `HoldPkg` patterns) fail `config.syntax` (3)
  with bounded reason/field details; missing/unreadable host pacman config or
  loader I/O failures (including nil loader/config) fail `config.unreadable`
  (3) reason `pacman_config_unreadable`. `HoldPkg` compiles through the
  conservative pure `fnmatch(0)` subset (ASCII literals, `*`, `?`, documented
  simple bracket expressions only; no backslash escaping, `^` negation, POSIX
  classes, malformed brackets/ranges; unsupported/over-limit patterns fail
  `config.syntax`, never silently match/no-match). Host config resolution uses
  `LoadStrict("/etc/pacman.conf")` through the app-injected loader; no new
  environment-variable/CLI config path seam is added, and tests add no
  production config-path override seam.
- Before either query, fd-based no-follow open + `fstat` preflight checks
  `<DBPath>/local` is a real readable directory, `<DBPath>/sync` is a real
  directory, `<DBPath>/local/ALPM_DB_VERSION` is a regular readable non-symlink
  file of size 1..32 bytes whose content is 1..18 ASCII decimal digits
  optionally followed by exactly one final LF (the supported marker value is
  `9`), and each configured `<DBPath>/sync/<repo>.db` is a regular non-symlink
  file of size `>= 1`. It performs no writes, locks,
  `db.lck` probes, or directory creation. Root identity must be host `/` and
  `DBPath` absolute/clean. Preflight `EACCES`/`EPERM` on any required path maps
  `environment.permission` (3) reason `orphan_preflight_permission`. A missing
  `<DBPath>/local` (or unsafe/non-directory local path) maps
  `source.unavailable` (3) reason `local_db_unavailable`. A missing, empty,
  unreadable, non-regular, or symlinked `ALPM_DB_VERSION` marker, more than 32
  bytes, 19 or more digits, extra LF/space/other bytes, or any non-decimal
  content maps `source.unavailable` (3) reason `local_db_version_invalid`; a
  syntactically valid other integer marker/pacman DB version maps
  `source.unavailable` (3) reason `local_db_unavailable`. A missing `<DBPath>/sync` directory or missing
  configured `<repo>.db` maps `source.unavailable` (3) reason
  `sync_repository_missing`; symlinked/non-regular/empty/open-failure sync DBs
  map `source.unavailable` (3) reason `sync_db_unavailable`.
- Zero configured repositories fail closed `source.unavailable` (3) reason
  `sync_repository_missing`; configured repositories with empty/invalid `-Slq`
  names fail closed `source.unavailable` (3) reason `sync_db_unavailable`.
  Neither may ever yield "all foreign"/all-removable success, and
  `--include-foreign` never overrides this fail-closed rule. Missing/unsafe
  local DB, missing/malformed marker, missing configured repo DB, and
  symlinked/non-regular/empty sync DBs fail closed with the exact reasons
  above; preflight permission errors map `environment.permission`.
  Clean-stderr malformed `-Qii`/`-Slq` output maps `policy.refused` (5) reason
  `installed_metadata_invalid`. The state snapshot is parsed from the fixed
  read-only query stdout at plan/revalidation time (not direct `desc` parsing
  or plain `-Q`) and is not a cached network freshness label. Snapshot
  correctness relies on the host's local pacman DB and existing sync DBs;
  pacman remains final authority.

Protection model and planning algorithm:

- Inputs are the installed snapshot from `-Qii` (exact name, version,
  architecture, install reason, `depends`, `optdepends`, `provides`, and backup
  status) and the literal sync name set from `-Slq` (configured repository
  order). `ParseQii` requires `Name`, `Version`, `Architecture`, `Install
  Reason`, `Depends On`, `Optional Deps`, `Provides`, and `Backup Files`;
  missing/duplicate/continuation on required scalar fields fails closed, literal
  `Architecture` `None` is rejected, and duplicate package names fail closed.
  `Install Reason` maps missing/`0` -> explicit, `1` -> dependency, any other
  non-empty value -> `unknown`. Backup statuses accept exactly `[modified]`,
  `[unmodified]`, `[unreadable]`, `[missing]` (malformed/unknown suffix fails
  closed); backup metadata is graph-inert and excluded from the snapshot digest.
  Optional dependency markers accept `[installed]`/`[installed: version]` with
  optional description max 4096 bytes and entry max 6144 bytes. `ParseNameList`
  deduplicates/sorts literal names and rejects invalid names/lines.
- Protected roots `K` include every installed package that is explicit
  (`%REASON%` missing/`0`), listed in `--keep`, matches any resolved `HoldPkg`
  pattern (resolved from strict config, never hardcoded), foreign (literal name
  absent from configured sync names) while `--include-foreign` is false, or
  matches an installed package's optional-reference (`optdepends`) while
  `--include-optional` is false. Required dependency edges follow `depends`
  through literal matches and valid version-aware `provides`; **all** installed
  satisfiers count (never one provider). `replaces`, `conflicts`, `makedepends`,
  and `checkdepends` are never required edges.
- The protected closure is the least fixed point starting at `K` and following
  required edges to all satisfiers. Candidates are exactly
  `{p in L | p.reason == dependency} - Reach`, sorted bytewise by name.
  Explicit, held, keep, and protected foreign/optional packages and their
  required closure are never candidates. `--include-foreign` and
  `--include-optional` relax only those named root protections; they do not
  bypass strict config/preflight, zero-repo/empty-sync checks, or other
  blockers.
- Classification is deterministic with precedence `cycle` > `seed` > `cascade`:
  `cycle` is a member of a strongly connected component of required-dependency
  edges among candidates of size > 1; otherwise `seed` if `required_by` is empty;
  otherwise `cascade` if required only by other candidates. Self-dependency (a
  dependency satisfied by the package itself, including via its own `provides`)
  is a hard fail-closed blocker `policy.refused` (5) reason
  `installed_metadata_invalid` with no plan, not a cycle candidate; self-
  `provides` without a self-dependency is harmless and adds no incoming edge.
  Unknown install reason is `policy.refused` (5) reason
  `installed_reason_unknown` (never treated as dependency or protected
  success). Malformed relation/version/provides/self-edge metadata maps
  `installed_metadata_invalid`; dependency-preservation invariant violation
  maps `dependency_preservation_failed`; all blockers produce no executable
  nodes/plan. Cycles are supported as candidates (not a blocker by themselves).
- "Foreign" means a literal name absent from configured sync DBs (manual
  installs, local builds, dropped packages, custom repos included); it is not
  AUR detection. For a candidate, `optional` is true iff `optional_of` is
  non-empty; `required_by` lists sorted installed package names whose `depends`
  match it; `optional_of` lists sorted all-installed names whose `optdepends`
  match it. For a protected package, `reasons` is the sorted unique subset of
  `explicit|foreign|hold|keep|optional|required_by` that applies in the
  effective policy, with `required_by` when reachable from a protected root
  through one or more required edges.

Fixed caps and fail-closed limits:

| Constant | Value | Failure |
| --- | --- | --- |
| `MaxQiiInputBytes` / `MaxQiiRecords` / `MaxQiiLineBytes` | 16 MiB / 16384 / 1 MiB | Bounded parser/acquisition failure (fail closed) |
| `MaxNameListInputBytes` / `MaxNameListRecords` | 4 MiB / 131072 | Bounded parser/acquisition failure (fail closed) |
| `MaxInstalledPackages` | 16384 | `policy.refused` (5) `graph_limit_exceeded` |
| `MaxDependencyEdges` | 262144 | `policy.refused` (5) `graph_limit_exceeded` |
| `MaxProvenanceEntries` | 262144 | `policy.refused` (5) `graph_limit_exceeded` |
| `MaxRelationEntriesTotal` | 131072 | `policy.refused` (5) `graph_limit_exceeded` |
| `MaxSelectionOutputBytes` | 16 MiB | `policy.refused` (5) `graph_limit_exceeded` |
| `MaxKeepOccurrences` | 1024 | `usage.invalid_argument` (2) `too_many_values` |
| `MaxKeepEntries` | 256 | `usage.invalid_argument` (2) `too_many_values` |
| `MaxKeepRawBytes` | 65536 | `usage.invalid_argument` (2) `value_bytes_exceeded` |
| `MaxSelectionTargets` | 256 | `policy.refused` (5) `target_limit_exceeded` |
| `MaxSelectionTargetBytes` | 65536 | `policy.refused` (5) `target_limit_exceeded` |
| `MaxHoldPatterns` / `MaxHoldPatternBytes` / `MaxHoldTotalPatternBytes` | 64 / 256 / 4096 | `config.syntax` (3) |
| `MaxHoldMatchWork` | 67108864 | `policy.refused` (5) `graph_limit_exceeded` (no plan) |
| `MaxDependencyMatchWork` | 67108864 | `policy.refused` (5) `graph_limit_exceeded` (no plan; fixed satisfier-matching work cap) |

Derived/output/graph caps fail `policy.refused` (5) reason
`graph_limit_exceeded`; target caps fail `policy.refused` (5) reason
`target_limit_exceeded` before dry-run success, confirmation, elevation, or
logs; keep caps fail `usage.invalid_argument` (2); no derived limit truncates
output or lists. Config syntax failures (`config.syntax`, exit 3) cover
unmatched `Include` globs, duplicate repository section names, non-absolute
`DBPath`, empty/missing `Architecture` (no host fallback), and invalid/
unsupported/over-limit `HoldPkg` patterns. Acquisition/preflight mappings are
`environment.missing_tool` (3), `environment.permission` (3) reason
`orphan_preflight_permission`, `source.unavailable` (3) reasons
`local_db_unavailable`, `local_db_version_invalid`, `sync_repository_missing`,
`sync_db_unavailable`, and `cancelled` (5) for caller context cancellation/
deadline. The helper independently enforces its existing 1–256 exact-name
target limit; `policy.refused` reason `target_limit_exceeded` fails plans with
>256 targets or >64 KiB target bytes before any execution.

Output, freshness, warnings, and preview:

- Dry-run JSON keeps existing `dryRunData` fields including `plan_digest` and
  non-null `freshness`, and adds optional `orphans`. Completed JSON keeps
  existing `completedData` fields with **no `freshness` and no top-level
  `plan_digest`**, and adds optional `orphans`. Ordinary `remove` omits
  `orphans`. Exact `orphans` fields/types/sorting and no-op rules are documented
  under [JSON output envelope](#json-output-envelope-freshness-and-exit-statuses).
- Dry-run freshness entries follow resolved configured repository order with
  `source {"kind":"official","id":"<repo>"}`, `offline` = effective offline,
  `fetched_at` UTC RFC 3339 from a valid positive sync-DB mtime (`null` only
  when mtime is missing/unknown/invalid), `revision:null`, `age_seconds`
  computed from app clock `Now` (`null` when mtime is missing/unknown/invalid
  or `now < mtime`), and `stale = effectiveOffline || unknown/invalid mtime ||
  clock rollback (now < mtime) || age > 24h`. On clock rollback, `fetched_at`
  remains the UTC mtime, `age_seconds` is `null`, and `stale` is `true`. Any
  stale entry emits `metadata.stale`. Freshness is mtime-only/advisory, never
  refreshed, and local DB snapshot freshness is not a network freshness label.
- Warnings for successful orphan outcomes are emitted at most once each in fixed
  order (existing config warnings prepended in their existing order; internal
  `planner.orphan.*` diagnostics never user-facing):
  1. `metadata.stale`: `using existing sync databases; orphan classification may be stale; refresh is never automatic`
  2. `remove.include_foreign`: `--include-foreign allows removal of foreign packages`
  3. `remove.include_optional`: `--include-optional allows removal of optional dependencies`
  4. `remove.hold_excluded`: `one or more dependency packages matching HoldPkg were protected`
  5. `remove.backup_files`: `modified backup files may be saved as .pacsave during removal` (only when `no_op` is false; last)
  Stale, opt-in, and hold warnings may appear on a no-op; `remove.backup_files`
  never appears on a no-op. Warning stderr text format is exactly
  `pscku: warning: <message> [<code>]` (and the same codes/messages appear in
  the JSON `warnings` array). Warnings never change `ok`/exit/data and include
  no names, raw paths/env, or child output.
- Exact deterministic non-empty human preview:

```text
remove --orphans plan <plan_digest>
include_foreign=<true|false> include_optional=<true|false> keep=<comma-list|none>
will remove (<N>):
  <name> <version> classification=<seed|cascade|cycle> reason=dependency foreign=<true|false> optional=<true|false> optional_of=<comma-list|-> required_by=<comma-list|->
protected (<M>):
  <name> <version> reasons=<comma-list|-> required_by=<comma-list|-> optional_of=<comma-list|->
hold exclusions: <comma-list|none>
opt-in: --include-foreign permits removal of foreign packages
opt-in: --include-optional permits removal of optional dependencies
backup: modified backup files may be saved as .pacsave during removal
```

  `will remove` rows are in candidate sort order and only in a non-empty
  preview. `protected (<M>):` is always printed for a non-empty plan, including
  `protected (0):`; when `M == 0`, zero entry rows follow (no placeholder row),
  and when `M > 0`, one row per protected package appears in sorted order.
  `hold exclusions` lists sorted installed dependency-reason package names
  protected by a `HoldPkg` match (`none` when empty). Each `opt-in:` line
  appears only when that opt-in is enabled; the `backup:` line appears for every
  non-empty plan regardless of backup metadata (pscku never adds
  `-n`/`--nosave` and does not inspect file-level backup state). Empty list
  fields inside a row render `-`.
- Exact no-op two-line text (for both dry-run and real requested output; no
  `will remove`, `protected`, hold, opt-in, or backup lines; never prompts):

```text
remove --orphans plan <plan_digest>
no orphan candidates; nothing to remove
```

- Streams: human dry-run preview writes stdout; human real non-empty preview
  writes stderr before the prompt. JSON real execution still writes preview and
  prompt to stderr while stdout receives only the final JSON envelope. Dry-run
  and no-op never prompt. Real no-op writes its two-line text as requested output
  (human stdout) and never prompts.

Digest, freshness, and revalidation:

- The orphan `plan_digest` is a deterministic SHA-256 (`sha256:<64 lowercase
  hex>`) over a canonical JSON document domain-separated for `remove --orphans`,
  so it cannot equal an ordinary `remove` digest. Snapshot digest includes
  installed semantic fields (name, version, architecture, reason, depends,
  optdepends, provides — **not backup state**), sync literal name set,
  repository order, `HoldPkg` patterns, config/root/DBPath/architecture
  fingerprints, policy opt-ins/keep, and the orphan-mode domain. It excludes
  wall-clock/freshness age, backup status, offline mode, dry-run vs real,
  `--yes`, TTY/presentation, and input keep order/duplicates. The orphan mode
  excludes offline from canonicalization (online dry-run, `--offline` dry-run,
  and real online with the same snapshot/policy share a digest), while ordinary
  remove canonical JSON/digests remain byte-identical with new omitted fields
  appended at the end of structures.
- A supplied `--plan-digest` is compared with the computed first-snapshot digest
  for dry-run, real, and no-op plans; mismatch fails `plan.stale` (exit 5) with
  reason `plan_digest_mismatch` and existing stale shape
  `{"operation":"remove","expected_plan_digest":"<supplied>","actual_plan_digest":"<computed>","reason":"plan_digest_mismatch"}`
  before prompt, second snapshot, elevation, or logs.
- Real non-empty plans preview -> confirm (unless `--yes`) -> second full
  read-only snapshot/plan and digest revalidation immediately before elevation.
  Context cancellation during revalidation maps `cancelled` (5); other
  second-snapshot acquisition/validation failure maps `plan.stale` (5) reason
  `revalidation_failed` (optional bounded diagnostics); second-digest drift maps
  `plan.stale` (5) reason `plan_context_drift` (including expected/actual
  digests when available). Revalidation failures/cancellations perform no
  elevation, mutation, or logging. A prior preview never authorizes a changed
  snapshot; `--yes` binds only to the revalidated current snapshot pair.
- A real zero-candidate no-op performs no confirmation, stdin read, second
  snapshot, elevation, or logging, but still enforces a supplied-digest match.
  A valid complete snapshot with zero candidates returns exit 0 success for both
  dry-run (`dry_run:true`, `requires_confirmation:false`, deterministic
  `plan_digest`, non-null `freshness`, `orphans.no_op:true`) and real
  (`dry_run:false`, `completed:true`, empty `changes.removed`,
  `orphans.no_op:true`, no top-level `plan_digest` or `freshness`).

Execution, helper, logging, and errors:

- Execution uses the unchanged fixed helper action
  `remove <exact sorted candidate names...>` through fixed `/usr/bin/sudo --`
  and the fixed helper path; the helper maps to
  `pacman -R --color never -- <names...>`. There is no `-s`, `-Rns`, `-n`/`-c`
  expansion, `--nodeps`, `--dbonly`, `--noscriptlet`, `--nosave`,
  `--recursive`, `--no-save`, or `--noconfirm`, and no shell/pipe/stdin target.
  Pacman and `HoldPkg` prompts (default **No**) are preserved and final;
  modified backup files follow pacman default `.pacsave` behavior unchanged by
  pscku. pscku never rewrites pacman DB `%REASON%`, runs `pacman -D`, refreshes
  sync DBs, or uses the network for orphan classification. Failures map through
  existing codes (`transaction.failed` exit 1; `helper.rejected`,
  `elevation.denied`/`cancelled`, `environment.lock_busy`, etc.); no rollback
  or transaction atomicity is claimed.
- Logging schema/events/fields/`MaxAttributes` are unchanged in v0.5 and no
  logging config/env/CLI switch is added. Only a successful real non-empty plan
  is eligible, after confirmation, second-snapshot revalidation, and elevation
  request construction. It emits exactly the existing four operational events
  `command.start`, `transaction.start`, `transaction.finish`, `command.finish`
  with `operation:"remove"`, `backend:"pacman"` on `transaction.*`, and
  `target_count` equal to the exact final helper operand count. No package,
  candidate, protected, keep, foreign, or optional names are logged. Pre-boundary
  failures/cancellations and declined confirmations emit nothing and create no
  logs or lock artifacts; post-boundary helper failures/cancellations emit the
  finish events once each with existing `result`/`error_code`/`exit_code`
  mapping; logging failures are non-fatal. Dry-run, zero-candidate no-op,
  refusals/declines, and stale/drifted plans emit nothing and create no logs
  directory.
- Orphan-mode errors use existing families/exit statuses with no new canonical
  error code. Exact new rows/details, `config.syntax` cases, `policy.refused`
  reasons, `plan.stale` reasons, acquisition mappings, keep bounds, and fixed
  caps are listed under [JSON output envelope](#json-output-envelope-freshness-and-exit-statuses)
  and repeated in the tables above; human errors keep the concise stderr format
  and JSON failure envelopes use bounded `error.code/message/details` with no
  raw config/env/child output or secrets.

Examples and expected behaviors:

```sh
pscku --dry-run remove --orphans
pscku --json --dry-run remove --orphans
pscku --dry-run remove --orphans --keep keepme
pscku --dry-run remove --orphans --include-foreign --include-optional
pscku remove --orphans
pscku --yes remove --orphans --keep keepme
```

- Zero-candidate plan: exit 0 success; exact two-line no-op human text; no
  prompt, elevation, second snapshot, or logs; JSON `orphans.no_op:true`.
- `--include-foreign`/`--include-optional`: opt-in warnings in fixed order
  (`remove.include_foreign` then `remove.include_optional`) and human `opt-in:`
  lines; stale `metadata.stale` and hold `remove.hold_excluded` warnings as
  applicable; `remove.backup_files` on every non-no-op plan; stderr lines like
  `pscku: warning: --include-foreign allows removal of foreign packages [remove.include_foreign]`.
- HoldPkg dependency package: protected and listed under `hold exclusions` and
  with `reasons` containing `hold`; warning `remove.hold_excluded`. Pacman's
  own `HoldPkg` prompt (default No) remains final during execution; `--yes`
  cannot answer it.
- `--keep` duplicates: validate each value then deduplicate; `keep` in JSON is
  sorted unique; malformed/missing/cap cases fail with the exact errors/caps
  above; `--keep` remains per-invocation only.
- Unknown install reason, self-dependency, malformed relation, or
  dependency-preservation violation: `policy.refused` (5) with the specific
  reason (`installed_reason_unknown`, `installed_metadata_invalid`, or
  `dependency_preservation_failed`), no plan, no mutation, no logs.
- Corrupt/unreadable DB inputs fail closed: missing/unsafe local dir ->
  `source.unavailable` (3, `local_db_unavailable`); missing/malformed/unsafe
  `ALPM_DB_VERSION` marker -> `local_db_version_invalid`; valid unsupported
  marker/DB version -> `local_db_unavailable`; missing `<DBPath>/sync` or
  missing configured repo DB -> `sync_repository_missing`; symlink/non-regular/
  empty sync DB -> `sync_db_unavailable`; zero configured repos ->
  `sync_repository_missing`; empty/invalid `-Slq` output -> `sync_db_unavailable`.
  `-Qii`/`-Slq` nonzero/stderr/runner failure maps `source.unavailable` (3)
  `local_db_unavailable`/`sync_db_unavailable`; clean-stderr malformed output
  maps `policy.refused` (5) `installed_metadata_invalid`. Never all-foreign
  success, even with `--include-foreign`.
- Invalid strict config (`HoldPkg` unsupported pattern, non-absolute `DBPath`,
  empty/missing `Architecture`, unmatched `Include`, duplicate repo section):
  `config.syntax` (3); missing/unreadable host pacman config or loader I/O
  failure: `config.unreadable` (3, `pacman_config_unreadable`). Preflight
  permission denied: `environment.permission` (3, `orphan_preflight_permission`).
- euid-0 (including `--dry-run`): `policy.root_execution_denied` (5, details
  exactly `{"command":"remove"}`). `--root` with `--orphans`:
  `usage.unsupported_flag` (2, step 4). Raw `RootDir` must be empty or exactly `/` (aliases rejected); non-host `RootDir`/resolved root:
  `policy.root_override_denied` (5, details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}`).
- `--recursive`/`--no-save`: `usage.unknown_flag` (2). Malformed/extra operand:
  `usage.invalid_argument` (2). Supplied stale digest: `plan.stale` (5,
  `plan_digest_mismatch`); second-snapshot failure/drift:
  `plan.stale` (5, `revalidation_failed`/`plan_context_drift`).
- Backup metadata status `[unreadable]` is accepted and graph-inert; the CLI
  still emits the advisory `remove.backup_files` warning and human `backup:`
  line on every non-no-op plan independent of backup state. `.pacsave`
  retention/removal of unchanged backup files is pacman's behavior, not verified
  by pscku.

Known orphan limitations (see [Security guarantees and v0.5
limitations](#security-guarantees-and-v05-limitations)): no durable requested/
keep set; no `--recursive`/`--no-save`/`--nosave`/`--noconfirm`; no sync
refresh/network; no `pacman -D`/`%REASON%` rewrite; stale/missing sync DB can
misclassify foreign status (missing/invalid inputs fail closed); freshness is
mtime-only/advisory; unsupported future ALPM marker/pacman DB versions fail
`local_db_unavailable`; foreign is not AUR; optional protection can require a
later cleanup pass; target/graph caps fail closed rather than truncate; no live
transaction/root verification or rollback; default tests are hermetic with no
native arm64 runtime requirement.

### source commands

Source commands manage the strict user-owned external-source registry and
managed public keys. Source commands accept common presentation flags (`--json`,
color, quiet/verbose, `--no-input`, help/version) but reject `--config`,
`--no-config`, `--profile`, `--offline`, `--root`, `--source`, `--dry-run`,
`--yes`, and `--plan-digest`. Mutations (`add`, `remove`, `enable`, `disable`)
refuse euid 0. Real mutations that cross their actual-operation boundary emit
operational `command.start`/`command.finish` records (`operation`
`source.add`/`source.remove`/`source.enable`/`source.disable`,
`target_count:1`); validation, trust/keyring, lock, consent-decline, and
pre-boundary failures emit nothing. `source list` is read-only and emits
nothing. Registry semantics and the manifest format are summarized in
[External manifest v1 and source registry](#external-manifest-v1-and-source-registry).

#### source add

```text
pscku source add <id> <location> --fingerprint <40-or-64-hex> [...] \
  [--key-file <path> ...] [--allowed-origin <https-origin> ...] [--kind manifest]
```

- `<id>` matches `^[a-z0-9][a-z0-9_-]{0,31}$` and cannot be a reserved name
  (`official`, `external`, `aur`, `local`). Duplicate IDs fail `source.exists`
  (exit 5) before further keyring work.
- `<location>` matches the external loader grammar and is bounded to 4096 bytes
  overall. Remote: an absolute `https://` URL naming the manifest file with a
  host and non-root file path, no credentials/userinfo, query, fragment,
  backslash, control characters, encoded path separators/dot segments
  (`%2e`/`%2f`/`%5c`/`%00`), or empty/`.`/`..` path segments, and not ending in
  `/`; remote locations are bounded to 2048 bytes. Local: a clean absolute
  directory path (not `/`) containing `manifest.json` and
  `manifest.json.sig`, with no backslash, control characters, trailing `/`, or
  empty/`.`/`..` components. No network fetch or local manifest read is
  performed by `source add`.
- `--fingerprint` is required at least once; each is 40 or 64 hex characters
  (case-insensitive input normalized uppercase) and duplicates are rejected.
- `--allowed-origin` is an optional repeatable exact `https://host[:port]`
  origin (no path, credentials, query, or fragment).
- `--key-file` is a repeatable literal public-key file path. Supply one or more
  explicit public key files for a new source: the CLI imports them through the
  fixed `/usr/bin/gpg` into a private staging area and publishes the managed
  keyring only after validating that each requested fingerprint is present and
  that keys are public, unexpired, unrevoked, and not disabled. Secret/private
  keys, malformed/oversized files, symlinks, fingerprint mismatches, and missing
  keyrings fail `verification.failed` (exit 5). If `--key-file` is omitted,
  pscku verifies an existing managed keyring for that id and otherwise fails
  closed.
- `--kind` accepts `manifest`; `--kind pacman-repo` is recognized but rejected
  with `policy.source_unsupported` (exit 5) before config/state side effects. No
  unsigned or keyless external source is accepted.
- `source add` acquires the shared persistent per-source lock at
  `<state>/pscku/v1/locks/source-<id>.lock` (0600, bounded 2-second wait; busy
  or cancellation fails `environment.lock_busy`, exit 3). The registry and
  keyring state are rechecked under the lock. If the registry write fails after
  a newly created managed keyring was published, the new keyring directory is
  removed and the lock file remains.
- `source add` is a mutating command: euid 0 is refused
  (`policy.root_execution_denied`, exit 5).
- JSON `data`: `{"source":{...}}` including `id`, `kind`, `location`,
  `fingerprints`, `allowed_origins`, `enabled`, and default `limits`
  (`manifest_bytes` 1048576, `signature_bytes` 65536, `max_packages` 4096,
  `max_package_bytes` 2147483648, `staleness_seconds` 86400).

Example:

```sh
pscku source add example https://example.invalid/manifest.json \
  --fingerprint "$SOURCE_FPR" \
  --key-file /path/to/public-key.asc \
  --allowed-origin https://example.invalid
```

#### source list

```text
pscku source list
```

- Read-only, no operands. Lists configured sources in registry order.
- Missing registry is an empty list, success exit 0. Corrupt, wrong-owner,
  wrong-mode, or symlinked registry fails closed with a `config.*` error (exit
  3); unsupported `kind` fails `policy.source_unsupported` (exit 5).
- JSON `data`: `{"sources":[...]}`; empty example:

```json
{"schema":"pscku.output.v1","ok":true,"command":"source.list","data":{"sources":[]},"error":null,"warnings":[]}
```

#### source enable / source disable

```text
pscku source enable <id>
pscku source disable <id>
```

- Toggles `enabled` in the registry. Enabling an enabled source or disabling a
  disabled source is an idempotent success. Missing ID fails `source.not_found`
  (exit 4); invalid ID is `usage.invalid_argument` (exit 2).
- Uses the shared persistent per-source lock at
  `<state>/pscku/v1/locks/source-<id>.lock` when state is available (bounded
  2-second wait; busy/cancellation fails `environment.lock_busy`, exit 3).
- Mutating command: euid 0 is refused `policy.root_execution_denied` (exit 5).
- JSON `data`: `{"source":{...}}`.

#### source remove

```text
pscku source remove <id>
```

- Requires an interactive TTY and typing the exact source ID at the
  confirmation prompt (default/cancel). `--yes` is not accepted for `source
  remove` (usage error exit 2). Non-TTY/`--no-input` fails `consent.required`
  (exit 5) without deleting anything; wrong ID cancels (`cancelled`, exit 5).
- On confirmation, acquires the shared persistent per-source lock at
  `<state>/pscku/v1/locks/source-<id>.lock`, records a consent record at
  `<state>/pscku/v1/consents/source-remove-<id>-<random>.json`, deletes the
  registry entry, pscku-owned source state at
  `<state>/pscku/v1/sources/<id>.json` if present, and managed keyring at
  `<state>/pscku/v1/keyrings/<id>/` if present. Re-adding the source starts
  with fresh rollback/equivocation memory. Cache blobs are not deleted by
  `source remove`; they become unreferenced and may be reclaimed by
  `cache prune` or `repair --cache-maintenance` (after state-reference
  protection checks). Lock-busy or cancellation leaves
  registry/state/keyring intact; after confirmation the registry removal is
  committed before source state/keyring deletion, so a failed deletion reports
  `io.error` rather than leaving a source configured without recovery memory.
  The persistent lock file is never unlinked.
- Mutating command: euid 0 is refused `policy.root_execution_denied` (exit 5).
- JSON `data`: `{"removed":{"id":"<id>"}}`.

### aur commands

`aur` commands do not accept `--root` or `--source`. `aur search`/`aur info`
accept `--config`/`--no-config`/`--profile`/`--offline`; `aur review/build/
install` accept config/profile flags, `--offline`, and stored `--commit`/
`--allow-network` where listed. `--yes`, `--dry-run`, and `--plan-digest` are
not accepted by any `aur` command. All `aur review/build/install` commands are
mutating for root-refusal purposes; euid 0 fails `policy.root_execution_denied`
before config/state/network/tool access. `aur search`/`aur info` are read-only
and use the disposable AUR metadata cache; `aur review`, `aur build`, and
`aur install` never read, write, or fall back to that cache, and cached
metadata never satisfies review/approval/build or install gates.

#### aur search

```text
pscku aur search <query>... [options]
```

- One to sixteen query terms; each 2–256 bytes using letters, digits,
  `@ . _ + -`, not starting with `-` or `.`; total operand bytes bounded at
  64 KiB. Invalid terms fail `usage.invalid_argument` (exit 2) before any
  network call.
- Queries AUR RPC v5 over HTTPS (`https://aur.archlinux.org`), calling the
  client for each supplied term position (preserving duplicates and order) when
  live fetch is required, while cache reads/writes/touches occur at most once
  per unique cache key and package names are intersected across terms (AND
  semantics). Valid normalized snapshots are cached under canonical per-term
  keys with a fixed 300-second online TTL; online fresh hits reuse the
  cache without network access, and an online hit refreshes `last_used_at` at
  most once per 60 seconds after overall command success. Expired entries or
  clock rollback trigger live refresh. Only successful non-empty results
  (1..500 items) are cached; empty results, `package.not_found`, API/HTTP/parse/
  schema/TLS/limit errors, and transport failures are never cached. A
  transport-only failure with an existing valid stale entry returns the cached
  snapshot as `offline:false, stale:true` with the old `fetched_at` and no
  rewrite/touch; non-transport failures never fall back. Results are capped at
  500; larger responses are rejected, not truncated.
- `--offline` makes zero network/client calls and zero cache/state/lock writes,
  replaying a valid cached entry read-only with `offline:true, stale:true`,
  `fetched_at` from the entry, `revision:null`, and age computed (TTL ignored;
  `null` on clock rollback). Missing or corrupt entries fail
  `offline.metadata_unavailable` (exit 3, details `operation:"aur.search"`,
  `offline:true`, no query terms); unsafe cache layout fails
  `environment.permission` (exit 3).
- Read-only advisory metadata; cached metadata is never review, approval, build
  eligibility, or an installation source. It never executes PKGBUILDs/makepkg
  or elevates. Under euid 0, online lookup/fetch runs in no-cache-write mode
  after root read-only cache-path admission: no cache/state/lock directories or
  files are created and no commit/touch occurs.
- JSON `data`: `{"items":[{"name","version","arch":"unknown","description","source":{"kind":"aur","id":"aur"}}],"freshness":[...]}`.
  On success `freshness` contains exactly one AUR entry with source
  `{"kind":"aur","id":"aur"}`; online fresh reuse is `offline:false,
  stale:false`, live fetch success `offline:false, stale:false`, online
  transport fallback `offline:false, stale:true`, and offline replay
  `offline:true, stale:true`. Multi-term freshness reports the oldest used
  `fetched_at`, `stale:true` if offline/fell back/rolled back, and
  `age_seconds:null` on rollback.

#### aur info

```text
pscku aur info <pkgbase>... [options]
```

- One to 256 AUR package names/bases; targets are validated, exact duplicates
  dropped, and unique targets sorted bytewise into canonical deterministic
  batches (at most 100 names and <=4000 encoded query bytes including the fixed
  13-byte `/rpc/v5/info?` prefix; a single valid name always makes progress).
  Each canonical batch has one cache key/snapshot; operand order and duplicates
  do not change batch keys. All batches are fetched and resolved across batch
  snapshots before any commit or touch, and info snapshots are committed only
  after every requested target resolves.
- Every target must resolve; if any is missing the whole command fails
  `package.not_found` (exit 4) with `data: null` and no partial items. A name
  mapping to multiple package bases fails `choice.required` (exit 5) with
  ordered candidates; rerun with an exact pkgbase. A valid cached info snapshot
  resolves with the same `package.not_found`/`choice.required` mappings and
  commits/reads no partial results. Empty rows, missing/ambiguous resolutions,
  and errors are never cached.
- Online behavior uses the same fixed 300-second TTL, 60-second deferred
  `last_used_at` touch, live refresh on miss/expiry/clock rollback,
  transport-only stale fallback (`offline:false, stale:true`, old
  `fetched_at`, no rewrite), and no fallback on non-transport failures as
  `aur search`. Under euid 0, online info runs in no-cache-write mode.
- `--offline` replays valid cached batch snapshots read-only (`offline:true,
  stale:true`, TTL ignored) with zero network/client calls and zero writes;
  missing/corrupt required entries fail `offline.metadata_unavailable` (exit 3,
  details `operation:"aur.info"`, `offline:true`, no target list). Unsafe cache
  layout fails `environment.permission` (exit 3).
- JSON `data`: `{"items":[{"name","version","arch":"unknown","description","source":{"kind":"aur","id":"aur"},"installed":false,"installed_version":null}],"freshness":[...]}`.
  One aggregated AUR freshness entry reports the oldest used `fetched_at`,
  `stale:true` if offline/any fallback/any rollback, and age of the oldest
  timestamp or `null` if any snapshot rolled back.

#### aur review

```text
pscku aur review <pkgbase> [--commit <full-sha>] [options]
```

`aur review` is implemented in v0.4. It performs a controlled exact-commit Git
retrieval into a fresh private temporary workspace (no persistent Git cache),
renders the complete reviewed file set, prior-approval diff, deterministic risk
highlights, and parsed `.SRCINFO`, and records a durable approval only after the
operator types the exact word `approve`.

Ordering and gates:

1. Operand/option syntax: exactly one valid AUR pkgbase and optional `--commit`
   (exact 40- or 64-lowercase-hex full commit SHA; otherwise
   `usage.invalid_argument`, exit 2). Euid-0 refusal happens before config.
2. Offline check (CLI `--offline` or effective config offline) fails
   `source.unavailable` (exit 3) with details `operation:"aur.review"`,
   `pkgbase`, `offline:true`, before metadata/git/TTY/state side effects.
3. Interactive TTY gate: stdin and stderr must both be terminals, no
   `--no-input`, and prompting available; otherwise fails `review.required`
   (exit 5) with details `operation:"aur.review"`, `pkgbase`,
   `reason:"interactive_review_required"` and no prompt/state changes.
4. AUR RPC resolves the pkgbase (missing `package.not_found` exit 4; ambiguous
   `choice.required` exit 5; upstream errors as mapped), then fixed
   `/usr/bin/git` fetches the exact `--commit` or resolves remote `HEAD` and
   fetches that exact commit. Branch tips are never substituted for an explicit
   commit; missing commits/files fail `review.not_found` (exit 4);
   unsafe/oversized trees or blobs, including `ls-tree`/`cat-file` output-limit
   overflows, fail `verification.failed` (exit 5) with diagnostic
   `planner.review.unsafe_tree`. Git runs without a shell, with isolated
   hooks/config/protocol/credential settings and a fresh workspace that is
   removed on exit.
5. The validated commit tree is read (regular blobs only, modes `100644`/
   `100755`, safe relative paths, no symlinks/submodules; limits: 10,000 tree
   entries, 4,096-byte paths/256 components, 64 MiB per blob, 256 MiB total).
   `.SRCINFO` is required, bounded to 8 MiB, parsed by the pure parser, and its
   pkgbase must match the requested pkgbase; otherwise `verification.failed`
   with diagnostic `planner.review.invalid_metadata`.
6. Prior approval scan: bounded scan of durable approval records (10,000
   entries/64 MiB) for the same pkgbase chooses the newest `created_at`
   (commit-byte tiebreak). Corrupt/unsafe records are skipped with warnings
   `review.approval_corrupt`; scan limits warn `review.scan_limit`. If a prior
   commit is found, pscku attempts to fetch it; if unavailable or its recorded
   file list no longer matches its tree, it emits warning
   `review.prior_unavailable` and shows a complete file diff. A same-commit
   identical prior shows an empty diff.
7. Presentation renders files, prior files (when available), warnings, risk
   highlights, SRCINFO summary, and per-path unified diff. Review reads each
   current file up to 1 MiB for risk/diff analysis. Diff bounds: 3 context
   lines, 16 MiB total input, 4 MiB / 100,000 lines output, 1 MiB per file
   content; binary/non-UTF-8 content and deletions/mode changes render explicit
   hashed notices rather than silent truncation; exceeding a limit fails closed
   (`runtime.error`, exit 1) without recording approval. Rendered review text is
   bounded to 8 MiB and control-escaped. In JSON mode presentation goes to
   stderr and stdout remains envelope-only; in human mode presentation goes to
   stdout before the final success line.
8. Approval prompt is written to stderr after the presentation:
   `Approve AUR review for <pkgbase> at <commit> (type "approve" to confirm): `.
   Only the exact lowercase value `approve` confirms; any other input, blank,
   or EOF cancels with `cancelled` (exit 5) and writes no approval record.
9. After approval, the exact commit is materialized into a fresh private temp
   workspace (0600/0700 regular files, no links, re-hashed and verified against
   the reviewed tree), and an atomic durable approval record is saved. Existing
   identical records are returned unchanged; existing corrupt/unsafe or
   differing records fail `verification.failed` and are never overwritten. The
   temp workspace is removed afterwards.

Risks shown are advisory, deterministic highlights (not a security guarantee):
`.install` files, `.hook`/`hooks/` entries, patches, executable files/shebangs,
`SKIP` checksums, weak checksums (`md5`/`sha1`/`sha224`), checksum count
mismatches, VCS and local/filesystem sources, `validpgpkeys`, install/changelog
fields, and unknown SRCINFO keys; URLs are redacted (no userinfo/query/fragment)
and messages bounded.

Approval record path and schema:

- Path: `<state>/pscku/v1/approvals/<approval-key>.json`, where
  `<approval-key>` is lowercase SHA-256 hex of `pkgbase + "\x00" + commit`.
  Directory is private `0700`; record is a single-link regular `0600` file, no
  symlinks; persistent sidecar lock is `<approval-key>.json.lock` (`0600`).
- Schema `pscku.aur.approval.v1` (strict JSON, no unknown fields/null/duplicates;
  max 16 MiB, up to 100,000 files):

```json
{
  "schema": "pscku.aur.approval.v1",
  "pkgbase": "example",
  "commit": "0123456789abcdef0123456789abcdef01234567",
  "files": [
    {
      "path": "PKGBUILD",
      "mode": "100644",
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  ],
  "created_at": "2026-12-21T00:00:00Z"
}
```

`files` is non-empty, sorted in ascending byte order by `path`, with unique
safe relative paths, modes `100644`/`100755`, and lowercase SHA-256 digests.
Any file addition/deletion/rename/content/mode change or commit change
invalidates the approval and requires a fresh `aur review`.

Success output:

- JSON data: `{"approval":{"schema":"pscku.aur.approval.v1","pkgbase":"...","commit":"...","files":[{"path","mode","sha256"}],"created_at":"..."}}`.
- When the approval save actually creates and durably persists a new record
  (`Created == true`), one audit-only `approval.changed` structured record is
  emitted to `pscku-audit.log` (`action:"approve"`,
  `approval_kind:"aur_review"`, `approval_id:<64-hex key>`,
  `package_base:<pkgbase>`, `commit:<commit>`). An idempotent save returning an
  identical existing record emits no new event; `aur review` never emits
  `command.*` events, and offline/TTY/validation/declined/save failures emit
  nothing. Logging failure never undoes or fails the approval.
- Warnings from prior scan/prior unavailable are included in the envelope
  warnings array and the rendered review.
- Human output ends with:
  `Recorded AUR review approval for <pkgbase> at <commit> (<approval-key>)`.

Failure mapping highlights: non-TTY/`--no-input` `review.required` (5);
cancelled/non-`approve` input `cancelled` (5); corrupt/mismatched approval on
save `verification.failed` (5); missing commit/file `review.not_found` (4);
offline `source.unavailable` (3); missing git runner
`environment.missing_tool` (3); invalid `.SRCINFO` `verification.failed` (5)
with `planner.review.invalid_metadata`; render/diff/limit failures
`runtime.error` (1).

Example:

```sh
pscku aur review example
pscku --json aur review example --commit 0123456789abcdef0123456789abcdef01234567
```

#### aur build

```text
pscku aur build <pkgbase> [--commit <full-sha>] [--allow-network] [options]
```

`aur build` is implemented in v0.4. It builds only an approved exact AUR commit
in the fixed unprivileged bwrap sandbox, validates output artifacts, reports
their metadata, cleans temporary directories, and never installs anything.

Ordering and gates:

1. Operand/option syntax: one valid AUR pkgbase and optional exact full
   `--commit`; `--allow-network` is accepted only here. Root execution is
   refused before config.
2. Configuration refusal gate (`aur.build.*`), before offline/tools/network:
   - `backend` schema enum `bwrap|nspawn|podman` (default `bwrap`); invalid
     enum/type/unknown key fails `config.enum`/`config.type`/
     `config.unknown_key` (exit 3);
   - `backend` `nspawn`/`podman` is recognized but unsupported and fails
     `sandbox.unavailable` (exit 3);
   - `network: true` in config is refused `policy.refused` (exit 5); network
     requires per-invocation `--allow-network`; config cannot enable it;
   - `install_after_build: true` fails
     `policy.install_after_build_unsupported` (exit 5).
3. Offline check (CLI or config) fails `source.unavailable` (exit 3) with
   details `operation:"aur.build"`, `pkgbase`, `offline:true`; the config
   refusal gate above precedes offline. There is no persistent Git cache.
4. Runtime dependencies are checked: missing git runner fails
   `environment.missing_tool` (exit 3); missing build host probes or sandbox
   runner fail `sandbox.unavailable` (exit 3) before metadata/git access.
5. AUR RPC resolves the pkgbase (same missing/ambiguous/upstream errors as
   review), then fixed git fetches the exact `--commit` or resolved HEAD into a
   fresh temporary workspace (`source.unavailable`/`upstream.failed`/
   `review.not_found`/`verification.failed` as applicable).
6. The validated commit tree is read and the approval gate runs **before** any
   build workspace/materialization/rootfs preflight/prompt/runner activity:
   load `<approvals>/<approval-key>.json` for exact pkgbase+commit; missing
   record fails `review.required` (exit 5) with diagnostic
   `planner.review.required`; malformed/mismatched/corrupt record or file-set
   mismatch fails `verification.failed` (exit 5) with diagnostic
   `planner.review.invalid_approval` (never mapped to `review.required`). A
   valid approval authorizes only that exact pkgbase, commit, and reviewed
   file list.
7. `.SRCINFO` (8 MiB bound, pkgbase match) is parsed and build/check
   dependencies are extracted for the host architecture mapping (`x86_64` for
   `amd64`, `aarch64` for `arm64`; other host architectures fail
   `sandbox.unavailable`). Invalid metadata fails `verification.failed` with
   `planner.review.invalid_metadata`.
8. Fresh private temp workspace (`work`) and output (`out`) directories are
   created (0700) under a private temp parent; the exact commit is materialized
   and re-compared to the approval record (materialization mismatch fails
   `verification.failed`). Both directories and all output are removed when the
   command exits.
9. Sandbox preflight (`buildsandbox.Preflight`) checks:
   - fixed `/usr/bin/bwrap` resolves exactly to that path;
   - `/usr/lib/pscku/buildroot` exists, is a real directory (not symlink), and
     is not group/world-writable; `/usr/bin/makepkg` inside it is a regular
     executable non-symlink; `/etc/makepkg.conf` is a regular file non-symlink;
   - `/var/lib/pacman/local` package metadata is readable/safe and all required
     build/check dependencies match by exact name or `provides` (versioned
     constraints honored; unversioned provides do not satisfy versioned
     requirements). Any missing/mismatched dependency fails `build.failed`
     (exit 1) with one `planner.build.dependency_unmet` diagnostic per unmet
     requirement (details include `dependency`, `dependency_kind` build/check,
     `pkgbase`, `declaring_package`) plus top-level fields for the first unmet
     dependency; pscku never auto-installs dependencies;
   - probed capabilities: user namespaces, seccomp, no-new-privs,
     die-with-parent, overlayfs, and cgroup v2 metadata presence; missing
     capabilities fail `sandbox.unavailable` (exit 3) with missing capability
     details. cgroup v2 presence is required by preflight, but v0.4/v0.5 do not
     enforce cgroup CPU/memory/PID limits.
10. Network consent: without `--allow-network`, the sandbox always receives
    `--unshare-net`. With `--allow-network`, stdin and stderr must be
    interactive TTYs, `--no-input`/unattended is refused, and pscku prompts on
    stderr default **No** (`Allow network access for sandboxed AUR build of
    <pkgbase> at <commit> (default No) [y/N] `). Only `y`/`yes` proceeds; no
    TTY/`--no-input` fails `consent.required` (exit 5) with diagnostic
    `build.network_approval_required`; decline/EOF/other fails `cancelled`
    (exit 5). Approval persists a `pscku.consent.v1` record
    `consents/aur-build-network-<random>.json` (0600) with kind
    `AUR_BUILD_NETWORK`, actor `uid:<euid>`, `tty_attested:true`, and subject
    `pkgbase`, `commit`, `operation:"aur.build"`, `approval_key`,
    `files_digest` before execution; persistence failure returns `io.error`
    (exit 1) and blocks the build.
11. Invocation runs fixed `/usr/bin/bwrap` with validated fixed args:
    new user/PID/IPC/UTS/cgroup namespaces; `--unshare-net` unless network was
    approved; hostname `pscku-build`; `--die-with-parent`; `--new-session`;
    `--cap-drop ALL`; `--seccomp 3` with a compiled cBPF filter supplied by the
    runner on fd 3; read-only rootfs via `--overlay-src
    /usr/lib/pscku/buildroot --tmp-overlay /`; private `--proc /proc`, `--dev
    /dev`, and 0700 tmpfs mounts `/tmp` (512 MiB), `/home/builder` (64 MiB),
    `/run` (16 MiB); workspace bound at `/work`, output at `/out`; cleared
    environment replaced by fixed allowlist (`HOME=/home/builder`,
    `TMPDIR=/tmp`, `PATH=/usr/bin`, `LC_ALL=C`, `LANG=C`, `PWD=/work`,
    `PKGDEST=/out`, `SRCPKGDEST=/out`, `LOGDEST=/out`, `SRCDEST=/work/src`,
    `BUILDDIR=/work/build`, `MAKEPKG_CONF=/etc/makepkg.conf`); working
    directory `/work`; `/usr/bin/makepkg --cleanbuild --log` (no `--install`,
    `--syncdeps`, `--noconfirm`, or integrity/arch/dependency bypass flags).
    The runner uses working directory `/`, stdin/stdout/stderr `/dev/null`
    (child output/logs are **not streamed** and never retained), a new process
    group, a 30-minute
    default wall-clock timeout (earlier caller deadlines honored), and SIGKILLs
    the process group on timeout/cancellation. Timeout maps `build.failed`
    (exit 1, diagnostic `build.timeout`, `reason:"timeout"`); caller
    cancellation maps `cancelled` (exit 5); non-zero child exit maps
    `build.failed` (exit 1, diagnostic `build.failed`, `exit_code` detail).
12. Output artifact validation (`CollectArtifacts`) opens the output directory
    without following symlinks, rejects unexpected entries/symlinks/non-regular
    files/hard-linked or changing files, ignores regular `.log` files only up
    to 64 MiB, requires package artifacts with the shared standard makepkg
    extension allowlist — `.pkg.tar` optionally compressed with `.gz`, `.bz2`,
    `.xz`, `.zst`, `.lzo`, `.lrz`, `.lz4`, `.lz`, or `.Z` — matching an
    expected package name prefix from `.SRCINFO` (defaulting to pkgbase),
    rejects zero/oversized files, enforces at most 128
    artifacts, 4 GiB per file, 16 GiB total, scans at most 512 entries, requires
    at least one artifact, and returns sorted `{"filename","sha256","size"}`
    metadata. Failure maps `build.failed` (exit 1) with diagnostic
    `build.output_invalid`.
13. Immediately before `BuildRunner.RunInvocation` (after approval/preflight/
    consent gates and `PrepareInvocation` succeed), an eligible build emits
    operational `build.start` (`sandbox:"bwrap"`, `package_base`, `commit`);
    after the invocation and any artifact collection complete it emits exactly
    one `build.finish` (`result`, `error_code` on failure/cancel, `duration_ms`,
    optional `exit_code`, `artifact_count` on success, `log_retained:false`,
    `sandbox`, `package_base`, `commit`). No `command.*`/`transaction.*` events
    are emitted, and failures before `PrepareInvocation` (missing/invalid
    approval, preflight, consent refusal) emit nothing. Logging is non-fatal.
14. Success data:

```json
{
  "pkgbase": "example",
  "commit": "0123456789abcdef0123456789abcdef01234567",
  "approval": "<64 lowercase hex approval key>",
  "artifacts": [
    {"filename": "example-1.0-1-x86_64.pkg.tar.zst", "sha256": "<64 lowercase hex>", "size": 12345}
  ]
}
```

Human output prints `Built <pkgbase> at <commit>`, `Approval: <approval-key>`,
and one `Artifact: <filename> (<size> bytes, sha256 <digest>)` line per
artifact. Temporary workspace/output directories are always cleaned up, so
artifacts are reported as metadata only and are not retained or installed.
Builds validate `.SRCINFO` dependencies and output filenames but do not
perform archive-content/signature verification or package installation.

Failure mapping highlights: config refusals as above; offline
`source.unavailable` (3); missing git `environment.missing_tool` (3); sandbox
host/rootfs/capability/architecture/seccomp unsupported `sandbox.unavailable`
(3); approval missing `review.required` (5); approval corrupt/mismatched or
materialization mismatch `verification.failed` (5); dependency unmet
`build.failed` (1); consent/refusal `consent.required` (5) or `policy.*` (5);
cancel/timeout/artifact failure `cancelled`/`build.failed` as described above.

#### aur install

```text
pscku aur install <pkgbase> [options]
```

- Registered and validates its single pkgbase operand (`usage.missing_argument`
  exit 2, `usage.invalid_argument` exit 2, `usage.invalid_target` exit 2) and
  root gate (euid 0 `policy.root_execution_denied`, exit 5).
- Always fails closed before any fetch, build, approval, or elevation with
  `policy.verified_staging_unavailable` (exit 5), message `verified root-side
  staging for AUR/external artifacts is unavailable in v1`, and details
  `{"pkgbase":"<pkgbase>","hint":"build does not authorize installation; no
  local package path is passed to root"}`. It does not download, build, or
  install anything, never passes a local package path to root, and emits no
  structured log records.
- `--yes`, `--dry-run`, `--commit`, and `--allow-network` are not accepted.

Example refusal:

```json
{"schema":"pscku.output.v1","ok":false,"command":"aur.install","data":null,"error":{"code":"policy.verified_staging_unavailable","message":"verified root-side staging for AUR/external artifacts is unavailable in v1","details":{"pkgbase":"demo","hint":"build does not authorize installation; no local package path is passed to root"}},"warnings":[]}
```

### doctor

```text
pscku doctor [options]
```

- No operands. Local, read-only, offline diagnostics: no network, no writes,
  no cache/state/lock creation, no elevation, no package mutation.
- Unlike help/version, `doctor` loads configuration, so an invalid configuration
  fails with the corresponding `config.*` error (exit 3) before checks run.
- Checks cover: host platform/Arch indicators (`host.platform`), `pacman` and
  `pacman-conf` versions (`pacman.version`, `pacmanconf.version`), effective
  config (`config.load`), resolved pacman/pscku paths including state/cache/
  registry paths (`paths.effective`), pacman `db.lck` presence (`pacman.lock`,
  warning only; never removed), registry validity and counts
  (`registry.load`), state and unresolved operations (`state.load`,
  `state.unresolved`), state and cache directory safety/private permissions
  (`state.permissions`, `cache.permissions`), helper path safety/ownership/mode
  (`helper.capability`), elevation executable presence
  (`elevation.capability`, presence only, policy not verified), and offline
  capability labeling (`offline.capability`). Doctor does not inspect or verify
  the bwrap build rootfs or source state file contents.
- A missing helper is a warning; unsafe helper path, unresolved operations, or
  other `error` checks make the report unhealthy, returning `doctor.findings`
  (exit 1) with `error.details.checks`. Warnings alone still exit 0.
- JSON `data`: `{"healthy":bool,"checks":[{"id","status":"ok|warn|error","message","details"}]}`.

```sh
pscku doctor
pscku --json doctor
```

### repair

```text
pscku repair [--checkpoint] [--quarantine] [--release-pins] \
  [--cache-maintenance] [--acknowledge-operation <operation-id> --resolution <...>]
```

- No operands. Requires at least one action flag; missing action is
  `usage.missing_argument` (exit 2). `--resolution` requires
  `--acknowledge-operation`; `--acknowledge-operation` requires `--resolution`
  with one of `no-change-verified`, `partial-accepted`, or
  `administrator-will-repair`.
- Operates only on pscku-owned state under `<state>/pscku/v1` (and, with
  `--cache-maintenance`, pscku-owned cache under `<cache>/pscku/v1`). State and
  cache roots must be distinct and not nested for cache maintenance. It never
  invokes pacman, elevates, or touches pacman databases, caches, `db.lck`,
  keyrings, package files, approvals, consents, or external source state.
- Actions:
  - `--checkpoint`: rebuild missing/stale operation checkpoint from the
    immutable event log under state lock; preserve events.
  - `--quarantine`: move corrupt pscku-owned state/journal files into pscku
    quarantine with a reason record (`pscku.quarantine.reason.v1`); never
    silently reset approval/source/keyring state.
  - `--release-pins`: release stale pscku pins/leases not referenced.
  - `--cache-maintenance`: takes the exclusive cache maintenance lock
    (`<cache>/pscku/v1/.lock`) and briefly snapshots durable state references
    under the state lock (`<state>/pscku/v1/locks/state.lock`). References
    include unresolved-operation/active-pin/lease workspace and digest
    protections plus accepted manifest/signature blobs recorded by valid
    `pscku.source.state.v1` files under
    `<state>/pscku/v1/sources/<id>.json`. Source state protection validates the
    sources directory (`0700`, owner, no symlink), each `<id>.json` file
    (`0600`, single-link regular, owner, bounded), strict state schema, and
    filename/source-id binding; corrupt, unsupported, or insecure source state
    fails closed (`state.corrupt` exit 1 or `environment.permission` exit 3)
    with no cache changes. It also validates the optional legacy/known
    `<state>/pscku/v1/sources/locks/` directory as a private `0700` owner-only
    non-symlink directory containing only regular, single-link, `0600`
    owner-owned entries named `source-<valid-id>.lock`; unexpected or insecure
    entries fail closed in the same way with no cache changes. Active per-source
    locks live at `<state>/pscku/v1/locks/source-<id>.lock` and are not
    bulk-maintained. Repair keeps its create-capable state-lock behavior and
    validates both legacy top-level entries and new
    `entries/aur-rpc/<64hex-key>.json` records. New aur-rpc entries enforce
    strict metadata/bounds: regular single-link euid-owned exact `0600` with no
    special bits and 16 KiB record/8 MiB combined bounds via the shared
    validator; legacy top-level entries preserve v0.2 tolerance (`0600` blobs,
    RFC3339Nano/offset timestamps, legacy key tokens) and unknown fields/
    duplicate keys/trailing data still quarantine the entry. Repair lock
    acquisition fails closed on non-exact, hardlinked, or special-bit existing
    locks and only chmods newly created lock fds. Under the cache lock it:
    - removes owned temp leftovers under `tmp/` and unreferenced owned
      workspaces under `workspaces/`;
    - verifies canonical blobs under `blobs/sha256/<2-hex>/<62-hex>`,
      quarantines corrupt/malformed items with reason records, and keeps valid
      blobs referenced by valid legacy/AUR entries, unresolved operations,
      active pins/leases, or source state records
      (`manifest_blob`/`signature_blob`); blobs referenced by valid new AUR
      entries are protected from orphan removal even without external source
      state or pins;
    - removes unreferenced valid orphan blobs (the CLI leaves orphan grace at
      zero, so unreferenced blobs are removed immediately under the exclusive
      lock);
    - quarantines corrupt/dangling cache `entries/` metadata, including corrupt
      new `entries/aur-rpc` records and new entries with missing/size-mismatched
      referenced blobs, using the existing quarantine layout/reason schema
      (`referenced_blob_corrupt`, `missing_blob`, `size_mismatch`); repair does
      not parse snapshot schema/bounds (that classification belongs to
      `cache verify`/`cache prune`) and preserves valid AUR entries;
    - recomputes bounded cache usage from real regular files and writes derived
      `usage.json` (`pscku.cache.usage.v1`, unchanged schema).
    `git/`, `locks/`, and unknown cache entries are not bulk-maintained; only
    known pscku-owned cache paths are touched, symlinks are never followed, and
    outside roots are not traversed. Repair never evicts AUR entries to the
    256 MiB class cap and never deletes state or external-source-protected
    blobs; `cache prune` is the explicit deletion/LRU lifecycle command.
  - `--acknowledge-operation <id> --resolution <value>`: record operator
    acknowledgment for an existing unresolved operation; missing operation is
    `state.operation_not_found` (exit 4).
- Confirmation is always required via interactive TTY prompt (default no; only
  `y`/`yes` proceeds). Non-TTY/`--no-input` fails `consent.required` (exit 5);
  declining fails `cancelled` (exit 5). `--yes` is not a repair option.
- After interactive confirmation accepts and before execution begins, real
  `repair` emits operational `command.start` (`operation:"repair"`,
  `target_count` = number of requested action categories among checkpoint,
  quarantine, release-pins, cache-maintenance, acknowledge-operation, 1..5) and
  emits exactly one `command.finish` after state/cache actions and cleanup/lock
  releases finalize (success, mapped failure, or cancellation; execution-phase
  lock/IO/cancel errors after start are logged). Check-only, pre-confirmation
  errors, and declined/cancelled confirmations emit nothing and create no logs
  directory. Logging is non-fatal and never changes repair results.
- Mutating command: euid 0 is refused `policy.root_execution_denied` (exit 5).
- JSON `data`: `{"repaired":[{"action","target","result"}],"acknowledged_operations":[...]}`;
  human output prints a table or `No pscku-owned changes were needed.`

Examples:

```sh
pscku repair --checkpoint
pscku repair --cache-maintenance
pscku repair --acknowledge-operation op-123 --resolution no-change-verified
```

### cache commands

```text
pscku cache status [options]
pscku cache verify [options]
pscku cache prune [--dry-run] [options]
```

Canonical command paths are `cache.status`, `cache.verify`, and `cache.prune`
with no aliases or abbreviations. A missing subcommand (`pscku cache` without
help/version) is `usage.missing_argument` (exit 2) with details
`command:"cache"`; an unknown subcommand is `usage.unknown_command` (exit 2);
any operand on any cache subcommand is `usage.invalid_argument` (exit 2), even
after `--`; unknown options are `usage.unknown_flag` (exit 2); known rejected
options are `usage.unsupported_flag` (exit 2); repeated/conflicting options are
`usage.conflict` (exit 2). Once a valid command path is identified, `-h`/
`--help` prints help and exits 0 without loading config, accessing the cache, or
validating other flags/operands (for example `cache prune --help --bogus` is
help, exit 0). By contrast, `--version`, the `version` command, and the `help`
command still fail on unknown options or earlier syntax errors (`--version
--bogus`, `version --bogus`, and `help cache.verify --bogus` keep
`usage.unknown_flag`, exit 2). Dotted paths such as
`cache.status`/`cache.verify`/`cache.prune` are valid `help` topics only
(`pscku help cache.verify` works), not top-level command tokens (`pscku
cache.verify` is `usage.unknown_command`, exit 2); an unknown cache
subcommand/help topic is `usage.unknown_command` (exit 2).

Accepted options on all cache subcommands are common presentation/help/version
flags: `-h`/`--help`, `--version`, `--json`, `--color <auto|always|never>`,
`--no-color`, `--quiet`, `--verbose`, and `--no-input`. `--dry-run` is accepted
only by `cache prune` (on `status`/`verify` it is `usage.unsupported_flag`,
exit 2). All cache subcommands reject `--offline`, `--config`, `--no-config`,
`--profile`, `--root`, `--source`, `--yes`, `--plan-digest`, and other
operation flags such as `--commit`, `--allow-network`, `--kind`, `--fingerprint`,
`--allowed-origin`, `--key-file`, `--checkpoint`, `--quarantine`,
`--release-pins`, `--cache-maintenance`, `--acknowledge-operation`, and
`--resolution` with `usage.unsupported_flag` (exit 2). `--kind pacman-repo` on
a cache subcommand is also `usage.unsupported_flag` (exit 2), not a policy
error. Boolean options reject `=value` (`usage.invalid_argument`).

Cache command properties:

- **No config or offline environment:** `cache status`, `cache verify`, and
  `cache prune` never load configuration, profiles, or the source registry and
  never consult `PSCKU_CONFIG`, `PSCKU_PROFILE`, or `PSCKU_OFFLINE`. Missing,
  malformed, or invalid values for those variables/files are irrelevant and
  cause no reads or errors. Config/profile/offline flags are rejected before
  any config access. All cache commands never modify state.
- **Read-only cache access and state references:** `cache status` and
  `cache verify` never read config/registry/state, never create or modify the
  cache root, directories, files, locks, temp files, or quarantine, and never
  touch approvals, consents, keyrings, source state, workspaces contents,
  `git/` contents, `usage.json`, or pacman files. They open an existing cache
  `.lock` shared read-only if present and never create one; if absent they
  proceed read-only. `cache prune` (real and `--dry-run`) performs a bounded
  read-only durable-state reference snapshot and may open an existing
  `<state>/pscku/v1/locks/state.lock` shared read-only (never creates it),
  releasing the state lock before cache scanning; it never writes, modifies,
  or deletes state, approvals, consents, keyrings, or source state.
  `cache status` never hashes blobs or parses snapshot schema; `cache verify`
  fully rehashes canonical blobs and validates entries/snapshots without
  quarantine or writes.
- **No network/elevation:** cache commands make no network/client calls,
  perform no elevation, and never invoke pacman, pacman-conf, gpg, git, sudo, or
  any helper.
- **euid-0 gates:** `cache prune` (including `--dry-run`, with or without
  operands) fails `policy.root_execution_denied` (exit 5) before any
  config/path/cache/state read, preview scan, lock, prompt, or stdin read.
  `cache status` and `cache verify` under euid 0 require existing root read-only
  admission of the cache paths they access (cache base/root/`v1`, `blobs`,
  `entries`, `entries/aur-rpc`, `tmp`, `quarantine`, `locks`, `.lock`,
  `workspaces`, `git`, and existing lock paths under `locks/`; including `/`),
  otherwise `policy.root_execution_denied` (exit 5) before content reads.
- **Validation order:** pure usage/help/version/conflict/applicability checks
  (exit 2) → euid-0 gate (exit 5) → operand rejection (`usage.invalid_argument`,
  exit 2; euid-0 prune root denial precedes operands) → for real `cache prune`
  only, TTY/`--no-input` gate (`consent.required`, exit 5) → path resolution
  (`environment.state_unavailable`, exit 3 if bases cannot be resolved) and
  read-only preview/scan → prompt/execution/error mapping. Resolved failures
  use the canonical `command` path (`"cache.status"`, `"cache.verify"`,
  `"cache.prune"`); unresolved paths/unknown subcommands may use `null` (missing
  subcommand uses `"cache"`).

#### cache status

Success/absent JSON `data` (exit 0; absent cache is success with `exists:false`
and zero counts):

```json
{
  "exists": true,
  "truncated": false,
  "scanned_entries": 42,
  "scan_limit": 10000,
  "classes": {
    "aur_rpc": {
      "entries": 4,
      "entry_bytes": 1024,
      "valid_entries": 4,
      "invalid_entries": 0,
      "referenced_blobs": 4,
      "referenced_blob_bytes": 8192,
      "missing_blobs": 0,
      "total_bytes": 9216,
      "cap_bytes": 268435456,
      "max_entry_bytes": 8388608,
      "over_cap": false
    }
  },
  "areas": {
    "blobs": {"files": 8, "bytes": 16384},
    "entries": {"files": 4, "bytes": 1024},
    "tmp": {"files": 0, "bytes": 0},
    "quarantine": {"files": 0, "bytes": 0},
    "locks": {"files": 1, "bytes": 0},
    "other": {"files": 0, "bytes": 0}
  },
  "total_files": 13,
  "total_bytes": 17408
}
```

- `classes` contains exactly `aur_rpc`; `areas` contains exactly the six named
  keys. Counts are metadata/lstat only: no blob hashing and no snapshot schema
  validation. `cache status` never returns `cache.corrupt` for findings; leaf
  invalid entries/blobs are counted and exit is `0`.
- `entries` counts all direct entries under `entries/aur-rpc/` (files,
  symlinks, directories, other; any name). `valid_entries` counts those passing
  strict entry metadata validation (exact layout/mode/owner/single-link/no
  special bits, canonical `<64hex>.json` key binding, schema, bounds,
  timestamps) regardless of blob presence; `entry_bytes` sums only valid entry
  JSON record bytes; `invalid_entries = entries - valid_entries`.
  `referenced_blobs` counts unique digests from valid entries whose canonical
  blob exists as a private `0400` single-link euid-owned regular file with no
  special bits (lstat only); `referenced_blob_bytes` sums those logical sizes;
  `missing_blobs` counts unique referenced digests absent or invalid.
  `total_bytes = entry_bytes + referenced_blob_bytes`; `cap_bytes = 268435456`,
  `max_entry_bytes = 8388608`; `over_cap = total_bytes > cap_bytes` (a lower
  bound when `truncated:true`).
- The bounded walk stops at 10,000 visited directory entries or depth 16,
  sets `truncated:true`, and preserves honest lower-bound counts;
  `scanned_entries` counts visited directory entries (not the root). Symlinks
  are never followed. `areas` counts regular files only, each unique
  `(device,inode)` once, in fixed traversal order: `blobs` (all regular files
  under `blobs/`), `entries` (all regular files under `entries/`, legacy and
  new), `tmp` (under `tmp/`), `quarantine` (under `quarantine/`), `locks` (root
  `.lock` plus regular files under `locks/`), and `other` (remaining regular
  files such as `usage.json`, `workspaces/`, `git/`, or unknown paths).
  `total_files`/`total_bytes` sum unique regular files across the six areas.
- Absent cache returns `exists:false`, `truncated:false`,
  `scanned_entries:0`, `scan_limit:10000`, all `aur_rpc` counts `0`,
  `cap_bytes:268435456`, `max_entry_bytes:8388608`, `over_cap:false`, all six
  areas `{"files":0,"bytes":0}`, `total_files:0`, `total_bytes:0`.
- Unsafe cache root/known directory/lock layout fails closed
  `environment.permission` (exit 3) with no reads beyond the unsafe check and no
  writes.

Human output:

- Absent cache: stdout `No pscku cache found.`, exit 0.
- Present cache: four deterministic stdout lines:

```text
Cache: present (truncated=<true|false>, scanned_entries=<n>, scan_limit=<n>)
Total: <total_files> files, <total_bytes> bytes
AUR RPC: entries=<n> valid_entries=<n> invalid_entries=<n> entry_bytes=<n> referenced_blobs=<n> referenced_blob_bytes=<n> missing_blobs=<n> total_bytes=<n> cap_bytes=<n> max_entry_bytes=<n> over_cap=<true|false>
Areas: blobs=<files> files/<bytes> bytes entries=<files> files/<bytes> bytes tmp=<files> files/<bytes> bytes quarantine=<files> files/<bytes> bytes locks=<files> files/<bytes> bytes other=<files> files/<bytes> bytes
```

#### cache verify

Clean/absent JSON `data` (exit 0):

```json
{
  "exists": true,
  "verified": true,
  "checked_entries": 4,
  "checked_blobs": 8,
  "checked_bytes": 16384,
  "scanned_entries": 32
}
```

- Absent cache returns `exists:false`, `verified:true`, all counts `0`.
- `checked_entries` counts entry candidates inspected (direct `.json` children
  of `entries/` legacy plus all direct children of `entries/aur-rpc/`,
  including invalid ones). `checked_blobs` counts canonical blobs actually
  hash-checked; `checked_bytes` sums only their logical blob bytes (16384 in
  the example above, not entry bytes). `scanned_entries` counts visited
  directory entries.
- Verify checks known directory/layout modes (`blobs`, `blobs/sha256`, shards,
  `entries`, `entries/aur-rpc`, `locks`, and `.lock`, and validates top-level
  metadata of `tmp/`, `quarantine/`, `workspaces/`, and `git/` — the known
  directory list includes those four), rehashes every canonical blob and
  compares SHA-256/size, validates legacy top-level entries (legacy shape only)
  and new `entries/aur-rpc` entries (exact key/path binding, strict metadata,
  bounds, referenced blob digest/size, snapshot
  schema/operation/bounds/ordering). It does NOT descend into `tmp/`,
  `quarantine/`, `workspaces/`, or `git/` contents and does not count their
  contents toward verify scan limits or findings; only their top-level
  directory metadata is validated. It does not read state and does not report
  unreferenced blobs as findings (external state-referenced blobs are not
  findings).
- Any finding or incomplete scan returns envelope `ok:false`, `data:null`,
  exit `1`, `error.code: "cache.corrupt"` with bounded details:

```json
{
  "incomplete_scan": false,
  "scanned_entries": 32,
  "scan_limit": 10000,
  "checked_entries": 4,
  "checked_blobs": 8,
  "checked_bytes": 16384,
  "findings": [
    {"code": "blob_digest_mismatch", "path": "blobs/sha256/ab/<62hex>", "message": "blob digest does not match path", "digest": "<64hex>"}
  ],
  "findings_truncated": false
}
```

  Each finding has exactly `code`, `path`, `message`, plus optional `digest` for
  canonical-blob findings. `path` is relative to `<cache>/pscku/v1`,
  slash-separated, bounded/sanitized (untrusted components percent-encoded), and
  never an absolute host path or file content. Findings are ordered by `path`
  then `code`, capped at 256 with `findings_truncated:true`, and messages never
  include cached descriptions, query terms, targets, or raw bytes. Closed
  finding codes: `entry_invalid_json`, `entry_schema`, `entry_key_mismatch`,
  `entry_bounds`, `entry_blob_missing`, `entry_blob_size_mismatch`,
  `blob_invalid_name`, `blob_unsafe`, `blob_digest_mismatch`,
  `snapshot_invalid_json`, `snapshot_schema`, `snapshot_bounds`,
  `unexpected_entry`, `unsafe_symlink`, `layout_unsafe`.
- Scan limits are 10,000 visited entries, depth 16, and 1 GiB
  (`1073741824`) logical read/hash bytes. Exceeding any limit returns
  `cache.corrupt` (exit 1) with `incomplete_scan:true` even when `findings` is
  empty. An unopenable/unsafe cache root itself maps `environment.permission`
  (exit 3), while unsafe layouts/symlinks inside produce findings and
  `cache.corrupt`. Verify never creates locks, temp files, quarantine, or
  directories and never writes.

Human output:

- Absent cache prints `No pscku cache found.` (exit 0).
- Clean verification prints exactly:

```text
Cache verification passed: entries=<checked_entries> blobs=<checked_blobs> bytes=<checked_bytes> scanned_entries=<scanned_entries>.
```

- Failures print nothing to stdout and use the standard stderr error format with
  message beginning `cache verification failed` plus hint; `--verbose` adds
  bounded details (including findings) on stderr, and `--json` emits only the
  failure envelope on stdout plus the concise stderr error.

#### cache prune

`cache prune --dry-run` is a read-only preview with no TTY requirement, no
prompt, no stdin read, and no writes to cache or state; it uses shared existing
cache `.lock` and shared existing state `locks/state.lock` only if present
(never creates them), takes a bounded read-only state-reference snapshot and
releases the state lock before cache scanning, skips the state snapshot
entirely when the cache root is absent, and reports the predicted summary with
`dry_run:true`.

Real `cache prune` (without `--dry-run`):

1. Requires interactive stdin and stderr TTYs, `--no-input` absent, and prompt
   environment available; otherwise fails `consent.required` (exit 5) with
   details `{"operation":"cache.prune","reason":"<bounded token>"}` (`stdin_not_tty`,
   `stderr_not_tty`, `no_input`, or `prompt_unavailable`) before any cache/state
   content scan, preview output, prompt, or stdin read. `--json` does not imply
   `--no-input` or consent; preview/prompt still use stderr and stdout receives
   one JSON envelope.
2. Performs a read-only preview under shared existing locks, releases them,
   prints the preview and prompts on stderr default **No**:
   `Prune pscku cache (temp_files=<n>, quarantine_entries=<n>, corrupt_entries=<n>, orphan_blobs=<n>, evicted_aur_entries=<n>)? [y/N]`.
   Only ASCII case-insensitive `y`/`yes` proceeds; `n`, empty line, EOF, closed
   input, overlong input (>4096 bytes), or any other answer fails `cancelled`
   (exit 5) with details `operation:"cache.prune"` and a bounded reason from
   `declined`, `empty_input`, `eof`, `invalid_input`, `overlong_input`,
   `context_cancelled`, or `plan_changed`, performing no changes. `--yes` is not
   accepted.
3. After confirmation, acquires the exclusive existing cache `.lock`
   (creating a missing `.lock` only inside an existing private cache root via
   existing-root acquisition; never creates the cache root), opens existing
   `locks/state.lock` shared read-only only if present (never creates it),
   computes read-only state references, releases the state lock before cache
   scanning/deletion, re-plans under the exclusive cache lock, and compares the
   replanned items with the confirmed preview. Any new or changed item aborts
   `cancelled` (exit 5) with details
   `{"operation":"cache.prune","reason":"plan_changed"}` before any deletion;
   confirmed items now absent are skipped. If the cache root is absent after
   consent/prompt, it returns success with `exists:false` and zero summary
   without creating anything. Busy lock acquisition maps
   `environment.lock_busy` (exit 3) with no changes.
4. Applies only closed allowlists; symlinks are unlinked themselves and never
   followed, deletions use dirfd-relative operations and fsync affected
   directories, and partial failures return `io.error` (exit 1) (retry is
   idempotent). Immediately before each unlink real prune revalidates the leaf
   identity/type/mode/owner/nlink/size (and content digest for non-blob planned
   files) plus the allowlist; drift or swap aborts `cancelled` with reason
   `plan_changed` (unsafe layout aborts `environment.permission`), while
   confirmed items that vanished are skipped and the actual summary reflects
   only real removals:
   - `tmp/`: direct entries named `pscku-tmp-<32 lowercase hex>` only; real
     private euid-owned `0700` directories may be recursed with `O_NOFOLLOW`;
     `db.lck` and unknown/nonmatching names (and directories containing them)
     are preserved.
   - `quarantine/`: direct entries matching production cache quarantine
     `q-<12hex>-<unixnano>-<8hex>` (`cache.Quarantine` emits 8 hex suffix
     chars), legacy cache quarantine `q-<12hex>-<unixnano>-<4hex>`, or repair
     quarantine `q-<16hex>` only; symlinks unlink themselves; private `0700`
     euid-owned directories may be recursed; unknown names preserved.
   - corrupt recognized entry metadata under legacy `entries/<name>.json` and
     new `entries/aur-rpc/<64hex>.json`: strict metadata/schema/key/path/bounds
     failure, missing/size-mismatched referenced blob, or (for new entries)
     invalid snapshot JSON/schema/operation/bounds; recognized symlink/non-
     regular leaf entries are unlinked/removed, empty real directories removed
     with `rmdir` (non-empty directories preserved); wrong-owner/mode/special/
     hardlink files are unsafe layout and preserved; unknown entry kinds and
     non-empty layouts are preserved. Prune does not rehash live blob contents
     referenced by valid entries (verify/repair handle those).
   - unreferenced canonical `0400` private single-link euid-owned regular blobs
     under `blobs/sha256/` not referenced by any remaining valid legacy/new
     entry and not protected by state references (accepted
     `pscku.source.state.v1` manifest/signature blobs, unresolved-operation
     artifacts, active pins/leases). Unsafe/noncanonical blobs are preserved
     and reported by verify.
   - if live AUR class bytes (valid `aur-rpc` entry records plus unique
     referenced snapshot blobs) exceed 256 MiB, evict valid `aur-rpc` entries in
     LRU order (`last_used_at`, then `fetched_at`, then key bytewise), deleting
     entry metadata first and then now-unreferenced non-state-protected
     snapshot blobs. Legacy/external entries and state-protected blobs are never
     evicted. If the cap remains unsatisfiable after eviction, fail
     `cache.limit` (exit 1).
   - `workspaces/`, `git/`, `locks/` contents, existing `.lock`, `usage.json`,
     unknown names/layouts, noncanonical/unsafe blobs, pacman files/caches/
     databases/`db.lck`/keyring/log, approvals, consents, source state, and
     durable state contents are never modified or removed (the only lock
     exception is real prune creating a missing cache `.lock` inside an
     existing private cache root).

Success JSON `data` (exit 0; predicted for `--dry-run`, actual for real
execution; absent cache has `exists:false` and all summary integers `0` with
`remaining_aur_over_cap:false`):

```json
{
  "dry_run": false,
  "exists": true,
  "summary": {
    "temp_files": 2,
    "temp_bytes": 123,
    "quarantine_entries": 1,
    "quarantine_bytes": 456,
    "corrupt_entries": 1,
    "corrupt_entry_bytes": 10,
    "orphan_blobs": 2,
    "orphan_blob_bytes": 200,
    "evicted_aur_entries": 3,
    "evicted_aur_entry_bytes": 60,
    "evicted_aur_blob_bytes": 1000,
    "protected_blobs": 2,
    "remaining_aur_entries": 4,
    "remaining_aur_bytes": 9216,
    "remaining_aur_over_cap": false
  }
}
```

- `dry_run` is `true` exactly for `--dry-run`. Summary has exactly those 15
  fields (integers except boolean `remaining_aur_over_cap`): `temp_*` and
  `quarantine_*` removed entries/bytes; `corrupt_entries`/`corrupt_entry_bytes`
  removed corrupt metadata; `orphan_blobs`/`orphan_blob_bytes` unreferenced
  blobs removed outside LRU eviction; `evicted_aur_entries`/
  `evicted_aur_entry_bytes` LRU entry metadata removed; `evicted_aur_blob_bytes`
  snapshot blob bytes removed as a consequence of LRU eviction;
  `protected_blobs` counts unique candidate digests skipped from blob deletion
  solely because state references protect them (entry-referenced blobs are not
  deletion candidates and not counted); `remaining_aur_*` is live class
  accounting after (or predicted after) actions.
- Failure errors: `cache.corrupt` (exit 1) with details
  `{"operation":"cache.prune","incomplete_scan":true,"scanned_entries":<int>,"scan_limit":10000,"read_limit":1073741824}`
  when a bounded cache scan/re-plan cannot complete safely (no deletion occurs),
  or when the bounded state-reference snapshot hits scan/read/depth bounds (the
  details include the observed scanned_entries from the state snapshot and
  state scan/read limits); corrupt state/source state `state.corrupt` (exit 1)
  with no cache changes; unsafe state/source-state path
  `environment.permission` (exit 3); lock timeout/cancel
  `environment.lock_busy` (exit 3); deletion/re-plan I/O failure `io.error`
  (exit 1). `policy.root_execution_denied` (exit 5), `consent.required`
  (exit 5), and `cancelled` (exit 5) apply as above.

Human output: real prune prints the preview on stderr (header
`pscku cache prune plan (exists=<true|false>):`, the 15 summary lines as
`name: <value>`, and the exact prompt); `--dry-run` never prints the preview or
prompt. Result summary on stdout (both dry-run and confirmed real prune,
including absent cache zeros) is:

```text
Cache prune (dry_run=<true|false>, exists=<true|false>)
temp_files: <n>
temp_bytes: <n>
quarantine_entries: <n>
quarantine_bytes: <n>
corrupt_entries: <n>
corrupt_entry_bytes: <n>
orphan_blobs: <n>
orphan_blob_bytes: <n>
evicted_aur_entries: <n>
evicted_aur_entry_bytes: <n>
evicted_aur_blob_bytes: <n>
protected_blobs: <n>
remaining_aur_entries: <n>
remaining_aur_bytes: <n>
remaining_aur_over_cap: <true|false>
```

In `--json` mode stdout is only the single JSON envelope; failures print
nothing to stdout in human mode and use the concise stderr error format.

## Structured operation logging and eligible mutations

v0.4 added default-on, best-effort local structured JSONL operation logging
through the existing `internal/logging` sinks. It writes only under the
resolved private logs directory (`<state>/pscku/logs`): operational records to
`pscku.log` and audit records to `pscku-audit.log`. Logging is enabled only
when the invocation is non-root (`euid != 0`), resolved state is available,
and `LogsDir` is non-empty; a root invocation (including root read-only
admission) never reads/writes user logs and never constructs a logger.

Logging is default-on for the eligible real mutations below. There is no
`pscku.config.v1` key, profile, environment variable, or CLI flag to enable,
disable, relocate, or retune it, and `--quiet`, `--verbose`, `--json`,
`--no-color`, `--offline`, and `--no-config` do not select, disable, or change
the persistent record format or location. Existing v0.3 commands, output,
exit statuses, config schema, cache/state formats, helper audit sink, and
prompts are unchanged except for the additive local logs-directory side effect
of eligible real mutations. `logs.*` commands are always ineligible and never
emit structured records. v0.5 makes no logging schema, `schema_version`,
`redaction_version`, event catalog, field, `MaxAttributes`, sink, rotation, or
logging-switch change: a successful real non-empty `remove --orphans` uses the
existing official-remove logging path and emits the same four events with no
package/keep/foreign/optional names.

### Eligibility, events, and boundaries

| Operation | Events and order | Sink | Actual-operation boundary |
| --- | --- | --- | --- |
| Official real `install` / `remove` (including real non-empty `remove --orphans`) / `upgrade` | `command.start`, `transaction.start`, `transaction.finish`, `command.finish` | operational | After all existing gates (parsing, config/plan, digest check, dry-run return, plan summary, interaction/confirmation unless `--yes`, second revalidation/digest equality, elevation request construction, non-nil elevation) and immediately before `Elevation.Run`. Start writes complete before the start timestamp is captured. Finish events are emitted exactly once after `Elevation.Run` returns and its outcome is mapped, even on failure/cancellation. For `remove --orphans`, eligibility begins only after confirmation, second-snapshot revalidation, and elevation request construction for a real non-empty plan; helper failures/cancellations after this boundary emit finish events once each with existing `result`/`error_code`/`exit_code` mapping. |
| Real `source add` | `command.start`, `command.finish` | operational | After operand/kind/source validation, registry open/existence checks, state/path checks, source lock, under-lock recheck, and successful keyring trust/import; immediately before `store.Add(src)` and spanning registry/keyring updates and lock release finalization. |
| Real `source remove` | `command.start`, `command.finish` | operational | After validation, existence check, state/keyring path checks, exact-ID confirmation, source lock, and consent-record save success; immediately before `store.Remove(id)` and spanning registry/state/keyring removal and lock release finalization. |
| Real `source enable` / `source disable` | `command.start`, `command.finish` | operational | After validation, store open, and optional source-lock acquisition; immediately before `store.Enable(id)`/`store.Disable(id)` and after lock release finalizes the outcome. |
| `aur review` | one audit-only `approval.changed` | audit | Emitted only when `SaveWithStatus` reports a newly created and durably persisted approval (`Created == true`), using the stored approval. No `command.*` events are ever emitted for `aur review`. |
| `aur build` | `build.start`, `build.finish` | operational | After approval validation/compare, `.SRCINFO`/dependency checks, workspace preparation, `Preflight`, optional network consent and consent-record persistence, and `PrepareInvocation` succeed; immediately before `BuildRunner.RunInvocation`, with finish after `RunInvocation` and any successful-invocation `CollectArtifacts` complete. No `command.*`/`transaction.*` events are emitted. |
| Real `repair` | `command.start`, `command.finish` | operational | Only after interactive confirmation accepts, immediately before the actual state/cache execution phase; finish once after all state/cache actions and cleanup/lock releases finalize. Check-only and pre-confirmation validation/preview/decline/cancellation emit nothing. Execution-phase lock/IO/cancellation errors after start are recorded as failure/cancelled. |

Related event-field mappings:

- Official transactions use `operation` `install`/`remove`/`upgrade`,
  `backend:"pacman"`, `target_count` equal to the count of final-plan nodes
  whose action is install/upgrade/remove (never target names), and
  `transaction.finish.exit_code` when a usable non-negative helper exit status
  is available (`runErr == nil` with status >=0, or an error with a non-zero
  non-negative status; negative/signal/zero-with-error/unavailable statuses are
  omitted). A helper exit 0 with no error is success; non-zero exit maps to
  failure with `error_code:"transaction.failed"`; mapped cancellation is
  `cancelled`/`error_code:"cancelled"`; other errors use their canonical
  mapped CLI code. For `remove --orphans`, `operation` remains `"remove"` and
  `target_count` equals the exact final helper operand count (never
  protected/other counts and never zero for a non-empty executed plan); no
  candidate, protected, keep, foreign, or optional names are logged.
- Source mutations use `operation` `source.add`/`source.remove`/
  `source.enable`/`source.disable` and `target_count:1`; source IDs, locations,
  fingerprints, key paths, and registry paths are never logged. A post-start
  cleanup or lock-release error finalizes `command.finish` as failure with the
  mapped canonical code while the start record remains.
- `build.start`/`build.finish` use `sandbox:"bwrap"`, validated `package_base`
  (AUR pkgbase), and exact 40- or 64-lowercase-hex `commit`. `build.finish`
  adds `result` (`success`/`failure`/`cancelled`), `error_code` on
  failure/cancel, `duration_ms`, optional child `exit_code` per the same
  non-negative/non-zero rules (captured even when execution errors), and
  `artifact_count` only on success (number of validated artifacts, >=1).
  `log_retained` is always boolean `false`; raw build output, artifact
  filenames/hashes, and script contents are never logged.
- `approval.changed` carries `action:"approve"`,
  `approval_kind:"aur_review"`, `approval_id` equal to the 64-lowercase-hex
  approval key, `package_base`, and `commit`. It is written only to the audit
  sink, never also to the operational sink. An idempotent `aur review` that
  returns an identical existing approval emits nothing; reject/revoke
  workflows do not exist.
- `repair` uses `operation:"repair"` and `target_count` equal to the number of
  explicitly requested action categories among checkpoint, quarantine,
  release-pins, cache-maintenance, and acknowledge-operation (`1..5`).
  Operation IDs, repaired targets/paths, and error text are never logged.

Records use `schema_version:"1"` and `redaction_version:"1"` with the existing
closed event catalog. v0.5 adds no event, field, or schema/redaction version
change and keeps `MaxAttributes` at 16. The v0.4 schema addition was the
additive allowlisting of the existing `error_code` field on `transaction.start`,
`transaction.finish`, `build.start`, and `build.finish` (immediately after
`result` in canonical field order; existing records remain valid and
`MaxAttributes` remains 16). `error_code` is omitted on all `*.start` records
and on `result:"success"`; on failure/cancellation it carries the canonical
mapped CLI error code (`cancelled` for cancellation, `runtime.error` only as a
defensive fallback). Common envelope fields emitted by the logger are
`schema_version`, UTC millisecond `ts`, `level`, `event`, `app_version`,
`component`, optional `invocation_id` (32-hex generated once per invocation if
not injected), per-file/per-sink monotonic `seq`, and `redaction_version`.
Levels are `INFO` for starts, successful finishes, and `approval.changed`;
`WARN` for failure/cancelled finishes. `duration_ms` measures only the actual
operation span using the invocation clock: start-event write time is excluded,
negative elapsed due to clock rollback is omitted, and for `aur build` it spans
`RunInvocation` plus successful-invocation artifact collection.

The legacy `path` field is reserved and unreachable: no event allows it, so any
occurrence is rejected as `unknown_field`. `target_names` is always
nil/omitted on integration events. Integration records never include raw argv,
operands, package target names (outside the validated `package_base`/`commit`/
`approval_id` on `build.*`/`approval.changed`), search queries, source
IDs/origins/locations/fingerprints, key/config/environment paths or values,
URLs, raw child stdout/stderr, error messages, diagnostics text, stack traces,
`PKGBUILD`/`.SRCINFO` content, artifact filenames/hashes, build logs, approval
prompt/input text, passwords/tokens/private keys, or secrets. All values are
also bounded/sanitized by `internal/logging` as defense in depth.

### Always-ineligible operations and attempts

The following produce no events, create no logs directory or missing
`<state>/pscku` components, create no log/rotation/lock files, and never call
the logger factory:

- Help and version outcomes (including JSON/help topics).
- All read-only commands: `search`, `info`, `list`, `upgradeable`, `doctor`,
  `source list`, `aur search`, `aur info`, `cache status`, `cache verify`,
  `logs status`, `logs show`.
- `--dry-run` for official `install`/`remove`/`upgrade` (including `remove
  --orphans --dry-run`), `cache prune`, and `logs purge`.
- For `remove --orphans`: zero-candidate no-op plans, euid-0 refusals
  (including dry-run), `--root`/alternate-root/offline/TTY/`--no-input`
  refusals, config/snapshot/keep-lookup failures, supplied-digest mismatch,
  revalidation drift/failure/cancellation, declined/cancelled confirmations,
  missing elevation/helper rejection before the boundary, and any excluded or
  refused plan emit nothing and create no logs directory, state-root component,
  log file, or lock file.
- All `cache.*` commands (real or dry-run, including `repair`
  `--cache-maintenance` only when invoked through `repair` as below) and all
  `logs.*` commands (including real `logs purge`). `repair --cache-maintenance`
  is a `repair` invocation and is eligible only after its repair confirmation
  gate succeeds.
- `aur install` (always fails closed before mutation) and every unknown
  command.
- Any invocation with euid 0, including root read-only admission and every
  executed `remove --orphans` invocation (including `--dry-run`).
- Offline/root/root-override refusals, non-TTY/`--no-input` refusals,
  config/usage/validation failures, planner resolution failures, stale plans,
  digest mismatches, revalidation drift, declined/cancelled/EOF/invalid-input
  confirmations, missing/invalid approvals, preflight/sandbox-availability
  failures, network-consent cancellation or persistence failure, source
  trust/keyring failures, source lock-busy/consent-save failures,
  approval-save failures, repair pre-confirmation validation/preview/decline/
  cancellation, and `repair.CheckOnly`/planning-only calls.
- Logging sink/factory/permission/rotation/fsync/lock-timeout/validation
  failures, which never cause fallback, warnings, or recursive records.

An attempt that fails after crossing an actual-operation boundary is an
executed/attempted mutation and emits its finish record with failure or
cancelled status as specified above.

### Non-fatal, bounded logging behavior

- Every logging failure is swallowed. There are no retries, buffering queues,
  alternate sinks/directories, warnings, stderr/stdout messages, exit-code or
  JSON/human output changes, or effects on prompts, plan digests,
  revalidation, locks, or mutation results. Logging never logs its own failure
  (no recursive `logging.error`).
- The per-invocation logger session is created lazily at the first eligible
  event, at most once per invocation. A factory error/nil logger marks the
  session inactive and silently skips remaining events; no alternate location
  is tried. `logs.*` and all ineligible paths never construct a logger.
- Each filesystem record write is serialized by the stream's sidecar advisory
  lock (`pscku.log.lock` for operational, `pscku-audit.log.lock` for audit)
  with a bounded **500 ms** wait per record (`MaxLockWait`). Contention beyond
  the bound drops that record without hanging the mutation. No single write
  holds both stream locks, and logging never acquires state/cache/source/
  elevation/repair locks.
- Before appending to an existing non-empty active log, the logger strictly
  validates the bounded trailing record under the lock (complete newline, not
  blank, <=16384 bytes including newline, strict schema/field/type/control
  validation, valid `seq` with no overflow). If the active file has a corrupt
  or unterminated trailing record, the write fails non-fatally without
  modifying the active file or creating rotations; subsequent writes continue
  to fail closed until the file is fixed or removed externally. A fresh active
  file starts at `seq=1`.
- Every record must pass strict serialize/validation conformance before being
  handed to a sink; sanitize/validation failure omits the record with no
  partial line. Raw string inputs are bounded at 64 KiB before regex/redaction
  work, `target_names` accepts at most 16 items, and URLs/paths in fields are
  pre-clipped/validated to fixed redaction markers or omitted.
- Filesystem writes `fsync` the log file after each complete line and `fsync`
  the logs directory after directory-entry mutations (file creation, rotation
  renames, retention removals). Fsync errors are returned to the caller but
  ignored non-fatally; bytes already written or renames already completed may
  remain, and there is no retry or rollback. Multi-step rotation/retention is
  not crash-atomic.
- A logger sink that is disabled/zero-I/O or an injected zero-I/O writer
  performs no filesystem checks or writes; logging failures never alter the
  command's observable behavior or mutation result.

## Logs commands

v0.5 makes no behavioral change to the `logs` command group, log layout,
rotation, privacy, or limits; logging schema/events remain unchanged. The
example below uses the current `app_version` value `0.5.0`.

```text
pscku logs status [options]
pscku logs show [options]
pscku logs purge [--dry-run] [options]
```

Canonical command paths are `logs.status`, `logs.show`, and `logs.purge` with
no aliases or abbreviations. A missing subcommand (`pscku logs` without
help/version) is `usage.missing_argument` (exit 2) with envelope `command:"logs"`
and parser details `{"command":"logs","argument_index":<n>}` (`n=2` for bare
`pscku logs`, counting the group token's 1-based argv position). An unknown
subcommand or dotted execution token (`pscku logs bogus`, `pscku logs prune`,
`pscku logs.status` without `help`) is `usage.unknown_command` (exit 2); a
close spelling may appear only as a hint. Dotted names (`logs.status`,
`logs.show`, `logs.purge`) are valid `help` topics only.

Every operand on any `logs` subcommand is `usage.invalid_argument` (exit 2),
including after `--`. Missing option values, invalid option values, boolean
`=value` forms (`--json=true`, `--dry-run=1`), unknown options, repeated
single-occurrence options, and conflicting options follow existing CLI
behavior (`usage.missing_argument`, `usage.invalid_argument`,
`usage.unknown_flag`, `usage.conflict`, exit 2). Accepted options on all three
subcommands are only `-h`/`--help`, `--version`, `--json`,
`--color <auto|always|never>`, `--no-color`, `--quiet`, `--verbose`, and
`--no-input`; `--dry-run` is accepted only by `logs purge`. Every other known
option is `usage.unsupported_flag` (exit 2), including `--yes`, `--config`,
`--no-config`, `--profile`, `--offline`, `--root`, `--source`,
`--plan-digest`, and `--kind pacman-repo` (on `logs.*`, the last is an
inapplicable flag, not `policy.source_unsupported`). There is no `--yes`,
`--force`, `--all`, `--follow`, `--tail`, `--lines`, `--stream`, `--file`,
`--path`, `logs clear`, or `logs prune`, and no unattended purge mode. Once a
valid command path is identified, `-h`/`--help` wins over other flags/unknown
options/duplicates (`pscku logs purge --help --bogus` is help, exit 0); an
unknown group/subcommand still fails first (`pscku logs bogus --help` is
`usage.unknown_command`). `--version`, the `version` command, and the `help`
command still fail on unknown options/earlier syntax errors.

All `logs` commands share these fixed properties:

- **Single path root.** They access only `paths.Resolve().LogsDir`
  (`<state>/pscku/logs`, resolved from `XDG_STATE_HOME` or
  `$HOME/.local/state`) and, for safety checks only, its ancestor components
  (lstat only). They never access config, source registry, keyrings, approvals,
  consents, durable state/journal/pins/ops, cache, workspaces, helper audit,
  pacman files, or any sibling path under `<state>/pscku/v1`, and never read
  `PSCKU_CONFIG`, `PSCKU_PROFILE`, or `PSCKU_OFFLINE`. Missing/invalid values of
  those variables cause no errors or reads. Path resolution uses only pure
  environment lookup.
- **No config, network, elevation, or self-logging.** They never load
  configuration/profiles, read registry/state/cache content, perform network
  I/O or subprocess execution, or emit structured log records for their own
  execution.
- **Unprivileged only.** Every executed `logs.status`, `logs.show`, or
  `logs.purge` (including `logs purge --dry-run`) fails closed with
  `policy.root_execution_denied` (exit 5, details
  `{"command":"logs.status"|"logs.show"|"logs.purge"}`) when euid is 0, before
  environment path lookup, stat/open/scan, locking, prompting, or stdin read.
  Root read-only path admission is not used for logs.
- **Validation order.** (1) Pure argv/help/version/syntax/applicability checks
  (`usage.*`, exit 2). (2) euid-0 gate (`policy.root_execution_denied`, exit
  5). (3) Operand rejection (`usage.invalid_argument`, exit 2). (4) For real
  `logs purge` only, TTY/consent gate (`consent.required`, exit 5) in order
  `stdin_not_tty`, `stderr_not_tty`, `no_input`, `prompt_unavailable` before
  path resolution/scan/preview/prompt/stdin. (5) Logs path resolution
  (`environment.state_unavailable` exit 3 with
  `{"operation":<op>,"reason":"logs_unavailable"}` when unresolvable) and
  layout validation (unsafe -> `environment.permission`, exit 3, reason
  `logs_dir_unsafe`/`entry_unsafe`/`lock_unsafe`). (6) Scan/preflight/record
  validation or execution. Usage/applicability always precedes the euid gate
  (euid-0 `logs status --offline` is `usage.unsupported_flag`, exit 2; euid-0
  `logs status extra` is `policy.root_execution_denied`, exit 5; `pscku logs`
  is `usage.missing_argument`, exit 2 regardless of euid).
- **Shared layout rules.** The logs directory is optional. If it or any path
  component is missing (with no unsafe existing prefix), logs are absent:
  `exists:false` with zero counts; absence is success for status/show/dry-run
  and is never auto-created by read-only commands. An existing logs directory
  or `<state>/pscku` parent must be a real non-symlink euid-owned `0700`
  directory with no special bits; every existing ancestor from `/` must be a
  real non-symlink directory and non-pscku ancestors reject group/world write
  bits unless sticky (for example `/tmp`). Recognized log files and lock
  sidecars must be regular, euid-owned, exact `0600`, nlink 1, with no
  special bits; any failure is unsafe layout. Details are in [Local structured
  logs: layout, rotation, privacy, and limits](#local-structured-logs-layout-rotation-privacy-and-limits).

### logs status

```text
pscku logs status [options]
```

- Read-only, metadata-only, zero-write. Validates the ancestor/`LogsDir`
  layout, opens the existing logs directory read-only via a held dirfd, and
  inspects recognized entry metadata only (`fstatat`/`fstat`). It never opens
  or reads log file content, never parses or hashes, never acquires locks,
  never creates or modifies any path, never prompts, and never reports
  `logs.corrupt` for content or truncation.
- Directory scanning is bounded: streaming enumeration reads at most
  `MaxScanEntries+1 = 1025` raw directory entries. If a 1025th entry is seen,
  the scan stops and succeeds with `truncated:true` and lower-bound counts over
  the first 1024 examined entries (sorted by basename byte order before
  classification; no global sort of an overflowing directory is required).
  `scanned_entries` is the number examined (`0..1024`).
- Recognized entries are only: operational active `pscku.log`; operational
  canonical rotations `pscku.log.<N>`; operational lock `pscku.log.lock`; audit
  active `pscku-audit.log`; audit canonical rotations `pscku-audit.log.<N>`;
  audit lock `pscku-audit.log.lock`. `<N>` matches `^[1-9][0-9]{0,17}$` (1–18
  digits, no leading zero; `.999` is canonical). Every other entry is unknown:
  preserved untouched and counted in `unknown_entries` (never opened, followed,
  validated, or included in stream byte totals). This includes `.0`, `.01`,
  `.0001`, >18-digit suffixes, compressed names, subdirectories, symlinks,
  sockets, device nodes, and other files.
- `active_bytes` is the metadata size of the active file (0 if absent);
  `rotated_files`/`rotated_bytes` count/sum canonical rotations only;
  `total_bytes = active_bytes + rotated_bytes` with checked/saturating
  arithmetic saturated at `9007199254740992` (`2^53`); `lock_exists` reports
  presence of the recognized lock sidecar. Lock bytes are not included in
  stream totals.
- Success exit 0 for absent and present directories. Exact JSON `data` shape:

```json
{
  "exists": true,
  "truncated": false,
  "scanned_entries": 5,
  "scan_limit": 1024,
  "unknown_entries": 1,
  "streams": {
    "operational": {
      "active_exists": true,
      "active_bytes": 1234,
      "rotated_files": 2,
      "rotated_bytes": 2048,
      "total_bytes": 3282,
      "lock_exists": true
    },
    "audit": {
      "active_exists": false,
      "active_bytes": 0,
      "rotated_files": 0,
      "rotated_bytes": 0,
      "total_bytes": 0,
      "lock_exists": false
    }
  }
}
```

- Absent directory returns `exists:false`, `truncated:false`,
  `scanned_entries:0`, `scan_limit:1024`, `unknown_entries:0`, and both stream
  objects with all counts/bytes `0` and `active_exists`/`lock_exists` false.
- Human stdout under fixed fixtures/`NO_COLOR=1`/`TERM=dumb`: absent is
  exactly `No pscku logs found.\n` with empty stderr. Present is exactly four
  lines:

```text
Logs: present (truncated=<true|false>, scanned_entries=<n>, scan_limit=1024)
Operational: active=<true|false> active_bytes=<n> rotations=<n> rotated_bytes=<n> total_bytes=<n> lock=<true|false>
Audit: active=<true|false> active_bytes=<n> rotations=<n> rotated_bytes=<n> total_bytes=<n> lock=<true|false>
Unknown entries: <n>
```

- Context cancellation during the metadata scan fails `cancelled` (exit 5)
  with details `{"operation":"logs.status","reason":"context_cancelled"}` and
  `data:null`. Unsafe layout fails `environment.permission` (exit 3) with
  reason `logs_dir_unsafe`, `entry_unsafe`, or `lock_unsafe`; ordinary scan
  I/O errors fail `io.error` (exit 1) with `{"operation":"logs.status"}`.

### logs show

```text
pscku logs show [options]
```

- Read-only, zero-write, no locks. Validates layout as above, reads only
  recognized **log files** (active and canonical rotations; never lock
  sidecars, never unknown entries), and returns validated records in
  deterministic order: operational stream first, then audit; within each
  stream canonical rotations in descending numeric rotation order (highest
  `<N>` first, oldest to newest), then the active base file last; lines within
  a file in ascending line number starting at 1. Streams with no files
  contribute nothing.
- Each file is opened dirfd-relative with
  `O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK` and `fstat`-revalidated (regular,
  euid owner, exact `0600`, nlink 1, no special bits, same device/inode/type/
  mode/owner/nlink/size identity as the scan snapshot) and read over exactly
  its snapshot size (growth after snapshot is ignored). Metadata/identity
  mismatch, symlink, or unsafe replacement fails `environment.permission`
  (`entry_unsafe`). A file disappearing after enumeration or during
  open/read/close, a read error, short read, or early EOF before snapshot size
  fails `io.error` (exit 1, `{"operation":"logs.show"}`). Directory scan
  overflow (>1024 examined entries / 1025th dirent) fails `logs.corrupt`
  (exit 1) with directory-level details
  `{"operation":"logs.show","stream":null,"file":null,"line":0,"reason":"scan_limit"}`.
  Context cancellation observed during scan/read/validation fails `cancelled`
  (exit 5) with `{"operation":"logs.show","reason":"context_cancelled"}` and
  `data:null`, never partial success.
- **Strict record validation (untrusted input).** Each raw line is validated
  in this order; the first invalid record in deterministic order fails closed
  with `ok:false`, `data:null`, `error.code:"logs.corrupt"`, exit 1, and no
  previously accepted records emitted (human stdout empty):
  1. Read up to `MaxRecordBytes+1` (16385) bytes including its terminating
     newline. A line whose length including `\n` exceeds `MaxRecordBytes`
     (16384) fails `record_too_large` (applies to every line read before the
     stopping point, including any bounded lookahead).
  2. A non-empty final line without `\n` fails `unterminated_record`; an empty
     line (`\n` only) fails `blank_line`.
  3. Raw bytes must be valid UTF-8 with no BOM (`invalid_utf8`). Raw C0 controls
     other than terminating `\n`, DEL, C1 controls, U+2028/U+2029, or Unicode
     bidi/format controls (general category `Cf`, including U+061C, U+200E,
     U+200F, U+202A..U+202E, U+2066..U+2069) fail `control_character`.
  4. Parse one strict compact JSON object: syntax/leading/embedded whitespace
     errors -> `invalid_json`; duplicate keys at any level -> `duplicate_key`;
     non-object top level -> `not_object`; tokens/whitespace after the object
     -> `trailing_data`.
  5. `null` values are never accepted (`wrong_type`); unpaired surrogates or
     invalid escaped scalar values -> `invalid_value`. Required common keys are
     `schema_version`, `ts`, `level`, `event`, `app_version`, `component`,
     `seq`, `redaction_version`; optional common key is `invocation_id`.
     Missing required key -> `missing_field`; any key not allowed for that
     event (including the reserved legacy `path`) -> `unknown_field`.
  6. Exact types/enums/grammars/ranges must match the schema: `schema_version`
     exactly `"1"`; `ts` valid UTC calendar time exactly
     `YYYY-MM-DDTHH:MM:SS.mmmZ`; `level` in `DEBUG|INFO|WARN|ERROR`; `event` in
     the closed 21-event catalog; `app_version` matching
     `^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$`; `component` in the closed component
     set; optional `invocation_id` matching `^[A-Za-z0-9_-]{1,64}$`; `seq`
     unsigned JSON integer `1..18446744073709551615`; `redaction_version`
     exactly `"1"`. Event-specific fields are allowed only on their listed
     events (including `error_code` on `command.*`, the additive extension on
     `transaction.*` and `build.*`, `config.load`, source/repo events,
     security/telemetry/logging events; `path` is not allowed anywhere).
     Decoded strings longer than `MaxFieldBytes=1024` bytes fail
     `field_too_large`; decoded C0/C1/DEL/U+2028/U+2029/bidi/format controls
     fail `invalid_value`; wrong JSON types fail `wrong_type`; malformed
     values/ranges/enums fail `invalid_value`.
  7. At most `MaxAttributes=16` event-specific fields; more fail
     `too_many_attributes`. `target_names`, where allowed by the schema, must
     be an array of 1..16 valid strings.
- **Show limits and truncation.** Output records are appended in deterministic
  order until a limit stops the scan:
  - `MaxShowRecords = 512`: after 512 valid records are returned, stop
    immediately without reading or validating any further line (no 513th-line
    read/lookahead). `truncated` is true if unread snapshot bytes remain in the
    current snapshot file or any later recognized non-empty log file snapshot;
    otherwise false.
  - `MaxShowBytes = 8388608` (8 MiB): `returned_bytes` sums raw source line
    lengths including `\n`. Before accepting a next record, only to decide fit
    and size, the scanner may perform one bounded lookahead of at most
    `MaxRecordBytes+1` bytes of the next line. That lookahead tests whether the
    line length including `\n` exceeds `MaxRecordBytes` (fails
    `record_too_large`) and whether accepting it would keep
    `returned_bytes <= MaxShowBytes`. If it would exceed the byte bound, stop
    with `truncated:true` without schema-validating or returning that line. The
    scanner never reads more than `MaxShowBytes + MaxRecordBytes + 1` source
    bytes total. File/directory end with no further data leaves
    `truncated:false`.
  - Truncation is success (`ok:true`, exit 0), not `logs.corrupt`. Validation
    covers only records visited before the stopping point; corruption after
    the stop point is not detected (documented limitation).
- **Corruption failure.** First invalid record fails with exact details
  `{"operation":"logs.show","stream":"operational"|"audit","file":"<recognized canonical basename>","line":<1-based int>,"reason":"<closed reason>"}`.
  `<file>` is an exact recognized active basename or canonical rotation
  (`pscku.log.<N>`/`pscku-audit.log.<N>` with canonical positive `<N>`), never a
  path or arbitrary name. Closed record reasons: `record_too_large`,
  `unterminated_record`, `blank_line`, `invalid_utf8`, `control_character`,
  `invalid_json`, `duplicate_key`, `not_object`, `trailing_data`,
  `missing_field`, `unknown_field`, `wrong_type`, `invalid_value`,
  `field_too_large`, `too_many_attributes`. Directory scan overflow uses the
  distinct directory-level shape with `stream:null`, `file:null`, `line:0`,
  `reason:"scan_limit"`. No raw line content, decoded value, absolute path,
  warning, or human diagnostic may include rejected content.
- Exact JSON `data` shape on success (records in deterministic order):

```json
{
  "exists": true,
  "truncated": false,
  "scanned_entries": 5,
  "scan_limit": 1024,
  "max_records": 512,
  "max_bytes": 8388608,
  "returned_records": 1,
  "returned_bytes": 318,
  "unknown_entries": 1,
  "records": [
    {
      "stream": "operational",
      "file": "pscku.log.1",
      "line": 1,
      "record": {
        "schema_version": "1",
        "ts": "2026-12-20T15:04:05.123Z",
        "level": "WARN",
        "event": "build.finish",
        "app_version": "0.5.0",
        "component": "builder",
        "invocation_id": "c1f6b7e2a4d94e2f8b3c5a6d7e8f9012",
        "seq": 42,
        "result": "failure",
        "error_code": "build.failed",
        "duration_ms": 1234,
        "exit_code": 4,
        "sandbox": "bwrap",
        "log_retained": false,
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "package_base": "example",
        "redaction_version": "1"
      }
    }
  ]
}
```

- Absent directory returns `exists:false`, `truncated:false`,
  `scanned_entries:0`, `scan_limit:1024`, `max_records:512`,
  `max_bytes:8388608`, `returned_records:0`, `returned_bytes:0`,
  `unknown_entries:0`, `records:[]`. A present directory with no recognized
  log files/records returns the same with `exists:true`.
- Human stdout under fixed fixtures/`NO_COLOR=1`/`TERM=dumb`: absent is
  exactly `No pscku logs found.\n`; present with zero records is exactly
  `No log records.\n`; otherwise one line per returned record:

```text
<stream> <file>:<line> <ts> <level> <event>[ <field>=<json-value>]...
```

  The prefix is exactly `<stream> <file>:<line> <ts> <level> <event>`, followed
  only by present event-specific fields in canonical field order: `mode`,
  `profile`, `operation`, `result`, `error_code`, `duration_ms`, `exit_code`,
  `target_count`, `requested`, `resolved`, `skipped`, `source_kind`,
  `source_class`, `source_id`, `sandbox`, `backend`, `artifact_count`,
  `log_retained`, `url_origin`, `action`, `approval_kind`, `approval_id`,
  `purpose`, `policy_version`, `scope`, `destination_class`, `byte_count`,
  `category`, `record_count`, `commit`, `package_base`, `artifact_sha256`,
  `override_kind`, `dropped_count`, `target_names`. Common fields are omitted
  from human lines. Values are compact JSON with HTML escaping disabled plus
  explicit escaping of C0/C1 controls, DEL, U+2028/U+2029, and bidi/format
  controls; numbers/booleans are bare and arrays compact. `logs show` performs
  no semantic redaction/re-sanitization of schema-valid values: they are
  displayed as stored with structural escaping only. Rejected raw lines are
  never echoed, and no raw control/ANSI/terminal escape bytes reach stdout or
  stderr. If `truncated:true`, append exactly one stdout line after all
  records: `Logs truncated: returned_records=<n> returned_bytes=<n> max_records=512 max_bytes=8388608.`
  (omitted in `--json` mode, never suppressed by `--quiet`); `--verbose` adds
  bounded stderr detail only. `--quiet` never suppresses requested record
  lines or the truncation line.

### logs purge

```text
pscku logs purge [--dry-run] [options]
```

#### logs purge --dry-run

- Read-only, zero-write preview; no TTY requirement, never prompts/reads stdin,
  never creates the logs directory or lock sidecars, never acquires locks,
  never unlinks or modifies anything. It opens only the existing read-only
  logs dirfd for dirfd-relative metadata/content checks. Plan order is
  deterministic: operational then audit stream, descending canonical rotation
  order, then the active log file for each stream.
- Validates layout/ancestor rules and scanning bounds (overflow fails
  `logs.corrupt`/`scan_limit` with directory-level details
  `{"operation":"logs.purge","stream":null,"file":null,"line":0,"reason":"scan_limit"}`
  before preview). Plans all recognized active and canonical-rotation log files
  for both streams; lock sidecars are metadata-validated only and preserved;
  unknown/noncanonical entries are preserved and counted. Purge **does not
  parse JSONL record content**: any layout-valid recognized log file (even with
  malformed/invalid JSONL) is a planned leaf within the budgets.
- For every planned leaf it opens dirfd-relative `O_RDONLY|O_NOFOLLOW|
  O_CLOEXEC|O_NONBLOCK`, revalidates identity/metadata/snapshot size, and
  streams SHA-256 over exactly the snapshot bytes. Total planned bytes are
  bounded by `PurgeMaxRevalidateBytes = 67108864` (64 MiB) with checked/
  saturating arithmetic; any single leaf larger than 64 MiB or total over
  64 MiB fails `logs.corrupt` (exit 1, `data:null`) with directory/budget
  details
  `{"operation":"logs.purge","stream":null,"file":null,"line":0,"reason":"revalidate_limit"}`
  before output. Leaf drift/identity change/vanished leaf before output fails
  `cancelled` (exit 5) with `{"operation":"logs.purge","reason":"plan_changed"}`
  and no changes; unsafe layout/metadata fails `environment.permission`; read
  errors fail `io.error`; context cancellation fails `cancelled` with reason
  `context_cancelled`.
- Success returns exit 0 with JSON `dry_run:true`, `exists` and predicted
  summary counts (`vanished_files`, `vanished_bytes`, `locks_created` are 0);
  absent logs return `exists:false` with all summary integers 0. No
  preview/prompt is printed; human mode prints only the result summary below.

#### Real logs purge gates and preflight

Real `logs purge` (without `--dry-run`) follows this fixed order:

1. Usage/applicability checks (exit 2), euid-0 refusal (exit 5), operand
   rejection (exit 2), then the TTY/consent gate. The gate requires stdin TTY,
   stderr TTY, `--no-input` absent, and prompt environment available, checked
   in that order (reasons `stdin_not_tty`, `stderr_not_tty`, `no_input`,
   `prompt_unavailable`). Failure is `consent.required` (exit 5, details
   `{"operation":"logs.purge","reason":"<reason>"}`) before path resolution,
   preflight, preview output, or stdin read. stdout may be piped/redirected
   and does not affect the gate. `--yes` is rejected earlier as
   `usage.unsupported_flag` (exit 2).
2. Path resolution (`environment.state_unavailable`/`logs_unavailable`, exit 3
   when unresolvable) and layout validation (unsafe ->
   `environment.permission`, exit 3).
3. Read-only preflight with no locks held: scan/validate layout and bounded
   entries (overflow fails `logs.corrupt`/`scan_limit` with exact
   directory-level details before preview/prompt), and build a plan of all
   recognized active + canonical-rotation log files for both streams (locks
   metadata-validated and preserved; unknown entries preserved and counted).
   The plan records the opened logs directory `(dev,ino)` identity and, for
   each leaf, stream, basename, device/inode identity, type, mode `0600`, owner
   euid, nlink 1, snapshot size, and streaming SHA-256 digest of exactly the
   snapshot bytes. Total planned bytes must be <= 64 MiB and no single leaf
   may exceed 64 MiB (`PurgeMaxRevalidateBytes`); exceeding fails
   `logs.corrupt`/`revalidate_limit` before preview/removal. Purge still never
   parses JSONL record content. Absent logs produce an empty plan with
   `exists:false`. Preflight drift/vanished leaf before preview fails
   `cancelled`/`plan_changed` with no changes; unsafe race layout ->
   `environment.permission`; read failure -> `io.error`.
4. Print the aggregate preview to stderr in both human and JSON modes, then
   prompt on stderr default **No** via the interactive confirmation helper. No
   locks are held across preview/prompt. Preview/prompt text contains counts
   only (no log content, package names, paths, or host details):

```text
pscku logs purge plan (exists=<true|false>):
operational_files: <n>
operational_bytes: <n>
audit_files: <n>
audit_bytes: <n>
total_files: <n>
total_bytes: <n>
unknown_entries_preserved: <n>
```

```text
Purge pscku logs (operational_files=<n>, operational_bytes=<n>, audit_files=<n>, audit_bytes=<n>)?
```

  The prompt helper appends ` [y/N] ` on stderr. Only ASCII case-insensitive
  `y`/`yes` proceeds. Any other answer, empty input, EOF/closed input,
  overlong input (>4096-byte line), or other invalid input fails `cancelled`
  (exit 5) with details
  `{"operation":"logs.purge","reason":"declined"|"empty_input"|"eof"|"overlong_input"|"invalid_input"}`
  and no filesystem changes. Preview/prompt write failure or prompt read I/O
  failure maps `io.error` (exit 1, `{"operation":"logs.purge"}`) with no
  changes. Context cancellation maps `cancelled` with reason
  `context_cancelled`.

#### Real logs purge revalidation, locks, and removal

After confirmation:

1. Re-check the logs directory and compare its current `(dev,ino)` with the
   preview plan before creating locks or unlinking. If preflight was absent and
   the directory is still absent, succeed with `exists:false` and all summary
   integers 0, creating nothing; if it now exists safely, abort
   `cancelled`/`plan_changed` with no creation/locks; if now unsafe, fail
   `environment.permission`/`logs_dir_unsafe`. If preflight was present and the
   directory is now absent, succeed with `exists:false` and all summary
   integers 0 (not vanished counts), creating nothing. Identity change/replace/
   swap aborts `cancelled`/`plan_changed` with zero unlink/lock creation; an
   unsafe replacement fails `environment.permission`/`logs_dir_unsafe`.
2. Acquire both stream locks through the validated logs dirfd in fixed order
   **operational (`pscku.log.lock`) then audit (`pscku-audit.log.lock`)**. Both
   exclusive acquisitions share one aggregate **2000 ms** `LockWait` deadline
   (`wait_ms` reported on busy is the effective limit). Context cancellation
   has precedence and returns `cancelled`/`context_cancelled`; deadline expiry
   returns `environment.lock_busy` (exit 3) with
   `{"operation":"logs.purge","reason":"lock_busy","wait_ms":<n>}`. Existing
   lock sidecars are opened dirfd-relative `O_RDWR|O_NOFOLLOW|O_CLOEXEC`,
   validated (regular, euid owner, exact `0600`, nlink 1, no special bits,
   expected identity), and locked; unsafe/fake/replaced locks fail
   `environment.permission`/`lock_unsafe`. Missing lock sidecars are created
   **only here, after confirmation**, inside the validated `0700` logs
   directory via dirfd-relative `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, set to
   exact `0600` via `fchmod`, fstat-verified, then locked; `locks_created`
   counts newly created sidecars (`0..2`). Created sidecars persist and are
   never unlinked, even on later failure/cancellation. Any already-acquired
   lock is released in reverse order (audit then operational) on failure.
3. Under both locks, revalidate before deleting anything: re-open/validate the
   logs dirfd and compare `(dev,ino)` with the preview plan (swap ->
   `cancelled`/`plan_changed`, zero unlink; unsafe ->
   `environment.permission`), then re-scan metadata/identity within the
   1024-entry bound and compare with the plan before the first unlink. Any
   **new recognized log file** not in the plan, or any planned leaf whose
   identity/type/mode/owner/nlink/size/allowlist differs, aborts
   `cancelled` (exit 5) reason `plan_changed` with **zero unlink** before
   removal (created lock sidecars remain). A planned leaf confirmed absent is
   skipped and counted in `vanished_files`/`vanished_bytes`, not an abort.
   Unsafe layout/entry/lock at any point fails `environment.permission` with
   `logs_dir_unsafe`/`entry_unsafe`/`lock_unsafe`.
4. Immediately before each planned leaf's unlink, revalidate it: dirfd-relative
   open `O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`; verify recognized
   allowlisted basename, regular file, euid owner, exact `0600`, nlink 1, no
   special bits, and device/inode/type/mode/owner/nlink/size matching the plan
   snapshot; stream SHA-256 over exactly the snapshot bytes and compare to the
   preview digest. Under-lock revalidation has an independent
   `PurgeMaxRevalidateBytes` (64 MiB) hash budget with checked/saturating
   arithmetic (preview 64 MiB + under-lock 64 MiB => total invocation
   read/hash <=128 MiB); any single leaf >64 MiB is rejected. Budget
   exhaustion aborts `cancelled`/`plan_changed` (zero unlink before the first
   unlink; stops further unlinks mid-execution). New recognized files appearing
   during deletion are left untouched and not unlinked/counted. Confirmed
   vanished leaf (ENOENT) is skipped and added to vanished counts; drift/swap/
   digest mismatch stops further unlinks and returns `cancelled`/`plan_changed`
   (zero unlink before first; partial progress after first never reported as
   success; retry is idempotent). Unsafe metadata/layout/locks stop further
   unlinks with `environment.permission`; open/read/stat errors map
   `io.error` and stop further unlinks, never success.
5. Unlink only the validated planned leaf basename via dirfd-relative
   `unlinkat` within the held logs dirfd (never follow symlinks; never touch
   lock sidecars, unknown entries, or unplanned/new files). Increment actual
   `operational_*`/`audit_*` counts and bytes only on successful unlink
   (confirmed ENOENT during unlink counts as vanished); compute totals with
   checked/saturating arithmetic. `fsync` the directory fd after every unlink
   or batch; an `fsync` failure maps `io.error` (exit 1), stops further
   unlinks, and is never reported as success. Release locks in reverse order
   (audit then operational); lock files remain. Report actual success (exit 0)
   only when every planned leaf was removed or confirmed vanished and no
   drift/error occurred. Partial progress on mid-execution drift/unlink/fsync
   failure is never reported as success; retry is idempotent (already removed
   leaves are absent). Unlinked data is not securely erased.
- Exact JSON `data` shape for dry-run (predicted) and real execution (actual
  removals):

```json
{
  "dry_run": false,
  "exists": true,
  "summary": {
    "operational_files": 2,
    "operational_bytes": 2300,
    "audit_files": 1,
    "audit_bytes": 500,
    "total_files": 3,
    "total_bytes": 2800,
    "vanished_files": 0,
    "vanished_bytes": 0,
    "unknown_entries_preserved": 1,
    "locks_created": 0
  }
}
```

  `dry_run` is `true` exactly for `--dry-run`. Totals are
  `operational_files + audit_files` and `operational_bytes + audit_bytes`;
  `unknown_entries_preserved` is the preflight count of unknown entries (never
  modified); `locks_created` is 0 for dry-run and `0..2` for real purge.
  Layout-valid corrupt JSONL content is included because purge does not parse
  record content. Absent logs (or a logs directory vanishing after confirmation
  before any unlink) return `exists:false` with all summary integers 0 (not
  vanished counts).
- Human stdout (both dry-run and confirmed real execution, including absent)
  is exactly:

```text
Logs purge (dry_run=<true|false>, exists=<true|false>)
operational_files: <n>
operational_bytes: <n>
audit_files: <n>
audit_bytes: <n>
total_files: <n>
total_bytes: <n>
vanished_files: <n>
vanished_bytes: <n>
unknown_entries_preserved: <n>
locks_created: <n>
```

  In `--json` mode stdout is the single JSON envelope and no human summary is
  written. Failures write empty stdout in human mode and use standard stderr
  errors; JSON failures emit one failure envelope. `--quiet` never suppresses
  requested data, summaries, errors, or prompts; `--verbose` adds bounded
  stderr detail only.

### Logs error mapping

All `logs.*` failures use `ok:false`, `data:null`, `warnings:[]`, standard
concise stderr errors in human mode, and exact bounded details without raw
paths/content/values/secrets:

| Code | Exit | Triggers | Details |
| --- | --- | --- | --- |
| `usage.*` | `2` | Missing/unknown subcommand, operands, invalid/repeated/conflicting options, unsupported/inapplicable flags (including `--yes`, `--dry-run` on status/show, config/profile/offline/root/source/plan-digest, `--kind pacman-repo` on `logs.*`). | Existing bounded parser/applicability details; no config/env/path access. |
| `policy.root_execution_denied` | `5` | Any executed `logs.status`/`logs.show`/`logs.purge` (including `--dry-run`) under euid 0. | `{"command":"logs.status"|"logs.show"|"logs.purge"}`; before any path/scan/lock/prompt/stdin access. |
| `environment.state_unavailable` | `3` | Logs directory cannot be resolved. | `{"operation":"logs.status"|"logs.show"|"logs.purge","reason":"logs_unavailable"}`. |
| `environment.permission` | `3` | Unsafe logs directory/ancestor/layout, unsafe recognized entry or lock sidecar, unsafe/fake/replaced lock, or unsafe swap/race. | `{"operation":<op>,"reason":"logs_dir_unsafe"|"entry_unsafe"|"lock_unsafe"}`. |
| `environment.lock_busy` | `3` | Real `logs purge` aggregate 2000 ms lock wait expired before both stream locks were acquired. | `{"operation":"logs.purge","reason":"lock_busy","wait_ms":<effective limit>}`; context cancellation takes precedence. |
| `logs.corrupt` | `1` | `logs.show`: first invalid record or directory scan limit. `logs.purge` (dry-run and real preview): directory scan limit or preview preflight read budget/single-leaf >64 MiB. Never returned by `logs.status`. Under-lock budget exhaustion is `cancelled`/`plan_changed`, not `logs.corrupt`. | Record-level (show only): `{"operation":"logs.show","stream":"operational"|"audit","file":"<recognized canonical basename>","line":<n>,"reason":"<closed record reason>"}`. Directory/budget-level: `{"operation":"logs.show"|"logs.purge","stream":null,"file":null,"line":0,"reason":"scan_limit"|"revalidate_limit"}` (`revalidate_limit` purge preflight/dry-run only). |
| `io.error` | `1` | Logs scan/open/read/close/stat/unlink/fsync failure not classified as unsafe/permission; show file vanished after enumeration or short read/early EOF; real purge preview/prompt I/O failure; purge unlink or directory fsync failure. | `{"operation":"logs.status"|"logs.show"|"logs.purge"}`; partial purge progress stops further unlinks and is never success. Input outcomes (empty/EOF/overlong/decline/invalid) map `cancelled`, not `io.error`. |
| `consent.required` | `5` | Real `logs purge` without interactive stdin TTY, without stderr TTY, with `--no-input`, or prompt environment unavailable. | `{"operation":"logs.purge","reason":"stdin_not_tty"|"stderr_not_tty"|"no_input"|"prompt_unavailable"}`; before scan/preview/prompt/stdin. |
| `cancelled` | `5` | Real purge decline/empty/EOF/overlong/invalid input; preflight/execution drift or swap; under-lock budget exhaustion; context cancellation at gates/loops/preview/prompt/execution; show/status context cancellation. | Purge: `{"operation":"logs.purge","reason":"declined"|"empty_input"|"eof"|"invalid_input"|"overlong_input"|"context_cancelled"|"plan_changed"}`. Status/show: `{"operation":"logs.status"|"logs.show","reason":"context_cancelled"}`. No success data; partial purge progress is never success. |

`logs` commands define no warning codes; `warnings` is always `[]`.

## Local structured logs: layout, rotation, privacy, and limits

### Paths, ownership, and layout

`LogsDir` is resolved by `internal/paths` as `<state>/pscku/logs`
(`${XDG_STATE_HOME:-$HOME/.local/state}/pscku/logs`). All user logs, rotations,
and lock sidecars live directly inside that directory; no log file is written
under `/tmp`, `/var/log`, the cache, or a caller/config-selected path.

```text
<state>/pscku/logs/                       0700, euid-owned real directory, no special bits
  pscku.log                               operational active log (0600)
  pscku.log.<N>                           operational canonical rotation (0600), N = ^[1-9][0-9]{0,17}$
  pscku.log.lock                          operational persistent lock sidecar (0600, never unlinked)
  pscku-audit.log                         audit active log (0600)
  pscku-audit.log.<N>                     audit canonical rotation (0600)
  pscku-audit.log.lock                    audit persistent lock sidecar (0600, never unlinked)
```

Recognized names and handling:

| Name pattern | Kind | Handling |
| --- | --- | --- |
| `pscku.log` | operational active log | Shown; planned removal leaf for purge. |
| `pscku.log.<N>`, `N` matching `^[1-9][0-9]{0,17}$` | operational rotation (`.999` is canonical) | Shown; planned removal leaf for purge. |
| `pscku.log.lock` | operational stream lock sidecar | Metadata-validated only; never read as log content; never unlinked; may be created by real `logs purge` only after confirmation. |
| `pscku-audit.log` | audit active log | Shown; planned removal leaf for purge. |
| `pscku-audit.log.<N>` | audit rotation | Shown; planned removal leaf for purge. |
| `pscku-audit.log.lock` | audit stream lock sidecar | Same as operational lock sidecar. |
| everything else | unknown entry | Preserved untouched and counted in `unknown_entries`; never opened, followed, validated, recursively inspected, or removed. |

Noncanonical rotation-like names (for example `pscku.log.0`, `pscku.log.01`,
`pscku.log.0001`, >18-digit suffixes, `.tmp`, compressed names, subdirectories,
symlinks, sockets, devices, or other files) are unknown entries. There is no
cutoff below `.999`. Only uncompressed JSONL log files produced by
`internal/logging` are validated/displayed/purged; no compression, build
workspace content, diagnostic bundles, pending queues, or system/pacman/
journald logs are handled.

Layout/ancestor policy:

- Every existing path component from `/` to `LogsDir` is inspected with
  `lstat` without following symlinks; no component may be a symlink or
  non-directory. Existing non-pscku ancestors (for example `/home`, `/tmp`,
  `/home/<user>`) must be real directories; group/world write permission bits
  are rejected unless the sticky bit is set (such as `/tmp`). They are not
  otherwise required to be `0700` or root/euid-owned by this check.
- If present, `<state>/pscku` (the logs directory's immediate parent) and the
  final `LogsDir` must be real euid-owned directories with exact mode `0700`
  and no `setuid`/`setgid`/`sticky` bits. Any failure (symlink, non-directory,
  wrong owner/mode, special bits, group/world-writable non-sticky ancestor,
  unsafe race/swap) fails closed as `environment.permission` with reason
  `logs_dir_unsafe`; existing unsafe directories are never repaired,
  chmodded, or recreated.
- Recognized log files and lock sidecars must be regular files, euid-owned,
  exact mode `0600`, link count 1, and have no special bits. Symlinks, FIFOs,
  sockets, devices, directories, hardlinked files, wrong-owner/mode files, and
  stat/open errors are unsafe layout (`entry_unsafe` for log files,
  `lock_unsafe` for lock sidecars), detected before content reads, prompts, or
  unlink.
- All entry operations are dirfd-relative with `O_NOFOLLOW|O_CLOEXEC` (content
  opens add `O_NONBLOCK`), and the opened logs directory fd is fstat-verified
  (real euid-owned `0700` directory, no special bits, matching validated
  identity); its `(dev,ino)` is rechecked around purge locking/unlinking.
- Missing logs/state-root components mean absence for read-only commands
  (`exists:false`, no creation). The logger may create missing `<state>/pscku`
  and `logs` components one at a time as `0700` (via safe paths helpers) only
  when a logger session is actually constructed for an eligible real mutation;
  existing unsafe components are skipped/failed non-fatally without repair. No
  directory is created by help/version/read-only/dry-run/refused commands or by
  `logs status`/`logs show`/`logs purge --dry-run`.
- Real `logs purge` is the only `logs` write path: it may create missing lock
  sidecars after confirmation and unlink planned recognized log leaves, plus
  fsync the directory. It never unlinks lock sidecars, unknown entries,
  noncanonical names, directories, or any state/cache/other path.

### Rotation, retention, and fixed bounds

Logger rotation/retention defaults are fixed compiled constants and equal the
hard upper bounds; they cannot be changed through config, CLI, or environment.
Positive caller/test values below a cap are honored by package tests; values
above a cap are clamped to the cap; zero selects the default; negative values
are errors. There is no user-facing configuration for these values.

| Stream | Active `MaxBytes` cap | `MaxFiles` cap (active + rotated) | `MaxAge` cap | Maximum retained log bytes |
| --- | --- | --- | --- | --- |
| Operational | `1048576` (1 MiB) | `5` | `336h` (14 days) | `5242880` (5 MiB) |
| Audit | `262144` (256 KiB) | `4` | `2160h` (90 days) | `1048576` (1 MiB) |

Rotation/retention behavior:

- Rotations use only canonical positive-decimal suffixes matching
  `^[1-9][0-9]{0,17}$` (shared with `logs` commands; generated rotations use
  canonical `.N`). Noncanonical/unknown names and lock sidecars are never
  rotated, renamed, removed, validated as log content, or counted toward
  retention; lock sidecars are excluded from byte/product caps but remain
  validated private regular files.
- Rotation keeps complete JSONL lines only (never splits a line); a record
  larger than the effective `MaxBytes`/rotation limit is rejected without
  writing or truncating the active file. Active + rotated count stays within
  `MaxFiles`, per-file size within `MaxBytes`, and age cleanup uses rotation
  age rules.
- Before any rotation/retention mutation, all recognized canonical rotation
  entries and rotation/retention targets are collected and validated; any
  unsafe/invalid target fails the write with no log/rotation content changes.
  Each target is revalidated (metadata/type/owner/mode/nlink/special bits and
  applicable identity) immediately before its mutation; drift aborts remaining
  mutations. Deletions/renames use dirfd-relative `unlinkat`/`renameat`, never
  path-based remove/rename, and never remove lock sidecars.
- A retention scan examines at most `MaxScanEntries = 1024` directory entries
  (all entry names, including unknown/noncanonical ones). If more than 1024
  entries exist, the record write fails non-fatally without modifying any
  log/rotation content or creating rotation files; preflight scans avoid
  creating a missing lock sidecar in that case.
- Fsync semantics: successful filesystem appends/creates fsync the log file
  after the complete line and fsync the logs directory after directory-entry
  mutations (creation, rotation renames, retention removals). Fsync errors are
  returned and swallowed non-fatally; there is no retry/rollback. A crash,
  short write, or failing sink may leave a partial line; subsequent writes fail
  closed on a corrupt trailing record until repaired/removed externally, and
  `logs show` reports the corruption (`unterminated_record`/etc.).
- Fixed logger and logs bounds (not configurable):

| Constant | Value | Meaning |
| --- | --- | --- |
| `MaxRecordBytes` | `16384` | Maximum serialized JSONL record line including terminating newline. |
| `MaxFieldBytes` | `1024` | Maximum decoded string field length. |
| `MaxAttributes` | `16` | Maximum event-specific fields per record. |
| `MaxArrayItems` | `16` | Maximum `target_names`/array items. |
| `MaxLockWait` | `500ms` | Maximum per-record wait to acquire a stream lock; contention drops the record non-fatally. |
| logger `MaxScanEntries` | `1024` | Maximum directory entries examined in one retention scan. |
| `MaxInputBytes` | `65536` | Maximum raw string input processed before regex/redaction work. |
| logs `MaxScanEntries` | `1024` | Maximum directory entries examined in one `logs` scan (at most 1025 raw dirents read to detect overflow). |
| logs `MaxShowRecords` | `512` | Maximum records returned/validated by `logs show`. |
| logs `MaxShowBytes` | `8388608` (8 MiB) | Maximum raw source bytes of returned `logs show` records (sum of lines including `\n`). |
| logs `PurgeMaxRevalidateBytes` | `67108864` (64 MiB) | Maximum total planned leaf bytes hashed in purge preview preflight, and independently in under-lock revalidation (total invocation <=128 MiB); no single leaf may exceed 64 MiB. |
| logs `LockWait` | `2000ms` | Aggregate wait for real `logs purge` to acquire both stream locks. |

### Privacy, security, and explicit non-goals

- **Logs are untrusted input and user-private data.** `logs show` strictly
  validates every record against the closed allowlisted JSONL schema before
  emitting it and fails closed with `logs.corrupt` on the first invalid record
  without echoing raw rejected bytes, decoded invalid values, or absolute
  paths. Human rendering performs structural JSON escaping of
  controls/line-separators/bidi characters; `logs show` does not add semantic
  redaction or re-sanitize schema-valid values, so a malicious file satisfying
  the schema may display arbitrary allowlisted values. Users must treat output
  as private diagnostics; sharing/pasting output is outside this contract.
- **Structural validation is not integrity or authenticity.** A same-UID
  attacker can rewrite well-formed records, alter/delete logs, or read logs;
  there is no hash chain, signature, tamper-evidence claim, secure erase, or
  backup/snapshot cleanup. `logs status`/`logs show` take no locks, so
  concurrent writer rotation/writes may be observed; show may fail closed
  (`logs.corrupt`, `io.error`, or `environment.permission`) on a race; rerun on
  a stable snapshot. Real purge acquires both stream locks only after preview/
  confirmation and holds them across under-lock revalidation and unlink;
  concurrent changes produce `plan_changed`, and partial progress on
  mid-execution failure is never reported as success.
- **Root and isolation boundaries.** All executed `logs.*` commands refuse
  euid 0 before any environment/path/scan/lock/prompt/stdin access, and root
  mutations never read or write user logs. The logger writes only below the
  resolved user `LogsDir`; it never uses network, subprocesses, elevation,
  config/registry/state/cache contents, or system/pacman/journald logs. The
  fixed helper audit sink `/var/log/pscku/helper-audit.jsonl` remains separate,
  root-owned, and fail-closed; the helper never reads or writes user logs and
  no user log is forwarded to it.
- **No telemetry, diagnostics bundle, crash upload, or build-log retention.**
  v0.4/v0.5 emit no network traffic, telemetry, metrics, diagnostics bundle/export,
  crash report, log upload, or log streaming. Build child stdout/stderr is
  discarded, temporary build output is removed, `build.finish.log_retained` is
  always `false`, and build records carry validated artifact count/package
  metadata only. There is no configuration or environment switch for logging,
  no `PSCKU_NO_TELEMETRY`/consent change, and no diagnostics export command.
- **Logs records are not complete audit/error history.** Records contain only
  coarse allowlisted events/counts and the limited build/approval identifiers
  described above; they omit target names (including `target_names`), source
  IDs/origins/paths, package details outside `build.*`/`approval.changed`,
  detailed diagnostics, raw failure causes, child output, and payloads. They
  are not a substitute for pscku errors, durable operation journals, approvals,
  or pacman's own logs. `approval.changed` records only newly created durable
  AUR review approvals (idempotent returns emit nothing).
- **Logging can be silently unavailable or drop records.** Logging is skipped
  non-fatally when euid is 0, state/logs path is unavailable or fails
  private/ancestor checks (including an existing unsafe `<state>/pscku`), the
  safe paths helper cannot create the directory, the logger factory fails,
  directory entries exceed 1024 in a retention scan, or a sink/lock/rotation/
  fsync/validation failure occurs. Lock contention beyond 500 ms and fsync/
  short-write failures silently drop/omit records or leave partial bytes; no
  retry, warning, buffer, fallback location, or failure indicator exists. There
  is no config switch to enable/disable logging.
- **Explicit non-goals.** No `logs tail`/`follow`/streaming, filtering/query
  language, line-range selection, file/stream operands, `--path`, `--root`,
  `--file`, or arbitrary log path access; no log-record writing or rotation
  trigger by `logs` commands, no clearing beyond recognized leaves, retention
  configuration, compression, truncation, repair/quarantine, or log schema
  version change; no management
  of approvals, consents, keyrings, source state, cache, workspaces, helper
  audit logs, pacman logs, journald, or build logs; no `--yes`/unattended
  purge; no `logs prune`/`logs clear` alias; no root access path.

## AUR metadata cache, layout, and privacy

### Layout

All new AUR cache state lives below the existing private disposable cache root
`<cache>/pscku/v1/` (resolved by `internal/paths`):

```text
<cache>/pscku/v1/                                 0700, owner euid, no symlinks
  .lock                                           persistent 0600 maintenance flock
  locks/
    entry-<64hex-key>.lock                        persistent 0600 per-entry flock
    blob-<64hex-digest>.lock                      persistent 0600 per-blob flock (existing)
  tmp/                                            same-filesystem temp files (0600)
  blobs/sha256/<2-lower-hex>/<62-lower-hex>       immutable snapshot/external bytes (0400)
  entries/
    aur-rpc/<64-lower-hex-key>.json               new AUR entry records (0600)
    <name>.json                                   legacy v0.2 entry records (read-compatible only)
  quarantine/                                     existing cache/repair quarantine entries
  workspaces/                                     existing transient workspaces (not pruned here)
  git/                                            reserved; not used (no persistent Git cache)
  usage.json                                      repair-derived usage record (not trusted; not pruned here)
```

- There is no AUR-specific blob directory; AUR snapshot blobs use the existing
  content-addressed store `blobs/sha256/<digest[0:2]>/<digest[2:64]>` and may be
  shared by multiple keys when canonical bytes are identical. Entries contain
  only opaque key, digest, size, and timestamps; raw query terms/targets/URLs
  never appear as path components.
- New entry JSON (`pscku.cache.entry.v1`, exact required fields, no unknown/
  duplicate keys, no `null`, no trailing data, UTF-8 without BOM):

```json
{
  "schema": "pscku.cache.entry.v1",
  "kind": "aur-rpc",
  "key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "digest": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
  "size": 2048,
  "created_at": "2026-12-21T00:00:00Z",
  "fetched_at": "2026-12-21T00:00:00Z",
  "last_used_at": "2026-12-21T00:00:00Z"
}
```

  Entries are canonical compact JSON with exact key order and one trailing
  newline when written by pscku; reads accept strict JSON whitespace but reject
  unknown/duplicate keys, `null`, wrong types, malformed UTF-8/BOM, and trailing
  tokens. `key` is 64 lowercase hex matching the filename stem and derivation;
  `digest` is 64 lowercase hex SHA-256 of the referenced snapshot blob; `size`
  is `1..8388608` matching the blob's exact byte length and
  `len(entry_record) + size <= 8388608`; timestamps are strict UTC
  `YYYY-MM-DDTHH:MM:SSZ` calendar times with
  `created_at <= fetched_at <= last_used_at`. Entry files must be regular
  single-link euid-owned `0600`; ancestor directories (`entries`,
  `entries/aur-rpc`) real euid-owned `0700` with no symlink; blobs regular
  single-link euid-owned `0400` with no symlink/special bits.
- Snapshot blobs use schema `pscku.aur.snapshot.v1` with canonical compact JSON
  retaining only `schema`, `operation` (`search` or `info`), and non-empty
  `items` of `name`, `pkgbase` (falling back to `name` when upstream
  `PackageBase` is empty), `version`, and `description` (`null` or bounded
  UTF-8 string without NUL/C0/C1 controls). Items are deduplicated and sorted
  bytewise (`name`, `version`, `pkgbase`, `description`, with `null` before any
  string); bounds are search `1..500`, info `1..4096`, name/pkgbase/version
  `1..255` bytes, description `1..4096` bytes. Strict decoding rejects
  out-of-order/duplicate/unknown/raw fields and size/count/control violations.
- Universal temp naming: every entry record, blob, and touch rewrite temp file
  is `tmp/pscku-tmp-<32lowerhex>` created with `O_CREAT|O_EXCL|O_NOFOLLOW|
  O_CLOEXEC` mode `0600`, written completely, `fchmod` to exact mode,
  `fsync`ed, renamed via dirfd `renameat` (never under `entries/` or `blobs/`),
  with destination directory `fsync`; blob durability precedes entry
  visibility. Existing lock files are never unlinked or chmod-ed. Locking uses
  persistent advisory `flock` with a bounded 2-second default wait; cache
  maintenance lock is acquired first (shared for online reads/offline/status/
  verify/dry-run preview, exclusive for commit/eviction/real prune) followed by
  at most one inner entry/blob/state lock; no cache/state lock is held across
  network I/O, prompts, or long scans. State writers adding cache-blob
  references take the shared cache maintenance lock then exclusive state lock,
  so an absent state lock is safe while real prune holds the exclusive cache
  lock. Read-only/offline/status/verify/dry-run paths never create `.lock`;
  real prune may create a missing `.lock` only inside an existing private
  cache root.

### Cache keys, TTL, and fallback summary

- Search uses one SHA-256 key per unique validated term (domain-separated with
  `pscku.cache-key.aur-rpc.v1` and length-prefixed encoding; 2..256-byte allowed
  term, no trimming/case folding). Duplicate supplied terms share a cache key,
  but live search still calls the client for each supplied term position
  preserving duplicates/order, while cache reads/writes/touches occur at most
  once per unique cache key. Info deduplicates exact targets, sorts bytewise,
  partitions canonically (<=100 names, <=4000 encoded query bytes including the
  13-byte `/rpc/v5/info?` prefix), and derives one key per canonical batch;
  operand order/duplicates do not change keys. Search/info domains never
  collide.
- Online freshness: valid entry with `now >= fetched_at` and
  `age_seconds < 300` is fresh and reused with `offline:false, stale:false`;
  age `>=300` or `now < fetched_at` (clock rollback) triggers live refresh.
  Successful fetch sets `created_at = fetched_at = last_used_at = now`. Online
  hits may touch `last_used_at` at most once per 60 seconds when
  `now >= fetched_at`, deferred until overall command success; touch is skipped
  on rollback, offline replay, transport fallback, command failure, and
  euid-0/no-cache-write mode. Transport-only failure with a valid stale entry
  returns `offline:false, stale:true` with old `fetched_at`, no rewrite/touch.
  Non-transport failures never inspect/return stale entries, fail the whole
  command, and cache nothing.
- Fixed limits (not configurable; no config keys added): 256 MiB AUR metadata
  class cap (`268435456`), 8 MiB per entry combined (`8388608`), 16 KiB entry
  record (`16384`), 300-second online TTL, 60-second touch interval, 10,000
  entry/16-depth lifecycle scan, 1 GiB verify read budget (`1073741824`), and
  256 findings per verify result. Exceeding a per-entry/class bound or online
  accounting scan (10,000 entries) fails `cache.limit` (exit 1) with details
  `operation`, `limit` (`entry_record`/`entry`/`class`/`scan`), `cap_bytes`, and
  `required_bytes`, never returning stale/partial success.

### Privacy rules

- Raw request terms, raw target lists, request URLs, query strings, headers,
  and raw upstream packets MUST NOT appear in entry metadata, filenames, lock
  names, snapshot metadata/request fields, quarantine reasons, lifecycle outputs
  (`status`/`verify`/`prune`), verify findings, cache/store errors, transport
  errors, or warnings.
- Normalized snapshots inherently contain returned `name`, `pkgbase`,
  `version`, and `description` values. For `info`, queried names may equal
  returned names/pkgbases, so the target list can be inferred from snapshot
  items; this contract does not claim otherwise. Snapshots never store the
  request URL, headers, raw body, or raw query encoding.
- Immediate command success/errors may include v0.2-compatible validated
  operands/returned names (for example `package.not_found` missing validated
  targets and `choice.required` candidates/returned names), but offline, cache,
  and transport error details/messages MUST NOT echo query terms/targets/URLs
  or raw transport text. Quarantine reasons are bounded categories/details and
  contain no cached content, terms, targets, or response bodies.
- Cache keys are SHA-256 digests of low-entropy query terms: this avoids
  plaintext terms in filenames/metadata but is not cryptographic secrecy against
  an attacker who can read the cache and brute-force candidate terms. The cache
  remains private user data (`0700`/`0600`/`0400`).
- Quarantined corrupt entries/blobs use existing bounded reason records; no
  read/verify/offline path quarantines or modifies cache entries/blobs.

## External manifest v1 and source registry

External sources are read-only signed-manifest v1 sources. v0.5 supports local
execution/verification of remote HTTPS or local-directory manifests and exposes
verified package identity in `search`/`info`. It does **not** download package
artifacts, verify archive contents/signatures, plan/install external packages,
or support `pacman-repo` repositories. Accepted manifest/signature blobs share
the content-addressed cache blob store with AUR snapshots but are distinct
state-referenced blobs; `cache prune` and `repair --cache-maintenance` protect
accepted source-state references and never modify source state or approvals.

### Registry semantics

The registry is strict UTF-8 JSON (no BOM, duplicate keys, trailing data,
`null`, or unknown keys), file `0600` directly inside a `0700` directory owned
by the invoking user, regular non-symlink, all-or-nothing validation. Existing
unreadable/corrupt/wrong-owner/wrong-mode/symlinked registry fails closed and is
never truncated or repaired. Registry order is resolution order; `sources.order`
in config controls class order (`official`, `external`, `aur`). Mutating writes
use an advisory sidecar lock at `sources.json.lock` and atomic temp+fsync+
rename+dir-fsync; stdout/state never contain raw manifest bytes beyond private
cache blobs.

Source lifecycle mutations (`source add`, `source remove`, `source enable`,
`source disable`) also serialize on the shared persistent per-source lock
`<state>/pscku/v1/locks/source-<id>.lock` (`0600`, bounded 2-second wait;
busy/cancellation fails `environment.lock_busy`, exit 3; never unlinked;
`enable`/`disable` acquire it when state is available). Online external
state/cache commits hold that same per-source lock and then acquire the
exclusive cache maintenance lock `<cache>/pscku/v1/.lock` shared with
`repair --cache-maintenance`, so cache maintenance cannot observe a partially
committed external source; lock-busy maps `environment.lock_busy` (exit 3).
There is no separate `sources/locks` commit lock path.

Schema `pscku.sources.v1` (all fields required; no unknown keys anywhere):

```json
{
  "schema": "pscku.sources.v1",
  "sources": [
    {
      "id": "example",
      "kind": "manifest",
      "location": "https://example.invalid/manifest.json",
      "fingerprints": ["0123456789ABCDEF0123456789ABCDEF01234567"],
      "allowed_origins": [],
      "enabled": true,
      "limits": {
        "manifest_bytes": 1048576,
        "signature_bytes": 65536,
        "max_packages": 4096,
        "max_package_bytes": 2147483648,
        "staleness_seconds": 86400
      }
    }
  ]
}
```

| Field | Rule |
| --- | --- |
| `schema` | Exactly `pscku.sources.v1`. |
| `sources` | Array of source objects; unique `id`s; registry order is resolution order. Disabled sources are skipped (no items, no freshness). |
| `id` | `^[a-z0-9][a-z0-9_-]{0,31}$`; reserved `official`, `external`, `aur`, `local` rejected. |
| `kind` | Exactly `manifest`; any other value (including `pacman-repo`) fails closed `policy.source_unsupported` (5). |
| `location` | Loader grammar (all locations <=4096 bytes). Remote: absolute `https://` URL naming the manifest file with a host and non-root file path, no credentials/query/fragment/backslash/control/encoded path separators or dot segments, no empty/`.`/`..` segments, no trailing `/`; <=2048 bytes. Local: clean absolute non-root directory path containing fixed `manifest.json` and `manifest.json.sig`, no backslash/control/trailing `/`/empty/`.`/`..` components. Plain HTTP, other schemes, and `file://` are rejected. |
| `fingerprints` | Non-empty unique full 40- or 64-hex OpenPGP fingerprints, normalized uppercase; local sources also require signatures and at least one fingerprint. |
| `allowed_origins` | Array (possibly empty) of exact `https://host[:port]` origins with no path/query/fragment/userinfo; exact-match origins for absolute remote package URLs. |
| `enabled` | JSON boolean toggled by `source enable|disable`. |
| `limits.manifest_bytes` | `1..16777216` (default `1048576`). |
| `limits.signature_bytes` | `1..1048576` (default `65536`). |
| `limits.max_packages` | `1..65536` (default `4096`). |
| `limits.max_package_bytes` | `1..17179869184` (default `2147483648`). |
| `limits.staleness_seconds` | `1..2592000` (default `86400`); freshness threshold used in `freshness[].stale`. |

`source add` always writes default limits and `enabled:true`; limits are not
per-add CLI options in v0.4/v0.5.

### Manifest v1 format

For a remote source `<location>` is the manifest URL; the detached signature is
fetched from the same URL with `.sig` appended to its path (same origin). For a
local-directory source the fixed files are `manifest.json` and
`manifest.json.sig`; package URLs must be relative references contained under
the source directory. Remote package URLs must be relative references under the
manifest directory or absolute HTTPS URLs whose origin equals the manifest
origin or an exact configured `allowed_origins` entry. No package artifact is
fetched in v0.4/v0.5.

```json
{
  "schema": "pscku.manifest.v1",
  "name": "example",
  "revision": 42,
  "generated_at": "2026-12-20T00:00:00Z",
  "packages": [
    {
      "name": "example-cli",
      "version": "1.2.3-1",
      "arch": "x86_64",
      "filename": "example-cli-1.2.3-1-x86_64.pkg.tar.zst",
      "url": "packages/example-cli-1.2.3-1-x86_64.pkg.tar.zst",
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "size": 1048576
    }
  ]
}
```

Validation and trust rules:

- Exact keys only at the top level (`schema`, `name`, `revision`,
  `generated_at`, `packages`) and package level (`name`, `version`, `arch`,
  `filename`, `url`, `sha256`, `size`); unknown fields, wrong types, `null`,
  duplicate JSON keys, trailing data, invalid UTF-8/BOM, excessive nesting, and
  oversized inputs reject the entire manifest. Limits are enforced (manifest
  bytes, signature bytes, package count before decoding package objects,
  per-package size). `revision` is an exact positive integer `1..2^53-1`;
  `generated_at` is strict UTC `YYYY-MM-DDTHH:MM:SSZ` real calendar time.
- `name` matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. Package `name` matches
  `^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$`; `version` matches
  `^[A-Za-z0-9@._+~:-]{1,255}$`; `arch` matches `^[A-Za-z0-9_]{1,32}$`.
  `filename` is a safe basename with no separators/whitespace/control/`..`/
  `%?#`, ending in a standard makepkg package extension (`.pkg.tar` optionally
  compressed `.gz/.bz2/.xz/.zst/.lzo/.lrz/.lz4/.lz/.Z`). `url` is a relative
  containment-checked reference or absolute lowercase `https://` URL per the
  origin rules above, with no query/fragment/userinfo/backslash/encoded path
  separators or dot segments. `sha256` is 64 lowercase hex; `size` is positive
  and bounded by `limits.max_package_bytes` (and `2^53-1`).
- Duplicate `(name, arch)` and duplicate `filename` entries reject the manifest;
  validation is all-or-nothing. Manifest v1 is identity-only: there is no
  description or dependency/planner metadata, so `description` is `null` and no
  external package is installable.
- Detached OpenPGP signature is verified over the exact raw manifest bytes
  before JSON parsing, using the managed per-source public keyring copied into
  a fresh isolated private GPG homedir (OS-temporary `0700` dir with `0600`
  `O_EXCL` manifest/signature/keyring files, removed after verification; see
  limitations) and the configured fingerprints. Missing
  signatures, wrong/unknown/expired/revoked keys, fingerprint mismatch, secret
  keys, malformed keys, or size overflow fail `verification.failed` (exit 5).
  Keys are never fetched automatically.
- Remote HTTPS fetching is HTTPS-only, rejects redirects, credentials,
  query/fragment confusion, and special-purpose destinations, validates all
  resolved addresses before dialing the pinned address with original
  hostname/SNI, ignores ambient proxies, and bounds bytes/time. Errors never
  include raw URLs.
- Accepted remote/local loads (online) commit the raw manifest and signature
  bytes as content-addressed immutable blobs:
  `<cache>/pscku/v1/blobs/sha256/<first-2-hex>/<remaining-62-hex>` (0600 temp,
  fsync, atomic rename, mode `0400`), then atomically write
  `<state>/pscku/v1/sources/<id>.json` (0600 temp+fsync+rename+dir fsync; dir
  0700) while holding the shared per-source lock
  `<state>/pscku/v1/locks/source-<id>.lock` and the exclusive cache maintenance
  lock `<cache>/pscku/v1/.lock`. The state schema
  `pscku.source.state.v1` is strict JSON with fields:

```json
{
  "schema": "pscku.source.state.v1",
  "source_id": "example",
  "config_sha256": "<64 lowercase hex canonical config fingerprint>",
  "revision": 42,
  "generated_at": "2026-12-20T00:00:00Z",
  "fetched_at": "2026-12-20T09:59:50Z",
  "verified_at": "2026-12-20T09:59:50Z",
  "verified_fingerprint": "0123456789ABCDEF0123456789ABCDEF01234567",
  "manifest_blob": "<manifest sha256>",
  "signature_blob": "<signature sha256>",
  "manifest_size": 1024,
  "signature_size": 512
}
```

`config_sha256` binds location, fingerprints, allowed origins, and size/count
limits; changing source configuration invalidates old state
(`verification.failed`, diagnostic `source.config.mismatch`; remove/re-add the
source to reset). `revision` lower than accepted state fails
`verification.failed` (`source.manifest.rollback`); same revision with
different manifest bytes fails `verification.failed`
(`source.manifest.equivocation`); same revision with identical bytes is
idempotent. Corrupt/unsupported/insecure state or cached blobs fail closed
(`state.corrupt`, `verification.failed`) and are never auto-reset. Offline
replay requires valid state plus cache blobs, re-verifies signature/schema/
locations, and compares cached bytes to state before returning metadata.
`source remove` deletes state/keyring after exact-ID confirmation and resets
rollback memory; cache blobs remain until `cache prune` or
`repair --cache-maintenance` reclaims them after state-reference protection
checks.

## Configuration

Configuration is strict JSON only with schema identifier `pscku.config.v1`.
No configuration is discovered from the current working directory or from
stdin (`-` is rejected as a config path). Unknown keys, duplicate keys, null
values, wrong types, invalid enums, malformed UTF-8, BOMs, and trailing data are
errors. Files must be regular, must not be group- or world-writable, and must be
owned appropriately (system config and its includes: root UID 0; user/explicit
config and includes: effective UID or root). Symlinks are followed to a validated
target by the loader, but symlinked/unsafe files fail closed per field checks;
prefer real `0600` files.

Selection precedence:

1. `--config <path>` loads only that file and its includes.
2. Otherwise `PSCKU_CONFIG` loads only that explicit file and includes.
3. Otherwise `/etc/pscku/config.json` (system base, if present) is merged with
   `$XDG_CONFIG_HOME/pscku/config.json` (fallback
   `$HOME/.config/pscku/config.json`).
4. `--profile <name>` or `PSCKU_PROFILE` selects a profile; profiles can also be
   defined in config; default profile is `default`. `--no-config` disables file
   discovery, explicit config/env config/profile selection, and the source
   registry, and forces built-in defaults, but `PSCKU_OFFLINE` and CLI overrides
   still apply.

Supported settings (closed schema):

```json
{
  "schema": "pscku.config.v1",
  "ui": {
    "color": "auto",
    "verbosity": "normal"
  },
  "network": {
    "offline": false
  },
  "sources": {
    "order": ["official", "external", "aur"]
  },
  "aur": {
    "build": {
      "backend": "bwrap",
      "network": false,
      "install_after_build": false
    }
  }
}
```

- `ui.color`: `auto|always|never`; `ui.verbosity`: `quiet|normal|verbose`.
- `network.offline`: boolean; effective offline makes real official mutations
  (including real `remove --orphans`) fail `offline.refused` (exit 3), AUR
  review/build fail `source.unavailable` (exit 3), AUR metadata queries replay
  valid cached entries read-only
  (`offline:true, stale:true`) or fail `offline.metadata_unavailable` (exit 3)
  on a missing/corrupt entry, and external sources use verified cached/local
  offline paths as described above (no network, no state/cache/lock writes).
  `cache status`/`cache verify`/`cache prune` never load configuration and
  ignore `network.offline` and `PSCKU_OFFLINE` entirely; `logs` commands also
  never load configuration and ignore `network.offline`/`PSCKU_OFFLINE`.
- `sources.order`: permutation of exactly `official`, `external`, `aur`;
  read-only ordering for `search`/`info` auto selection. Ordering `external`
  before `official` produces warning `config.shadowing`. External metadata is
  active in v0.4/v0.5; like all classes it is read-only and never a mutation
  target.
- **No new v0.5 or logging/cache configuration keys:** v0.5 adds no
  `pscku.config.v1` keys or schema version, no orphan/remove keys, no durable
  requested/keep store, no logging/logs switch, location, or limit keys, and no
  new environment variables or production config-path override seam. Orphan
  planning reads the host pacman configuration at `/etc/pacman.conf` through
  `pacmanconf.LoadStrict` (including includes, strict `Architecture`/`DBPath`
  checks, and `HoldPkg` fnmatch-subset validation); these are host pacman
  settings, not new pscku config keys, and `--keep` is per-invocation only.
  v0.4 likewise added no logging/logs keys. AUR cache TTL (300 s), touch
  interval (60 s), class
  cap (256 MiB), per-entry cap (8 MiB), entry-record cap (16 KiB), lifecycle
  scan/read limits (10,000 entries, depth 16, 1 GiB), and finding cap (256) are
  fixed constants, not configurable through config/profile/CLI. Structured
  logging rotation caps (operational 1 MiB/5 files/14 days; audit 256 KiB/4
  files/90 days), record/field/attribute bounds, per-record lock wait (500 ms),
  and logs-command limits (scan 1024, show 512 records/8 MiB, purge hash
  64 MiB preview + 64 MiB under-lock, purge lock wait 2000 ms) are fixed
  constants and are not configurable through config/profile/CLI/environment.
  Unknown keys remain config errors.
- `aur.build.backend` enum `bwrap|nspawn|podman` (default `bwrap`),
  `aur.build.network` (default false), `aur.build.install_after_build` (default
  false). These keys are loaded but fail closed before `aur build` proceeds:
  non-`bwrap` backend fails `sandbox.unavailable` (exit 3); `network:true` fails
  `policy.refused` (exit 5) because config cannot enable network (use
  per-invocation `--allow-network` + TTY confirmation); `install_after_build:
  true` fails `policy.install_after_build_unsupported` (exit 5). Invalid
  enum/type/unknown keys are config errors (exit 3).
- Root config may also use `profile`, `include` (literal relative/absolute
  paths, no URI/glob/tilde expansion), and `profiles` overlays; include/profile
  limits apply (256 KiB per file, 1 MiB total, 16 files, depth 8, 32 profiles).

Environment overrides:

- `PSCKU_CONFIG`: explicit config path (overridden by `--config`; disabled by
  `--no-config`; never read by `cache` or `logs` commands).
- `PSCKU_PROFILE`: profile name (overridden by `--profile`; disabled by
  `--no-config`; never read by `cache` or `logs` commands).
- `PSCKU_OFFLINE`: `true`, `false`, `1`, or `0`; invalid value fails
  `config.env_value` (exit 3) for commands that load config. Still applies with
  `--no-config`. CLI `--offline` takes precedence. Real `remove --orphans` with
  effective offline fails `offline.refused` (3); dry-run uses existing
  local/sync DBs only with no refresh/network. `cache status|verify|prune` and
  all `logs` commands never read `PSCKU_OFFLINE`; missing/malformed values are
  irrelevant there.
- `NO_COLOR` (non-empty) and `TERM=dumb` disable color in auto mode.
- `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`, `HOME` determine user
  paths. Relative/invalid XDG values fall back to `HOME` defaults; unusable
  bases fail closed when required.
- No new environment variable or CLI config-path seam is added for orphan
  planning. Host pacman config resolution uses `pacmanconf.LoadStrict` with
  `/etc/pacman.conf` (or the existing configured fixed host path seam through
  the app-injected loader); `--no-config` does not skip that strict host pacman
  config, `HoldPkg`, local DB, or sync DB resolution.

Configuration load/parse failures are `config.*` errors with exit 3 and include
the file/field context where known. Config never overrides the fixed helper
path, closed helper grammar, fixed helper actions, fixed bwrap/rootfs path,
seccomp filter, fixed cache/logging/logs limits, or root/offline/TTY/source-
security gates. Cache and logs commands never load configuration, profiles, or
the source registry.

## Filesystem paths

`${XDG_CONFIG_HOME:-$HOME/.config}`, `${XDG_STATE_HOME:-$HOME/.local/state}`,
and `${XDG_CACHE_HOME:-$HOME/.cache}` are used when set to usable absolute paths;
otherwise `$HOME`-based defaults apply. All pscku-owned state/cache directories
are private `0700`; files are `0600` (immutable cache blobs `0400`), regular,
single-link, and never symlinks. Locking uses persistent advisory `flock`
sidecar files that are intentionally never unlinked.

| Purpose | Path | Notes |
| --- | --- | --- |
| System config | `/etc/pscku/config.json` | Fixed; root-owned if present; not XDG-searched. |
| User config | `<config>/pscku/config.json` | Optional; merged over system config unless explicit config selected. |
| Source registry | `<config>/pscku/sources.json` | Strict `pscku.sources.v1`; private `0600` regular file in private `0700` directory; no symlinks; atomic locked writes. |
| Registry lock | `<config>/pscku/sources.json.lock` | Persistent `0600` advisory sidecar lock for registry writes. |
| Durable state root | `<state>/pscku/v1/` | Private `0700` directories/files per pscku rules. |
| Source state | `<state>/pscku/v1/sources/<id>.json` | Strict `pscku.source.state.v1` accepted manifest/signature blobs, revision, and config fingerprint; created/updated on successful online external load; removed by `source remove` after exact-ID confirmation; protected read-only by `repair --cache-maintenance`. |
| Per-source locks | `<state>/pscku/v1/locks/source-<id>.lock` | Shared persistent `0600` lock used by `source add`/`remove`/`enable`/`disable` and online external state/cache commits (bounded 2-second wait; busy/cancellation is `environment.lock_busy`; never unlinked). Online commits additionally take `<cache>/pscku/v1/.lock`. Repair accepts and validates an optional legacy/known `<state>/pscku/v1/sources/locks/` directory safely. |
| Managed keyring | `<state>/pscku/v1/keyrings/<id>/` | Per-source private `0700` dir/`0600` files, public keys only, no symlinks; managed by fixed `/usr/bin/gpg`. |
| Approvals | `<state>/pscku/v1/approvals/<approval-key>.json` | Strict `pscku.aur.approval.v1` (`0700` dir, `0600` file, no symlinks); `<approval-key>` = lowercase SHA-256 hex of `pkgbase + "\x00" + commit`. Saved once atomically under persistent lock `<approval-key>.json.lock`. |
| Consents | `<state>/pscku/v1/consents/<ref>.json` | `pscku.consent.v1` (`0600`); `source remove` records `source-remove-<id>-<random>.json` (`SOURCE_REMOVE`); approved network builds record `aur-build-network-<random>.json` (`AUR_BUILD_NETWORK`). |
| Operations/pins/state lock | `<state>/pscku/v1/{ops,pins,locks}/` | Operation journal checkpoints/events, pins/leases, and persistent `locks/state.lock` used by repair. |
| Quarantine | `<state>/pscku/v1/quarantine/` | Preserved corrupt state/journal items with reason records from repair. |
| Cache root | `<cache>/pscku/v1/` | Private disposable pscku-owned cache (`0700`; files `0600`/immutable blobs `0400`, no symlinks). Holds accepted external manifest/signature blobs and normalized AUR snapshots at `blobs/sha256/<2-hex>/<62-hex>` (shared content-addressed immutable `0400` blobs), new AUR entries at `entries/aur-rpc/<64hex-key>.json` (`0600`), legacy top-level `entries/<name>.json` (read-compatible only; never created by v0.3 or later and never LRU-evicted), `tmp/pscku-tmp-<32hex>` temps, `locks/entry-<key>.lock` and `locks/blob-<digest>.lock` (persistent `0600`, never unlinked), `quarantine/` (production cache `q-<12hex>-<unixnano>-<8hex>`, legacy 4-hex cache IDs, and repair `q-<16hex>`), `workspaces/` (not pruned by `cache prune`, top-level metadata validated by verify), reserved `git/` (no persistent Git cache, top-level metadata validated by verify), and repair-derived `usage.json` (not pruned by `cache prune`). `.lock` is the persistent cache maintenance/online-commit lock. `cache status`/`cache verify`/`cache prune` inspect or prune only allowlisted pscku cache paths; AUR review/build workspaces are fresh private temporary directories under the OS temporary directory, not under this cache. There is no persistent Git cache, no `cache clear`, and no configurable cache budget/eviction policy. |
| AUR cache entries | `<cache>/pscku/v1/entries/aur-rpc/<64hex-key>.json` | Strict `pscku.cache.entry.v1` records referencing a `pscku.aur.snapshot.v1` blob; `0600` regular single-link euid-owned files in `0700` `entries/aur-rpc`; key/digest lowercase 64-hex; fixed 16 KiB record and 8 MiB combined bounds. euid-0 AUR metadata never creates or rewrites these. |
| Cache locks | `<cache>/pscku/v1/.lock`, `<cache>/pscku/v1/locks/entry-<64hex-key>.lock`, `<cache>/pscku/v1/locks/blob-<64hex-digest>.lock` | Persistent `0600` advisory `flock` locks, owner euid, regular single-link, no symlink/special bits, never unlinked. `.lock` is shared for online reads/offline replay/status/verify/dry-run preview and exclusive for online commit/eviction/real prune/repair cache maintenance; at most one inner entry/blob/state lock is held while the maintenance lock is held. Read-only commands never create lock files. |
| User logs directory | `<state>/pscku/logs/` | Private `0700` real directory owned by the invoking euid with no special bits; the only path root for `logs status|show|purge` and the only location for user structured logs. Existing unsafe layouts fail closed and are never repaired. May be created lazily as `0700` by the logger only for an eligible real mutation; read-only/`logs` commands never create it. |
| User log files | `<state>/pscku/logs/pscku.log`, `<state>/pscku/logs/pscku-audit.log`, and canonical rotations `pscku.log.<N>`/`pscku-audit.log.<N>` (`N` matching `^[1-9][0-9]{0,17}$`) | Regular single-link euid-owned files, exact `0600`, no special bits. Operational stream holds `command.*`, `transaction.*`, `build.*`; audit stream holds `approval.changed` only. Bounded rotation caps: operational 1 MiB/5 files/14 days; audit 256 KiB/4 files/90 days; complete JSONL lines only. Noncanonical/unknown names are preserved untouched. Local, best-effort, not tamper-proof; no telemetry/upload. |
| User log lock sidecars | `<state>/pscku/logs/pscku.log.lock`, `<state>/pscku/logs/pscku-audit.log.lock` | Persistent `0600` regular single-link euid-owned advisory `flock` sidecars with no special bits; never read as log content and never unlinked. Logger waits at most 500 ms per record. Real `logs purge` acquires operational then audit under one aggregate 2000 ms deadline after confirmation, may create missing sidecars as `0600` only then, and releases in reverse order. |
| Helper audit | `/var/log/pscku/helper-audit.jsonl` | Fixed root-owned `0600` file in `0700` directory; mandatory helper audit sink; JSONL schema `pscku.helper.audit.v1`. |
| Build rootfs template | `/usr/lib/pscku/buildroot` | Fixed administrator-provisioned read-only template (`/usr/bin/makepkg`, `/etc/makepkg.conf`, `/var/lib/pacman/local`); never created/modified by pscku. |

Read-only orphan inputs: `remove --orphans` reads host pacman configuration
(`/etc/pacman.conf` and its includes via strict `pacmanconf.LoadStrict`), the
resolved `DBPath` local database (`<DBPath>/local`), configured sync databases
(`<DBPath>/sync/<repo>.db`), and `<DBPath>/local/ALPM_DB_VERSION`; installed and
sync-name metadata are acquired via the exact read-only
`pacman -Qii --color never` then `pacman -Slq --color never` queries and an
fd-based no-follow preflight (no direct local `desc`-file contract is required
by the CLI). Orphan planning writes no pacman local DB/`%REASON%` changes and no
pscku state/cache/lock files, performs no writes, locks, `db.lck` probes, or
directory creation, and exposes no production config-path override seam. User
logs and helper audit remain the existing paths above; only an eligible real
non-empty `remove --orphans` after confirmation/revalidation/elevation request
construction may lazily create the user logs directory for the unchanged four
operational events.

Sensitive/source paths are never passed to the root helper. The helper reads no
user config, registry, keyring, state, cache, or logs; it writes only the fixed
root audit sink and runs pacman against the host's configured pacman policy.

## Security guarantees and v0.5 limitations

### Guarantees implemented in v0.5

All v0.4/v0.3 guarantees remain; v0.5 adds the orphan-cleanup guarantees below
and the orphan-only root/euid supersession.

- **No root orchestration.** Mutating commands refuse euid 0 before side
  effects. The only privileged path is the fixed non-setuid helper launched via
  fixed `/usr/bin/sudo --`. **Orphan-only supersession:** every executed
  `remove --orphans` invocation — including `--dry-run`, zero-candidate no-op,
  and cases with post-syntax operands — refuses euid 0 at validation step 6
  with `policy.root_execution_denied` (exit 5, details exactly
  `{"command":"remove"}`) before environment lookup, path resolution/stat,
  config load, runner/pacman invocation, prompt, or stdin read. The emitter is
  environment-free (no `LookupEnv`, for example no `NO_COLOR`/`TERM` lookup),
  root read-only admission is never used for orphan mode, and root creates no
  logger. Help/version short-circuits still exit 0. Ordinary commands keep prior
  euid rules.
- **Root read-only admission.** euid-0 read-only commands check every existing
  path component (including `/`) for root ownership, no group/world write bits,
  and no symlink; missing descendants are admitted only under already-admitted
  ancestors. Failures return `policy.root_execution_denied` (exit 5) before
  reading file contents or side effects. Root read-only admission is never used
  for `remove --orphans`, including its `--dry-run` (which always refuses euid
  0 as above); ordinary commands retain their prior admission rules.
- **Closed helper grammar.** Helper accepts exactly `install <targets...>` (one
  to 256 targets, optional official `repo/`), `remove <exact names...>`, and
  `full-upgrade` (no operands). It independently rejects raw options,
  `--noconfirm`, paths, URLs, `-U`, leading `-`/`.`, `..`, shell metacharacters,
  duplicates, and over-limit inputs; constructs fixed pacman argv with `--`;
  fixed environment/cwd/absolute binary; no shell. The helper grammar, wire
  format, and audit sink are unchanged in v0.5; `remove --orphans` passes only
  the exact sorted candidate names to the existing `remove` action (no new
  action/request fields) and never adds `-Rs`/`-Rns`/`-Rc`/`--nosave`/
  `--nodeps`/`--dbonly`/`--noscriptlet`/`--noconfirm` or a shell/pipe/stdin
  target.
- **Mandatory fail-closed audit.** The helper writes a bounded pre-launch audit
  record before spawn and refuses to spawn if the audit sink is absent/unsafe or
  cannot be written. It records accepted/denied decisions, validated targets,
  argv digest, exit status/signal, and duration; it never logs secrets or raw
  child output.
- **Interactive-only official mutations.** Real official package mutations
  require stdin and stderr TTYs; no `--noconfirm` path; pacman prompts
  preserved; plan summary and prompts on stderr; JSON stdout kept clean; `--yes`
  only skips pscku's own confirmation after resolution and revalidation. Real
  `remove --orphans` requires interactive stdin+stderr TTYs and rejects
  `--no-input`/non-TTY even with `--yes` or zero candidates; a valid
  zero-candidate plan is a successful no-op with no prompt/stdin/second
  snapshot/elevation/logs. Its deterministic preview is printed to stderr for
  real non-empty plans, `--yes` never answers pacman/`HoldPkg` prompts (default
  **No**) or passes `--noconfirm`, and pacman's default `.pacsave` behavior for
  modified backup files is preserved (pscku never adds `-n`/`--nosave`).
- **Plan binding/revalidation.** `--dry-run` is read-only; `--plan-digest`
  mismatch or context drift before elevation fails `plan.stale` with no
  elevation or fallback. For `remove --orphans`, the plan digest is
  domain-separated from ordinary remove and binds installed snapshot semantics
  (excluding backup state/freshness/offline/dry-run/`--yes`/TTY/keep order and
  duplicates), sync literal names, repository order, `HoldPkg`, config/root/
  DBPath/architecture fingerprints, and policy opt-ins/keep. Supplied-digest
  mismatch (`plan_digest_mismatch`) fails before prompt/second snapshot/
  elevation/logs even for dry-run/no-op; second full snapshot/revalidation
  maps cancellation to `cancelled` (5), failure to `plan.stale`
  (`revalidation_failed`), and drift to `plan.stale` (`plan_context_drift`) with
  no elevation or logging. Dry-run keeps `plan_digest` and non-null mtime-only
  `freshness`; completed output has no `freshness` and no top-level
  `plan_digest`.
- **Orphan protection and fail-closed planning.** `remove --orphans` computes
  unprivileged, deterministic protected-root closure over a complete frozen
  snapshot acquired only through fixed `/usr/bin/pacman` vectors
  `pacman -Qii --color never` then `pacman -Slq --color never` (sanitized
  `LC_ALL=C`/`LANG=C` environment, `cwd` `/`, stdin nil, bounded output/caps and
  10 s per-query/20 s total deadlines, no shell/operands/`--`/refresh/config/
  root/dbpath overrides). Protected roots are explicit (`%REASON%` missing/`0`),
  `--keep`, `HoldPkg` (resolved through strict host config and compiled with the
  conservative orphan fnmatch subset, never hardcoded), and by default foreign
  (literal name absent from configured sync names) and optional-reference
  packages; all version-aware `depends`/`provides` satisfiers are retained and
  `replaces`/`conflicts`/`makedepends`/`checkdepends` are not required edges.
  Candidates are dependency-reason packages outside the closure with
  deterministic `cycle` > `seed` > `cascade` classification and bytewise
  ordering; "foreign" is not AUR detection. Unknown install reasons,
  self-dependencies (including via own `provides`), malformed relation/version/
  provides/self-edge metadata, dependency-preservation violations, derived/
  target/graph caps, unsupported ALPM marker/pacman DB versions, missing/unsafe
  local dir (`local_db_unavailable`), missing/malformed/unsafe marker
  (`local_db_version_invalid`), missing sync dir/configured repo DB or zero
  configured repositories (`sync_repository_missing`), symlinked/non-regular/
  empty sync DB or empty/invalid sync output (`sync_db_unavailable`), and
  preflight `EACCES`/`EPERM` (`environment.permission`, reason
  `orphan_preflight_permission`) all fail closed without a plan
  (self-`provides` alone is harmless; zero-repo/empty-sync never becomes
  all-foreign success even with `--include-foreign`). Strict host pacman
  config (`pacmanconf.LoadStrict`) rejects unmatched `Include` globs, duplicate
  repository sections, non-absolute `DBPath`, empty/missing `Architecture`
  with no host fallback, and invalid/unsupported/over-limit `HoldPkg` patterns
  (`config.syntax`); missing/unreadable host config or loader I/O failure maps
  `config.unreadable` reason `pacman_config_unreadable`. Read-only fd-based
  no-follow preflight checks DB paths and `ALPM_DB_VERSION` with no writes,
  locks, `db.lck` probes, or directory creation. `--root` with `--orphans` is
  rejected at applicability (`usage.unsupported_flag`, 2) and non-host
  `RootDir` (which must be empty or exactly `/`; aliases rejected)/resolved
  root fails `policy.root_override_denied` (5, details
  exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`) before
  any query. No sync refresh, network, pacman DB/`%REASON%` rewrite/`pacman -D`,
  durable requested/keep store, or production config-path override seam exists;
  `--keep` is per-invocation only. Post-audit hardening: every `--keep`
  occurrence is validated before caps/dedup (Unicode Cc/Cf and invalid UTF-8
  fail `usage.invalid_argument`), duplicate package names and HoldPkg pattern
  compilation are deterministic (sorted smallest-duplicate/name order, no input
  mutation), `MaxRelationEntriesTotal` is enforced by snapshot/digest APIs as
  well as selection, satisfier matching is cached per unique
  `(name,constraint)` and bounded by `MaxDependencyMatchWork=67108864`
  (`graph_limit_exceeded`, no plan), strict config syntax maps bare/joined
  `ErrStrictSyntax` with a closed bounded `field` detail, and cancellation is
  rechecked after the first and second plans before dry-run/no-op/confirmation
  or elevation/logs.
- **Read-only official queries.** Fixed `pacman -Ss/-Si/-Q/-Qu` argv, no
  `-Sy`/refresh, no shell, no elevation, literal escaped search matching.
- **Strict local files and locks.** Strict JSON config/registry/manifest/state/
  AUR cache entry/snapshot/approval parsing with size/duplicate/trailing-data
  limits, ownership/mode/no-symlink admission, atomic locked writes, private
  state/keyring/cache permissions, content-addressed immutable blobs, persistent
  advisory locks on local filesystems (shared per-source
  `<state>/pscku/v1/locks/source-<id>.lock`; cache maintenance
  `<cache>/pscku/v1/.lock` with per-entry/per-blob inner locks; online external
  commits hold per-source then exclusive maintenance), and public-key-only
  validation through fixed `/usr/bin/gpg` with sanitized environment and
  isolated verification homedir. Repair cache maintenance safely validates the
  optional legacy/known `<state>/pscku/v1/sources/locks/` directory (`0700`,
  owner-only, regular `0600` `source-<valid-id>.lock` entries only) and fails
  closed on unexpected or insecure entries.
- **Disposable advisory AUR metadata cache.** `aur search`/`aur info` cache only
  successful, schema-valid, non-empty normalized snapshots (name, pkgbase,
  version, description) under canonical SHA-256 keys; empty results, errors, and
  transport failures are never cached, and cached metadata never authorizes
  review, approval, build eligibility, installation, or trust. Online reuse is
  bounded by a fixed 300-second TTL and clock-rollback checks; only
  transport-only failures may fall back to an existing valid stale entry
  (`offline:false, stale:true`, old `fetched_at`, no rewrite/touch); non-
  transport failures never fall back. Offline replay and euid-0 no-cache-write
  mode make zero cache/state/lock writes; read-only cache views and offline
  replay are fd-bound (`O_NOFOLLOW`, single fd validate/hash/decode), canonical
  blobs are `0400` euid-owned single-link, and entries are `0600` in `0700`
  directories. Online commits publish blobs before entries under the exclusive
  maintenance lock and enforce fixed 16 KiB record, 8 MiB entry, and 256 MiB
  class caps with deterministic AUR-only LRU eviction; online eviction never
  deletes blobs or legacy/external entries. euid-0 online AUR metadata runs in
  no-cache-write mode (read-only reuse/live fetch only). `aur review`/`build`/
  `install` never read, write, or fall back to this cache.
- **Explicit bounded cache lifecycle.** `cache status` and `cache verify` are
  read-only and zero-write and never read config/registry/state or create locks;
  `cache verify` validates top-level metadata of `workspaces/`, `git/`, `tmp/`,
  and `quarantine/` without descending their contents or counting them toward
  verify scan limits/findings. `cache prune` (real and `--dry-run`) takes a
  bounded read-only state-reference snapshot and may shared-open existing state
  `locks/state.lock` read-only, releasing it before cache scanning, but never
  writes/modifies/deletes state/approvals/consents/keyrings/source state.
  `cache status`/`verify`/`prune` read cache areas and open an existing cache
  `.lock` shared read-only only if present. `cache verify` fully rehashes within
  1 GiB/10,000-entry/depth-16 bounds and reports bounded `cache.corrupt` findings
  (max 256, sanitized relative paths, closed codes) or `incomplete_scan:true`;
  ordinary reads/verify never quarantine. `cache prune --dry-run` is a
  no-prompt, no-write preview. Real `cache prune` refuses euid 0 (including
  `--dry-run`), requires interactive stdin+stderr TTYs without `--no-input`,
  previews and prompts default **No** on stderr, accepts no `--yes`, and aborts
  `cancelled`/`plan_changed` if the replanned items changed under the exclusive
  lock before deleting anything. Immediately before unlink it revalidates leaf
  identity/type/mode/owner/nlink/size/content digest plus allowlist; drift/swap
  aborts `plan_changed` (unsafe layout `environment.permission`) and vanished
  confirmed items are skipped with an actual summary. It removes only
  allowlisted temp (`pscku-tmp-<32hex>`, preserving `db.lck`/unknown),
  quarantine (`q-<12hex>-<unixnano>-<8hex>` production and legacy 4hex, or
  repair `q-<16hex>`), corrupt recognized entry metadata/symlinks,
  unreferenced non-state-protected canonical `0400` orphan blobs, and
  LRU-evicted AUR entries to cap; it preserves state/approvals/consents/
  keyrings/source state, workspaces/git/locks/`.lock`/`usage.json`/unknown
  names/noncanonical or unsafe blobs, and never follows symlinks. Prune/repair
  share read-only state-reference protection and fail closed on corrupt/unsafe
  state.
- **Cache privacy.** Raw request terms, raw target lists, request URLs, query
  strings, headers, and raw upstream packets never appear in entry metadata,
  filenames, lock names, snapshot metadata/request fields, quarantine reasons,
  lifecycle outputs, verify findings, cache/store errors, transport errors, or
  warnings. Normalized snapshots inherently contain returned `name`, `pkgbase`,
  `version`, and `description` values; for `info`, queried names may equal
  returned names/pkgbases so the target list can be inferred. Immediate command
  success/errors may include v0.2-compatible validated operands/returned names,
  but offline/cache/transport errors do not echo query terms/targets/URLs or raw
  transport text. Cache keys hash low-entropy terms and are not cryptographic
  secrecy against an attacker who can read the cache and brute-force terms.
- **External source integrity.** Signed-manifest v1 verification over exact raw
  bytes with configured full fingerprints; no automatic key fetch, TOFU, or
  unsigned mode; rollback/equivocation/config-change rejection; HTTPS-only
  SSRF-bounded fetching with no redirects and pinned validated addresses;
  contained local-directory references; bounded metadata parsing/limits;
  loader-identical location grammar; artifact filename extension allowlist
  shared with build output validation; offline replay re-verifies state/cache
  consistency, performs no state/cache/lock writes, and labels offline/stale.
- **AUR review gate.** Fresh controlled Git workspace (no shell, no hooks/
  submodules/protocols except HTTPS, no credentials, bounded outputs/timeouts,
  exact commit verification, no persistent cache); validation of tree paths/
  modes/sizes and `.SRCINFO` pkgbase match (oversized tree/blob output limit
  overflows map `verification.failed` with diagnostic
  `planner.review.unsafe_tree`); complete file/diff/risk presentation
  over stdin+stderr TTY; exact literal `approve` required; durable approval
  record binds exact pkgbase/commit and per-file path/mode/SHA-256; prior
  diffs/warnings bounded and fail-closed; JSON stdout kept envelope-only.
- **AUR build gate/sandbox.** Builds require a valid approval for the exact
  commit and materialized file set; fixed `/usr/bin/bwrap` and fixed
  `/usr/lib/pscku/buildroot`; unprivileged fresh workspace; namespaces,
  capability drop, no-new-privs, new session, parent-death, seccomp cBPF
  deny-list on fd 3, private tmpfs mounts, fixed sanitized environment,
  read-only rootfs overlay, network disconnected by default (`--unshare-net`),
  per-build `--allow-network` requires interactive stdin+stderr TTY consent
  recorded before execution; `.SRCINFO` build/check dependency diagnostics
  against the provisioned rootfs without auto-install; fixed makepkg args with
  no install/syncdeps/noconfirm/bypass flags; wall-clock timeout/process-group
  kill; bounded artifact validation against the shared extension allowlist
  (`.pkg.tar` plus `.gz/.bz2/.xz/.zst/.lzo/.lrz/.lz4/.lz/.Z`) with regular-file/
  no-symlink checks; temp cleanup; no installation.
- **Default-on local structured logging.** Eligible real mutations emit
  best-effort local JSONL records only under the resolved user
  `<state>/pscku/logs` directory (operational `pscku.log`, audit
  `pscku-audit.log`) with `0700`/`0600` private modes, canonical positive-decimal
  rotations, and persistent lock sidecars. Fixed caps: operational 1 MiB/5
  files/14 days; audit 256 KiB/4 files/90 days; record 16 KiB, field 1 KiB, 16
  attributes, 16 array items; 500 ms per-record lock wait; 1024-entry retention
  scan. Logging is lazy (no logger or logs/state directory before eligibility),
  allowlisted-field-only (raw argv/operands/target names, paths, URLs, source
  IDs, errors, child output, package contents, and secrets are never logged),
  default-on with no config/env/CLI switch, and non-fatal (failures swallowed,
  no retry/recursion/fallback/warning, no change to exit status, output,
  prompts, plan digests, locks, or mutation results). v0.5 keeps the schema,
  events, fields, and `MaxAttributes` unchanged and makes only successful real
  non-empty `remove --orphans` plans (after confirmation, second-snapshot
  revalidation, and elevation request construction) eligible on the existing
  official-remove path: four events (`command.start`, `transaction.start`,
  `transaction.finish`, `command.finish`) with `operation:"remove"`,
  `backend:"pacman"`, `target_count` equal to the exact final helper operand
  count, and no package/keep/foreign/optional names; `--dry-run`, zero-candidate
  no-op, euid-0/root/offline/TTY refusals, pre-boundary failures, declined
  confirmations, and stale/drifted plans emit nothing and create no logs/lock
  artifacts; post-boundary helper failures/cancellations emit finish events
  once each with existing mapping. The helper audit sink remains separate and
  unchanged, and root invocations never read/write user logs. No telemetry, diagnostics bundle, crash upload, log export/streaming,
  or build-log retention exists (`build.finish.log_retained` is always false).
- **Bounded logs inspection and purge.** All executed `logs status|show|purge`
  commands (including `logs purge --dry-run`) refuse euid 0 before any
  environment/path/scan/lock/prompt/stdin access; they accept only common
  presentation flags plus `--dry-run` on `logs purge`, reject all other known
  flags as `usage.unsupported_flag`, and never load config/profile/offline
  environment, read state/cache/registry content, use network/elevation, or
  write structured logs for themselves. `logs status` is metadata-only and
  zero-write with a 1024-entry scan bound (truncated success with lower-bound
  counts, saturated byte sums). `logs show` is zero-write and rejects untrusted
  malformed/noncanonical records with `logs.corrupt` (closed reasons, exact
  record/directory details, no rejected content echoed), displaying at most
  512 records/8 MiB with honest truncation. `logs purge --dry-run` is zero-write
  and never prompts; real `logs purge` requires interactive stdin+stderr TTYs
  and default-No confirmation (no `--yes`), validates layout and ownership
  (unsafe `0700`/`0600`/symlink conditions fail closed), plans only recognized
  active/canonical-rotation log files without parsing JSONL content, hashes
  planned leaves within 64 MiB preview and independent 64 MiB under-lock
  budgets (total <=128 MiB), acquires operational-then-audit stream locks
  under one 2000 ms aggregate deadline only after confirmation (creating
  missing `0600` sidecars only then and never unlinking them), revalidates
  directory/leaf identity/size/digest before each unlink, preserves unknown/
  noncanonical entries and lock sidecars, stops on drift/swap with
  `cancelled`/`plan_changed`, and never reports partial progress as success.
- **Offline/security refusals.** Offline official mutations (including real
  `remove --orphans`) fail `offline.refused` (3); `remove --orphans --dry-run
  --offline` uses existing local/sync DBs read-only with no refresh/network;
  real mutations with `--root` fail `policy.root_override_denied` (5), while
  `--root` with `--orphans` is always `usage.unsupported_flag` (2) at
  applicability step 4; raw `RootDir` must be empty or exactly `/` (aliases rejected) and non-host `RootDir`/resolved root fails
  `policy.root_override_denied` (5, reason `alternate_root_unsupported`);
  unsupported external/pacman-repo selections fail
  `policy.source_unsupported`; `aur install` fails
  `policy.verified_staging_unavailable`; offline AUR metadata replay is
  read-only zero-write and fails `offline.metadata_unavailable` on
  missing/corrupt entries; cache and logs commands reject `--offline` and never
  load config/profile/offline env; real `cache prune`, `cache prune --dry-run`,
  real `logs purge`, `logs purge --dry-run`, all `logs.*`, and every executed
  `remove --orphans` (including `--dry-run`) refuse root; repair only touches
  pscku-owned state/cache after explicit confirmation and protects
  source-state-referenced and valid AUR-entry-referenced blobs.
- **Secret and output hygiene.** No password flags/fields or askpass/`sudo -S`
  handling; stdin is never used as package/config/source input; JSON errors are
  bounded/sanitized without raw child stderr; `source remove` requires exact
  typed ID confirmation; review presentation escapes controls; diagnostics
  redact secret-like fields; build child stdout/stderr is discarded.

### Honest v0.5 limitations and non-guarantees

- **Orphan cleanup limitations.** `remove --orphans` is advisory/unprivileged
  planning, not a live transaction or root verification: it cannot prove
  filesystem permissions, scriptlets/hooks, per-file `.pacsave` outcomes, or
  pacman's final prepared list; pacman remains final authority for prepare/
  commit checks, locks, signatures, and `HoldPkg` prompts (default **No**), and
  no rollback/atomicity is claimed. Protected roots cover explicit, `--keep`,
  `HoldPkg`, and by-default foreign/optional packages; `--include-foreign`/
  `--include-optional` relax only those protections. "Foreign" means a literal
  name absent from configured sync DBs, not AUR detection, and optional
  protection can require a later cleanup pass after removing an optional owner.
  There is no persisted requested/keep set (`--keep` is per-invocation only),
  no `pacman -D`/`--asexplicit` or `%REASON%` rewrite, and users must manage
  permanent explicit status separately. Sync DBs are never refreshed; freshness
  is inferred only from existing sync-DB file mtimes and is advisory, with no
  guarantee mtime reflects actual repository state; stale/missing sync DBs can
  misclassify native/foreign packages, while missing/unsafe local DB,
  missing/malformed marker, missing configured repo DB, symlinked/non-regular/
  empty sync DB, zero configured repositories, and empty/invalid sync output
  fail closed with the exact `source.unavailable` reasons
  (`local_db_unavailable`/`local_db_version_invalid`/
  `sync_repository_missing`/`sync_db_unavailable`), never all-foreign success.
  Preflight `EACCES`/`EPERM` maps `environment.permission` reason
  `orphan_preflight_permission`. Unsupported future ALPM marker/pacman DB
  versions fail closed as `local_db_unavailable`; the research baseline is pacman
  7.1.0/libalpm 16. Unknown install reasons, self-dependencies (including via
  own `provides`), malformed relation/version/provides/self-edge metadata, and
  dependency-preservation invariant violations are fail-closed blockers
  (`installed_reason_unknown`/`installed_metadata_invalid`/
  `dependency_preservation_failed`); self-`provides` alone is harmless.
  Candidate/derived/graph caps fail closed rather than truncating (256 distinct
  keep entries/64 KiB raw keep bytes; 256 targets/64 KiB target bytes; graph/
  output caps; unsupported/over-limit `HoldPkg` patterns), so larger orphan
  sets require explicit ordinary removals in batches. No `--recursive`,
  `--no-save`, `--nosave`, `--noconfirm`, `-Rs`/`-Rns`/`-Rc`/`--nodeps`/
  `--dbonly`/`--noscriptlet`, shell/pipe/stdin target, sync refresh, network
  classification, or root read-only orphan access exists; euid 0 is always
  refused (including dry-run), `--root` is rejected with `--orphans`, and
  alternate/host-root config is denied. The default test suite is hermetic and
  requires no native arm64 runtime, live pacman transaction, or live-host run;
  built-binary E2E covers only help/version, pure usage/grammar errors, and
  refusals requiring no host config access; no production config-path seam is
  added for tests.
- **Official-only mutations.** `install`, `remove`, and `upgrade` operate only
  on configured official repositories. Local package files, AUR packages, and
  external artifacts cannot be installed. There is no `-U` helper action and no
  verified staging; `aur install` always fails
  `policy.verified_staging_unavailable`, and external artifact download/install
  is unimplemented.
- **External sources are metadata-only.** Signed manifest v1 `search`/`info`
  works, but there is no package artifact download, artifact archive/signature
  verification, planner/dependency metadata, or installation. `pacman-repo`
  sources are rejected. Manifest `description` is `null`; cache lifecycle is
  limited to explicit `cache status|verify|prune` and
  `repair --cache-maintenance`, with no generic artifact cache, `cache clear`,
  or configurable budget/eviction policy.
- **AUR metadata cache is disposable and advisory only.** `aur search`/`aur
  info` cache normalized metadata under fixed limits (300-second online TTL,
  256 MiB class cap, 8 MiB per entry, 16 KiB entry record). Cached metadata
  never establishes review, approval, build eligibility, an installation
  source, or trust, and deleting the cache changes no durable state. Cache keys
  hash low-entropy query terms and are not cryptographic secrecy; snapshots
  contain returned names/pkgbases/versions/descriptions, and for `info` the
  queried target list may be inferable from returned names. There is no
  negative/error/empty cache, no conditional HTTP/ETag caching, no artifacts,
  and no offline review/build.
- **No persistent AUR Git cache.** `aur review` and `aur build` fetch exact
  commits into fresh temporary workspaces and remove them on exit; offline
  review/build fail `source.unavailable`. Network is required every time.
- **Build sandbox resource limits are partial.** v0.4/v0.5 use namespaces,
  capability drop, seccomp **deny-list** (not allow-list), private tmpfs,
  fixed rootfs overlay, a 30-minute timeout, process-group kill, and output/
  artifact size/count caps. Seccomp filters are compiled only for `amd64` and
  `arm64`; other architectures fail `sandbox.unavailable`. There is **no cgroup
  CPU/memory/PID enforcement** (cgroup v2 presence is only probed). A kernel/
  namespace/seccomp escape is out of scope of these controls.
- **Build rootfs is administrator-managed.** `aur build` requires
  `/usr/lib/pscku/buildroot` with `/usr/bin/makepkg`, `/etc/makepkg.conf`, and
  `/var/lib/pacman/local` metadata containing build/check dependencies. pscku
  never creates/updates the rootfs or auto-installs dependencies.
- **Build logs and artifacts are not retained.** Child stdout/stderr is
  discarded (logs are not streamed or retained), temporary output is removed on
  exit, and only artifact metadata (`filename`, `sha256`, `size`) is reported.
  Structured `build.finish` records carry `log_retained:false` and metadata
  only. Build success reports metadata only; it never stages artifacts for
  installation.
- **Residual temporary artifacts (L1/L2).** Isolated GPG verification uses
  fresh private `O_EXCL` temporary artifacts in the OS temporary directory: a
  `0700` verification homedir with `0600` copied public ring/input files (the
  managed keyring itself remains under `<state>/pscku/v1/keyrings/<id>/`). The
  build runner writes its compiled cBPF seccomp filter to a fresh `0600`
  `O_EXCL` temp file there. All are removed after use. This preserves offline
  zero-write for pscku state/cache/locks, but these temp artifacts are not under
  state/cache v1 and therefore rely on OS temp-directory privacy/cleanup plus
  the enforced private modes/no-follow checks. Existing limits also
  remain: no cgroup CPU/memory/PID enforcement beyond
  namespaces/tmpfs/timeout/artifact caps (cgroup v2 presence is probed only),
  no persistent Git cache, no external-artifact or AUR installation, seccomp
  deny-list only for `amd64`/`arm64`, administrator-provisioned build rootfs,
  and no build log streaming/retention.
- **No unattended mutations and no `--noconfirm`.** Official non-TTY/piped/
  `--no-input` mutations (including real `remove --orphans` even with `--yes`
  or zero candidates) fail closed; `aur review` and network-enabled builds
  require interactive TTYs; `source remove` and `repair` require typed/explicit
  confirmations; real `cache prune` and real `logs purge` require interactive
  stdin+stderr TTYs without `--no-input`, prompt default **No**, and reject
  `--yes`; `aur build` non-network still requires a pre-existing valid approval
  and rootfs. There is no config key or flag to enable unattended mutation or
  auto-approve review/network/prune/logs-purge consent, no implicit
  `--noconfirm`, and `--yes` never answers pacman/`HoldPkg` prompts.
- **No password/askpass/GUI/desktop integration.** Only fixed system sudo is
  used by the production CLI; `doas`/`pkexec` support exists only inside the
  internal elevation library and is not selectable through v0.5 config/CLI.
  There is no askpass, `zenity`, `kdialog`, `sudo -S`, or notification behavior.
- **No helper/rootfs/policy automation.** `make` does not install the helper or
  CLI, does not create the build rootfs, does not write sudoers/polkit/doas
  policy, and pscku never edits those files. Administrators must install
  root-owned `0755` non-setuid helper, configure narrow sudo policy, and
  provision the rootfs manually. `doctor` verifies helper path/permissions but
  not sudo policy or build rootfs.
- **No rollback or package-content sandbox.** Official package scripts, hooks,
  and maintainers' code run with package-manager privileges and can modify the
  system. pscku preserves pacman's configured signature/hook policy but makes no
  hook-security claim, no transactional rollback guarantee, and no guarantee
  about `.pacnew` or reboot effects.
- **Local state/logs are not tamper-proof.** Same-UID users can modify, delete,
  or read user-owned files, including structured log files. Locks assume a
  local filesystem. The helper audit sink is root-owned but still depends on
  host filesystem/log integrity. Structured logs are structural/allowlisted
  operation records, not an immutable or authenticated audit trail; there is no
  hash chain, signature, secure erase, backup/snapshot cleanup, or guaranteed
  delivery.
- **Structured logging is best-effort and omitted in many cases.** Eligible
  mutations only: help/version, read-only commands, `--dry-run` (including
  `remove --orphans --dry-run`), all `cache.*` and `logs.*`, `aur install`,
  zero-candidate orphan no-op plans, euid-0 invocations, pre-boundary
  failures/refusals/cancelled confirmations, and skipped logger sessions write
  nothing and create no logs directory or lock artifacts. Successful real
  non-empty `remove --orphans` uses the unchanged four events/schema and logs no
  package/keep/foreign/optional names; `target_count` is the exact final helper
  operand count. Logging is also skipped non-fatally when
  state/logs paths are unavailable or unsafe, the logger factory fails, a
  retention scan sees more than 1024 entries, or sink/lock/rotation/fsync/
  validation fails. Per-record lock contention beyond 500 ms drops the record;
  fsync/short-write failures may leave partial bytes; a corrupt trailing record
  blocks later writes until fixed externally; multi-step rotation/retention is
  not crash-atomic; rotation caps discard older records; noncanonical
  rotation-like names are never cleaned. There is no retry, warning, buffer,
  fallback location, delivery guarantee, config/env/CLI switch, telemetry,
  diagnostics bundle, crash upload, log export, or build-log retention.
  `approval.changed` records only newly created durable AUR review approvals;
  idempotent returns emit nothing. Records omit target names, source IDs/
  paths/URLs, raw child output, error text, and payloads, and are not a
  substitute for pscku errors, operation journals, approvals, or pacman logs.
- **Logs inspection/purge limitations.** `logs status` never reports content
  corruption; its 1024-entry truncation returns lower-bound counts. `logs show`
  stops at 512 returned records/8 MiB, applies only a bounded one-line lookahead,
  and does not detect corruption beyond the stop point; it performs no semantic
  redaction of schema-valid values and can display arbitrary allowlisted values
  from a malicious schema-valid file. `logs purge` never parses JSONL content
  (layout-valid corrupt files are purgeable); preview and under-lock
  revalidation each hash at most 64 MiB (total <=128 MiB), rejecting larger
  files/budgets rather than hashing unboundedly; real purge is not crash-atomic
  and can leave persistent created lock sidecars and partial removals after
  mid-execution drift/unlink/fsync failure, never reported as success (retry is
  idempotent). Unlinked data is not securely erased; files already rotated
  away, copied, backed up, snapshotted, or held open by other processes are
  outside purge's control. Unknown/noncanonical entries and lock sidecars are
  never removed. `logs status`/`show`/`purge --dry-run` acquire no locks and
  may observe concurrent writer activity; purge locks only after confirmation,
  so concurrent changes yield `plan_changed`. `logs show` structural-only
  display is not an authenticity or tamper-evidence check.
- **Residual upstream race:** if cancellation or timeout coincides with child
  exit, os/exec may invoke the cancellation callback after the child has been
  reaped. The best-effort process-group SIGKILL to -PGID could therefore
  theoretically signal a recycled PID/PGID. Normal exits do not signal the
  process group. Eliminating this requires kernel process-group handles or
  custom reap sequencing outside the current bounded runner design.
- **No network deployment.** The build/release script only creates local
  `dist/` artifacts and checksums; it neither pushes, publishes, deploys,
  signs, nor reads credentials. CI runs `make fmt-check`, `make vet`, tests,
  race tests, `PSCKU_VERSION=0.5.0` version assertions, build, and checksum
  verification only (no push, publish, deploy, or credentials).
- **Build metadata note.** The compiled default is `0.5.0`, but an untagged
  local `make build` reports the described version or `0.5.0-dev` unless
  `PSCKU_VERSION=0.5.0` is set (or a matching clean `v0.5.0` tag exists). See
  [building](#building-testing-and-release-metadata).

## Troubleshooting

- **`policy.unattended_unsupported` (exit 5) on official mutation:** run
  `install`, `remove`, or `upgrade` from an interactive terminal with both
  stdin and stderr attached to a TTY, without `--no-input`/pipes. This applies
  to real `remove --orphans` even with `--yes` or zero candidates; use
  `--dry-run` for non-interactive previews (still euid-unprivileged only).
- **`elevation.unavailable` (exit 3):** confirm `/usr/lib/pscku/pscku-helper`
  and `/usr/bin/sudo` exist at the fixed absolute paths and are executable;
  confirm the helper path is not a symlink and has mode `0755`/root-owned.
- **`elevation.denied` (exit 5):** sudo authentication/policy denied the
  request. Verify `/etc/sudoers.d/pscku` with `visudo -cf` and ensure it names
  only `/usr/lib/pscku/pscku-helper`.
- **`helper.rejected` (exit 5):** the helper rejected the request grammar or
  audit sink failed closed. Check `/var/log/pscku` is root-owned mode `0700` and
  `helper-audit.jsonl` is root-owned `0600`; inspect recent audit records.
- **`plan.stale` (exit 5):** resolved plan changed between preview/confirmation
  and elevation (or `--plan-digest` did not match). Re-run `--dry-run` and use
  the new digest/plan. Orphan mode reasons are `plan_digest_mismatch`
  (supplied digest, including dry-run/no-op, before prompt/second snapshot/
  elevation/logs), `revalidation_failed` (second snapshot acquisition/validation
  failure), and `plan_context_drift` (second-digest drift), all with no
  elevation/logging; context cancellation maps `cancelled` (5).
- **`policy.root_execution_denied` (exit 5):** do not run pscku with `sudo`.
  Run the CLI as an unprivileged user; only the helper is elevated by sudo.
  This also applies to `source`, `aur`, `repair`, `cache prune` (including
  `cache prune --dry-run`), every executed `logs.*` command including
  `logs status`, `logs show`, and `logs purge --dry-run`, and **every executed
  `remove --orphans` invocation including `--dry-run`, zero-candidate no-op,
  and post-syntax operand cases**. Orphan-mode refusal occurs at validation step
  6 with details exactly `{"command":"remove"}` before environment lookup, path
  resolution/stat, config load, runner/pacman invocation, prompt, or stdin read;
  its emitter is environment-free (no `NO_COLOR`/`TERM`/`LookupEnv`), never uses
  root read-only admission, and root creates no logger. `logs.*` root refusal
  happens before any environment/path lookup, stat/scan, lock, prompt, or stdin
  read and does not use root read-only path admission. For an euid-0 read-only
  invocation of other commands (`search`, `info`, `doctor`, `source list`, `aur
  search/info`, `cache status/verify`, etc.), every existing component of
  accessed paths must be root-owned, not group/world-writable, and not a
  symlink; missing descendants are admitted only under already-admitted
  ancestors. `cache status`/`verify` check cache paths only and never
  config/state paths. Under euid 0, online AUR metadata runs in
  no-cache-write mode without creating cache/state/lock files; if it cannot use
  root-owned cache paths it fails closed.
- **`remove --orphans` reports no changes/no-op:** a valid complete snapshot
  with zero candidates returns success (exit 0) with `orphans.no_op:true`. Dry-run
  shows `requires_confirmation:false`, deterministic `plan_digest`, non-null
  mtime-only `freshness`, and empty candidates; real invocation returns
  `completed:true`, empty `changes.removed`, and no `freshness`/top-level
  `plan_digest`. Human output is exactly
  `remove --orphans plan <plan_digest>` followed by
  `no orphan candidates; nothing to remove`; no prompt, stdin read, second
  snapshot, helper/elevation call, or logs occur. Applicable stale/opt-in/hold
  warnings may still appear; `remove.backup_files` never appears on a no-op; a
  mismatched `--plan-digest` still fails `plan.stale`.
- **`remove --orphans` fails `source.unavailable` (exit 3):** `-Qii` failure
  maps `local_db_unavailable`; `-Slq` failure maps `sync_db_unavailable`;
  missing/unsafe local dir maps `local_db_unavailable`; missing/malformed/unsafe
  `ALPM_DB_VERSION` marker maps `local_db_version_invalid`; valid unsupported
  ALPM marker/pacman DB version maps `local_db_unavailable`; missing
  `<DBPath>/sync` or missing configured repo DB maps `sync_repository_missing`;
  symlinked/non-regular/empty sync DB maps `sync_db_unavailable`; configured
  repos with empty/invalid `-Slq` output map `sync_db_unavailable`; zero
  configured repositories map `sync_repository_missing`. Preflight
  `EACCES`/`EPERM` maps `environment.permission` (3) reason
  `orphan_preflight_permission`; clean-stderr malformed `-Qii`/`-Slq` output
  maps `policy.refused` (5) reason `installed_metadata_invalid`. These checks
  fail closed and never yield all-foreign success, even with
  `--include-foreign`; ensure `/usr/bin/pacman` exists, the strict host pacman
  config is valid, and configured sync DBs exist (pscku never refreshes them).
  Caller cancellation maps `cancelled` (5).
- **`remove --orphans` fails `policy.refused` (exit 5):** exact reason identifies
  the blocker: `installed_metadata_invalid` (corrupt/malformed `-Qii` output,
  malformed relation/version/provides/self-edge, unsupported matching, or a
  self-dependency including via own `provides`), `installed_reason_unknown`
  (install reason is not missing/`0`/`1`, never treated as dependency or
  protected success), `dependency_preservation_failed`,
  `graph_limit_exceeded` (derived/output/graph/HoldPkg-match work cap), or
  `target_limit_exceeded` (>256 candidates/>64 KiB target bytes before dry-run
  success/confirmation/elevation/logs). All blockers produce no plan/no
  mutation/no logs. Self-`provides` without self-dependency is harmless; repair
  the package DB metadata externally and re-run; pscku never rewrites
  `%REASON%` or guesses.
- **`remove --orphans` strict config or preflight failures (exit 3):**
  `config.syntax` covers strict `pacmanconf.LoadStrict` parse/validation
  failures: unmatched `Include` globs, duplicate repository section names,
  non-absolute explicit `DBPath`, empty/missing `Architecture` (no host
  fallback), and invalid/unsupported/over-limit `HoldPkg` patterns (>64
  patterns, >256 bytes per pattern, >4096 total pattern bytes, or unsupported
  fnmatch syntax). Missing/unreadable host pacman config files or loader I/O
  errors map `config.unreadable` (3) reason `pacman_config_unreadable`.
  `environment.permission` reason `orphan_preflight_permission` indicates
  `EACCES`/`EPERM` on required DB paths; missing/unsafe preflight
  paths/marker/sync DBs map `source.unavailable` reasons above.
  `environment.missing_tool` indicates missing fixed `/usr/bin/pacman` or nil
  runner. Preflight is read-only and never creates paths, takes locks, or
  probes `db.lck`; fix ownership/modes/config externally.
- **`remove --orphans` confirmation/stream edge cases:** if stderr is nil/
  unavailable to the confirmation prompt writer, real confirmation fails closed
  with `consent.required` (exit 5) without panic, stdin read, elevation, or
  logging. Context cancellation is rechecked after the first plan (preventing
  dry-run/no-op/confirmation side effects) and after the second revalidation
  plan (preventing elevation/logging). An effective-offline refusal preserves
  warnings produced before the failure (for example `config.user_layer_skipped`)
  in the failure envelope; other pre-planning failures keep `warnings:[]`.
- **Held package prompt during `remove --orphans`:** a dependency package matching
  resolved `HoldPkg` is protected and shown in `hold exclusions`, protected
  `reasons` includes `hold`, and warning `remove.hold_excluded` is emitted.
  During real execution pacman's own `HoldPkg` prompt (default **No**) remains
  final; `--yes` cannot answer it or pass `--noconfirm`. To allow a deliberately
  held package, adjust host pacman `HoldPkg` policy externally or manage that
  package explicitly (do not bypass by editing pscku state).
- **Foreign/optional packages are not removed by default:** foreign (literal
  name absent from configured sync names; not AUR detection) and packages
  matching installed `optdepends` are protected roots by default. Opt in with
  `--include-foreign`/`--include-optional`, which emit warnings
  `remove.include_foreign`/`remove.include_optional` (and human `opt-in:` lines)
  and relax only those named protections; other roots/closure remain. Optional
  protection can require a later cleanup pass after removing an optional owner.
  Stale sync data emits `metadata.stale` (`pscku: warning: <message> [<code>]`)
  and never triggers refresh.
- **`--keep` errors or duplicates during `remove --orphans`:** `--keep` is
  repeatable exact-installed-name protection, per-invocation only. Duplicates
  validate first then deduplicate (`keep` in JSON is sorted unique). Empty or
  control-containing values are `usage.invalid_argument` (parser option
  validation for empty/NUL/C0/DEL controls; validation step 9 for Unicode
  Cc/Cf control/format characters and invalid UTF-8); malformed names are
  `usage.invalid_target` with `{"option":"--keep","value_index":<1-based keep
  occurrence>}`; a separate-form value beginning with `-` is
  `usage.missing_argument`; uninstalled names are `package.not_found` (4) with
  `{"operation":"remove","targets":[<sorted missing keep names>]}`. Raw caps
  >1024 occurrences or >256 distinct names fail `usage.invalid_argument` with
  `{"option":"--keep","reason":"too_many_values"}`; >64 KiB total raw value
  bytes before dedup fails with reason `value_bytes_exceeded`.
- **Orphan preview/plan changed or digest mismatch:** `plan.stale` (5) reasons
  `plan_digest_mismatch`/`revalidation_failed`/`plan_context_drift`; no
  elevation/mutation/logs occur. Re-run `--dry-run`, inspect the exact preview
  (including `protected (0):` when zero protected; no placeholder row), and use
  the new `plan_digest`. `planner.orphan.*` diagnostics are internal and never
  user-facing; warnings use `pscku: warning: <message> [<code>]` and fixed order
  `metadata.stale`, `remove.include_foreign`, `remove.include_optional`,
  `remove.hold_excluded`, `remove.backup_files` (last, non-no-op only).
- **`.pacsave` / backup metadata during `remove --orphans`:** the advisory
  `backup:` preview line and `remove.backup_files` warning appear on every
  non-no-op plan regardless of backup state; `[unreadable]` backup status is
  accepted and graph-inert (excluded from digest). Modified backup files follow
  pacman's default `.pacsave` retention; unchanged backup files are removed
  normally. pscku does not add `-n`/`--nosave` and does not inspect file-level
  backup outcomes, so pacman's result is authoritative.
- **`remove --orphans --root` or alternate-root denial:** `--root` combined with
  `--orphans` is always `usage.unsupported_flag` (exit 2) at validation step 4
  with command `"remove"` and option `"--root"` for both dry-run and real,
  before euid/config/alternate DB access; parser syntax/duplicate errors are
  earlier. After config resolution, raw `RootDir` must be empty or exactly `/`
  (alias forms such as `//`, `/.`, `/./`, `/tmp/..` are rejected) and any
  resolved root other than host `/` (`HOST` identity, `RootPath == "/"`,
  `AllowsHostMutation == true`) fails `policy.root_override_denied` (exit 5)
  with details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}` before any
  query. Orphan cleanup only runs against the host root.
- **`remove --orphans --recursive` / `--no-save`:** both remain
  `usage.unknown_flag` (exit 2) everywhere, including with `--orphans`; no
  recursive expansion, `-Rns`/`-Rc`, `--nosave`, or `--noconfirm` exists. Use
  explicit ordinary `remove <pkg>...` or repeated orphan dry-runs/cleanup
  passes instead.
- **`remove --orphans` fails `offline.refused` (exit 3):** real orphan
  execution with CLI `--offline` (pre-config gate) or effective config/
  `PSCKU_OFFLINE` offline (post-config gate) is refused. `remove --orphans
  --dry-run --offline` is allowed and read-only over existing local/sync DBs
  with no sync refresh/network; stale/unknown sync metadata emits
  `metadata.stale` advisories, and zero-repo/empty-sync/corrupt-input checks
  still fail closed.

- **`config.permission` / `config.unreadable` (exit 3):** ensure pscku
  config/registry files are regular, not group/world-writable, owned by root
  (system) or your UID (user), and not symlinked to unsafe locations. For
  `remove --orphans`, invalid strict host pacman config syntax/validation is
  `config.syntax`; missing/unreadable `/etc/pacman.conf` (or loader I/O error)
  is `config.unreadable` with reason `pacman_config_unreadable`.
- **External `--offline` fails `offline.metadata_unavailable` (exit 3):** no
  verified cached state/blobs exist yet for that remote source (or the source
  has never been loaded online). Run the external query online once to commit
  verified manifest/signature state, or use an offline local-directory source.
  For local-directory sources, ensure the configured `manifest.json` and
  `manifest.json.sig` are present/readable.
- **`state.corrupt` (exit 1) or `verification.failed` for an external source:**
  inspect `<state>/pscku/v1/sources/<id>.json` and cached blobs; never edit
  state manually to bypass verification. Corrupt/insecure state fails closed
  and is not auto-reset. `source.config.mismatch` means source configuration
  changed; `source remove` (with exact-ID confirmation) then `source add`
  restores a fresh state/keyring and resets rollback memory. Cache
  maintenance fails closed if source state is corrupt/insecure.
- **`environment.lock_busy` (exit 3):** another pscku process holds a shared
  per-source lock, cache maintenance/commit lock, per-entry/per-blob cache
  lock, build gate, state/cache lock, or (for real `logs purge`) a log stream
  lock such that the aggregate 2000 ms `LockWait` expired (details include
  `operation:"logs.purge"`, `reason:"lock_busy"`, `wait_ms`); wait and retry
  (bounded default wait is 2 seconds). Persistent `source-<id>.lock` files
  under `<state>/pscku/v1/locks/`, `entries/aur-rpc`/`blob-*` lock files under
  `<cache>/pscku/v1/locks/`, cache/state `.lock` files, and
  `<state>/pscku/logs/pscku.log.lock`/`pscku-audit.log.lock` are expected and
  are not removable stale locks. Never delete or edit lock files to clear busy.
  Logger stream-lock contention beyond the fixed 500 ms per-record wait does
  not fail the mutation; it silently drops that record.
- **`source.unavailable` (exit 3) with `--source external`:** if
  `--no-config` was used, external sources are disabled intentionally; otherwise
  check `source list`, enabled state, manifest URL/transport availability, and
  signature/keyring verification. In explicit external mode a single failed
  source fails the whole command; in auto search/info it appears as a warning
  (and can be the fallback `info` failure if targets remain unresolved).
- **`verification.failed` on external verify:** verify the configured
  fingerprints match the public keyring (`--key-file` import), the detached
  `.sig` covers the exact manifest bytes, package URLs obey origin/relative
  rules, and the manifest revision is not a rollback/equivocation. Local keys
  are never fetched automatically.
- **`policy.source_unsupported` (exit 5):** `source add --kind pacman-repo` and
  registry entries with non-`manifest` kind are unsupported; `--source
  external`/`aur` on official mutations is also unsupported. Use signed
  `manifest` sources and official-only mutation commands.
- **`offline.metadata_unavailable` (exit 3) for `aur search`/`aur info`:**
  offline replay requires a valid cached AUR entry/snapshot for every required
  canonical key. No cache exists if these commands have not been run online
  (or the cache was pruned/deleted), or the required entry/blob is missing or
  corrupt. Run the query online once to populate the cache with successful
  non-empty normalized metadata, or use official/external verified metadata.
  Check `pscku cache verify` (read-only) for corrupt entries/findings; never
  hand-edit cache entries or copy blobs. In auto offline `search`, a
  missing/corrupt AUR cache is skipped with warning `source.unavailable`; auto
  offline `info` keeps its existing unresolved-target
  `offline.metadata_unavailable` details. Unsafe cache layout maps
  `environment.permission` (exit 3), not a cache miss.
- **`cache.corrupt` (exit 1) from `cache verify`/`cache prune`:** `cache verify`
  reports integrity/schema/layout findings (including top-level metadata of
  `workspaces/`, `git/`, `tmp/`, and `quarantine/`, without descending their
  contents) or hit the bounded scan limit (`incomplete_scan:true`); `cache
  prune` could not complete a safe bounded cache scan/re-plan or state-reference
  snapshot (no deletion occurred; state-snapshot incomplete details include the
  observed `scanned_entries`). Run `pscku --json cache verify` and inspect
  bounded `error.details.findings` (paths are relative and sanitized; messages
  contain no cached descriptions or query terms). `cache status` counts invalid
  entry/area metadata and exits 0 for findings. `cache prune` (real execution,
  interactive TTY default-No) removes only allowlisted recognized corrupt
  entries/symlinks/temp/quarantine/orphans and preserves unsafe/noncanonical
  blobs and unknown layouts for verify/repair, while real `pscku repair
  --cache-maintenance` can quarantine corrupt cache entries/blobs using
  existing reasons. `cache prune` revalidates each target before unlink and
  aborts `plan_changed` on drift/swap with an actual summary for confirmed
  removals/skips.
- **`cache.limit` (exit 1) during online AUR refresh:** an entry record exceeded
  16 KiB, one combined entry plus snapshot exceeded 8 MiB, the 256 MiB AUR
  metadata class cap remained unsatisfiable after LRU eviction, or the online
  accounting scan exceeded 10,000 entries (`details.limit` is
  `entry_record`/`entry`/`class`/`scan` with `operation`, `cap_bytes`,
  `required_bytes`). The failed refresh does not return stale/partial results
  and does not publish a new entry; run `pscku cache prune` interactively (or
  `pscku cache verify` read-only first) to reclaim allowlisted cache garbage/
  evict oldest AUR entries to cap. A failed cap may leave a valid orphan blob;
  prune/repair reclaims it after state-reference protection checks.
- **`consent.required` (exit 5) / `cancelled` (exit 5) from real `cache prune`:**
  real prune requires stdin and stderr to be interactive TTYs, `--no-input`
  absent, and prompt environment available; non-TTY/`--no-input` fails
  `consent.required` before scanning with details `operation:"cache.prune"` and
  a bounded reason (`stdin_not_tty`, `stderr_not_tty`, `no_input`,
  `prompt_unavailable`). The preview prompt defaults **No**; only `y`/`yes`
  proceeds. Any other answer/empty line/EOF/overlong input fails `cancelled`
  with no changes; `--yes` is rejected (`usage.unsupported_flag`, exit 2). If
  the previewed removals change before execution, prune aborts `cancelled` with
  reason `plan_changed` before deleting anything. Use `cache prune --dry-run`
  for a no-prompt, zero-write preview.
- **`cache status`/`cache verify` unexpected behavior:** `cache status` and
  `cache verify` are read-only and zero-write; they never read
  config/registry/state, create the cache root, directories, lock files, temp
  files, or quarantine, and never load config/profile/offline env
  (`--config`/`--no-config`/`--profile`/`--offline`/`--root`/`--source`/`--yes`
  are rejected `usage.unsupported_flag`, exit 2). `cache prune` performs only a
  bounded read-only state-reference snapshot (shared existing state lock only,
  released before cache scanning) and never modifies state. Absent cache
  succeeds with `exists:false`. Unsafe cache root/known directory/lock layout
  fails closed `environment.permission` (exit 3); unsafe internal layout/
  symlinks are `cache.corrupt` findings for verify and counted/preserved for
  status/prune. `cache prune` refuses euid 0 including `--dry-run`
  (`policy.root_execution_denied`, exit 5) before any reads.
- **`source.unavailable` (exit 3) for `aur review`/`aur build`:** these commands
  run offline only fail because there is no persistent AUR Git cache; run
  online to fetch the exact commit. If online, check git executable/config and
  network connectivity.
- **`review.required` (exit 5) from `aur review`:** run interactively with
  stdin and stderr TTYs, without `--no-input`, and type the exact lowercase word
  `approve` at the prompt. `cancelled` (exit 5) means the typed word was wrong,
  declined, or EOF. Non-TTY/piped invocations cannot approve.
- **`review.required` / `verification.failed` from `aur build`:** build requires
  a valid approval for the exact pkgbase, commit, and current reviewed file
  list. Missing approval is `review.required` (5); existing corrupt/mismatched
  approval, changed files/commit, or materialization mismatch is
  `verification.failed` (5) with `planner.review.invalid_approval`. Re-run
  `aur review <pkgbase>` (and `--commit` if explicit) interactively. pscku
  never overwrites or auto-resets differing/corrupt approval records; inspect
  the pscku-owned approvals directory before removing anything manually.
- **`aur build` fails `sandbox.unavailable` (exit 3):** ensure fixed
  `/usr/bin/bwrap` exists at that exact path, `/usr/lib/pscku/buildroot` is a
  non-symlink directory not writable by group/others containing regular
  executable `/usr/bin/makepkg` and regular `/etc/makepkg.conf`, and the host
  provides user namespaces, seccomp, overlayfs, no-new-privs/die-with-parent
  support, and cgroup v2 metadata. Unsupported architectures (`amd64`/`arm64`
  seccomp only) also fail closed.
- **`aur build` fails `build.failed` (exit 1) with `planner.build.dependency_unmet`:**
  provision the missing build/check dependency (or satisfying versioned
  `provides`) in `/usr/lib/pscku/buildroot`'s package database; pscku never
  auto-installs dependencies. Other `build.failed` diagnostics:
  `build.timeout` (30-minute limit/earlier deadline exceeded),
  `build.failed` (makepkg non-zero exit; child logs are not streamed and never
  retained in v0.4/v0.5), `build.output_invalid` (unexpected output entries,
  symlinks/hardlinks, oversized/unexpected artifacts, or no artifacts).
  Temporary build output is removed at exit.
- **`consent.required` (exit 5) with `--allow-network`:** run `aur build` with
  stdin and stderr on interactive TTYs without `--no-input` and confirm `y`/
  `yes` at the default-No prompt. Declining/EOF gives `cancelled`; setting
  `aur.build.network=true` in config is always refused `policy.refused`.
  Approved network builds write a consent record before execution; state
  permission/IO failure blocks the build with `io.error`.
- **AUR `.SRCINFO` errors (`verification.failed`, diagnostic
  `planner.review.invalid_metadata`):** ensure the exact commit contains a
  bounded valid `.SRCINFO` whose pkgbase matches the requested package and whose
  architecture dependency syntax is valid.
- **`policy.verified_staging_unavailable` (exit 5) from `aur install`:** expected
  v0.4/v0.5 fail-closed behavior; AUR/external installation is unavailable and build
  success never authorizes installation. No local package path is passed to
  root.
- **`logs.corrupt` (exit 1) from `logs show`/`logs purge`:** `logs show` found
  the first invalid record in deterministic stream/file/line order (closed
  reasons such as `record_too_large`, `unterminated_record`, `blank_line`,
  `invalid_utf8`, `control_character`, `invalid_json`, `duplicate_key`,
  `not_object`, `trailing_data`, `missing_field`, `unknown_field`,
  `wrong_type`, `invalid_value`, `field_too_large`, `too_many_attributes`) or
  `logs show`/`logs purge`/`logs purge --dry-run` hit the 1024-entry directory
  scan limit (`stream:null`, `file:null`, `line:0`, `reason:"scan_limit"`).
  `logs purge` preflight/dry-run can also fail `revalidate_limit` when planned
  leaf bytes exceed 64 MiB total or a single leaf exceeds 64 MiB; under-lock
  revalidation budget exhaustion instead aborts `cancelled`/`plan_changed`.
  `logs status` is metadata-only and never returns `logs.corrupt`. Rejected raw
  content is never echoed. Inspect metadata with `pscku logs status` (read-only)
  and, if needed, remove or rotate corrupt/unknown files externally; `logs
  purge` does not parse JSONL content and will remove layout-valid recognized
  leaves within budget, while unknown/noncanonical entries and lock sidecars
  are preserved. Do not hand-edit state/cache/config to work around log
  corruption.
- **`consent.required` (exit 5) / `cancelled` (exit 5) from real `logs purge`:**
  real purge requires stdin and stderr to be interactive TTYs, `--no-input`
  absent, and prompt environment available; failure occurs before path/scan/
  preview/prompt/stdin with `details.operation:"logs.purge"` and reason
  `stdin_not_tty`, `stderr_not_tty`, `no_input`, or `prompt_unavailable`. The
  stderr preview/prompt defaults **No**; only ASCII case-insensitive `y`/`yes`
  proceeds. Any other answer/empty/EOF/overlong/invalid input fails `cancelled`
  with reason `declined`/`empty_input`/`eof`/`overlong_input`/`invalid_input`
  and no changes. `--yes` is rejected (`usage.unsupported_flag`, exit 2). If
  the logs directory/plan/leaf changes before or during unlink, purge aborts
  `cancelled`/`plan_changed` (zero unlink before the first; mid-execution
  partial progress is never success and retry is idempotent). Use `logs purge
  --dry-run` for a no-prompt, zero-write preview (still refuses euid 0 and
  unsupported flags).
- **`environment.permission` / `environment.state_unavailable` / `io.error` /
  `environment.lock_busy` for `logs`:** `logs_dir_unsafe` means an existing
  logs or `<state>/pscku` directory or ancestor failed private `0700`/euid/
  no-symlink/special-bit checks; `entry_unsafe`/`lock_unsafe` means a
  recognized log/lock file failed regular/euid/`0600`/single-link/no-special/
  identity checks; existing unsafe paths are never repaired by pscku.
  `logs_unavailable` means the logs directory could not be resolved (no
  logs found is normally `exists:false` success). `io.error` indicates a
  scan/read/open/close/stat/unlink/fsync failure, file vanishing/racing during
  show, or purge unlink/fsync/preview/prompt I/O failure; purge stops further
  unlinks and never reports partial progress as success. `environment.lock_busy`
  reports `wait_ms` (effective aggregate limit, default 2000 ms) for real
  purge; context cancellation takes precedence. Lock sidecars are
  persistent and must not be deleted to clear busy.
- **Structured log records missing or not written:** logging is default-on but
  only for eligible real mutations (official `install`/`remove`/`upgrade`,
  real `source add`/`remove`/`enable`/`disable`, `aur build`, real `repair`,
  and audit-only `approval.changed` for newly created durable `aur review`
  approvals). Help/version, read-only commands, `--dry-run`, all `cache.*` and
  `logs.*`, `aur install`, euid-0 runs, and pre-boundary refusals/cancellations
  write nothing and create no logs directory. Logging is also silently skipped
  non-fatally if state/logs paths are unavailable/unsafe, the logger factory
  fails, a retention scan sees more than 1024 entries, or sink/lock/rotation/
  fsync/validation fails; lock contention beyond 500 ms drops that record; a
  corrupt trailing record blocks later writes until fixed/removed externally.
  Check `pscku logs status` (read-only) and `pscku logs show` for existing
  files; never expect a warning or changed mutation result from a logging
  failure. There is no config/env/CLI switch to enable or relocate logging, no
  telemetry/diagnostics bundle/crash upload, and no build-log retention
  (`build.finish.log_retained` is always false). `approval.changed` appears
  only in the audit sink and only when a new durable approval is created.
- **`logs show` reports truncation (`Logs truncated: returned_records=... max_records=512 max_bytes=8388608.`):**
  output is a bounded prefix (at most 512 records / 8 MiB raw source bytes) and
  success exit 0; corruption after the stopping point is not examined. Use
  `pscku logs status` for metadata counts; there is no filter/range/tail option.
  To reduce old data, real interactive `logs purge` removes all recognized
  active/canonical-rotation leaves for both streams (never unknown/noncanonical
  entries or lock sidecars); there is no partial selection or `logs clear`.
- **`doctor.findings` (exit 1):** inspect `error.details.checks` (JSON) or the
  doctor table for failing checks, then repair only pscku-owned state with
  `pscku repair` as appropriate. Never delete pacman `db.lck` or pacman files.
