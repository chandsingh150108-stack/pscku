# pscku v0.3 usage guide

This guide documents the behavior implemented by the **v0.3.0** CLI. The
normative v1 design documents under [`design/`](design/) and
[`research/`](research/) describe a broader planned surface and now carry
status headers identifying the v0.3 subset; commands or behaviors not listed
here as implemented are not exposed by the v0.3 CLI. In particular, v0.3 adds a
disposable advisory cache for normalized AUR RPC metadata (online reuse, offline
replay, and transport-only stale fallback), the `cache status|verify|prune`
lifecycle commands, verified external signed-manifest metadata (no
artifacts/install), and AUR review/approval plus sandboxed build (no install),
while official repositories remain the only mutation source.

## Contents

- [Requirements and build](#requirements-and-build)
- [Building, testing, and release metadata](#building-testing-and-release-metadata)
- [Installation, helper boundary, and admin policy](#installation-helper-boundary-and-admin-policy)
- [Global CLI conventions](#global-cli-conventions)
- [JSON output envelope, freshness, and exit statuses](#json-output-envelope-freshness-and-exit-statuses)
- [Commands](#commands)
- [AUR metadata cache, layout, and privacy](#aur-metadata-cache-layout-and-privacy)
- [External manifest v1 and source registry](#external-manifest-v1-and-source-registry)
- [Configuration](#configuration)
- [Filesystem paths](#filesystem-paths)
- [Security guarantees and v0.3 limitations](#security-guarantees-and-v03-limitations)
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

- Compiled-in Go default: `internal/buildinfo.Version` is `0.3.0`; commit/date
  are `unknown` unless injected. `pscku --version` prints
  `pscku 0.3.0` (plus `(commit <sha>, built <date>)` when known);
  `pscku --json version` data is only `{"name":"pscku","version":"<version>"}`.
- `scripts/build-release.sh` resolves:
  - Version: `PSCKU_VERSION` (leading `v` stripped) overrides; otherwise
    `git describe --tags --match 'v[0-9]*' --dirty` if inside a git work tree
    and a matching tag/describe is available (its leading `v` is stripped; the
    result can include commit counts and a `-dirty` suffix); otherwise fallback
    `0.3.0-dev`.
  - Commit: `PSCKU_COMMIT`; otherwise `git rev-parse HEAD`; otherwise `unknown`.
  - Date: `PSCKU_BUILD_DATE`; otherwise `SOURCE_DATE_EPOCH` converted to UTC
    `YYYY-MM-DDTHH:MM:SSZ`; otherwise the last git commit timestamp; otherwise
    current UTC time.
- The script always injects the resolved version, so an untagged local build
  reports a described version or `0.3.0-dev`, not the compiled default `0.3.0`.
  To report exactly `0.3.0`, build from a clean tree at tag `v0.3.0` or set
  `PSCKU_VERSION=0.3.0`:

```sh
PSCKU_VERSION=0.3.0 make build
./dist/pscku --version
./dist/pscku --json version
```

Release scope, component history, observed verification evidence, unverified
boundaries, and known limitations for this release line are recorded in
[`release/v0.3.0.md`](release/v0.3.0.md) and
[`../CHANGELOG.md`](../CHANGELOG.md); v0.2.0 and v0.1.0 release notes remain in
[`release/v0.2.0.md`](release/v0.2.0.md) and
[`release/v0.1.0.md`](release/v0.1.0.md).

## Installation, helper boundary, and admin policy

`make` does not install either binary, provision the build rootfs, or create or
edit sudoers, polkit, or doas configuration. Installation and provisioning are
administrator actions.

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

The v0.3 production CLI elevates only by running:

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
pscku source <add|list|remove|enable|disable> [options] [--] [operands...]
pscku aur <search|info|review|build|install> [options] [--] [operands...]
pscku cache <status|verify|prune> [options] [--] [operands...]
pscku help [command...]
```

- Options use `--long` names; `-h` is the only short option. Value options accept
  `--flag value` or `--flag=value`; boolean options take no value (`--json=true`
  is a usage error).
- Options may appear before or after the command path, before `--`. `--` ends
  option parsing.
- Every option is single-occurrence except repeatable `--fingerprint`,
  `--allowed-origin`, and `--key-file` for `source add`. Repeated or conflicting
  options fail with `usage.conflict` (exit 2); unknown options/commands fail with
  `usage.unknown_flag`/`usage.unknown_command` (exit 2). `-h`/`--help` after a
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
  `pscku help cache status`, `pscku help cache.verify`, and
  `pscku <command> --help` print the requested help. Help/version responses do
  not load configuration or access the cache. A bare `pscku` prints help only
  when both stdin and stdout are terminals; otherwise it is `usage.no_command`
  (exit 2). `pscku cache` with no help/version request is
  `usage.missing_argument` (exit 2) with command/details `"cache"`.
- Standard streams are a contract: stdout carries requested data or exactly one
  JSON envelope; stderr carries diagnostics, warnings, prompts, and mutation
  child output. Child output never corrupts JSON stdout. `aur review` renders
  its human presentation to stdout and its JSON-mode presentation to stderr
  before the prompt/handshake; `aur build` discards sandbox child output.
- Read-only commands (`search`, `info`, `list`, `upgradeable`, `doctor`,
  `source list`, `aur search`, `aur info`, `cache status`, `cache verify`,
  `version`, `help`) never elevate. `--dry-run` for official package mutations
  and `cache prune --dry-run` never elevate or mutate. `cache status` and
  `cache verify` never read config/registry/state; `cache status`,
  `cache verify`, and `cache prune --dry-run` never create or modify the cache
  root, directories, lock files, temp files, or quarantine entries, and
  `cache prune` (real and `--dry-run`) takes only a bounded read-only
  state-reference snapshot/shared existing state lock released before cache
  scanning and never modifies state.
- Real package mutations require interactive stdin and stderr TTYs and reject
  `--no-input`; non-TTY/`--no-input` runs fail closed before config/planner
  resolution with `policy.unattended_unsupported` (exit 5). This applies even
  when `--yes` is present. `--yes` only suppresses pscku's own confirmation
  prompt on an interactive TTY after plan resolution and revalidation; it is
  never passed to pacman as `--noconfirm`. `--yes` is not accepted by `source`,
  `aur`, or `repair`.
- Running any mutating command (`install`/`remove`/`upgrade` without
  `--dry-run`, any `source` mutation, `aur review/build/install`, `repair`, or
  `cache prune` including `--dry-run`) as euid 0 fails with
  `policy.root_execution_denied` (exit 5) before side effects. `source
  add`/`remove`/`enable`/`disable` and `aur *` mutations are also refused as
  root before config/state reads. `cache prune` root refusal happens before any
  config/path/cache/state read, preview scan, lock, prompt, or stdin read.
- Root read-only invocations (`search`, `info`, `list`, `upgradeable`,
  `doctor`, `source list`, `aur search`, `aur info`, `cache status`,
  `cache verify`, and `--dry-run` previews) are admitted only when every
  existing component of each accessed path (including `/` and every
  config/registry/keyring/state/cache/alternate-root path) is root-owned, not
  group/world-writable, and not a symlink; a path whose existing ancestors pass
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
  `source.unavailable` (exit 3, diagnostic `planner.source.disabled`). Source
  commands reject `--config`/`--no-config`/`--profile`.
- `--offline` makes no network attempts for supported commands. Official
  queries use local metadata; external remote sources replay verified cached
  state/blobs (no writes) and local-directory sources re-read verified local
  files without state/cache/lock writes; AUR `search`/`info` replay valid cached
  entries read-only with `offline:true, stale:true` and fail
  `offline.metadata_unavailable` (exit 3) on a missing/corrupt entry; AUR
  `review`/`build` fail `source.unavailable` because there is no persistent Git
  cache; real official mutations fail `offline.refused` unless `--dry-run`.
  Cache commands (`cache status|verify|prune`) reject `--offline` as
  `usage.unsupported_flag` (exit 2), never load config/profile/offline env, and
  never perform network access.

Common options:

| Option | Applies to | Notes |
| --- | --- | --- |
| `-h`, `--help` | All | Show help for the selected command/group without loading config. |
| `--version` | All | Print version and exit without loading config. |
| `--json` | All | Emit exactly one `pscku.output.v1` envelope on stdout; recognized by pre-scan even for usage errors. |
| `--color <auto\|always\|never>`, `--no-color` | All | Human output color; `--no-color` conflicts with `--color=always`. `NO_COLOR` and `TERM=dumb` are honored in auto mode. |
| `--quiet`, `--verbose` | Commands (ignored by help/version) | Mutually exclusive; `--verbose` diagnostics go to stderr only. |
| `--no-input` | Commands (ignored by help/version) | Disables all prompts; official real mutations fail with `policy.unattended_unsupported` (5); `aur review` fails `review.required`; confirmations fail `consent.required` (including real `cache prune`); network build consent fails `consent.required`. Accepted and has no effect for read-only `cache status`/`cache verify`/`cache prune --dry-run`. |
| `--config <path>`, `--no-config`, `--profile <name>` | Not accepted by `source` or `cache` commands; accepted by `aur review`/`build`/`install` and read-only/AUR metadata commands; ignored by help/version | Config selection; `--no-config` conflicts with `--config` and `--profile`. `cache` commands reject these with `usage.unsupported_flag` (exit 2) and never read config/profile env or files. |
| `--offline` | `search`, `info`, `install`, `remove`, `upgrade`, `upgradeable`, `list`, `doctor`, `aur search`, `aur info`, `aur review`, `aur build`, `aur install`; ignored by help/version | No network attempts. AUR `search`/`info` replay valid cached entries read-only or fail `offline.metadata_unavailable`; `aur review`/`build`/`install` fail closed offline/without tooling as described below. Not accepted by `source` or `cache` commands (`usage.unsupported_flag`, exit 2); `cache` commands never read `network.offline` or `PSCKU_OFFLINE`. |
| `--root <path>` | `search`, `info`, `list`, `upgradeable`, `doctor`, `install`, `remove`, `upgrade`; ignored by help/version | Existing absolute directory for unprivileged read-only alternate-root queries; also used for external `info` installed-version lookup. Real mutations with `--root` fail `policy.root_override_denied` (5). Not accepted by `source`, `aur`, or `cache` commands. |
| `--source <auto\|official\|external\|aur>` | `search`, `info` | Read-only source selection. External is now supported for signed-manifest metadata. Not supported on mutations: `--source external`/`--source aur` fail `policy.source_unsupported` (5); other values fail `usage.unsupported_flag` (2). Not accepted by `aur` or `source` commands. |
| `--dry-run`, `--yes`, `--plan-digest <sha256:64-hex>` | `install`, `remove`, `upgrade`; `--dry-run` only also on `cache prune` | See [package mutations](#install-remove-and-upgrade) and [cache commands](#cache-commands). `--dry-run` is accepted only by `cache prune` (rejected on `cache status`/`cache verify`); `--yes` and `--plan-digest` are not accepted by any `cache` command. |
| `--kind`, `--fingerprint`, `--allowed-origin`, `--key-file` | `source add` | See [source commands](#source-commands). |
| `--commit <full-sha>` | `aur review`, `aur build` | Exact 40- or 64-lowercase-hex commit object; validated before any fetch. |
| `--allow-network` | `aur build` | Requests network for one build; requires interactive stdin+stderr TTY confirmation (default No) and recorded consent; refused noninteractively/with `--no-input`. |
| `--checkpoint`, `--quarantine`, `--release-pins`, `--cache-maintenance`, `--acknowledge-operation`, `--resolution` | `repair` | See [repair](#repair). |

## JSON output envelope, freshness, and exit statuses

With `--json`, a structurally parseable invocation emits one line on stdout:

```json
{"schema":"pscku.output.v1","ok":true,"command":"version","data":{"name":"pscku","version":"0.3.0"},"error":null,"warnings":[]}
```

Shape:

- `schema`: always `"pscku.output.v1"`.
- `ok`: `true` on success, `false` on failure.
- `command`: canonical command path such as `"source.add"`, `"aur.review"`,
  `"cache.status"`, `"cache.verify"`, `"cache.prune"`, or `"version"`; `null`
  when no valid command path was identified (for example an unknown command).
  A missing subcommand for a known group (`pscku cache`) emits `command:"cache"`
  and details `command:"cache"`, matching `source`.
- `data`: requested data object on success; `null` on failure.
- `error`: `null` on success; on failure `{"code","message","details"}` where
  `details` is always an object. Human hints are printed on stderr and are not a
  separate JSON error field; `details` carries structured context (some errors
  include a `hint` or `details` member inside that object). Diagnostics such as
  external/AUR failures appear as `details.diagnostics` entries with
  `severity`, `code`, `stage`, `message`, `details`, and optional `subject`/
  `hint`/`retryable`. Raw child output, environment dumps, and credentials are
  not included in JSON errors.
- `warnings`: array of `{"code","message"}` entries (empty array when none).
  Warnings are also written as concise human lines to stderr.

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

Exit statuses:

| Exit | Meaning | Examples |
| --- | --- | --- |
| `0` | Success, including empty search results. | `version`, `search`, `doctor` with no error checks, `aur review` approved. |
| `1` | Runtime/internal failure, failed package transaction, build failure, corrupt cache/state, cache limit, or `doctor.findings`. | malformed pacman output, helper/pacman child failure, doctor error check, `build.failed`, `state.corrupt`, `cache.corrupt`, `cache.limit`. |
| `2` | Usage/validation error. | unknown command/flag, missing/invalid operand, unsupported flag, invalid manifest target/term. |
| `3` | Configuration/environment/offline/elevation/source-unavailable error. | config syntax/permission/schema error, `offline.refused`, `offline.metadata_unavailable`, `source.unavailable`, `elevation.unavailable`, `sandbox.unavailable`, `environment.lock_busy`, `environment.permission`, `environment.state_unavailable`. |
| `4` | Not found. | `package.not_found`, `source.not_found`, `review.not_found`, `state.operation_not_found`. |
| `5` | Policy/refusal/consent/cancellation/verification error. | `policy.*` (including `policy.root_execution_denied` for euid-0 `cache prune` and refused mutations), `review.required`, `consent.required` (including non-TTY/`--no-input` real `cache prune`), `cancelled` (including prune decline/`plan_changed`), `plan.stale`, `verification.failed`, `choice.required`, `source.exists`, `helper.rejected`, `elevation.denied`. |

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
pscku upgrade [--dry-run] [--yes] [--plan-digest <sha256:64-hex>] [options]
```

Targets and scope:

- `install` accepts one or more validated official package targets: `name` or
  `repo/name`. Version constraints, paths, URLs, option-like strings,
  whitespace/control characters, and duplicates are rejected (usage or planner
  validation errors). `install` resolves only configured official pacman
  repositories; it never selects AUR, external, or built AUR artifacts.
- `remove` accepts one or more exact installed package names (no repository
  qualifier, path, or option-like string). It maps to `pacman -R` and preserves
  modified files as `.pacsave`; recursive/no-save flags are not v0.3 options.
- `upgrade` takes no operands and plans/performs a full official system upgrade
  (`pacman -Syu`), never a standalone sync refresh.
- `--source external`/`--source aur` on any mutation fails
  `policy.source_unsupported` (exit 5) before config/planner/side effects;
  `--source official`/`--source auto` is rejected as unsupported flag (exit 2).
- Real mutations with `--root` fail `policy.root_override_denied` (exit 5).
  `--root` is usable only with read-only/dry-run planning.
- Real mutations with `--offline` (CLI or effective config) fail
  `offline.refused` (exit 3). `--dry-run` with `--offline` uses local metadata
  only.
- External artifact installation and `aur install` are separate surfaces that
  fail closed; there is no local-package/artifact helper action and no `-U`.

Dry-run path:

```sh
pscku --json --dry-run install bash
pscku --dry-run --plan-digest sha256:<64-hex> install bash
pscku --dry-run remove bash
pscku --dry-run upgrade
```

- `--dry-run` is read-only: it does not prompt, elevate, write cache/state, or
  mutate the package system. It still fails on invalid input, unresolved
  choices, held/blocked policy errors, or a digest mismatch. Official
  sync-database staleness/missing-metadata gating is not fully wired into the
  v0.3 CLI: freshness labels may show unknown/stale metadata, so a dry-run is
  not proof that local sync databases are fresh.
- `--plan-digest` on dry-run compares the supplied digest to the newly computed
  plan digest; mismatch fails `plan.stale` (exit 5).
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
commands).

Interactive real mutation path:

1. Requires interactive stdin and stderr TTYs and no `--no-input`. Non-TTY,
   piped, or `--no-input` invocations fail `policy.unattended_unsupported`
   (exit 5) before config/planner resolution or elevation, even with `--yes`.
2. Resolves the official plan and prints `<command> plan <digest>` plus planned
   actions to stderr (never stdout).
3. Unless `--yes`, prompts on stderr with default **no**:
   `Apply <command> plan <digest>? [y/N]`. Only `y`/`yes` confirms; any other
   answer/EOF cancels with `cancelled` (exit 5).
4. Re-resolves the plan immediately before elevation and re-validates the plan
   digest. Context drift or revalidation failure fails `plan.stale` (exit 5)
   with no elevation. If `--plan-digest` was supplied, it must still match.
5. Launches the fixed helper request (`install <targets...>`,
   `remove <names...>`, or `full-upgrade`) through fixed sudo. Pacman prompts
   are preserved; pscku never passes `--noconfirm`.
6. On success returns completed data:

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
```

### source commands

Source commands manage the strict user-owned external-source registry and
managed public keys. Source commands accept common presentation flags (`--json`,
color, quiet/verbose, `--no-input`, help/version) but reject `--config`,
`--no-config`, `--profile`, `--offline`, `--root`, `--source`, `--dry-run`,
`--yes`, and `--plan-digest`. Mutations (`add`, `remove`, `enable`, `disable`)
refuse euid 0. Registry semantics and the manifest format are summarized in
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

`aur review` is implemented in v0.3. It performs a controlled exact-commit Git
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

`aur build` is implemented in v0.3. It builds only an approved exact AUR commit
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
     details. cgroup v2 presence is required by preflight, but v0.3 does not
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
    (child output/logs are **not streamed**), a new process group, a 30-minute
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
13. Success data:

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
  install anything and never passes a local package path to root.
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
    validates both legacy top-level entries and new v0.3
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
  strict v0.3 entry metadata validation (exact layout/mode/owner/single-link/no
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
    aur-rpc/<64-lower-hex-key>.json               new v0.3 AUR entry records (0600)
    <name>.json                                   legacy v0.2 entry records (read-compatible only)
  quarantine/                                     existing cache/repair quarantine entries
  workspaces/                                     existing transient workspaces (not pruned here)
  git/                                            reserved; not used by v0.3 (no persistent Git cache)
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

External sources are read-only signed-manifest v1 sources. v0.3 supports local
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
per-add CLI options in v0.3.

### Manifest v1 format

For a remote source `<location>` is the manifest URL; the detached signature is
fetched from the same URL with `.sig` appended to its path (same origin). For a
local-directory source the fixed files are `manifest.json` and
`manifest.json.sig`; package URLs must be relative references contained under
the source directory. Remote package URLs must be relative references under the
manifest directory or absolute HTTPS URLs whose origin equals the manifest
origin or an exact configured `allowed_origins` entry. No package artifact is
fetched in v0.3.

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
  fail `offline.refused` (exit 3), AUR review/build fail `source.unavailable`
  (exit 3), AUR metadata queries replay valid cached entries read-only
  (`offline:true, stale:true`) or fail `offline.metadata_unavailable` (exit 3)
  on a missing/corrupt entry, and external sources use verified cached/local
  offline paths as described above (no network, no state/cache/lock writes).
  `cache status`/`cache verify`/`cache prune` never load configuration and
  ignore `network.offline` and `PSCKU_OFFLINE` entirely.
- `sources.order`: permutation of exactly `official`, `external`, `aur`;
  read-only ordering for `search`/`info` auto selection. Ordering `external`
  before `official` produces warning `config.shadowing`. External metadata is
  active in v0.3; like all classes it is read-only and never a mutation target.
- **No new cache configuration keys:** v0.3 adds no `pscku.config.v1` keys or
  schema version. AUR cache TTL (300 s), touch interval (60 s), class cap
  (256 MiB), per-entry cap (8 MiB), entry-record cap (16 KiB), lifecycle scan/
  read limits (10,000 entries, depth 16, 1 GiB), and finding cap (256) are
  fixed constants, not configurable through config/profile/CLI. Unknown keys
  remain config errors.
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
  `--no-config`; never read by `cache` commands).
- `PSCKU_PROFILE`: profile name (overridden by `--profile`; disabled by
  `--no-config`; never read by `cache` commands).
- `PSCKU_OFFLINE`: `true`, `false`, `1`, or `0`; invalid value fails
  `config.env_value` (exit 3) for commands that load config. Still applies with
  `--no-config`. CLI `--offline` takes precedence. `cache status|verify|prune`
  never read `PSCKU_OFFLINE`; missing/malformed values are irrelevant there.
- `NO_COLOR` (non-empty) and `TERM=dumb` disable color in auto mode.
- `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`, `HOME` determine user
  paths. Relative/invalid XDG values fall back to `HOME` defaults; unusable
  bases fail closed when required.

Configuration load/parse failures are `config.*` errors with exit 3 and include
the file/field context where known. Config never overrides the fixed helper
path, closed helper grammar, fixed helper actions, fixed bwrap/rootfs path,
seccomp filter, fixed cache limits, or root/offline/TTY/source-security gates.
Cache commands never load configuration, profiles, or the source registry.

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
| Cache root | `<cache>/pscku/v1/` | Private disposable pscku-owned cache (`0700`; files `0600`/immutable blobs `0400`, no symlinks). Holds accepted external manifest/signature blobs and normalized AUR snapshots at `blobs/sha256/<2-hex>/<62-hex>` (shared content-addressed immutable `0400` blobs), new AUR entries at `entries/aur-rpc/<64hex-key>.json` (`0600`), legacy top-level `entries/<name>.json` (read-compatible only; never created by v0.3 and never LRU-evicted), `tmp/pscku-tmp-<32hex>` temps, `locks/entry-<key>.lock` and `locks/blob-<digest>.lock` (persistent `0600`, never unlinked), `quarantine/` (production cache `q-<12hex>-<unixnano>-<8hex>`, legacy 4-hex cache IDs, and repair `q-<16hex>`), `workspaces/` (not pruned by `cache prune`, top-level metadata validated by verify), reserved `git/` (no persistent Git cache, top-level metadata validated by verify), and repair-derived `usage.json` (not pruned by `cache prune`). `.lock` is the persistent cache maintenance/online-commit lock. `cache status`/`cache verify`/`cache prune` inspect or prune only allowlisted pscku cache paths; AUR review/build workspaces are fresh private temporary directories under the OS temporary directory, not under this cache. There is no persistent Git cache, no `cache clear`, and no configurable cache budget/eviction policy. |
| AUR cache entries | `<cache>/pscku/v1/entries/aur-rpc/<64hex-key>.json` | Strict `pscku.cache.entry.v1` records referencing a `pscku.aur.snapshot.v1` blob; `0600` regular single-link euid-owned files in `0700` `entries/aur-rpc`; key/digest lowercase 64-hex; fixed 16 KiB record and 8 MiB combined bounds. euid-0 AUR metadata never creates or rewrites these. |
| Cache locks | `<cache>/pscku/v1/.lock`, `<cache>/pscku/v1/locks/entry-<64hex-key>.lock`, `<cache>/pscku/v1/locks/blob-<64hex-digest>.lock` | Persistent `0600` advisory `flock` locks, owner euid, regular single-link, no symlink/special bits, never unlinked. `.lock` is shared for online reads/offline replay/status/verify/dry-run preview and exclusive for online commit/eviction/real prune/repair cache maintenance; at most one inner entry/blob/state lock is held while the maintenance lock is held. Read-only commands never create lock files. |
| Reserved logs | `<state>/pscku/logs/pscku.log`, `<state>/pscku/logs/pscku-audit.log` | Paths defined by internal helpers, but the v0.3 CLI does not wire structured logging to these files and does not claim tamper-proof logs. |
| Helper audit | `/var/log/pscku/helper-audit.jsonl` | Fixed root-owned `0600` file in `0700` directory; mandatory helper audit sink; JSONL schema `pscku.helper.audit.v1`. |
| Build rootfs template | `/usr/lib/pscku/buildroot` | Fixed administrator-provisioned read-only template (`/usr/bin/makepkg`, `/etc/makepkg.conf`, `/var/lib/pacman/local`); never created/modified by pscku. |

Sensitive/source paths are never passed to the root helper. The helper reads no
user config, registry, keyring, state, cache, or logs; it writes only the fixed
root audit sink and runs pacman against the host's configured pacman policy.

## Security guarantees and v0.3 limitations

### Guarantees implemented in v0.3

- **No root orchestration.** Mutating commands refuse euid 0 before side
  effects. The only privileged path is the fixed non-setuid helper launched via
  fixed `/usr/bin/sudo --`.
- **Root read-only admission.** euid-0 read-only commands check every existing
  path component (including `/`) for root ownership, no group/world write bits,
  and no symlink; missing descendants are admitted only under already-admitted
  ancestors. Failures return `policy.root_execution_denied` (exit 5) before
  reading file contents or side effects.
- **Closed helper grammar.** Helper accepts exactly `install <targets...>` (one
  to 256 targets, optional official `repo/`), `remove <exact names...>`, and
  `full-upgrade` (no operands). It independently rejects raw options,
  `--noconfirm`, paths, URLs, `-U`, leading `-`/`.`, `..`, shell metacharacters,
  duplicates, and over-limit inputs; constructs fixed pacman argv with `--`;
  fixed environment/cwd/absolute binary; no shell.
- **Mandatory fail-closed audit.** The helper writes a bounded pre-launch audit
  record before spawn and refuses to spawn if the audit sink is absent/unsafe or
  cannot be written. It records accepted/denied decisions, validated targets,
  argv digest, exit status/signal, and duration; it never logs secrets or raw
  child output.
- **Interactive-only official mutations.** Real official package mutations
  require stdin and stderr TTYs; no `--noconfirm` path; pacman prompts
  preserved; plan summary and prompts on stderr; JSON stdout kept clean; `--yes`
  only skips pscku's own confirmation after resolution and revalidation.
- **Plan binding/revalidation.** `--dry-run` is read-only; `--plan-digest`
  mismatch or context drift before elevation fails `plan.stale` with no
  elevation or fallback.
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
- **Offline/security refusals.** Offline official mutations fail
  `offline.refused`; real mutations with `--root` fail
  `policy.root_override_denied`; unsupported external/pacman-repo selections
  fail `policy.source_unsupported`; `aur install` fails
  `policy.verified_staging_unavailable`; offline AUR metadata replay is
  read-only zero-write and fails `offline.metadata_unavailable` on
  missing/corrupt entries; cache commands reject `--offline` and never load
  config/profile/offline env; real `cache prune` and euid-0 `cache prune
  --dry-run` refuse root; repair only touches pscku-owned state/cache after
  explicit confirmation and protects source-state-referenced and valid
  AUR-entry-referenced blobs.
- **Secret and output hygiene.** No password flags/fields or askpass/`sudo -S`
  handling; stdin is never used as package/config/source input; JSON errors are
  bounded/sanitized without raw child stderr; `source remove` requires exact
  typed ID confirmation; review presentation escapes controls; diagnostics
  redact secret-like fields; build child stdout/stderr is discarded.

### Honest v0.3 limitations and non-guarantees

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
- **Build sandbox resource limits are partial.** v0.3 uses namespaces,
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
  discarded (logs are not streamed), temporary output is removed on exit, and
  only artifact metadata (`filename`, `sha256`, `size`) is reported. Build
  success reports metadata only; it never stages artifacts for installation.
- **Residual temporary artifacts (L1/L2).** Isolated GPG verification uses
  fresh private `O_EXCL` temporary artifacts in the OS temporary directory: a
  `0700` verification homedir with `0600` copied public ring/input files (the
  managed keyring itself remains under `<state>/pscku/v1/keyrings/<id>/`). The
  build runner writes its compiled cBPF seccomp filter to a fresh `0600`
  `O_EXCL` temp file there. All are removed after use. This preserves offline
  zero-write for pscku state/cache/locks, but these temp artifacts are not under
  state/cache v1 and therefore rely on OS temp-directory privacy/cleanup plus
  the enforced private modes/no-follow checks. Existing v0.3 limits also
  remain: no cgroup CPU/memory/PID enforcement beyond
  namespaces/tmpfs/timeout/artifact caps (cgroup v2 presence is probed only),
  no persistent Git cache, no external-artifact or AUR installation, seccomp
  deny-list only for `amd64`/`arm64`, administrator-provisioned build rootfs,
  and no build log streaming/retention.
- **No unattended mutations and no `--noconfirm`.** Official non-TTY/piped/
  `--no-input` mutations fail closed; `aur review` and network-enabled builds
  require interactive TTYs; `source remove` and `repair` require typed/explicit
  confirmations; real `cache prune` requires interactive stdin+stderr TTYs
  without `--no-input`, prompts default **No**, and rejects `--yes`; `aur build`
  non-network still requires a pre-existing valid approval and rootfs. There is
  no config key or flag to enable unattended mutation or auto-approve review/
  network/prune consent.
- **No password/askpass/GUI/desktop integration.** Only fixed system sudo is
  used by the production CLI; `doas`/`pkexec` support exists only inside the
  internal elevation library and is not selectable through v0.3 config/CLI.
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
- **Local state/logs are not tamper-proof.** Same-UID users can modify
  user-owned files. Locks assume a local filesystem. The helper audit sink is
  root-owned but still depends on host filesystem/log integrity. v0.3 CLI does
  not wire user structured logs.
- **No network deployment.** The build/release script only creates local
  `dist/` artifacts and checksums; it does not push, publish, deploy, or read
  credentials. CI checks format/vet/tests/build/checksums only.
- **Build metadata note.** The compiled default is `0.3.0`, but an untagged
  local `make build` reports the described version or `0.3.0-dev` unless
  `PSCKU_VERSION=0.3.0` is set (or a matching clean `v0.3.0` tag exists). See
  [building](#building-testing-and-release-metadata).

## Troubleshooting

- **`policy.unattended_unsupported` (exit 5) on official mutation:** run
  `install`, `remove`, or `upgrade` from an interactive terminal with both
  stdin and stderr attached to a TTY, without `--no-input`/pipes. Use
  `--dry-run` for non-interactive previews.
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
  the new digest/plan.
- **`policy.root_execution_denied` (exit 5):** do not run pscku with `sudo`.
  Run the CLI as an unprivileged user; only the helper is elevated by sudo.
  This also applies to `source`, `aur`, `repair`, and `cache prune` (including
  `cache prune --dry-run`) invocations. For an euid-0 read-only invocation
  (`search`, `info`, `doctor`, `source list`, `aur search/info`, `cache
  status/verify`, etc.), every existing component of accessed paths must be
  root-owned, not group/world-writable, and not a symlink; missing descendants
  are admitted only under already-admitted ancestors. `cache status`/`verify`
  check cache paths only and never config/state paths. Under euid 0, online AUR
  metadata runs in no-cache-write mode without creating cache/state/lock files;
  if it cannot use root-owned cache paths it fails closed.
- **`config.permission` / `config.unreadable` (exit 3):** ensure config/registry
  files are regular, not group/world-writable, owned by root (system) or your
  UID (user), and not symlinked to unsafe locations.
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
  lock, build gate, or state/cache lock; wait and retry (bounded default wait
  is 2 seconds). Persistent `source-<id>.lock` files under
  `<state>/pscku/v1/locks/`, `entries/aur-rpc`/`blob-*` lock files under
  `<cache>/pscku/v1/locks/`, and cache/state `.lock` files are expected and are
  not removable stale locks. Never delete or edit lock files to clear busy.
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
  `build.failed` (makepkg non-zero exit; child logs are not streamed in v0.3),
  `build.output_invalid` (unexpected output entries, symlinks/hardlinks,
  oversized/unexpected artifacts, or no artifacts). Temporary build output is
  removed at exit.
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
  v0.3 fail-closed behavior; AUR/external installation is unavailable and build
  success never authorizes installation. No local package path is passed to
  root.
- **`doctor.findings` (exit 1):** inspect `error.details.checks` (JSON) or the
  doctor table for failing checks, then repair only pscku-owned state with
  `pscku repair` as appropriate. Never delete pacman `db.lck` or pacman files.
