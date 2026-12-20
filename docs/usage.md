# pscku v0.1 usage guide

This guide documents the behavior implemented by the **v0.1.0** CLI. The
normative v1 design documents under [`design/`](design/) and
[`research/`](research/) describe a broader planned surface; commands or
behaviors not listed here as implemented are not exposed by the v0.1 CLI.

## Contents

- [Requirements and build](#requirements-and-build)
- [Building, testing, and release metadata](#building-testing-and-release-metadata)
- [Installation, helper boundary, and admin policy](#installation-helper-boundary-and-admin-policy)
- [Global CLI conventions](#global-cli-conventions)
- [JSON output envelope and exit statuses](#json-output-envelope-and-exit-statuses)
- [Commands](#commands)
- [Configuration](#configuration)
- [Filesystem paths](#filesystem-paths)
- [Security guarantees and v0.1 limitations](#security-guarantees-and-v01-limitations)
- [Troubleshooting](#troubleshooting)

## Requirements and build

- Linux host with Arch Linux/pacman conventions for useful official package
  queries and mutations.
- Go 1.23 or newer (the module declares `go 1.23`). Builds use
  `CGO_ENABLED=0`.
- Bash for `scripts/build-release.sh` and the `Makefile`.
- Host tools used at runtime by the wired commands:
  - `pacman` for official search/info/list/upgradeable and for the helper;
  - `pacman-conf` and `/etc/pacman.conf` parsing for repository/effective paths
    (a built-in fallback is used when pacman.conf cannot be loaded during
    planning);
  - `/usr/bin/sudo` for the v0.1 production elevation client;
  - `/usr/bin/gpg` for `source add` public-key import/verification.
- No build sandbox (`bwrap`), `makepkg`, `git`, or AUR build tooling is invoked
  by the v0.1 CLI; AUR review/build/install commands fail closed.

## Building, testing, and release metadata

Exact Makefile targets and the commands they run:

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

- `PSCKU_VERSION` (leading `v` stripped) overrides the version; otherwise
  `git describe --tags --match 'v[0-9]*' --dirty` is used if git is available;
  otherwise the fallback is `0.1.0-dev`.
- `PSCKU_COMMIT` overrides the commit; otherwise `git rev-parse HEAD` is used.
- `PSCKU_BUILD_DATE` or `SOURCE_DATE_EPOCH` overrides the UTC build timestamp;
  otherwise the last git commit timestamp or current UTC time is used.
- The Go buildinfo default version is `0.1.0`, but `scripts/build-release.sh`
  always injects the resolved version. An untagged local build therefore reports
  `0.1.0-dev` unless you pass `PSCKU_VERSION=0.1.0` or build from a `v0.1.0`
  tag. Example:

```sh
PSCKU_VERSION=0.1.0 make build
./dist/pscku --version
./dist/pscku --json version
```

`pscku --version` prints a single human line such as
`pscku 0.1.0 (commit <sha>, built <date>)` when commit/date metadata is known;
`pscku --json version` returns `data` with only `name` and `version`.

## Installation, helper boundary, and admin policy

`make` does not install either binary and does not create or edit sudoers,
polkit, or doas configuration. Installation is an administrator action.

Recommended root-owned layout:

| Path | Owner | Mode | Notes |
| --- | --- | --- | --- |
| `/usr/bin/pscku` | `root:root` | `0755` | User-facing CLI. This location is a packaging convention; pscku does not hard-code its own path. Run it as an unprivileged user, never with `sudo`. |
| `/usr/lib/pscku/pscku-helper` | `root:root` | `0755` | Fixed helper path hard-coded in the CLI. Must be root-owned, executable, **not setuid/setgid**, and not group/world-writable. |
| `/var/log/pscku` | `root:root` | `0700` | Fixed helper audit directory. The helper creates it if missing only when running as root and validates exact ownership/mode when present. |
| `/var/log/pscku/helper-audit.jsonl` | `root:root` | `0600` | Mandatory helper audit sink (single-link regular file). The helper creates it with `0600` if missing and fails closed if the directory/file is unsafe. |

Illustrative manual installation (run as administrator; adjust paths only at the
packaging level, not the helper path):

```sh
sudo install -Dm0755 dist/pscku /usr/bin/pscku
sudo install -Dm0755 dist/pscku-helper /usr/lib/pscku/pscku-helper
sudo install -d -m0700 -o root -g root /var/log/pscku
```

Verify the helper path and permissions after installation:

```sh
ls -l /usr/lib/pscku/pscku-helper
stat -c '%U:%G %a' /usr/lib/pscku/pscku-helper
pscku doctor
```

Expected: root-owned mode `755`, no setuid/setgid bits, and `pscku doctor`
reports `helper.capability` as `ok` (or `warn` if the helper is not installed).
`doctor` only inspects the path; it does not verify sudo policy.

### Administrator sudo policy example

The v0.1 production CLI elevates only by running:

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
  `usage.unknown_flag`/`usage.unknown_command` (exit 2). Valid `--help`/`--version`
  and `version`/`help` responses short-circuit after command resolution and may
  skip operational duplicate/conflict validation; unknown options still fail.
- `pscku help` and `pscku --help` print root help; `pscku help <command>`,
  `pscku help <group>`, `pscku help source.add`, `pscku help source add`, and
  `pscku <command> --help` print the requested help. Help/version responses do
  not load configuration. A bare `pscku` prints help only when both stdin and
  stdout are terminals; otherwise it is `usage.no_command` (exit 2).
- Standard streams are a contract: stdout carries requested data or exactly one
  JSON envelope; stderr carries diagnostics, warnings, prompts, progress, and
  mutation child output. Child output never corrupts JSON stdout.
- Read-only commands (`search`, `info`, `list`, `upgradeable`, `doctor`,
  `doctor` checks, `source list`, `aur search`, `aur info`, `version`, `help`)
  never elevate. `--dry-run` for package mutations never elevates or mutates.
- Real package mutations require interactive stdin and stderr TTYs and reject
  `--no-input`; non-TTY/`--no-input` runs fail closed before config/planner
  resolution with `policy.unattended_unsupported` (exit 5). This applies even
  when `--yes` is present. `--yes` only suppresses pscku's own confirmation
  prompt on an interactive TTY after plan resolution and revalidation; it is
  never passed to pacman as `--noconfirm`.
- Running any mutating command (`install`/`remove`/`upgrade` without
  `--dry-run`, any `source` mutation, `aur review/build/install`, or `repair`)
  as euid 0 fails with `policy.root_execution_denied` (exit 5) before side
  effects.

Common options:

| Option | Applies to | Notes |
| --- | --- | --- |
| `-h`, `--help` | All | Show help for the selected command/group without loading config. |
| `--version` | All | Print version and exit without loading config. |
| `--json` | All | Emit exactly one `pscku.output.v1` envelope on stdout; recognized by pre-scan even for usage errors. |
| `--color <auto\|always\|never>`, `--no-color` | All | Human output color; `--no-color` conflicts with `--color=always`. `NO_COLOR` and `TERM=dumb` are honored in auto mode. |
| `--quiet`, `--verbose` | Commands (ignored by help/version) | Mutually exclusive; `--verbose` diagnostics go to stderr only. |
| `--no-input` | Commands (ignored by help/version) | Disables all prompts; mutations fail closed with `policy.unattended_unsupported` (5); non-mutation prompts fail with consent/review errors. |
| `--config <path>`, `--no-config`, `--profile <name>` | Not accepted by `source` commands; ignored by help/version | Config selection; `--no-config` conflicts with `--config` and `--profile`. |
| `--offline` | `search`, `info`, `install`, `remove`, `upgrade`, `upgradeable`, `list`, `doctor`, `aur *`; ignored by help/version | No network attempts. Not accepted by `source` commands. |
| `--root <path>` | `search`, `info`, `list`, `upgradeable`, `doctor`, `install`, `remove`, `upgrade`; ignored by help/version | Existing absolute directory for unprivileged read-only alternate-root queries. Real mutations with `--root` fail `policy.root_override_denied` (5). Not accepted by `source` or `aur` commands. |
| `--source <auto\|official\|external\|aur>` | `search`, `info` | Read-only source selection. Not supported on mutations: `--source external`/`--source aur` fail `policy.source_unsupported` (5); other values fail `usage.unsupported_flag` (2). |
| `--dry-run`, `--yes`, `--plan-digest <sha256:64-hex>` | `install`, `remove`, `upgrade` | See [package mutations](#install-remove-and-upgrade). |
| `--kind`, `--fingerprint`, `--allowed-origin`, `--key-file` | `source add` | See [source commands](#source-commands). |
| `--commit <full-sha>` | `aur review`, `aur build` | Exact 40- or 64-lowercase-hex commit; validated before fail-closed refusal. |
| `--allow-network` | `aur build` | Accepted but build is not implemented; still fails closed. |
| `--checkpoint`, `--quarantine`, `--release-pins`, `--cache-maintenance`, `--acknowledge-operation`, `--resolution` | `repair` | See [repair](#repair). |

## JSON output envelope and exit statuses

With `--json`, a structurally parseable invocation emits one line on stdout:

```json
{"schema":"pscku.output.v1","ok":true,"command":"version","data":{"name":"pscku","version":"0.1.0"},"error":null,"warnings":[]}
```

Shape:

- `schema`: always `"pscku.output.v1"`.
- `ok`: `true` on success, `false` on failure.
- `command`: canonical command path such as `"source.add"`, `"aur.review"`, or
  `"version"`; `null` when no valid command path was identified (for example an
  unknown command).
- `data`: requested data object on success; `null` on failure.
- `error`: `null` on success; on failure `{"code","message","details"}` where
  `details` is always an object. Human hints are printed on stderr and are not a
  separate JSON error field; `details` carries structured context (some errors
  include a `hint` or `details` member inside that object).
- `warnings`: array of `{"code","message"}` entries (empty array when none).

Human mode writes requested data to stdout and errors/warnings/prompts to
stderr. JSON failure envelopes are still accompanied by a concise human error
line on stderr. Raw child output, environment dumps, and credentials are not
included in JSON errors.

Exit statuses:

| Exit | Meaning | Examples |
| --- | --- | --- |
| `0` | Success, including empty search results. | `version`, `search`, `doctor` with no error checks. |
| `1` | Runtime/internal failure, failed package transaction, or `doctor.findings`. | malformed pacman output, helper/pacman child failure, doctor error check. |
| `2` | Usage/validation error. | unknown command/flag, missing/invalid operand, unsupported flag. |
| `3` | Configuration/environment/offline/elevation-unavailable error. | config syntax/permission/schema error, `offline.refused`, `offline.metadata_unavailable`, `elevation.unavailable`, `sandbox.unavailable`. |
| `4` | Not found. | `package.not_found`, `source.not_found`, `state.operation_not_found`. |
| `5` | Policy/refusal/consent/cancellation/verification error. | `policy.*`, `review.required`, `consent.required`, `cancelled`, `plan.stale`, `verification.failed`, `source.exists`, `helper.rejected`, `elevation.denied`. |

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
  fragments or regular expressions.
- Default `--source auto` follows `sources.order` from effective config
  (default `["official","external","aur"]`). `--source official` or
  `--source aur` restricts the query to that class. `--source external` fails
  closed with `source.unavailable` (exit 3) because external metadata search is
  not implemented in v0.1.
- Official search invokes fixed read-only `pacman -Ss --color never -- <terms>`
  with POSIX ERE metacharacters escaped; all terms must match literally (AND
  semantics). No match is success with empty `items`.
- AUR search (also used by auto mode) performs one live AUR RPC v5 query per
  term over HTTPS and intersects package names across terms (AND semantics).
  Each AUR term must be 2–256 bytes using letters, digits, `@ . _ + -`, and
  must not start with `-` or `.`. Because default auto includes AUR, a
  one-character term fails validation even if official search would accept it;
  use `--source official` for official-only grammar.
- In auto mode, `"external"` is skipped with warning `source.unavailable`; a
  failed auto AUR query is reported as a warning and official results still
  succeed, while an explicit `--source aur` failure is fatal.
- `--offline` makes no network calls: official queries use local pacman data;
  auto mode skips AUR with warning `source.unavailable`; explicit `--source aur`
  fails `offline.metadata_unavailable` (exit 3).
- `--root <existing-absolute-dir>` runs official read-only queries against that
  alternate root (prefixes read-only pacman queries with `--root`); it does not
  apply to AUR.
- JSON `data`: `{"items":[{"name","version","arch","description","source":{"kind","id"}}],"freshness":[{"source":{"kind","id"},"offline","stale","fetched_at","revision","age_seconds"}]}`.
  AUR items report `"arch":"unknown"` because AUR RPC v5 metadata does not carry
  architecture; AUR metadata is advisory only and never implies approval/build
  eligibility.

Example:

```sh
pscku --json --source official search bash
pscku search --source official --root /mnt/root bash
```

### info

```text
pscku info <target>... [--source <auto|official|external|aur>] [options]
```

- Operands: 1–256 package targets. Official targets are package names or
  `repo/name`; AUR targets are package/pkgbase names (no repository slash).
- `--source` semantics match `search`; `--source external` fails
  `source.unavailable` (exit 3).
- Explicit `--source official` returns official metadata from `pacman -Si`
  joined with local installed state (`pacman -Q`). Any missing target fails the
  whole command with `package.not_found` (exit 4) and `data: null`.
- Explicit `--source aur` returns batched exact AUR metadata lookups (batches up
  to 100 names). Missing names fail `package.not_found` (exit 4) with no partial
  result; a name mapping to multiple package bases fails `choice.required`
  (exit 5) with ordered candidates; rerun with an exact pkgbase.
- In default auto mode, official lookup runs first; unresolved bare targets are
  then looked up in AUR metadata. Slash-qualified targets are official-only. A
  missing slash target or missing auto target fails closed; the isolated
  external layer is skipped with warning `source.unavailable` in auto mode.
- `--offline` with unresolved targets that would need AUR fails
  `offline.metadata_unavailable` (exit 3); `--source official` can be used for
  local-only official metadata. `--root` applies to official queries only.
- JSON `data`: `items` entries add `installed` (bool) and `installed_version`
  (string or null); AUR items always report `installed:false` and
  `installed_version:null` because AUR metadata is never installed state.

Example:

```sh
pscku info bash
pscku --json --source aur info some-pkgbase
```

### list

```text
pscku list [options]
```

- No operands. Runs fixed read-only `pacman -Q --color never` and returns
  installed packages sorted by name.
- `reason` is always `"unknown"` in v0.1: a plain `pacman -Q` query does not
  expose explicit/dependency install reason, and pscku does not guess.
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
- JSON `data`: `{"items":[{"name","current_version","candidate_version","source":{"kind":"official","id":"<repo>"},"ignored":bool}] ,"freshness":[...]}`.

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
  repositories; it never searches or selects AUR or external sources.
- `remove` accepts one or more exact installed package names (no repository
  qualifier, path, or option-like string). It maps to `pacman -R` and preserves
  modified files as `.pacsave`; recursive/no-save flags are not v0.1 options.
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
  v0.1 CLI: freshness labels may show unknown/stale metadata, so a dry-run is
  not proof that local sync databases are fresh (see release notes).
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
managed public keys. In v0.1 they do **not** fetch manifests, verify manifest
signatures, or use sources for `search`/`info`/mutations. Source commands accept
common presentation flags (`--json`, color, quiet/verbose, `--no-input`, help/
version) but reject `--config`, `--no-config`, `--profile`, `--offline`,
`--root`, and `--source`.

#### source add

```text
pscku source add <id> <location> --fingerprint <40-or-64-hex> [...] \
  [--key-file <path> ...] [--allowed-origin <https-origin> ...] [--kind manifest]
```

- `<id>` matches `^[a-z0-9][a-z0-9_-]{0,31}$` and cannot be a reserved name
  (`official`, `external`, `aur`, `local`). Duplicate IDs fail `source.exists`
  (exit 5).
- `<location>` is an absolute `https://` URL or absolute local directory path.
  No network fetch or local read is performed by `source add`.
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
  with `policy.source_unsupported` (exit 5). No unsigned or keyless external
  source is accepted.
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
  3).
- JSON `data`: `{"sources":[...]}`; empty example observed:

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
- On confirmation, deletes the registry entry, pscku-owned source state at
  `<state>/pscku/v1/sources/<id>.json` if present, and managed keyring at
  `<state>/pscku/v1/keyrings/<id>/` if present, and records a consent record at
  `<state>/pscku/v1/consents/source-remove-<id>-<random>.json`. Re-adding the
  source starts with fresh rollback/equivocation memory.
- Mutating command: euid 0 is refused `policy.root_execution_denied` (exit 5).
- JSON `data`: `{"removed":{"id":"<id>"}}`.

### aur commands

`aur` commands do not accept `--root` or `--source`. `aur search`/`aur info`
accept `--config`/`--no-config`/`--profile`/`--offline`; `aur review/build/
install` accept config/profile flags and, where listed, `--commit`/
`--allow-network` (and `--offline` as a general option, though these commands
fail closed before any repository or network action).

#### aur search

```text
pscku aur search <query>... [options]
```

- One to sixteen query terms; each 2–256 bytes using letters, digits,
  `@ . _ + -`, not starting with `-` or `.`; total operand bytes bounded at
  64 KiB. Invalid terms fail `usage.invalid_argument` (exit 2) before any
  network call.
- Queries live AUR RPC v5 over HTTPS (`https://aur.archlinux.org`), one request
  per term, intersecting package names across terms (AND semantics). Results
  are capped at 500; larger responses are rejected, not truncated.
- `--offline` fails `offline.metadata_unavailable` (exit 3) without network
  calls or cache lookup (there is no AUR metadata cache in v0.1).
- Read-only advisory metadata; never executes PKGBUILDs/makepkg or elevates.
- JSON `data`: `{"items":[{"name","version","arch":"unknown","description","source":{"kind":"aur","id":"aur"}}],"freshness":[...]}`.

#### aur info

```text
pscku aur info <pkgbase>... [options]
```

- One to 256 AUR package names/bases; batched exact RPC v5 lookups (up to 100
  names and bounded URL length per request).
- Every target must resolve; if any is missing the whole command fails
  `package.not_found` (exit 4) with `data: null` and no partial items. A name
  mapping to multiple package bases fails `choice.required` (exit 5) with
  ordered candidates; rerun with an exact pkgbase.
- `--offline` fails `offline.metadata_unavailable` (exit 3).
- JSON `data`: `{"items":[{"name","version","arch":"unknown","description","source":{"kind":"aur","id":"aur"},"installed":false,"installed_version":null}],"freshness":[...]}`.

#### aur review, aur build, and aur install (fail closed in v0.1)

```text
pscku aur review <pkgbase> [--commit <full-sha>]
pscku aur build <pkgbase> [--commit <full-sha>] [--allow-network]
pscku aur install <pkgbase>
```

These commands are registered and validate their operand/option syntax, but
are **not implemented** in v0.1. They fail closed without fetching git
repositories, executing PKGBUILDs/makepkg, running a sandbox, recording
approval, or installing packages:

- `aur review <pkgbase>` -> `review.required` (exit 5), details
  `implemented:false`, `reason:"not_implemented_v0_1"`. No repository is fetched
  and no approval is recorded.
- `aur build <pkgbase>` -> `policy.refused` (exit 5), details
  `implemented:false`, `reason:"not_implemented_v0_1"`. No sandbox/makepkg runs.
- `aur install <pkgbase>` -> `policy.verified_staging_unavailable` (exit 5),
  with details including `pkgbase` and a hint that build success does not
  authorize installation and no local package path is passed to root.
- Invalid pkgbase/commit syntax or missing/extra operands fail with usage errors
  (exit 2) before the fail-closed refusal. `--yes` is not accepted on any aur
  command. Euid 0 is refused `policy.root_execution_denied` (exit 5) for these
  mutating commands.

Example observed refusal:

```json
{"schema":"pscku.output.v1","ok":false,"command":"aur.review","data":null,"error":{"code":"review.required","message":"AUR review is not implemented in v0.1; no repository was fetched and no approval was recorded","details":{"implemented":false,"operation":"aur.review","pkgbase":"demo","reason":"not_implemented_v0_1"}},"warnings":[]}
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
  config (`config.load`), resolved pacman/pscku paths, pacman `db.lck` presence
  (`pacman.lock`, warning only; never removed), registry (`registry.load`),
  state and unresolved operations (`state.load`, `state.unresolved`), state and
  cache private permissions (`state.permissions`, `cache.permissions`), helper
  path safety/ownership/mode (`helper.capability`), elevation executable
  presence (`elevation.capability`, presence only, policy not verified), and
  offline capability labeling (`offline.capability`).
- A missing helper is a warning; unsafe helper path, unresolved operations, or
  other `error` checks make the report unhealthy, returning
  `doctor.findings` (exit 1) with `error.details.checks`. Warnings alone still
  exit 0.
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
  keyrings, or package files.
- Actions:
  - `--checkpoint`: rebuild missing/stale operation checkpoint from immutable
    event log.
  - `--quarantine`: move corrupt pscku-owned state/journal files into pscku
    quarantine with a reason record.
  - `--release-pins`: release stale pscku pins/leases not referenced.
  - `--cache-maintenance`: exclusive-lock bulk cleanup of pscku-owned cache
    temp/orphans, usage recompute, corrupt pscku cache quarantine; `git/`,
    `locks/`, and unknown cache entries are not bulk-maintained. Only safely
    removable known owned paths are touched; outside roots are not traversed.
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
   discovery, explicit config/env config/profile selection, and forces built-in
   defaults, but `PSCKU_OFFLINE` and CLI overrides still apply.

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
- `network.offline`: boolean; effective offline makes real mutations fail
  `offline.refused` (exit 3) and AUR metadata queries fail/no-op as described
  above.
- `sources.order`: permutation of exactly `official`, `external`, `aur`;
  read-only ordering for `search`/`info` auto selection. Ordering `external`
  before `official` produces warning `config.shadowing`; external metadata is
  still unavailable in v0.1 and skipped with a warning in auto mode.
- `aur.build.backend` enum `bwrap|nspawn|podman` (default `bwrap`),
  `aur.build.network` (default false), `aur.build.install_after_build`
  (default false). These keys are recognized and loaded; v0.1 `aur build` fails
  closed before using them, so they do not enable AUR builds. Invalid
  enum/type/unknown keys are config errors (exit 3).
- Root config may also use `profile`, `include` (literal relative/absolute
  paths, no URI/glob/tilde expansion), and `profiles` overlays; include/profile
  limits apply (256 KiB per file, 1 MiB total, 16 files, depth 8, 32 profiles).

Environment overrides:

- `PSCKU_CONFIG`: explicit config path (overridden by `--config`; disabled by
  `--no-config`).
- `PSCKU_PROFILE`: profile name (overridden by `--profile`; disabled by
  `--no-config`).
- `PSCKU_OFFLINE`: `true`, `false`, `1`, or `0`; invalid value fails
  `config.env_value` (exit 3). Still applies with `--no-config`. CLI `--offline`
  takes precedence.
- `NO_COLOR` (non-empty) and `TERM=dumb` disable color in auto mode.
- `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`, `HOME` determine user
  paths. Relative/invalid XDG values fall back to `HOME` defaults; unusable
  bases fail closed when required.

Configuration load/parse failures are `config.*` errors with exit 3 and include
the file/field context where known. Config never overrides the fixed helper path,
closed helper grammar, fixed helper actions, or root/offline/TTY mutation gates.

## Filesystem paths

`${XDG_CONFIG_HOME:-$HOME/.config}`, `${XDG_STATE_HOME:-$HOME/.local/state}`,
and `${XDG_CACHE_HOME:-$HOME/.cache}` are used when set to usable absolute paths;
otherwise `$HOME`-based defaults apply.

| Purpose | Path | Notes |
| --- | --- | --- |
| System config | `/etc/pscku/config.json` | Fixed; root-owned if present; not XDG-searched. |
| User config | `<config>/pscku/config.json` | Optional; merged over system config unless explicit config selected. |
| Source registry | `<config>/pscku/sources.json` | Strict `pscku.sources.v1`; private `0600` regular file in private `0700` directory; no symlinks; atomic locked writes. |
| Durable state root | `<state>/pscku/v1/` | Private `0700` directories/files per pscku rules. |
| Source state | `<state>/pscku/v1/sources/<id>.json` | Removed by `source remove` after exact-ID confirmation. |
| Managed keyring | `<state>/pscku/v1/keyrings/<id>/` | Per-source private `0700` dir/`0600` files, public keys only, no symlinks; managed by fixed `/usr/bin/gpg`. |
| Consents | `<state>/pscku/v1/consents/<ref>.json` | `source remove` records `source-remove-<id>-<random>.json`. |
| Operations/pins/locks/approvals | `<state>/pscku/v1/{ops,pins,locks,approvals}/` | Operation journal checkpoints/events, pins/leases, state lock; approvals directory is reserved for AUR review (not implemented in v0.1). |
| Quarantine | `<state>/pscku/v1/quarantine/` | Preserved corrupt state/journal items with reason records from repair. |
| Cache root | `<cache>/pscku/v1/` | Disposable pscku-owned cache (`tmp/`, `workspaces/`, `blobs/`, `entries/`, `quarantine/`, `locks/`, `budget/`, `git/`). v0.1 CLI does not populate a metadata cache; only `repair --cache-maintenance` performs bulk cleanup of owned cache content. |
| Reserved logs | `<state>/pscku/logs/pscku.log`, `<state>/pscku/logs/pscku-audit.log` | Paths defined by the internal logging/paths packages, but the v0.1 CLI does not wire structured logging to these files and does not claim tamper-proof logs. |
| Helper audit | `/var/log/pscku/helper-audit.jsonl` | Fixed root-owned `0600` file in `0700` directory; mandatory helper audit sink; JSONL schema `pscku.helper.audit.v1`. |

Sensitive/source paths are never passed to the root helper. The helper reads no
user config, registry, keyring, state, cache, or logs; it writes only the fixed
root audit sink and runs pacman against the host's configured pacman policy.

## Security guarantees and v0.1 limitations

### Guarantees implemented in v0.1

- **No root orchestration.** Mutating commands refuse euid 0 before side
  effects. The only privileged path is the fixed non-setuid helper launched via
  fixed `/usr/bin/sudo --`.
- **Closed helper grammar.** Helper accepts exactly `install <targets...>` (one
  to 256 targets, optional official `repo/` and no v0.1 CLI constraints),
  `remove <exact names...>`, and `full-upgrade` (no operands). It independently
  rejects raw options, `--noconfirm`, paths, URLs, `-U`, leading `-`/`.`, `..`,
  shell metacharacters, duplicates, and over-limit inputs; constructs fixed
  pacman argv with `--`; fixed environment/cwd/absolute binary; no shell.
- **Mandatory fail-closed audit.** The helper writes a bounded pre-launch audit
  record before spawn and refuses to spawn if the audit sink is absent/unsafe or
  cannot be written. It records accepted/denied decisions, validated targets,
  argv digest, exit status/signal, and duration; it never logs secrets or raw
  child output.
- **Interactive-only mutations.** Real package mutations require stdin and
  stderr TTYs; no `--noconfirm` path; pacman prompts preserved; plan summary and
  prompts on stderr; JSON stdout kept clean; `--yes` only skips pscku's own
  confirmation after resolution and revalidation.
- **Plan binding/revalidation.** `--dry-run` is read-only; `--plan-digest`
  mismatch or context drift before elevation fails `plan.stale` with no
  elevation or fallback.
- **Read-only official queries.** Fixed `pacman -Ss/-Si/-Q/-Qu` argv, no
  `-Sy`/refresh, no shell, no elevation, literal escaped search matching.
- **Strict local files.** Strict JSON config/registry with size/duplicate/
  trailing-data limits, ownership/mode admission checks, no symlink following in
  registry/keyring/state helpers, atomic locked registry writes, private state
  and keyring permissions, public-key-only validation through fixed
  `/usr/bin/gpg` with sanitized environment and managed homedir.
- **Offline/security refusals.** Offline mutations fail `offline.refused`;
  real mutations with `--root` fail `policy.root_override_denied`; unsupported
  external/pacman-repo selections fail `policy.source_unsupported`; AUR
  review/build/install fail closed; repair only touches pscku-owned state/cache
  after explicit confirmation.
- **Secret and output hygiene.** No password flags/fields or askpass/`sudo -S`
  handling; stdin is never used as package/config/source input; JSON errors are
  bounded/sanitized without raw child stderr; `source remove` requires exact
  typed ID confirmation; diagnostics redact secret-like fields.

### Honest v0.1 limitations and non-guarantees

- **Official-only mutations.** `install`, `remove`, and `upgrade` operate only
  on configured official repositories. Local package files, AUR packages, and
  external artifacts cannot be installed. There is no `-U` helper action and no
  verified staging; `aur install` always fails
  `policy.verified_staging_unavailable`.
- **AUR review/build/install are not implemented.** They fail closed without
  fetching git repositories, running the bwrap sandbox, invoking `makepkg`, or
  recording approval. Internal sandbox/review libraries exist and are
  unit-tested but are not wired into the CLI and are not supported behavior.
- **External sources are registry/keyring-only in v0.1.** `source` commands can
  register a signed-manifest-style entry and import explicit public keys, but
  no manifest fetch, signature verification, catalog, or metadata search/info
  path is wired into the CLI. `--source external` fails `source.unavailable`;
  auto mode skips external with a warning. `pacman-repo` sources are rejected
  `policy.source_unsupported`. Proposed external-catalog behavior in design
  documents is not active.
- **AUR metadata is live, uncached, and advisory.** `aur search/info` make HTTPS
  requests to the AUR RPC v5 endpoint with no local cache and no offline
  metadata fallback (`offline.metadata_unavailable`). AUR metadata is not a
  security review or install approval and never authorizes any build/install.
- **No unattended mutations and no `--noconfirm`.** Non-TTY, piped, or
  `--no-input` mutations fail closed. There is no config key or flag to enable
  unattended execution; pacman's interactive prompts cannot be suppressed by
  pscku.
- **No password/askpass/GUI/desktop integration.** Only fixed system sudo is
  used by the production CLI; `doas`/`pkexec` support exists only inside the
  internal elevation library and is not selectable through v0.1 config/CLI.
  There is no `PSCKU_ELEVATE`, `PSCKU_DESKTOP_OVERRIDE`, askpass, `zenity`,
  `kdialog`, `sudo -S`, or notification behavior.
- **No helper/policy automation.** `make` does not install the helper or CLI,
  does not write sudoers/polkit/doas policy, and pscku never edits those files.
  Administrators must install root-owned `0755` non-setuid helper and configure
  narrow sudo policy manually. `doctor` verifies helper path/permissions but not
  sudo policy; `elevation.capability` is presence-only.
- **No package-content sandbox or rollback.** Official package scripts, hooks,
  and maintainers' code run with package-manager privileges and can modify the
  system. pscku preserves pacman's configured signature/hook policy but makes no
  hook-security claim, no transactional rollback guarantee, and no guarantee
  about `.pacnew` or reboot effects.
- **Local state/logs are not tamper-proof.** Same-UID users can modify
  user-owned files. The helper audit sink is root-owned but still depends on
  host filesystem/log integrity. v0.1 CLI does not wire user structured logs.
- **No network deployment.** The build/release script only creates local
  `dist/` artifacts and checksums; it does not push, publish, deploy, or read
  credentials. CI checks format/vet/tests/build/checksums only.
- **Build metadata note.** The source default is `0.1.0`, but local untagged
  `make build` reports `0.1.0-dev` unless `PSCKU_VERSION=0.1.0` is set (or a
  matching tag exists). See [building](#building-testing-and-release-metadata).

## Troubleshooting

- **`policy.unattended_unsupported` (exit 5) on mutation:** run `install`,
  `remove`, or `upgrade` from an interactive terminal with both stdin and stderr
  attached to a TTY, without `--no-input`/pipes. Use `--dry-run` for
  non-interactive previews.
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
- **`config.permission` / `config.unreadable` (exit 3):** ensure config/registry
  files are regular, not group/world-writable, owned by root (system) or your
  UID (user), and not symlinked to unsafe locations.
- **`offline.metadata_unavailable` (exit 3):** AUR metadata is uncached in
  v0.1. Run without `--offline`, or use `--source official` for official local
  metadata.
- **`source.unavailable` (exit 3) with `--source external`:** external metadata
  search/info is not implemented in v0.1; use `--source official` or
  `--source aur`. `source list` still works for the local registry.
- **`review.required` / `policy.refused` / `policy.verified_staging_unavailable`
  from `aur` commands:** expected v0.1 fail-closed behavior; AUR
  review/build/install are not implemented.
- **`doctor.findings` (exit 1):** inspect `error.details.checks` (JSON) or the
  doctor table for failing checks, then repair only pscku-owned state with
  `pscku repair` as appropriate. Never delete pacman `db.lck` or pacman files.
