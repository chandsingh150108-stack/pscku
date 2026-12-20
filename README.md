# pscku

pscku is an unprivileged Arch Linux package workflow CLI, currently at **v0.1.0**.
It provides read-only queries of official repositories and AUR metadata, gated
official package mutations through one fixed privileged helper, a strict
external-source registry and public-key workflow, local diagnostics, and
pscku-owned repair.

The design documents in [`docs/design/`](docs/design/) and
[`docs/research/`](docs/research/) describe the broader v1 design. This README,
[`docs/usage.md`](docs/usage.md), and
[`docs/release/v0.1.0.md`](docs/release/v0.1.0.md) describe the behavior that is
actually present in v0.1.0; where they differ, the v0.1 limitations below apply.

## v0.1 supported surface

| Area | Commands | v0.1 behavior |
| --- | --- | --- |
| Information | `version`, `help` | Print version or help without loading configuration. |
| Official metadata | `search`, `info`, `list`, `upgradeable` | Read-only queries over the host's configured official pacman repositories and local package databases. No database refresh and no elevation. |
| Official mutations | `install`, `remove`, `upgrade` | Read-only planning with `--dry-run`; otherwise interactive-TTY-only execution through the fixed helper. Official repositories only. |
| External source registry | `source add`, `source list`, `source remove`, `source enable`, `source disable` | Strict local registry and managed public-key operations. No manifest fetching or external metadata search/info in v0.1. |
| AUR metadata | `aur search`, `aur info` | Read-only, live AUR RPC v5 metadata lookups. Advisory only; no cache, no PKGBUILD execution. |
| AUR mutations | `aur review`, `aur build`, `aur install` | Not implemented in v0.1; each fails closed with a structured policy/review error. |
| Diagnostics | `doctor` | Local, read-only, offline checks of host, tools, config, pacman paths/lock, registry, state, permissions, helper path, and elevation tool presence. |
| Recovery | `repair` | Idempotent, confirmation-gated maintenance of pscku-owned state and cache only. |

See [`docs/usage.md`](docs/usage.md) for exact operands, options, examples,
JSON shapes, and fail-closed behavior.

## Safety posture

- **Unprivileged orchestration.** pscku never installs setuid/setgid binaries
  and refuses mutating commands when invoked with euid 0.
- **One fixed privileged boundary.** The only privileged pscku component is the
  fixed root-owned, non-setuid helper at `/usr/lib/pscku/pscku-helper`. Its
  closed grammar accepts only `install`, `remove`, and `full-upgrade`, validates
  operands independently, writes a mandatory pre-launch audit record to
  `/var/log/pscku/helper-audit.jsonl`, and executes only the fixed absolute
  `/usr/bin/pacman` with a fixed argument vector, fixed environment, and fixed
  working directory. It never uses a shell and never accepts raw pacman flags,
  paths, URLs, `-U`, or `--noconfirm`.
- **Interactive mutations only.** Real `install`, `remove`, and `upgrade`
  operations require interactive `stdin` and `stderr` TTYs and refuse
  `--no-input` or non-TTY execution with `policy.unattended_unsupported` (exit
  5). There is no unattended mutation mode and no `--noconfirm` option.
- **Plan revalidation and preserved prompts.** `--dry-run` prints a plan and
  `plan_digest` without elevation or durable mutation. Real execution prints
  the plan on stderr, confirms unless `--yes` is given, re-resolves and
  re-validates the plan digest immediately before elevation, and leaves pacman's
  own prompts intact. `--yes` skips only pscku's confirmation prompt.
- **Fixed system elevator.** The v0.1 CLI uses only fixed `/usr/bin/sudo --`
  followed by the fixed helper path. Authentication stays with the host's sudo
  policy; pscku performs no password/askpass/GUI prompt handling and has no
  fallback elevator or configurable helper path.
- **Fail closed.** Strict JSON configuration and source registry parsing, private
  file permissions, no-symlink checks for registry/keyring/state/helper paths
  (configuration follows a symlink only after checking its target), offline
  mutation refusal, and structured errors are used throughout. `--json` keeps stdout to exactly one
  `pscku.output.v1` envelope; diagnostics, warnings, prompts, and mutation child
  output go to stderr.
- **AUR/build caution.** AUR metadata is advisory only. AUR review, build
  sandboxing, and staged installation are not wired into the v0.1 CLI and fail
  closed without fetching repositories or executing PKGBUILDs.

## Build and test

Prerequisites: Go 1.23 or newer (the module declares `go 1.23`) and Bash on
Linux. The build uses `CGO_ENABLED=0`.

```sh
make test        # go test -count=1 ./...
make vet         # go vet ./...
make fmt-check   # fail if tracked *.go files are not gofmt-clean
make build       # CGO_ENABLED=0 bash scripts/build-release.sh -> dist/
make release     # test, vet, fmt-check, build, then verify dist/SHA256SUMS
make clean       # remove dist/ only
```

`make build` produces `dist/pscku`, `dist/pscku-helper`, and
`dist/SHA256SUMS`. The release script never pushes, publishes, deploys, or reads
credentials. Untagged local builds resolve the build version to `0.1.0-dev`
unless `PSCKU_VERSION=0.1.0` (or a `v0.1.0` tag) is supplied; see
[`docs/usage.md`](docs/usage.md#building-testing-and-release-metadata).

## Installation layout and administrator policy

`make` does **not** install either binary and does not write any policy files.
An administrator installs both binaries manually in a root-owned layout:

| Path | Owner/mode | Purpose |
| --- | --- | --- |
| `/usr/bin/pscku` | root-owned `0755` | Unprivileged user-facing CLI (conventional location; not hard-coded by pscku). |
| `/usr/lib/pscku/pscku-helper` | root-owned `0755`, **not setuid/setgid** | Fixed privileged helper path hard-coded by pscku. |
| `/var/log/pscku/helper-audit.jsonl` | root-owned file `0600` in root-owned `0700` directory | Mandatory helper audit sink; the helper creates/validates it and fails closed if unsafe. |

Administrator-configured sudo policy must allow launching **only** the fixed
helper, with no `NOPASSWD`, no `SETENV`, no shell, no wildcard arguments, and no
direct `/usr/bin/pacman` rule. Example `/etc/sudoers.d/pscku` (root-owned mode
`0440`, validated with `sudo visudo -cf /etc/sudoers.d/pscku`):

```text
# Illustrative policy: only the fixed helper is elevated.
%pscku ALL=(root) NOSETENV: /usr/lib/pscku/pscku-helper
```

Because no arguments are listed in the rule, sudo permits arbitrary arguments
to that helper; the helper's own closed grammar rejects anything outside the
three supported actions and validated package operands. See
[`docs/usage.md`](docs/usage.md#installation-helper-boundary-and-admin-policy)
for setup steps, audit behavior, and verification.

## v0.1 limitations at a glance

- Official-repository `install`, `remove`, and `upgrade` only; AUR/external
  packages are never selected as mutation targets.
- `aur review`, `aur build`, and `aur install` are not implemented and fail
  closed; no sandbox, `makepkg`, or AUR install path is exposed by the CLI.
- External sources can be registered and their public keys managed, but
  `search`/`info` do not fetch external manifests or metadata in v0.1;
  `--source external` fails with `source.unavailable`, and automatic source
  selection skips external with a warning. `pacman-repo` sources are rejected.
- AUR metadata is fetched live from the AUR RPC v5 endpoint over HTTPS; there is
  no metadata cache in v0.1, and offline AUR metadata queries fail with
  `offline.metadata_unavailable`.
- No unattended package mutations, no `--noconfirm`, no password/askpass/GUI
  integration, no configurable helper/elevator path, and no desktop
  notifications.
- `make` does not install binaries, configure sudoers, or install a helper.
- Package installation remains root-equivalent for package scripts and hooks;
  pscku does not sandbox installed packages or provide transactional rollback.

## Documentation

- [`docs/usage.md`](docs/usage.md): complete command and option reference,
  JSON envelope, configuration, paths, helper setup, repair, and troubleshooting.
- [`docs/release/v0.1.0.md`](docs/release/v0.1.0.md): release notes and observed
  verification commands/results.
- [`CHANGELOG.md`](CHANGELOG.md): v0.1.0 component, test, and limitation summary.
- [`docs/testing/v0.1-stress-test-report.md`](docs/testing/v0.1-stress-test-report.md):
  multi-agent stress-test evidence, including the 30-concurrent-session snapshot.
- [`docs/design/security-model.md`](docs/design/security-model.md) and
  [`docs/design/cli-contract.md`](docs/design/cli-contract.md): broader design
  contracts and rationale.
