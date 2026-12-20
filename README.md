# pscku

pscku is an unprivileged Arch Linux package workflow CLI, currently at **v0.2.0**.
It provides read-only queries of official repositories, AUR metadata, and
verified external signed-manifest sources; AUR review approval and sandboxed
builds without installation; gated official package mutations through one fixed
privileged helper; a strict external-source registry and public-key workflow;
local diagnostics; and pscku-owned repair.

The design documents in [`docs/design/`](docs/design/) and
[`docs/research/`](docs/research/) describe the broader v1 design and note the
v0.2 implementation subset in their status headers. This README,
[`docs/usage.md`](docs/usage.md), [`CHANGELOG.md`](CHANGELOG.md), and
[`docs/release/v0.2.0.md`](docs/release/v0.2.0.md) describe the behavior
actually present in v0.2.0; where they differ, the v0.2 limitations below
apply.

## v0.2 supported surface

| Area | Commands | v0.2 behavior |
| --- | --- | --- |
| Information | `version`, `help` | Print version or help without loading configuration. |
| Official metadata | `search`, `info`, `list`, `upgradeable` | Read-only queries over the host's configured official pacman repositories and local package databases. No database refresh and no elevation. |
| Official mutations | `install`, `remove`, `upgrade` | Read-only planning with `--dry-run`; otherwise interactive-TTY-only execution through the fixed helper. Official repositories only. |
| External source registry | `source add`, `source list`, `source remove`, `source enable`, `source disable` | Strict local registry and managed public-key operations, with shared persistent per-source locks used by lifecycle commands and online external commits, trust cleanup on failed add, and exact-ID-confirmed removal of registry entry, durable state, and keyring. |
| External metadata | `search`, `info` with `--source external` or `--source auto` | Read-only, verified signed-manifest metadata (`pscku.manifest.v1`) through the configured registry. Search/info expose package identity only (`description: null`); online loads verify detached OpenPGP signatures, persist `pscku.source.state.v1` state plus content-addressed manifest/signature blobs, reject revision rollback/equivocation, and support offline cached replay and online transport-fallback labels. No artifact download or installation. |
| AUR metadata | `aur search`, `aur info` | Read-only, live AUR RPC v5 metadata lookups. Advisory only; no cache, no PKGBUILD execution, offline queries fail `offline.metadata_unavailable`. |
| AUR review and build | `aur review`, `aur build` | `aur review` fetches an exact commit into a fresh controlled workspace, renders files/diff/risks over interactive stdin+stderr TTYs, requires typing `approve`, and writes durable `pscku.aur.approval.v1` records at `<state>/pscku/v1/approvals/<approval-key>.json`. `aur build` requires a matching approval, resolves `.SRCINFO` build/check dependencies against an administrator-provisioned rootfs, and runs fixed `/usr/bin/bwrap` with seccomp, namespaces, tmpfs limits, timeout, and a fresh output directory. Network is disabled unless per-invocation `--allow-network` receives interactive TTY confirmation recorded as `AUR_BUILD_NETWORK` consent. Success reports validated artifact metadata only (`filename`, `sha256`, `size`); temporary output is cleaned up and nothing is installed. |
| AUR/external installation | `aur install`, external artifacts | Not available. `aur install` fails closed with `policy.verified_staging_unavailable`; external manifests/tools do not download or install artifacts. Official-only mutations remain the only install path. |
| Diagnostics | `doctor` | Local, read-only, offline checks of host, tools, config, pacman paths/lock, registry, state, permissions, helper path, and elevation tool presence. |
| Recovery | `repair` | Idempotent, confirmation-gated maintenance of pscku-owned state and cache only; cache maintenance protects manifest/signature blobs referenced by `pscku.source.state.v1` records and safely validates the optional legacy/known source-locks directory. |

See [`docs/usage.md`](docs/usage.md) for exact operands, options, examples,
JSON shapes, source-selection decision rules, manifest/state/approval schemas,
and fail-closed behavior.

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
- **Interactive mutations only.** Real official `install`, `remove`, and
  `upgrade` operations require interactive `stdin` and `stderr` TTYs and refuse
  `--no-input` or non-TTY execution with `policy.unattended_unsupported` (exit
  5). There is no unattended mutation mode and no `--noconfirm` option.
- **Plan revalidation and preserved prompts.** `--dry-run` prints a plan and
  `plan_digest` without elevation or durable mutation. Real execution prints
  the plan on stderr, confirms unless `--yes` is given, re-resolves and
  re-validates the plan digest immediately before elevation, and leaves pacman's
  own prompts intact. `--yes` skips only pscku's confirmation prompt and is not
  accepted by `aur`, `source remove`, or `repair`.
- **Verified external sources.** External `manifest` sources are strict
  `pscku.sources.v1` entries bound to full OpenPGP fingerprints; detached
  `.sig` verification covers the exact raw manifest bytes through fixed
  `/usr/bin/gpg` with an isolated private keyring copy. HTTPS fetching is
  bounded/SSRF-checked with no redirects, and local-directory package URLs are
  contained relative references. Accepted revisions and manifest/signature
  blobs are persisted in private state/cache files; lower revisions and
  same-revision different bytes are rejected. Manifest v1 is identity-only
  (no descriptions or dependency metadata); artifacts are never downloaded or
  installed, and `pacman-repo` sources are rejected.
- **AUR review and build caution.** AUR metadata is advisory only. `aur review`
  and `aur build` run only as an unprivileged user with network access and a
  fresh temporary Git workspace (no persistent Git cache). Review approval binds
  `pkgbase`, exact commit, and every reviewed file's path, mode, and SHA-256;
  any later change requires re-review. Builds require a matching approval,
  fixed `/usr/bin/bwrap`, and an administrator-provisioned read-only rootfs at
  `/usr/lib/pscku/buildroot` containing `makepkg`, `makepkg.conf`, and the
  required build/check dependencies. Builds never auto-install dependencies,
  never install packages, and never stream child logs.
- **Fixed system elevator.** The v0.2 CLI uses only fixed `/usr/bin/sudo --`
  followed by the fixed helper path. Authentication stays with the host's sudo
  policy; pscku performs no password/askpass/GUI prompt handling and has no
  fallback elevator or configurable helper path.
- **Fail closed.** Strict JSON configuration, source registry, manifest, state,
  and approval parsing; private file permissions; no-symlink checks for
  registry/keyring/state/approval/cache paths (configuration follows a symlink
  only after checking its target); root read-only admission checks every existing
  path component is root-owned, not group/world-writable, and not a symlink
  (missing descendants are admitted only under already-admitted ancestors);
  offline mutation refusal; and structured errors are used throughout. `--json`
  keeps stdout to exactly one `pscku.output.v1` envelope; diagnostics, warnings,
  prompts, and mutation child output go to stderr.

## Build and test

Prerequisites: Go 1.23 or newer (the module declares `go 1.23`) and Bash on
Linux. The build uses `CGO_ENABLED=0` and standard-library-only dependencies.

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
credentials.

Build metadata: the compiled-in Go default version is `0.2.0`, while
`scripts/build-release.sh` injects the resolved version. `PSCKU_VERSION` (with
any leading `v` stripped) overrides everything; otherwise the script runs
`git describe --tags --match 'v[0-9]*' --dirty` and uses its stripped output if
available (so untagged or modified trees may report a described or `-dirty`
version); if no matching tag/describe output exists it falls back to
`0.2.0-dev`. To ensure `pscku --version` reports exactly `0.2.0`, build from a
clean tree at a `v0.2.0` tag or set `PSCKU_VERSION=0.2.0`:

```sh
PSCKU_VERSION=0.2.0 make build
./dist/pscku --version
```

See [`docs/usage.md`](docs/usage.md#building-testing-and-release-metadata) for
all metadata variables and fallback details.

## Installation layout and administrator policy

`make` does **not** install either binary, create the build rootfs, or write
any policy files. An administrator installs both binaries manually in a
root-owned layout and separately provisions the build rootfs:

| Path | Owner/mode | Purpose |
| --- | --- | --- |
| `/usr/bin/pscku` | root-owned `0755` | Unprivileged user-facing CLI (conventional location; not hard-coded by pscku). |
| `/usr/lib/pscku/pscku-helper` | root-owned `0755`, **not setuid/setgid** | Fixed privileged helper path hard-coded by pscku. |
| `/var/log/pscku/helper-audit.jsonl` | root-owned file `0600` in root-owned `0700` directory | Mandatory helper audit sink; the helper creates/validates it and fails closed if unsafe. |
| `/usr/lib/pscku/buildroot` | root-owned directory, not group/world-writable, not a symlink | Administrator-provisioned read-only build template for `aur build`; must provide executable `/usr/bin/makepkg`, regular `/etc/makepkg.conf`, and a local package database at `/var/lib/pacman/local` containing all required build/check dependencies. |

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
for setup steps, audit behavior, verification, and build-rootfs provisioning
expectations.

## v0.2 limitations at a glance

- Official-repository `install`, `remove`, and `upgrade` only; AUR/external
  packages and built artifacts are never selected as mutation targets.
- `aur install` fails closed with `policy.verified_staging_unavailable`; there
  is no verified root-side staging path for AUR or external artifacts.
- External signed-manifest sources support verified metadata `search`/`info`
  only. Artifacts are not downloaded, cached, or installed, and `pacman-repo`
  sources remain unsupported. Manifest v1 has no descriptions or dependency
  metadata (`description` is `null`).
- AUR metadata `aur search`/`aur info` is live and uncached; offline queries fail
  `offline.metadata_unavailable`. AUR review/build use fresh temporary Git
  workspaces with **no persistent Git cache**, so offline review/build fail with
  `source.unavailable`.
- `aur review`/`aur build` require network access to resolve/fetch exact AUR
  commits; there is no cached AUR repository or metadata fallback.
- Sandbox isolation is fixed to `/usr/bin/bwrap` with namespaces, capability
  drop, no-new-privs/session/parent-death flags, a seccomp **deny-list**, private
  tmpfs mounts, a wall-clock timeout, and artifact size/count caps. Seccomp
  filters are supported only on `amd64` and `arm64`; there is **no cgroup
  CPU/memory/PID enforcement** beyond namespaces/tmpfs/timeout/artifact caps
  (cgroup v2 presence is only probed).
- An administrator-provisioned `/usr/lib/pscku/buildroot` is required for
  `aur build`, including `/usr/bin/makepkg`, `/etc/makepkg.conf`, and the pacman
  local database (`/var/lib/pacman/local`) with build/check dependencies;
  pscku never auto-installs dependencies or creates the rootfs.
- Build logs are not streamed or retained: the sandbox runner discards child
  stdout/stderr, and the temporary output tree (including artifacts) is removed
  after metadata validation and reporting.
- No unattended package mutations, no `--noconfirm`, no password/askpass/GUI
  integration, no configurable helper/elevator path, and no desktop
  notifications. `--yes` is not accepted for `aur`, `source remove`, or
  `repair`.
- `make` does not install binaries, configure sudoers, install a helper, or
  create the build rootfs.
- pscku-owned state/cache locks are advisory `flock` locks and assume a local
  filesystem; no network-filesystem lock semantics are claimed. The shared
  per-source lock is `<state>/pscku/v1/locks/source-<id>.lock`; online external
  commits also take the exclusive cache maintenance lock
  `<cache>/pscku/v1/.lock`. There is no rollback, no general cache GC/budget
  command beyond `repair --cache-maintenance`, and no helper installer.
- Isolated GPG verification homedir/input files and the compiled seccomp cBPF
  filter are fresh private `0700`/`0600` `O_EXCL` temporary artifacts in the OS
  temporary directory, removed after use. They are intentionally not under
  state/cache v1 so offline verification performs no pscku state/cache/lock
  writes, but they rely on private modes and OS temp cleanup. Existing limits
  remain: no cgroup CPU/memory/PID enforcement, no persistent Git cache, no
  external-artifact or AUR installation, seccomp deny-list only on
  `amd64`/`arm64`, administrator-provisioned build rootfs, and no build log
  streaming/retention.
- Package installation remains root-equivalent for package scripts and hooks;
  pscku does not sandbox installed packages or provide transactional rollback.

## Documentation

- [`docs/usage.md`](docs/usage.md): complete command/option reference, JSON
  envelope and freshness rules, external-source manifest/state schemas,
  AUR review/build workflows, configuration, paths, helper setup, repair, and
  troubleshooting.
- [`CHANGELOG.md`](CHANGELOG.md): v0.2.0 component and limitation summary plus
  the preserved v0.1.0 history.
- [`docs/release/v0.2.0.md`](docs/release/v0.2.0.md): v0.2.0 release notes and
  recorded verification details.
- [`docs/release/v0.1.0.md`](docs/release/v0.1.0.md): v0.1.0 release notes.
- [`docs/design/security-model.md`](docs/design/security-model.md) and
  [`docs/design/cli-contract.md`](docs/design/cli-contract.md): broader design
  contracts and rationale, with status headers describing v0.2 qualifications.
