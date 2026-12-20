# Changelog

All notable changes to pscku are recorded here. Release notes and observed
verification results for the v0.2.0 line are in
[`docs/release/v0.2.0.md`](docs/release/v0.2.0.md); v0.1.0 notes remain in
[`docs/release/v0.1.0.md`](docs/release/v0.1.0.md).

## [0.2.0]

This release adds verified external signed-manifest metadata and AUR
review/approval plus sandboxed build workflows, while keeping official
repositories as the only mutation source and keeping AUR/external installation
fail-closed. Verification results and observed commands for this line are
recorded in [`docs/release/v0.2.0.md`](docs/release/v0.2.0.md).

### Components

- **Version and build metadata** (`internal/buildinfo`,
  `scripts/build-release.sh`):
  - Compiled-in default version bumped to `0.2.0`; the release script fallback
    is `0.2.0-dev` when no `PSCKU_VERSION` and no matching `git describe` tag is
    available.
  - Existing `make build`/`make release` flow and metadata injection remain
    stdlib-only and Go 1.23 compatible.
- **External signed-manifest sources** (`internal/external`,
  `internal/externalsource`, `internal/manifestcatalog`,
  `internal/httpsfetch`, `internal/sigverify`, `internal/cache`,
  `internal/app`):
  - Manifest parser cut over to strict `pscku.manifest.v1` with all-or-nothing
    validation, bounded limits, safe filenames/URLs, duplicate rejection, and
    identity-only catalog entries (`description: null`, `identity_only`).
  - Durable per-source state (`pscku.source.state.v1`) at
    `<state>/pscku/v1/sources/<id>.json` binding configuration fingerprint,
    revision, verified fingerprint, and manifest/signature blobs; content-
    addressed cached manifest/signature blobs under
    `<cache>/pscku/v1/blobs/sha256/<2-hex>/<62-hex>`; config-mismatch,
    revision rollback, and same-revision equivocation rejection.
  - Verified loading service with fixed `/usr/bin/gpg` detached-signature
    verification using an isolated private keyring copy, bounded SSRF-resistant
    HTTPS adapter (no redirects, pinned validated addresses, no ambient proxy),
    contained local-directory transport, offline cached replay, and online
    manifest-availability transport fallback labeled stale (`offline:false,
    stale:true`); signature/integrity failures never fall back.
  - `search`/`info` integration for `--source external` and `--source auto`:
    explicit errors fail closed; auto search/info surface per-source warnings
    and failed-source freshness; registry order and `sources.order` are
    honored; auto info falls through unresolved bare targets and joins external
    installed state by exact name; `--no-config` disables external (auto omits
    it, explicit fails `source.unavailable`).
  - Source lifecycle hardening: persistent per-source lifecycle lock at
    `<state>/pscku/v1/locks/source-<id>.lock`, cleanup of a newly created
    keyring on failed registry add, lock-protected removal, and durable
    source-state/keyring deletion after exact-ID confirmation.
- **AUR review and approval** (`internal/aurgit`, `internal/aurreview`,
  `internal/aurbuild`, `internal/opsjournal`, `internal/app`):
  - Fixed controlled Git retrieval (`/usr/bin/git`, no shell, sanitized
    environment, no hooks/submodules/credentials, exact full commit
    verification) into fresh private temporary workspaces; no persistent Git
    cache.
  - Bounded validated tree reading/materialization (regular blobs only, modes
    `100644`/`100755`, safe paths, tree/blob/total limits) and pure `.SRCINFO`
    parsing.
  - Durable approval store schema `pscku.aur.approval.v1` at
    `<state>/pscku/v1/approvals/<approval-key>.json` (`key = sha256(pkgbase +
    "\0" + commit)`), private 0700/0600/no-symlink checks, persistent sidecar
    lock, atomic exactly-once publication, and prior-approval scan.
  - Interactive `aur review`: stdin+stderr TTY gate, review ordering before
    prompt, complete file list/prior diff/risk highlights/SRCINFO rendering
    (bounded and control-escaped; JSON presentation on stderr, human on
    stdout), exact typed `approve` confirmation, prior-diff/unavailable/scan
    warnings, and no approval written on cancellation/failure.
- **AUR sandboxed build** (`internal/buildsandbox`, `internal/aurbuild`,
  `internal/aurgit`, `internal/aurreview`, `internal/app`):
  - `.SRCINFO` build/check dependency extraction and rootfs matching by exact
    name or `provides` with version constraints; unmet dependencies fail
    `build.failed` with per-dependency `planner.build.dependency_unmet`
    diagnostics and never auto-install.
  - Fixed `bwrap` preflight: exact `/usr/bin/bwrap`, administrator-provisioned
    `/usr/lib/pscku/buildroot` with `/usr/bin/makepkg`, `/etc/makepkg.conf`,
    and pacman local package database; capability probing for user namespaces,
    seccomp, no-new-privs, die-with-parent, overlayfs, and cgroup v2 metadata.
  - Build runner compiles a fixed classic-BPF seccomp deny-list filter for
    `amd64`/`arm64` supplied on fd 3, executes fixed bwrap args/env/cwd with
    namespaces, capability drop, overlay rootfs, private tmpfs limits,
    `--unshare-net` by default, stdin/stdout/stderr to `/dev/null`, process
    group isolation, and 30-minute timeout with SIGKILL cleanup.
  - Config/key refusals before build (`nspawn`/`podman` unsupported,
    `aur.build.network=true` refused, `install_after_build=true` unsupported,
    invalid config errors), approval gate before build workspace/preflight, and
    per-invocation `--allow-network` requiring interactive stdin+stderr TTY
    confirmation recorded as an `AUR_BUILD_NETWORK` consent before execution.
  - Output artifact validation (regular files only, expected makepkg package
    names/extensions, `.log` handling, per-file/total/count caps, SHA-256/size)
    and success metadata `{filename, sha256, size}`; temporary workspace/output
    cleaned up and nothing installed.
- **Fail-closed gates and maintenance** (`internal/aurmeta`, `internal/app`,
  `internal/repair`, `internal/doctor`):
  - `aur install` remains fail-closed `policy.verified_staging_unavailable`
    with pkgbase + hint details; external artifacts are never downloaded or
    installed; official repositories remain the only mutation target.
  - `repair --cache-maintenance` validates and protects
    `pscku.source.state.v1` `manifest_blob`/`signature_blob` cache references,
    fails closed on corrupt/insecure source state, maintains canonical
    `blobs/sha256` layout, quarantines corrupt cache metadata, and recomputes
    `usage.json`.
  - Deterministic offline tests with injected fakes were added/updated across
    external-source, AUR review/build, repair, and CLI contract packages; no
    real network, git, gpg, bwrap, sudo, or package transactions are required.
- **Documentation** (`README.md`, `docs/usage.md`, design/research status
  headers): documents v0.2 external metadata and AUR review/build scope,
  schemas, paths, failure modes, and explicit limitations, including additive
  deviations from broader v1 design text.

### Verification and bugfixes

Verification was run on the review tree at HEAD `a92475e` (2026-12-20) on
Linux/amd64 with Go 1.27.5 (`go1.27.5-X:nodwarf5`) and `PSCKU_VERSION=0.2.0`:
`env PSCKU_VERSION=0.2.0 make release` exited `0` with
`go test -count=1 ./...` reporting all 49 packages `ok`, `go vet ./...` and
`make fmt-check` passing, the release script building `pscku` `0.2.0` (commit
`a92475e...`, date `2026-12-20T22:42:54Z`) and `pscku-helper`, and
`cd dist && sha256sum -c SHA256SUMS` reporting both files `OK`.
`go test -race -count=1 ./...` exited `0` with all 49 packages `ok`;
`./dist/pscku --version` printed `pscku 0.2.0 (commit a92475e..., built
2026-12-20T22:42:54Z)`; `./dist/pscku --json version` printed a one-line
`pscku.output.v1` envelope with `data.version` `0.2.0`; and Linux/arm64
`CGO_ENABLED=0` cross-builds of `./cmd/pscku` and `./cmd/pscku-helper` exited
`0`. The module remains `go 1.23` stdlib-only and CI declares Go `1.23.x`; no
actual Go 1.23 toolchain, native arm64 runtime, real bwrap/seccomp/makepkg,
git/AUR/network/gpg/sudo/helper/pacman transaction, artifact/AUR/source
installation, or push/publish/deploy was exercised. See
[`docs/release/v0.2.0.md`](docs/release/v0.2.0.md) for the full observed table,
"What was not verified here" boundaries, and the version-metadata note
(`git describe` currently reports `0.1.0-42-g<sha>` without a `v0.2.0` tag or
`PSCKU_VERSION`).

Independent testing/bugfix review findings addressed before this review tree
included the arm64 seccomp `AUDIT_ARCH_AARCH64` (`0xC00000B7`), runner
canonical fixed-argument validation, repair cache blob hardlink quarantine and
validated legacy source locks directory, `patches/*.patch` risk highlighting,
`AuditPKGBUILD` flagged patterns, URL port/percent-encoded control validation,
shared per-source locks coordinated with cache maintenance, concurrent
`source add` keyring cleanup race, `aurgit` output-limit mapping to
`verification.failed`, root read-only component walk validation, registry
location limits, artifact extension allowlist alignment, parallel test temp
isolation, and documentation status/limitations alignment.

### Known limitations

- Official repositories only for package mutations; `aur install` and external
  artifact installation remain unavailable/fail closed.
- External signed-manifest sources support verified metadata `search`/`info`
  only: no artifact download/install, no dependency metadata, `description` is
  `null`, and `pacman-repo` stays rejected.
- AUR metadata is live and uncached (`aur search`/`info` offline fail
  `offline.metadata_unavailable`); there is no persistent Git cache, so offline
  `aur review`/`aur build` fail `source.unavailable`.
- Sandbox limits are partial: namespaces, capability drop, seccomp deny-list on
  `amd64`/`arm64` only, private tmpfs, timeout, process-group kill, and artifact
  caps; there is **no cgroup CPU/memory/PID enforcement** beyond these and
  cgroup v2 presence is only probed.
- An administrator-provisioned `/usr/lib/pscku/buildroot` containing
  `/usr/bin/makepkg`, `/etc/makepkg.conf`, and `/var/lib/pacman/local` package
  metadata with required build/check dependencies is mandatory; pscku never
  creates it or auto-installs dependencies.
- Build logs are not streamed/retained; temporary build output/artifacts are
  cleaned up and only artifact metadata is reported; builds never install.
- No unattended official mutations, no `--noconfirm`, no password/askpass/GUI/
  desktop integration, no configurable helper/elevator path, no rollback, no
  helper/rootfs installer, and no general cache budget/GC beyond
  `repair --cache-maintenance`.
- State/cache locks are advisory `flock` locks assuming a local filesystem;
  local state/logs are not tamper-proof.

## [0.1.0] - 2026-12-20

This is the first integrated pscku CLI release line. It provides a strict
unprivileged CLI surface with a single fixed privileged helper boundary, and it
fails closed for surfaces that are not implemented yet.

### Components

- **CLI entrypoint and grammar** (`cmd/pscku`, `internal/cliargs`,
  `internal/app`):
  - `version`, `help`, `search`, `info`, `list`, `upgradeable`,
    `install`, `remove`, `upgrade`, `source add/list/remove/enable/disable`,
    `aur search/info/review/build/install`, `doctor`, and `repair`.
  - Strict long-option grammar (only `-h` short), duplicate/conflict and
    applicability checks, help/version short-circuits that never load config,
    and bare-invocation terminal handling.
  - `pscku.output.v1` JSON envelope on stdout with one envelope per invocation;
    human diagnostics/warnings/prompts on stderr; bounded/sanitized errors.
  - Euid-0 refusal for mutating commands before side effects.
- **Official repository workflow** (`internal/officialsearch`,
  `internal/planner`, `internal/plannerbridge`, `internal/pacmanconf`,
  `internal/version`):
  - Read-only `search`, `info`, `list`, and `upgradeable` using fixed read-only
    `pacman -Ss/-Si/-Q/-Qu` argv; no refresh (`-Sy`), no network, no elevation.
  - `--dry-run` plan output with `plan_digest`, change lists, freshness labels,
    and advisory manual-effect flags for `install`, `remove`, and `upgrade`.
  - Interactive-only real mutations: TTY check, stderr plan and default-No
    prompt, `--yes` suppression of pscku's prompt only, pre-elevation
    re-resolution/digest revalidation, and `plan.stale` refusal on drift.
  - `--root` limited to read-only/dry-run use; real mutations with `--root` or
    `--offline` fail closed; version constraints, paths, option-like targets,
    and repository-qualified remove targets are rejected in the v0.1 CLI.
- **Fixed privileged helper** (`cmd/pscku-helper`, `internal/helperproto`,
  `internal/elevation`):
  - Fixed path `/usr/lib/pscku/pscku-helper`, root-owned non-setuid, closed
    actions `install`, `remove`, `full-upgrade`; independent operand validation;
    fixed `/usr/bin/pacman` argv with `--`; fixed `LC_ALL=C`, `LANG=C`,
    `PATH=/usr/bin:/bin`; fixed cwd `/`; no shell; no caller environment.
  - Mandatory fail-closed JSONL audit at `/var/log/pscku/helper-audit.jsonl`
    (`0700`/`0600` root-owned), pre-launch and completion records
    (`pscku.helper.audit.v1`).
  - pacman stdout/stderr mapped to helper stderr; unrelated fds closed;
    `--noconfirm`, raw flags, paths, URLs, `-U`, and overrides rejected.
  - Unprivileged client launches only fixed `/usr/bin/sudo --` plus fixed helper
    path in the v0.1 production wiring; no fallback chain, password/askpass/GUI
    handling, or configurable helper/elevator path.
- **Configuration and source trust** (`internal/config`,
  `internal/sourceregistry`, `internal/keyring`, `internal/opsjournal`,
  `internal/paths`):
  - Strict `pscku.config.v1` JSON with includes/profiles, closed enums,
    ownership/mode admission on the final file target (symlinks are followed and
    the target is checked), CLI/env overrides, and fail-closed errors.
  - Strict `pscku.sources.v1` registry at `$XDG_CONFIG_HOME/pscku/sources.json`
    with atomic locked writes, `0600`/`0700` permissions, manifest-only sources,
    `pacman-repo` rejection, and source add/list/remove/enable/disable.
  - Managed per-source public keyrings under
    `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` via fixed `/usr/bin/gpg`, sanitized
    environment, private homedir, public-only key validation, fingerprint
    matching, and atomic publication.
  - Explicit destructive confirmation for `source remove` (exact typed ID),
    consent record, and removal of pscku-owned state/keyring.
  - Durable operation journal/state helpers, private directory/file validation,
    and path resolution for config/state/cache/log locations.
- **AUR metadata and fail-closed gates** (`internal/aur`, `internal/aurmeta`):
  - Read-only `aur search` and `aur info` using live AUR RPC v5 over HTTPS,
    bounded terms/operands/results, AND search intersection, batched exact info,
    missing/ambiguous failure without partial results, and offline refusal
    (`offline.metadata_unavailable`).
  - `aur review` fails `review.required`; `aur build` fails `policy.refused`;
    `aur install` fails `policy.verified_staging_unavailable` without fetching
    repositories, running git/makepkg/sandbox, or passing local paths to root.
- **Diagnostics and repair** (`internal/doctor`, `internal/repair`):
  - Read-only, offline `doctor` covering host, tool versions, config, pacman
    paths/lock, registry, state/unresolved operations, private permissions,
    helper path, elevation tool presence, and offline labeling; error findings
    map to `doctor.findings` (exit 1).
  - Confirmation-gated, idempotent `repair` actions for pscku-owned state/cache
    (`--checkpoint`, `--quarantine`, `--release-pins`, `--cache-maintenance`,
    `--acknowledge-operation`/`--resolution`); never touches pacman DB, cache,
    `db.lck`, keyring, or package files.
- **Build and CI** (`Makefile`, `scripts/build-release.sh`,
  `.github/workflows/ci.yml`):
  - `make test`, `make vet`, `make fmt-check`, `make build`, `make release`,
    `make clean`.
  - `scripts/build-release.sh` builds `dist/pscku`, `dist/pscku-helper`, and
    `dist/SHA256SUMS` with `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, and
    injectable `PSCKU_VERSION`/`PSCKU_COMMIT`/`PSCKU_BUILD_DATE`/
    `SOURCE_DATE_EPOCH` metadata; it never publishes/deploys/reads credentials.
  - CI runs fmt-check, vet, `go test -race -count=1 ./...`, build, and checksum
    verification.
- **Supporting internal packages not exposed as CLI commands in v0.1**:
  archive safety, build sandbox (`bwrap` policy), AUR review/build helpers,
  external manifest/catalog/signature verification, cache, locks, logging,
  desktop/X11 metadata, strict JSON helpers, redaction/human formatting, and
  provider/URL fetch helpers. These are covered by unit tests but are not wired
  into the v0.1 CLI and must not be treated as supported user-facing behavior.

### Verification recorded for this release

The following verification was run on the final tagged source tree with
Go 1.23+ (locally `go1.27.5-X:nodwarf5 linux/amd64`): `make test`,
`go test -race -count=1 ./...`, `go vet ./...`, `make fmt-check`,
`PSCKU_VERSION=0.1.0 make release`, and `./dist/pscku --version` /
`--json --version` all passed, and `sha256sum -c SHA256SUMS` reported both
binaries `OK`. Independent testing findings were addressed before the release
(helper TTY gate, dry-run/real plan-digest invariance, host architecture auto
resolution, pacman group-suffix/UTF-8 parsing, GnuPG 2.4 import status parsing,
secret redaction, unresolved-state scanning, repair lock/pin protections,
doctor v1 root checks, and config path validation).

### Known limitations

- Official repositories only for package mutations; AUR/external artifacts are
  not installable and AUR review/build/install fail closed.
- External sources are limited to local registry and public-key management;
  external metadata search/info and manifest fetching/verification are not wired
  into the v0.1 CLI, and `pacman-repo` is rejected.
- AUR metadata is live, uncached, advisory, and unavailable offline.
- No unattended mutations, no `--noconfirm`, no password/askpass/GUI/desktop
  integration, and no configurable helper/elevator path; production elevation
  uses fixed `/usr/bin/sudo -- /usr/lib/pscku/pscku-helper` only.
- `make` does not install the binaries or helper and does not configure sudoers;
  administrators must install the fixed root-owned `0755` non-setuid helper and
  narrow sudo policy manually.
- Package scripts/hooks remain root-equivalent; no hook-security claim,
  transactional rollback, or tamper-proof user logging guarantee is made.
- The build/release flow produces local artifacts only; there is no network
  deployment or publishing.
