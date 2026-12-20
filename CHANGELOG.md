# Changelog

All notable changes to pscku are recorded here. Release notes with verification
details for the v0.1.0 line live in
[`docs/release/v0.1.0.md`](docs/release/v0.1.0.md).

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
    ownership/mode/no-symlink admission, CLI/env overrides, and fail-closed
    errors.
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

Observed on 2026-12-20 in this repository with Go
`go1.27.5-X:nodwarf5 linux/amd64`:

- `PSCKU_VERSION=0.1.0 make release` — exited `0`; `go test -count=1 ./...`
  passed for all packages, `go vet ./...` passed, `make fmt-check` passed,
  `scripts/build-release.sh` built `dist/pscku` and `dist/pscku-helper` with
  version `0.1.0`, and `sha256sum -c SHA256SUMS` reported both files `OK`.
- `./dist/pscku --version` reported `pscku 0.1.0 (...)` and
  `./dist/pscku --json --version` returned a success envelope with
  `"data":{"name":"pscku","version":"0.1.0"}`.
- CLI smoke checks with isolated config/state/cache environments observed:
  `source list` returns an empty list (exit 0); `aur review`, `aur build`, and
  `aur install` fail with `review.required`, `policy.refused`, and
  `policy.verified_staging_unavailable` (exit 5); offline AUR metadata fails
  `offline.metadata_unavailable` (exit 3); `--no-input install` fails
  `policy.unattended_unsupported` (exit 5); `--source external search` fails
  `source.unavailable` (exit 3); one-byte search term fails
  `usage.invalid_argument` (exit 2); `--kind pacman-repo` fails
  `policy.source_unsupported` (exit 5); `source remove --yes` fails
  `usage.unsupported_flag` (exit 2).

Not exercised in that verification: real package transactions, real
helper/sudo/elevation execution, real GPG key import, live AUR network queries,
sandbox/makepkg builds, or the CI race-detector job. See
[`docs/release/v0.1.0.md`](docs/release/v0.1.0.md) for the full commands and
scope.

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
