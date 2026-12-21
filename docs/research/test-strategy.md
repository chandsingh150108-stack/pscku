# pscku test strategy

**Status:** Research and design proposal, historically retained below. **v0.3.0 partial implementation:** the repository contains Go source and deterministic tests (unit/contract/regression/e2e tests with fake runners/clients, injectable clocks/euid/TTY/fs operations, temp dirs, and no root/network/real package transactions or real TTY requirement) plus a CI workflow running fmt-check, vet, race tests, build, and checksum verification. v0.3 adds the cache/AUR/offline acceptance matrix and release checklist specified in [`../design/cache-offline-v0.3.md`](../design/cache-offline-v0.3.md), [`../design/cache-cli-test-v0.3.md`](../design/cache-cli-test-v0.3.md), and the authoritative [`../design/cache-audit-resolutions.md`](../design/cache-audit-resolutions.md) (TTL/freshness/rollback, transport-only fallback vs non-transport failures, zero-write offline/status/verify/dry-run snapshots, prune preview/confirm/plan-change allowlists and state protection, fault-injected atomic/lock ordering, fd-bound swaps, privacy sentinels, euid-0 no-cache-write). Opt-in real pacman/privileged/container compatibility suites, live AUR/TLS network, real TTY/root binaries, native arm64 runtime, broader fuzz/performance/fixture matrices, and the full rollout/CI hardening plan below remain proposals; recorded verification evidence for a release belongs in release notes, and no test-pass claim should be inferred from this status header. See [`../../CHANGELOG.md`](../../CHANGELOG.md).
**Date:** 2026-12-20  
**Scope:** Unit, contract, integration, end-to-end, security, and performance testing for pscku across its planned official-repository, AUR, external-source, desktop, and privilege boundaries.

## 1. Recommendation and governing rules

1. **`go test ./...` is the safe default.** It must run on an ordinary Linux host (and, for pure packages, macOS), as a non-root user, with no Arch installation, no pacman/makepkg transaction, no root, no real desktop session, no sudo/pkexec prompt, no live network, and no writes outside `t.TempDir()`. Tests in this default pass must use injected `Runner`, HTTP transport/resolver, clock, UID/elevation, builder, installer, and helper-path seams rather than mocks of core logic.[27][28][29][30][31]
2. **Real tool and privilege tests are opt-in and sandboxed.** Real `pacman`, `pacman-conf`, `repo-add`, `makepkg`, and root transaction tests run only behind build tags plus environment guards, only in disposable Linux containers or VMs, and never on a developer host or an untrusted pull request. The default branch/PR path must never be able to trigger a host package transaction.
3. **Use the cheapest layer that can observe the contract.** Pure parsing, argv construction, validation, path containment, and state-machine tests are unit/contract tests. Cross-component wiring with fake external boundaries is integration testing. A built binary driven through its user-facing interface with fake external tools is end-to-end (E2E) testing. A real package manager is reserved for opt-in compatibility and privileged suites.
4. **Security behavior is tested as negative behavior, not inferred from happy paths.** Every threat-model row in the upstream research documents must have at least one regression test that fails if the mitigation is removed: exact argv, no shell, no secret leakage, signature-before-parse, SSRF/IP policy, path containment, rollback rejection, non-root builder, and privilege boundaries.
5. **Hermetic means reproducible, not just offline.** Pin locale, timezone, time/random sources, file modes, tool versions, and container image digests; fixtures have provenance and drift checks; golden updates are explicit and reviewed; CI runs with test caching disabled where freshness matters.
6. **No host package state is a test oracle or a test target.** Even tests that use a real `pacman` binary operate on a temporary `RootDir`/`DBPath`/`CacheDir`/`GPGDir`/`HookDir`/log file or inside a disposable container with no host pacman paths mounted.
7. **Performance and fuzzing are separate from correctness gates.** Benchmarks are statistically compared with `benchstat`, never asserted by wall-clock sleep or tight timing thresholds in unit tests. Native Go fuzz seed corpora run every build; extended fuzzing runs on a bounded schedule, with failures committed as regression seeds.

## 2. Baseline and constraints

Read-only inspection on 2026-12-20 and the repository's existing research documents establish the starting point:

- Repository: `go.mod` declares `module pscku` and `go 1.23`; there are no `.go` files, test files, fixture directories, or CI configuration files yet. Existing research documents define the planned contracts: pacman CLI backend and fake `Runner`[27], AUR RPC/Git/`.SRCINFO`/build boundaries[28], signed manifest and pacman-repository external sources[29], and X11/Wayland desktop fakebin matrices[30][31].
- Host probes (read-only): `pacman --version` reported `Pacman v7.1.0 - libalpm v16.0.1`; architecture `x86_64`; effective UID 1000. `bwrap`, `unshare`, and `systemd-nspawn` were present on `PATH`; Docker, Podman, and `bats` were not found. Local `go version` reported `go1.27.5-X:nodwarf5`; the module baseline remains Go 1.23.
- No package transactions, installs, code changes, or test executions were performed while producing this document. Commands and command paths below are proposed/illustrative until packages and CI exist.
- **Go API baseline.** Recommendations use APIs available at the declared Go 1.23 language/module baseline: `testing.T.TempDir`, `T.Setenv`, `T.Cleanup`, `httptest.NewServer`/`NewTLSServer`, native fuzzing, `testing.B` with the `b.N` pattern, `os/exec.CommandContext`, and `Cmd.WaitDelay` (added in Go 1.20).[1][2][3][7][8] Newer conveniences observed in current documentation are not assumed: `os.Root` is Go 1.24+[11], `T.Chdir`/`T.Context` and `B.Loop` are Go 1.24+[1], and `httptest.NewTestServer` with an in-memory network is Go 1.27+[8]. They can be adopted only with an explicit toolchain/module bump. In particular, `os.Root` is the preferred traversal-resistant API once the baseline permits it; until then path-containment tests must still enforce the behavior, and Linux `openat2` or safe-open helpers need their own compatibility decision and tests.[11][24]

The test strategy should run against both the minimum Go version declared by `go.mod` and a current supported Go release in CI; raising the old `go 1.23` baseline is a separate dependency/toolchain decision, not a test-only change.

## 3. Architecture seams and fixture boundaries

Tests need explicit seams at every process, network, privilege, and filesystem boundary. These follow the planned designs in the repository documents; exact package and interface names remain implementation choices.

| Boundary | Proposed seam / injection point | Default test double or fixture | When the real tool is allowed |
| --- | --- | --- | --- |
| pacman CLI (`-Q`, `-S`, `-R`, `-Sy`, `-T`, `--print`) | `Runner` interface taking argv, environment, stdin/TTY policy, and returning stdout, stderr, exit status, and start/cancel errors | Fake `Runner` that records exact argv/env and returns fixture output/status; golden pacman fixtures | Only the unprivileged compatibility container and the gated privileged container/VM suites |
| `pacman.conf` / `pacman-conf` | Config resolver interface wrapping `pacman-conf` argv/output and `pacman --version` probes | Fixture `pacman.conf` trees plus recorded `pacman-conf` output; real `pacman-conf` with `--config` in compatibility container | Compatibility container uses isolated config file and temp root; never host config for transactions |
| AUR RPC and metadata archives | Inject `*http.Client`/transport, cache, limiter, and clock; pure `.SRCINFO` parser | `httptest` fixtures or in-process transport; checked-in JSON/`.SRCINFO` fixtures; temp local Git repositories | Only local fixture HTTP server in a disposable container; never live `aur.archlinux.org` in CI |
| AUR Git/workspace | VCS interface or controlled Git invocation with argv, sanitized env, explicit commit | Temp bare/work repositories built from fixture files; fake VCS for unit/E2E logic | Controlled fixture Git operations in container/local test; never untrusted remote fetch or untrusted `PKGBUILD` execution |
| AUR build/install | Separate `Builder` and `Installer` interfaces; injectable `Geteuid`/UID function | `FakeBuilder`/`FakeInstaller` recording requests; build-argv/env tests | Only a controlled fixture `PKGBUILD` in a non-root disposable container/clean chroot if an integration test is added; never real AUR content or host install |
| External sources (manifest/pacman repo) | Inject HTTP transport, resolver/dialer, filesystem opener, test clock, test keyring; pure schema/URL/containment code | Test-only OpenPGP keys, signed manifests, tiny synthetic package bytes, custom transport/dialer, temp directory with symlinks | Loopback TLS fixture server or local source directory inside container; never public network |
| Elevation and desktop helpers | Injectable elevator/helper paths, UID function, environment snapshot, context/clock; fixed production absolute paths | Runtime-generated fakebin scripts or test-binary re-exec helpers recording argv/env; fake `sudo`/`pkexec`/`notify-send`/`zenity`/`kdialog`; no real X/Wayland/D-Bus | Real desktop/authentication helpers are **not** used in automated tests; manual desktop verification is outside this strategy |
| Cache/state/config directories | Explicit base-directory parameters or env passed by caller; no implicit host paths | `t.TempDir()` directories with explicit modes, HOME/XDG/TMPDIR redirected | Temp directories inside disposable container; host cache/config directories are forbidden |
| Clock and randomness | `Clock`/`Now`/timer interfaces and `io.Reader` for randomness/nonces | Fake clock that advances deterministically; fixed fixture keys/nonces | Real clock only in explicit timing/E2E harness; no sleeps in unit tests |

**Boundary rule:** do not mock pure functions or filesystem security behavior. Use real temporary directories, real symlinks, real archive bytes, and real HTTP loopback or injected transport when testing containment, TOCTOU resistance, TLS verification, DNS/SSRF policy, atomic rename, and file permissions. Fakes are for external tools and nondeterministic boundaries, not for the code under test.

## 4. Test layers, ownership, and acceptance criteria

The layers below are cumulative: lower layers stay fast and deterministic; higher layers add fewer, more expensive tests. A change to an external contract requires updating the owning contract tests and fixtures in the same change.

| Layer | Default CI? | Build tag / guard | Accountable owner | Primary acceptance gate |
| --- | --- | --- | --- | --- |
| Unit | Yes | None | Package/component owner | `go test -count=1 -race -shuffle=on ./...` and `go vet ./...` pass offline as non-root; pure behavior and error edges covered |
| Contract | Yes | None (golden/httptest fixtures) | Adapter/interface owner | Exact argv/env/output/error contracts match reviewed fixtures with provenance; fixture-drift test passes |
| Integration (in-process + fake CLI) | Yes | None | Feature owner + CLI owner | Cross-component workflows and built-binary journeys pass with fakes/temp dirs; no host mutation, root, or non-loopback network |
| Integration (real pacman, unprivileged) | Opt-in | `integration` + env guard | Pacman backend owner + CI owner | Real pacman compatibility against temp roots/config in a pinned, non-root, network-isolated container matches golden parsers and never touches host paths |
| E2E (deterministic journeys) | Yes | None | CLI/release owner + feature owners | Every core user journey passes with fakebin/fixture servers, isolated env, deterministic exit/output, and failure-path variants |
| E2E (release-candidate container/VM) | Scheduled/manual/release | `integration` or `privileged` + env guard | Release/CI owner | Real pacman journeys against local fixture repos succeed in disposable sandbox; no live mirrors; host canary unchanged |
| Security | Yes (plus scheduled fuzz/scans) | None for regression tests; `privileged` only where inherently privileged | Security reviewer + package owners | Every threat-model row has a negative regression test; secret-leak and privilege-boundary assertions pass; fuzz/scan results triaged |
| Performance | PR smoke optional; scheduled trend | None for benchmarks | Package owner + CI owner | Hot paths benchmarked with `b.N`/`-benchmem`; before/after `benchstat` reviewed; no wall-clock assertions in unit tests |

### 4.1 Unit tests

**Scope.** Pure and near-pure logic: pacman argv/environment construction; parsing of `-Ss`, `-Qi`, `-Si`, `-Q`, `-Qu`, `-Qo`, `-T`, `pacman-conf`, and `--print-format` output; exit-code/error classification; package-name/constraint/version splitting; search term handling; config resolution wrappers; source precedence and resolution; manifest JSON/schema/URL/origin/filename validation; OpenPGP/signature state transitions with injected verifier; `.SRCINFO` parsing; `.SRCINFO` split-package rules; dependency graph and cycle detection; approval state machine; path-validation helpers; cache-key/state serialization; env sanitization and helper selection; fake-clock retry/backoff and quota logic; desktop session classification.

**Conventions and constraints.**

- Use `testing` with table-driven subtests (`t.Run`), clear behavior names, and failure messages that include the exact input and expected/actual values. Assert results **and** side effects (no unexpected calls, no files created, no secret in buffers).
- Use `t.TempDir()` for every filesystem touch; the directory is unique and automatically removed when the test and subtests complete.[1] Tests must not write to the package source directory; `go test` runs the test binary from the package source directory.[2] The only normal exception is a fuzz failure written to `testdata/fuzz/<Name>` when intentionally running fuzzing.[1][2][3]
- Use `t.Setenv` for environment isolation only in tests that do not call `t.Parallel` (nor have a parallel ancestor), because it changes process-wide environment and cannot be used in parallel tests.[1] Prefer passing explicit configuration values/paths over process-global env; avoid `os.Chdir` in tests.
- Inject clocks, UIDs, random readers, and runners. Do not call `time.Sleep` to wait for retries, timeouts, or goroutines; use channels, contexts, fake timers, and deterministic cancellation. Do not assert exact elapsed durations.
- Pure unit tests must not call `exec`, open non-loopback network connections, touch the host package manager, or import production packages that execute external tools. An architecture guard test (using Go's parser or a restricted import check) should fail if pure parser/validator/planner packages import `os/exec` or spawn shells.
- Concurrency-sensitive unit behavior (cache singleflight, state reload, concurrent refresh, cancellation) must be exercised under `-race`. The race detector requires cgo and a C compiler on Linux; it adds memory/CPU overhead and is not a performance measurement mode.[4] Keep the release binary build at `CGO_ENABLED=0`; run the race test job with the toolchain needed for `-race`.
- Coverage is a gap-finding metric, not proof of correctness. Aim for high branch/edge coverage on parsers, validators, argv builders, and planners; require an explicit negative test for each security-relevant branch. Do not gate solely on a repository-wide percentage.

**Ownership boundary.** Package owners write and maintain unit tests alongside code. Shared test helpers belong in a dedicated internal test-support package, not duplicated across packages. Security invariants in unit tests are reviewed by the security reviewer or a designated maintainer when changed.

**Acceptance criteria.**

- [ ] `go test -count=1 -race -shuffle=on ./...` and `go vet ./...` pass offline, non-root, with no real pacman/makepkg/GUI helper invocation and no non-loopback network access.
- [ ] New or changed behavior has a focused test that fails before the fix/implementation and passes after it; tests assert observable results and side effects, not merely that a function returned without error.
- [ ] Boundary inputs are covered: empty/NUL/control characters, leading `-`, literal `-`, path separators, overlong strings, malformed output, non-zero/127/signal process statuses, timeout/cancel, and permission errors.
- [ ] No unit test changes global cwd/process state or runs in parallel while using `t.Setenv`; race and shuffle runs are clean.
- [ ] Pure packages remain free of process execution and shell usage, verified by an architecture/import guard test.
- [ ] Test names/assertions do not encode host-specific package inventories, versions, mirror names, locale-formatted dates/sizes, or real user paths.

### 4.2 Contract tests

Contract tests lock the interfaces between pscku and things it does not own: pacman text/exit behavior, `pacman-conf` output, AUR HTTP JSON, `.SRCINFO`, external manifest signature/schema, pacman repository metadata, desktop helper invocation, state/cache files, and CLI output/exit codes. They are normal `go test` tests with golden/httptest fixtures, plus a separate real-tool compatibility check described in section 4.3.

| Contract | Test fixtures / assertions | Required acceptance criteria |
| --- | --- | --- |
| pacman CLI invocation and parsing | Fake `Runner` captures exact `argv`, child environment, stdin/TTY policy, and elevation decision. Golden files capture `LC_ALL=C`, `--color never` outputs from a recorded pacman version (baseline 7.1.0[27]). Tests cover `-Ss`, `-Si`, `-Qi`, `-Q`, `-Qe/-Qd/-Qm/-Qn`, `-Qu`/`-Qqu`, `-Qo`, `-Sp/-Rp/-Sup --print-format`, `-T`, missing packages, empty results, lock failures, permission failures, bad signature, malformed lines, and process start/non-numeric exit failures. | Exact argv assertions (not substring matching): no shell, `--` before targets, no `-Sy` on install, no forbidden flags (`--nodeps`, `--overwrite`, `--dbonly`, `--noscriptlet`, `--disable-sandbox*`, `-Rc`), fixed locale/color options, expected elevation only for mutating operations, and 127 preserved as `pacman -T`-specific. Parsers fail closed on unexpected shapes while preserving raw stderr for diagnostics. Fixtures record pacman/libalpm version, locale, command, and capture date. |
| `pacman.conf` / `pacman-conf` resolution | Fixture configs with `Include`, multiple repos, `Usage`, `Architecture=auto`, custom `DBPath`/`CacheDir`, `HoldPkg`, `SigLevel`, and multi-line values; fake `pacman-conf` output and real `pacman-conf --config` in compatibility container. | No second pacman.conf parser in Go; resolved values and repo order/usage are honored; paths are not silently joined/assumed; optional availability of `pacman-conf` degrades per contract; real config output matches fixture assumptions. |
| AUR RPC v5 and archives | `httptest`/RoundTripper fixtures for search/info/suggest responses, RPC error envelopes on HTTP 200, 404 plain text, malformed JSON, rate-limit/5xx/timeouts, body-size cap, repeated `arg[]` encoding, batching and URI-length limits, `User-Agent`, and conditional archive requests.[28] | Exact URL path/query construction; no retry of RPC `type:error`; response bounds enforced; typed errors distinguish transport, RPC application, and not-found cases; fake clock/limiter tests are deterministic. |
| `.SRCINFO` parser | Golden files for single/split packages, arch-suffixed fields, repeated fields, comments/blank lines, CRLF, unknown keys, missing sections, duplicate scalars, and oversized/malformed lines; fuzz seeds under `testdata/fuzz`.[28] | Parser is byte/line-based, never invokes Bash/makepkg/`os/exec`, preserves source/checksum ordering, rejects malformed metadata, and does not panic on arbitrary input. |
| External-source manifest, signatures, repo DB | Test-only keys/signatures, valid/invalid manifests, schema edge cases, hostile `filename`/URL/origin inputs, rollback/replay sequences, cache corruption, and synthetic pacman `.db` fixtures.[29] | Signature is verified over exact raw bytes before catalog use; unknown/revoked/expired/missing signatures fail closed; all-or-nothing validation; duplicate keys/types/trailing data rejected; source precedence and origin tracking match the contract. |
| Desktop helper and elevation contract | Fakebin tests from the X11/Wayland matrices: exact argv, allowlisted environment, fixed helper path, stdout secret capture, cancel/timeout/failure exit classification, fallback order, and output-bounding rules.[30][31] | Exact argv vectors; only test-owned helper paths selected; secrets never appear in argv/env/logs/temp files/notification text; cancel stops without a second backend; missing `kdialog` on XFCE is normal; no real X/Wayland/D-Bus/notification daemon required. |
| State/cache persistence and CLI output | Golden JSON/structured output (if exposed), exit-code mapping, prompt/confirmation behavior, atomic state/manifest files, versioned schema fixtures, restrictive permissions, and symlink-safe path handling. | State writes are atomic and serialized; failed refreshes never replace last verified data; versioned readers reject unknown/invalid formats safely; machine-readable output is stable and free of secrets; prompts are not bypassed by `--noconfirm` without explicit opt-in. |

**Golden and fixture maintenance.** Golden files should be small, checked in, and reviewed like code. Provide an explicit update mode (for example a test-only flag or env gate) that regenerates them only when a developer requests it; normal CI never auto-updates fixtures. Golden comparisons should normalize only non-semantic details (temporary directory prefixes, explicitly recorded test IDs) and must not normalize away meaningful whitespace, ordering, or safety fields. Where a fixture encodes human output that can drift between pacman releases, keep it version-labeled and assert structured fields/exit semantics where possible.[27][29]

**Ownership boundary.** The owner of the adapter/interface owns its contract tests and fixtures. A change to a shared contract (for example pacman argv policy, manifest schema, state schema, or helper selection) requires same-change updates to contract tests and fixture metadata, reviewed by the owner of the other side of the boundary.

**Acceptance criteria.**

- [ ] Every documented command/operation mapping, error mode, state transition, and helper fallback has at least one contract test.
- [ ] All argv/env assertions are exact slices/maps, including order where order matters; negative assertions confirm forbidden flags and helper invocations are absent.
- [ ] Fixtures have provenance metadata and a drift test that recomputes declared hashes/sizes from checked-in bytes (or validates fixture compilation) and fails on mismatch.
- [ ] Contract tests run in the default offline/non-root suite with no host pacman, AUR, keyserver, GUI, or network dependency.
- [ ] Golden updates require explicit opt-in and produce reviewable diffs; no CI skip-on-fixture-mismatch behavior exists.

### 4.3 Integration tests

Integration is split into four distinct gates so that "integration" never silently means "root on the host."

#### 4.3.1 In-process integration (default suite)

Wire real internal components together (parser → planner → cache/state → presenter) while replacing only external boundaries with fakes. Cover full workflows and recovery paths: source precedence and shadowing, split-package topology and cycle handling, external-source refresh failure/rollback/stale handling, cache corruption quarantine, state atomicity under concurrent processes, singleflight/quota coalescing with fake clock, context cancellation at each stage, and approval invalidation on commit/file change.[28][29]

**Acceptance criteria:** each workflow has a successful and at least one failure/recovery test; all state lives under `t.TempDir()` or the fake filesystem; concurrent tests are race-clean; failed operations leave no partial state and preserve the last verified snapshot; tests use deterministic channels/fake clocks rather than sleeps.

#### 4.3.2 Build-and-run CLI integration with fakes (default suite)

Build the real binary once per test binary/CI job into a temporary path, then execute it as a subprocess with a sanitized environment, a test-owned `PATH` containing only fake helpers, temp `HOME`/`XDG_*`/`TMPDIR`, and no controlling desktop session. Use fake `pacman`, `pacman-conf`, `sudo`, `pkexec`, `notify-send`, `zenity`, `kdialog`, and askpass scripts that record NUL-delimited argv plus chosen environment keys and emit scripted output/exit statuses. For TTY-dependent behavior, use an explicit test PTY helper or keep the non-interactive contract separate; do not rely on the developer's terminal.

Assert CLI exit codes, human/machine-readable output, confirmation/`--noconfirm` policy, stdin/stdout/stderr separation, signals/cancellation, no-secret-leak scans across logs/argv/env/temp files, and that only fakebin paths were invoked. Verify the binary never reads host `/etc/pacman.conf` or host pacman directories in these tests (set fake `HOME`/config locations and assert fake `pacman-conf` is used).

**Acceptance criteria:** built binary journeys pass headless and non-root; all spawned helpers are fakebin paths; no write occurs outside the test temp tree; timeout/cancel leaves no orphan process; exact argv/env expectations hold; failure-path journeys (user cancels, helper missing, pacman lock/permission error, malformed output) pass deterministically.

#### 4.3.3 Real-pacman compatibility integration (opt-in, unprivileged container)

When a pinned Arch container is available, run real `pacman` and `pacman-conf` against a temporary `pacman.conf`, temporary local database, fixture sync databases, and a local fixture repository. Restrict this suite to non-privileged, non-mutating operations: read-only queries (`-Q*`, `-Ss`, `-Si`, `-Ssq`, `-T`), `pacman-conf --config`, and print/dry-run previews (`-Sp`/`-Rp`/`-Sup --print-format`). Run our binary with its real pacman runner but with test temp config/paths and fake elevation/desktop helpers. This checks parser compatibility with actual tool output without requiring root or package transactions.

**Isolation requirements:**

- Use a pinned container image digest and record `pacman --version`/`libalpm` output in logs; baseline is pacman 7.1.0/libalpm 16.0.1[27], with an optional derivative/older-version matrix only where flags exist.
- Mount the repository read-only; mount only a per-run temp directory read/write; do not mount host `/etc/pacman.conf`, `/etc/pacman.d`, `/var/lib/pacman`, `/var/cache/pacman/pkg`, `/var/log/pacman.log`, or `/etc/pacman.d/gnupg`; use `--network=none` (or an isolated network namespace with no external route) and local fixture repositories only.
- Use a fixture `pacman.conf` with explicit absolute temp `DBPath`, `CacheDir`, `LogFile`, `GPGDir`, and `HookDir`; verify resolved paths using `pacman --verbose` or `pacman-conf --config` before running anything. Pacman's `--dbpath`/`--cachedir` are absolute and are not automatically prefixed by `--root`, while unspecified defaults may fall under `--root`; explicit absolute paths avoid ambiguity.[13][14]
- Keep the fixture repository readable/traversable by the configured pacman download user on pacman 7.x; do not pass `--disable-sandbox*`. Test permission failures as an expected error case rather than disabling security.[13][27][29]
- For `file://` repositories in a temp directory, set directory ownership/modes for the fixture user deliberately; if a dedicated download user cannot traverse the temp tree, restructure the fixture or use a dedicated container user, not sandbox bypass.

**Acceptance criteria:** golden parser contracts and real pacman outputs agree for the supported command set; all writes are confined to the container/temporary directories; no live mirror/AUR access; host canary paths are unchanged; the suite fails if invoked with a host pacman config or host state path resolved. This suite must require both the `integration` build tag and an explicit environment opt-in (for example `PSCKU_INTEGRATION=1`), and CI verifies a sentinel test actually ran rather than silently skipping.

#### 4.3.4 Privileged transaction integration (opt-in, disposable VM/container only)

This suite tests real mutating behavior—`-S`, `-R`, `-Syu`, hooks/scriptlets, lock handling, `.pacnew`/`.pacsave`, signature/key failures—only against synthetic fixture packages and a temporary root inside a disposable Linux container or VM. It is never part of the default suite or PR-from-fork path.

**Rules and acceptance criteria:**

- Requires a `privileged` build tag **and** an explicit CI guard (`PSCKU_PRIVILEGED_TESTS=1` plus a CI-created ephemeral-environment marker); otherwise tests skip with a clear reason. CI asserts the sentinel ran; a release job fails if the suite was entirely skipped.
- Root is allowed only **inside** the disposable sandbox. No host paths for pacman DB/cache/config/logs/keys are mounted; no Docker socket or host credential mounts; network is disabled (`--network=none` or equivalent); repository mounts are read-only; only temp root/work/cache/log directories are writable.
- Before each transaction, assert via `pacman --verbose`/`pacman-conf --config` that resolved root, DB, cache, log, hook, and keyring paths are inside the disposable temp tree and that a host-side canary is unchanged. On shared runners, compare canary hashes before/after; prefer ephemeral hosted runners or single-use VMs.
- Fixture packages are built once in the same sandbox from a controlled minimal `PKGBUILD` as a non-root builder with `SOURCE_DATE_EPOCH` set, or are tiny checked-in synthetic artifacts with documented hashes.[16][17][18] Never run an AUR-derived or unapproved `PKGBUILD` in this suite. `makepkg` refuses root and exits `10`; the builder unit tests assert this using an injected UID seam, and privileged container tests must not invoke `makepkg` as root.[16][28]
- Test fixture signing uses a dedicated test-only keyring/GPG directory under the temp tree; never use a developer's real keyring. Verify both valid and invalid/missing signatures without weakening host policy.
- Desktop/auth tests remain fakebin-driven even here; do not invoke real sudo/pkexec password prompts. Test lock errors with a temp `db.lck` inside the temp DBPath, never `/var/lib/pacman/db.lck`; never delete a host lock file.
- Cleanup is destruction of the container/VM/temp tree; tests must not leave root-owned files outside the sandbox or alter host packages.

**Ownership boundary.** In-process integration tests are owned by the feature owner whose components are wired together; the subprocess/fakebin harness and built-binary tests are owned by the CLI/release owner with feature owners supplying fixtures and journey expectations; the unprivileged real-pacman suite is owned by the pacman backend owner together with the CI owner; the privileged transaction suite is owned by the release/CI owner with the pacman backend and security reviewers. A new integration suite must name its owner, build tag, environment guard, and sandbox; tests without a safe default boundary do not merge.

### 4.4 End-to-end tests

E2E tests exercise complete user journeys through the real pscku binary and user-visible interfaces, not internal function calls. There are two distinct E2E products.

#### 4.4.1 Deterministic CLI E2E journeys (default CI)

Build the binary and drive stdin/argv/stdout/stderr with fakebin + fixture HTTP servers + temp state. Core journeys:

1. **Official repository query/preview/install:** search → info/list/upgradeable → install preview (`-Sp`) → confirmation → elevated fake pacman invocation; assert no elevation for queries/prints, exact mutating argv/env, and forbidden flags absent. Include no-match, lock, signature, permission, user-cancel, and 127 `-T` variants.
2. **Remove and full upgrade previews:** removal preview/confirmation with `HoldPkg` behavior and cancellation; `-Syu` preview and full-upgrade error surfacing; assert no standalone `-Sy` path.
3. **AUR review-gated flow:** search/info → package-base resolution via fixture server/repo → `.SRCINFO` parse → review-required stop with zero builder calls → explicit approval → one fake build → artifact presentation with zero installer calls → explicit separate install path. Change commit/file hash and assert approval invalidation and return to review; split-package base builds once and selects outputs.[28]
4. **External-source flow:** add configured source → fetch signed manifest/artifact from loopback fixture server → verify/hash/size/cache → source precedence → rollback/stale/failed-refresh behavior; include bad signature, corrupted cache, untrusted origin, and traversal attempts as failure journeys.[29]
5. **Desktop/privilege prompt flow:** using fakebin and environment snapshots, cover notification fallback/absence, password backend selection/fallback/cancel/timeout, sanitized child env, and secret-non-leak assertions from the X11/Wayland matrices.[30][31]

**Acceptance criteria:** every core journey has a success and failure-path test; runs headless, non-root, offline (loopback only), with isolated `HOME`/`XDG_*`/`TMPDIR`; exit codes and machine-readable output match the contract; only test-owned fakebin paths are executed; no host path or secret leak; test timeout/cancel kills/reaps children deterministically.

#### 4.4.2 Release-candidate E2E in a disposable sandbox

Before a release (and optionally on a schedule), run the built binary inside a pinned Arch container/VM against a local fixture repository and fixture AUR/external servers. Combine non-privileged compatibility journeys with one controlled privileged transaction journey using the rules in section 4.3.4. No live Arch mirrors, no live AUR, no real user keyrings, and no host mounts. Record image digest, pacman/libalpm version, fixture hashes, and test results as release evidence.

**Acceptance criteria:** all default E2E journeys also pass in the container; the real-pacman transaction journey succeeds against fixture packages in a disposable root; network is disabled and host canaries unchanged; failure artifacts are retained without secrets; release gate fails if the sandbox suite is skipped entirely.

**Ownership boundary.** The CLI/release owner owns the deterministic journey catalog and the release-candidate sandbox run; each feature owner owns the fixtures/fakebin behavior for their journey and must update the journey when user-visible behavior changes. Release owners gate releases on E2E results; failures are triaged by the owning feature owner with the release owner tracking the block. The release sandbox run cannot be weakened or replaced with live-mirror testing without an explicit design/security review.

### 4.5 Security tests and fuzzing

Security tests are a cross-cutting contract enforced at every layer. The threat model and detailed fixture expectations in the repository's external-source, AUR, pacman-backend, and desktop research documents[27][28][29][30][31] must map to executable tests. At minimum:

| Security area | Required tests / fixtures | Acceptance criteria |
| --- | --- | --- |
| Command and argument injection | Package names/search terms/metadata containing spaces, quotes, `$(...)`, backticks, `;`, newlines, NUL/control chars, leading `-`, and literal `-`; assert exact single argv elements, `--` separator, rejection rules, no shell expansion, and no stdin-target activation. Architecture guard forbids shell construction in production searcher/build/runner code. | No vector reaches a shell or changes pacman option parsing; fake `Runner` observes literal arguments; leading-dash/literal-dash rules are enforced before argv construction. |
| Privilege boundary and secrets | Fake elevator/sudo/pkexec/helper tests: read-only queries and `-p` previews make zero elevator calls; mutating operations use expected elevation seam; AUR builder refuses euid 0 before exec; helper paths fixed/validated; inherited `SUDO_ASKPASS`, `ASKPASS`, `LD_PRELOAD`, `BASH_ENV`, `GTK_MODULES`, `WAYLAND_DISPLAY`, etc. are excluded or ignored; fake sudo asserts secret only over pipe/stdin; scan argv/env/logs/temp files/notifications for fixture secret. | Read-only operations never elevate; password fixture never appears outside intended pipe; cancel/timeout stops without repeated prompts; no test invokes real sudo/pkexec/GUI helpers; builder root refusal is covered. |
| Signature, hash, and rollback integrity | Valid/invalid/unknown/expired/revoked signatures; byte-change detection over raw manifest bytes; missing `.sig`; hash/size mismatches, truncated/overlong streams, false `Content-Length`; corrupt cache re-verification; revision downgrade and same-revision equivocation; failed refresh preserving last verified state; source precedence/shadowing. | Every failure fails closed before catalog/cache/install use; verification occurs over exact bytes; failed refresh never overwrites verified state; each external-sources failure row has a regression test.[29] |
| SSRF, TLS, and DNS policy | Injected resolver/dialer/transport serving all special-purpose ranges (loopback, RFC1918, link-local/metadata, IPv6 ULA/link-local, multicast, unspecified, IPv4-mapped IPv6, NAT64), redirect responses, unlisted origins, userinfo/parser-confusion URLs, TLS verification failure, DNS rebinding sequence, slow/oversized bodies/timeouts. Assert validated connection target while preserving Host/SNI and certificate checks. | No request reaches a non-global disallowed address; redirects rejected; TLS verification failure rejects; DNS answers validated and connection pinned; no real DNS/HTTP calls in tests; ambient proxy variables do not bypass policy.[23][29] |
| Path traversal, symlinks, and archives | Real temp directories with `../`, absolute paths, backslash/encoded separators, escaping symlinks, group/world-writable source dirs, archive entries with traversal/absolute paths and escaping links/hardlinks (if extraction exists), local manifest absolute URL rejection. Assert resolved/opened path containment and no escape file read/written. | Containment is enforced at open/use time where available, not only lexical checks; escape attempts fail closed and leave no outside file; `os.Root` adoption is tested if/when Go 1.24+ baseline is raised; otherwise openat2/safe-open behavior is platform-tested and documented.[11][24] |
| Untrusted-parser and resource limits | Malformed/duplicate-key JSON, BOM/invalid UTF-8/trailing data, wrong types/floats/nulls; malformed `.SRCINFO`; unexpected pacman lines; huge manifests/signatures/package counts/strings; slow streams and contexts; fuzz targets for manifest, `.SRCINFO`, pacman parsers, URL/filename validation, and version-constraint parsing. | No panic, unbounded allocation, or infinite loop; bounded body/entry/string limits and timeouts enforced; structured errors returned; fuzz target is deterministic/fast and has no external I/O; fuzz failures become committed seed regressions. |
| State/cache concurrency and permissions | Concurrent refresh/install/state updates under `-race`; atomic rename interrupted/failed; cache symlink and permission tests; stale/corrupt cache; serialization of per-source refreshes; restrictive permissions on user state/cache; never remove pacman lock. | No partial state visible on failure; concurrent operations are serialized or fail cleanly; permissions prevent other local users from modifying trust/state; lock errors surfaced without deleting locks. |
| Supply chain and static checks | `go vet ./...`; `govulncheck ./...` in a separate network-enabled job or against a controlled vulnerability database; pin CI actions/tools and verify module checksums; review dependency additions. | Vet findings resolved/triaged; govulncheck findings triaged with reachability context; no new unreviewed dependencies or floating tool installs; CI workflow changes protected. Understand tool limits before relying on results.[9][10] |

**Fuzzing and property checks.**

- Write native Go fuzz tests (`func FuzzXxx(f *testing.F)`) for manifest JSON/validation, URL/origin/filename rules, `.SRCINFO`, pacman output parsers, package/version constraint parsing, and archive/path validation. Seed them with representative fixtures via `f.Add` and/or `testdata/fuzz/<FuzzName>`; when fuzzing is not enabled, `go test` still runs the seed corpus as regression tests.[1][3]
- Keep fuzz targets fast and deterministic, with no network, process execution, host filesystem mutation, or persistent global state; Go fuzzing invokes targets in parallel across workers and expects no state to persist between calls.[3] Go's fuzzing engine supports coverage-guided fuzzing on amd64/arm64 and has a 1-second per-execution timeout.[3]
- Run seed corpora on every default `go test`. Run a bounded fuzzing budget per target in a scheduled job, for example one target per command with `-fuzztime` because `go test -fuzz` requires the regexp to match exactly one fuzz test in one package.[2] Commit minimized failing inputs under `testdata/fuzz/<Name>` and rerun the default suite.
- Add property-style deterministic checks where fuzzing is not the best fit: every accepted resolved path is contained in its base; every accepted remote URL is HTTPS with an allowed origin; every accepted manifest package has a 64-hex SHA-256 and positive bounded size; every produced pacman argv contains required separators/locale/color flags and no forbidden flags; no secret fixture appears in captured logs/argv/env.

**Security acceptance criteria.**

- [ ] Every row of the threat tables in the upstream design documents maps to at least one named, repeatable test; mapping is tracked in test names/comments or a test inventory.
- [ ] Security regression tests fail when the corresponding mitigation is deliberately removed; skipped helper tests are only skipped on an explicitly documented platform/absence reason and never silently treated as coverage.
- [ ] Fuzz seed corpus runs in default CI; expected extended fuzzing jobs run on schedule and failures are triaged/committed.
- [ ] `go vet ./...` is clean; `govulncheck ./...` runs in its dedicated network-enabled job with findings tracked; tool limitations (reflection/unsafe false negatives, no silent suppression for default output) are acknowledged.[9][10]
- [ ] No CI job or test fixture contains real passwords, private user keys, or production credentials; secret fixture scans run on all secret-handling tests.

**Ownership boundary.** A designated security reviewer (or rotating maintainer assigned in ownership/CODEOWNERS metadata) owns the threat-to-test mapping, reviews changes to security tests and fixture keys, and signs off on threat-model updates. Each package owner owns the negative regression tests and fuzz targets for their parser, validator, or adapter, and fixes a failing security test with a regression test rather than weakening it. The CI owner owns scan/fuzz job configuration, network policy, and triage reporting; findings are assigned to an owner and tracked, and CI cannot remove or silently skip a security gate.

### 4.6 Performance tests

Performance testing has two goals: prevent regressions on hot paths and verify resource-bounded behavior (streaming and limits). Timing-sensitive assertions do not belong in default unit tests.

**Benchmark targets.**

| Target | Suggested benchmark shape | Acceptance / guardrail |
| --- | --- | --- |
| pacman output parsers (`-Ss`, `-Qi`, `-Si`, `-Q`, `-Qu`, `-Qo`, `pacman-conf`) | Table-driven inputs from tiny to large realistic synthetic output (for example 1, 100, 1,000 packages) | Each generator has benchmarks with `-benchmem`; changes to parsing algorithm include before/after `benchstat` output; allocations scale reasonably with input size. |
| `.SRCINFO` and manifest JSON/schema validation | Fixtures with single/split packages, large dependency arrays, and many manifest entries | Benchmark parse+validate for representative sizes; no hidden full-input copies beyond documented limits; fuzz/limit tests cover pathological sizes. |
| URL/origin/filename validation and containment | Valid/invalid URLs, deep paths, normal and adversarial inputs | Benchmarks cover hot validation paths; property tests guard correctness; no regex catastrophic backtracking (Go RE2 is linear-time, but input length limits still apply). |
| Source resolution/precedence and dependency planner | Synthetic catalogs of 100, 1,000, and 10,000 packages with version/repo/split/provider edges | Benchmarks plus scaling checks expose accidental quadratic behavior; deterministic generated catalogs, not huge checked-in fixtures. |
| Cache/state and singleflight | Cache hit/miss, manifest verification/state load/save, concurrent refresh coalescing | Benchmarks include serialization/deserialization and atomic write costs; concurrency correctness stays under `-race`; no wall-clock assertions. |
| Streaming download/verification | Bogus reader/server with large stream, chunking, hash+count, early abort; measure allocations and peak buffered data indirectly via a reader that detects over-read/unbounded reads | Tests prove the downloader consumes bounded chunks and aborts at size/hash failure; benchmarks report allocations/op; never buffer the entire artifact in memory. |
| CLI startup (optional) | Separate shell/process measurement on pinned runner, not an in-process benchmark of package init only | Track for noticeable regression; do not assert tight absolute milliseconds in PR tests. |

**Method and acceptance criteria.**

- Write benchmarks compatible with Go 1.23 (`b.N` loops; `b.ResetTimer` after setup; `b.ReportAllocs` or `-benchmem`).[1] Do not use `B.Loop` unless the module Go baseline is raised to 1.24+.
- Run benchmarks on an idle, pinned runner with fixed GOMAXPROCS/CPU settings; use `-run=^$ -bench=. -benchmem -count=10` (or more) and compare before/after with `benchstat` (`golang.org/x/perf/cmd/benchstat`). Benchstat recommends at least 10 runs, interleaving before/after runs, and warns against rerunning until significance appears.[12]
- Investigate statistically significant regressions on hot paths (for example a sustained time-per-op or allocation increase); define a review threshold in CI policy (illustratively, review any significant regression ≥20% on critical parsers/planners) rather than embedding machine-specific absolute budgets in Go tests. Early on, benchmark jobs may be advisory; once baselines are stable, use a dedicated controlled runner for gating.
- Do not use `-race` measurements for performance comparisons; race overhead can be 2–20x time and 5–10x memory.[4]
- Resource-exhaustion behavior (timeout, cancellation, body-size caps, memory-bounded streaming, early abort cleanup) is tested functionally and under `-race`/fuzz as well as benchmarked. No default test sleeps or uses elapsed time as a correctness oracle.

**Ownership boundary.** Package owners own their benchmarks and scaling issues. CI/release owners own the benchmark runner, baseline snapshot storage, and comparison report. A performance regression on a release-gate benchmark requires owner acknowledgment or a linked remediation plan.

## 5. Hermetic fixtures and fixtures that never mutate the host

### 5.1 Fixture layout, provenance, and maintenance

Proposed layout (adapt names to the eventual package structure; keep fixtures close to the owning package unless genuinely shared):

- `internal/testfixture/` (or equivalent test-only package): shared helpers — fixture path resolution, sanitized environment builder, temp directory/state layout, fake clock, fake runner, fake HTTP/RoundTripper/resolver/dialer, test keyring loader, NUL-delimited argv logger, secret-leak scanner, sentinel/guard helpers. No production imports.
- `internal/pacman/testdata/`: locale-pinned pacman stdout/stderr/exit fixtures with metadata sidecars (command, pacman/libalpm version, date, capture conditions), pacman.conf fixture trees, expected argv/env cases.
- `internal/aur/testdata/`: RPC JSON responses, `.SRCINFO` golden files, source files used to construct temp Git repositories; no live remote data.
- `internal/external/testdata/`: test-only public key material/private signing fixtures clearly marked non-production, signed manifests and `.sig` files, valid/invalid JSON, tiny synthetic package bytes with recorded size/SHA-256, hostile filenames/URLs, repo-DB fixtures where needed.
- `internal/desktop/testdata/` or runtime-generated fixtures: expected matrices; fakebin scripts are generated per test under `t.TempDir()` with absolute log paths baked in, or use a test-binary re-exec helper to avoid relying on host commands.
- `test/integration/...` and `test/privileged/...`: opt-in suites behind build tags; container fixture definitions/minimal controlled PKGBUILDs live here with documentation, not in default test execution.
- `testdata/fuzz/<FuzzName>/`: minimized regression inputs committed after fuzz failures; `testdata` is ignored by normal package matching, so it is safe for ancillary data.[2]

**Fixture rules.**

- No real distribution package archives, real AUR package trees, real user private keys, production signatures, or credentials. Use synthetic, minimal data; mark test-only signing material unmistakably as non-production.
- Each binary or generated fixture carries documented provenance (generation tool/version, command, deterministic environment) and a checksum/size; a fixture-integrity test recomputes hashes/declared sizes from checked-in files and fails on drift. Text manifests/golden files should be small and reviewable.
- Generate binary repo fixtures in a pinned disposable container when needed, with `LC_ALL=C`, `TZ=UTC`, `SOURCE_DATE_EPOCH`, fixed file modes/order, and a test-only GPG home; `makepkg` unifies source/package mtimes and metadata from `SOURCE_DATE_EPOCH` when set.[16] Record the image digest and tool versions. Do not regenerate fixtures during ordinary tests.
- A developer-only fixture regeneration command/target may exist after implementation, but it is never invoked by `go test ./...` or CI test jobs; review diffs like code.
- Keep fixture scope bounded: no huge checked-in synthetic catalogs; generate scaling inputs deterministically in memory/temp for benchmarks and stress tests.

### 5.2 Repository and pacman/package fixtures without host mutation

**Default tests.** All default tests use a fake `Runner`/config resolver and fixture outputs; no process executes `pacman`/`pacman-conf`/`makepkg`/`repo-add`. Golden fixtures are captured from a known baseline (`LC_ALL=C`, `--color never`, pacman 7.1.0 as recorded in the existing backend research[27]) and version-labeled so parser behavior can be checked across pacman 7.0/7.1 and derivatives where needed. The `pacman-backend` contract includes ambiguous exit code 1 handling, 127 for `-T`, no matching `-Sy` refresh during installs, no forbidden flags, and strict `--` separation; tests must enforce these rather than just parse happy output.[27]

**Real pacman in unprivileged compatibility container.** Construct a fixture `pacman.conf` under a temp directory with all state paths explicitly inside that directory. Example shape (illustrative; exact configured options depend on the test case):

```ini
[options]
Architecture = x86_64
DBPath = /tmp/pscku-test-xxxx/db
CacheDir = /tmp/pscku-test-xxxx/cache
LogFile = /tmp/pscku-test-xxxx/pacman.log
GPGDir = /tmp/pscku-test-xxxx/gnupg
HookDir = /tmp/pscku-test-xxxx/hooks
SigLevel = Required DatabaseOptional

[fixture]
Server = file:///tmp/pscku-test-xxxx/repo
```

Then invoke real pacman with explicit `--config`, `--dbpath`, `--cachedir`, `--logfile`, `--gpgdir`, and `--hookdir` as appropriate, `LC_ALL=C`, `--color never`, and `--` before targets. Verify with `pacman --verbose` and `pacman-conf --config` that resolved paths are under the temp directory before any operation; pacman's absolute paths for DB/cache/keys/hooks/logs are not automatically prefixed by `--root`, and `--root` changes defaults only when paths are unspecified.[13][14] In containers, a fixture `--sysroot` may be used for a disposable root if its semantics fit the test, but still assert all resolved paths and do not point at host state; `--sysroot` is not for mounted guest systems per the manual.[13]

**Package repository fixture generation.** Build tiny controlled packages from minimal fixture `PKGBUILD` files (no untrusted content) inside the disposable container or check in tiny synthetic package archives with documented bytes/hashes.[16][18] Use `repo-add` to create the repository database (optionally test-signed with a test-only key); `repo-add` produces a compressed tar database and a separate files database and can embed package signatures.[15] Avoid relying on host `makepkg`/`repo-add` in default tests. For `pytest-pacman`-style handcrafted sync/local DB fixtures, follow the documented tar/`desc` structure as a reference only if a parser test requires direct DB bytes; keep fixtures minimal and checksum-checked.[18]

**Pacman 7.x download/signature sandbox behavior.** Do not add `--disable-sandbox*` to make fixtures pass. On pacman 7.x, `DownloadUser` and sandboxing can cause local `file://` repo access failures when directory permissions or ownership are wrong; create fixture directories with the appropriate traversal/read permissions for the configured download user (or configure a dedicated container fixture user) and keep a separate test asserting the error path for inaccessible fixtures.[13][27][29] Local source containment and hostile repo metadata (`%FILENAME%`, paths) are tested with temp directories and fixture bytes; never trust metadata fields.

**Host-mutation guards.** Default tests require no host pacman files at all. In container suites, assert by design and test that: host `/etc/pacman.conf`, `/etc/pacman.d`, `/var/lib/pacman`, `/var/cache/pacman/pkg`, `/var/log/pacman.log`, and `/etc/pacman.d/gnupg` are not bind-mounted into the sandbox; repository mounts are read-only; all writes target a per-run temp directory or the container's disposable root; and on any shared runner, host-side canary hashes are unchanged before/after. The temp `db.lck`/lock failure tests use the temp DBPath only and never remove a host lock.

### 5.3 Deterministic network and protocol mocking

- **In-process HTTP fixtures.** Prefer `httptest.NewServer`/`httptest.NewTLSServer` on loopback random ports for HTTP protocol tests, or a fake `http.RoundTripper` for request-shape tests; never bind fixed ports.[8] Use the server's test client (which trusts the test TLS certificate) for valid-TLS cases and a client without that trust for TLS-verification failure cases. Register `Server.Close` via `t.Cleanup`; `Close` blocks until outstanding requests complete, so handlers must also be context-aware and cancelled in cleanup to avoid hangs.[8] On the declared Go 1.23 baseline, use these loopback APIs rather than the newer in-memory `NewTestServer` API.[8]
- **SSRF/transport fixtures.** Production external-source code must use an injected client/transport/resolver/dialer. Tests simulate DNS answers, rebinding (public answer followed by private answer), IPv4/IPv6 special ranges, IPv4-mapped IPv6 and NAT64 normalization, metadata hosts, redirects, missing/expired signatures, and TLS failures without touching real DNS or the public internet. Assert both rejection and—where allowed—that the connection is pinned to the validated IP while `Host`/SNI/certificate verification retain the original hostname.[23][29] Clear proxy environment variables in the sanitized test environment and, if proxy support is ever added, add a test that it cannot bypass destination policy.
- **No network escape from default tests.** Run default CI test jobs inside a network-isolated context with loopback available (for example a container `--network=none` with loopback, or an unprivileged network/user namespace such as `unshare -Urn`/`bwrap --unshare-net` where supported; bubblewrap documents a network namespace with only a loopback device[25][26]). Add a smoke check in the CI harness that external connections fail while an `httptest` loopback server works; namespace availability differs by host/kernel, so verify it in CI rather than assuming. In addition, disable module downloads for the test step: pre-fetch dependencies in a controlled setup step with checksum verification or vendor them, then run with `GOPROXY=off`, `GOTOOLCHAIN=local`, and `GOFLAGS=-mod=readonly` (or `-mod=vendor` when vendored).[5][6] Do not disable `GOSUMDB` for fetched modules; pin tool binaries in CI instead of running `go install ...@latest` during tests.
- **AUR and Git fixtures.** Serve recorded/constructed AUR JSON from `httptest` or a fake transport; test batching, URL escaping, headers, error envelopes, body caps, retry/backoff with a fake clock, and cache/singleflight behavior.[28] For Git/workspace tests, create local temp repositories from checked-in fixture files with fixed commit metadata and isolated Git config/environment (no network, no submodules, no hooks). Where Git is not needed, use a fake VCS interface; if a local Git test is kept, gate it on Git availability with an explicit skip reason and ensure CI includes Git.
- **Slow/failing streams.** Simulate slow or oversized bodies with controlled readers/handlers and contexts—not sleeps as timing oracles. Verify early abort, temp-file cleanup, bounded reads, hash/size checks, and no cache/state commit on failure. Use `exec.CommandContext` with per-test contexts and `WaitDelay` for subprocess hangs; default `CommandContext` kill behavior and `WaitDelay` pipe cleanup are documented.[7]
- **No live services in any default or scheduled test.** No `aur.archlinux.org`, Arch mirrors, keyservers, `vuln.go.dev` from test code, or public DNS. `govulncheck` is a separate supply-chain CI job with its own explicit network/DB policy, not part of unit/contract test execution.[10]

### 5.4 Environment, locale, and process isolation

- Build a sanitized environment from an allowlist per test. Set `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_RUNTIME_DIR`, and `TMPDIR` under `t.TempDir()`; set `PATH` to a temp fakebin directory only for CLI tests (or an explicit minimal path for pure unit tests); pin `LC_ALL=C`, `LANG=C`, `TZ=UTC`, and a deterministic terminal value such as `TERM=dumb`; use pscku's `--color never` where applicable.
- Clear/exclude ambient variables that can alter behavior or leak secrets: `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`, `SUDO_ASKPASS`/`SSH_ASKPASS`, `DISPLAY`/`WAYLAND_DISPLAY`/`DBUS_SESSION_BUS_ADDRESS`/`XDG_CURRENT_DESKTOP`/`XDG_SESSION_TYPE` (unless a desktop test sets them explicitly), `LD_PRELOAD`/`LD_LIBRARY_PATH`/`BASH_ENV`/`ENV`/`GTK_MODULES`, and makepkg/git controls such as `MAKEPKG_CONF`/`PACMAN`/`PKGDEST`/`GIT_CONFIG_*` unless the test explicitly provides them.[28][30][31]
- CLI tests set `Cmd.Dir` to a temp working directory rather than changing the test process's directory; unit tests pass paths explicitly. Keep test package source directories read-only to tests.
- Create files with explicit modes and account for umask; never depend on inherited permissions. Permission-dependent tests that assert denial to unprivileged users must skip with a clear reason when `os.Geteuid() == 0` or run in CI as a non-root user; the default CI test job runs as non-root.
- Normalize golden comparisons only for test-owned temp prefixes/random IDs when unavoidable; sort map/set output; preserve meaningful bytes/ordering. Never run tests with developer locale/date settings.

## 6. CI sandboxing and privileged-test separation

### 6.1 Job topology

Proposed jobs (workflow names/paths are illustrative; the separation rules are normative):

| Job | Trigger | Runner / isolation | Privileges / network | Guard | Blocking |
| --- | --- | --- | --- | --- | --- |
| `test-default` (unit, contract, in-process integration, fake CLI E2E) | Every `pull_request` and push | Ephemeral GitHub-hosted Linux runner; non-root user; repo mounted/checked out normally; temp dirs per test | No sudo; no secrets; no host package state; network namespace with loopback only (or equivalent), external egress blocked; `GOPROXY=off`, `GOTOOLCHAIN=local` | none (default tests) | Required |
| `security-checks` (vet, govulncheck, architecture guard, fuzz seed corpus) | Every PR for vet/guard/seed; schedule for extended fuzz; govulncheck in separate network-enabled job or pinned DB | Ephemeral hosted runner; no repo write token beyond `contents: read`; no secrets | No root; no package transactions; vet/tests offline; govulncheck explicitly allowed vulnerability DB network with controlled policy | none for default tests; fuzz job bounded | Required for vet/guard/seed; scheduled/release for extended fuzz/govulncheck triage |
| `integration-pacman` (unprivileged real pacman compatibility) | Schedule, default-branch push, release branch/manual; optional label-gated for maintainers if needed | Pinned Arch container digest (`--network=none`, `--cap-drop=ALL`, no `--privileged`, no host pacman mounts; repo read-only, temp dir rw; non-root container user) | Non-root only; no transactions; no network; no secrets | `-tags=integration` + `PSCKU_INTEGRATION=1`; CI sentinel confirms execution | Required for release or default branch schedule |
| `privileged-transactions` | Manual `workflow_dispatch` and/or scheduled on trusted default branch/tag only; never fork PR | Ephemeral disposable VM or container; root only inside; no host pacman mounts, no secrets, no Docker socket, `--network=none`; host-side canary check on shared runners | Root inside disposable sandbox only; no external network; no real credentials/prompts | `-tags=privileged` + `PSCKU_PRIVILEGED_TESTS=1` + CI ephemeral marker; sentinel confirms execution | Required before release; never on untrusted code |
| `benchmark-trend` | Schedule and manual; optional PR comparison on trusted runner | Pinned idle runner; no root; no network beyond dependencies already present | Non-privileged; no secrets; no package transactions | none for benchmarks; `-run=^$ -bench` | Advisory trend/release gate per policy |

### 6.2 Build tags, runtime guards, and anti-silent-skip checks

Use separate build-tagged test packages:

- Default tests: no integration/privileged tags; always compiled and run by `go test ./...`.
- Real-pacman compatibility tests: `//go:build integration` at file top, plus a runtime guard requiring an explicit env var (for example `PSCKU_INTEGRATION=1`). When absent, tests skip with a clear message; CI sets the var and additionally verifies a sentinel test ran (for example with `go test -v` log matching or a JSON report check) so an accidental all-skip run is a failure.
- Privileged tests: `//go:build privileged` only (not compiled by `-tags=integration`), plus runtime guards requiring both an explicit allow variable (`PSCKU_PRIVILEGED_TESTS=1`) and a CI-created ephemeral-sandbox marker. Without both, tests skip and cannot execute host transactions. The privileged suite also asserts `os.Geteuid() == 0` inside its disposable sandbox before transaction cases and explicitly tests that pscku's builder/validation refuses root via injected UID seams.

Illustrative guard shape (documentation only, not existing code):

```go
//go:build privileged

func requirePrivilegedEnv(t *testing.T) {
    t.Helper()
    if os.Getenv("PSCKU_PRIVILEGED_TESTS") != "1" || os.Getenv("PSCKU_EPHEMERAL_SANDBOX") != "1" {
        t.Skip("privileged tests require an explicit disposable test sandbox")
    }
    if runtime.GOOS != "linux" {
        t.Skip("privileged pacman transaction tests run on Linux only")
    }
}
```

Illustrative proposed commands (not run in this research task):

```bash
# Default offline/non-root gate (paths are illustrative until packages exist)
go vet ./...
go test -count=1 -race -shuffle=on ./...

# Bounded fuzz smoke/full run: one package and one fuzz target per invocation
go test -run=^$ -fuzz=FuzzSRCINFO -fuzztime=30s ./internal/aur

# Opt-in compatibility suite (run only inside the sandboxed container)
PSCKU_INTEGRATION=1 go test -count=1 -tags=integration ./test/integration/...

# Opt-in privileged suite (run only inside a disposable sandbox from trusted refs)
PSCKU_PRIVILEGED_TESTS=1 PSCKU_EPHEMERAL_SANDBOX=1 \
  go test -count=1 -tags=privileged ./test/privileged/...

# Benchmarks (b.N style, no race detector)
go test -run=^$ -bench=. -benchmem -count=10 ./...
```

`-count=1` disables test-result caching for the run; `go test` normally caches successful package-list results and may reuse them when test inputs/environment are unchanged.[2] `-shuffle=on` randomizes test order and reports the seed; for reproducibility in a failing run, pin an integer seed such as `-shuffle=1234`.[2] Do not rely on cached runs in CI.

### 6.3 CI workflow hardening

- Use `pull_request` (not `pull_request_target`) for untrusted PR code. `pull_request` runs the PR merge workflow with a read-only `GITHUB_TOKEN` and no repository secrets for fork PRs; `pull_request_target` runs in the base repository's privileged context and is unsafe if it checks out or executes fork code.[19][20] Avoid `workflow_run` with untrusted artifacts. Do not use `workflow_dispatch`/scheduled privileged jobs on untrusted refs; `workflow_dispatch` is only available from the default branch.[21]
- Set a top-level `permissions: contents: read` (or narrower) and grant job-level permissions only when necessary; when any permission is specified, unspecified permissions become `none`. Test jobs need no write scopes or secrets.[19][21]
- Pin third-party actions to full-length commit SHAs (or use the lockfile mechanism where available) after auditing them; avoid unfiltered third-party actions and mutable tags.[19] Keep CI workflow changes under review/CODEOWNERS protection.
- Use GitHub-hosted ephemeral runners for untrusted code; self-hosted runners can be persistently compromised and are unsuitable for public repositories or untrusted fork PRs. If self-hosted runners are unavoidable for pinned container/VM tests, use ephemeral just-in-time isolated runners with no internal network/secrets and only on trusted refs.[19][20]
- Container/VM rules: no `--privileged`, no Docker socket mounts, no host package-manager paths mounted, no host secrets, read-only repository mount, minimal capabilities, `--security-opt=no-new-privileges`, no host network, explicit per-run temp directories; OWASP CI/CD guidance similarly calls for isolated nodes, non-root pipeline OS accounts, least privilege, protected config/secrets, and no `--privileged` containers.[22]
- Secrets: never hardcode or print secrets, never expose production secrets to test jobs, avoid structured blobs as secrets, rotate if ever exposed; test-only fixture keys are clearly non-production and never grant real access.[19][22]
- Logs/artifacts: upload test results/coverage/benchmark reports only from trusted jobs and avoid capturing secret fixtures; redact/scan logs; artifact contents are untrusted across workflow boundaries. Keep host canary evidence for sandboxed jobs.
- Pinned toolchain/images: use an explicit Go version matrix (minimum supported module version and current supported Go), fixed action SHAs, pinned Arch image digest recorded in logs, and pre-provisioned tools with versions recorded. Do not pull `:latest` or install test tools with floating versions during tests.[19][22]

### 6.4 Privileged-test separation checklist

- [ ] Regression tests that only need fakes/temp dirs never require root or a container; they run in the default job.
- [ ] Real-pacman non-privileged compatibility and privileged transaction tests are different packages with different tags, env guards, runners, and sentinels.
- [ ] No privileged test runs on fork PRs, developer hosts, or shared runners with host credentials; no secrets are available to it; no host pacman/package paths are mounted.
- [ ] Root is used only inside a disposable sandbox with `--network=none`, temp-only roots, fixture-only packages/keys, and host canary verification.
- [ ] Seeds/repos/temp dirs are unique per run and cleaned by sandbox destruction; no root-owned files leak to the workspace/host; tests never touch host `/var/lib/pacman`, cache, config, keys, or log.
- [ ] Fakebin/fake-elevator tests remain the only automated coverage for desktop password/notification helpers; no real sudo/pkexec/GUI prompts in CI.
- [ ] CI fails if the guarded suite did not execute (sentinel check) rather than reporting green on all-skipped tests.

## 7. Flakiness risks and mitigations

| Flakiness risk | Typical cause | Required prevention | Verification / detection |
| --- | --- | --- | --- |
| Sleep/timeout-based assertions | Waiting for retries/backoff/subprocess cleanup with fixed sleeps or tight deadlines | Inject fake clock/timers, use channels/contexts, bounded `CommandContext` + `WaitDelay`, assert state/events not elapsed durations | Review rejects `time.Sleep` in unit tests; race + repeated/shuffle runs; timeout tests use immediate cancellation/fake clock |
| Fixed network/ports or external dependencies | Hardcoded port, live AUR/mirror/keyserver/DNS, proxy env | `httptest` random loopback ports, injected transport/resolver, sanitized proxy env, network namespace in CI, `GOPROXY=off`/`GOTOOLCHAIN=local` | CI smoke check that external connections fail and loopback works; grep/architecture guard for non-injected network clients |
| Test order/global state | Package-level caches, env mutation, cwd changes, singleton runtime state, shared fixture files | Dependency injection; no global mutable state; `t.Setenv` only in non-parallel tests; no `os.Chdir`; per-test `t.TempDir()`; per-test fake HTTP servers/clocks | `-shuffle=on` (fixed seed on failure), `-count=1`, `-race`; isolate non-parallel env tests from parallel tests |
| Locale/timezone/terminal variance | Humanized sizes/dates, translations, color, terminal width | Pin `LC_ALL=C`, `LANG=C`, `TZ=UTC`, `TERM=dumb`, `--color never`; assert structured fields where possible; normalize only non-semantic temp paths | Golden tests pass under `env -i`-style sanitized harness; fixture metadata records locale |
| File permissions/umask/root CI user | Permission assertions pass/fail differently as root or under different umask; temp files left behind | Explicit modes, non-root CI test user, skip permission-specific tests with reason if euid 0, `t.TempDir()` cleanup | CI logs confirm non-root `id -u`; permission tests run on dedicated non-root job; repeated runs leave no leftovers |
| Concurrency races/scheduling | Shared map/state, unbounded goroutines, singleflight timing, mock clock data races | `-race`, inject clocks/synchronization, deterministic channels, test cancellation, avoid timing-based concurrency assertions | `go test -race -count=1`; repeated/scheduled race runs; `-cpu=1,2,4` for relevant packages |
| `go test` result caching hides changes | Reusing cached successful package results when env/files appear unchanged | CI uses `-count=1`; tests declare/use env and files consistently; no hidden external state | CI command logs show `-count=1`; local cache mishaps diagnosed with `-count=1`/`go clean -testcache` (not required in CI) |
| Process leaks/hangs | Child ignores cancellation, inherited pipes stay open, fake helper blocks, fuzz/PTY wait | `CommandContext`/context deadlines, `WaitDelay`, kill/reap in `t.Cleanup`, bounded output, `/dev/null` stdin for helpers, no unbounded reads | Test binary timeout (`-timeout`), CI job timeout, post-test process checks where needed; fake helpers use scripted finite behavior |
| Fixture/tool drift | Pacman output changes by version; host tool versions differ; fixture checksum stale; generated package non-deterministic | Version metadata, pinned container digest, locale/epoch determinism, fixture drift test, semantic assertions for unstable headings | Fixture-integrity test runs every build; scheduled compatibility job detects real-tool drift |
| Fuzz nondeterminism/side effects | Target writes files/network/global state; unbounded runtime; writes corpus into read-only dir | Fast deterministic fuzz targets, no external I/O/state, bounded `-fuzztime`, integer/string inputs only; failures committed to `testdata/fuzz` | Fuzz jobs bounded; default `go test` runs seeds; failures reproducible via reported seed path |
| Golden normalization too broad | Normalizing whitespace/ordering masks real parser bugs | Normalize only test-owned paths/IDs; sort only inherently unordered sets; preserve error content and security fields | Code review of golden files; mutation checks where a behavior regression must fail tests |
| Benchmark noise/gaming | Shared/noisy runner, too few runs, race mode, rerun-until-significant | Pinned idle runner, ≥10 interleaved runs, `benchstat`, no race for perf, pre-registered comparison policy | Benchmark reports include environment/run counts; review flags multiple-testing bias[12] |
| Accidental real-tool use in default tests | Importing host PATH helper or real `pacman`/`makepkg` in a unit test | Fakebin `PATH` only, injected runners/paths, sanitized env, architecture/import guard, network/privilege sandbox | CI default job has no real Arch requirement; a canary host-path check and fakebin-path assertions fail the test if real tools are called |

Additional determinism rules: use `t.Cleanup` for servers, temp helpers, and child processes; close `httptest.Server` before test completion; avoid concurrent tests that mutate process env; keep test data in `testdata`/tiny generated fixtures; use explicit context deadlines below the CI job timeout; and never add a retry loop around a flaky test to mask nondeterminism. Fix the source of nondeterminism or quarantine with an owner and tracking issue; do not delete/loosen assertions.

## 8. Suggested rollout order (handoff)

1. **Harness and default unit/contract foundation:** shared `internal/testfixture` helpers (fake runner, sanitized env/temp layout, fixture loader, fake clock), golden pacman fixtures, argv/env assertions, pure parser/validator/state tests, architecture import guard, `go vet`/`go test -race -shuffle -count=1` CI job, network-isolated default job. Owner: backend/package owners + CI owner.
2. **AUR/external/desktop contract and fake E2E:** `httptest`/transport fixtures, `.SRCINFO` parser golden+fuzz seeds, manifest/signature/containment fixtures, fakebin desktop matrix, built-binary fake CLI journeys. Owner: respective adapter owners; security review of fixtures.
3. **Security regression matrix and fuzzing:** map every threat row to tests, add SSRF/DNS/resolver and path/Traversal/archive cases, secret-leak scanners, property checks, bounded scheduled fuzzing, govulncheck job. Owner: security reviewer + package owners.
4. **Pinned container compatibility and privileged sandbox:** fixture pacman.conf/repos, temp-root non-privileged pacman compatibility suite, disposable privileged transaction suite with guards/sentinels/canaries, release E2E. Owner: pacman backend + release/CI owner.
5. **Benchmarks and trend reporting:** b.N benchmarks for parsers/planner/cache/streaming, benchstat baseline workflow, controlled runner, documented review thresholds. Owner: package owners + CI owner.
6. **Hardening review:** verify default suite runs on a clean non-root Linux host with no Arch tools, no network, and no writes outside temp; verify guarded suites skip locally and fail (not silently skip) in CI when expected; verify CI workflow permissions/pins and host-mutation canaries.

## 9. Limitations and open questions

- At the 2026-12-20 research baseline the repository had no Go source, tests, fixtures, or CI; paths, command examples, env names, and guard snippets here are proposals to adapt to the CLI/package structure. v0.3.0 now has Go source/tests/CI for its narrowed implementation plus the v0.3 cache/AUR/offline acceptance matrix in the v0.3 design contracts, while the broader suite below remains future work; security invariants survive renaming.[27][28][29][30][31]
- No tests were run for this research task, and no local container runtime (Docker/Podman) was available to validate the proposed container sandbox commands; `bwrap`/`unshare`/`systemd-nspawn` were present but their use in target CI runners depends on kernel/unprivileged-namespace configuration and must be smoke-tested there.
- Verifying real pacman behavior in compatibility/privileged suites depends on pinned container images and download-user/permission behavior for pacman 7.x; local fixture details must be validated when those suites are implemented. The baseline verified host was pacman 7.1.0/libalpm 16.0.1; derivative/older pacman versions may differ in flags, output, and sandbox settings.
- Go 1.23 is the declared module baseline. Newer APIs mentioned as future options (`os.Root`, `T.Context`/`T.Chdir`, `B.Loop`, `httptest.NewTestServer`) are not available without a deliberate toolchain/module bump; any adoption needs compatibility tests and documentation. Go 1.23 may be outside current support windows; CI should still test a current supported Go version alongside the declared minimum.
- Fuzz execution and `govulncheck` network/database behavior were not exercised here; CI must define explicit network policy, time budgets, artifact retention, and triage ownership for findings. Security tools reduce risk; they do not prove absence of vulnerabilities (`vet` is heuristic, `govulncheck` has reflect/unsafe/call-graph limitations).[9][10]
- Automated tests cannot validate real compositor/XFCE/polkit/sudoers behavior; those remain manual/integration-environment checks per the desktop research documents, while automated coverage uses deterministic fakebin matrices.[30][31]

## 10. Sources

All external URLs below were accessed on **2026-12-20** unless otherwise noted. Repository research documents were read on 2026-12-20 and describe planned contracts from that baseline; v0.3.0 tests cover only the narrowed implementation noted in the status header (with v0.3 cache/AUR/offline coverage specified in the v0.3 design contracts), not every planned contract.

1. Go standard library, `testing` package documentation (T.TempDir, T.Setenv, T.Cleanup, Fuzzing, benchmarks, parallelism restrictions): <https://pkg.go.dev/testing>. Accessed 2026-12-20.
2. Go command documentation, `cmd/go` (Test packages, Testing flags, `-count=1`, `-shuffle`, `-fuzz`, build/test caching, `testdata` handling): <https://pkg.go.dev/cmd/go>. Accessed 2026-12-20.
3. Go documentation, "Go Fuzzing" (native fuzzing, seed corpus, default unit-test mode, coverage platforms, failing inputs): <https://go.dev/doc/fuzz/>. Accessed 2026-12-20.
4. Go documentation, "Data Race Detector" (`-race`, cgo/C compiler requirement, overhead): <https://go.dev/doc/articles/race_detector>. Accessed 2026-12-20.
5. Go Modules Reference, environment variables (`GOPROXY=off`, `GOFLAGS`, `GOMODCACHE`, `GOSUMDB`): <https://go.dev/ref/mod#environment-variables>. Accessed 2026-12-20.
6. Go documentation, "Go Toolchains" (`GOTOOLCHAIN=local`, automatic toolchain switching/downloads): <https://go.dev/doc/toolchain>. Accessed 2026-12-20.
7. Go standard library, `os/exec` documentation (no shell, argv, `ErrDot`, `CommandContext`, `WaitDelay`): <https://pkg.go.dev/os/exec>. Accessed 2026-12-20.
8. Go standard library, `net/http/httptest` documentation (`NewServer`, `NewTLSServer`, loopback, test client, `Close` behavior; version notes for `NewTestServer`): <https://pkg.go.dev/net/http/httptest>. Accessed 2026-12-20.
9. Go standard library, `cmd/vet` documentation (heuristic checks, exit behavior): <https://pkg.go.dev/cmd/vet>. Accessed 2026-12-20.
10. Go vulnerability tool documentation, `govulncheck` (usage, exit codes, limitations, vulnerability database): <https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck>. Accessed 2026-12-20.
11. Go blog, "Traversal-resistant file APIs" (12 March 2025; `os.Root`, TOCTOU, openat, caveats): <https://go.dev/blog/osroot>. Accessed 2026-12-20.
12. Go `benchstat` documentation (benchmark A/B statistics, sample guidance, interleaving, multiple-testing warning): <https://pkg.go.dev/golang.org/x/perf/cmd/benchstat>. Accessed 2026-12-20.
13. Arch Linux manual page, `pacman(8)` (Pacman 7.1.0; `--dbpath`, `--root`, `--cachedir`, `--config`, `--gpgdir`, `--hookdir`, `--logfile`, `--sysroot`, `--print`/`--print-format`, sandbox flags, stdin `-`): <https://man.archlinux.org/man/pacman.8.en>. Accessed 2026-12-20.
14. Arch Linux manual page, `pacman-conf(8)` (config resolution/Include parity, `--config`, `--rootdir`, `--repo`): <https://man.archlinux.org/man/pacman-conf.8.en>. Accessed 2026-12-20.
15. Arch Linux manual page, `repo-add(8)` (repository database creation, signatures, `--include-sigs`): <https://man.archlinux.org/man/repo-add.8.en>. Accessed 2026-12-20.
16. Arch Linux manual page, `makepkg(8)` (reproducible builds with `SOURCE_DATE_EPOCH`, root exit code 10, flags, environment): <https://man.archlinux.org/man/makepkg.8.en>. Accessed 2026-12-20.
17. ArchWiki, "DeveloperWiki:Building in a clean chroot" (devtools/`pkgctl build`, `makechrootpkg`, clean chroot, `-I`, `--` argument passing): <https://wiki.archlinux.org/title/DeveloperWiki:Building_in_a_clean_chroot>. Accessed 2026-12-20.
18. Arch Linux `pytest-pacman` README (prior art for synthetic pacman sync/local DB and package fixtures): <https://github.com/archlinux/pytest-pacman>. Accessed 2026-12-20.
19. GitHub Docs, "Secure use reference" (least-privilege `GITHUB_TOKEN`, secrets, untrusted checkout, pinning actions, self-hosted runner risks): <https://docs.github.com/en/actions/reference/security/secure-use>. Accessed 2026-12-20.
20. GitHub Docs, "Securely using `pull_request_target`" (trusted context risks, pwn requests, default policy, cache isolation, hardening): <https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target>. Accessed 2026-12-20.
21. GitHub Docs, "Workflow syntax for GitHub Actions" (`permissions` behavior, triggers and dispatch): <https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions>. Accessed 2026-12-20.
22. OWASP Cheat Sheet Series, "CI/CD Security Cheat Sheet" (isolated nodes, non-root pipeline accounts, least privilege, dependency integrity, no `--privileged`, secrets): <https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html>. Accessed 2026-12-20.
23. OWASP Cheat Sheet Series, "Server-Side Request Forgery Prevention Cheat Sheet" (allowlists, DNS rebinding, destination IP validation/pinning, special-purpose ranges and normalization, redirects): <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>. Accessed 2026-12-20.
24. OWASP Cheat Sheet Series, "Path Traversal Prevention Cheat Sheet" (resolved-path containment, symlink/TOCTOU, `os.Root`/`openat2`, archive extraction): <https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html>. Accessed 2026-12-20.
25. Arch Linux manual page, `unshare(1)` (user/network namespace creation, unprivileged mapping): <https://man.archlinux.org/man/unshare.1.en>. Accessed 2026-12-20.
26. Bubblewrap README (unprivileged sandboxing, network namespace with only loopback, `--new-session`): <https://github.com/containers/bubblewrap>. Accessed 2026-12-20.
27. Repository research document, `docs/research/pacman-backend.md` (backend decision, `Runner` seam, golden fixture baseline, privilege boundary, pacman 7.x considerations). Read 2026-12-20.
28. Repository research document, `docs/research/aur-workflow.md` (AUR RPC/Git/`.SRCINFO`/makepkg boundaries, fake builder/installer, testability matrix). Read 2026-12-20.
29. Repository research document, `docs/research/external-sources.md` (signed manifest v1, fixture/test matrix, security failure modes, SSRF/path containment/state rules). Read 2026-12-20.
30. Repository research document, `docs/research/x11-xfce.md` (X11/XFCE fakebin matrix, elevation, env sanitization, secret confinement). Read 2026-12-20.
31. Repository research document, `docs/research/wayland.md` (Wayland env/helper selection and deterministic fakebin matrix, TTY fallback). Read 2026-12-20.
