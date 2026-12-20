# Performance budgets and benchmark methodology for pscku

**Status:** Research/design proposal, dated 2026-12-20, historically retained below. **v0.2.0 implementation status:** Go CLI/helper source and deterministic tests now exist, but there is no benchmark suite, measured pscku startup/RSS/I/O baseline, or performance claim; every numeric budget below remains a **proposed target** to be measured against built binaries, not a measured property of `pscku`. CI runs format/vet/tests/build/checksums only. No package installation, package transaction, or host configuration change was performed for the research; only read-only probes and HTTP `HEAD`/documentation reads were used. See [`../usage.md`](../usage.md) (build targets) and [`../../CHANGELOG.md`](../../CHANGELOG.md). All
cited documentation URLs returned HTTP 200 on 2026-12-20; metadata sizes are point-in-time
read-only `HEAD` observations recorded in Section 2.3.

**Scope:** Budgets and reproducible measurement protocols for CLI startup latency, memory
and heap use, binary size, repository and AUR metadata refresh, dependency solving,
archive/cache I/O, and high-latency/offline behavior. It also defines fixtures, cache
states, warmups, repetitions, quantiles, noise controls, regression gates, and local/CI
execution boundaries.

**Companion contracts:** This document refines the startup/memory targets in
[`minimal-runtime.md`](minimal-runtime.md), the metadata scale and parser rules in
[`repo-index.md`](repo-index.md), the cache/locking rules in
[`cache-offline.md`](cache-offline.md), AUR RPC/archive behavior in
[`aur-workflow.md`](aur-workflow.md), mirror/retry policy in [`mirrors.md`](mirrors.md),
and the performance-test boundaries in [`test-strategy.md`](test-strategy.md). Exact CLI
flag names and measurement-hook names remain implementation design choices.

**Evidence labels used below:**

- **Verified:** observed in this repository or by a read-only host/HTTP probe on
  2026-12-20, or stated by a cited primary source.
- **Target / assumption:** a proposed budget or measurement practice that has not yet been
  validated against an implemented `pscku` binary.

## 1. Decision summary

1. **Measure in two planes.** Use in-process Go benchmarks for parser/planner/allocator
   cost (`testing.B`, `-benchmem`, `pprof`, `runtime/metrics`), and a separate black-box
   process harness (`hyperfine` or an equivalent `wait4`-based runner) for real CLI
   startup, exit latency, and peak RSS. A Go benchmark cannot observe fork/exec, dynamic
   linker startup, package `init`, or page-in cost; a black-box latency sample cannot
   attribute CPU/allocation hot spots.
2. **Budgets are conditional and explicit.** Each budget names its cache state, fixture
   scale, hardware class, sampled quantile, and whether it is a release gate. Absolute
   latency/RSS budgets apply only on a pinned reference runner; other hosts use relative
   `benchstat`/paired comparisons and deterministic limits.
3. **Keep default tests unprivileged, offline, and transaction-free.** All PR and release
   gates use synthetic fixtures, temporary directories, fake external tools, loopback HTTP
   fixtures, and injected clocks. Dropping OS page caches (`cold-fs`) requires root and is
   optional on a dedicated runner; it is never required for PR tests or local development.
4. **Define three cache states:** `warm` (valid pscku cache/index and warm OS page cache),
   `cold-app` (fresh pscku cache/state directory, warm OS page cache), and `cold-fs`
   (dropped OS caches plus fresh application cache, dedicated runner only).
5. **Use nearest-rank quantiles with sample-count rules.** Report p50/p95/p99 only when
   the sample is large enough; never infer p99 from ten samples or trim away slow runs to
   pass a gate. Follow hyperfine's outlier warnings as diagnostics, not as permission to
   discard samples.
6. **Use Go 1.23-compatible benchmark style initially.** `B.Loop` was added in Go 1.24;
   the module declares `go 1.23`. New benchmarks should use `b.N` with `b.ResetTimer()`
   until the module/toolchain baseline is deliberately raised. Benchmarks that need
   statistical comparison use `benchstat` with at least 10 (preferably 20) interleaved
   runs and pre-declared thresholds.
7. **Keep binary size as a deterministic gate.** Budget the actual shipped artifact with
   `stat`/checksum/build metadata, not the build cache or `/tmp` development binary.
   Stripping flags (`-s`, `-w`) change debug information; keep an unstripped build for
   profiling and validate symbolization separately.
8. **Offline mode is a latency and security contract.** `--offline` must make zero
   DNS/socket attempts and fail locally within a small fixed budget; missing data must
   never wait for DNS/TCP/HTTP timeouts. High-latency network paths must honor deadlines
   with bounded overhead and constant memory.
9. **No package transaction or live mirror is a performance oracle.** Live mirror/AUR
   headers inform fixture sizes only. CI fixtures are generated deterministically and
   drift-checked; live-network runs are manual/advisory and never mutate host package state.

## 2. Verified baseline and constraints

### 2.1 Repository state

- At the 2026-12-20 research baseline `go.mod` declared `module pscku` and `go 1.23`; there were no `.go` source files, test files, benchmarks, or CI workflows in the repository then. v0.2.0 now contains Go source/tests, a CI workflow, and build scripts, but still no benchmark suite or measured `pscku` binary baseline.
- The declared Go 1.23 baseline cannot use `B.Loop` (documented as added in Go 1.24), and
  `T.Chdir`/`T.Context` are also Go 1.24+. The current documentation fetched for this
  research is for Go 1.27.5; API availability must still be checked against `go.mod`.[1][2]
- Planned runtime is a single, unprivileged, one-shot Go CLI with no daemon or listening
  socket; therefore a production HTTP `/debug/pprof` listener is not part of the normal
  design; see [`minimal-runtime.md`](minimal-runtime.md).

### 2.2 Local host and toolchain probes (read-only, 2026-12-20)

Observed on the verification host:

| Property | Observed value |
| --- | --- |
| CPU | AMD Ryzen 5 6600H, 6 cores / 12 threads, 16 MiB L3, `x86_64` |
| Frequency state | boost disabled, scaling MHz ~64% on the 2026-12-20 re-probe; not pinned for measurement |
| Memory | 14 GiB RAM class (plus 4 GiB swap; ~9.5 GiB available during probe); shared host, not an isolated benchmark runner |
| Kernel / OS | Linux `7.3.8-arch1-1` (`arch1`), Linux/amd64 |
| Go toolchain | `go1.27.5-X:nodwarf5 linux/amd64`; module baseline remains Go 1.23 |
| Measurement tools | `hyperfine`, `benchstat`, `perf`, and `strace` were **not installed** (read-only `PATH` check); no profiling run was attempted |
| Other planned tools | `pacman` / `pacman-conf` exist on the host; no package transaction was run |

The companion minimal-runtime research contains rough, shared-host subprocess baselines
recorded earlier on this host on 2026-12-20. They are reproduced here only as
order-of-magnitude context (not re-measured for this document, and not rigorous gates);
see [`minimal-runtime.md`](minimal-runtime.md).

| Command | n | p50 | p95 | max |
| --- | ---: | ---: | ---: | ---: |
| `/bin/true` | 60 | 1.47 ms | 4.00 ms | 4.36 ms |
| `git --version` | 60 | 3.83 ms | 7.96 ms | 8.21 ms |
| `go version` | 25 | 8.42 ms | 17.09 ms | 33.26 ms |
| `pacman --version` | 60 | 32.59 ms | 33.17 ms | 34.32 ms |
| `pacman-conf --repo-list` | 60 | 32.69 ms | 33.81 ms | 34.67 ms |
| `pacman -Q` | 25 | 64.72 ms | 65.27 ms | 65.51 ms |

Design consequences: `--help`/`--version` must not spawn `pacman`/`pacman-conf` or touch
the network; a read-only command should pay for at most one necessary `pacman` child and
must not spawn one child per package/field; a typical `pacman` child already consumes tens
of milliseconds on this class of host.

### 2.3 Live metadata scale observations (read-only HTTP `HEAD`, 2026-12-20 ~11:13 UTC)

Observed response headers from the official mirror and AUR:

| Resource | Compressed bytes (Content-Length) | Last-Modified (UTC) | Relevant headers |
| --- | ---: | --- | --- |
| `https://geo.mirror.pkgbuild.com/core/os/x86_64/core.db` | 131,407 | 09:26:02 | `ETag` present |
| `https://geo.mirror.pkgbuild.com/extra/os/x86_64/extra.db` | 9,145,882 | 10:40:37 | `ETag` present |
| `https://geo.mirror.pkgbuild.com/core/os/x86_64/core.files` | 1,538,068 | 09:26:02 | `ETag` present |
| `https://geo.mirror.pkgbuild.com/extra/os/x86_64/extra.files` | 52,629,910 | 10:40:42 | `ETag` present |
| `https://aur.archlinux.org/packages.gz` | 602,847 | 11:09:52 | `Cache-Control: max-age=300`, `ETag` present |
| `https://aur.archlinux.org/packages-meta-v1.json.gz` | 11,260,488 | 11:09:52 | `Cache-Control: max-age=300`, `ETag` present |
| `https://aur.archlinux.org/packages-meta-ext-v1.json.gz` | 15,541,993 | 11:09:52 | `Cache-Control: max-age=300`, `ETag` present |

`core.db` + `extra.db` are currently 9,277,289 bytes compressed (~9.28 MB decimal /
8.85 MiB). The parser research recorded 15,624 package entries across those two `.db`
files with 38,154,240 bytes uncompressed (36.39 MiB / 38.15 MB) on 2026-12-20; the archive
is gzip-compressed tar despite the `.db` extension. See [`repo-index.md`](repo-index.md)
and the live HEAD observations [13][14].

`.files` is much larger (52.6 MB compressed for `extra.files`, with a partial earlier
uncompress already exceeding 550 MB) and remains opt-in/lazy. AUR metadata archives are
currently about 11.26 MB and 15.54 MB compressed with a 300-second `Cache-Control`; their
decompressed JSON size and package count were not downloaded or measured here. All of
these scale observations are point-in-time and must be refreshed when fixtures or budgets
are re-baselined.

### 2.4 Primary source facts that shape the protocol

- Go `testing.B` benchmarks support `b.ResetTimer`, `b.ReportAllocs`, `b.SetBytes`,
  `b.ReportMetric`, sub-benchmarks, and `b.RunParallel`; `B.Loop` resets/stops timing
  automatically and is documented as added in Go 1.24. `go test` exposes `-bench`,
  `-benchtime`, `-benchmem`, `-count`, `-cpu`, and profile flags; `-benchtime` defaults to
  1s and `-count` defaults to 1.[1][2]
- `benchstat` computes medians and confidence intervals, recommends at least 10 (ideally
  20) samples, advises interleaving before/after runs, and warns that rerunning until
  significance appears is multiple testing with a default α=0.05.[9]
- Go's diagnostic suite includes CPU, heap, allocs, goroutine, threadcreate, block, and
  mutex profiles plus execution traces; docs warn that profiles can interfere with each
  other and that profiling adds measurable overhead.[3][5]
- `runtime/metrics` provides a stable interface and metric keys such as
  `/gc/heap/allocs:bytes`, `/gc/heap/goal:bytes`, `/gc/heap/live:bytes`,
  `/memory/classes/heap/objects:bytes`, `/sched/pauses/total/gc:seconds`, and
  `/sched/latencies:seconds`; it is significantly more general than
  `runtime.ReadMemStats`, and the set of metrics may evolve across Go versions.[4]
- Go runtime behavior is controlled by `GOGC`, `GOMEMLIMIT`, `GOMAXPROCS`, and `GODEBUG`
  (`gctrace=1`, `inittrace=1`, `schedtrace=X`, etc.). `GOMEMLIMIT` is a soft limit that
  excludes external memory sources such as binary mappings and memory managed in other
  languages, and `runtime/metrics` `/memory/classes/total` excludes memory mapped via cgo
  or the syscall package — so Go heap metrics are not a substitute for process RSS.[4][6]
- `cmd/link` documents `-s` as omitting the symbol table and debug information (implying
  `-w`) and `-w` as omitting the DWARF symbol table.[8]
- Hyperfine 2.0.0 executes commands directly without a shell by default, supports warmup
  runs, `--prepare`/`--setup`/`--conclude`/`--cleanup`, exact or automatic run counts,
  JSON/CSV/Markdown exports, and metrics including wall/CPU time, peak resident memory,
  and optional hardware counters. Its JSON v2 export includes individual measurements and
  summaries. Hyperfine notes that Linux peak RSS is the largest per-process peak among the
  command and waited children (not simultaneous tree total), that very small commands can
  report hyperfine's inherited floor (a few MiB), and that hardware counters are
  unavailable when a shell is enabled.[10][11][12]

## 3. Representative hardware and environment assumptions

### 3.1 Runner classes

| Class | Definition | What it may gate |
| --- | --- | --- |
| **Reference host R** | Arch Linux x86_64, 6 physical cores / 12 threads or equivalent, 16 MiB-class L3, ≥16 GiB RAM, local SSD filesystem, otherwise idle; kernel, CPU model, frequency state, filesystem, and Go toolchain recorded | Absolute latency/RSS budgets in this document, after calibration |
| **Dedicated runner D** | Same class as R, exclusive CI runner, fixed CPU frequency/governor if allowed by the platform, CPU affinity pinning, no cgroup CPU quota or competing jobs; non-root | Scheduled absolute budgets, paired `benchstat`, hyperfine comparisons |
| **Developer/CI class C** | Any modern x86_64 Linux host with 4+ cores, 8 GiB RAM; may be shared, virtualized, or thermally throttled | Unprivileged correctness, deterministic size/resource bounds, advisory `benchstat` trend only; do not enforce absolute latency numbers |
| **Minimum functional M** | 2 cores, 4 GiB RAM, local filesystem | Functional correctness only; performance budgets are not release-gated, but memory ceilings and feature limits still apply to avoid OOM |

The observed verification host is close to class R in CPU/kernel terms but has 14 GiB
RAM (below the 16 GiB class-R assumption); it was shared and not pinned. It is evidence
for fixture scale and order-of-magnitude targets, not a release gate runner. Storage
throughput budgets assume a local SSD/filesystem on class D; if the filesystem is slower,
report that explicitly and use CPU-only streaming benchmarks plus relative comparisons
rather than silently waiving the budget.

### 3.2 Build variants to measure

1. **Release PIE build** (likely Arch package artifact): actual shipped build flags
   recorded, e.g., PIE/external-link hardening as proposed in `minimal-runtime.md`; record
   `GOOS`, `GOARCH`, `GOAMD64`, `CGO_ENABLED`, `GOMAXPROCS` at runtime, `-trimpath`, and
   linker flags.
2. **Portable static variant** (`CGO_ENABLED=0`): separate binary-size budget and startup
   memory measurement if shipped. Do not mix results from one variant with budgets for the
   other.
3. **Unstripped/development build** for profiling and debug info; never compare its binary
   size against the shipped stripped budget, and never use `-race`/coverage builds for
   performance numbers.
4. Build once per measurement session, record SHA-256 and build ID, and reuse the same
   binary across all runs in that session.

### 3.3 Environment recording requirement

Every benchmark report (local or CI) should record at least: git commit, binary SHA-256,
build flags/toolchain (`go version`, `go env GOOS GOARCH CGO_ENABLED GOAMD64`), runtime
`GOMAXPROCS`, `GOGC`/`GOMEMLIMIT` if overridden, kernel version, CPU model/affinity/frequency
state, RAM, filesystem/mount options and free space, hyperfine/benchstat versions, fixture
generator version/seed, cache state, sample counts, and warmup rule. A measurement without
these fields is evidence, not a gate result.

## 4. Cache states and fixture design

### 4.1 Cache states

| State | Definition | How to produce | Default use |
| --- | --- | --- | --- |
| **Warm (`warm`)** | Valid persisted pscku catalog/index/entries exist; repeated invocations; OS page cache warm from warmup | Populate cache with warmup runs; do not delete between measured runs | Steady-state latency/RSS budgets; `benchstat` comparisons |
| **Cold application (`cold-app`)** | Fresh `$XDG_CACHE_HOME`/`$XDG_STATE_HOME`/config dir per measured run; OS page cache may contain binaries and fixtures because they were just created | `--prepare` deletes/recreates only test-owned XDG dirs; copy fixture files before each run if write-cache effects matter | Required cold-cache gate; unprivileged and deterministic |
| **Cold filesystem (`cold-fs`)** | `cold-app` plus dropped OS page/inode caches on a dedicated runner | `sync` + drop caches as root, then fresh app dirs; fixture files on local SSD | Optional dedicated-runner check; **never required in CI or on developer hosts** |
| **Local-network fixture (`net-local`)** | Loopback HTTP server returning fixture bytes with no injected delay | In-process `httptest` handler or test-only Go fixture server; no real network | Refresh/decode/coalescing budgets |
| **High-latency (`net-delay`)** | Loopback server injecting deterministic delays (e.g., 500 ms before headers, 2 s body drip) | Server-side timer/manual delayed reader or injected transport; no `tc`/root required | Deadline/cancellation/fail-fast behavior |
| **Offline (`offline`)** | Any DNS/socket attempt is a hard failure | Injected transport that aborts test, plus black-box run with no network route/fake resolver where available | Offline cutover and fail-fast budgets |

`cold-fs` is the only state requiring privilege; its numbers are diagnostic/release
evidence and must be labeled as such. `cold-app` is the normal cold-cache CI state and must
not be called "cold disk cache" without qualification.

### 4.2 Deterministic fixtures

Fixtures are generated offline by versioned Go test helpers or a fixture generator, with
fixed seed/version recorded; large fixtures are not committed as binaries (except small
golden fixtures). A fixture-drift test checks declared sizes/counts/checksums.

| Fixture ID | Shape / scale | Primary use |
| --- | --- | --- |
| `db-core` | 1 repo, 300 entries, core-like gzip tar, tens of KiB compressed | Fast parser unit benchmarks |
| `db-official-2026-12` | 2 repos, 15,624 entries, ~9.28 MB compressed / 38.15 MB uncompressed, split bases, provides/conflicts/replaces, realistic dependency arrays, unknown-field diagnostics; schema modeled on current live `.db` | Primary metadata parse/index budget |
| `db-stress-4x` | 62,496 entries (~4× official), same schema; generated, not checked in | Nightly trend / superlinearity check |
| `files-1m` | Synthetic `.files` archive with 1,000,000 paths | Opt-in `.files` streaming/index budget; never default search path |
| `aur-rpc-100`, `aur-rpc-500` | RPC v5 search/multiinfo JSON fixtures with 100 and 500 package records | AUR RPC decode/validation |
| `aur-meta-v1`, `aur-meta-ext` | Gzip JSON archives generated to match observed compressed sizes (~11.26 MB and ~15.54 MB) with recorded decompressed size/count | AUR metadata archive decode/index |
| `solve-small` | `db-official-2026-12` catalog + 1 target, closure ≤10, ≤30 edges | Solver baseline |
| `solve-typical` | `db-official-2026-12` + 50 targets, closure ≤500, ~30k graph edges, versioned providers, cycles, architecture filtering | Typical interactive planning |
| `solve-large` | `db-official-2026-12` + 500 targets, closure ≤2,000, ~100k edges, provider-heavy and cyclic cases | Stress/degraded planning, anti-blowup |
| `artifact-1MiB`, `artifact-64MiB`, `artifact-256MiB` | Deterministic pseudorandom/pattern bytes generated into `t.TempDir()`/test temp dir; SHA-256 precomputed | Streaming hash/copy/cache/commit budgets |
| `artifact-1GiB` | Generated on demand (never committed) or deterministic stream reader | Constant-memory streaming check (nightly only) |
| `cache-10k` | 10,000 metadata entries and small blobs totaling ~1 GiB | Cache recovery/GC/usage-scan budget |
| `net-local`, `net-delay` | Loopback HTTP handlers for RPC, metadata archives, conditional `ETag`/`304`, and scripted slow/aborted responses | Refresh and offline/high-latency behavior |

Use synthetic package names/strings that are safe and deterministic; do not copy the
host's package database or live AUR data into fixtures. For parser/solver tests, generate
malformed/hostile fixtures as well, but only valid large fixtures are used for throughput
budgets (errors must fail closed, not produce partial results).

## 5. Measurement protocol and noise controls

### 5.1 Quantile definition and sample-count rules

For `n` measured samples sorted ascending `x[1]..x[n]`, compute the **nearest-rank**
quantile `x[ceil(p·n)]`. Report raw sample count `n`, warmup count, minimum, median
(p50), p95, p99 (when allowed), and maximum. Use the same estimator in local scripts and
CI; do not mix hyperfine summary statistics with custom quantile definitions silently.

| Sample size | Allowed reporting/gating |
| --- | --- |
| `n ≥ 200` | p50, p95, p99, max; p99 may gate on dedicated runner |
| `20 ≤ n < 200` | p50, p95, max; mark p95 as coarse; do **not** gate on p99 |
| `n < 20` | median/p50 and max only; p95/p99 not meaningful as gates |

For `benchstat` comparisons, use at least `-count=10` (preferably `-count=20`), report the
median and confidence interval, and treat `p=0.05` as a pre-declared threshold rather than
a search for significance. `benchstat` treats units such as binary size as noisy by
default; for deterministic units it documents `assume=exact` metadata, or simply compare
the exact file sizes directly.[9]

### 5.2 Warmups and repetitions

| Scenario class | Warmup | Measured runs (`n`) | Quantiles gated |
| --- | --- | ---: | --- |
| Fast CLI startup (`--help`, `--version`) | 10 discarded | 200 | p50/p95/p99/max |
| Normal read-only CLI query/preview with one fake child | 5 discarded | 100 | p50/p95/max |
| Offline missing-data / stale-refusal fail-fast | 10 discarded | 200 | p50/p95/p99/max |
| In-process parser/solver/allocator benchmarks | benchmark calibration (`b.N`) + setup excluded via `b.ResetTimer`/`b.Loop` | `-count=20` runs of each benchmark | `benchstat` median/CI; `ns/op`, `B/op`, `allocs/op` |
| Heavy metadata parse / AUR archive decode (warm or `cold-app`) | 2–3 discarded; for `cold-app`, each measured run may use fresh prepared directory | 30 | p50/p95/max (plus `benchstat` for paired comparisons) |
| Archive/cache I/O 256 MiB | 1 discarded | 10 | median/p95/max |
| High-latency deadline/timeout behavior | 1 discarded | 10 | max and deadline-compliance ratio |
| `cold-fs` optional dedicated check | 1 discarded | 10 | median/p95/max (advisory/release evidence) |

For `cold-app` scenarios, the prepare step must reset only test-owned directories before
each measured run and may also restore fixture files so writeback state is representative.
Warmup results are never included in exported measurements. If a long-running scenario
makes `n=30` too expensive for PR, run it in the scheduled/full suite; do not shrink the
sample and then claim a p99 gate. For in-process rows that require p95/max rather than
aggregate `ns/op` (for example R1/R2 or A3/A4), use a dedicated Go measurement harness or
the built CLI that records one duration per operation; `go test -bench` reports an
aggregate `ns/op` and cannot supply a per-run quantile by itself.

### 5.3 Noise and environment controls

- **Run on an idle machine.** Exclude shared CI hosts, CPU quotas, thermal throttling, and
  concurrent builds for absolute gates. `benchstat` explicitly recommends an otherwise
  idle machine, not on battery, not affected by thermal throttling, and interleaved A/B
  runs.[9] Do not run concurrent benchmark sessions; use unique test-owned temp/XDG
  directories per session so prepare/cleanup steps cannot collide.
- **Pin and record CPU settings on runner D.** Use CPU affinity (`taskset`) and, where
  administrator-owned runner configuration allows, a fixed frequency governor; record the
  effective setting. Do not change host settings from tests. Run gated microbenchmarks
  with a recorded fixed `GOMAXPROCS` (proposal: `GOMAXPROCS=4`, plus an informational
  default-`GOMAXPROCS` sample) so results are comparable on a 12-thread host. `go test -cpu`
  can also run `1,4` for scaling; remember `-count` multiplies runs per `-cpu` value.[2]
- **Use a local filesystem** for fixtures/caches; exclude networked filesystems, full
  disks, and active filesystem scrubbing/backup. Keep `TMPDIR` and XDG directories on the
  same class of storage as the target deployment.
- **Interleave paired builds.** For `benchstat`, alternate before/after sessions rather
  than running all A then all B. For hyperfine, alternate command order across paired
  sessions (ABBA) and retain each session's metadata; hyperfine itself runs commands in
  input order.[9][10]
- **Control for noise.** Run a fixed control command (e.g., `/bin/true`) in the same
  session. If the control's p95 exceeds twice its trailing baseline on that runner, or the
  machine has visible load/steal/throttling, mark the session inconclusive and re-run the
  whole session; never report only the passing samples.
- **Do not trim outliers.** Hyperfine reports outlier detection; treat it as a signal to
  investigate background load, page cache, or power management. For SLA budgets, report all
  measured runs (including tail). If a pre-declared invalidation rule is used, it must be
  recorded before execution and applied to the whole session.
- **No profiling during timing.** CPU/heap profiles, block/mutex profiles, execution
  traces, `GODEBUG=gctrace=1`, and `GODEBUG=inittrace=1` add overhead and/or output; use
  them in separate diagnostic sessions. Go's diagnostics docs warn that tools can interfere
  with each other; collect one profile at a time.[3]
- **Default runtime knobs.** Measure with default `GOGC=100` unless the scenario says
  otherwise; record any `GOMEMLIMIT`/`GOMAXPROCS` override. `GOMEMLIMIT` is a soft limit and
  excludes cgo/syscall memory, so a bounded-memory pass still needs RSS measurement.[6]
- **Do not use `-race`, coverage, or `GODEBUG=cpu.*=off`** for performance gates; those
  are correctness/diagnostic modes. Use `CGO_ENABLED` consistently with the shipped variant.
- **Profiling/trace isolation:** For one-shot CLI troubleshooting, use file-based
  `runtime/pprof` behind an explicit diagnostic flag/harness or `go test -cpuprofile`/
  `-memprofile`; do not add an HTTP port to the normal CLI. If a stripped release binary is
  profiled, verify symbolization against an unstripped build first; `-s`/`-w` remove
  symbol table and DWARF data.[5][8]

### 5.4 External black-box measurement with hyperfine

Hyperfine 2.0.0 is the proposed external timing/RSS tool (v2.0.0 released 2026-10-07).
Its direct-exec default avoids shell startup noise for sub-5 ms commands; use
`--shell=none` explicitly in scripts. `--setup`, `--prepare`, `--conclude`, and `--cleanup`
commands always run through a shell even with `--shell=none`; variables in the benchmarked
argv itself are not shell-expanded. Gated runs must use explicit `--runs N` rather than
automatic run counts. Its JSON export (`schema_version: 2`) contains per-run measurements
and summaries for all selected metrics, and always exports time in seconds and memory in
bytes regardless of display units; hyperfine's summary exposes mean/stddev/median/min/max,
so convert units and compute p95/p99 from the per-run samples with the nearest-rank rule
above. `--ignore-failure=MODE` accepts a comma-separated exit-code list only with the
attached `=` form.[10][11][12]

Illustrative commands (not run; replace `pscku` paths/flags with actual implementation
contracts and use only test-owned temp directories):

```sh
# Warm startup latency + peak RSS (fast CLI; n=200)
hyperfine --style basic --shell=none --warmup 10 --runs 200 \
  --metrics time_wall_clock:ms,memory_peak_resident:MiB,time_user:ms,time_system:ms \
  --export-json startup.json \
  --command-name pscku-version '/tmp/build/pscku --version'

# Cold application cache: reset only test-owned XDG dirs before each run.
# Each run recreates the cache/state dir; OS page cache remains warm (cold-app).
hyperfine --style basic --shell=none --warmup 2 --runs 30 \
  --env 'XDG_CACHE_HOME=/tmp/pscku-bench/cache XDG_STATE_HOME=/tmp/pscku-bench/state HOME=/tmp/pscku-bench/home' \
  --prepare 'rm -rf /tmp/pscku-bench && mkdir -p /tmp/pscku-bench/cache /tmp/pscku-bench/state /tmp/pscku-bench/home' \
  --metrics time_wall_clock:ms,memory_peak_resident:MiB \
  --export-json cold-refresh.json \
  --command-name pscku-offline-read '/tmp/build/pscku --offline list'

# Expected non-zero offline failure: only ignore the predeclared exit code; exit codes
# are part of the contract and must be observed, not swallowed silently.
hyperfine --style basic --shell=none --warmup 10 --runs 200 \
  --ignore-failure=1 --export-json offline-fail.json \
  --command-name offline-missing '/tmp/build/pscku --offline info missing-package'
```

For a genuinely `cold-fs` measurement, the prepare command must drop OS caches, which
requires root and is restricted to dedicated runner D:

```sh
# Dedicated runner only; never part of PR CI or developer tests.
hyperfine --style basic --shell=none --warmup 1 --runs 10 \
  --prepare 'sync; echo 3 > /proc/sys/vm/drop_caches' \
  --export-json cold-fs-startup.json '/tmp/build/pscku --version'
```

Record the exact hyperfine version in exported metadata (`metadata.hyperfine_version`) and
preserve the JSON; do not reduce a gated run to summary numbers. When using
`--ignore-failure=1`, assert the expected exit code and any no-network/no-child invariants
through the test harness (for example injected transport or JSON
`measurements[].exit_code`), not only through hyperfine's success.

Hyperfine caveats to carry into reports: `memory_peak_resident` is the largest per-process
peak among the command and waited children, not the simultaneous total of a process tree;
very small commands can report hyperfine's inherited RSS floor (a few MiB); hardware
counters (CPU cycles, instructions, cache/branch events) require permissions and are not
available with a shell. Do not gate on hardware counters or assume the peak-RSS
measurement captures a stray background/daemon child (the CLI should spawn none for
startup anyway).[10][11]

## 6. Performance budgets

All budgets below are **Targets** on reference/dedicated runner class R/D unless marked
otherwise. Units are wall-clock ms unless noted; memory is peak resident set size (RSS)
unless marked Go heap/runtime metric. "Additional heap" means live/transient Go allocation
attributable to the operation beyond a loaded catalog, measured in-process. A budget is a
gate only in the stage defined in Section 7.

### 6.1 CLI startup latency and orchestration overhead

**Conditions:** release binary, class D/R, `GOMAXPROCS=4` recorded and fixed for gate
sessions, stdout/stderr redirected (hyperfine default `/dev/null`), locale/timezone pinned,
environment sanitized, `PATH` with test-owned fake helpers as appropriate. `--help` and
`--version` must spawn **0 children**, open **0 sockets**, perform **0 network calls**, and
write **0 state/cache/config files**.

| ID | Scenario | State | Budget |
| --- | --- | --- | --- |
| **S1** | `pscku --help` / `pscku --version` (and equivalent subcommand help) | warm or `cold-app`, warm OS page cache | p50 ≤ 8 ms; p95 ≤ 25 ms; p99 ≤ 50 ms; max ≤ 100 ms. 0 children/sockets/writes |
| **S1c** | Same startup command on `cold-fs` | `cold-fs` dedicated runner | p95 ≤ 150 ms; max ≤ 300 ms (optional release evidence; not PR gate) |
| **S2** | Read-only command orchestration overhead beyond one required `pacman` child (e.g., list/search/info with fake child timing recorded) | warm | pscku self-overhead p50 ≤ 3 ms, p95 ≤ 10 ms, p99 ≤ 25 ms beyond child wall time; total end-to-end `list` p95 ≤ 100 ms with typical local DB (child-dominated) |
| **S3** | Local `--offline` read-only operation from valid cache, no network, no child | warm | p50 ≤ 25 ms; p95 ≤ 100 ms; p99 ≤ 200 ms; max ≤ 500 ms (see O2) |

**Rationale:** Go process startup on the observed class-R host is in the single-digit to
low-tens-of-ms range (`go version` was roughly 8 ms p50 / 17 ms p95 in a rough harness,
while `/bin/true` was ~1.5 ms p50), and the host `pacman`/`pacman-conf` spawn costs ~33 ms
p95. A one-shot Go CLI that does no eager config/DB/network work should stay below the
25 ms p95 ceiling already proposed in `minimal-runtime.md` with margin, and must never
eagerly spawn `pacman` for help/version.[`minimal-runtime.md`](minimal-runtime.md)

### 6.2 Memory and heap budgets

**Measurement:** Combine (a) black-box peak RSS from hyperfine or a `wait4`-based harness
with the caveats above, (b) in-process Go runtime metrics at defined checkpoints (after
startup/init, after parse/index, after solve, before exit), forcing a `runtime.GC()` at
checkpoints that report live heap, using `/memory/classes/heap/objects:bytes` (heap objects,
live plus not-yet-reclaimed), `/gc/heap/live:bytes` (live heap marked by the previous GC),
`/gc/heap/goal:bytes`, `/gc/heap/allocs:bytes`, `/gc/heap/allocs:objects`,
`/gc/cycles/total:gc-cycles`, `/sched/pauses/total/gc:seconds` (histogram), and
`/memory/classes/total:bytes` (Go read-write mappings), and (c) `runtime/pprof` heap/allocs
profiles for attribution, not primary gating.[3][4][5] In the table below, "live Go heap"
means `/gc/heap/live:bytes` or post-GC heap objects after a forced GC checkpoint; do not
compare pre-GC samples against live-heap limits. Take forced-GC memory checkpoints in a
separate diagnostic pass, never inside a timed latency run, because forced GC perturbs
timing. Remember Go memory-class metrics exclude cgo and syscall mappings; RSS is the
footprint guard.

| ID | Scenario | Memory budget |
| --- | --- | --- |
| **M1** | `--help` / `--version`, 0 children | Peak RSS p95 ≤ 16 MiB, max ≤ 24 MiB; live Go heap after init ≤ 4 MiB; Go runtime total read-write mappings p95 ≤ 12 MiB |
| **M2** | Read-only official query orchestration (no metadata parse, bounded child output) | Peak RSS p95 ≤ 32 MiB, p99 ≤ 48 MiB, max ≤ 64 MiB; live Go heap p95 ≤ 16 MiB |
| **M3** | Parse+validate+build indices for `db-official-2026-12` (15,624 entries, 38.15 MB uncompressed) | Peak RSS p95 ≤ 192 MiB, max ≤ 256 MiB; live heap after GC/index p95 ≤ 128 MiB (≤ ~8 KiB/package at this scale); no full raw archive retained in memory |
| **M4** | Stream `files-1m` (1,000,000 paths) | Peak RSS p95 ≤ 192 MiB, max ≤ 256 MiB, and growth from 100k to 1M paths ≤ 32 MiB (constant-memory streaming); live heap p95 ≤ 128 MiB |
| **M5** | AUR RPC / metadata archive decode | RPC search/info path peak RSS p95 ≤ 64 MiB, max ≤ 96 MiB; `aur-meta-v1` decode peak RSS p95 ≤ 256 MiB, max ≤ 320 MiB; `aur-meta-ext` decode p95 ≤ 384 MiB, max ≤ 512 MiB |
| **M6** | Solver transient allocation over a loaded catalog | Additional live/peak heap p95 ≤ 32 MiB, max ≤ 64 MiB for `solve-large`; total process RSS must remain within M3/M6 combined ceiling (p95 ≤ 256 MiB) |
| **M7** | Streaming artifact hash/copy/cache I/O (up to 1 GiB) | Peak RSS p95 ≤ 64 MiB, max ≤ 96 MiB regardless of artifact size; bounded chunk buffer (proposal ≤ 1 MiB); no whole-artifact buffering |
| **M8** | Cache recovery/GC scan of `cache-10k` (~1 GiB / 10k entries) | Peak RSS p95 ≤ 48 MiB, max ≤ 64 MiB |

**Rationale:** Current official metadata is modest (38 MB uncompressed, 15.6k packages) and
the parser design requires streaming/bounded allocation, so 128 MiB live heap / 192 MiB RSS
gives roughly 5× headroom over raw input while catching accidental full-archive retention
or quadratic structures. Startup/read-only limits match `minimal-runtime.md`'s 16/32 MiB
RSS targets. Streaming and `.files` paths must stay flat in memory because `.files` can
exceed hundreds of MB when decompressed; any path that materializes it violates the design
independently of the time budget; see [`repo-index.md`](repo-index.md) and [`minimal-runtime.md`](minimal-runtime.md).

### 6.3 Repository metadata refresh budgets

**Conditions:** resolved config and DB paths supplied/injected (except where noted),
fixture files on local filesystem, no live network, no signature-verification network/key
lookup. The parse/index budget covers SHA-256 of raw DB bytes, streaming decompression,
tar/desc parsing, validation, and index construction, but not writing the persisted
snapshot; persistence is budgeted separately.

| ID | Scenario | State / samples | Budget |
| --- | --- | --- | --- |
| **R1** | Fast path: unchanged `.db` files + matching config fingerprint; no parse/decompression | warm; in-process n=200, CLI n=100 | In-process p50 ≤ 1 ms, p95 ≤ 5 ms, p99 ≤ 10 ms, max ≤ 25 ms; end-to-end with one `pacman-conf` spawn p95 ≤ 50 ms; no full DB read |
| **R2** | Full parse+validate+index of `db-official-2026-12` (2 repos, 15,624 entries) | `cold-app`, warm OS page cache; n=30 | p50 ≤ 250 ms; p95 ≤ 500 ms; max ≤ 1.5 s; live heap ≤ 128 MiB (M3); p99 not gated at this sample size |
| **R2c** | Same as R2 on `cold-fs` | dedicated runner; n=10 | p95 ≤ 1 s; max ≤ 2 s (optional release evidence; not PR gate) |
| **R3** | Full refresh including atomic snapshot persist + file/dir `fsync` on local SSD | warm/cold-app; n=30 | p95 ≤ 1.2 s; max ≤ 3 s; crash-consistent; RSS within M3 |
| **R4** | Incremental refresh when `core.db` only changed (`db-core`) | warm; n=30 | p95 ≤ 150 ms; max ≤ 500 ms; unchanged repo snapshot reused by digest/stat |
| **R4b** | Incremental refresh when `extra.db` changed | warm; n=30 | p95 ≤ 750 ms; max ≤ 1.5 s; changed repo parsed, unchanged `core` reused |
| **R5** | Scaling: `db-stress-4x` parse+index | warm; n=20 | p95 ≤ 2.5 s (≤ 5× official p95 for 4× entries) and normalized time/entry ≤ 1.5× official fixture; max ≤ 5 s; catches near-quadratic regressions without requiring huge PR fixtures |
| **R6** | Opt-in `.files` index build for `files-1m` | warm/cold-app; n=10 | p95 ≤ 10 s (≥ 100k paths/s on runner D); RSS ≤ M4; never opened/read during ordinary search/plan/refresh scenarios (assert file-open audit) |
| **R7** | `.files` absent/failure path: reject or defer without loading it | warm; n=100 | p95 ≤ 5 ms local decision; no `.files` read attempt on default path; typed unavailable/stale result |

**Rationale:** Gzip decompression of 38 MB plus tar/percent-record parsing and indexing
15.6k records should take hundreds of ms on class R; 500 ms p95 is an initial
screen-visible target with slack for validation/signature plumbing. The incremental and
4× scaling rows exist because persisting/parsing must remain linear and avoid reopening
unchanged repositories. The `cold-fs` row is optional and privileged; `cold-app` is the
required CI cold-cache gate.

### 6.4 AUR metadata refresh budgets

**Conditions:** loopback fixture server (`net-local`) with no artificial delay unless
stated; injected HTTP transport in unit benchmarks; no live `aur.archlinux.org` request in
tests; response/body bounds from `cache-offline.md`/`aur-workflow.md` enforced. Network
RTT/bandwidth costs are excluded from the CPU/decode budget and reported separately.

| ID | Scenario | Budget |
| --- | --- | --- |
| **A1** | Decode+validate one RPC response, `aur-rpc-100` | In-process p95 ≤ 10 ms; max ≤ 50 ms; RSS within M5; loopback end-to-end excluding injected delay p95 ≤ 150 ms |
| **A2** | Decode+validate one RPC response, `aur-rpc-500` | In-process p95 ≤ 30 ms; max ≤ 100 ms; allocation scales no worse than linearly with result count |
| **A3** | Full decode/index of `aur-meta-v1` (11.26 MB compressed fixture) | p95 ≤ 2.0 s; max ≤ 5.0 s; RSS p95 ≤ 256 MiB; streaming/bounded decode, no per-record JSON re-marshal copies |
| **A4** | Full decode/index of `aur-meta-ext` (15.54 MB compressed fixture) | p95 ≤ 3.0 s; max ≤ 6.0 s; RSS p95 ≤ 384 MiB; bounded decompressed-size cap enforced before exceeding memory budget |
| **A5** | Conditional refresh `304`/unchanged archive | p95 ≤ 25 ms in-process; zero full-body decompress/decode; no rewrite of unchanged cache entries |
| **A6** | Singleflight/coalescing: 10 concurrent identical fresh refreshes | Exactly 1 upstream request; waiter completion p95 ≤ single fetch p95 + 25 ms; bounded goroutines/queue; no duplicate disk commits |
| **A7** | RPC/archive error/timeout (e.g., 500, reset, body cap) | No retry storm; typed error observed within configured deadline + 100 ms p95; no cached error-as-success; memory remains bounded |

**Rationale:** AUR RPC search/info is interactive and small; the metadata archives are the
bulk path (current observed compressed sizes 11.3/15.5 MB, 300 s cache lifetime). A
multi-second budget for full archive decode is intentionally separate from the interactive
RPC path so implementations can choose streaming decode or an opt-in bulk index instead of
loading an archive on every command. `304` and coalescing must be cheap and must not repeat
work. Live AUR latency/throughput is not gated; it is measured manually only as advisory.

### 6.5 Dependency solving budgets

**Conditions:** catalog already loaded in memory from `db-official-2026-12`; deterministic
synthetic graph with explicit versions, providers, conflicts, cycles, architecture
filtering, and split-package bases; no child processes; no network; solve result must be
deterministic across repeated runs. Measure in-process `ns/op`, `B/op`, `allocs/op` via Go
benchmarks and a black-box/harness distribution for process-level totals.

| ID | Fixture | Budget |
| --- | --- | --- |
| **D1** | `solve-small`: 1 target, closure ≤10, ≤30 edges | p95 ≤ 5 ms; max ≤ 50 ms; additional heap ≤ 8 MiB |
| **D2** | `solve-typical`: 50 targets, closure ≤500, ~30k edges | p95 ≤ 100 ms; max ≤ 1 s; additional peak heap p95 ≤ 32 MiB; p99 target ≤ 250 ms only in dedicated `n ≥ 200` sessions |
| **D3** | `solve-large`: 500 targets, closure ≤2,000, ~100k edges, provider-heavy/cycles | p95 ≤ 500 ms; max ≤ 2 s; additional peak heap p95 ≤ 32 MiB, max ≤ 64 MiB; bounded provider search must return a typed limit error rather than exceed max |
| **D4** | Scaling check: double edge/target count of a synthetic graph | time and allocations ≤ 2.5× (guard against superlinear/provider-explosion behavior); deterministic output |

**Rationale:** Dependency planning is interactive; typical install/upgrade planning should
stay well below a second and large closures below a few seconds on 15.6k-package metadata.
The transient memory ceiling prevents copying the entire catalog per target, and the
scaling check catches hidden exponential provider enumeration that a single small fixture
would miss.

### 6.6 Archive and cache I/O budgets

**Conditions:** unprivileged local temp/test directory on class D storage; generated
deterministic bytes; streaming SHA-256 and exact-size count; no network; no package
extraction/install; fsync/rename correctness rules from `cache-offline.md` remain
mandatory. Throughput numbers assume local SSD-class storage; if the runner's storage is
slower, record it and use CPU-only hash/stream plus relative comparisons.

| ID | Scenario | Budget |
| --- | --- | --- |
| **C1** | Stream+hash+copy `artifact-256MiB` to a temp file (no fsync/commit) | p95 ≤ 1.5 s (≥ ~170–200 MiB/s effective); max ≤ 5 s; RSS within M7; bounded chunks |
| **C2** | Durable commit of `artifact-64MiB`: temp write + fsync + rename + directory fsync | p95 ≤ 750 ms; max ≤ 3 s; RSS within M7; old blob/state unchanged on injected failure |
| **C2s** | Durable commit of `artifact-1MiB` | p95 ≤ 50 ms; max ≤ 200 ms; includes fsync/rename/dir-fsync |
| **C3** | Cache hit re-verify of `artifact-64MiB`: digest + exact size before use | p95 ≤ 400 ms (≈ size/200 MiB/s + 50 ms overhead); max ≤ 1 s; RSS within M7 |
| **C4** | Single warm cache metadata entry load (strict JSON + stat, small blob verify) | In-process p95 ≤ 5 ms; max ≤ 25 ms; no full directory scan |
| **C5** | Cache recovery/GC scan of `cache-10k` (~1 GiB, 10k entries) | p95 ≤ 500 ms; max ≤ 1 s; RSS within M8; only under exclusive maintenance lock, not every invocation |
| **C6** | Concurrent cache access/singleflight across processes | One commit per digest; waiter overhead ≤ 10 ms p95 over the winning fetch/verify; bounded memory; lock timeout returns typed error rather than bypassing locks |
| **C7** | Streaming verification of a 256 MiB synthetic package archive (no extraction) | p95 ≤ 2 s; max ≤ 5 s; RSS ≤ 64 MiB p95; abort-on-oversize/hash mismatch leaves no resolvable entry |

**Rationale:** Streaming/hash/commit are the cache hot path; a fixed memory ceiling
independent of artifact size is more important than a micro-optimized hash speed. The
commit budgets include durability barriers required by the cache design and are deliberately
separate from pure CPU/stream throughput so slower fsync hardware does not get hidden in a
throughput number.

### 6.7 High-latency and offline behavior budgets

| ID | Scenario | Budget |
| --- | --- | --- |
| **O1** | `--offline` missing metadata/artifact/commit | Zero DNS/socket attempts (hard invariant, verified by injected transport that fails the test on any attempt); p50 ≤ 10 ms, p95 ≤ 100 ms, p99 ≤ 250 ms, max ≤ 500 ms; no wait for network timeout |
| **O2** | `--offline` read-only operation from valid warm cache | p50 ≤ 25 ms, p95 ≤ 100 ms, p99 ≤ 200 ms, max ≤ 500 ms, excluding a required `pacman` child when wrapping local pacman queries; stale/offline labels present |
| **O3** | `--offline` mutating operation refusal | p95 ≤ 100 ms, max ≤ 500 ms; clear typed refusal; zero network attempts; no partial plan/install |
| **O4** | `net-delay` metadata refresh with 500 ms injected header delay and configured 5 s operation deadline | Client processing overhead beyond network p95 ≤ 100 ms; slow/short response completes within deadline + 100 ms p95; leaked/background goroutines do not outlive cancellation |
| **O5** | `net-delay` stalled body / no headers until deadline expires | Abort within deadline + 250 ms p95 and ≤ deadline + 500 ms max; total RSS within M5/M7 streaming budgets; partial temp files discarded/quarantined; no retry storm |
| **O6** | Cancellation during DNS/connect/header/body wait | Context cancellation observed and cleanup complete within 100 ms p95, ≤ 500 ms max; child/process cleanup per runtime contract |
| **O7** | Retry/backoff under 429 with `Retry-After` or transient 5xx | No tight loop; bounded attempts; total wall time bounded by configured deadline/`Retry-After` policy; deterministic fake-clock schedule in unit tests |

**Rationale:** Offline mode's primary contract is that it makes no network attempts at all,
so its latency should match local file/cache work and be independent of any simulated WAN
delay. High-latency behavior is judged on deadline compliance and bounded cleanup, not on
making a remote server fast. These tests use loopback delayed handlers/injected clocks and
need no root or network privileges.

### 6.8 Binary size budgets

**Conditions:** measure the final built executable for Linux/amd64 with `stat -c %s`
(bytes), record SHA-256 and `go version -m`/build flags; measure shipped stripped release
variant(s) separately from unstripped debug builds. Compare deterministic sizes directly;
if using `benchstat`, mark the size unit `assume=exact` or compare exact bytes in CI.[8][9]

| ID | Artifact | Budget |
| --- | --- | --- |
| **B1** | Shipped release binary, Linux/amd64, PIE/external-link variant, stripped with the actual release flags | Target ≤ 10 MiB (10,485,760 bytes); hard cap ≤ 12 MiB (12,582,912 bytes) |
| **B2** | Shipped static `CGO_ENABLED=0` variant, if released | Same target/hard cap as B1, separately measured |
| **B3** | Unstripped/development build | Advisory ≤ 16 MiB; not shipped; used for profiling/debugging. `-s` omits symbol table/debug info and `-w` omits DWARF, so do not use stripped debug limits to justify removing diagnostic variants |
| **B4** | PR size delta | Any growth > 5% or > 256 KiB versus trailing baseline requires explanation in review; exceeding the hard cap fails the deterministic gate |

**Rationale:** `pscku` is a single binary with no daemon/assets; the planned standard-library
implementation of parsers, HTTP/TLS, archive/hash handling, and CLI should fit comfortably
under 10–12 MiB stripped. Keeping the release artifact small limits package size, cold
page-in, and accidental dependency creep. These are initial targets: if the first measured
release baseline legitimately exceeds them due to required functionality, record the
baseline and adjust the budget through an explicit review rather than silently raising it.

## 7. Regression thresholds and failure policy

### 7.1 Absolute budget gates

On dedicated runner D (or a deterministic measurement such as binary size/fixture drift on
any runner):

- **Exceed p95/p99 budget:** fail the budget gate. For timing on a noisy host, run one
  pre-declared confirmatory session and require both sessions to be reported; do not
  discard a failing session or stop after a single passing result.
- **Exceed hard max/ceiling:** fail immediately; investigate tail latency, unbounded
  allocation, I/O stalls, or background work.
- **Exceed RSS/heap ceiling:** fail; investigate heap profile/`runtime/metrics` and any
  buffering path.
- **Exceed binary size hard cap:** fail deterministically in PR CI.
- **Any child/network/write invariant violated** (`--help`/`--version` spawning a helper,
  `--offline` making a socket call, a default refresh opening `.files`, a cache write on
  read-only paths): fail regardless of timing.
- **Fixture drift or non-deterministic output:** fail; fix generator/seed before judging
  performance.

### 7.2 Relative statistical thresholds (`benchstat` / paired runs)

On pinned runner D, compare pre-merged baseline and PR builds with interleaved
`-count=10..20` runs and pre-declared benchmarks:

| Path class | Warning threshold | Blocking threshold (with `p < 0.05`) |
| --- | --- | --- |
| Critical hot paths: `.db` parse/index, solver, cache streaming/commit, startup path allocations | ≥ 10% slower time/op or ≥ 10% more B/op/allocs/op | ≥ 15% slower time/op or ≥ 20% more B/op or allocs/op |
| Non-critical paths: search formatting, diagnostics, optional helpers | ≥ 20% regression | ≥ 30% regression |
| Benchmark group geomean | ≥ 5% slower | ≥ 10% slower |

These thresholds are initial policy. A statistically significant change is not
automatically large, and a large noisy change should not be gated without a stable runner;
use `benchstat`'s median/CI and `p` value, and do not rerun until significance appears
(α=0.05 means about 5% of comparisons may appear significant by chance, and multiple
benchmarks multiply that risk).[9] Any blocking regression requires an owner
acknowledgment or linked remediation plan before merge/release, especially when it crosses
an absolute budget.

### 7.3 Test and CI boundaries

| Stage | Environment | Runs | Blocking gates |
| --- | --- | --- | --- |
| **Local developer** | Any class C host, non-root, no live network, temp dirs/fakes | `go test`; targeted `go test -run=^$ -bench=... -benchmem -count=10`; optional hyperfine smoke | Correctness tests; deterministic resource/limit tests; advisory `benchstat`/hyperfine reports. No privileged or package-transaction tests |
| **PR CI (default)** | Ephemeral non-root runner, loopback-only fixtures, no host pacman config/DB, `GOPROXY`/offline policy as in `test-strategy.md` | Unit/contract/integration tests; deterministic fixture-drift and binary-size checks; optional pinned-runner benchmark smoke | Binary-size hard cap, fixture drift, resource-bound/security invariants, no-network/zero-child assertions; timing absolute budgets are advisory on shared hosted runners |
| **Pinned benchmark PR job** | Dedicated runner D, non-root, no network, no package transactions | `benchstat` interleaved `-count=10..20` on critical benchmarks; hyperfine startup/offline smoke | Relative threshold table in 7.2 and deterministic limits (if infrastructure permits stable scheduling) |
| **Scheduled/nightly trend** | Dedicated runner D, non-root, loopback fixtures, synthetic stress fixtures generated locally | Full absolute budget matrix (S1–S3, M1–M8, R1–R7, A1–A7, D1–D4, C1–C7, O1–O7), stress/nightly fixtures, `n` per Section 5 | All absolute p95/max/RSS gates on D; report p50/p95/p99/max and variance; failures block release or require reviewed waiver |
| **Release gate** | Dedicated runner D plus actual built package artifacts; no package transactions | Full matrix plus actual packaged binary size, build metadata, fixture drift, install-free smoke of the binary | Section 7.1/7.2 gates; confirmation that no privileged/live-network test is masquerading as a gate |
| **Optional `cold-fs` / live-network check** | Dedicated runner with administrator-provided privilege/drop-caches or manual network; never developer host/fork PR | `cold-fs` hyperfine runs; manual live mirror/AUR HEAD or download observations | Evidence only unless explicitly promoted by release policy; skipped checks are reported as skipped, never claimed as passed |

**Explicit exclusions:** no default/PR/nightly gate requires `root`, `sudo`, `pkexec`, a
real desktop session, a real `pacman` transaction, an installed package set, host
`/var/lib/pacman`, live mirrors/AUR, or writes outside test-owned temp/XDG directories.
Network simulation uses loopback/ injected transports; filesystem coldness beyond
`cold-app` is optional and privileged. This mirrors `test-strategy.md`'s sandboxing and
privileged-test separation.

## 8. Go benchmarking, profiling, and runtime-metrics workflow

### 8.1 In-process Go benchmarks (Go 1.23 baseline)

Use `b.N` loops with setup excluded by `b.ResetTimer()`; call `b.ReportAllocs()` or pass
`-benchmem`; use `b.SetBytes` for throughput and `b.ReportMetric` for domain metrics
(e.g., entries/s, MiB/s, allocs/op); use `b.Run` for fixture-size sub-benchmarks. While
`go.mod` stays at `go 1.23` and Go 1.23 toolchains must still build the tests, use this
`b.N` shape; `B.Loop` was added in Go 1.24 (and the current Go 1.27.5 toolchain supports
it if the minimum baseline is deliberately raised).[1][2]

Illustrative benchmark shape (not added to this repository):

```go
func BenchmarkParseOfficialDB(b *testing.B) {
    fixture := loadOfficialDBFixture(b) // setup before timing
    b.ReportAllocs()
    b.SetBytes(int64(fixture.CompressedBytes))
    b.ResetTimer()
    for i := 0; i < b.N; i++ {
        if _, err := parseAndIndex(fixture); err != nil {
            b.Fatal(err)
        }
    }
}
```

Recommended commands (illustrative; not run here; v0.2.0 has no benchmark suite or measured pscku baseline):

```sh
# Statistical A/B comparison (10-20 runs, interleaved, no race/coverage)
go test -run='^$' -bench='Benchmark(Parse|Solve|Cache)' -benchmem -count=20 ./... > new.txt
benchstat old.txt new.txt

# Profile a hot path separately from timing runs
go test -run='^$' -bench='BenchmarkParseOfficialDB' -benchtime=10s \
  -cpuprofile=cpu.pprof -memprofile=mem.pprof ./internal/...

go tool pprof -top cpu.pprof
go tool pprof -sample_index=inuse_space mem.pprof
go tool pprof -sample_index=alloc_space mem.pprof
```

Notes:

- `go test` may reuse cached successful test results when inputs appear unchanged;
  use `-count=1` for correctness runs and explicit `-count` for benchmark collections;
  precompile with `go test -c` when reducing build-scheduling noise.[2][9]
- `-memprofile` sampling uses `runtime.MemProfileRate` (default 512 KiB); use
  `-memprofilerate` only for diagnostic precision because it changes overhead.[2][5][6]
- Allocations made in C/cgo are not reported by `-benchmem`; when cgo/external memory is
  in scope, use process RSS plus `runtime/metrics` caveats.[2][4]
- Separate CPU, allocation, I/O, and scheduler costs; inspect profiles before optimizing;
  change one cause at a time and repeat measurements with variance reported (profiling
  skill guidance).
- For binary-level startup/exit/RSS, use hyperfine or a `wait4`/rusage harness; a Go
  benchmark of `main` packages would include the test binary runtime, not the shipped
  process lifecycle.

### 8.2 pprof, runtime metrics, and traces

- **CPU:** `go test -cpuprofile` or `runtime/pprof.StartCPUProfile`; `go tool pprof -top`
  / web/flame graph. Use an unstripped diagnostic build or validate symbols if profiling a
  `-s`/`-w` binary.[3][5][8]
- **Heap/allocs:** `runtime/pprof` profiles `heap` (live objects; default `inuse_space`),
  `allocs` (cumulative allocations; similar to `go test -memprofile`), plus `block`,
  `mutex`, `goroutine`, and `threadcreate`. Heap profiles report as of the most recent
  completed GC; force/sample checkpoints if measuring after a phase. Use
  `GOGC`/`GOMEMLIMIT` knowledge to interpret heap vs RSS.[4][5][6]
- **Runtime metrics:** sample supported keys at phase boundaries (use `metrics.All()` to
  discover the set and handle unknown kinds to tolerate Go version evolution):
  `/memory/classes/heap/objects:bytes` (heap objects), `/gc/heap/live:bytes` (live heap at
  the last GC), `/gc/heap/goal:bytes`, `/gc/heap/allocs:bytes`, `/gc/heap/allocs:objects`,
  `/gc/cycles/total:gc-cycles`, `/sched/pauses/total/gc:seconds` (histogram),
  `/sched/latencies:seconds`, `/sched/goroutines:goroutines`,
  `/sync/mutex/wait/total:seconds`, and `/memory/classes/total:bytes`. These memory-class
  metrics exclude cgo and syscall mappings, so pair them with RSS.[4][6]
- **Runtime diagnostics:** `GODEBUG=gctrace=1` summarizes GC cycles/pauses;
  `GODEBUG=inittrace=1` reports package init time and allocations (useful for startup
  regressions); `GODEBUG=schedtrace=X` reports scheduler state. These are diagnostic
  runs, not timed benchmark runs.[3][6]
- **Execution trace:** `go test -trace` / `go tool trace` for latency, scheduling, GC, and
  syscall timelines; it is for latency/parallelism diagnosis, not hot-spot attribution.
  Collect profiles/traces one at a time because they can interfere.[2][3]
- **No production HTTP pprof listener:** `net/http/pprof` registers `/debug/pprof/`
  handlers on an HTTP server; that conflicts with the planned no-daemon/no-listener CLI.
  Use offline profile files behind explicit diagnostic tooling/harness only; see [`minimal-runtime.md`](minimal-runtime.md)[7].
- **Hardware/kernel profiling:** `perf` can profile kernel/cgo/native code when available
  and permitted; it was not installed on the verification host and must remain optional,
  never a default CI prerequisite.[3]

## 9. Limitations and open decisions

1. **No benchmark implementation or measurements exist yet.** v0.2.0 provides the CLI/helper implementation and tests, but all numeric budgets remain initial policy targets, not measurements. They must be re-baselined against built binaries and fixtures; any baseline change should be reviewed and recorded with hardware/toolchain context.
2. **Reference hardware specificity.** Class R/D numbers depend on CPU frequency,
   virtualization, storage, filesystem, and kernel; the verification host was shared and
   unpinned. Absolute gates must run on a calibrated dedicated runner; other hosts should
   use relative comparisons and deterministic limits.
3. **Live metadata is time-varying.** Sizes/counts observed on 2026-12-20 are anchors for
   fixture generation, not permanent constants. Re-run the read-only `HEAD` observations
   and fixture drift checks when metadata structure or scale changes.
4. **AUR archive contents were not downloaded here.** Only compressed size/headers were
   observed; fixture decompressed sizes/counts must be generated and recorded. Full archive
   decode budgets should be validated against realistic AUR JSON shape, not just compressed
   byte size.
5. **Measurement-tool limits.** Hyperfine peak RSS is not simultaneous process-tree RSS
   and has an inherited floor; hardware counters require permissions/unavailable with
   shells; `benchstat` warns about multiple testing and noisy runners; Go runtime metrics
   omit cgo/syscall memory; stripped binaries remove DWARF/symbol data. Combine tools and
   report limitations with every result.
6. **Sampling limits.** p99 is only meaningful with large `n` (≥200) on a stable runner;
   heavy scenarios use p50/p95/max with `n=30` in this proposal and should run longer only
   in scheduled/dedicated suites.
7. **Privileged checks are optional.** `cold-fs` requires cache dropping as root and is
   excluded from PR/local tests; if a release team wants it, provide a separate
   administrator-controlled runner and label the evidence. No package transactions are
   required by any budget or fixture.
8. **Exact flags/hooks are open.** CLI subcommands, config keys, and optional metrics
   reporting hooks are implementation-owned; scenarios in this document are normative,
   while example command spellings are illustrative.

## 10. Sources

All URLs below were accessed on **2026-12-20** unless noted; each returned HTTP 200 (with
redirects followed) during verification. Go documentation pages rendered for Go 1.27.5;
implementation must still honor the repository's declared Go 1.23 baseline. Hyperfine
references are pinned to the v2.0.0 release used by the protocol.

1. Go standard library, `testing` package documentation (benchmarks, `b.N` vs `B.Loop`
   added in go1.24, `ReportAllocs`, `ResetTimer`, `SetBytes`, `ReportMetric`, `RunParallel`,
   profiles/benchmark format):
   <https://pkg.go.dev/testing>. Accessed 2026-12-20.
2. Go command documentation, `cmd/go` (test packages, testing flags: `-bench`,
   `-benchtime`, `-benchmem`, `-count`, `-cpu`, `-run`, profile flags, caching):
   <https://pkg.go.dev/cmd/go>. Accessed 2026-12-20.
3. Go documentation, "Diagnostics" (profiling, tracing, runtime stats, `GODEBUG=gctrace`/
   `inittrace`/`schedtrace`, profile interference, `perf`, production profiling caveats):
   <https://go.dev/doc/diagnostics>. Accessed 2026-12-20.
4. Go standard library, `runtime/metrics` documentation (stable metric keys, histograms,
   memory/GC/scheduler/lock metrics, sampling guidance):
   <https://pkg.go.dev/runtime/metrics>. Accessed 2026-12-20.
5. Go standard library, `runtime/pprof` documentation (CPU/heap/allocs/block/mutex/
   goroutine profiles, `go test` profiling, pprof tool, heap sampling semantics):
   <https://pkg.go.dev/runtime/pprof>. Accessed 2026-12-20.
6. Go standard library, `runtime` documentation (`GOGC`, `GOMEMLIMIT`, `GOMAXPROCS`,
   `GODEBUG` details including `gctrace`/`inittrace`, runtime metric relationships,
   setuid behavior):
   <https://pkg.go.dev/runtime>. Accessed 2026-12-20.
7. Go standard library, `net/http/pprof` documentation (HTTP `/debug/pprof/` handlers,
   parameters, usage):
   <https://pkg.go.dev/net/http/pprof>. Accessed 2026-12-20.
8. Go command documentation, `cmd/link` (`-s` omits symbol table/debug info and implies
   `-w`; `-w` omits DWARF):
   <https://pkg.go.dev/cmd/link>. Accessed 2026-12-20.
9. Go `benchstat` documentation (`golang.org/x/perf/cmd/benchstat`; median/confidence
   intervals, at least 10/ideally 20 runs, interleaving, multiple-testing warning,
   `assume=exact`):
   <https://pkg.go.dev/golang.org/x/perf/cmd/benchstat>. Accessed 2026-12-20.
10. Hyperfine README, v2.0.0 tag (direct execution/`--shell=none`, warmup, prepare, env,
    metrics and units, JSON schema v2 per-run measurements, RSS caveats, outlier
    detection): <https://github.com/sharkdp/hyperfine/blob/v2.0.0/README.md>.
    Accessed 2026-12-20.
11. Hyperfine manual page, `doc/hyperfine.1` at v2.0.0 (flags `--warmup`, `--runs`,
    `--min-runs`, `--max-runs`, `--prepare`, `--setup`, `--conclude`, `--cleanup`,
    `--metrics`, `--ignore-failure[=MODE]`, `--command-name`, exports):
    <https://github.com/sharkdp/hyperfine/blob/v2.0.0/doc/hyperfine.1>.
    Accessed 2026-12-20.
12. Hyperfine release `v2.0.0` (published 2026-10-07) and v2.0.0 changelog (JSON schema
    v2 with base-unit time/memory and per-run measurements, direct-exec default,
    metrics, breaking changes):
    <https://github.com/sharkdp/hyperfine/releases/tag/v2.0.0> and
    <https://github.com/sharkdp/hyperfine/blob/v2.0.0/CHANGELOG.md>.
    Accessed 2026-12-20.
13. Arch Linux official mirror live metadata (read-only HTTP `HEAD` observations on
    2026-12-20 ~11:13 UTC): `core.db` 131,407 bytes,
    `https://geo.mirror.pkgbuild.com/core/os/x86_64/core.db`;
    `extra.db` 9,145,882 bytes,
    <https://geo.mirror.pkgbuild.com/extra/os/x86_64/extra.db>;
    `core.files` 1,538,068 bytes,
    <https://geo.mirror.pkgbuild.com/core/os/x86_64/core.files>;
    `extra.files` 52,629,910 bytes,
    <https://geo.mirror.pkgbuild.com/extra/os/x86_64/extra.files>.
    `ETag` and `Last-Modified` headers observed; accessed 2026-12-20.
14. AUR live metadata archive `HEAD` observations (2026-12-20 ~11:13 UTC):
    `packages.gz` 602,847 bytes, <https://aur.archlinux.org/packages.gz>;
    `packages-meta-v1.json.gz` 11,260,488 bytes, Last-Modified 11:09:52 UTC,
    <https://aur.archlinux.org/packages-meta-v1.json.gz>;
    `packages-meta-ext-v1.json.gz` 15,541,993 bytes, Last-Modified 11:09:52 UTC,
    <https://aur.archlinux.org/packages-meta-ext-v1.json.gz>. `Cache-Control: max-age=300`,
    `ETag`, and `Last-Modified` observed; accessed 2026-12-20.
15. Arch Linux manual, `repo-add(8)` (repository database creation, archive formats,
    signatures, `.db`/`.files` conventions): <https://man.archlinux.org/man/repo-add.8.en>.
    Accessed 2026-12-20.
16. Arch Linux manual, `pacman.conf(5)` (`DBPath`, `CacheDir`, `Architecture`, repository
    order/usage, signature policy): <https://man.archlinux.org/man/pacman.conf.5.en>.
    Accessed 2026-12-20.
17. ArchWiki, "Pacman" (database structure and cache behavior):
    <https://wiki.archlinux.org/title/Pacman>. Accessed 2026-12-20.
18. AUR RPC OpenAPI specification: <https://aur.archlinux.org/rpc/openapi.json>.
    Accessed 2026-12-20.
19. Repository research documents, read 2026-12-20: `docs/research/minimal-runtime.md`
    (startup/RSS targets, subprocess baseline, one-shot/no-daemon architecture),
    `docs/research/repo-index.md` (metadata sizes/entry counts, parsing and `.files`
    guidance), `docs/research/cache-offline.md` (cache layout, fsync/rename, offline mode,
    streaming bounds), `docs/research/aur-workflow.md` (RPC/archives, rate limits, review
    gate), `docs/research/mirrors.md` (retry/backoff/timeouts), and
    `docs/research/test-strategy.md` (benchmark/CI separation, no-privileged-default
    policy).
20. Local repository baseline, `go.mod` (`module pscku`, `go 1.23`) and read-only host
    probes on 2026-12-20 (`go version`, `go env`, `uname`, `lscpu`, `free`, `command -v`,
    `go doc`, and `curl -I` metadata observations). No code, package transaction, or host
    change was performed.
