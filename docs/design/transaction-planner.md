# Transaction planner and resolver design

**Status:** Planning/design proposal, historically retained below. **v0.5.0 implementation notes:** v0.5 orphan planning uses additive `internal/plannerbridge` selection/request/context/install adapter fields, digest binding, and a resolve branch; new `omitempty` fields are appended at the end of existing structures, ordinary remove canonical JSON bytes/digests remain unchanged, and the orphan digest is domain-separated. Orphan algorithm/acquisition lives in `internal/orphan` and `internal/orphanacq`, not in a new `internal/planner` package; `--recursive`/`--no-save` remain deferred and rejected `usage.unknown_flag`, the fixed helper is unchanged (closed `install`/`remove`/`full-upgrade` actions; orphan mode passes the exact sorted target list to the unchanged `remove` action), and logging schema/events are unchanged. Historical v0.2/v0.3/v0.4 text and the document body below remain preserved. See [`orphans-architecture-v0.5.md`](orphans-architecture-v0.5.md) and the authoritative [`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md) appendix. **v0.2.0 partial implementation (historical):** Go packages under `internal/planner`, `internal/version`, `internal/officialsearch`, `internal/plannerbridge`, `internal/app`, `internal/opsjournal`, and `internal/repair` implement deterministic official-repository read-only planning/preview, plan digests/revalidation, version/constraint/provider handling, AUR review/build dependency diagnostics, a durable operation-journal/consent/repair subset, and typed CLI error mapping for the narrowed v0.2 surface. The full multi-source resolver, external artifact fetch/verify/install stages, AUR/local/external installation, full transaction-stage journal/recovery model, and broader fixture matrix below remain proposals/deferred; active v0.2 locks use `<state>/pscku/v1/locks/source-<id>.lock` and `<cache>/pscku/v1/.lock` as documented in [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).
**v0.3 cache/verify supersession note:** The earlier "narrow quarantine boundary"
that allowed ordinary verify/read to atomically quarantine a corrupt blob or
metadata is **removed** for v0.3. Ordinary cache reads, offline replay,
`cache status`, `cache verify`, and `cache prune --dry-run` never quarantine,
modify, or delete cache entries/blobs and never write cache/state; `cache
status`/`verify` never read state, while `cache prune` (real and `--dry-run`)
reads state references only via a bounded read-only snapshot/shared existing
state lock released before cache scanning and never modifies state. Content
corruption with valid layout is an online miss/refetch or offline
`offline.metadata_unavailable`; unsafe layout fails `environment.permission`.
Explicit `pscku repair --cache-maintenance` quarantines corrupt cache metadata/
blobs and `pscku cache prune` deletes only allowlisted recognized corrupt
entries/symlinks/temp/quarantine/orphans and LRU-evicts valid AUR entries to
cap (both under the exclusive cache maintenance lock; prune requires
interactive default-No confirmation, revalidates each leaf before unlink, and
reports actual removals). The one narrow exception retained is online AUR
cache commit: a pre-existing corrupt blob at the same digest path may be
quarantined under the strict per-blob lock before replacement with the newly
verified blob (no read/verify path quarantines). See
[`cache-offline-v0.3.md`](cache-offline-v0.3.md),
[`cache-cli-test-v0.3.md`](cache-cli-test-v0.3.md), and
[`cache-audit-resolutions.md`](cache-audit-resolutions.md).
**Scope:** The pure multi-source transaction planner and resolver for `pscku`: v1 scope, input/output model, source precedence, Arch constraint semantics, `provides`/`conflicts`/`replaces`, deterministic candidate selection, cycle detection and dependency ordering, execution stages, dry-run/preview, failure/idempotency/journal behavior, typed errors and CLI mapping, and acceptance-test scenarios.
**Date:** 2026-12-20

This design composes the repository's research contracts rather than replacing them. In particular:

- [`../research/transactions.md`](../research/transactions.md): pacman is responsible for the final package mutation; pscku cannot make pacman's commit atomic or reversible.
- [`../research/dependency-providers.md`](../research/dependency-providers.md): exact literal/provides matching and provider ordering.
- [`../research/repo-precedence.md`](../research/repo-precedence.md): source order beats version, deterministic tie keys, pinning/revalidation, sysupgrade replacement scan.
- [`../research/version-model.md`](../research/version-model.md): raw Arch versions, `vercmp` semantics, constraint matching.
- [`../research/external-sources.md`](../research/external-sources.md): external-source trust, signed manifests, `(name, arch)` uniqueness, fail-closed behavior, manifest metadata limits.
- [`../research/aur-workflow.md`](../research/aur-workflow.md): AUR is untrusted build input with review and commit/file-hash pinning; split packages and build units.
- [`../research/recovery-model.md`](../research/recovery-model.md): intent/event journal, crash windows, reconciliation, forward repair, unresolved-operation blocking.
- [`../research/privilege-boundary.md`](../research/privilege-boundary.md): unprivileged orchestration and a validating privileged helper with a closed action grammar.
- [`../research/pacman-backend.md`](../research/pacman-backend.md): official repositories are operated through the `pacman` CLI and resolved configuration via `pacman-conf`.
- [`../research/pacman-locking.md`](../research/pacman-locking.md): lock inventory, ordering, pins/leases, and never touching `db.lck`.
- [`../research/cache-offline.md`](../research/cache-offline.md): offline refusal for mutations, staleness labels, provenance records.
- [`../research/hooks-policy.md`](../research/hooks-policy.md): host hook preservation and future artifact-install review gates.
- [`../research/build-sandbox.md`](../research/build-sandbox.md): fixed `bwrap` sandbox, network-off default, fail-closed preflight.
- [`../research/cli-ux.md`](../research/cli-ux.md): dry-run, JSON envelope, prompts/consent, error/exit conventions.
- [`cli-contract.md`](cli-contract.md) and [`security-model.md`](security-model.md): canonical v1 envelope, error families/exit codes, roots, paths, privilege and AUR/AUR-build security requirements.

At the 2026-12-20 research baseline no code, package transaction, network fetch, elevation, or test was executed while producing this document. Behavior below beyond the v0.2 partial implementation noted in the status header is proposed and must be implemented and tested; command examples and fixture expectations are specifications, not claims of verification.

## 1. Goals, non-goals, and invariants

### 1.1 Goals

1. Resolve an install/upgrade/remove/full-upgrade request against a pinned, caller-acquired snapshot of official repositories, enabled external sources, installed state, and (for AUR review/build planning) AUR build metadata.
2. Produce a deterministic, explainable `TransactionPlan` containing selected packages, provenance, actions, diagnostics, group order, and stage requirements.
3. Handle virtual provides, provider ambiguity, conflicts, replaces, missing dependencies, dependency cycles, already-installed packages, ignore/hold policy, and source shadowing with typed outcomes.
4. Keep planning, preview, and resolution pure and in-memory so that `resolve` and dry-run perform no network, fetch, build, elevation, or cache/state/journal write.
5. Execute a resolved official-repository plan through explicit stages — `resolve -> fetch -> verify -> build -> elevate/install -> record state` — with durable intent before any host mutation and honest partial-failure handling. In v1 the executable helper handles only official `install`, `remove`, and `full-upgrade` actions.
6. Keep pscku-owned bookkeeping/artifact operations atomic and idempotent where possible, while never claiming rollback or atomicity for pacman's package commit.
7. Model AUR review/build explicitly as a separate lifecycle with an approval record binding `pkgbase`, commit SHA, and reviewed file paths/modes/SHA-256 hashes; AUR installation is deferred in v1 and fails closed.

### 1.2 Non-goals

- Reimplementing pacman extraction, local database writes, hooks, scriptlets, signature policy, or `db.lck` handling.
- A general SAT/backtracking solver. The resolver is greedy and deterministic, matching pacman's dependency-selection shape; an optional advisory search is out of scope for the transaction path.
- Installing more than one version of the same package name in one transaction.
- Automatic retry, automatic downgrade, automatic rollback, automatic stale-lock deletion, or reinstall.
- Installing local package files (`-U`), AUR-built artifacts, or external-source artifacts in v1; these are deferred until a root-side verified-staging and hook-policy capability exists.
- Automatic AUR substitution/fallback for `install`; AUR has explicit review/build/install commands.
- Recursive removal or `--no-save` removal in v1.
- Installing via alternate `--root` targets; alternate roots are read-only preview/inspection only.
- Unattended/non-TTY package mutations in v1.
- Arbitrary `pacman`/`makepkg` flag pass-through (`--nodeps`, `--overwrite`, `--dbonly`, `--noscriptlet`, `--noconfirm`, sandbox disabling, signature weakening).
- Caller-controlled policy overrides or trust/security weakening (provider parity switch, cycle policy switch, allow-conflict-removal switch, allow-ignored-explicit switch, downgrade switch, disabling validation).

### 1.3 Invariants

| ID | Invariant |
|---|---|
| I1 | **Planning is read-only and in-memory.** `resolve` and dry-run never write cache/state/journal, fetch artifacts, build, elevate, or lock/mutate pacman paths. Snapshot acquisition is caller-owned before `resolve`. |
| I2 | **Source order is primary; version is eligibility/diagnostic.** Never choose a candidate by highest version across sources or providers. |
| I3 | **Literal before providers globally.** A satisfying literal package in any eligible source beats every provider candidate. |
| I4 | **Raw versions are identity.** Versions are preserved as raw ASCII strings; never normalize, parse to numbers, or use comparator equality as a map/sort key. |
| I5 | **No silent substitution or removal.** No silent official→external→AUR fallback, source flip, provider default, conflict removal, ignored-package acceptance, or upgrade origin change without the explicit policy/consent/diagnostic defined here. |
| I6 | **Deterministic output.** Identical input snapshot + request + policy + resolved choices produces byte-identical canonical plan content and the same `plan_digest`. All iteration/sorting is explicit. |
| I7 | **Write-ahead before mutation.** No package-mutating helper/pacman spawn occurs before intent and submission records are durable. |
| I8 | **Host authority.** Final classification comes from read-only host reconciliation, not exit status, stdout text, or the plan alone. |
| I9 | **Fail closed.** Invalid/stale/offline-missing sources, malformed or incomplete metadata, corrupt journal records, unresolved prior operations, unsupported filesystems, and unavailable sandbox/staging policy block mutation. |
| I10 | **No automatic package rollback.** Only pscku-owned temp/staging/state work is cleaned up/compensated; package-system repair is a new, confirmed forward plan. |
| I11 | **Plan/context digest is mandatory.** Execution validates the reviewed plan digest and context digest against current state; drift/mismatch yields `planner.plan.stale` and no elevation. |
| I12 | **V1 executable scope is closed.** The privileged helper executes only official install/remove/full-upgrade. AUR/external/local artifact installation and alternate-root mutation are refused before fetch/build/elevation. |

## 2. Pipeline, v1 scope, and vocabulary

```text
[caller-owned snapshot acquisition]
  online read-only metadata requests into an in-memory snapshot,
  or cached verified metadata in offline mode (labeled offline/stale);
  no cache/state/journal writes by the planner
               │
               ▼
TransactionRequest + CatalogSnapshot + InstalledState + ResolvedConfig
+ FixedPlannerPolicyV1 + AurApprovals + Consents + ResolvedChoices
        │
        ▼
[resolve]  pure/in-memory: validate -> source selection -> dependency closure
           -> relations -> graph/order -> plan digest/context digest
        │
        ├── dry-run ──────────────► preview output; stop; no writes/fetch/build/elevation
        │
        ▼ (confirmed, TTY, revalidated, v1-executable)
[v1 pre-execution gate]  official-only helper action; reject AUR/external/local
                         artifacts with policy.verified_staging_unavailable;
                         reject alternate root / unattended non-TTY mutation;
                         reject unresolved prior operations; revalidate digests
        │
        ▼
[fetch]    pscku-managed artifacts only (deferred for local/AUR/external install in v1);
           official sync packages stay pacman-owned
        │
        ▼
[verify]   size/digest/signature/manifest; fail closed; quarantine only on
           explicit maintenance/online replacement (no ordinary read/verify quarantine)
        │
        ▼
[review/approval]  AUR only: interactive TTY review -> durable
                   pscku.aur.approval.v1 (pkgbase, commit, ordered files[{path,mode,sha256}],
                   created_at);
                   non-interactive cannot create approval
        │
        ▼
[build]    explicit `aur build` only (valid approval + fixed bwrap sandbox);
           outputs validated; never installs
        │
        ▼
[elevate/install]  durable intent + pin -> validating helper -> pacman child
                   -> observe child -> VERIFYING
        │
        ▼
[record state]  read-only reconciliation -> classify -> durable events/checkpoint/provenance
```

**V1 scope summary:**

| Area | V1 planning/resolution | V1 executable mutation |
|---|---|---|
| Official repository `install` | Yes, official repos in `pacman-conf` order | Yes, helper action `install` (`pacman -S --needed -- <targets>`) |
| Official repository `remove` | Yes, exact installed names | Yes, helper action `remove` (`pacman -R -- <names>`), `.pacsave` preserved |
| Official `upgrade` (`FULL_UPGRADE`) | Yes, advisory plan from existing sync DBs for dry-run; `-Syu` semantics for execution | Yes, helper action `full-upgrade` (`pacman -Syu`), advisory/refresh-drift reconciled |
| `UPGRADE` operation (targeted) | Yes: explicit named-package upgrade without sync refresh or replaces/sysupgrade scan | Executable only via the closed `install` helper action with explicit validated target names, if the CLI exposes it; CLI `upgrade` maps to `FULL_UPGRADE` |
| External source candidates | Read-only `search`/`info` catalog resolution only; metadata gaps fail closed | No; non-official `--source external|aur` on `install`/`remove`/`upgrade` fails `policy.source_unsupported` (exit `5`); no `install --source external` path |
| AUR | Read-only `aur search`/`aur info` and explicit `aur review`/`aur build` metadata; `aur install` refused | Build allowed only via `pscku aur build` with approval + sandbox; installation fails closed `policy.verified_staging_unavailable`; `--source aur` install modes rejected `policy.source_unsupported` (exit `5`) |
| Local package files | Input validation/preview model only | No; deferred/fail closed `policy.verified_staging_unavailable` |
| Alternate `--root` | Read-only inspection/preview | No; `policy.root_override_denied`, never forwarded to helper |
| Recursive remove / `--no-save` | Deferred/not supported in v1 | No helper route; CLI flags fail `usage.unknown_flag` (exit `2`); internal API fails `planner.action.*` (`policy.refused`, exit `5`, details-only) |
| Reinstall / downgrade | Deferred/not supported in v1 | No helper route; fail closed |
| Unattended/non-TTY mutation | Planning/dry-run allowed (no prompts) | No; fail closed `policy.unattended_unsupported` (exit `5`) |
| Repair/cache maintenance | Planner models unresolved-operation gate and repair acknowledgment records; no package resolution | `pscku repair` only pscku-owned state/cache actions (`--checkpoint`, `--quarantine`, `--cache-maintenance`, `--release-pins`, `--acknowledge-operation`), TTY confirmation, never pacman |

**Stage 5 deferral rule:** for any plan containing AUR, external, or local artifact installation, stage `elevate/install` is marked `BLOCKED_DEFERRED` with reason `policy.verified_staging_unavailable`; a real execution attempt fails closed with that code (CLI exit `5`) before consent/elevation, fetch, or build. Planning/preview/resolution remains available (subject to metadata and offline rules), and preview must never claim the helper can install user-cache/local paths.

Terms used below:

| Term | Meaning |
|---|---|
| **Source** | An ordered catalog origin: one official repository, one enabled external source, or the AUR build source. |
| **Source class** | `official`, `external`, or `aur`. |
| **Selector** | `auto`, `official`, `external`, or `aur`; for v1 install, `aur` is not a valid install source. |
| **PackageKey** | `(PackageName, Architecture)`. External manifests may contain the same name for exact arch and `any`; duplicate `(name, arch)` is an integrity error. Official repositories keep duplicate literal package name as an integrity error. |
| **Candidate** | One package record from one source snapshot with validated metadata and provision/dependency/conflict/replaces lists when available. |
| **Satisfier** | A package satisfying a dependency literally (`pkg.name == dep.name` and version matches) or via a matching `provides` entry. |
| **Action** | Planned package operation: `INSTALL`, `UPGRADE`, `REMOVE`, `REPLACE_ADD`, `REPLACE_REMOVE`, or `BUILD`. `REINSTALL`/`DOWNGRADE` are absent from v1. |
| **Node** | One selected package identity in a plan with provenance, action, and relations. |
| **Build unit** | One `(pkgbase, commit_sha)` build producing one or more split package outputs; built once, with same-base dependencies internal. |
| **UPGRADE** | Targeted upgrade operation for explicit installed package name(s), without sync-database refresh and without sysupgrade/replaces scan. It compares selected newer candidates against installed state; execution maps to the closed helper `install` action. |
| **FULL_UPGRADE** | System upgrade operation (`pacman -Syu` semantics) with sync refresh, per-installed-package sysupgrade/replacement scan, and advisory pre-refresh planning. CLI `upgrade` maps to this operation. It has no operands. |
| **Stage** | One execution phase in the pipeline. |
| **Operation** | One user invocation/attempt with a generated `operation_id`; its journal is separate from plan computation. |
| **Choice / ResolvedChoice** | A deterministic typed provider question (`PROVIDER` only in v1) and the explicit answer that permits deterministic re-resolution. |
| **Approval** | A durable reviewed-input record; for AUR, schema `pscku.aur.approval.v1` with fields `pkgbase`, `commit`, ordered `files[{path,mode,sha256}]`, `created_at`. |

## 3. Input data model

The following is a language-neutral contract. Field names are proposed; canonical serialization and Go type layout are implementation decisions.

### 3.1 `TransactionRequest`

```text
TransactionRequest:
  schema: "pscku.transaction.request.v1"
  operation: INSTALL | UPGRADE | REMOVE | FULL_UPGRADE
  targets: [TargetSpec]                 # ordered; empty only for FULL_UPGRADE
  dry_run: bool                         # preview only; see Section 11
  offline: bool
  non_interactive: bool
  consent: { confirmed: bool, plan_digest?: string, consent_ref?: string }   # command-level consent only; plan_digest excluded from its own plan_digest to avoid circularity
```

There are no caller policy overrides in v1. The following are deliberately absent or fixed: `policy_overrides`, `provider_policy`, `cycle_policy`, `allow_conflict_removal`, `allow_ignored_explicit`, `allow_outer_source_override`, `allow_downgrade`, `recursive_remove`, `no_save`, and `validate_before_execute=false`. Any request attempting to set them is rejected by strict schema validation/usage policy.

`TargetSpec`:

```text
TargetSpec:
  raw: string                           # original user input, bounded and preserved for diagnostics
  name: PackageName                     # validated per PKGBUILD character set
  constraint?: VersionConstraint        # parsed from raw when present
  selector: SourceSelector              # parsed from raw prefix or request-level selector
  explicit: bool                        # true for user-requested target; false for transitive dependency
```

`SourceSelector` variants:

- `AUTO` — use the configured read-only/search source order (`sources.order`) for discovery/preview; for v1 executable install/full-upgrade, official repositories are considered in `pacman-conf` order and AUR/external are never install sources or automatic fallbacks.
- `OFFICIAL { repo?: RepoName }` — restrict to one official repository when qualified (`repo/pkg`), or the ordered official class.
- `EXTERNAL { source_id?: SourceId }` — read-only external catalog selector for `search`/`info` (and planner read-only catalog resolution) when named, else the ordered external class; not a valid mutating `install`/`remove`/`upgrade` selector (CLI rejects `--source external` on mutations with `policy.source_unsupported`, exit `5`).
- `AUR { pkgbase?: PackageBase }` — AUR build-source selector for explicit AUR workflow/planning only; not an install source. CLI AUR work uses explicit `pscku aur search|info|review|build|install` commands; `--source aur` on mutating commands fails `policy.source_unsupported` (exit `5`), and `--aur`/`--no-aur` are not v1 options.

Parsing rules:

- Reject empty/control/whitespace/leading-`-`/leading-`.` names; reject literal `-`; reject option-like raw strings before any backend call.
- Group names/targets are rejected as `usage.invalid_target` (exit `2`); group installation is not a v1 planner operation.
- Parse the constraint with longest operator match (`>=`, `<=`, `=`, `>`, `<`); reject multiple operators, empty bounds, and whitespace.
- A selector prefix is accepted only in the explicit forms above; unknown prefixes are an input error, never guessed.
- A source selector is not an origin pin by itself; explicit selectors are recorded in provenance and may emit shadowing/override diagnostics.
- For `UPGRADE`, targets must be installed package names (no constraints/repo qualification in v1) and each must resolve for that name.
- For `REMOVE`, targets are exact installed package names only: no repository qualification, version constraints, groups, paths, or option-looking strings. Recursive/no-save semantics are not part of v1.

### 3.2 `ResolverInput`

```text
ResolverInput:
  request: TransactionRequest
  snapshot: CatalogSnapshot              # acquired before resolve; frozen
  installed: InstalledState
  config: ResolvedConfig
  policy: FixedPlannerPolicyV1           # fixed constants; not caller-selectable
  approvals: [AurApproval]               # pscku.aur.approval.v1 records
  consents: [ConsentRecord]              # pscku.consent.v1 AUR_BUILD_NETWORK/CONFIRM_MUTATION records
  choices: [ResolvedChoice]              # provider-only ResolvedChoice(PROVIDER) answers
```

`resolve` performs no network/I/O beyond reading this in-memory input. `snapshot` must carry its acquisition provenance and staleness state.

### 3.3 `CatalogSnapshot`

`CatalogSnapshot` is a frozen, generation-stamped view; resolution never queries live state mid-plan:

```text
CatalogSnapshot:
  schema: "pscku.catalog.snapshot.v1"
  snapshot_id: string                   # opaque safe ID
  acquisition_mode: ONLINE | OFFLINE
  generated_at: timestamp               # UTC
  config_fingerprint: string            # covers effective pacman config + pscku config
  policy_fingerprint: string            # effective verification/trust policy fingerprint
  source_registry_schema: "pscku.sources.v1"
  source_registry_fingerprint: string   # covers ordered source records: id, kind, location, fingerprints, allowed_origins, enabled, limits
  architecture: Architecture            # resolved from pacman-conf; never hardcoded
  allowed_architectures: [Architecture]
  root_identity: RootIdentity           # see below
  keyring_identity: { gpgdir: string, keyring_version: string }   # read-only resolved provenance
  verification: SnapshotVerificationProvenance
  offline: bool
  stale: bool                           # true if any used snapshot input is stale/cached
  stale_reason?: string
  sources: [SourceSnapshot]             # ordered by flattened source_rank
  unresolved_operations: [UnresolvedOperationSummary]   # PARTIAL/UNKNOWN_NEEDS_REVIEW from same state root
```

`RootIdentity`:

```text
RootIdentity:
  kind: HOST | ALTERNATE_ROOT
  root_path: string                     # canonical absolute path; host default resolved from pacman-conf
  db_path_canonical: string             # canonicalized DBPath
  cache_dir_canonical: string           # canonicalized CacheDir resolved from pacman-conf
  db_lock_path_canonical: string        # resolved <DBPath>/db.lck (canonical absolute path; never touched)
  hook_dirs: [string]                   # resolved effective HookDir list in precedence order
  root_fingerprint: string              # deterministic hash over kind, root_path, db_path_canonical,
                                        # cache_dir_canonical, db_lock_path_canonical, hook_dirs, allows_host_mutation
  allows_host_mutation: bool            # true only for HOST root
```

Alternate-root plans (`kind=ALTERNATE_ROOT`) are read-only/preview only. Their `root_fingerprint` and every listed root/path identity field are part of `context_digest`; a plan for an alternate root has `authorizes_host_mutation=false` and any execution attempt fails closed `policy.root_override_denied` (CLI exit `5`) without elevation. `--root` selects an unprivileged read-only alternate package root: canonical root, resolved `DBPath`, `CacheDir`, `db.lck` path, and effective hook directories are all included in plan context and digest. It never changes config/state/cache/source paths and is never forwarded to the helper. Any drift in root/cache/db/lock/hook identity after planning fails `planner.plan.stale` mapped to CLI `plan.stale` (exit `5`) with no elevation. Real mutations fail `policy.root_override_denied`; unsupported commands reject `--root` as `usage.unsupported_flag` (exit `2`).

`SnapshotVerificationProvenance`:

```text
SnapshotVerificationProvenance:
  status: signed-verified | unsigned-optional | manifest-verified | unverified
  manifest_digest?: string              # SHA-256 over exact raw manifest bytes
  signature_digest?: string             # SHA-256 over detached signature bytes when present
  trusted_signer_fingerprints?: [string] # full OpenPGP fingerprints that verified the source
  keyring_identity: { gpgdir: string, keyring_version: string }
  policy_fingerprint: string
  config_fingerprint: string
  verified_at?: timestamp
  verifier_version?: string
```

`SourceSnapshot` is keyed by `(name, arch)` rather than a single package name:

```text
SourceSnapshot:
  kind: OFFICIAL | EXTERNAL | AUR
  id: string                            # validated repo name / configured external id / "aur"
  class_rank: int
  source_rank: int                      # unique flattened rank for this operation
  enabled: bool
  state: VALID | INVALID | MISSING | STALE | DISABLED
  state_reason?: string
  revision?: int | string               # external manifest revision, AUR metadata generation
  generated_at?: timestamp
  fetched_at?: timestamp
  verified_at?: timestamp
  revision_or_commit?: string
  age_seconds?: int                     # computed from local fetched_at/verified_at; unknown -> stale
  staleness_seconds: int                # from registry limits.staleness_seconds (or official/AUR policy)
  stale?: bool
  stale_reason?: string                 # e.g. OFFLINE_CACHE, STALENESS_EXCEEDED, CLOCK_UNKNOWN, REFRESH_FAILED
  offline?: bool
  effective_siglevel?: string           # official/external resolved policy; read-only provenance
  usage_bits?: int                      # official repos: effective Install/Upgrade/Search/Sync bits
  registry_record?: ExternalSourceRecord # schema pscku.sources.v1 fields for external sources
  verification?: VerificationProvenance
  packages_by_key: map[PackageKey -> PackageCandidate]      # (name, arch) unique index
  packages_by_name: map[PackageName -> [PackageCandidate]]  # same-name entries sorted exact-arch-before-any
  packages_ordered: [PackageCandidate]  # sorted by (raw name bytes, exact-arch-before-any)
  aur_pkgbases?: [AurBuildUnit]         # only for AUR; sorted by (pkgbase_bytes, commit_bytes)
```

Index/integrity rules:

- **External manifest/manifest-derived sources:** same-name exact-arch and `any` entries may coexist and are both stored in `packages_by_key`/`packages_by_name`. Duplicate `(name, arch)` is a source integrity error (`planner.metadata.invalid`) and rejects the whole source/candidate catalog; never tie-break by version. Duplicate `filename` is also an integrity error. Lookup for a target arch prefers exact target arch over `any` when both exist.
- **Official repositories:** duplicate literal package name within one repository is an integrity error (`planner.metadata.invalid`); never tie-break by version.
- **Lookup:** resolution resolves `dep.name` to the ordered candidate list from `packages_by_name[dep.name]`, then applies constraint satisfaction before architecture eligibility. `packages_by_key` provides direct `(name, arch)` access and duplicate detection.

`ExternalSourceRegistry` / `ExternalSourceRecord` (registry reference; aligned with `cli-contract.md` §3.8):

```text
ExternalSourceRegistry:
  schema: "pscku.sources.v1"
  sources: [ExternalSourceRecord]       # registry array order is external resolution order

ExternalSourceRecord:
  id: SourceId                          # ^[a-z0-9][a-z0-9_-]{0,31}$, not reserved
  kind: "manifest"                      # v1 signed manifest only; "pacman-repo" rejected policy.source_unsupported (5) at add/load
  location: string                      # validated https URL or absolute local dir; no credentials
  fingerprints: [string]                # non-empty, unique full 40/64-hex OpenPGP fingerprints, uppercase
  allowed_origins: [string]             # exact https://host[:port], no path/query/fragment/userinfo
  enabled: bool
  limits: { manifest_bytes, signature_bytes, max_packages, max_package_bytes, staleness_seconds }
```

`SourceSnapshot.source_rank` derives from the registry array order for external sources; the serialized registry has no separate `order_index` or `trust` keys (unsigned/no-fingerprint modes are rejected in v1). **pacman-repo is deferred in v1:** `kind: "pacman-repo"` is rejected fail-closed `policy.source_unsupported` (exit `5`) at `source add`/registry load until a verified adapter exists; no registry entry is written/used.

`PackageCandidate`:

```text
PackageCandidate:
  ref: PackageRef                       # immutable handle: (source_rank, source_id, name, raw_version, arch)
  source_kind: OFFICIAL | EXTERNAL | AUR
  source_id: string
  source_rank: int
  name: PackageName                     # byte-exact, case-sensitive; split pkgname for AUR
  pkgbase?: PackageBase                 # AUR build unit base; defaults to first pkgname
  build_unit_id?: string                # deterministic: hash(pkgbase, commit_sha) for AUR
  version_raw: VersionString            # raw full package version
  arch: Architecture                    # "any" allowed
  filename?: SafeBasename
  origin?: string                       # URL/path/provenance, no credentials
  size?: int
  sha256?: string
  artifact_kind: BINARY | BUILD_FROM_SOURCE
  metadata_status: COMPLETE | IDENTITY_ONLY | INVALID
  depends: [DependencyConstraint]       # runtime only, declaration order preserved
  provides: [Provision]
  conflicts: [DependencyConstraint]
  replaces: [DependencyConstraint]
  build_depends?: [DependencyConstraint]   # AUR build unit only; not runtime deps
  check_depends?: [DependencyConstraint]   # AUR build unit only
  opt_depends?: [DependencySpecWithDescription]  # informational only
  groups?: [GroupName]
  installed_name: bool                  # candidate package name exists in InstalledState.by_name
  verification?: VerificationProvenance
  metadata_diagnostics?: [Diagnostic]
```

Metadata rules:

- All relation fields are separate typed values; a parser must not silently reinterpret a provision operator as a dependency/conflict operator, or an optdepends description as matching input. Invalid metadata fails ingestion with a typed diagnostic; it is never repaired into a guessed constraint.
- **External manifest v1 metadata gap:** `pscku.manifest.v1` carries identity/artifact verification fields only and has no dependency, conflict, provides, or replaces metadata. Such candidates have `metadata_status=IDENTITY_ONLY`. Resolution that requires dependency/conflict/provides/replaces metadata (including provider matching, dependency closure, conflict checks, and replacement checks) MUST fail closed with `planner.external.metadata_unavailable` mapped to CLI `policy.metadata_unavailable` (`5`) unless a verified metadata source is actually implemented (a pacman-repo/packaged metadata adapter remains deferred in v1). No implicit fetch, archive extraction, or inference from unverified artifacts is allowed in the planner. Literal identity-only resolution used only for read-only display may proceed with a diagnostic where the operation does not need missing relation fields, but any mutation plan requiring them is blocked.
- **AUR approval metadata:** AUR candidates include `pkgbase`, `build_unit_id`, split package metadata, and build/check dependencies derived from pure `.SRCINFO` parsing. AUR metadata/cache is never approval.

`VerificationProvenance`:

```text
VerificationProvenance:
  status: signed-verified | unsigned-optional | manifest-verified | unverified
  manifest_digest?: string
  signature_digest?: string
  trusted_signer_fingerprints?: [string]
  keyring_identity: { gpgdir: string, keyring_version: string }
  policy_fingerprint: string
  config_fingerprint: string
  verified_at?: timestamp
  source_revision?: int | string
  checksum_algorithm?: "sha256"
  checksum?: string
  size?: int
```

- `signed-verified`: a valid OpenPGP/package signature verified against configured trusted keyring/policy; record trusted fingerprint(s), signature digest where available, keyring identity/version, policy/config fingerprints.
- `unsigned-optional`: policy explicitly permits optional unsigned metadata; never labeled signature-verified.
- `manifest-verified`: manifest signature verified and artifact hash/size bound to authenticated manifest bytes.
- `unverified`: not usable for trust-sensitive mutation; only diagnostic display where policy allows.

`InstalledState`:

```text
InstalledState:
  by_name: map[PackageName -> InstalledPackage]
  snapshot_id: string
  db_consistency?: UNKNOWN | OK | FAILED   # read-only pacman -Dk evidence when available
InstalledPackage:
  name; version_raw; arch
  reason: EXPLICIT | DEPENDENCY | UNKNOWN
  provides; depends; conflicts; replaces
  source_provenance?: { source_class, source_id, revision/commit, verification_status }   # if pscku recorded it
```

`ResolvedConfig`:

```text
ResolvedConfig:
  source_order: [official, external, aur]          # read-only search/info discovery order; exact permutation; default [official, external, aur]
  official_repos: ordered list from pacman-conf    # names, usage, siglevel, db state; authoritative for install/full-upgrade ordering
  external_sources: ordered configured list        # pscku.sources.v1 records (id, kind, location, fingerprints, allowed_origins, enabled, limits) + runtime validation state
  architecture; allowed_architectures
  ignore_pkg_globs; ignore_group_globs             # separate; IgnorePkg vs IgnoreGroup
  hold_pkg_globs                                   # HoldPkg: removal-only protection
  aur_enabled                                     # read-only search/info eligibility; never an install fallback
  aur_build_backend: bwrap | nspawn | podman      # default bwrap; closed schema enum; nspawn/podman recognized but unsupported v1 -> sandbox.unavailable (3)
  aur_build_network: bool = false                 # effective true rejected policy.refused (5) in v1
  aur_build_install_after_build: bool = false     # effective true rejected policy.install_after_build_unsupported (5)
  offline
  root: RootIdentity
  keyring_identity; policy_fingerprint; config_fingerprint
```

The effective `aur_build_backend`/`aur_build_network`/`aur_build_install_after_build` settings are included in `config_fingerprint` and plan context/context digest; drift invalidates plans (`plan.stale`). Schema-invalid enum/type/unknown-key config fails as a config error (exit `3`); valid non-`bwrap` backend (`nspawn`/`podman`) is recognized but unsupported in v1 and fails `sandbox.unavailable` (`3`) before build; effective `aur_build_network=true` fails `policy.refused` (`5`); effective `aur_build_install_after_build=true` fails `policy.install_after_build_unsupported` (`5`).

Policy filtering rules:

- `IgnorePkg` globs match package names only; `IgnoreGroup` globs match package group names only. They are evaluated separately and never merged into `HoldPkg`.
- `HoldPkg` is removal-only and never takes part in install/upgrade/sysupgrade/dependency candidate selection. Precedence is explicit: for CLI mutations, the unattended/non-TTY/`--no-input` gate wins before config/planner resolution and fails `policy.unattended_unsupported` (CLI exit `5`), including held removals. Planner/API-level noninteractive held-removal evaluation outside that CLI gate emits `planner.hold.refused` mapped to CLI `policy.holdpkg` (exit `5`) before elevation. An interactive TTY removal emits warning/flag `planner.hold.target` (warning severity; `holdpkg` flag on the plan/action) and proceeds with the warning/flag to the helper, where pacman's preserved `HoldPkg` prompt (default No) is final; `--yes` never pre-answers it. No pre-elevation consent or choice clearance exists for held removals.
- `IgnorePkg`/`IgnoreGroup` use `ignore_policy_skips`: sysupgrade/replacement scans and dependency/provider resolution skip matching candidates with warning-only `planner.dependency.ignored` diagnostics (exit `0` if otherwise successful; if no candidate remains the blocking result is `planner.dependency.missing`); an explicit install/upgrade target matching an ignore rule fails closed `planner.policy.ignored_explicit` (mapped to CLI `policy.refused`, exit `5`) with no override/opt-in/choice path. No hold-policy skip exists in install/upgrade/sysupgrade/dependency candidate resolution.
- Source usage filters (`Install`/`Upgrade`/`Search`/`Sync`) are applied per operation; explicit `repo/pkg` may temporarily permit install under pacman's explicit-repo semantics and records a selector override diagnostic.

### 3.4 `FixedPlannerPolicyV1`

Policy is fixed constants for v1; callers cannot switch it. The fixed values are:

```text
FixedPlannerPolicyV1:
  provider_ambiguity: REQUIRE_EXPLICIT              # fixed; never auto-pick among multiple providers
  runtime_cycle_policy: WARN_AND_ORDER              # fixed; matches libalpm tolerance, deterministic SCC grouping
  build_cycle_policy: REJECT                        # fixed; build graph cycles are errors
  conflict_removal: NO_HIDDEN_REMOVAL               # conflicts fail policy.refused; only explicit requested remove action removes
  ignored_explicit: FAIL_CLOSED                     # explicit ignored target fails policy.refused; no opt-in override
  origin_change: FAIL_CLOSED                        # no origin-change consent/choice override
  source_override: EXPLICIT_SELECTOR_ONLY           # no implicit official→external/AUR fallback; read-only search/info only
  validate_before_execute: MANDATORY_ALWAYS_TRUE    # constant; cannot be disabled
  downgrade: UNSUPPORTED                            # no downgrade/reinstall/recursive/no-save routes in v1
  reinstall: UNSUPPORTED
  recursive_remove: UNSUPPORTED
  no_save_remove: UNSUPPORTED
  local_aur_external_artifact_install: DEFERRED_FAIL_CLOSED   # policy.verified_staging_unavailable
  alternate_root_mutation: DENY                     # policy.root_override_denied
  require_interactive_tty_for_mutation: true        # CLI gate: unattended/non-TTY/--no-input wins before config/planner -> policy.unattended_unsupported (5)
  hold_removal_noninteractive: PLANNER_API_REFUSED   # planner/API outside CLI gate: planner.hold.refused -> policy.holdpkg (5)
  offline_mutation: REFUSE                          # offline.refused
  stale_metadata_for_new_plan: REFUSE               # no silent stale override
```

Rationale grounded in research: `REQUIRE_EXPLICIT` is the recommended pscku provider policy (`dependency-providers.md` §6.3); libalpm permits runtime dependency cycles and emits a warning while still producing an order (`dependency-providers.md` §5.3), so `WARN_AND_ORDER` is deterministic and pacman-compatible; build cycles cannot be scheduled safely and reject; downgrade/reinstall/recursive/no-save are excluded from the v1 narrowing.

### 3.5 Typed `Choice`, `ResolvedChoice`, and approval records

Interactive CLI resolution loops must be deterministic and replayable. The planner consumes typed answers as data; it never reads stdin or prompts itself. **In v1 the only interactive choice kind is `PROVIDER`** (the CLI provider prompt); no group/conflict/ignored/origin/AUR choices or consent overrides exist.

```text
Choice:
  schema: "pscku.choice.v1"
  choice_id: string                     # deterministic hash of kind+subject+ordered candidate keys
  kind: PROVIDER                        # ONLY choice kind in v1
  subject: { target?: TargetRef, dependency?: string }
  candidates: [ChoiceCandidate]         # deterministic order; no default answer
  required: true
  details: object                       # bounded: candidates with source/version/provision/installed flags

ChoiceCandidate:
  key: string                           # stable candidate key from PackageRef/source/version
  package_ref: PackageRef
  source: { kind, id, rank }
  version_raw: string
  arch: string
  matched_provision?: string
```

`ResolvedChoice`:

```text
ResolvedChoice:
  schema: "pscku.choice.v1"
  choice_id: string                     # must match the choice computed for the same snapshot/request
  kind: PROVIDER                        # ONLY choice kind in v1
  selected: ChoiceCandidateKey          # exactly one provider candidate key
  explicit: true
  source: INTERACTIVE
  recorded_at: timestamp
```

Rules:

- A `ResolvedChoice` is bound to the exact `choice_id` computed from the frozen snapshot/request/policy; if the candidate set or choice hash changes, the answer is stale (`planner.plan.stale`/`choice.required`) and must be re-asked.
- Provider ambiguity under fixed `REQUIRE_EXPLICIT` returns `Choice(kind=PROVIDER)` with all candidates ordered `(source_rank, raw_package_name_bytes, exact_arch_before_any)`; a valid `ResolvedChoice(PROVIDER)` re-runs resolution selecting the chosen candidate deterministically. Non-interactive unresolved ambiguity returns `choice.required` (CLI exit `5`).
- Group targets are rejected as `usage.invalid_target` (exit `2`); no `GROUP` choice or implicit group installation exists.
- Conflicts always fail closed `planner.conflict.inner`/`planner.conflict.outer` mapped to CLI `policy.refused` (`5`). There is no conflict-removal `ResolvedChoice`/consent override; only an explicitly requested removal target/action (a separate `REMOVE` operation or explicitly requested removal in the request model) can remove a package, and it appears as its own `REMOVE` action. Conflict checks never prompt.
- Ignored explicit targets fail closed `planner.policy.ignored_explicit` -> `policy.refused` (`5`) with no `ResolvedChoice`/consent override; ignored dependency/provider candidates are skipped with `planner.dependency.ignored`. `--yes` cannot override.
- Origin changes fail closed `planner.source.origin_change` -> `policy.refused` (`5`); no origin-change choice/consent override exists.
- AUR multi-pkgbase ambiguity returns an ordered error/`choice.required` result with candidates ordered `(pkgbase_bytes, commit_bytes)`; there is no AUR pkgbase choice override — the user reruns with an explicit `pkgbase`.

`AurApproval` (`pscku.aur.approval.v1`, exact shape aligned with `cli-contract.md` §3.9/§7.3):

```text
AurApproval:
  schema: "pscku.aur.approval.v1"
  pkgbase: PackageBase
  commit: string                        # exact full 40- or 64-lowercase-hex commit SHA; never a moving branch
  files: [{ path: string, mode: "100644" | "100755", sha256: string }]   # complete ordered reviewed file list
  created_at: timestamp                 # UTC RFC 3339
```

Stored at `$XDG_STATE_HOME/pscku/v1/approvals/<approval-key>.json` where `<approval-key>` is the lowercase SHA-256 hex of `pkgbase + "\0" + commit` (directory `0700`, file `0600`, no symlinks).

`ConsentRecord` (`pscku.consent.v1`; exact remaining consent kinds):

```text
ConsentRecord:
  schema: "pscku.consent.v1"
  consent_ref: string                   # safe durable state key
  created_at: timestamp
  actor: string                         # local invoking identity label; no secrets
  consent_kind: AUR_BUILD_NETWORK | CONFIRM_MUTATION | SOURCE_REMOVE
  subject: object                       # exact network flag/confirmed plan/source id covered
  plan_digest?: string                  # binding when confirming a concrete plan (excluded from its own digest)
  tty_attested?: true                   # interactive TTY-only creation where required
```

The planner consumes/emits `AUR_BUILD_NETWORK` and `CONFIRM_MUTATION`; `SOURCE_REMOVE` is CLI source-registry consent and is not a planner input to resolution.

AUR approval rules:

- Created only by an interactive TTY review command (`pscku aur review <pkgbase> [--commit <full-sha>]`), after displaying the complete tracked file list and diff for the exact commit and requiring explicit typed `approve` input. Non-interactive/`--no-input` runs cannot create an approval; `--yes` is rejected on `aur` commands and cannot satisfy review.
- Binds `pkgbase` + exact `commit` + ordered `files[{path,mode,sha256}]` hashes/modes. Approval outcome mapping is exact: a missing required approval for a build (no matching approval exists) -> `planner.review.required` mapped to CLI `review.required` (`5`); an explicitly referenced/queried missing approval record -> `planner.review.not_found` mapped to CLI `review.not_found` (`4`); an existing mismatched/invalid record (commit/path/mode/hash/rename/delete/link change) -> `planner.review.invalid_approval` mapped to CLI `verification.failed` (`5`); `verify.approval_mismatch` -> `verification.failed` (`5`). All fail before fetching a build workspace or invoking `makepkg`; an existing invalid/mismatched approval requires re-review.
- Approval is stored in durable state, never inferred from AUR RPC/cache/git refs.
- AUR network-requiring build consent is a separate per-invocation TTY record (`consent_kind=AUR_BUILD_NETWORK`) created by explicit `--allow-network` confirmation (default no); never a config default.

## 4. Output data model

### 4.1 `TransactionPlan`

```text
TransactionPlan:
  schema: "pscku.plan.v1"
  plan_digest: string                   # SHA-256 over canonicalized plan content excluding this field
  request_digest: string
  context_digest: string                # covers snapshot/config/installed/root identity/policy/keyring/provenance/approvals/consents/choices
  status: RESOLVED | BLOCKED
  execution_disposition: EXECUTABLE_V1 | BLOCKED_DEFERRED_VERIFIED_STAGING
  authorizes_host_mutation: bool        # false for ALTERNATE_ROOT, dry-run, blocked/deferred, or stale plans
  root_identity: RootIdentity
  offline: bool
  staleness: { offline: bool, stale: bool, reasons: [string], fetched_at?: timestamp, revision?: int | string, age_seconds?: int }
  nodes: [ResolvedNode]                 # sorted by deterministic key; includes planned removals/replacements
  actions: [PlannedAction]              # ordered execution semantics, grouped by stage needs
  edges: [DependencyEdge]
  groups: [PlanGroup]                   # ordered topological groups (SCC group when runtime cycle exists)
  stages: [StagePlan]                   # resolve..record_state with applicability/required artifacts/blocked reason
  expected_before: [InstalledStateEntry]
  expected_after: [InstalledStateEntry] | null   # null for FULL_UPGRADE (advisory plan); see refresh baseline
  refresh_baseline?: RefreshBaseline     # FULL_UPGRADE pre-refresh installed/sync-DB generation snapshot
  diagnostics: [Diagnostic]             # warnings and blocking errors, deterministic order
  manual_effect_flags: [hooks | scriptlets | .pacnew | reboot]   # fixed token set; never claims effects proven
  provenance: PlanProvenance
```

Internal type/enum comments in this document use uppercase Go-style names (for example `RESOLVED`, `EXECUTABLE_V1`, `HOST`, `INSTALL`). Canonical public JSON serialization (including optional `data.plan` details) uses lowercase `snake_case` for all enum values and stage names: status `resolved|blocked`, execution_disposition `executable_v1|blocked_deferred_verified_staging`, root kind `host|alternate_root`, stage names `resolve|fetch|verify|aur_review|build|elevate_install|record_state`, stage statuses `complete|planned|not_applicable|blocked_deferred`, and node action/reason enums likewise lowercase snake_case. Internal uppercase names must map explicitly to these public strings.

`status` is `RESOLVED` iff there are no blocking diagnostics; warnings may still accompany a resolved plan. A blocked plan is still returned (with deterministic explanation) so dry-run and errors are inspectable; it cannot advance to execution. `execution_disposition=BLOCKED_DEFERRED_VERIFIED_STAGING` marks resolvable AUR/external/local artifact-install previews whose executable stage is deferred.

`PlanProvenance`:

```text
PlanProvenance:
  snapshot_id: string
  snapshot_generated_at: timestamp
  acquisition_mode: ONLINE | OFFLINE
  config_fingerprint: string
  policy_fingerprint: string
  source_registry_schema: "pscku.sources.v1"
  source_registry_fingerprint: string
  installed_snapshot_id: string
  root_identity: RootIdentity
  keyring_identity: { gpgdir: string, keyring_version: string }
  verification: [VerificationProvenance]   # stable status/digests/fingerprints/keyring/policy/config; verified_at volatile (excluded/normalized)
  source_provenance: [{ source_kind, source_id, source_rank, revision_or_commit }]
  approvals: [{ approval_key, schema, pkgbase, commit, files_digest }]   # created_at excluded from plan_digest
  consents: [{ consent_ref, schema, consent_kind, subject_digest, plan_digest? }]  # consent_ref/kind/subject stable included; plan_digest ref excluded
  choices: [{ choice_id, kind, selected }]
  staleness: { offline: bool, stale: bool, reasons: [string], fetched_at?: timestamp, revision?: int | string, age_seconds?: int }  # timestamps/age volatile
  tool_versions?: { pscku, pacman?: string, pacman_conf?: string }
```

No secrets (passwords, askpass output, tokens, raw environment, URL userinfo/query) may appear anywhere in the plan/provenance.

`ResolvedNode`:

```text
ResolvedNode:
  node_id: string                       # deterministic safe ID from package name/action/source key
  package_ref: PackageRef
  name; raw_version; arch
  action: INSTALL | UPGRADE | REMOVE | REPLACE_ADD | REPLACE_REMOVE | BUILD
  reason: EXPLICIT_TARGET | DEPENDENCY | SYSUPGRADE | REPLACEMENT | AUR_BUILD
  selection: SelectionProvenance
  via: LITERAL | PROVIDES | NOT_APPLICABLE
  matched_provision?: string            # raw provision string when via=PROVIDES
  selected_by: [TargetRef]              # explicit target/dependent package requests satisfied
  resolved_dependencies: [NodeId]       # declaration order per package; deduplicated deterministically
  installed?: { version_raw; action_comparison: NEWER | EQUAL | OLDER | ABSENT }
  requires_build: bool
  requires_review: bool                 # true for AUR; explicit approval required before build/install
  review_state: NOT_REQUIRED | REVIEW_REQUIRED | APPROVED | APPROVAL_INVALID
  pkgbase?: PackageBase
  build_unit_id?: string
  approval_key?: string                 # sha256(pkgbase + "\0" + commit) for pscku.aur.approval.v1
  artifact_requirement?: ArtifactSpec   # digest/size/origin/approval for fetch/verify
  manual_flags: [hooks | scriptlets | .pacnew | reboot]
```

`SelectionProvenance`:

```text
SelectionProvenance:
  source_kind: OFFICIAL | EXTERNAL | AUR
  source_id: string
  source_rank: int
  repo_or_pkgbase?: string
  revision?: int | string
  commit?: string                       # AUR pinned commit; never a moving branch
  effective_siglevel?: string
  verification?: VerificationProvenance
  selection_reason: POLICY_ORDER | EXPLICIT_SELECTOR | CONSTRAINT_FALLTHROUGH
                    | REPLACEMENT | AUR_EXPLICIT_WORKFLOW | EXPLICIT_CHOICE
  version_over_source_warning?: { skipped_source, skipped_version, selected_version }
  source_shadowing_warning?: bool
  target_selector_override?: SourceSelector
  choice_id?: string                    # when selected via ResolvedChoice
```

`PlannedAction` / `DependencyEdge` / `PlanGroup` / stage status:

```text
PlannedAction:
  action: INSTALL | UPGRADE | REMOVE | REPLACE_ADD | REPLACE_REMOVE | BUILD
  node_ids: [NodeId]
  prerequisites?: [NodeId]              # install/build prerequisites
  phase: FETCH | VERIFY | BUILD | INSTALL | REMOVE | RECORD
  requires_elevation: bool
  explicit_approval_required: bool
  tty_required: bool
  blocked_reason?: string               # e.g. policy.verified_staging_unavailable

DependencyEdge:
  from_node: NodeId                     # prerequisite provider/holder
  to_node: NodeId                       # dependent package
  kind: RUNTIME | BUILD | REPLACE | REMOVAL_ORDER
  raw_constraint: string                # original relation string
  satisfied_via: LITERAL | PROVIDES | INTERNAL_SPLIT
  matched_provision?: string
  build_unit_id?: string

PlanGroup:
  group_id: string
  node_ids: [NodeId]                    # deterministic order inside group
  cyclic: bool
  cycle_members?: [NodeId]              # present when cyclic; order sorted by raw name bytes

StagePlan:
  name: RESOLVE | FETCH | VERIFY | AUR_REVIEW | BUILD | ELEVATE_INSTALL | RECORD_STATE
  status: COMPLETE | PLANNED | NOT_APPLICABLE | BLOCKED_DEFERRED
  reason?: string
  requires_elevation?: bool
  items?: [NodeId]
  blocked_reason?: string               # policy.verified_staging_unavailable, offline.refused, etc.
```

`Diagnostic` uses the structure in Section 13.

### 4.2 Plan digest, context digest, and revalidation

The `plan_digest` is computed over a canonical encoding (fixed key ordering, explicitly sorted arrays, no timestamps/random IDs, no map iteration order) of the semantic plan **including**:
- request-defining semantic fields (`operation`, ordered targets with name/constraint/selector/explicit, `dry_run`, `offline`, `non_interactive`, `consent.confirmed`, schema/version),
- `context_digest`,
- nodes, actions, edges, groups, diagnostics, stages, execution disposition, root identity, approvals/consents stable binding keys/subject digests, resolved choices, source selection/verification status and stable provenance digests;
- stable provenance digests/revisions/verification status/keyring identity/root identity/source registry/config/policy fingerprints.

The canonical encoding **excludes** values that would create circularity or volatile nondeterminism:
- `Request.consent.plan_digest` and any submitted `--plan-digest`/reviewed-plan-digest reference (binding happens by comparing the digest to the separately resolved plan, never by hashing the digest into itself);
- consent record `plan_digest` references and other self-referential approval bindings (consent/approval identity keys and stable subject digests are included; the embedded reference back to this plan digest is excluded);
- approval/record timestamps (`created_at`, `recorded_at`, `verified_at` and similar) and volatile `PlanProvenance` freshness fields (`fetched_at`, `age_seconds`, `verified_at`, refresh timestamps/age); stable provenance digests/revisions/verification status/keyring identity/root identity remain included;
- unordered map iteration order, filesystem directory iteration order, hash seeds, locale collation, wall-clock time, and raw child stderr.

`PlanProvenance` must therefore separate stable fields (hashed) from volatile timestamp/age fields (exposed for display/revalidation but excluded or normalized in the digest). Repeating resolution on the same snapshot/config/installed/root identity/policy/keyring/approvals/choices with different consent `plan_digest` references, approval timestamps, or freshness ages must yield the same `plan_digest`.

The **mandatory** `context_digest` covers at least:

- `snapshot_id` and snapshot content provenance: acquisition mode, source revisions, verification statuses, manifest/signature digests, trusted signer fingerprints, source registry schema/fingerprint, staleness/offline markers;
- `config_fingerprint` (includes effective `aur_build_backend`/`aur_build_network`/`aur_build_install_after_build` settings; drift fails `plan.stale`);
- `installed.snapshot_id`;
- `root_identity` in full: `kind`, `root_path`, `db_path_canonical`, `cache_dir_canonical`, `db_lock_path_canonical`, `hook_dirs`, `allows_host_mutation`, and `root_fingerprint` (hash over all of them); drift in any root/cache/DB/lock/hook path fails `plan.stale`;
- `policy_fingerprint` (fixed policy + effective verification/trust policy);
- keyring identity/version (`gpgdir`, keyring version);
- selected source provenance and provenance digests;
- `approvals`/`consents`/`choices` stable binding fields (approval keys, pkgbase/commit/files digest; consent-ref/schema/consent_kind/subject digest; choice ids/selection), excluding self-referential `plan_digest` bindings and volatile approval/consent timestamps as in `plan_digest` canonicalization.

`validate_before_execute` is always true. Immediately before execution (and before any elevation/helper spawn), the executable boundary recomputes context state and compares both the reviewed `plan_digest` (CLI `--plan-digest <sha256>`, exact `sha256:<64 lowercase hex>`, or the revalidated digest bound by `--yes`) and `context_digest`:

- if the snapshot, config, installed state, root identity (including root/cache/DB/db.lck/hook paths or `root_fingerprint`), policy/keyring, source revisions/verification provenance, approvals, consents, or choices differ, or the supplied `--plan-digest`/revalidated digest does not match the plan being executed, discard the plan with `planner.plan.stale` mapped to CLI `plan.stale` (exit `5`), require re-resolution/re-review, and do not elevate or mutate;
- on `--dry-run`, a supplied `--plan-digest <sha256>` is compared against the newly resolved dry-run plan digest; mismatch fails `plan.stale` (`5`) with no elevation;
- `planner.plan.digest_mismatch` is also mapped to CLI `plan.stale` (exit `5`) and is non-executable;
- alternate-root plans (`authorizes_host_mutation=false`) fail `policy.root_override_denied` (exit `5`), no elevation;
- never execute a stale plan by package name alone.

## 5. Source precedence, selectors, and source model

### 5.1 Classes, selectors, `auto`, and v1 usage

- `official`: packages from sync repositories resolved through `pacman-conf` order, honoring `Usage`, architecture, `SigLevel`, `IgnorePkg`, `IgnoreGroup`, and `HoldPkg` (removal-only). Official repository order is authoritative for install/full-upgrade and is not reordered by `sources.order`.
- `external`: enabled, user-configured third-party binary sources in configured order; v1 supports signed manifest sources only (signed manifest v1; `pacman-repo` rejected `policy.source_unsupported` until a verified adapter exists). External metadata/verification gates apply; read-only `search`/`info` catalog resolution is available, while v1 has no executable artifact-install capability and no mutating source selector.
- `aur`: untrusted build-source metadata; a candidate is a `pkgbase`/commit build unit requiring review and build, never a prebuilt binary install. AUR is not an automatic install fallback and uses explicit `pscku aur search|info|review|build|install` commands.
- `auto`: requests automatic selection by configured precedence; it is not a source class. For v1:
  - read-only `search`/`info` discovery uses `config.source_order` (default `official -> external -> aur`) as ordering for display/search results; `--source auto|official|external|aur` applies only to read-only `search`/`info`;
  - `install`/`remove`/`upgrade` resolve official repositories only, in `pacman-conf` order; `sources.order` never inserts external or AUR as an automatic install source; CLI `--source external|aur` on a mutating command fails `policy.source_unsupported` (exit `5`) before config/resolution/elevation, and any other inapplicable `--source` use is `usage.unsupported_flag` (exit `2`);
  - planner API external catalog resolution is read-only for `search`/`info` previews only, never as an `install`/`remove`/`upgrade` path;
  - AUR work is exclusively explicit via `pscku aur ...`; there is no `--source aur` install mode and `--aur`/`--no-aur` are removed v1 options.
- Flattening assigns contiguous `source_rank` values for the operation's effective source list (official repos always in pacman-conf order; external sources in configured/registry order). Read-only ordering does not change official install ordering.
- Read-only `search`/`info` catalog results include `arch` for every candidate and treat same-source `(name, exact-arch)` and `(name, any)` as distinct entries with deterministic ordering `(flattened source_rank, raw_name_bytes, exact_arch_before_any)`; resolution prefers exact target-arch over `any` within that source. No duplicate-name collapse or version-based tie-break is applied in read-only output.

### 5.2 Precedence rules

| ID | Situation | Required outcome |
|---|---|---|
| SP-1 | Same literal name in two official repos, unqualified target, both eligible | Earlier configured repo wins regardless of version; emit lower/higher-version skipped diagnostic when relevant. |
| SP-2 | Earlier repo has name but version fails explicit constraint; later repo satisfies | Later repo candidate is eligible; constraint eligibility is checked **before** wrong-arch blocking, so an earlier version-failing repo falls through legitimately. |
| SP-3 | Official vs external, default order (read-only catalog) | Official wins; external version is not compared for selection. Install/full-upgrade never consult external sources. |
| SP-4 | External selected in read-only `search`/`info` catalog | External wins only as explicit selector override in read-only catalog resolution; emit `planner.source.shadowing` naming package, both versions, and source; record origin. CLI mutations reject `--source external|aur` with `policy.source_unsupported` (exit `5`); there is no `install --source external` path. |
| SP-5 | Two enabled external sources, same name (read-only catalog) | Earlier configured external source wins regardless of version; same-name exact-arch/any within one source prefers exact target arch. |
| SP-6 | Binary candidate exists vs AUR same name | Binary candidate wins for `auto`; AUR is never an automatic install fallback in v1 and has explicit `aur` workflow commands. |
| SP-7 | AUR selected via explicit AUR workflow | Node/build unit is `BUILD_FROM_SOURCE` (or `BUILD` action) with pinned `pkgbase`/commit, `requires_review=true`, and valid `pscku.aur.approval.v1` before build; never silently install or substitute a binary. |
| SP-8 | Source disabled, invalid, missing DB, or stale beyond policy | Contributes no candidates; record typed diagnostic. A required official sync DB invalid/missing blocks an official sync transaction rather than being skipped. Stale/missing external/AUR metadata blocks a new plan; no silent stale override. |
| SP-9 | Repository `Usage` excludes Install/Upgrade | Excluded from automatic resolution/upgrade. Explicit `repo/pkg` selector may temporarily permit it under pacman's explicit-repo semantics and records a selector override. |
| SP-10 | Architecture mismatch / exact vs any | `any` is allowed; within one external source exact target-arch beats `any`. Wrong-arch blocks **only** when the selected constraint-satisfying candidate has invalid arch (`planner.arch.invalid`), never silently skipped in favor of a later source after constraint satisfaction. An earlier repo whose candidate fails the version constraint is skipped before arch evaluation and falls through (PREC-02/PREC-09). |
| SP-11 | Provider candidate order | Literal pass spans all eligible sources first; providers ordered by `(source_rank, raw_package_name_bytes, exact_arch_before_any)`. |
| SP-12 | Already installed package upgraded by another source | Do not silently flip origin when per-package origin is pinned/recorded; report blocking `planner.source.origin_change` (CLI `policy.refused`, exit `5`) requiring a new explicit plan/source choice; never auto-accept or use an origin-change consent override. |
| SP-13 | Duplicate package identity within one source | External manifest: duplicate `(name, arch)` or duplicate filename -> integrity error; same-name exact-arch and `any` coexistence is valid. Official repo: duplicate literal name -> integrity error. Never tie-break by version. |
| SP-14 | Ignore/hold policy | `IgnorePkg`/`IgnoreGroup` filter sysupgrade/replacement and dependency candidates with warning-only `planner.dependency.ignored` diagnostics (if no candidate remains, blocking `planner.dependency.missing` -> `dependency.unresolved`); explicit ignored target fails `planner.policy.ignored_explicit` (`policy.refused`, exit `5`) with no override; `HoldPkg` is removal-only: interactive TTY warning/flag `planner.hold.target` proceeds to pacman's preserved HoldPkg prompt; CLI unattended/non-TTY/`--no-input` gate wins before config/planner with `policy.unattended_unsupported` (`5`) including held removals; planner/API noninteractive held removal outside CLI gate emits `planner.hold.refused` -> `policy.holdpkg` (`5`). |
| SP-15 | Explicit source selector | Restricts the searchable list to that source and records the override; it does not mutate host config. |
| SP-16 | Offline/stale snapshot | Mutating plans fail `offline.refused`; read-only/dry-run may use verified cached metadata labeled offline/stale with `fetched_at`/`revision`/`age`; stale/missing external/AUR metadata blocks a new plan. |

`replaces` source scanning is also source-ordered (Section 7.3/8.4). Never compare versions across sources to choose a winner.

### 5.3 Source eligibility filter

A source contributes candidates only if all of the following hold:

1. It is enabled and present in the operation's effective selector list.
2. Its validation state is `VALID` (not invalid/missing/stale beyond policy), and its required trust policy/verification passes. In offline mode, only fully verified cached metadata is usable and is labeled offline/stale; missing/stale external/AUR metadata contributes no candidates and blocks a new plan.
3. For official repositories, `Usage` allows the operation (`Install`/`Upgrade`/`Search` as applicable) or an explicit repo selector override is recorded.
4. For external sources, read-only `search`/`info` catalog resolution requires a verified manifest/repository snapshot current enough for the read-only view; no partial catalog is used from an invalid source. Mutating `install`/`remove`/`upgrade` never include external sources. For v1 manifest identity-only candidates, relation metadata requirements must be satisfiable or resolution fails closed (`planner.external.metadata_unavailable`, mapped to CLI `policy.metadata_unavailable`, exit `5`).
5. Candidate architecture is in `allowed_architectures` or `any`. Architecture filtering happens after constraint satisfaction; a constraint-satisfying selected candidate with invalid arch blocks rather than falling through.
6. Candidate metadata passed strict/validated ingestion and any required fields for the operation are present (`metadata_status` appropriate).
7. Root identity is compatible: a source snapshot acquired for an alternate root cannot authorize host mutation; a host snapshot's installed state/sync DBs belong to the recorded root.

A failed source never causes silent fallback to a lower-trust source; it produces a diagnostic and, if it was required for the request or ambiguity, blocks.

### 5.4 Source selector, origin, and verification rules

- An explicit source selector is an audit-visible override. It is not equivalent to an origin pin: the plan records the selected source but a later operation can still fail with `origin_change` if the installed package's origin differs.
- For installed packages with recorded pscku origin, an upgrade must preserve that origin; if another source would be selected, fail closed `planner.source.origin_change` mapped to CLI `policy.refused` (`5`). There is no origin-change choice/consent override; a new explicit plan is required.
- AUR approval is bound to exact `pkgbase`, exact `commit`, and reviewed `files[{path,mode,sha256}]` hashes/modes from durable state; a new commit is a new candidate requiring review, not an automatic upgrade.
- Source rank/revision/DB/catalog generation, verification provenance (status, manifest/signature digest, trusted signer fingerprints, keyring identity/version, policy/config fingerprints), root identity, and staleness are frozen in the plan and revalidated before execution.
- No secret is stored in snapshot/plan provenance.

## 6. Version and constraint semantics

### 6.1 Representation and validation

- `VersionString` is an opaque validated ASCII byte string. Retain raw bytes for display, identity, state, and constraint matching.
- A derived `ParsedVersion` may expose `epoch` (decimal string), `pkgver`, and optional `pkgrel` (decimal string), with presence flags. Never convert to float/int; handle arbitrarily large epochs/segments.
- Strict ingress validation:
  - package names follow the PKGBUILD set (ASCII alphanumerics plus `@ . _ + -`, not starting with `.` or `-`), byte-exact comparison;
  - dependency/conflict/replaces strings use one operator from `>=`, `<=`, `=`, `>`, `<`, or none, with non-empty name and bound when operator present; reject whitespace, empty bounds, multiple operators, non-ASCII/control bytes;
  - provisions accept only `name` or `name=version`; reject `<`, `>`, `<=`, `>=` in `provides`;
  - `optdepends` split at first `": "` into dependency core + informational description; description never participates in matching;
  - reject empty versions and malformed component syntax for pscku-authored input; for third-party metadata, retain structured `metadata_diagnostics` and do not silently normalize it.

### 6.2 Comparison

- Version comparison MUST match `alpm_pkg_vercmp`/`vercmp` on valid Arch versions. Either delegate to `vercmp`/pacman under `LC_ALL=C` or implement the algorithm and differential-test against upstream vectors plus `vercmptest.sh`.
- Epoch dominates `pkgver`, which dominates `pkgrel`. Missing epoch equals `0:`. Leading zeroes in numeric segments are ignored; numeric segments are not machine-integer bounded.
- **Release-skip rule:** `pkgrel` is compared only when both operands supply one. Thus `1.5-2` compares equal to `1.5`, so `foo>=1.5` matches while `foo>1.5` does not; `foo=1.5-1` does not match `1.5-2`.
- Separator and suffix rules follow `vercmp`: for example `~` is an ordinary separator, not a pre-release marker, and alphabetic suffixes sort older than an ended numeric version. Do not use SemVer logic.

### 6.3 Constraint operators and matching

```text
DependencyConstraint:
  name: PackageName
  op: ANY | EQ | GE | LE | GT | LT
  bound?: VersionString          # absent iff op == ANY

Provision:
  name: PackageName
  version?: VersionString        # present => exact provision "name=version"
```

Matching predicates (mirroring libalpm):

```text
literal_matches(pkg, dep):
    if pkg.name != dep.name: return false
    if dep.op == ANY: return true
    return compare(op=dep.op, vercmp(pkg.version_raw, dep.bound))

provision_matches(prov, dep):
    if prov.name != dep.name: return false
    if dep.op == ANY: return true                       # provision version irrelevant for ANY
    if prov.version is absent: return false              # unversioned provide is NOT a wildcard
    return compare(op=dep.op, vercmp(prov.version, dep.bound))

satisfies(pkg, dep):
    return literal_matches(pkg, dep) or
           any(provision_matches(p, dep) for p in pkg.provides)
```

Consequences:

- An unversioned dependency `foo` matches a literal `foo` or any package providing `foo` (versioned or not).
- A versioned dependency `foo>=1` requires the literal package version to satisfy it, or a provision with `foo=<version>` whose **provision version** satisfies it. A package version `9.9-1` providing `virt=2.0` satisfies `virt>=2.0`.
- Soname-style provides such as `libfoo.so=1-64` are ordinary `name=version` provisions; consumers should use exact `=` constraints and the raw `-64`/`-32` suffix is never normalized away.
- A self-provide/self-conflict on the same package name is validated with a diagnostic; conflict matching skips the package's own name, and repository provider scanning excludes literal-name packages. Do not rely on `satisfies` alone where resolution lookup differs.
- Multiple constraints on the same virtual name (e.g., `virt>=3` and `virt<=4`) are checked independently per libalpm 7.1.0 semantics: two different providers may satisfy them. The planner records a `planner.dependency.split_virtual_constraints` warning when this occurs; there is no caller policy switch in v1.

### 6.4 Upgrade/install comparison against installed state

For each target/selected package with an installed package of the same name:

| Version comparison (`vercmp(candidate, installed)`) | Required action |
|---|---|
| `NEWER` | `UPGRADE` (unless ignored policy blocks). |
| `EQUAL` | No-op for install (`needed` semantics); never reinstall. Explicit `REINSTALL` is not supported in v1 (`planner.action.reinstall_unsupported`). |
| `OLDER` | No downgrade in v1. Explicit/targeted downgrade is blocking `planner.action.downgrade_unsupported` with no helper route; full-upgrade scan warns and does not downgrade. |
| Installed absent | `INSTALL`. |

An installed package already satisfying a dependency is not added to the plan; it satisfies the edge with a diagnostic/provenance fact and does not need to be fetched. Reverse-dependency checks on removals/upgrades must report packages whose dependencies would become unsatisfied (`planner.dependency.reverse_missing`), without auto-removing or auto-upgrading them.

## 7. `provides`, `conflicts`, and `replaces`

### 7.1 Provides and provider selection

- `provides` satisfies dependencies/conflicts but never selects a package by itself as a replacement for an explicit literal name.
- Provider candidate ordering key: `(source_rank, raw_package_name_bytes, exact_arch_before_any)`. `source_rank` already encodes source class and internal order. Package-name comparison is ASCII/C-locale bytewise (`strcmp`), never locale collation and never version.
- Under fixed `REQUIRE_EXPLICIT`: after preferred/selected checks, exactly one provider is chosen; more than one returns `Choice(kind=PROVIDER)`/blocking `planner.provider.ambiguous` with the full ordered candidate list, matched provision facts, installed-name flags (diagnostic only, never an automatic shortcut), and repository/source provenance. Non-interactive unresolved ambiguity returns `choice.required` (CLI exit `5`). A supplied `ResolvedChoice(PROVIDER)` re-resolves deterministically.
- `PACMAN_PARITY` is not a v1 policy selector. Installed-name presence may be displayed as a candidate fact for explanation, but it never auto-selects a provider.
- Ignored candidates are skipped with warning-only structured `planner.dependency.ignored` diagnostics; if no candidate remains the blocking result is `planner.dependency.missing` (`dependency.unresolved`, `4`). For external candidates, provider matching requires `provides` metadata; `IDENTITY_ONLY` external candidates fail closed `planner.external.metadata_unavailable` rather than being assumed to provide nothing or something.

### 7.2 Conflicts

Conflict matching uses the provider-aware `satisfies(other_pkg, conflict_constraint)` predicate (literal or provides), skipping a package compared with itself (`other.name == pkg.name`). External candidates lacking `conflicts`/`provides` metadata fail closed `planner.external.metadata_unavailable` for relation checks.

- **Inner conflicts** (between planned add/upgrade nodes): fail closed `planner.conflict.inner` naming both nodes and the constraint, mapped to CLI `policy.refused` (`5`). There is no `allow_conflict_removal` policy override and no conflict-removal choice/consent path.
- **Outer conflicts** (planned package vs installed package not otherwise removed/replaced): fail closed `planner.conflict.outer` mapped to CLI `policy.refused` (`5`); never prompt-with-no or silently remove. A package is removed only by an explicitly requested separate `REMOVE` target/action (which appears as its own `REMOVE` action); no hidden conflict-removal consent/choice can authorize removal.
- Conflict checks run **after** dependency closure and never cause provider backtracking or repository re-selection. If the selected provider conflicts while another might not, return the blocking conflict and require an explicit new plan/choice; conflicts themselves never prompt.
- `--assume-installed` is not part of the planner contract and must not be used to satisfy real dependencies or mask conflicts.

### 7.3 Replaces and sysupgrade scanning

- `replaces` is evaluated only for `FULL_UPGRADE`/sysupgrade semantics, never for ordinary `INSTALL`/`UPGRADE` and never to satisfy dependencies.
- Match `replaces` entries using **literal** installed package name/version only (`literal_matches(installed, replace)`); a package that merely `provides` the old name is not a `replaces` match.
- **Per-installed-package scan:** iterate installed packages in deterministic raw-name byte order. For each installed package, scan eligible binary sources in `source_rank` order:
  1. **Replacers first:** check all raw matching `replaces` entries in that source before ignore filtering. If matching replacer(s) exist, collect **all** matching replacers in that source (not only one) and **stop scanning later sources for that installed package**. If all raw matching replacers are ignored or declined, record warning `planner.replace.ignored`/`planner.replace.declined` (severity warning; exit `0` if otherwise successful) and stop; do not silently treat the replacement as absent and shop later sources.
  2. **Literal same-name next:** only if the source yielded no matching replacer, look up literal same-name candidate(s) in that source (constraint/architecture rules per Section 8). Compare raw versions: newer and not ignored -> `UPGRADE`; equal -> no-op; older -> warning `planner.version.downgrade_unsupported` and no downgrade. If a literal same-name candidate exists (even equal/older/ignored), **stop scanning later sources for this installed package**.
  3. If the source contains neither a matching replacer nor a literal same-name candidate, continue to the next eligible source.
  4. AUR packages are foreign to pacman sync DBs and are not automatically upgraded by `FULL_UPGRADE`; route AUR upgrades through explicit `aur` review/build workflow. Preserve external origin.
- This yields PREC-03/PREC-04 behavior:
  - **PREC-03:** sysupgrade with multiple repos containing same name: first eligible repo with raw matching replacer or same-name package decides; scan stops; later repos are not checked for a newer version.
  - **PREC-04:** replacer in an earlier repo vs same-name literal in a later repo: earlier repo's raw matching replacer wins; same-name literal in an earlier repo wins over a replacer in a later repo; replacers are checked before literals within each repo.
- A replacement plan contains `REPLACE_ADD`/`REPLACE_REMOVE` actions, preserves explicit install reason where applicable, and requires confirmation; never apply replacement mass-removal silently. A rename migration normally also declares `conflicts` (for ordinary installs) and `provides` (for dependents); the planner does not infer these links from `replaces` alone.
- External candidate `replaces` metadata is unavailable in v1 identity-only manifests; replacement evaluation against an external source fails closed `planner.external.metadata_unavailable` until a verified metadata adapter exists.

## 8. Deterministic candidate selection and resolver algorithm

### 8.1 Ordered resolution procedure

For each target/dependency, validate input, then:

1. Check blocker preconditions (unresolved prior `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` operation for mutation plans; offline mutation refusal `offline.refused`; invalid/missing required official DB for sync operation; malformed request/policy; stale/missing external/AUR metadata for new plan; alternate root mutation policy).
2. Build the ordered eligible source list from selectors and operation scope (official `install`/`UPGRADE`/`FULL_UPGRADE`: official repos in `pacman-conf` order only; read-only `search`/`info` catalog previews may include configured external sources; AUR is excluded from install fallback). Mutating CLI `--source external|aur` is rejected as `policy.source_unsupported` (exit `5`) before resolution; there is no `install --source external` path.
3. **Literal pass across all eligible sources first**, in `source_rank` order:
   - look up all candidates with exact byte-matching package name (`packages_by_name[name]`);
   - split into candidates satisfying the version constraint **first**; if none satisfy the constraint, continue to the next source (constraint failure falls through; arch is not evaluated for non-satisfying candidates);
   - among constraint-satisfying candidates in this source, apply source architecture preference (external same-name exact target arch before `any`; official single-name record);
   - if the selected constraint-satisfying candidate has invalid arch (not target arch/`any`) -> blocking `planner.arch.invalid`; do not silently skip to a later source;
   - check source eligibility/usage/ignore policy and metadata completeness for the operation (external metadata gap -> fail closed);
   - first eligible satisfying literal match wins (`via=LITERAL`, `selection_reason=POLICY_ORDER` or `CONSTRAINT_FALLTHROUGH` if an earlier source satisfied name but not constraint).
4. **Provider pass only if no literal matched**, scanning each source's `packages_ordered` by `(source_rank, raw_name_bytes, exact_arch_before_any)`:
   - skip candidate whose package name equals dependency name or is already excluded;
   - require at least one `provision_matches` (metadata must provide `provides`; missing external metadata fails closed);
   - apply eligibility/hold/ignore handling; wrong-arch/unusable providers are skipped with a diagnostic during provider scan (the blocking wrong-arch rule applies to selected literal/precedence candidates);
   - collect candidates in deterministic order; do not auto-select by installed-name presence;
   - zero candidates -> missing/ignored (`planner.package.not_found`/`planner.dependency.missing`); one -> chosen; many -> `Choice(PROVIDER)`/`planner.provider.ambiguous` (`choice.required` CLI exit `5`) unless a matching `ResolvedChoice` selects one.
5. Record selection provenance, matched provision(s), verification provenance, warnings (shadowed/skipped versions, source order, constraint fallthrough), and diagnostics.

No candidate is selected because its version is highest. Version is only checked for constraint satisfaction and installed/upgrade comparison.

### 8.2 `choose_satisfier` pseudocode

```text
function choose_satisfier(dep, ctx, lookup_kind):
    # lookup_kind = TARGET | DEPENDENCY | EXPLICIT_UPGRADE
    ensure_valid_constraint(dep) else return InvalidMetadata
    ensure_metadata_required_for_operation(dep, ctx, lookup_kind) or return Blocked(planner.external.metadata_unavailable)

    if ctx.operation_needs_official_sync and official_invalid_or_missing(ctx):
        return Blocked(repository.not_found/db.invalid_or_missing, offending_repo)

    sources = eligible_sources(ctx, lookup_kind)   # v1 install/UPGRADE/FULL_UPGRADE: official only; read-only search/info catalog may include external
    if sources empty:
        return Missing(planner.dependency.missing, dep)

    # 1. Literal pass: ALL eligible sources, source_rank order
    for src in sources ordered by source_rank:
        candidates = src.lookup_by_name(dep.name)          # list keyed by (name, arch); official max one name
        if candidates is empty: continue
        satisfying = [c for c in candidates if satisfies_literal_constraint(c, dep)]
        if satisfying is empty:
            continue                                      # constraint failure falls through before arch check
        selected = select_arch_preferred(satisfying, ctx, src)
            # external: exact target arch before any; official: its single record
        if src.invalid_arch(selected, ctx):
            return Blocked(planner.arch.invalid, selected)   # selected satisfying candidate wrong arch
        if not source_usage_allows(src, selected, lookup_kind, ctx):
            continue                                       # or record explicit selector override where permitted
        if ignore_policy_skips(selected, src, lookup_kind, ctx):
            if lookup_kind == TARGET or lookup_kind == EXPLICIT_UPGRADE:
                return Blocked(planner.policy.ignored_explicit, selected)  # policy.refused; no override
            record_diag(planner.dependency.ignored, selected)              # warning skip; not a failure
            continue
        if selected.metadata_has_blocking_errors:
            return Blocked(planner.metadata.invalid, selected)
        return Chosen(selected, via=LITERAL, source=src,
                      reason=(CONSTRAINT_FALLTHROUGH if earlier_source_name_failed_constraint else POLICY_ORDER))

    # 2. Provider pass: only if no literal chosen
    providers = []
    ignored_seen = false
    for src in sources ordered by source_rank:
        if src.kind == EXTERNAL and not src.has_metadata("provides"):
            return Blocked(planner.external.metadata_unavailable, src)
        for pkg in src.packages_ordered:            # name bytes ascending; exact arch before any
            if pkg.name == dep.name: continue
            if pkg.name in excluded_names(ctx): continue
            if not source_usage_allows(src, pkg, lookup_kind, ctx): continue
            if src.invalid_arch(pkg, ctx):
                record_diag(planner.metadata.unsupported_arch, pkg)   # warning skip; provider scan does not fail here
                continue                             # provider scan skips unusable provider
            matched = [p for p in pkg.provides if provision_matches(p, dep)]
            if matched is empty: continue
            if ignore_policy_skips(pkg, src, lookup_kind, ctx):
                ignored_seen = true
                record_diag(planner.dependency.ignored, pkg)          # warning skip; not a failure
                continue
            if pkg.metadata_has_blocking_errors:
                record_diag(planner.metadata.candidate_skipped, pkg)  # warning skip with reason/details
                continue
            providers.append(ProviderCandidate(pkg, src, matched, pkg.installed_name))

    if providers is empty:
        if ignored_seen: return Missing(planner.dependency.missing, dep)  # blocking only here -> dependency.unresolved (4)
        return Missing(planner.dependency.missing, dep)

    if len(providers) == 1:
        return Chosen(providers[0].pkg, via=PROVIDES, matched_provision=providers[0].matched)

    # Fixed REQUIRE_EXPLICIT: installed-name presence is diagnostic only; never auto-select.
    if resolved_choice = matching_choice(ctx, PROVIDER, dep, providers):
        chosen = selected_by_choice(providers, resolved_choice)
        return Chosen(chosen.pkg, via=PROVIDES, matched_provision=chosen.matched,
                      reason=EXPLICIT_CHOICE, choice_id=resolved_choice.choice_id)
    return Ambiguous(planner.provider.ambiguous, dep, providers)  # ordered candidate list; CLI choice.required
```

### 8.3 Dependency closure pseudocode

The resolver tracks packages by package name within a transaction (one version per name), preserves `depends` declaration order, and never backtracks to a different provider after a provider's subtree fails.

```text
function resolve_transaction(req, input):
    validate_request(req, input) or return blocked_plan(errors)
    # Common gates apply to ALL operations including REMOVE, before dispatch.
    check_offline_and_staleness(req, input) or return blocked_plan(...)   # offline.refused for any real mutation
    check_unresolved_operations(req, input) or return blocked_plan(...)  # state.unresolved_operation (5)
    if req.operation == REMOVE:
        return resolve_remove(req, input)             # exact installed names; HoldPkg removal-only
    selected = map[name -> ResolvedNode]         # one version per package name
    edges = []
    diagnostics = []

    # Resolve explicit targets in request order first (preferred set)
    preferred = []
    for target in req.targets:
        choice = choose_satisfier(target.dep, ctx, lookup_kind=TARGET or EXPLICIT_UPGRADE)
        if choice is Blocked/Missing/Ambiguous/ChoiceRequired:
            record diagnostic; return blocked_plan(...)
        action = action_for_target(choice.pkg, req)   # INSTALL or UPGRADE; never REINSTALL/DOWNGRADE
        node = node_for(choice, action)
        if duplicate_conflict(selected, node): return blocked_plan(planner.dependency.duplicate_name)
        preferred.append(node.package_ref)

    # Ensure all preferred target nodes are seeded, then close dependencies in order
    for node in preferred in request order:
        if not add_or_verify_node(node, selected): fail(...)
        if resolve_dependencies(node, ctx, selected, preferred, edges, diagnostics) fails:
            return blocked_plan(diagnostics)     # no provider backtracking

    # FULL_UPGRADE: compute sysupgrade targets/replacements first or merged deterministically
    if req.operation == FULL_UPGRADE:
        sysupgrade_choices = plan_sysupgrade(input, ctx)   # Section 8.4
        # merged in installed-name byte order; includes replacements per Section 7.3
        for choice in sysupgrade_choices:
            if fails(choice): return blocked_plan(...)
            add_or_verify_node(...)
            resolve_dependencies(...)            # failure does not try another provider

    check_relations(selected, edges, input, ctx, req.operation, diagnostics)  # conflicts + replaces
    if any blocking diagnostics: return blocked_plan(...)

    order = detect_cycles_and_order(selected, edges, diagnostics)
    if order is Error: return blocked_plan(...)

    return build_plan(req, input, selected, edges, order, diagnostics)
```

### 8.4 `FULL_UPGRADE` sysupgrade algorithm

```text
function plan_sysupgrade(input, ctx):
    # Advisory plan: expected_after is NOT a fixed pre-refresh target (Section 10.4).
    refresh_baseline = capture_pre_refresh_baseline(input.snapshot, input.installed)
    results = []
    for installed_pkg in input.installed.by_name sorted by raw_name_bytes:
        decided = false
        for src in eligible_binary_sources(ctx, FULL_UPGRADE) ordered by source_rank:
            # FULL_UPGRADE is official-repository only; AUR and external packages are never auto-upgraded
            if src.kind != OFFICIAL: continue
            # 1. Replacers first (literal match only), within this source.
            # Determine raw matching replacers BEFORE filtering ignore policy; any raw
            # match decides/stops this installed package's scan even if all are ignored/denied.
            if src has metadata (else fail closed if replacement needed):
                raw_replacers = [c in src.packages_ordered
                                 where any(literal_matches(installed_pkg, r) for r in c.replaces)]
                if raw_replacers non-empty:
                    accepted_replacers = filter_not_ignored(raw_replacers)
                    if accepted_replacers non-empty:
                        results.add(REPLACE_ADD/REPLACE_REMOVE for accepted_replacers; requires confirmation)
                    else:
                        record_diag(planner.replace.ignored, raw_replacers)   # warning; stops scan
                        results.add(ReplacementSkipped(raw_replacers))         # or planner.replace.declined if declined
                    decided = true
                    break                                  # STOP scan; do not fall through to literal/later source
            # 2. Literal same-name in same source: lookup all same-name records (no version constraint;
            # do NOT prefilter wrong arch), then apply Usage/ignore/arch checks in order.
            candidates = src.lookup_by_name(installed_pkg.name)   # every same-name record; no constraint/arch prefilter
            if candidates non-empty:
                selected = prefer_exact_or_any_else_wrong_arch(candidates, ctx, src)
                    # choose exact/any for normal comparison; keep wrong-arch-only candidate so it blocks below
                if not source_usage_allows(src, selected, FULL_UPGRADE, ctx):
                    record_diag(planner.source.usage_excluded, selected)
                    results.add(Skipped(selected)); decided = true; break
                if ignore_policy_skips(selected, src, FULL_UPGRADE, ctx):
                    record_diag(planner.dependency.ignored, selected)      # warning; stops scan with diagnostic
                    results.add(Skipped(selected)); decided = true; break
                if src.invalid_arch(selected, ctx):
                    results.add(Blocked(planner.arch.invalid, selected))
                    decided = true; break
                cmp = vercmp(selected.version_raw, installed_pkg.version_raw)
                if cmp > 0: results.add(Chosen(UPGRADE, selected))
                elif cmp == 0: results.add(NoOp(selected, diagnostic))
                else: results.add(Warn(planner.version.downgrade_unsupported, selected))
                decided = true
                break                                      # first source containing literal name stops scan
            # neither replacer nor literal in this source -> continue next source
        if not decided:
            results.add(NoCandidate(installed_pkg))        # no upgrade/replacement found
    return results
```

Notes:

- External sources with `IDENTITY_ONLY` metadata cannot be safely evaluated for replaces/conflicts; if the operation would require that metadata, fail closed `planner.external.metadata_unavailable`.
- Replacement consent is required before any replacement mutation; declined replacement is not silently converted into a same-name/later-source upgrade.
- `FULL_UPGRADE` execution refreshes sync DBs inside the helper (`pacman -Syu`), so the pre-refresh plan is advisory and reconciled with refresh-drift rules (Section 10.4).
- Full-upgrade same-name candidates are not prefiltered by architecture: a candidate found by lookup that is otherwise selected but wrong-arch blocks `planner.arch.invalid` and stops the scan; Usage/ignore exclusions stop the scan with their diagnostics. All replacer matches (before ignore filtering) decide/stop the installed package's scan.

### 8.5 AUR build units and split-package resolution

```text
AurBuildUnit:
  pkgbase: PackageBase
  commit_sha: string                    # exact pinned commit
  build_unit_id: string                 # deterministic hash(pkgbase, commit_sha)
  base_metadata: { pkgver, pkgrel, epoch?, arch: [Architecture], depends, provides,
                   conflicts, replaces, build_depends, check_depends, opt_depends, groups }
  split_outputs: [AurSplitOutput]       # sorted by pkgname bytes
  source_files: map[path -> {mode, sha256}]   # reviewed file mode/hash set (must match approval)
  approval_required: true

AurSplitOutput:
  pkgname; version_raw; arch: [Architecture]
  depends; provides; conflicts; replaces; opt_depends; groups  # per-split overrides or inherited base
  metadata_override_flags: object
```

Resolution rules:

- A requested AUR `pkgname` is mapped to its `pkgbase`; one `(pkgbase, commit)` is one **build unit**. Split outputs of the same build unit are built together once.
- Dependencies between outputs of the same base are **internal** edges (`satisfied_via=INTERNAL_SPLIT`) and are not scheduled as separate builds or cross-base install prerequisites; the whole build unit produces all required outputs.
- `build_depends` and `check_depends` (from `.SRCINFO`/base metadata) are represented in the **build graph** for build nodes (separate `BUILD` edges) for validation/diagnostics and ordering; they never become runtime installation dependencies. In v1 the fixed admin-provisioned `bwrap` rootfs must supply required build/check dependencies; unresolved/unmet build/check deps fail closed `planner.build.dependency_unmet` mapped to CLI `build.failed` (exit `1`, details identify dependency/unit) before build. v1 never auto-installs AUR build dependencies into host packages. Build dependency cycles between different build units are blocking `planner.cycle.build`; cycles internal to one build unit are contained in that unit's build step (and surfaced as warning/audit if the base metadata contains one).
- Multi-pkgbase ambiguity: if multiple AUR package bases claim the requested `pkgname`, return an ordered error/`choice.required` result (`planner.provider.ambiguous`/CLI `choice.required`, exit `5`) with candidates ordered deterministically by `(pkgbase_bytes, commit_bytes)`; there is no AUR pkgbase choice override — the user reruns with an explicit `pkgbase`; never auto-pick by version/popularity.
- `aur build` requires a valid `pscku.aur.approval.v1` matching exact `pkgbase`, exact `commit`, and current reviewed `files[{path,mode,sha256}]` modes/hashes; missing required approval -> `planner.review.required` (`review.required`, `5`); explicitly referenced/queried missing approval record -> `planner.review.not_found` (`review.not_found`, `4`); existing mismatched/invalid record -> `planner.review.invalid_approval` (`verification.failed`, `5`); `verify.approval_mismatch` -> `verification.failed` (`5`). Split-output selection is plan/review scope, not an extra approval-record field. `aur build` does not install; `aur install` fails closed `policy.verified_staging_unavailable` in v1.
- AUR build configuration contract: `aur.build.backend` is a closed schema enum `bwrap|nspawn|podman`, default `bwrap`; invalid enum/type or unknown config key is a config error (exit `3`). Valid non-`bwrap` `nspawn`/`podman` are recognized but unsupported in v1 and fail `sandbox.unavailable` (`3`) before build with no unsandboxed fallback. `aur.build.network` defaults to false; effective `true` is rejected with `policy.refused` (`5`) in v1. `install_after_build` defaults to false; effective `true` is rejected with `policy.install_after_build_unsupported` (`5`). Network-enabled builds are permitted only per invocation via `--allow-network` plus explicit interactive TTY confirmation (default no; noninteractive/`--no-input` -> `consent.required`, `5`).

### 8.6 Removal resolution

- `REMOVE` uses exact installed names only. No repository selection, no constraint parsing, no group target, no recursive/no-save flags in v1. Common `check_offline_and_staleness` and `check_unresolved_operations` gates run before operation dispatch, so offline/`offline.refused` (CLI exit `3`) and unresolved `PARTIAL`/`UNKNOWN_NEEDS_REVIEW`/`state.unresolved_operation` (CLI exit `5`) block REMOVE exactly like install/upgrade.
- Every target must exist in `InstalledState.by_name`; missing target is `package.not_found` (CLI exit `4`).
- Reverse-dependency checks report untouched installed packages whose dependencies would become unsatisfied (`planner.dependency.reverse_missing`) without auto-removing/auto-upgrading them.
- `HoldPkg` matches are removal-only protected with explicit precedence: for CLI mutations, the unattended/non-TTY/`--no-input` gate wins before config/planner resolution -> `policy.unattended_unsupported` (CLI exit `5`), including held removals. Planner/API-level noninteractive held-removal evaluation outside the CLI gate emits `planner.hold.refused` mapped to CLI `policy.holdpkg` (exit `5`) before elevation. An interactive TTY removal emits warning/flag `planner.hold.target` and `holdpkg` action/plan flag, proceeds to the helper where pacman's preserved `HoldPkg` prompt (default No) is final; `--yes` cannot pre-answer it. No pre-elevation consent or choice clearance exists for held removals. `IgnorePkg`/`IgnoreGroup` do not apply to removals.
- The plan action is `REMOVE`; helper action maps to `pacman -R -- <exact-names>` preserving `.pacsave` files. `--recursive`/`--no-save` are not accepted v1 CLI flags (`usage.unknown_flag`, exit `2`); internal planner API requests carrying them fail closed as unsupported `planner.action.*` with no helper route (details-only mapping per Section 13.3).

## 9. Dependency graph, cycle detection, and topological ordering

### 9.1 Graph construction

- Nodes: selected install/upgrade/replacement-add packages and AUR build units; removed-only packages are not prerequisites.
- Edges: for each selected package `P` and each dependency `D` in `P.depends` (declaration order), if the satisfier is another selected package `Q`, add edge `Q -> P` (prerequisite → dependent), deduplicated by `(Q, P, kind, raw_constraint)` with first declaration occurrence retained for diagnostics.
- For AUR build units, add separate `BUILD` edges for `build_depends` and `check_depends`; the build graph is evaluated separately from the runtime graph. Same-base split output dependencies are `INTERNAL_SPLIT` edges contained in the build unit, not separate build nodes. A build dependency already satisfied by an installed package needs no build edge, but the built package may still need to be installed before dependent runtime operations.
- Replacement/removal-order edges describe ordering of removal before add where required; they do not create dependency-satisfaction semantics.
- Installed-but-not-changing packages are not graph nodes; dependency satisfaction by them is provenance on the node.

### 9.2 Cycle detection

Use deterministic Tarjan strongly connected components (SCC) over nodes sorted by raw package-name bytes and adjacency lists sorted by node key:

- An SCC with more than one node, or a self-loop, is a cycle.
- **Build graph:** an unresolvable cycle among packages/build units that must be built from source is a blocking `planner.cycle.build` error (fixed policy; no caller switch). Build ordering cannot be scheduled safely. (A cycle whose members are all already installed/satisfied may resolve without build edges.)
- **Runtime graph:** fixed policy `WARN_AND_ORDER` emits `planner.cycle.runtime` per SCC/cycle with members and edges, then groups the SCC into one ordered `PlanGroup` (members sorted by raw package name bytes) — matching pacman/libalpm's tolerance of runtime dependency cycles while making the non-total order explicit. There is no caller `REJECT` selector in v1.
- Cycle diagnostics include the canonical cycle path: start at the lexicographically smallest node name in the SCC, always follow the smallest next-node key, close at the start. This ensures deterministic messages/tests.

### 9.3 Topological order

```text
function detect_cycles_and_order(nodes, edges, diagnostics):
    check build edges SCCs:
        for scc in tarjan(nodes, build_edges):
            if is_cycle(scc): return Error(planner.cycle.build, cycle_path(scc))
    sccs = tarjan(nodes, runtime_edges)             # deterministic node/adj order
    for scc in sccs:
        if is_cycle(scc):
            diagnostics.warn(planner.cycle.runtime, members=sorted_names(scc),
                             cycle_path=cycle_path(scc))
    # Condensation DAG: edge P -> Q means prerequisite P's SCC precedes dependent Q's SCC
    indegree = map[comp -> count of prerequisite components]
    ready = min-priority queue ordered by:
        (min_node_name_bytes_in_comp, comp_id)
    order = []
    while ready not empty:
        comp = ready.pop_min()
        members = nodes_in(comp) sorted by (action_rank, raw_name_bytes)
        order.append(PlanGroup(comp, members, cyclic=len(members)>1 or has_self_loop))
        for next_comp in dependents(comp) sorted by comp_key:
            indegree[next_comp] -= 1
            if indegree[next_comp] == 0: ready.push(next_comp)
    if len(order) != len(sccs): return Error(internal.invariant)
    return order
```

Determinism comes from fixed node/adjacency sorting and the priority queue key. A cyclic group still has an explicit deterministic member order and warning; it is not presented as a valid total dependency order. The plan exposes the graph/edges so callers can display why an order was chosen.

## 10. Transaction stages

The six core stages (plus the AUR-only `review/approval` stage between verify and build) share a plan context, durable intent/journal, and typed outcomes. Stages may be skipped when not applicable (for example `build` for binary-only plans, `fetch/verify` for pure official sync packages handled by pacman), but the stage list in the plan records `NOT_APPLICABLE` with a reason.

| Stage | Purpose | Mutates host? | Required behavior | Failure outcome |
|---|---|---|---|---|
| **1. resolve** | Validate request; freeze caller-acquired snapshot/installed state; select packages; build graph; detect cycles; order; compute plan/context digests | No | Purely read-only/in-memory and deterministic; no network; no cache/state/journal writes; no elevation. Holds official trust/config checks, v1 scope gate, offline/unresolved-operation checks. Mandatory revalidation lives here/at boundary: stale plan -> `planner.plan.stale` (CLI `plan.stale` exit `5`). | `BLOCKED` plan with typed diagnostics; no journal/spawn. |
| **2. fetch** | Acquire pscku-managed artifacts (external-source packages, AUR git/PKGBUILD/source trees, explicit local inputs). Official sync package downloads remain pacman-owned during install. **In v1, artifact-install plans for external/AUR/local fail closed before this stage.** | Cache/temp only, no package system | Respect offline mode; bounded network; temp file same filesystem with `O_CREAT`, `O_EXCL`, `O_NOFOLLOW`; streaming size cap + hash; no partial published bytes; per-source serialization. Official repo packages are not downloaded into pacman's cache or pscku cache as a substitute for pacman download. | `fetch.*` or `policy.verified_staging_unavailable` (deferred); no package mutation; temp discarded; existing verified cache untouched; retry bounded/idempotent. |
| **3. verify** | Verify fetched bytes and provenance before any build/install/privileged handoff | Cache/quarantine/state evidence only | Exact size + SHA-256; detached manifest signature over raw bytes with configured trusted fingerprint; artifact signals/policy as applicable; AUR approval matches exact pkgbase/commit/reviewed file modes+hashes; re-verify cached bytes immediately before use. **v0.3 quarantine boundary (supersedes earlier narrow ordinary verify/read exception):** ordinary cache reads, offline replay, `cache status`, `cache verify`, and `cache prune --dry-run` never quarantine, modify, or delete cache entries/blobs and never write cache/state (`cache status`/`verify` never read state; `cache prune` uses only a bounded read-only state-reference snapshot/shared existing state lock released before cache scanning). Explicit bulk maintenance is `pscku repair --cache-maintenance` (quarantine/usage recompute under exclusive cache maintenance lock + TTY confirmation) or `pscku cache prune` (interactive default-No confirmation; allowlisted deletion of recognized corrupt metadata/symlinks/temp/quarantine/orphans and LRU eviction of valid AUR entries to cap, with leaf revalidation and actual summary); online AUR cache commit may quarantine only a pre-existing corrupt blob at the same digest path under the strict per-blob lock before replacement with the newly verified blob. Never downgrade trust/`SigLevel`. Record verification provenance (status, manifest/signature digest, signer fingerprints, keyring identity/version, policy/config fingerprint). | `verify.*`; no ordinary read/verify quarantine; explicit maintenance/online replacement quarantine only; no package mutation; stale/invalid source fails closed. |
| **4. build** | Build AUR source packages from reviewed input in isolated workspace (`pscku aur build`; separate from planner install) | Workspace/build output only, unprivileged | Requires valid `pscku.aur.approval.v1` tied to exact `pkgbase`+`commit`+`files[{path,mode,sha256}]`; `aur.build.backend` is a closed enum `bwrap\|nspawn\|podman` default `bwrap`: schema-invalid enum/type/unknown key is a config error (`3`), and valid non-`bwrap` `nspawn`/`podman` are recognized but unsupported v1 -> `sandbox.unavailable` (`3`) with fail-closed preflight; fresh workspace/output per attempt; sanitized environment; non-root; effective `aur.build.network` defaults false and `true` is rejected `policy.refused` (`5`); `--allow-network` requires explicit per-invocation interactive TTY confirmation (default no) and is refused noninteractively/`--no-input` (`consent.required`, `5`); effective `install_after_build=true` rejected `policy.install_after_build_unsupported` (`5`); fixed admin-provisioned rootfs must supply build/check deps and unmet deps fail `planner.build.dependency_unmet` -> `build.failed` (exit `1`) with no auto-install; validate outputs as untrusted regular files (expected names/count, no symlinks/escapes, size/digest); copy/stage into content-addressed blob cache atomically. Never use `makepkg --install` or `--syncdeps`; never pass through helper. If required sandbox is unavailable, fail closed `build.sandbox_unavailable` (CLI `sandbox.unavailable` exit `3`) with no unsandboxed fallback. Build never authorizes install. | `build.*`; no package mutation; partial workspace/output quarantined/retained for inspection, never auto-installed; build is not idempotent (new attempt ID on retry). |
| **4a. review/approval (AUR only)** | Present reviewed commit file list/diff in interactive TTY and record durable `pscku.aur.approval.v1` (`pkgbase`, `commit`, ordered `files[{path,mode,sha256}]`, `created_at`) before any build | Durable state (`$XDG_STATE_HOME/pscku/v1/approvals/<approval-key>.json`) only; no package mutation | Non-interactive/`--no-input` cannot create approval; `--yes` rejected on `aur` commands and cannot satisfy review; missing required approval -> `planner.review.required` (`review.required`, `5`); explicitly referenced/queried missing record -> `planner.review.not_found` (`review.not_found`, `4`); existing mismatched/invalid approval (commit/file content/mode/rename/delete/link change) -> `planner.review.invalid_approval` (`verification.failed`, `5`); `verify.approval_mismatch` -> `verification.failed` (`5`); no PKGBUILD sourcing/execution. | `planner.review.required`/`planner.review.not_found`/`planner.review.invalid_approval`; no fetch/build/install. |
| **5. elevate/install** | Apply planned official package actions via pscku's validating privileged helper and pacman | **Yes — package mutation boundary** | **V1 executable scope:** helper closed grammar accepts only `install <target>...`, `remove <name>...`, and `full-upgrade` (no operands); no caller `--noconfirm`, raw flags, paths, `-U`, `--root`/`--dbpath`/`--config`/hook/keyring/cache overrides. AUR/external/local artifact installation fails closed `policy.verified_staging_unavailable` (exit `5`) before fetch/build/elevation/consent. Interactive mutations require TTY; CLI unattended/non-TTY/`--no-input` gate wins before config/planner resolution and fails `policy.unattended_unsupported` (exit `5`), including held removals; `--yes` only confirms a reviewed, revalidated plan bound to `plan_digest`. Alternate-root plans fail `policy.root_override_denied` (exit `5`). Unresolved prior operations block. Revalidate context/plan digests (stale -> `planner.plan.stale`, exit `5`, no elevation). Write-ahead `intent.json` + `SUBMITTING` event durable before helper/pacman launch; acquire per-DBPath transaction gate + durable pin/lease; pass only closed action + validated operands/policy; helper revalidates operands/argv, inserts `--`, invokes pacman with pinned argv/env and `LC_ALL=C`/`--color never`; never pass secrets, user cache paths, or arbitrary flags; never touch `db.lck`; preserve host pacman hooks/scriptlets (`official installs preserve host pacman hooks; future local/AUR/external install blocked until root-owned hook policy enforcement`); observe spawn/exit best effort. | Any failure/exit/signal moves to read-only `VERIFYING`/`record state`; never assume success from exit code; lock contention -> likely `NO_CHANGE_VERIFIED` after verification; partial commit -> `PARTIAL`/`UNKNOWN_NEEDS_REVIEW`; no automatic retry. |
| **6. record state** | Read-only reconcile host state, classify attempt, durably record evidence/provenance/resolution | pscku state/journal only | No package queries while lock present as proof; compare observed installed versions/files/consistency with expected before/after (or pre-state/refresh-drift evidence for FULL_UPGRADE); classify `SUCCEEDED_VERIFIED`/`NO_CHANGE_VERIFIED`/`PARTIAL`/`UNKNOWN_NEEDS_REVIEW`; record immutable events + atomically replaced checkpoint; attach `manual_effect_flags`; failure to write state after host success is a pscku bookkeeping diagnostic, never package failure; next run reconciles from host. Unresolved `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` blocks new mutation plans until an explicit repair/acknowledgment record exists. | State write failure: report warning/error distinct from package outcome; do not rerun pacman solely for bookkeeping; corrupt journal fails closed for new mutations. |

### 10.1 Stage execution order and idempotency

- Stage execution follows the order above; steps inside a stage may be parallelized only when dependencies permit and output ordering remains deterministic. Fetch/verify/build can be per-node idempotent where defined, but install/remove mutations are never parallelized across pscku op attempts.
- A successful resolve is not authorization to mutate; confirmation/consent, TTY requirement, root identity, and (for AUR build) review approval are separate gates. `--yes` approves a reviewed, fully resolved plan digest for this invocation only; it does not satisfy unresolved choices, AUR review, `HoldPkg`, authentication, TTY requirement, offline policy, or security checks.
- Interactive confirmation binds to the displayed `plan_digest`; if the plan changes (re-resolution/choices/drift), `--yes` is no longer valid for the new plan digest and execution must fail `planner.plan.stale` (CLI `plan.stale`, exit `5`) or re-confirm.
- For pure official-repository plans, `fetch`/`verify` may be `NOT_APPLICABLE` in pscku: pacman performs its own download and signature/checksum validation under host policy during the install/upgrade transaction. The plan must not claim those packages were independently verified by pscku. Conversely, any pscku-staged artifact handed to the backend must be re-verified at the trust boundary; pacman's own policy still applies (and in v1 such artifact installation is deferred/fail-closed).
- Official installs preserve and delegate to host pacman hooks/scriptlets; pscku never bypasses hooks with `--dbonly`/`--noscriptlet` and never claims hook effects are proven. Future local/AUR/external installs are blocked until root-owned hook-policy enforcement exists; completed results include `manual_effect_flags` using the fixed token set `hooks`, `scriptlets`, `.pacnew`, `reboot` for unverifiable effects, and hook/scriptlet success is never inferred from pacman exit `0`.

### 10.2 Elevate/install write-ahead, helper grammar, and lock rules

1. Plan must be `RESOLVED`, not stale (revalidate snapshot/config/installed/root identity/policy/keyring/provenance/approvals/choices against `context_digest` and reviewed `plan_digest`), TTY-attested interactive where mutation is required, not alternate-root, already confirmed, and have no unresolved review/approval requirements.
2. Check v1 executable scope: only official `install`/`remove`/`full-upgrade`; reject AUR/external/local artifacts with `policy.verified_staging_unavailable` before fetch/build/elevation; reject unattended/non-TTY/`--no-input` with `policy.unattended_unsupported` (CLI gate wins before config/planner resolution, including held removals; planner/API-level noninteractive held removal outside CLI gate emits `planner.hold.refused` mapped to `policy.holdpkg`, exit `5`); reject alternate root with `policy.root_override_denied`; reject unresolved `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` with `planner.recovery.unresolved_operation` mapped to CLI `state.unresolved_operation` (exit `5`; the prior operation's own classification remains `transaction.unknown`/`transaction.partial` where appropriate).
3. Acquire the per-canonical-`DBPath` package transaction gate (advisory `flock`, fail-fast nonblocking) only after releasing all cache/state/build locks and after interactive prompts/network/build work are complete. Held from the pre-launch pin/intent section through pacman child exit and short post-run reconciliation (cache/state locks may nest only in those short boundary sections and are released before launching pacman).
4. Under the transaction gate, perform the short pin/intent section: acquire shared cache global maintenance lock, then at most one inner lock (durable state lock or a single cache resource lock), release all inner locks before child spawn; write durable pin/lease for any referenced artifacts, immutable intent (operation ID, plan digest, request, context digest, root identity, provenance, artifact digests/approval refs, expected before/after or refresh baseline, helper/argv policy, non-secret environment summary) and `SUBMITTING` event with file+dir `fsync`; release inner locks. `db.lck` is never created/modified/`flock`ed/deleted by pscku; resolve and report its path via pacman configuration and treat presence as a stop condition.
5. Invoke the validating helper/elevation mechanism with a closed request: action `install`/`remove`/`full-upgrade`, validated operands only, no caller `--noconfirm`/raw flags/paths/config/root/dbpath/hook/keyring/cache overrides; helper revalidates grammar/argv and invokes fixed root-owned pacman path with `--`, pinned env, `LC_ALL=C`, `--color never`. Never use a shell or arbitrary command string. If authentication/helper is unavailable, fail closed with an actionable typed error before spawning; no fallback to direct `sudo pacman` or weaker auth.
6. Observe child start/exit/signal best effort; record events; do not send `SIGKILL` or bypass pacman signal handling. A parent death can leave the child/database lock; subsequent recovery must inspect host state and never auto-respawn. Never pass lock fds to children (`O_CLOEXEC`); artifact protection across child lifetime uses durable pins/leases in state, not fd inheritance.
7. Immediately enter verification/reconciliation; `SUCCEEDED_VERIFIED` requires observed postconditions, not `exit 0` (pacman can exit 0 after an interrupted commit, and human error messages can be misleading). After child exit, under the transaction gate, take a short shared cache + durable state critical section to record audit/result and clear/downgrade pins, release inner locks, then release the transaction gate. A crash leaves a safe extra pin (space leak, not data loss) and the kernel releases the flock gate.

### 10.3 AUR review/build/install command alignment

| Command | Behavior in v1 |
|---|---|
| `pscku aur search <query>...` / `pscku aur info <pkgbase-or-pkgname>...` | Read-only AUR RPC metadata only (subject to offline/staleness labels); batched exact lookup for info; no PKGBUILD/makepkg/shell execution; entries never imply review or approval, and missing names fail `package.not_found` (`4`). |
| `pscku aur review <pkgbase> [--commit <full-sha>]` | Interactive TTY only; fetch/parse `.SRCINFO`/tracked files in a controlled workspace, display complete file list and diff for the exact commit, require explicit typed `approve`; creates `pscku.aur.approval.v1` (`pkgbase`, `commit`, ordered `files[{path,mode,sha256}]`, `created_at`) at `$XDG_STATE_HOME/pscku/v1/approvals/<approval-key>.json` where approval-key = sha256(pkgbase + `"\0"` + commit). `--commit` accepts only exact full 40/64-lowercase-hex commits; abbreviated refs/moving branches rejected. Noninteractive/`--no-input` cannot create an approval; `--yes` is rejected on `aur` commands and cannot satisfy review; `--dry-run` is not an `aur review` option. |
| `pscku aur build <pkgbase> [--commit <full-sha>] [--allow-network]` | Requires valid matching `pscku.aur.approval.v1` for exact pkgbase+commit+current reviewed file modes/hashes: missing required approval -> `planner.review.required` -> `review.required` (`5`), explicitly queried/referenced missing record -> `planner.review.not_found` -> `review.not_found` (`4`), existing mismatched/invalid record -> `planner.review.invalid_approval` -> `verification.failed` (`5`), `verify.approval_mismatch` -> `verification.failed` (`5`); non-root, fresh workspace; `aur.build.backend` closed enum `bwrap\|nspawn\|podman` default `bwrap` (invalid enum/type/unknown config key -> config error `3`; valid `nspawn`/`podman` recognized but unsupported v1 -> `sandbox.unavailable`, `3` before build); fixed admin-provisioned rootfs supplies build/check deps and unmet deps fail `planner.build.dependency_unmet` -> `build.failed` (`1`) with no auto-install; effective `aur.build.network` defaults to false and `true` is rejected with `policy.refused` (`5`) in v1; network is allowed only per invocation with `--allow-network` plus explicit interactive TTY confirmation (default no; noninteractive/`--no-input` -> `consent.required`, `5`); effective `install_after_build=true` is rejected `policy.install_after_build_unsupported` (`5`); validates outputs as untrusted regular files; never installs; no unsandboxed fallback; `--dry-run` not an `aur build` option. |
| `pscku aur install <pkgbase>` | Separate explicit step, never implied by `aur build`; v1 fails closed `policy.verified_staging_unavailable` (CLI exit `5`) before any fetch/build/elevation; never installs from user cache/local path or passes package files to root. |

No `makepkg --install`, `--syncdeps`, or `install_after_build=true` path exists in v1. Approval records live in durable state (`$XDG_STATE_HOME/pscku/v1/approvals/<approval-key>.json`) and are invalidated by any commit/file content/mode/rename/delete/link change or missing commit. All `aur` commands reject `--root` and `--source` with `usage.unsupported_flag` (`2`) and never run as root (`policy.root_execution_denied`, `5`).

### 10.4 Full-upgrade advisory plan and refresh-drift reconciliation

`FULL_UPGRADE` maps to `pacman -Syu` semantics: the helper refreshes sync databases and upgrades in one child invocation. Therefore a fixed pre-refresh `expected_after` is invalid:

- `expected_before` records the pre-execution installed state and pre-refresh sync DB baseline.
- `expected_after` is `null` for `FULL_UPGRADE`; the plan contains an **advisory** pre-refresh target list and `refresh_baseline`:
  ```text
  RefreshBaseline:
    installed_snapshot_id: string
    pre_refresh_sync_db_generation: [{repo, db_digest, mtime}]
    advisory_targets: [{name, from_version, to_version, source}]   # advisory only, not a postcondition
    refresh_generation_policy: "ADVISORY_DRIFT_AWARE"
  ```
- After the child exits and locks are released (or on recovery), record read-only evidence: installed state (`pacman -Q`/`-Q --`), sync DB generation (`pacman-conf` paths + DB digest/mtime), `pacman -Qu` pending upgrades, `-Dk` consistency, `db.lck` lstat, and observed child status. Compare against `expected_before` and pre-refresh baseline.
- **Refresh-generation drift rules:** a post-refresh sync DB generation different from the pre-refresh plan snapshot, or package versions differing from the advisory pre-refresh targets, is recorded as `refresh_generation_drift=true` and is **not by itself** evidence of failure. Classification:
  - `SUCCEEDED_VERIFIED`: observed host evidence supports coherent completion — db.lck absent, read-only queries consistent, `-Dk` OK (or no contradictory evidence), child observed exited 0 (or evidence shows completed upgrade), and either observed installed state matches the refreshed sync targets or all remaining `-Qu` differences are explained by refresh-generation drift (current sync DB generation differs from plan snapshot, no mixed partial state relative to pre-state). Attach `manual_effect_flags` using the fixed token set (`hooks`, `scriptlets`, `.pacnew`, `reboot`) and a refresh-drift warning.
  - `NO_CHANGE_VERIFIED`: observed installed state equals pre-state and evidence indicates no package change occurred (e.g., lock/prepare/pre-hook failure).
  - `PARTIAL`: observed mixed evidence not explained by refresh drift — e.g., some pre-state packages changed while others remain at pre-state with no coherent refreshed target, or refresh succeeded but intended upgrade failed and host shows partial/mixed state, or `-Dk`/`-Qk` contradictions.
  - `UNKNOWN_NEEDS_REVIEW`: `db.lck` present, child fate unknown, queries fail/permission-denied, journal corrupt/insufficient, or contradictory evidence.
- Never claim precomputed exact target certainty for `FULL_UPGRADE`; dry-run uses existing sync DBs without refreshing and labels their age/staleness with a stale warning. A failed full upgrade after refresh is reported as failure/partial and requires resolution (completion/preview/re-plan) before unrelated operations; no standalone `-Sy` workaround.

## 11. Dry-run and preview output

### 11.1 Semantic contract and snapshot boundary

`dry_run=true` (CLI `--dry-run`) executes only stage `resolve` over a caller-acquired frozen snapshot:

- **Snapshot acquisition is caller-owned before `resolve`.** The CLI/command layer acquires the snapshot before invoking the pure planner:
  - CLI online dry-run may perform read-only metadata requests into an in-memory snapshot; it must not write cache, state, or journal files, and must not fetch package artifacts.
  - CLI offline dry-run uses only verified cached metadata/results, labeled offline/stale with `fetched_at`, source revision/commit, and `age_seconds`; missing/stale external/AUR metadata blocks a new plan (no silent stale override). `upgrade --dry-run` uses existing sync databases without refreshing and emits a stale-DB warning with DB age.
  - The planner `resolve` and dry-run perform **no network, no fetch, no build, no elevation, no privilege escalation, no package mutation, and no cache/state/journal writes or locks**.
- validate request/policy/root/offline/unresolved-operation rules; resolve sources/dependencies/relations/graph/order; produce the full `TransactionPlan` and plan digest;
- report planned stages as `PLANNED`/`NOT_APPLICABLE`/`BLOCKED_DEFERRED` with predicted artifacts/approvals, not as completed actions; AUR/external/local artifact installs show stage 5 `BLOCKED_DEFERRED` with `policy.verified_staging_unavailable`;
- if resolution is blocked, the CLI envelope is `ok:false`, `data:null`, with diagnostics in `error.details` (Section 13.3), and nothing is executed;
- a dry-run plan is not authorization to skip validation/confirmation later; execution must re-resolve or validate the reviewed `plan_digest` (`--plan-digest <sha256>` exact `sha256:<64 lowercase hex>`) and `context_digest` against current state, or fail `plan.stale` (exit `5`) with no elevation. On `--dry-run`, `--plan-digest` (if supplied) compares against the newly resolved dry-run plan and fails `plan.stale` on mismatch.

Dry-run is not `pacman --print`: pscku's planner may include dependencies/provides/actions beyond pacman print output, and neither guarantees commit success. The preview must always carry the caveat that hooks, scriptlets, `.pacnew`, disk space, file conflicts at commit time, and mirror/target drift remain possible.

### 11.2 Human and machine preview content

Human preview (stdout) should show, deterministically:

- operation, target list, plan status/digest, snapshot/root/config/policy/keyring provenance summary, offline/staleness markers;
- ordered groups/actions: action verb (`install`/`upgrade`/`remove`/`replace`/`build`), package name, old→new raw versions, source (`repo/name`, `external:<id>`, `aur:<pkgbase>@<commit>`), reason (`explicit`, `dependency of X`, `replace of Y`), verification status; read-only `search`/`info` results include `arch` for each distinct `(name,arch)` record;
- provider/conflict/replace decisions with alternatives/ambiguity details and required choices;
- stage plan: what would be fetched/verified/built/installed/recorded, required approvals/review, TTY requirement, v1 blocked/deferred reasons, manual-effect flags;
- warnings and blocking errors on stderr (human mode) with hints; `--json` puts structured diagnostics in the envelope.

Machine preview (`--json`) MUST use the canonical `pscku.output.v1` envelope from `cli-contract.md` §7.2/§7.3. Mutation dry-run `data` includes `dry_run: true`, `operation`, `plan_digest` (`sha256:<64 lowercase hex>`), `requires_confirmation`, `requires_review` (`false` for official v1 install), `changes` (`install`/`upgrade`/`remove` arrays of `PackageChange`/`UpgradeChange`), `manual_effect_flags` (fixed token set `hooks`, `scriptlets`, `.pacnew`, `reboot`), `freshness`, and an optional bounded `plan` object of `pscku.plan.v1` details inside `data`. Blocked/failure results MUST be `ok:false`, `data:null`, with diagnostics in `error.details`.

Illustrative dry-run success shape:

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "install",
  "data": {
    "dry_run": true,
    "operation": "install",
    "requires_confirmation": true,
    "requires_review": false,
    "plan_digest": "sha256:<64 lowercase hex>",
    "changes": {
      "install": [
        {
          "name": "example",
          "version": "1.2.3-1",
          "source": {"kind": "official", "id": "extra"},
          "action": "install"
        }
      ],
      "upgrade": [],
      "remove": []
    },
    "manual_effect_flags": ["hooks", "scriptlets", ".pacnew", "reboot"],
    "freshness": [],
    "plan": {
      "schema": "pscku.plan.v1",
      "status": "resolved",
      "context_digest": "sha256:<64 lowercase hex>",
      "root_identity": {
        "kind": "host",
        "root_path": "/",
        "db_path_canonical": "/var/lib/pacman",
        "cache_dir_canonical": "/var/cache/pacman/pkg",
        "db_lock_path_canonical": "/var/lib/pacman/db.lck",
        "hook_dirs": ["/etc/pacman.d/hooks", "/usr/share/libalpm/hooks"],
        "allows_host_mutation": true,
        "root_fingerprint": "sha256:<64 lowercase hex>"
      },
      "stages": [
        {"name": "resolve", "status": "complete"},
        {"name": "fetch", "status": "not_applicable", "reason": "official packages are pacman-owned"},
        {"name": "verify", "status": "not_applicable", "reason": "official packages are pacman-owned"},
        {"name": "build", "status": "not_applicable", "reason": "binary sources only"},
        {"name": "elevate_install", "status": "planned", "requires_elevation": true},
        {"name": "record_state", "status": "planned"}
      ]
    }
  },
  "error": null,
  "warnings": []
}
```

Canonical public JSON serialization for optional `data.plan` / plan details uses lowercase `snake_case` enum values and stage names, with an explicit mapping from internal uppercase Go enums: status `RESOLVED|BLOCKED` -> `resolved|blocked`; execution disposition -> `executable_v1|blocked_deferred_verified_staging`; root kind `HOST|ALTERNATE_ROOT` -> `host|alternate_root`; stage names `RESOLVE|FETCH|VERIFY|AUR_REVIEW|BUILD|ELEVATE_INSTALL|RECORD_STATE` -> `resolve|fetch|verify|aur_review|build|elevate_install|record_state`; stage status `COMPLETE|PLANNED|NOT_APPLICABLE|BLOCKED_DEFERRED` -> `complete|planned|not_applicable|blocked_deferred`; node actions/reasons and other public enums likewise serialize lowercase snake_case. Blocked/failure results are never returned as a successful `data.plan`.

Blocked/failure shape (including deferred artifact install and stale plan):

```json
{
  "schema": "pscku.output.v1",
  "ok": false,
  "command": "install",
  "data": null,
  "error": {
    "code": "policy.verified_staging_unavailable",
    "message": "verified privileged staging is unavailable for artifact installation in v1",
    "details": {
      "operation": "install",
      "plan_status": "BLOCKED",
      "diagnostics": [
        {
          "severity": "error",
          "code": "policy.verified_staging_unavailable",
          "stage": "elevate_install",
          "message": "AUR/external/local artifact installation is deferred in v1",
          "details": {"execution_disposition": "blocked_deferred_verified_staging"},
          "retryable": "none"
        }
      ]
    }
  },
  "warnings": []
}
```

Exit behavior follows `cli-contract.md` and Section 13.3: success `0`, blocked/failure `ok:false data:null` with `error.details.diagnostics` and mapped exit family (`2` usage, `3` environment/offline/source unavailable, `4` not found/dependency unresolved/review not found, `5` policy/consent/review/choice/verification/stale-plan/unattended/source-unsupported/unresolved-operation, `1` transactional/runtime, `130` CLI interrupted before an unresolved mutation). The planner returns typed diagnostics and mappings; the CLI layer emits numeric exits.

### 11.3 Offline/staleness labeling

- Every offline/cached result and any stale result includes `offline: true` and/or `stale: true` plus `fetched_at`, source `revision`/commit, and `age_seconds` (CLI `freshness` `DataFreshness` fields) in plan/snapshot provenance and JSON plan details (and warnings where user-visible).
- Stale/missing external/AUR metadata blocks a new plan (`planner.source.stale`/`.missing` mapped to CLI `source.unavailable`/`offline.metadata_unavailable`, exit `3`; missing offline metadata/artifacts `offline.metadata_unavailable`/`source.unavailable`, exit `3`); there is no `--allow-stale` or silent stale override.
- Official upgrade dry-run uses existing sync databases and emits a stale warning with DB age/mtime; it never refreshes or runs `-Sy`.
- Any locally requested mutation in offline mode fails closed `offline.refused` (CLI exit `3`) before consent/elevation/fetch; read-only search/info/list/doctor and dry-run remain available where cached/verified data exists.

## 12. Partial failure, idempotency, rollback, and journal design

### 12.1 Atomicity boundary

| Layer | pscku can make atomic? | Rule |
|---|---|---|
| Plan/diagnostics computation | Yes (pure in-memory snapshot) | Pin snapshot/config/installed/root/policy/keyring/provenance digests; revalidate before execution; stale plan requires re-resolution (`plan.stale` exit `5`). |
| Fetched artifact publication | Yes per artifact | Temp same-dir with `O_CREAT`, `O_EXCL`, `O_NOFOLLOW` -> verify -> `fsync` file -> atomic `rename` -> `fsync` directory; partial temp never visible/usable. |
| Journal intent/event/checkpoint | Yes per record | Immutable intent/events + atomically replaced checkpoint; `fsync` file and containing directory; failure fails closed before spawn. |
| pscku caches/state metadata | Yes | Temp+verify+fsync+rename+dir fsync; no in-place JSON rewrite; corrupt records quarantined/reported. |
| AUR build attempt | No (new attempt) | Fresh workspace/output per attempt; outputs treated as untrusted until validated; no auto-install of partial output; approval+sandbox required. |
| pacman download/prepare/commit, hooks, scriptlets | **No** | Sequential non-atomic external mutation; may stop midway; no undo; verify host after. |
| pscku state + pacman DB jointly | **No** | Cross-system ordering only: durable pscku intent -> external mutation -> read-only verification -> durable pscku result. |

### 12.2 Journal layout and records

Use the private user-owned durable state root `$XDG_STATE_HOME/pscku/` (default `$HOME/.local/state/pscku/`, mode `0700`, files `0600`, local filesystem supporting atomic rename/fsync/flock):

```text
$XDG_STATE_HOME/pscku/v1/
  ops/<operation-id>/
    intent.json                    # create-once durable write-ahead intent
    events/<seq-zero-padded>.json  # immutable numbered events, seq contiguous from 1
    checkpoint.json                # atomically replaced derived summary; rebuildable from events
  approvals/<approval-key>.json   # pscku.aur.approval.v1; approval-key = sha256(pkgbase + "\0" + commit); mode 0600
  consents/<consent-ref>.json     # pscku.consent.v1 (AUR_BUILD_NETWORK|CONFIRM_MUTATION|SOURCE_REMOVE); mode 0600
  sources/<id>.json                # accepted external revision/hash rollback state
  locks/state.lock
  locks/build-<sha256(pkgbase)>.lock
  locks/pacman-txn-<sha256(canonical DBPath)>.lock
```

Approvals and consent records are durable state under private `0700` directories with `0600` files, retained with operation evidence, never cache-GC'd, and removed only by explicit deletion/reset policy; corrupt state fails closed. Operation IDs are random opaque safe filenames validated against `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, never derived from package names; malformed ids are `usage.invalid_argument` (`2`) and a well-formed id with no matching operation/journal for `repair --acknowledge-operation` fails `planner.recovery.operation_not_found`/CLI `state.operation_not_found` (exit `4`). A retry creates a new `operation-id` with `retry_of` pointing to the prior attempt and a fresh plan.

Minimum `intent.json` content:

| Group | Fields |
|---|---|
| Envelope | schema version, operation_id, created_at UTC, optional retry_of/parent_operation_id |
| Intent | operation kind, targets/plan digest, request digest, context digest, catalog/snapshot/config/installed/root identity digests, policy/keyring fingerprints, source/verification provenance, expected before/after (expected_after null/advisory for FULL_UPGRADE), refresh_baseline for FULL_UPGRADE, warnings/manual flags |
| Artifacts/approval | content digests/sizes for pscku-managed artifacts, approval refs (AUR pkgbase+commit+file modes/hashes; consent refs), source revision, durable pins/leases |
| Handoff | elevation mode, helper/protocol version, closed action vocabulary/argv policy, TTY attestation, non-secret environment policy |
| Expectations | observable postconditions, refresh-drift rules for FULL_UPGRADE, unobservable/manual effect flags (hooks/scriptlets/.pacnew/reboot) |

Mandatory events (aligned with recovery-model): `PLANNED` (if saved), `STAGED`, `AUTHORIZED`, `SUBMITTING`, `RUNNING_STARTED`/`LAUNCHED`, `CHILD_EXITED`/`CHILD_SIGNALED`/`CHILD_LOST`, `VERIFICATION_STARTED`, `VERIFICATION_EVIDENCE`, `CLASSIFIED`, `CLEANUP_STARTED`/`CLEANUP_DONE`, `RESOLUTION_RECORDED` (including explicit repair/acknowledgment records with actor/time/evidence). Events record only observed facts, never claim host results pscku did not observe. `checkpoint.json` caches last_seq/phase/classification; recovery replays immutable events and reports/rebuilds a stale checkpoint; gaps/duplicates/corrupt events fail closed. Unresolved `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` operations are summarized in `CatalogSnapshot.unresolved_operations` and block new mutation plans until an explicit repair/acknowledgment record exists.

Write discipline for every durable write: reload/validate sequence under short state lock; create temp in same directory exclusively; write/check all errors; fsync temp; atomic rename (create-once where applicable); fsync containing directory; release lock. Any `EIO`/`ENOSPC`/`EDQUOT`/`EXDEV`/unsupported directory sync fails the transition and forbids spawn.

### 12.3 Idempotency rules

| Work item | Idempotent? | Rule |
|---|---|---|
| Plan resolution / read-only queries / reconciliation | Yes as observation | Recompute from current snapshot/state; never use stale query as proof of a new operation. |
| Journal append for same op/seq/kind | Yes if identical | Compare-and-set by op/seq; duplicate identical write harmless; conflicting sequence/content fails closed. |
| Checkpoint rebuild | Yes | Derived from immutable events; history never rewritten. |
| Artifact fetch/stage | Yes by digest/size/signature | Reusing verified cache still re-verifies bytes; transport retry bounded and only for immutable bytes; partial temp files discarded/quarantined. |
| Build attempt | **No** | New attempt ID/workspace; never reuse partial outputs or auto-install; approval+sandbox required. |
| Install/upgrade/remove/full-upgrade mutation | **No** | Do not replay after uncertain outcome; re-plan from observed host state and confirm as new operation. Local/AUR/external package-file installation is deferred. |
| `pacman --needed` install | Partially | Equal installed version skips target, but other targets/dependencies/hooks/scriptlets may still run; not a retry primitive. |
| Duplicate operation submission | Idempotent lookup only | Return existing busy/status/terminal result; never spawn a second child for same operation ID. |
| Pscku state reconciliation/provenance | Yes | Merge observed facts idempotently; preserve prior evidence; never overwrite failure/unknown with success. |

### 12.4 Rollback policy vs compensation

**No package rollback is provided or promised.** pscku cannot reverse pacman's in-place file extraction/removal, direct local-DB writes, replaced/removed old files, or hook/scriptlet side effects. There is no undo/redo log or snapshot. Downgrades/restores from cache/archive/VM snapshot are outside v1's planner/helper scope and would be separate administrator operations with explicit risk and confirmation, not automatic rollback.

What pscku *does* compensate/rollback:

- discard or quarantine unverified temp/partial downloads, failed build outputs, and unreferenced artifacts;
- preserve old whole JSON state/checkpoint when an atomic replace fails before rename (old or new record remains valid);
- leave `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` evidence intact and block new mutations until explicitly resolved/acknowledged;
- propose a forward-repair plan (reinstall/complete upgrade/fix hook) as a new operation requiring confirmation, preserving prior attempt as `retry_of` evidence.

### 12.5 Partial-failure scenarios

| Failure point | Expected journal/state | Required behavior |
|---|---|---|
| Resolve fails (missing dep/ambiguity/conflict/cycle/unresolved prior op/offline) | No durable mutation record required; blocked plan/diagnostics | No fetch/build/install; return typed error; user can adjust selection/choices and replan. |
| Fetch network/size/disk error | No package mutation; temp partial discarded; attempt may be recorded as staged/fetch evidence | No artifact published; typed `fetch.*`; retry only idempotent fetch with bounds; no install. |
| Verify mismatch/signature failure | No ordinary read/verify quarantine or cache/state write (v0.3); content corruption is a miss/refetch online or `offline.metadata_unavailable` offline; no package mutation. Explicit `pscku repair --cache-maintenance` quarantines and `cache prune` deletes allowlisted items; online AUR commit may quarantine a pre-existing corrupt blob at the same digest under the strict per-blob lock before replacement. | Typed `verify.*`; never pass bytes to build/backend; do not weaken signature policy; report stale/refresh/trust action. |
| Build failure/timeout/kill | Workspace/output partial retained/quarantined; no package mutation | Typed `build.*`; build not retried automatically; user can review/fix and start new attempt; sandbox failure fails closed. |
| Elevation/auth denied or helper unavailable | Durable `SUBMITTING` only if already written; no child spawned if pre-exec failure | Fail closed with actionable error; no fallback to direct `sudo pacman`; reconcile/record `NO_CHANGE_VERIFIED` or appropriate state. |
| V1 deferred artifact install (AUR/external/local) | No durable mutation record required for refusal | Fail closed `policy.verified_staging_unavailable` before fetch/build/elevation/consent; preview shows `BLOCKED_DEFERRED`. |
| Unattended/non-TTY mutation | No durable mutation record required for policy refusal | Fail closed `policy.unattended_unsupported`; no elevation/mutation. |
| Pacman lock busy / `db.lck` present | No package change by this attempt; `db.lck` untouched | Report lock/path and operator guidance; after verification classify `NO_CHANGE_VERIFIED` (with lock cause); never delete lock, never `-Sy` workaround, no auto-retry. |
| Prepare/hook `AbortOnFail` failure before package changes | `NO_CHANGE_VERIFIED` for package state after verifying; hook side-effect flag possible | Report hook/prepare failure; do not bypass hooks or claim hook side effects undone. |
| Commit fails after some packages; `PARTIAL` | Some nodes changed, some not; journal `VERIFYING -> PARTIAL` | List observed vs expected per node; propose new forward-repair plan; no automatic retry/rollback. |
| Pacman exited 0 but interrupted/partial/hooks failed | Journal must reach `VERIFYING`; exit status insufficient | Reconcile installed versions/files/DB consistency; classify from evidence; mark manual/external effect flags; never claim complete success from exit 0. |
| `-Syu` refresh succeeds and drift/target change occurs; upgrade completion evaluated | Journal records pre-state + refresh baseline + post evidence | Classify per Section 10.4: coherent completion with refresh drift -> `SUCCEEDED_VERIFIED` + drift flag; mixed incoherent -> `PARTIAL`; insufficient/lock/query error -> `UNKNOWN_NEEDS_REVIEW`; never PARTIAL solely because refreshed repo targets differ from advisory plan. |
| `-Syu` refresh succeeds but upgrade fails (no coherent completion) | New sync DBs, old/mixed packages; `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` | Require completing full upgrade before unrelated package operations; new plan from current state; no standalone `-Sy` workaround. |
| Commit succeeded, pscku state write fails | Host changed; journal transition failed; event/checkpoint may lag | Report bookkeeping diagnostic distinct from package outcome; reconcile from host next run; do not rerun pacman solely for bookkeeping. |
| Crash after durable intent before/during spawn | `SUBMITTING`/`RUNNING`; child fate unknown | On recovery check `db.lck` and read-only host state; presence/unknown -> `UNKNOWN_NEEDS_REVIEW`; no auto-respawn; stale lock handled only by administrator after verifying no package manager active. |
| Unresolved operation blocks new mutation | Snapshot carries `unresolved_operations`; journal/checkpoint preserved | New mutation plan fails closed with CLI `state.unresolved_operation` (`5`) until explicit `pscku repair` acknowledgment/repair record; prior operation's own classification remains `transaction.partial`/`transaction.unknown_needs_review` (`1`); dry-run/read-only may show warning/evidence; never auto-clear/overwrite evidence. |
| Corrupt/gapped journal or unreadable state | Fail closed; preserve/quarantine; no new package mutations | Explicit doctor/recovery inspection; never silently reset/overwrite evidence; read-only host queries remain available. |

### 12.6 Locks, pins, and concurrency

Follow the `pacman-locking.md` protocol exactly:

- **Lock inventory/paths (user-private `0700`, lock files `0600`, `flock(2)`, `O_NOFOLLOW|O_CLOEXEC`):**
  - cache global maintenance: `$XDG_CACHE_HOME/pscku/v1/.lock` — shared for normal cache operations/active consumers; exclusive only for GC/recovery/reset;
  - cache resource locks: `$XDG_CACHE_HOME/pscku/v1/locks/{source,entry,blob,budget,git}-<key>.lock` — exclusive, short, at most one at a time. **Narrow documented exception:** the per-source refresh lock `locks/source-<id>.lock` may be held across a single source refresh fetch/verify/commit (bounded by source refresh), matching `cache-offline.md`; all other cache-resource/blob/budget locks stay short and are never held across network/build/pacman child;
  - durable state lock: `$XDG_STATE_HOME/pscku/v1/locks/state.lock` — exclusive, very short (reload-validate-mutate + temp/fsync/rename); never held across prompts/network/pacman;
  - build gate: `$XDG_STATE_HOME/pscku/v1/locks/build-<sha256(pkgbase)>.lock` — exclusive held only while building that pkgbase; standalone top-level gate; never held across privileged install or transaction gate;
  - package transaction gate: `$XDG_STATE_HOME/pscku/v1/locks/pacman-txn-<sha256(canonical DBPath)>.lock` — exclusive, fail-fast nonblocking; outermost mutation gate, held from pre-launch pin/intent through pacman child exit and short post-run reconciliation; not a substitute for pacman's `db.lck`; per-user/state-root only.
- **Canonicalization:** canonicalize `DBPath` the same way for `/var/lib/pacman` and symlink/trailing-slash variants before hashing; use SHA-256 keys for paths derived from DBPath/pkgbase.
- **Ordering/release:** acquire cache global maintenance (shared) first, then **at most one** inner lock (a cache resource lock **or** the durable state lock) and release it before taking another inner lock; release **all** global/state/ordinary cache-resource/blob/budget locks before interactive prompts, network waits, builds, and launching pacman. Exception: `locks/source-<id>.lock` may be held across that single source's refresh fetch/verify/commit only; it is never held across unrelated network/build/pacman work. Acquire the package transaction gate only after releasing every cache/state/build lock (including source refresh locks); while holding it, only short nested shared-cache+one-inner pairs for pre-launch pin/journal or post-run reconciliation are allowed, and they are released before invoking pacman. Build gate is acquired with no cache/state/transaction lock held; never acquire transaction gate while holding a cache/state lock or together with build gate. Transaction/build lane rules and pins are otherwise unchanged.
- **Pin/lease handoff:** before pacman launch, under shared cache + state lock write a durable pin/lease for referenced artifact digests, write/fsync journal intent, release inner locks, then invoke pacman while holding only the transaction gate. GC under exclusive maintenance observes pins and cannot evict referenced artifacts. Crash leaves a safe extra pin; clear/downgrade only after verifying no unresolved op/active child references it.
- **No lock while prompting/planning:** confirmations/previews occur before acquiring build/transaction gates; pins/launch intent are written in the short pre-launch critical section after confirmation and after acquiring the transaction gate.
- **Never touch `db.lck`:** pscku never creates, opens, `flock`s, waits on, or deletes pacman's `<DBPath>/db.lck`; at most no-follow `lstat` preflight/report resolved path. Presence is a stop condition with administrator guidance. A free pscku lock never proves pacman child is gone; check host state/lock before recovery mutation.
- **Contention/errors:** bounded waits for short locks (`2s` default with injected clocks; fail-fast for transaction/build gates); typed busy/unavailable errors (`environment.lock_busy`/`environment.state_unavailable` mapped per Section 13.3); never delete persistent lock files or auto-break stale locks; no blocking `flock` without `LOCK_NB`/deadline; unsupported filesystems fail closed.
- **Duplicate mutations:** two pscku mutations from same state root/DBPath serialize on transaction gate; second fails busy (or bounded wait); no second pacman spawn, no journal overwrite.

### 12.7 Unresolved operation, `repair`, and recovery block

- A prior operation classified `PARTIAL` or `UNKNOWN_NEEDS_REVIEW` (from the same state root/transaction-gate scope) is recorded in the durable journal/checkpoint and surfaced as `unresolved_operations` in `CatalogSnapshot`. Its own terminal diagnostic/classification remains `transaction.partial`/`transaction.unknown`/`transaction.unknown_needs_review` as evidence.
- New mutation plans (`INSTALL`/`UPGRADE`/`REMOVE`/`FULL_UPGRADE` real execution) MUST be blocked while any such operation remains unresolved: diagnostic `planner.recovery.unresolved_operation` mapped to CLI `state.unresolved_operation` (exit `5`) with operation ID/classification/evidence references and guidance to `pscku doctor`/`pscku repair`.
- **v0.3 supersession:** ordinary cache reads, offline replay, `cache status`, `cache verify`, and `cache prune --dry-run` never quarantine, modify, or delete cache entries/blobs and never write cache/state; `cache status`/`verify` never read state, while `cache prune` (real and `--dry-run`) takes only a bounded read-only state-reference snapshot (shared existing state lock only, released before cache scanning) and never modifies state. Content corruption with valid layout is an online miss/refetch or offline `offline.metadata_unavailable`; unsafe layout fails `environment.permission`. Explicit cache lifecycle is `pscku repair --cache-maintenance` under the exclusive cache-maintenance lock + interactive TTY confirmation (removes only known pscku-owned temp/orphan entries/workspaces, recomputes cache usage from real files, quarantines corrupt pscku cache entries/blobs with reason records; accepts legacy+new AUR entries with strict new aur-rpc metadata/bounds and legacy v0.2 tolerance, fails closed on unsafe existing locks, protects blobs/entries referenced by unresolved operations/active pins/leases/source state, never evicts to cap) and `pscku cache prune` (interactive default-No confirmation; closed allowlists including production 8-hex and legacy 4-hex cache quarantine plus repair `q-<16hex>`; leaf revalidation before unlink with `plan_changed` drift abort and actual summary; LRU eviction only of valid AUR entries to cap). Online AUR cache commit may quarantine only a pre-existing corrupt blob at the same digest path under the strict per-blob lock before replacement with the newly verified blob; no ordinary read/verify path quarantines. Neither path touches pacman cache/DB/locks/keyring/package files or durable state/approvals/consents/keyrings/workspaces/git/`usage.json`; `repair --cache-maintenance` failures use `cache.*`/`io.error` -> `state.corrupt`/`io.error`/`runtime.error` exit `1`. `<operation-id>` grammar is `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`; malformed ids are `usage.invalid_argument` (`2`), and a well-formed missing id fails `planner.recovery.operation_not_found`/CLI `state.operation_not_found` (exit `4`). The `RESOLUTION_RECORDED` record (actor/time/evidence/resolution) never rewrites/purges prior events.
- Read-only commands/dry-run remain available and may surface the unresolved state as a blocking warning for mutation previews; no automatic retry/resume/rollback.

## 13. Typed error and diagnostic taxonomy

All planner/stage failures are structured values, not bare strings. JSON uses lowercase dot-namespaced stable codes with bounded details; human mode may summarize but retains the code when practical. `severity` distinguishes warnings from blocking errors; `retryable` controls automation strictly.

```text
Diagnostic public JSON (exact shape shared with CLI; internal Go type/names may differ):
  {
    "severity": "warning" | "error",
    "code": string,                    # stable, dot-namespaced
    "stage": "resolve" | "fetch" | "verify" | "build" | "elevate_install" | "record_state" | "all",
    "message": string,                 # deterministic, bounded
    "subject"?: string,                # bounded safe reference/path/digest summary
    "details": object,                 # machine fields: target, constraint, candidates, source, path, exit status, etc.
    "hint"?: string,
    "retryable"?: "none" | "bounded_idempotent" | "after_replan"
  }
```

There is no `schema` field in the public Diagnostic JSON. Severity, stage, and retryability serialize as the lowercase values shown (internal Go enum names may be documented separately but must encode to these exact public strings).

### 13.1 Taxonomy

All public diagnostic codes use the canonical `Diagnostic` shape (lowercase `severity`/`stage`/`retryable`, no schema field). Severity/context determine whether a code is warning-only or blocking; skip/warning diagnostics never become unconditional failures.

| Code family / examples | Stage | Meaning / required handling | Retryability |
|---|---|---|---|
| `usage.*` (`usage.invalid_target`, `usage.unknown_selector`, `usage.unknown_flag`, `usage.unsupported_flag`, `usage.invalid_argument`) | resolve / CLI | Malformed CLI/request/target/selector/unsupported option, including removed `--aur`/`--no-aur` and removed `--recursive`/`--no-save` (`usage.unknown_flag`), inapplicable `--source` uses, and group targets (`usage.invalid_target`); parse strictly, no backend call. `--source external\|aur` on mutating commands is `policy.source_unsupported` (`5`). | none |
| `planner.input.invalid_name`, `planner.constraint.invalid`, `planner.version.invalid` | resolve | Strict validation failure for user input or plan-created data. | none |
| `planner.metadata.invalid` | resolve | Blocking selected/required-candidate metadata failure: malformed/duplicate package metadata, duplicate `(name,arch)` or filename in external manifest, duplicate literal name in official repo, invalid provision operator; fail closed `source.unavailable` (`3`). | after_replan / fix source |
| `planner.arch.invalid` | resolve | Blocking selected constraint-satisfying candidate has invalid arch; blocks rather than silently falling through after constraint satisfaction (constraint-failing earlier candidate falls through first); `source.unavailable` (`3`). | after_replan |
| `planner.metadata.unsupported_arch` | resolve | Provider-scan skip of unsupported-arch provider (warning only; exit `0` if otherwise successful). | warning |
| `planner.metadata.candidate_skipped` | resolve | Provider-scan skip of invalid/incomplete metadata candidate (warning only with reason/details; exit `0` if otherwise successful). | warning |
| `planner.external.metadata_unavailable` | resolve | External manifest v1 (`IDENTITY_ONLY`) lacks dependency/conflict/provides/replaces metadata required by resolution/relations; fail closed CLI `policy.metadata_unavailable` (`5`); no implicit fetch/inference. | after_replan / use metadata-bearing adapter |
| `planner.source.invalid`, `.missing`, `.disabled`, `.stale` | resolve | Source snapshot missing/invalid/stale/disabled; contributes no candidates; required sync DB or stale/missing external/AUR metadata blocks new plan; `source.unavailable` (`3`). | after_replan / refresh source |
| `planner.source.not_found` | resolve | Official repository or external source target absent; CLI `repository.not_found`/`source.not_found` (`4`). | after_replan |
| `planner.source.shadowing` (warning), `.selector_override` | resolve | Explicit external/source override in read-only catalog, repo-qualified selector override; record provenance/warning only. | warning |
| `planner.source.usage_excluded` | resolve | Repo/source excluded by `Usage` for the operation (warning; sysupgrade scan stops with diagnostic). | warning |
| `planner.source.origin_change` | resolve | Installed package origin differs from newly available source; fail closed `policy.refused` (`5`); no origin-choice/consent override. | after_replan / new explicit plan |
| `planner.package.not_found` | resolve | No literal/provider candidate in eligible sources; CLI `package.not_found` (`4`). | after_replan |
| `planner.provider.ambiguous`, `planner.choice.required`, `choice.required` | resolve / execute | Multiple providers under fixed `REQUIRE_EXPLICIT` (or AUR multi-pkgbase ordered error/`choice.required`; rerun with explicit pkgbase); details ordered candidates; noninteractive unresolved -> `choice.required` (`5`). | none until user action |
| `planner.dependency.missing`, `planner.dependency.subtree_failed`, `planner.dependency.duplicate_name`, `planner.dependency.reverse_missing` | resolve | Unsatisfied/duplicating/reverse-broken dependency (including when all candidates were ignored and none remain); CLI `dependency.unresolved` (`4`). | after_replan |
| `planner.dependency.ignored` | resolve | Skip warning for ignored provider/dependency/sysupgrade candidate (warning only; exit `0` if otherwise successful); if no candidate remains the blocking result is `planner.dependency.missing`. | warning |
| `planner.dependency.split_virtual_constraints` | resolve | Informational warning when distinct providers satisfy multiple constraints on one virtual name; `0` if otherwise successful. | warning |
| `planner.policy.ignored_explicit` | resolve | Explicit ignored target fails closed CLI `policy.refused` (`5`); no opt-in/choice override. | none |
| `planner.hold.target` | resolve / execute | Held removal target warning/flag; interactive TTY proceeds to pacman's preserved HoldPkg prompt (default No, final; `--yes` cannot pre-answer); never used for install/upgrade/dependency selection. | warning (`0` if otherwise successful) |
| `planner.hold.refused` | resolve / execute | Planner/API-level noninteractive held-removal evaluation outside the CLI gate; fails before elevation; CLI mapping `policy.holdpkg` (`5`). | none |
| `policy.holdpkg` | resolve / execute | CLI mapping for `planner.hold.refused` (planner/API-level noninteractive held-removal refusal before elevation, `5`); CLI unattended/non-TTY/`--no-input` gate takes precedence with `policy.unattended_unsupported` (`5`). | none |
| `config.*` | config load / CLI | Invalid config type/enum/unknown key including invalid `aur.build.backend` enum/type/unknown config key; fail closed before planning (`3`). | none |
| `planner.cycle.runtime` | resolve | Runtime cycle warning under fixed `WARN_AND_ORDER`; deterministic SCC grouping/order with canonical cycle path; `0` if otherwise successful. | warning |
| `planner.cycle.build` | resolve | Unresolvable build-graph cycle among build units; blocking `policy.refused` (`5`). | after_replan |
| `planner.conflict.inner`, `planner.conflict.outer` | resolve | Provider-aware conflict failure `policy.refused` (`5`); no silent removal/backtracking, no conflict-removal consent/choice; only a separately requested `REMOVE` action removes. | after_replan / explicit remove operation |
| `planner.replace.ignored`, `planner.replace.declined` | resolve | Warning when raw-matching replacers are ignored/declined; scan stops; `0` if otherwise successful. | warning |
| `planner.replace.blocked`, `planner.replace.ambiguous_source` | resolve | Blocking replacement failure `policy.refused` (`5`). | after_replan |
| `planner.replace.metadata_unavailable` | resolve | Replacement evaluation requires missing external metadata; `policy.metadata_unavailable` (`5`). | after_replan / adapter |
| `planner.version.downgrade_unsupported` | resolve | Downgrade unsupported warning (full-upgrade scan warns and does not downgrade); `0` if otherwise successful. | warning |
| `planner.action.*` | resolve / CLI | Internal API deferred/unsupported action fails `policy.refused` (`5`, subject/details preserved); CLI flag surface (`--recursive`, `--no-save`, etc.) is rejected before planner as `usage.unknown_flag` (`2`). | none |
| `planner.plan.stale`, `planner.plan.digest_mismatch` | resolve / elevate | Snapshot/config/installed/root/cache/DB/db.lck/hook/policy/keyring/provenance/approvals/consents/choices changed or reviewed plan digest mismatch; `plan.stale` (`5`), re-resolve/re-review, no elevation. | after_replan |
| `planner.review.required` | resolve / build / elevate | Missing required AUR approval for build (no matching approval exists); CLI `review.required` (`5`). | none until user action |
| `planner.review.not_found` | resolve / build / elevate | Explicitly referenced/queried missing approval record; CLI `review.not_found` (`4`). | none until user action |
| `planner.review.invalid_approval`, `verify.approval_mismatch` | resolve / build / elevate | Existing approval record mismatched/invalid (commit/path/mode/hash/rename/delete/link change); CLI `verification.failed` (`5`), re-review required. | none until re-review |
| `planner.recovery.unresolved_operation` | resolve | Prior `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` blocks new mutation with CLI `state.unresolved_operation` (`5`) until explicit `repair` acknowledgment/repair record; prior operation's own diagnostic remains `transaction.unknown_needs_review`/`transaction.partial`/`transaction.unknown`. | none until resolved |
| `planner.recovery.operation_not_found`, `state.operation_not_found` | resolve / CLI repair | Well-formed operation id with no matching operation/journal for `repair --acknowledge-operation`; CLI `state.operation_not_found` (`4`). | none |
| `planner.consent.required`, `consent.required` | resolve / execute | Missing confirmation/consent for current invocation; `--yes` binds reviewed/revalidated plan digest; never bypasses choices/review/HoldPkg/security. | none until user action |
| `offline.refused` | resolve / execute | Mutating plan requested offline; read-only/dry-run only with verified cached metadata and stale labels; CLI `offline.refused` (`3`). | none until online |
| `policy.source_unsupported` | resolve / CLI / source registry | Non-official `--source external\|aur` on `install`/`remove`/`upgrade`; or `kind:"pacman-repo"` external source at `source add`/load (v1 signed-manifest only); fails before config/resolution/elevation or registry write (`5`). | none |
| `policy.verified_staging_unavailable` | resolve / elevate | AUR/external/local artifact installation fails closed in v1 before fetch/build/elevation/consent (`5`). | none in v1 |
| `policy.metadata_unavailable` | resolve | External manifest v1 lacks required dependency/conflict/provides metadata (CLI code for `planner.external.metadata_unavailable`) (`5`). | after_replan / adapter |
| `policy.install_after_build_unsupported` | build / CLI | Effective `aur.build.install_after_build=true` rejected before build (`5`). | none |
| `policy.unattended_unsupported` | resolve / elevate | CLI unattended/non-TTY/`--no-input` mutation attempted; CLI gate wins before config/planner resolution (including held removals); TTY required for v1 mutations (`5`). | none until interactive |
| `policy.root_override_denied` | resolve / elevate | Alternate-root plan cannot authorize host mutation; `--root` never forwarded to helper (`5`). | none |
| `policy.refused` | resolve / elevate | General fail-closed policy refusal (ignored explicit target, conflicts, origin change, etc.); no consent/choice override (`5`). | none |
| `fetch.network`, `fetch.size_exceeded`, `fetch.io`, `fetch.offline` | fetch | Transport/disk/offline failure; partial temp discarded; no published artifact. | bounded_idempotent or none for offline |
| `verify.digest_mismatch`, `verify.size_mismatch`, `verify.signature_invalid`, `verify.manifest_invalid`, `verify.revision_replay`, `verify.approval_mismatch` | verify | Integrity/trust/review mismatch; fail closed without ordinary read/verify quarantine (explicit repair/prune or online corrupt-blob replacement only); never weaken checks or pass to build/backend. | after_replan / fix source |
| `planner.build.dependency_unmet`, `build.dependency_unmet`, `build.failed`, `build.timeout`, `build.output_invalid` | build | Build/workspace failure; partial output never auto-installed; unmet AUR build/check deps in fixed rootfs fail `planner.build.dependency_unmet` -> `build.failed` (`1`), never auto-installed. | none for same attempt; new attempt allowed |
| `build.network_approval_required`, `planner.build.network_approval_required` | build | Network-requiring build lacks per-invocation interactive TTY `--allow-network` confirmation; CLI `consent.required` (`5`). | none until interactive approval |
| `build.sandbox_unavailable` | build | Fixed `bwrap` sandbox or backend preflight unavailable (including recognized-but-unsupported v1 `nspawn`/`podman` backends); CLI `sandbox.unavailable` (`3`), no unsandboxed fallback. | none until fixed |
| `elevation.unavailable`, `elevation.denied`, `helper.rejected`, `helper.protocol_error`, `cancelled` | elevate/install | Pre-exec boundary/auth failure or cancellation; fail closed, no fallback/retry; mapped per §13.3. | none until fixed/new invocation |
| `install.lock_busy`, `install.prepare_failed`, `install.download_failed`, `install.signature_failed` | elevate/install | Pacman/backend failure before/during commit; reconcile host state; lock/path reported; no `db.lck` changes/automatic retries. | after_replan |
| `install.partial`, `install.commit_failed` | record state | Some package changes occurred or outcome uncertain; classify `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` from evidence; `transaction.partial`/`transaction.failed` (`1`). | after_replan forward repair |
| `transaction.interrupted`, `transaction.unknown_needs_review`, `transaction.unknown` | elevate/install / record state | Signal/timeout/parent death/journal-intent-window ambiguity; requires reconciliation; blocks new mutations with `state.unresolved_operation` until resolved. | none automatically |
| `journal.write_failed`, `cache.unwritable`, `record.bookkeeping_failed` | record state / all | State/cache durability failure; fail closed where required; host truth authoritative. | none until repaired |
| `journal.corrupt`, `journal.event_gap`, `state.unsupported_fs`, `cache.corrupt`, `cache.quarantine` | record state / all | Integrity/corruption/unsupported-fs failure; preserve/quarantine evidence; never claim durable success. | none until repaired |
| `record.reconciliation_failed`, `internal.invariant` | record state / all | Read-only query failure or impossible graph/state invariant; fail closed/preserve evidence/bug-report hint. | none |
| `cache.corrupt`, `cache.quarantine`, `cache.unwritable` | fetch/verify | Cached bytes invalid or cache root unsafe/full; no ordinary read/verify quarantine (online miss/refetch or offline `offline.metadata_unavailable`; unsafe layout `environment.permission`); explicit `repair --cache-maintenance` quarantine or `cache prune` deletion, and online corrupt-blob replacement under strict blob lock only; no use. | after_replan / cleanup |

### 13.2 Error construction rules

- Every blocking error carries the stage, stable code, subject reference, and machine details needed for tests/automation; never only a human sentence.
- Diagnostics are ordered deterministically (severity/blocking first per phase, then stable subject keys) and bounded; no untrusted names/paths injected unescaped into messages/logs.
- Warnings never silently become errors and errors never silently downgrade to warnings when policy requires a choice. `plan.status=blocked` iff any `severity=error` diagnostic exists.
- Map to CLI error families/exit codes per Section 13.3 and `cli-contract.md` at the command layer; do not leak raw child exit statuses as pscku exit codes. Preserve `upstream_exit` and bounded stderr context in details where useful.
- Never include secrets, passwords, prompt input, raw environment, URLs with userinfo, or unbounded child dumps in diagnostics/journal/logs/plan provenance.

### 13.3 Diagnostic-to-CLI error family/exit mapping

The CLI layer emits the canonical `pscku.output.v1` envelope: on blocked/failure, `ok:false`, `data:null`, and `error:{code,message,details:{operation, plan_status:"BLOCKED" (when plan produced), diagnostics:[...]}}`; `cli-contract.md` §8.3 is the canonical mapping table and the rows below mirror it exactly, including contextual warning rows so skip/warning diagnostics never become unconditional failures. All diagnostics use the canonical `Diagnostic` shape of §13 (lowercase fields, no `schema`). `--json` usage errors still emit the envelope.

| Planner/stage diagnostic code | CLI `error.code` | CLI family | Exit |
|---|---|---|---|
| `planner.input.invalid_name` | `usage.invalid_target` | Usage | `2` |
| `usage.*`, `planner.constraint.invalid`, `planner.version.invalid` | `usage.invalid_argument` (usage-family codes preserved when already `usage.*`) | Usage | `2` |
| Group target detected by CLI/planner target validation | `usage.invalid_target` | Usage | `2` |
| `planner.metadata.invalid`, `planner.arch.invalid`, `planner.source.invalid`, `planner.source.missing`, `planner.source.disabled`, `planner.source.stale` | `source.unavailable` | Config/environment | `3` |
| `planner.metadata.unsupported_arch`, `planner.metadata.candidate_skipped` | warning (no failure; provider-scan skip) | Warning | `0` if otherwise successful |
| `planner.external.metadata_unavailable` | `policy.metadata_unavailable` | Refused/policy | `5` |
| `planner.source.not_found` | `repository.not_found` (official repository subject) / `source.not_found` (external source subject) | Not found | `4` |
| `planner.package.not_found` | `package.not_found` | Not found | `4` |
| `planner.dependency.missing`, `planner.dependency.subtree_failed`, `planner.dependency.duplicate_name`, `planner.dependency.reverse_missing` | `dependency.unresolved` | Not found | `4` |
| `planner.dependency.ignored` | warning (no failure; skip in provider/dependency/sysupgrade scan). If no candidate remains, blocking is `planner.dependency.missing` -> `dependency.unresolved` (`4`) | Warning | `0` if otherwise successful |
| `planner.policy.ignored_explicit` | `policy.refused` | Refused/policy | `5` |
| `planner.hold.target` | warning (no failure; interactive TTY held removal proceeds to pacman prompt) | Warning | `0` if otherwise successful |
| `planner.hold.refused` | `policy.holdpkg` (planner/API-level noninteractive held-removal refusal before elevation) | Refused/policy | `5` |
| `policy.holdpkg` | `policy.holdpkg` | Refused/policy | `5` |
| `config.*` | same `config.*` (e.g. `config.enum`/`config.type`/`config.unknown_key` for invalid `aur.build.backend` enum/type/unknown key) | Config/environment | `3` |
| `planner.provider.ambiguous` | `choice.required` | Refused/policy | `5` |
| AUR multi-pkgbase ambiguity (`planner.provider.ambiguous` ordered candidates) | `choice.required` (details ordered pkgbases; hint rerun explicit pkgbase) | Refused/policy | `5` |
| `planner.conflict.inner`, `planner.conflict.outer`, `planner.replace.blocked`, `planner.replace.ambiguous_source`, `planner.source.origin_change` | `policy.refused` | Refused/policy | `5` |
| `planner.replace.metadata_unavailable` | `policy.metadata_unavailable` | Refused/policy | `5` |
| `planner.replace.ignored`, `planner.replace.declined` | warning (no failure; scan stops) | Warning | `0` if otherwise successful |
| `planner.cycle.runtime` | warning only (no failure) under v1 `WARN_AND_ORDER` | Warning | `0` if otherwise successful |
| `planner.cycle.build` | `policy.refused` | Refused/policy | `5` |
| `planner.source.usage_excluded`, `planner.version.downgrade_unsupported`, `planner.dependency.split_virtual_constraints` | warning (no failure) | Warning | `0` if otherwise successful |
| `planner.plan.stale`, `planner.plan.digest_mismatch` | `plan.stale` | Refused/policy | `5` |
| `planner.review.required` | `review.required` | Refused/policy | `5` |
| `planner.review.not_found` | `review.not_found` | Not found | `4` |
| `planner.review.invalid_approval` | `verification.failed` | Refused/policy | `5` |
| `verify.approval_mismatch` | `verification.failed` | Refused/policy | `5` |
| `planner.consent.required` | `consent.required` | Refused/policy | `5` |
| `planner.choice.required` | `choice.required` | Refused/policy | `5` |
| `planner.recovery.unresolved_operation` | `state.unresolved_operation` | Refused/policy | `5` |
| `planner.recovery.operation_not_found`, `state.operation_not_found` | `state.operation_not_found` | Not found | `4` |
| `planner.action.*` (internal API unsupported/deferred action) | `policy.refused` (diagnostic subject/details preserved) | Refused/policy | `5` |
| `planner.action.*` (CLI flag surface, e.g. removed `--recursive`/`--no-save`, rejected before planner) | `usage.unknown_flag` | Usage | `2` |
| `planner.source.shadowing`, `planner.source.selector_override` | warning (no failure) | Warning | `0` if otherwise successful |
| `offline.refused`, `fetch.offline` (mutation) | `offline.refused` | Config/environment | `3` |
| `fetch.offline` (read-only/plan), missing offline metadata | `offline.metadata_unavailable` | Config/environment | `3` |
| `policy.source_unsupported` | `policy.source_unsupported` | Refused/policy | `5` |
| `policy.verified_staging_unavailable` | `policy.verified_staging_unavailable` | Refused/policy | `5` |
| `policy.unattended_unsupported` | `policy.unattended_unsupported` (CLI unattended/non-TTY/`--no-input` gate wins before config/planner, including held removals) | Refused/policy | `5` |
| `policy.root_override_denied` | `policy.root_override_denied` | Refused/policy | `5` |
| `policy.metadata_unavailable` | `policy.metadata_unavailable` | Refused/policy | `5` |
| `policy.install_after_build_unsupported` | `policy.install_after_build_unsupported` | Refused/policy | `5` |
| `policy.refused` | `policy.refused` | Refused/policy | `5` |
| `fetch.network`, `fetch.size_exceeded` | `upstream.failed` | Runtime | `1` |
| `fetch.io` | `io.error` | Runtime | `1` |
| `verify.digest_mismatch`, `verify.size_mismatch`, `verify.signature_invalid`, `verify.manifest_invalid`, `verify.revision_replay` | `verification.failed` | Refused/policy | `5` |
| `planner.build.dependency_unmet`, `build.dependency_unmet`, `build.failed`, `build.timeout`, `build.output_invalid` | `build.failed` (with canonical `planner.build.dependency_unmet` diagnostic in `error.details.diagnostics` for dependency cases) | Runtime | `1` |
| `build.network_approval_required`, `planner.build.network_approval_required` | `consent.required` (diagnostic; interactive TTY approval required) | Refused/policy | `5` |
| `build.sandbox_unavailable` | `sandbox.unavailable` | Config/environment | `3` |
| `elevation.unavailable` | `elevation.unavailable` | Config/environment | `3` |
| `elevation.denied` | `elevation.denied` | Refused/policy | `5` |
| `helper.rejected`, `helper.protocol_error` | `helper.rejected` | Refused/policy | `5` |
| `cancelled` / auth cancel | `cancelled` | Refused/policy | `5` |
| `install.lock_busy` | `environment.lock_busy` | Config/environment | `3` |
| `install.prepare_failed`, `install.download_failed` | `transaction.failed` | Runtime | `1` |
| `install.signature_failed` | `verification.failed` | Refused/policy | `5` |
| `install.partial` | `transaction.partial` | Runtime | `1` |
| `install.commit_failed` | `transaction.failed` | Runtime | `1` |
| `transaction.interrupted` | `transaction.interrupted` | Runtime | `1` |
| `transaction.unknown_needs_review`, `transaction.unknown` | `transaction.unknown`; new mutations then blocked by `state.unresolved_operation` (`5`) | Runtime | `1` |
| `journal.write_failed`, `cache.unwritable`, `record.bookkeeping_failed` | `io.error` | Runtime | `1` |
| `journal.corrupt`, `journal.event_gap`, `state.unsupported_fs`, `cache.corrupt`, `cache.quarantine` | `state.corrupt` (repair `--cache-maintenance` failures use this mapping) | Runtime | `1` |
| `record.reconciliation_failed`, `internal.invariant` | `runtime.error` | Runtime | `1` |

Where a row distinguishes contexts, the choice is deterministic from the diagnostic subject/operation (for example official repository vs external source, mutation vs read-only, repair vs normal, warning-only provider skip vs blocking selected candidate). Raw child status stays in `error.details`.

No code should leak raw upstream exit status as pscku exit; bounded `upstream_exit` belongs in `error.details`.

## 14. Acceptance-test scenarios

All scenarios below are deterministic in-memory/fixture tests for the future implementation. They must not execute real package transactions, network fetches, AUR calls, root/elevation, or modify the host package database/cache/state. Use a fake backend/runner and checked-in or generated small fixtures; assertions target the structured plan/diagnostics/journal and side-effect calls, not localized human prose. Every scenario should also assert determinism (same input twice -> same `plan_digest`, same ordered output) and, for dry-run, zero mutations/fetches/builds/elevation/writes/locks.

### 14.1 Fixture notation

`R1`/`R2` = official repositories in order; `E1`/`E2` = external sources in configured order; `A` = AUR; `L` = installed local database; package metadata lists `depends`, `provides`, `conflicts`, `replaces`; external candidates are keyed `(name, arch)` (`E1: foo[x86_64]`, `E1: foo[any]`); `auto` = v1 official install order (`R1 -> R2`) with read-only/search order default (`official -> external -> aur`). Expected codes refer to Section 13.

### 14.2 Scenario matrix

| Scenario ID | Given | Action / request | Expected outcome and assertions |
|---|---|---|---|
| **TP-VP-01** | `R1: pkg=9.9-1 provides virt=2.0` | install `virt>=2.0` | `RESOLVED`; node `pkg`, `via=PROVIDES`, matched provision `virt=2.0`, selection provenance `R1`; no version sort. |
| **TP-VP-02** | `R1: pkg=9.9-1 provides virt` (unversioned) | install `virt>=0` | `BLOCKED` `planner.dependency.missing`; unversioned provide is not a wildcard. |
| **TP-VP-03** | `R1: pkg=9.9-1 provides virt` | install `virt` | `RESOLVED`; matched by name only; `via=PROVIDES`. |
| **TP-VP-04** | `R1: a=1-1 provides virt=1.0`; `R2: b=2-1 provides virt=2.0` | install `virt>=1.0` | `RESOLVED` choosing `a` from `R1` (earlier repo beats higher version/provider); warning records `b` skipped if applicable. |
| **TP-VP-05** | `R1: foo=1-1` (literal); `R2: bar=2-1 provides foo` | install `foo` | Literal pass selects `R1/foo=1` before provider pass; `via=LITERAL`. |
| **TP-VP-06** | `R1: alpha=1-1 provides virt=1`; `R1: beta=1-1 provides virt=1` | install `virt` under fixed `REQUIRE_EXPLICIT` | `BLOCKED` `planner.provider.ambiguous`/CLI `choice.required`; candidates ordered `(R1, "alpha")`, `(R1, "beta")`; details include matched provision/version/source. |
| **TP-VP-07** | Same as TP-VP-06, installed `L: beta`; fixed `REQUIRE_EXPLICIT` | install `virt`; then supply `ResolvedChoice(PROVIDER, beta)` | Still blocked ambiguous without choice (installed-name flag is diagnostic only, no parity shortcut); with matching `ResolvedChoice` resolves `beta` deterministically with same choice_id; noninteractive unresolved -> `choice.required`. |
| **TP-VP-08** | Same as TP-VP-06; attempt to set `PACMAN_PARITY` policy | install `virt` | Request/schema rejects caller policy override; no parity selector exists in v1. |
| **TP-VP-09** | `R1: x=1-1 provides virt=2.0`; `R1: y=1-1 provides virt=3.0` | explicit target `virt<=2.5` | `y` fails constraint; `x` chosen; no highest-version selection outside eligibility. |
| **TP-VP-10** | Two dependencies `virt>=3` and `virt<=4`; `R1: a provides virt=2`; `R1: b provides virt=5` (or separate local providers) | install package depending on both | Per libalpm semantics check independently; planner emits `planner.dependency.split_virtual_constraints` warning when satisfied by distinct providers; fixed behavior, no caller mode switch. |
| **TP-CYC-01** | `R1: a depends b`; `R1: b depends a` (runtime cycle); fixed `WARN_AND_ORDER` | install `a` | `RESOLVED` with warning `planner.cycle.runtime`; groups contain cyclic group `[a,b]` ordered by raw name bytes; plan digest deterministic; edges show both directions. |
| **TP-CYC-02** | Same as TP-CYC-01; attempt to set `cycle_policy=REJECT` | install `a` | Caller policy override rejected; fixed runtime behavior remains WARN_AND_ORDER (no selector). |
| **TP-CYC-03** | `AUR: a build_depends b`; `AUR: b build_depends a` (no installed satisfiers, distinct build units) | `aur build`/build plan with approvals | `BLOCKED` `planner.cycle.build`; no build/fetch/install. If both already installed/satisfied, no build cycle error. |
| **TP-CYC-04** | Self-dependency `R1: a depends a>=1` | install `a` | Self-loop detected; fixed runtime warning/group; never infinite recursion. |
| **TP-CONF-01** | `R1: a=1 conflicts b=1`; `R1: b=1` | install `a b` | `BLOCKED` `planner.conflict.inner` mapped to CLI `policy.refused` (`5`) naming `a`,`b`, raw conflict constraint; no silent removal/backtracking; no conflict-removal choice/consent or `allow_conflict_removal` override. |
| **TP-CONF-02** | `L: b=1`; `R1: a=1 conflicts b=1` | install `a`; then remove `b` then install `a` | Install fails closed `planner.conflict.outer` mapped to CLI `policy.refused` (`5`); no removal action, no conflict-removal consent/choice, no hidden override. Only an explicitly requested separate `remove b` operation removes `b`; a subsequent install plan can then resolve. |
| **TP-CONF-03** | `L: b=1 provides old`; `R1: a=1 conflicts old` | install `a` | Conflict matched via `b.provides`, returns `planner.conflict.outer`; provider-aware conflict predicate tested. |
| **TP-CONF-04** | `R1: a=1 conflicts a` (self-conflict); `L` has nothing / `b` installed | install `a` | Self-conflict ignored (`other.name == pkg.name`); install resolves successfully; metadata diagnostic optionally notes self-conflict. |
| **TP-CONF-05** | `R1: a=1 conflicts virt=2`; `R1: p=1 provides virt=2` (selected as dependency) | install `a`, where `a` depends `virt` | Conflict after dependency resolution; blocking conflict, no provider backtracking to an alternative. |
| **TP-CONF-06** | `R1: old=1`; `R1: new=2 replaces old`; `L: old=1`; ordinary install `new` vs full upgrade | install `new`; then full upgrade | Ordinary install does not apply `replaces` (may conflict according to conflicts field if any); full upgrade applies literal replacement from first eligible source, creates `REPLACE_ADD new`/`REPLACE_REMOVE old`, requires confirmation. |
| **TP-CONF-07** | `L: old=1`; `R1: new=2 replaces old`; `R2: newer=3 replaces old` | full upgrade | First eligible source with replacer (`R1`) wins and stops scan; `R2` not consulted. |
| **TP-PREC-03** | `L: old=1`; `R1: old=1` (or older/equal v); `R2: old=2` (newer) | full upgrade | First eligible source `R1` containing same-name literal decides/stops; later repo `R2` is not consulted for newer version; no version shopping. |
| **TP-PREC-04** | Variant A: `L: old=1`; `R1: new=2 replaces old`; `R2: old=3`; Variant B: `L: old=1`; `R1: old=3`; `R2: new=2 replaces old` | full upgrade | Variant A: `R1` raw matching replacer wins over later same-name literal; scan stops. Variant B: `R1` same-name literal wins over later replacer; replacers checked before literals only within the current source; scan stops at first eligible source. |
| **TP-PREC-05** | `L: old=1`; `R1: new=2 replaces old` where `new` is ignored (`IgnorePkg=new`); `R2: old=3` | full upgrade | Raw matching replacer in `R1` is detected before ignore filtering; all ignored/declined -> warning `planner.replace.ignored`/`planner.replace.declined` (exit `0` if otherwise successful) and STOP scan; `R1` same-name/later `R2` are not consulted. |
| **TP-PREC-06** | `L: foo=1`; `R1: foo=2 arch=aarch64` (host x86_64), `R2: foo=3 arch=x86_64` | full upgrade | `R1` same-name candidate found by lookup is not prefiltered by arch; wrong-arch selected candidate blocks `planner.arch.invalid` and stops scan; `R2` not consulted. |
| **TP-MISS-01** | `R1: a depends b>=2`; no provider/package for `b` | install `a` | `BLOCKED` `planner.dependency.missing`; details include dependent `a`, raw `b>=2`, searched sources; no stages executed. |
| **TP-MISS-02** | `R1: a depends p`; `R1: p depends missing`; `R1: q provides p` | install `a` | Provider `p` chosen, `p` subtree fails; result `planner.dependency.subtree_failed` with chain `a -> p -> missing`; planner does **not** try `q` (no backtracking). |
| **TP-MISS-03** | `R1: a depends b`; `R1: b=1`; `L: b=1` installed | install `a` | Dependency `b` satisfied by installed state; plan contains only `a`; no fetch for `b`; expected before/after unchanged for `b`. |
| **TP-INST-01** | `L: foo=1.2-1`; `R1: foo=1.2-1` | install `foo` | `RESOLVED` no-op for `foo`; empty actions or explicit no-op diagnostic; no reinstall; no pacman mutation stage required; exit success per CLI. |
| **TP-INST-02** | `L: foo=1.2-1`; `R1: foo=1.2-1` | request reinstall `foo` | V1 reinstall unsupported/deferred: `BLOCKED` `planner.action.reinstall_unsupported` (internal API -> `policy.refused`, `5`, details-only); no helper route. |
| **TP-INST-03** | `L: foo=1.2-1`; `R1: foo=1.3-1` | install `foo` | `UPGRADE` action with old→new raw versions; installed comparison `NEWER`; expected after `1.3-1`. |
| **TP-INST-04** | `L: foo=1.3-1`; `R1: foo=1.2-1` | install `foo` with downgrade attempt; then full upgrade scan | Default install/targeted downgrade: `BLOCKED` `planner.action.downgrade_unsupported` (internal API -> `policy.refused`, `5`, no helper route); full-upgrade scan warns and does not downgrade; caller `allow_downgrade` rejected. |
| **TP-INST-05** | `L: foo=1.0-1`; `R1: foo=1.0` (partial release) | install `foo` | Raw strings preserved; comparator release-skip equality applies for version check; no string normalization; plan reports exact raw values. |
| **TP-INST-06** | Installed `L: lib=1`; install `app` requiring `lib>=1`; also removal of `lib` with dependent `app` untouched | remove `lib` vs install `app` | Install: installed `lib` satisfies dependency, no duplicate. Remove: `planner.dependency.reverse_missing` names `app`; no auto-remove/upgrade. |
| **TP-SRC-01** | `R1: foo=1.0-1`; `R2: foo=2.0-1`; `auto` | install `foo` | `R1/foo=1.0-1` chosen (`POLICY_ORDER`); diagnostic notes later higher version skipped; no version shopping. |
| **TP-SRC-02** | Same as TP-SRC-01 | install `foo>=2` | `R1` literal fails constraint (checked before arch), falls through; `R2/foo=2.0-1` chosen with `CONSTRAINT_FALLTHROUGH` eligibility reason. |
| **TP-SRC-15** | Provider scan candidate with wrong arch; provider scan candidate with invalid metadata (`R1: bad=1 provides virt` metadata error; `R2: good=1 provides virt` valid) | install `virt` | Wrong-arch/invalid-metadata provider candidates are skipped with warnings `planner.metadata.unsupported_arch` / `planner.metadata.candidate_skipped` (exit `0` if otherwise successful); only blocking selected/required literal candidates use `planner.metadata.invalid`/`planner.arch.invalid` -> `source.unavailable` (`3`). |
| **TP-SRC-03** | `R1: foo=1.0-1`; `E1: foo=2.0-1`; default read-only/order | install `foo` and read-only `search --source auto foo` | Official `R1` chosen for install and read-only official-first catalog resolution; v1 install never consults `E1`, which is not an install source. |
| **TP-SRC-04** | Same as TP-SRC-03; `E1` valid external manifest with verified metadata | `install --source external foo`; then read-only `search --source external foo` / planner external catalog preview | `install --source external foo` fails `policy.source_unsupported` (`5`) before config/resolution/elevation; there is no CLI install preview path. Read-only `search --source external foo` (and planner read-only catalog resolution) can select `E1/foo=2.0-1` with `planner.source.shadowing` warning (package/versions/source) and provenance source external/id `E1`; no mutation/execution. |
| **TP-SRC-05** | `E1: foo=1.0-1`; `E2: foo=2.0-1` | read-only external catalog resolution (`search --source external`) | Earlier configured `E1` wins regardless of version; no external install/mutation path in v1. |
| **TP-SRC-06** | `R1: foo=1.0-1`; `A: foo pkgbase foo-git commit aaaa` | install `foo` under `auto`; then `install --source aur foo`; attempt `--aur`/`--no-aur` | Official `R1` chosen; AUR never auto-fallback; `install --source aur foo` fails `policy.source_unsupported` (`5`) before resolution/elevation; `--aur`/`--no-aur` are removed v1 options and fail as usage errors (`2`); explicit AUR work uses `pscku aur search|info|review|build|install`; `aur review`/`aur build` require pinned commit and valid `pscku.aur.approval.v1`. |
| **TP-SRC-07** | No binary candidate for `bar`; AUR `bar-git` exists; config attempts auto fallback | install `bar` | `planner.package.not_found` (no silent AUR automatic fallback); AUR only via explicit `aur search|info|review|build|install` commands. |
| **TP-SRC-08** | `E1` manifest signature invalid / stale beyond policy; `R1` has package | install package available in `R1`; read-only external catalog query | Official `R1` install resolves official-only and is unaffected; in read-only external catalog resolution `E1` contributes no candidates and emits `planner.source.invalid`/`.stale` mapped `source.unavailable` (`3`); if read-only resolution depended solely on `E1`, blocked with `source.unavailable`/`source.not_found`. Invalid/missing official sync DB blocks official sync operation with `source.unavailable` (`3`). |
| **TP-SRC-09** | `R1` `Usage=All`; `R2` `Usage=Search`; `R2` has `foo=2`; `R1` has `foo=1` | unqualified install `foo`; then explicit `R2/foo` | Unqualified skips `R2`, selects `R1/foo=1`. Explicit `R2/foo` selects `R2` with selector override diagnostic/usage override recorded. |
| **TP-SRC-10** | Variant A: `R1: foo=1 arch=x86_64`; `R2: foo=2 arch=aarch64`, host x86_64, request `foo>=2`; Variant B: same with request `foo` | install `foo` | Variant A: `R1` version fails constraint first, falls through to `R2`; `R2` satisfying candidate has invalid arch -> `planner.arch.invalid` (selected satisfying wrong-arch blocks; no silent further source). Variant B: `R1` satisfies constraint and arch -> chosen; `R2` not consulted. |
| **TP-SRC-11** | External manifest has both `(name=foo, arch=x86_64)` and `(name=foo, arch=any)`; plus separate duplicate `(name=foo, arch=x86_64)` fixture; plus official repo duplicate literal `foo` fixture | read-only external catalog resolution `foo` and `search`/`info` JSON on x86_64; official repo integrity check | `search`/`info` output includes `arch` for every entry and returns both same-source entries as distinct `(name,arch)` records in deterministic order (exact-arch preferred in resolution); resolution prefers exact `x86_64` over `any`; no duplicate-name tie-break by version. Duplicate `(name,arch)` -> `planner.metadata.invalid` (`source.unavailable`, exit `3`); official duplicate literal name -> `planner.metadata.invalid` (`source.unavailable`, exit `3`). |
| **TP-SRC-12** | Installed `foo` has recorded origin `external:E1`; `R1` now has `foo` newer | install/upgrade `foo` under `auto` | Do not silently switch origin; fail closed `planner.source.origin_change` mapped to CLI `policy.refused` (`5`); no origin-change choice/consent override exists. |
| **TP-SRC-13** | `IgnorePkg=foo*`; `R1: foo=2-1`; installed `L: foo=1-1`; also `HoldPkg=foo` removal fixture | full upgrade vs explicit install `foo` vs remove `foo` (CLI noninteractive/non-TTY vs planner API noninteractive vs interactive TTY) | Full upgrade skips ignored upgrade with warning `planner.dependency.ignored` (exit `0` if otherwise successful) and stops scan. Explicit install fails `planner.policy.ignored_explicit` -> `policy.refused` (`5`) with no override/choice; dependency resolution skips ignored provider with warning `planner.dependency.ignored`; if no candidate remains, blocking `planner.dependency.missing` -> `dependency.unresolved` (`4`). `HoldPkg` is removal-only: CLI unattended/non-TTY/`--no-input` gate wins before config/planner -> `policy.unattended_unsupported` (`5`), including held removals; planner/API-level noninteractive held removal outside CLI gate -> `planner.hold.refused` -> `policy.holdpkg` (`5`) before elevation; interactive TTY `remove foo` warns/flags `planner.hold.target` (warning; exit `0` if otherwise successful) and proceeds to helper where pacman's HoldPkg prompt (default No) is final (`--yes` cannot pre-answer); IgnorePkg does not block removal; HoldPkg never participates in install/upgrade/dependency selection. |
| **TP-HOLD-01** | `HoldPkg=foo` installed; install/upgrade/dependency candidate `foo=2`, removal target `foo` | install/upgrade `foo`; dependency requiring `foo`; interactive TTY `remove foo`; CLI non-TTY/`--no-input` held removal; planner/API noninteractive held removal | HoldPkg does not skip/block install, upgrade, or dependency resolution; ignore-based removal unaffected; interactive TTY removal emits `planner.hold.target` warning/flag and proceeds to helper where pacman HoldPkg prompt (default No) is final (`--yes` doesn't pre-answer); CLI non-TTY/`--no-input` held removal hits CLI unattended gate before config/planner -> `policy.unattended_unsupported` (`5`); planner/API noninteractive held removal outside CLI gate -> `planner.hold.refused` -> `policy.holdpkg` (`5`) before elevation. |
| **TP-SRC-14** | External manifest v1 `IDENTITY_ONLY` candidate `foo` with no depends/provides; read-only external catalog resolution requiring dependency closure/conflict/provider metadata; plus `source add --kind pacman-repo` / loaded `pacman-repo` registry fixture | read-only external catalog resolution `foo`; source add/load | Read-only resolution fails closed `planner.external.metadata_unavailable` mapped to CLI `policy.metadata_unavailable` (exit `5`), no implicit fetch/archive parse/inference, no mutation. `pacman-repo` is rejected fail-closed `policy.source_unsupported` (exit `5`) at add/load with no registry write/use. An `install --source external foo` invocation fails earlier with `policy.source_unsupported` (`5`). |
| **TP-OFF-01** | Resolvable official plan; offline=true; cached external metadata with `fetched_at`/revision/age; stale external metadata variant; official upgrade dry-run with existing sync DBs | real install/remove/upgrade `--yes`; dry-run offline; upgrade dry-run | Real mutations fail `offline.refused` (exit `3`) before fetch/elevation; offline read-only/dry-run returns labeled `offline: true`, `stale: true` with `fetched_at`/`revision`/`age_seconds`; stale/missing external/AUR metadata blocks new plan (no silent stale override); upgrade dry-run uses existing sync DBs with stale warning and never refreshes. |
| **TP-DRY-01** | Any resolvable fixture, e.g. `R1: foo=1 depends lib=1`; caller acquires in-memory snapshot | `dry_run=true` install `foo` | Full ordered plan returned with `dry_run=true`; fake network/fetch/runner call count zero; no cache/state/journal writes/locks; plan digest stable across repeated runs; snapshot acquisition boundary asserted caller-owned. |
| **TP-DRY-06** | Resolved plan fixture; vary only excluded/volatile fields: request/consent `plan_digest` reference, approval `created_at`/consent `recorded_at`, freshness `fetched_at`/`age_seconds`/`verified_at`, and map iteration order | recompute `plan_digest`/`context_digest` and execute with matching/mismatching `--plan-digest` | `plan_digest` is byte-identical across excluded/volatile variations; changes to included semantic request/context/root/verification/approval-key/choice fields change digest; `--plan-digest` compares exact digest without circularity. |
| **TP-DRY-02** | Missing dependency / ambiguity / conflict fixtures | `dry_run=true` | CLI envelope `ok:false`, `data:null`, diagnostics in `error.details`; zero side effects; mapped exit code per Section 13.3. |
| **TP-DRY-03** | Resolved dry-run plan reviewed; execution uses `--yes` and/or `--plan-digest <sha256>` (exact `sha256:<64 lowercase hex>`) bound to plan_digest; then mutate fake snapshot/config (including `aur.build.backend`/`network`/`install_after_build`)/installed/root/cache/DB/db.lck/hook path or root_fingerprint/policy/keyring/provenance or supply different choices before execution; variant dry-run with mismatching `--plan-digest` | submit same plan/--plan-digest for execution and dry-run | `planner.plan.stale`/`planner.plan.digest_mismatch` mapped to CLI `plan.stale` (exit `5`); no fetch/build/install/elevation; must re-resolve/re-review; dry-run `--plan-digest` mismatch also fails `plan.stale` (`5`) with no elevation. |
| **TP-DRY-04** | Alternate-root `--root` on install/remove/upgrade with dry-run; then real mutation with `--root`; root/cache/db/db.lck/hook-drift fixture; unsupported command with `--root` | dry-run and real invocation | Dry-run succeeds read-only with alternate `root_identity` fields (`root_path`, `db_path_canonical`, `cache_dir_canonical`, `db_lock_path_canonical`, `hook_dirs`, `root_fingerprint`, `allows_host_mutation=false`) included in `context_digest`; any root/cache/DB/lock/hook drift fails `plan.stale` (`5`) with no elevation; real mutation fails `policy.root_override_denied` (exit `5`), never forwarded to helper; unsupported command rejects `usage.unsupported_flag` (exit `2`). |
| **TP-DRY-05** | CLI JSON dry-run success/blocked resolution | `--json --dry-run` | Envelope matches `pscku.output.v1`: dry-run data has `dry_run:true`, `operation`, `requires_confirmation`, `requires_review:false`, `plan_digest` (`sha256:<64 lowercase hex>`), `changes`, `manual_effect_flags` (fixed tokens `hooks`/`scriptlets`/`.pacnew`/`reboot`), `freshness`, and optional bounded `plan` object inside `data`; blocked/failure returns `ok:false`,`data:null`,`error.details.diagnostics`; AUR/external/local artifact install preview is not a CLI `install` path (`install --source external|aur` -> `policy.source_unsupported`, exit `5`; AUR uses `aur` commands). |
| **TP-PART-01** | `R1: foo=1`; fake fetch/verify failure (digest mismatch) on pscku-managed artifact | execute plan | `verify.digest_mismatch`; bytes quarantined/discarded; no build/install; journal records failure evidence; no package mutation. |
| **TP-PART-02** | `R1: foo=1`; fake pacman reports lock busy / `db.lck` present | execute plan | `install.lock_busy` mapped to `environment.lock_busy` (exit `3`); `db.lck` untouched; no retry; read-only verification classifies `NO_CHANGE_VERIFIED` with lock cause; operator guidance included. |
| **TP-PART-03** | Plan installs `a`, `b`; fake pacman mutates `a` then fails before `b` | execute plan | Journal `PARTIAL`; evidence lists `a` changed, `b` missing/unchanged; no automatic retry/rollback; forward-repair plan proposed as new operation; old attempt preserved. |
| **TP-PART-04** | Fake pacman exits 0 but postcondition query shows only part of plan applied (interrupted commit shape) | execute plan | Do not classify success from exit status; `PARTIAL` or `UNKNOWN_NEEDS_REVIEW` per evidence; flags hooks/scriptlets external effects. |
| **TP-PART-05** | Fake pacman succeeds changing packages, then journal/state write fails (ENOSPC/EIO) | execute plan | Host change observed; bookkeeping failure reported distinctly (`journal.write_failed`/`record.bookkeeping_failed`); no rerun of pacman solely for bookkeeping; no claim durable success; next reconciliation reads host. |
| **TP-PART-06** | Duplicate submission of same operation ID while `SUBMITTING`/`RUNNING`; then user retry after terminal | execute | Duplicate returns existing busy/status, no second child spawn; retry creates new operation ID with `retry_of`, fresh plan and confirmation. |
| **TP-PART-07** | Crash before durable `SUBMITTING` (simulated) / after durable intent before spawn / `db.lck` present on recovery | recover | No spawn before durable invariant; after intent with unknown child/`db.lck`, `UNKNOWN_NEEDS_REVIEW`; no auto-respawn; stale lock not deleted; explicit resolution records evidence. |
| **TP-REC-01** | Durable prior operation classified `PARTIAL` or `UNKNOWN_NEEDS_REVIEW`; snapshot includes `unresolved_operations`; `repair --cache-maintenance` fixture with temp/orphan/corrupt cache; unknown operation-id fixture | new install/remove/upgrade mutation vs dry-run/read-only vs `pscku repair --cache-maintenance` / `--acknowledge-operation <id> --resolution <no-change-verified|partial-accepted|administrator-will-repair>`; missing operation-id | New mutation plan blocked with `planner.recovery.unresolved_operation` mapped to CLI `state.unresolved_operation` (`5`) before elevation/fetch (REMOVE blocked identically); prior operation's own diagnostic remains `transaction.unknown_needs_review`/`transaction.partial` (exit `1`) as evidence; dry-run/read-only still available; `repair --cache-maintenance` acquires exclusive cache maintenance lock, cleans only known owned temp/orphan, recomputes usage, quarantines corrupt pscku cache, never touches pacman; all `repair` actions require interactive TTY confirmation default no and reject `--yes`; `--acknowledge-operation` missing id -> `state.operation_not_found` (`4`), valid record unblocks; evidence never rewritten/purged; no auto retry/rollback. |
| **TP-FULL-01** | `FULL_UPGRADE` plan from pre-refresh baseline; fake pacman refreshes sync DB changing targets/generation and completes upgrade; variant with mixed/incomplete commit; variant with lock/query failure | execute full upgrade | Plan has `expected_after=null`, advisory targets, `refresh_baseline`; post-run reconciliation observes installed/sync DB generation/`-Qu`/`-Dk`/lock. Coherent completion with refreshed generation/target changes = `SUCCEEDED_VERIFIED` + `refresh_generation_drift=true` (not false PARTIAL/UNKNOWN solely because repo changed); mixed/partial = `PARTIAL`; lock/query/unknown child = `UNKNOWN_NEEDS_REVIEW`. Never claims exact precomputed target certainty. |
| **TP-AUR-01** | AUR pkgbase with split outputs, build/check deps, approval fixture; `aur.build.backend` config variants (default `bwrap`, valid `nspawn`/`podman`, invalid enum/type) | `aur search`/`aur info`; `aur review` noninteractive vs interactive (`--commit <full-sha>`); `aur build` with no approval / explicitly queried missing approval record / valid approval / existing invalid-mismatched approval, and with/without `--allow-network`; approval invalidation by one file content/mode/commit change; `aur install`; invalid config | `aur search`/`info` read-only metadata; noninteractive cannot create approval; review stores `pscku.aur.approval.v1` with fields `pkgbase`+`commit`+ordered `files[{path,mode,sha256}]`+`created_at` at approval-key `sha256(pkgbase+"\0"+commit)`. `aur build` mapping: no matching approval -> `planner.review.required` -> `review.required` (`5`); explicitly queried/referenced missing record -> `planner.review.not_found` -> `review.not_found` (`4`); existing content/mode/commit mismatch -> `planner.review.invalid_approval` -> `verification.failed` (`5`); `verify.approval_mismatch` -> `verification.failed` (`5`). Sandbox/config: `aur.build.backend` closed enum `bwrap\|nspawn\|podman` default `bwrap`; invalid enum/type or unknown key -> config error (`3`); valid `nspawn`/`podman` recognized but unsupported v1 -> `sandbox.unavailable` (`3`) before build; non-root, `aur.build.network` default false and true -> `policy.refused` (`5`), `--allow-network` per-invocation TTY confirmation default no (noninteractive/`--no-input` -> `consent.required` exit `5`), effective `install_after_build=true` -> `policy.install_after_build_unsupported` exit `5`, no unsandboxed fallback; `--yes` rejected on `aur` commands and cannot satisfy review; `aur install` fails `policy.verified_staging_unavailable` (exit `5`) before fetch/build/elevation; `makepkg --install`/`--syncdeps`/`install_after_build=true` absent. |
| **TP-AUR-02** | Split pkgbase `base` outputs `base-common`, `base-printer`, `base-scanner` with internal dependencies; build_depends/check_depends targeting other build units; multi-pkgbase pkgname ambiguity fixture; distinct-base build cycle fixture; unmet build-dep fixture; `aur.build.backend`/`aur.build.network`/`install_after_build` config variants including invalid enum/type/unknown key | `aur build`/AUR build planning | One build unit per `(pkgbase, commit)`; same-base split outputs internal edges (`INTERNAL_SPLIT`), base built once; build_depends/check_depends represented in separate build graph for validation, but fixed admin-provisioned rootfs must supply them and unmet build/check deps fail `planner.build.dependency_unmet` mapped CLI `build.failed` (`1`) with details, never auto-installed; distinct-base cycle -> `planner.cycle.build` blocked; multi-pkgbase pkgname ambiguity returns ordered error/`choice.required` candidates `(pkgbase_bytes, commit_bytes)` with no AUR pkgbase choice override (rerun with explicit pkgbase); `aur.build.backend` closed enum `bwrap\|nspawn\|podman` default `bwrap` (invalid enum/type or unknown config key -> config error `3`; valid `nspawn`/`podman` recognized but unsupported v1 -> `sandbox.unavailable`, `3`), `aur.build.network=true` -> `policy.refused` (`5`), `install_after_build=true` -> `policy.install_after_build_unsupported` (`5`); approval outcome mapping (required 5 / not_found 4 / invalid_approval verification.failed 5) covered by TP-AUR-01. |
| **TP-HELP-01** | Official install/remove/full-upgrade plans; caller attempts raw flags/`--noconfirm`/paths/`-U`/root/dbpath overrides; CLI remove carries `--recursive`/`--no-save`; internal planner API carries recursive/no-save; helper request with extra operand/unknown action | execute/helper/CLI validation | Helper closed grammar accepts only `install <target>...`, `remove <name>...`, `full-upgrade` (no operands); reject raw flags/`--noconfirm`/paths/`-U`/unknown fields/extra operands; remove uses exact installed names mapping to `pacman -R` preserving `.pacsave`; CLI `--recursive`/`--no-save` fail `usage.unknown_flag` (`2`), internal planner API actions fail `planner.action.*` (`policy.refused`, `5`, details-only) with no helper route; no shell/command string; never `db.lck` mutation. |
| **TP-HELP-02** | Non-TTY/unattended mutation with and without `--yes`/`--plan-digest`; held-removal non-TTY variant; planner/API noninteractive held removal; TTY mutation with reviewed/revalidated plan digest, `--yes`, and `--plan-digest <sha256>`; stale/mismatched plan digest | execute install/remove/upgrade | CLI non-TTY/unattended/`--no-input` fails `policy.unattended_unsupported` (exit `5`) before config/planner resolution/elevation, including held removals; planner/API noninteractive held removal outside CLI gate fails `planner.hold.refused` -> `policy.holdpkg` (`5`); `--yes` on TTY confirms only the reviewed, revalidated plan bound to `plan_digest`; `--plan-digest <sha256>` exact `sha256:<64 lowercase hex>` mismatch or drift -> `plan.stale` (exit `5`) no elevation; `--yes` never supplies choices/review/HoldPkg/auth or maps to `pacman --noconfirm`. |
| **TP-CHOICE-01** | Provider ambiguity fixture; group target, inner/outer conflict, ignored explicit, origin change, AUR multi-pkgbase ambiguity fixtures; interactive provider re-resolve loop; noninteractive variants | resolver with `Choice`/`ResolvedChoice` inputs | Only `Choice(PROVIDER)`/`ResolvedChoice(PROVIDER)` exists: deterministic ordered candidates/no default; matching `ResolvedChoice` re-resolves to same plan digest; stale choice_id -> stale/choice.required; noninteractive provider ambiguity -> `choice.required` (`5`) before mutation/elevation. Group target -> `usage.invalid_target` (`2`); conflicts/ignored explicit/origin change -> `policy.refused` (`5`) with no choice/consent override; AUR multi-pkgbase returns ordered error/`choice.required` (no ResolvedChoice; rerun with explicit pkgbase). |
| **TP-LOCK-01** | Injected fake lock manager/cache/state/journal/helper; concurrent same-DBPath mutation; symlink/trailing-slash DBPath; GC attempted while pin held; fake prompts/network/build steps | execute/mutation lifecycle | Cache global shared maintenance held with at most one inner cache resource OR state lock; all released before prompts/network/build/pacman; per-canonical-DBPath transaction gate acquired after inner locks and held from pre-launch pin/intent through child exit/post-run reconciliation; build gate held only across build and never with transaction gate; durable pin/lease protects artifact across child lifetime and survives crash as safe extra pin; `db.lck` never created/opened/flocked/deleted; lock fds `O_CLOEXEC`; duplicate mutation fails busy no second spawn. |
| **TP-HOOK-01** | Official install planned with host hooks; AUR/external/local artifact install attempt | resolve/plan/execute | Official installs delegate to/preserve host pacman hooks (no bypass flags), preview marks advisory hook/manual effects; AUR/external/local artifact install blocked until root-owned hook policy enforcement and fails appropriately (`policy.verified_staging_unavailable` for AUR/external/local artifact installation; CLI mutations reject non-official `--source` with `policy.source_unsupported`); completed results include `manual_effect_flags` using fixed token set `hooks`, `scriptlets`, `.pacnew`, `reboot`; never claims hook effects verified/undone; hook/scriptlet success never inferred from exit 0. |
| **TP-PROV-01** | Fixtures for signed-verified, unsigned-optional, manifest-verified external/AUR/official sources; keyring/config/policy variants; root/cache/DB/db.lck/hook variants; canary secret in source config/env | resolve/preview/JSON/journal | Snapshot/selection/context digest include verification status, manifest/signature digest, trusted signer fingerprints, keyring identity/version, policy/config fingerprints, `pscku.sources.v1` registry fields (id/kind/location/fingerprints/allowed_origins/enabled/limits), source staleness/fetched_at/revision/age_seconds, and full root identity (`root_path`, `db_path_canonical`, `cache_dir_canonical`, `db_lock_path_canonical`, `hook_dirs`, `allows_host_mutation`, `root_fingerprint`); unsigned-optional never labeled signed-verified; no secret appears in plan/diagnostics/journal/JSON; digest changes on verification/keyring/policy/source/root/cache/DB/lock/hook change. |
| **TP-JSON-01** | Dry-run success, blocked resolution, stale plan, offline refusal, unattended refusal, root override denial, non-official `--source` refusal, verification failure | CLI adapter with `--json` | Every outcome emits one `pscku.output.v1` envelope; failures `ok:false`,`data:null`, diagnostics in `error.details.diagnostics`; dry-run data canonical fields including optional bounded `data.plan`; exact mapping per Section 13.3/cli-contract §8.3 exit codes (`2/3/4/5/1`); no raw child exit status as pscku exit. |
| **TP-VER-01** | `R1: a=1`; fixture metadata `depends` edge cases: `a=1.5-2` vs `a>1.5`, `a=1.5-1`, epoch cases, `~` separator | resolve dependency assertions | Matches Section 6.2/version-model vectors: missing `pkgrel` skips release comparison; epoch dominance; `~` is separator; raw strings retained; invalid constraint returns `planner.constraint.invalid`. |
| **TP-GRAPH-01** | `R1: a depends c`; `R1: b depends c`; `R1: d depends a,b` | install `d` | Topological groups put `c` before `a`/`b` (deterministic order `a` then `b` within same level by raw-name key), `d` last; edges/actions order deterministic; repeated resolution identical digest. |
| **TP-GRAPH-02** | Diamond with a provider shortcut and installed dependency | install targets | Only selected/needed nodes in graph; installed satisfier edge doesn't add node; deterministic ordering/tie keys; no duplicate actions. |

### 14.3 Assertion checklist for every scenario

- Structured result (`status`, codes, details, provenance/actions/groups) matches expectation; no dependence on stdout prose.
- Determinism: run twice -> identical canonical plan/diagnostics/digest; map/iteration order never changes output.
- Dry-run/resolve-only tests prove no network/fetch/build/elevation/cache/state/journal writes/locks via injected fakes; snapshot acquisition is caller-owned and passes provenance/staleness.
- Security invariants: no secrets in diagnostics/journal/plan; never calls forbidden flags/`db.lck` mutation/trust weakening; AUR requires review/pinned commit/file modes+hashes; invalid/stale sources contribute nothing; offline mutation refused; alternate-root never authorizes host mutation.
- Failure tests assert journal/event ordering (write-ahead before spawn; evidence before classification), lock/pin ordering, unresolved-operation blocking, and that no automatic retry/rollback/force-kill occurs.
- JSON/error tests assert canonical envelope, `ok:false data:null` diagnostics in `error.details`, and Section 13.3 exit mappings.

## 15. Supersedes/Deviations from research (v1 narrowing)

The canonical v1 decisions below intentionally narrow or supersede proposals in the research contracts and previous planner drafts; implementation must follow v1 and record these deviations rather than silently mixing behaviors:

1. **Helper and installation scope:** V1 helper accepts only closed actions `install`, `remove`, and `full-upgrade`; local/AUR/external package-file installation, `-U`, user-cache paths, and root-side staging are deferred. AUR/external/local artifact installation fails closed `policy.verified_staging_unavailable` (CLI exit `5`) before fetch/build/elevation; there is no `makepkg --install`/`--syncdeps`/`install_after_build=true` route. The planner retains stage-5 blocked/deferred modeling for artifact-install workflows, while CLI `install` remains official-repository only.
2. **AUR lifecycle:** No automatic AUR fallback and no `--source aur install` install modes in v1; CLI mutations reject `--source external|aur` with `policy.source_unsupported` (exit `5`) and remove `--aur`/`--no-aur`. AUR uses explicit `pscku aur search|info|review|build|install`: `aur review` creates `pscku.aur.approval.v1` (`pkgbase`, `commit`, ordered `files[{path,mode,sha256}]`, `created_at`) in TTY only; missing required approval -> `planner.review.required` (`review.required`, `5`), explicitly queried missing record -> `planner.review.not_found` (`review.not_found`, `4`), existing mismatched/invalid record -> `planner.review.invalid_approval` (`verification.failed`, `5`). `aur build` config rules: `aur.build.backend` is closed schema enum `bwrap|nspawn|podman`, default `bwrap` (invalid enum/type/unknown key -> config error `3`; valid non-`bwrap` recognized but unsupported v1 -> `sandbox.unavailable`, `3`), `aur.build.network` defaults false (`true` rejected `policy.refused`, `5`), `install_after_build` defaults false (`true` rejected `policy.install_after_build_unsupported`, `5`), `--allow-network` is per-invocation interactive TTY only (default no; noninteractive/`--no-input` refused `consent.required`, `5`), fail closed if sandbox/backend unavailable, no unsandboxed fallback; fixed admin-provisioned rootfs supplies build/check deps, unmet fails `planner.build.dependency_unmet` -> `build.failed` (`1`) with no auto-install; `aur install` fails closed `policy.verified_staging_unavailable`. AUR pkgbase build units and split packages are modeled with `build_depends`/`check_depends` build graph and internal split dependencies.
3. **Official-only executable install and `sources.order`:** `sources.order` is read-only `search`/`info` discovery ordering only; official install/full-upgrade ordering always follows `pacman-conf` repository order. `install`/`remove`/`upgrade` resolve official repositories only and never consult external or AUR sources or automatically fall back; `--source` applies only to read-only `search`/`info`; planner external catalog resolution is read-only for `search`/`info` previews only, never an install path.
4. **No reinstall/downgrade/recursive/no-save/root helper paths:** `REINSTALL`, `DOWNGRADE`, recursive remove (`--recursive`/`-Rs`), `--no-save`/`-Rn`, and alternate-root mutations are not supported in v1 planner/helper; requests fail closed with typed diagnostics and no helper route. CLI `--recursive`/`--no-save` fail `usage.unknown_flag` (`2`); internal planner API `planner.action.*` maps to `policy.refused` (`5`) with details; `cli-contract.md` v1 is aligned with these narrowed/removed options.
5. **Fixed policy, no overrides:** Provider ambiguity fixed `REQUIRE_EXPLICIT` with provider-only `ResolvedChoice(PROVIDER)`; runtime cycles fixed `WARN_AND_ORDER`; build cycles reject; conflicts/ignored explicit/origin changes fail closed `policy.refused` with no choice/consent override; group targets rejected; AUR multi-pkgbase ambiguity errors with ordered candidates and explicit pkgbase rerun; no policy override knobs; `validate_before_execute` is mandatory always true.
6. **Pure planner and caller-owned snapshot:** `resolve`/dry-run are pure/in-memory with no network/fetch/build/elevation/cache/state/journal writes; CLI online dry-run may perform read-only metadata requests into an in-memory snapshot; offline uses cached verified metadata labeled offline/stale; staleness/provenance are passed into the resolver.
7. **Offline and unattended:** Offline mutations fail `offline.refused` (exit `3`); cached/offline/stale results carry `fetched_at`/revision/age labels; stale/missing external/AUR metadata blocks new plans; no silent stale override; upgrade dry-run uses existing sync DBs with stale warning. CLI unattended/non-TTY/`--no-input` gate wins before config/planner resolution with `policy.unattended_unsupported` (exit `5`), including held removals; planner/API noninteractive held removal outside CLI gate emits `planner.hold.refused` -> `policy.holdpkg` (`5`); `--yes` only confirms a reviewed, revalidated plan digest.
8. **Digest and stale binding:** Plan/context digest is mandatory and covers snapshot/config/installed/root identity/policy/keyring/provenance/approvals/consents/choices, with the explicit canonical inclusion/exclusion list in §4.2 (excluding self-referential `plan_digest` bindings, approval/record timestamps, volatile freshness timestamps/age, and map order). `--plan-digest <sha256>` (exact `sha256:<64 lowercase hex>`) and `--yes` bind to the reviewed/revalidated plan digest; drift/mismatch -> `planner.plan.stale` mapped to CLI `plan.stale` exit `5`, no elevation; dry-run `--plan-digest` compares against newly resolved dry-run digest. Alternate-root plans carry full root identity (root/cache/DB/db.lck/hook paths + fingerprint) in context digest and `authorizes_host_mutation=false`; any drift fails `plan.stale`.
9. **External manifest `(name, arch)` and metadata:** External candidates are keyed by `(name, arch)`; same-name exact-arch and `any` coexist (exact-arch preferred within source); duplicate `(name, arch)` and duplicate filenames are integrity errors; official duplicate literal names remain integrity errors. Only signed manifest external sources are supported in v1 (`pacman-repo` rejected `policy.source_unsupported`, exit `5`, at add/load until a verified adapter exists). Manifest v1 lacks dependency/conflict/provides/replaces metadata: resolution requiring those fields fails closed `planner.external.metadata_unavailable` -> `policy.metadata_unavailable` (`5`) unless a future verified adapter is implemented; no implicit fetch/inference.
10. **Full upgrade advisory refresh drift:** `FULL_UPGRADE` has `expected_after=null` and `refresh_baseline`; post-run reconciliation classifies from observed host evidence and refresh-generation drift rules; no false `PARTIAL`/`UNKNOWN` solely because refreshed repo targets changed; never claims precomputed exact target certainty.
11. **Locks/pins/recovery:** Follow `pacman-locking.md`/`cache-offline.md`: cache global shared maintenance + at most one inner cache resource or state lock; release all before prompts/network/build/pacman except the narrow per-source refresh lock `locks/source-<id>.lock` held across one source refresh fetch/verify/commit; per-canonical-DBPath transaction gate from pre-launch pin/intent through child exit/post-run reconciliation; build gate across build; durable pins/leases; never touch `db.lck`. Journal state lives under `$XDG_STATE_HOME/pscku/v1/ops/<operation-id>/...`; approvals under `$XDG_STATE_HOME/pscku/v1/approvals/<approval-key>.json`. Unresolved `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` blocks new mutation plans with `state.unresolved_operation` (exit `5`) until explicit `pscku repair` acknowledgment/repair records (`no-change-verified`/`partial-accepted`/`administrator-will-repair`; plus `--cache-maintenance` for pscku cache cleanup under exclusive maintenance lock); prior operation's own classification remains `transaction.partial`/`transaction.unknown` (`1`).
12. **Hold/ignore separation:** `HoldPkg` is removal-only with explicit precedence: CLI unattended/non-TTY/`--no-input` gate wins before config/planner resolution with `policy.unattended_unsupported` (`5`), including held removals; planner/API-level noninteractive held removal outside CLI gate emits `planner.hold.refused` -> `policy.holdpkg` (`5`); interactive TTY emits warning/flag `planner.hold.target` then pacman's preserved HoldPkg default-No prompt is final (`--yes` cannot pre-answer); `IgnorePkg` and `IgnoreGroup` are separate filters using `ignore_policy_skips`/`planner.dependency.ignored`; ignore rules never block removal; HoldPkg never skips upgrades/dependencies; explicit ignored targets fail `planner.policy.ignored_explicit` (`policy.refused`, `5`) with no opt-in/choice override.
13. **Machine output/error mapping:** Preview JSON uses canonical `pscku.output.v1` mutation dry-run data (`dry_run`, `operation`, `plan_digest` as `sha256:<64 lowercase hex>`, `requires_confirmation`, `requires_review`, `changes`, `manual_effect_flags` fixed tokens, `freshness`, and optional bounded `plan` details in `data`); blocked/failure is `ok:false data:null` with diagnostics in `error.details.diagnostics` (public Diagnostic JSON has lowercase severity/stage, no schema field); complete diagnostic-to-CLI code/family/exit mapping is Section 13.3, mirroring `cli-contract.md` §8.3. `plan.stale`, `policy.unattended_unsupported`, `policy.verified_staging_unavailable`, `policy.source_unsupported`, `policy.metadata_unavailable`, `policy.install_after_build_unsupported`, `state.unresolved_operation`, `state.operation_not_found`, and `review.not_found` are explicit v1 CLI error codes used by the planner mapping.
14. **Desktop notifications:** v1 CLI emits no desktop notifications; the `desktop` module surface is dormant/future. Planner `manual_effect_flags` and JSON output are unaffected by notifications.
15. **`--cache-maintenance` repair:** `pscku repair --cache-maintenance` is included as an explicit pscku-owned cache maintenance action under exclusive cache maintenance lock (known owned temp/orphan cleanup, usage recompute, corrupt cache quarantine; TTY confirmation; never pacman DB/cache/locks/package files).

## 16. Deferred decisions, remaining interactions, and implementation notes

1. **Exact Go package/type layout and JSON schema names** are not fixed here; fixtures should lock down canonical serialization/digest ordering independently of internal layout.
2. **External metadata-bearing sources:** Manifest v1 is identity-only; signed manifest is the only external kind accepted in v1 (`kind:"pacman-repo"` rejected `policy.source_unsupported`, exit `5`, at add/load). Planning that needs dependency/conflict/provides/replaces metadata requires a future implemented verified metadata adapter and tests; until then those planning paths fail closed `planner.external.metadata_unavailable` -> `policy.metadata_unavailable` (`5`).
3. **AUR build execution details** (sandbox rootfs template identity, `makepkg` argv/env allowlist, split-output artifact selection, `--allow-network` consent record storage) are implementation-owned but must match `security-model.md` BUILD-01..08 and `build-sandbox.md` fail-closed preflight; approval files include exact `path`, `mode` (`100644`/`100755`), and `sha256`; no unsandboxed fallback.
4. **Multiple virtual constraints** follow libalpm per-constraint checking with a warning; no strict co-satisfaction policy switch is exposed in v1.
5. **Advisory backtracking solver** (if ever added) must be a separate, off-by-default, bounded, explicitly-labeled planning aid that presents alternative provider choices; it must never silently substitute results into pacman arguments or bypass choices/conflicts/review.
6. **Integration tests with real pacman/makepkg** must be opt-in and run only in disposable containers/VMs; default unit/acceptance tests use fake runners/fixtures with no root or network.
7. **Performance:** candidate/provider indexes can be built per snapshot, but selection rules must remain deterministic and metadata validation must not be skipped for speed. No performance claim is made here.
8. **CLI contract alignment:** `cli-contract.md` v1 is aligned with these canonical decisions (official-only `install`/`remove`/`upgrade`; `--source` only on read-only `search`/`info`; `policy.source_unsupported` including `pacman-repo` rejection; `policy.metadata_unavailable`; `state.unresolved_operation`; `state.operation_not_found`; `repair --cache-maintenance`; explicit `aur search|info|review|build|install`; approval `files[{path,mode,sha256}]`; `--plan-digest`; `--allow-network`; lowercase Diagnostic JSON without schema; and the §8.3 mapping table). Implementation must keep this planner and that contract in lock-step; any future divergence requires updating both specifications together.
