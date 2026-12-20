# Arch Linux Mirror Research for pscku

- **Research date:** 2026-12-20 (UTC)
- **Scope:** official mirror discovery/status, selection signals, ranking, failover, freshness, retry/backoff, polite client behavior, and offline/custom mirrors.
- **Method:** read-only inspection of official Arch Linux pages, APIs, manuals, ArchWiki, Arch RFCs, and ArchWeb source. No package transactions, installs, or host configuration changes were performed.
- **Status:** research and recommendation; thresholds marked “proposed” are pscku policy choices, not Arch Linux requirements.

## Decision summary

1. **Use the versioned ArchWeb API, not the legacy status URL, as primary discovery.** On 2026-12-20 the legacy `/mirrors/status/json/` response carried `Deprecation: true` and `Link: </api/v1/mirrors/status/>; rel="successor-version"`. `/api/v1/mirrors/status/` returned the same status schema and an ETag, with `Cache-Control: max-age=311` [S2][S4].
2. **Do not treat `active: true` as health.** At access time 1,194 URLs were listed as active, but 103 had `score: null` and `completion_pct: 0` [S2]. Filter on successful checks, freshness, and completion; `active` is only directory eligibility.
3. **Use server metadata for discovery, not as a local latency measurement.** Arch measures reachability and sync lag from its own check locations. `score`, `delay`, `duration_avg`, and `duration_stddev` are useful priors, but pscku should learn from its own successful/failed transfers and do only bounded probes [S1][S4].
4. **Select from a small top cohort with randomized tie-breaking, then fail over across distinct mirror hosts.** ArchWeb deliberately shuffles its status-filtered mirrorlist to avoid overloading the first entry [S4]. Always choosing the single lowest score creates a thundering herd.
5. **Keep metadata and package transfers consistent.** Pin all repositories needed by one transaction to one mirror/sync snapshot; only rotate before restarting a refresh, or restart the refresh coherently. Mixing repository metadata generations risks partial upgrades [S5].
6. **Treat transient failures and permanent artifact failures differently.** Retry connection resets/5xx/408 with jittered exponential backoff; honor `Retry-After` on 429/503 and prefer another mirror; do not retry 403/404 repeatedly; fail closed on signature/checksum failures [S17][S18].
7. **Bound stale data explicitly.** Honor HTTP caching/ETag, keep a last-known-good mirror list for outages with a visible “degraded” state, and reject or require opt-in for mirrors/metadata beyond a configured staleness limit. Offline and custom modes must be explicit and must not silently fall back to network mirrors.
8. **No universal numeric mirror rate limit is published.** Arch documents etiquette and sync rules, and some mirrors individually enforce limits. Implement adaptive backoff, caching, and bounded concurrency rather than assuming an allowance [S5][S11][S12].

## 1. Official discovery and metadata

### 1.1 Status API and schema

Primary endpoints observed on 2026-12-20:

- `https://archlinux.org/api/v1/mirrors/status/` — preferred; status response `version: 3` [S2][S4].
- `https://archlinux.org/api/v1/mirrors/status/tier/{tier}/` — same schema filtered by tier (`tier` values include 1 and 2) [S4].
- `https://archlinux.org/api/v1/mirrors/{name}/` — mirror details, response `version: 5`; adds `tier`, `upstream`, and per-URL check `logs` (check time, observed `last_sync`, duration, success, error) [S2][S4].
- `https://archlinux.org/api/v1/mirrors/locations/` — check locations (`version: 1`) [S4].
- Legacy `/mirrors/status/json/`, `/mirrors/status/tier/{tier}/json/`, and `/mirrors/{name}/json/` still worked but returned deprecation headers [S2][S4].

Top-level status fields: `version`, `urls`, `cutoff`, `last_check`, `num_checks`, and `check_frequency`. On access, `cutoff` was `86400` seconds (24 hours), `check_frequency` was about 917–925 seconds, and `num_checks` was 93–94 checks in the preceding 24 hours [S1][S2]. Check cadence is therefore about 15 minutes; status data is not real-time.

Per-URL fields and meaning:

| Field | Meaning / use |
| --- | --- |
| `url`, `protocol`, `details` | Base mirror URL, scheme (`http`, `https`, `rsync`), and ArchWeb detail link. |
| `active` | Directory eligibility flag; not proof of reachability or completeness. |
| `country`, `country_code` | Geographic label; a weak locality hint, not a hard quality guarantee. |
| `ipv4`, `ipv6`, `isos` | Capability flags for address families and ISO hosting. |
| `last_sync` | UTC timestamp parsed from the mirror’s root `lastsync` file during the latest successful check (null if none) [S1][S4]. |
| `completion_pct` | Fraction of checks in the 24-hour window that successfully connected and read `lastsync`; below 100% may be unreliable [S1][S4]. |
| `delay` | Mean `check_time - last_sync` over checks, in seconds; Arch says values under one hour are ideal [S1][S4]. |
| `duration_avg`, `duration_stddev` | Mean and standard deviation of the Arch checker’s connect/read time for `lastsync`; not pscku’s latency [S1][S4]. |
| `score` | Lower is better: `(hours_delay + duration_avg + duration_stddev) / completion_pct` [S1][S4]. Null when no successful check data exists. |

Important edge cases:

- `last_sync` in the status response is the most recent successful `lastsync` observation in the 24-hour window, not a live read of the mirror. On access, a mirror’s direct `lastsync` was 2026-12-20T09:59:39Z while the status feed reported 09:34:04Z from its last successful check [S2][S4]. A direct `lastsync` fetch is the authoritative per-mirror probe when validating/failing over.
- ArchWeb’s checker expects `lastsync` as epoch seconds at the mirror root; unparsable data is logged as a failure [S4]. A dated snapshot also showed `lastupdate` at the mirror root, but Arch status checks use `lastsync` [S1][S4].
- The status page lists out-of-sync mirrors as well as successfully syncing ones. Filtering is the client’s responsibility [S1][S5].
- Bandwidth is present in ArchWeb’s internal model but is not returned by the status schema; do not expect a usable bandwidth field [S4].

### 1.2 Mirrorlist generator and tier information

The official Mirrorlist Generator accepts country, protocol (`http`/`https`), IP family (IPv4/IPv6), and `use_mirror_status=on` [S3]. Source inspection clarifies its behavior:

- Without status filtering, URLs are sorted by country, mirror name, and URL.
- With status filtering, only URLs whose status score exists and is `< 100` are included, and the result is **randomly shuffled** rather than ordered by score [S4].
- The generator uses Arch’s internal mirror database, including tier and availability metadata, but the public status JSON does not include `tier`; use the detail endpoint or tier endpoint when tier matters [S3][S4].

Arch has a tier model: Tier 1 mirrors are high-capacity mirrors selected to sync from the Tier 0 source; Tier 2 mirrors sync from Tier 1. Tier reflects infrastructure role and upstream topology, not client download speed [S11][S16]. Tier 2 guidance says mirrors should sync no more often than hourly but at least daily, and sync from a Tier 1 mirror [S11]. Use tier/upstream as diversity and confidence signals, not as the primary client ranking.

### 1.3 Existing client tools

- **Reflector** reads the Mirror Status JSON, filters, optionally measures download rate, and writes a pacman mirrorlist. Its cache timeout defaults to 300 seconds, and it exposes filters for age, delay, score, protocol, country, completion percentage, IP family, and ISOs [S6][S7][S8].
- **rankmirrors** tests connection/opening speed of a provided mirror list. ArchWiki recommends using ranking tools sparingly—no more than roughly every 1–2 weeks—to avoid unnecessary server load [S5][S9].
- ArchWiki warns that country filtering can be counterproductive, that local network conditions matter more than distance, and that the default mirrorlist’s CDN entries are often sufficient for speed [S6].

## 2. Selection signals and ranking policy

### 2.1 Hard filters before ranking

Proposed pscku defaults, configurable by mode:

- Require `protocol` allowed by policy; **HTTPS by default**, HTTP only with explicit opt-in. Do not silently downgrade to HTTP after an HTTPS/TLS failure [S5][S10].
- Require an address family supported by the local network (`ipv4` or `ipv6`), plus the corresponding successful connection/check evidence.
- Require `active`, a finite `score`, a non-null `last_sync`, and a usable `completion_pct`. Starting thresholds: `completion_pct >= 0.98` for primary candidates and `>= 0.90` only for degraded fallback; require 100% for strict mode. Arch recommends using up-to-date mirrors and notes values below 100% may be unreliable [S1][S5].
- Prefer the official generator heuristic `score < 100`, then rank within that pool; do not use score alone because it can mask low completion percentage or local network mismatch [S1][S4].
- Require `isos` only for ISO operations; it is irrelevant to package/repository traffic.
- Deduplicate candidates by mirror host/name so fallbacks do not all point at the same server. Prefer different country/upstream/tier only after quality filters, and do not force a country filter [S6].

### 2.2 Freshness policy

Arch’s status cutoff is 24 hours, μ delay under one hour is described as ideal, and Tier 2 mirrors are expected to sync at least daily [S1][S11]. Proposed client-side freshness bands, based on `effective_age = now - last_sync` and `delay`:

| Band | Proposed condition | Behavior |
| --- | --- | --- |
| Fresh | `effective_age <= 2h` and `delay <= 1h` | Preferred pool. |
| Acceptable | `effective_age <= 24h` and completion threshold met | Allowed, especially as fallback. |
| Stale | `effective_age > 24h`, missing/invalid `last_sync`, or status cutoff exceeded | Exclude by default; require explicit stale/offline opt-in and warn. |
| Suspect | Direct `lastsync` probe fails/invalid, or direct timestamp is materially older than expected | Quarantine and rotate. |

These bands are pscku proposals, not Arch policy. Recompute age from timestamps at selection time; never treat “cache fetched recently” as “mirror synced recently.”

### 2.3 Ranking within eligible candidates

Use a two-stage score:

1. **Server-side prior:** freshness band, then a normalized combination of `delay`, `score`, and `duration_stddev`. High variance is a risk signal even if average duration is low [S1].
2. **Client-side evidence:** passive EWMA of recent transfer success, throughput, TTFB, and failures per mirror. Seed new candidates with a small, bounded probe of `lastsync` (tiny GET) or first real transfer rather than a full speed test.
3. **Diversity/load spreading:** among candidates within a near-tie band, choose randomly or weighted-randomly; rotate preference across independent operations. This mirrors ArchWeb’s shuffle and avoids concentrating all pscku clients on one “best” mirror [S4].
4. **Fallback ordering:** keep at least two distinct mirror hosts after the primary. Prefer different upstream/tier where quality is comparable.

### 2.4 Consistency and trust

- Configure all repositories used together with the same selected mirror for a refresh/transaction. ArchWiki warns that when mirrors are specified directly in `pacman.conf`, the same mirror must be used for all repositories; mixing mirrors can otherwise result in incompatible packages and partial upgrades [S5].
- Package content authenticity is enforced through Arch’s package-signing trust model (`SigLevel`, keyring), not through mirror status or HTTPS alone. Preserve configured signature checks; never “fix” a mirror problem by weakening trust [S10][S15].
- If metadata or a package fails signature/checksum validation, fail closed, quarantine that mirror/artifact, and report it. Do not silently downgrade validation or retry until an unsigned copy is accepted [S10][S15].

## 3. Recommended resilient selection and failover algorithm

### 3.1 High-level flow

1. **Mode check:** if offline mode is active, use only local/offline sources and stop. If explicit pinned/custom mirrors exist, build candidates from them with their configured priority; do not erase them when official status is unavailable.
2. **Load status metadata:** use in-memory/persistent cache. If older than the response’s `Cache-Control` max-age (or a local 5-minute minimum), issue a conditional GET with `If-None-Match` and stored ETag; treat 304 as cache-valid [S2][S4][S17]. Do not poll more often than necessary.
3. **Validate schema:** accept known `version` values and tolerate additive fields; reject an unknown incompatible shape and fall back to cache/static mirrorlist. Record `last_check`, `cutoff`, and `check_frequency`.
4. **Build candidates:** apply hard filters, deduplicate by host, attach tier/upstream/log detail only when needed, compute dynamic `effective_age`, and assign freshness bands. Exclude null-score/zero-completion URLs unless the user explicitly requests an experimental/stale list.
5. **Rank and choose:** use the two-stage score, then randomized weighted choice within the near-tie top cohort. Keep an ordered fallback list of distinct hosts. Never hard-code the single global lowest score.
6. **Probe on first use or after failure:** fetch the selected mirror’s root `lastsync` with a short timeout. If unavailable/invalid or older than its status snapshot suggests, mark suspect and try the next fallback. Cache successful probe metadata briefly.
7. **Fetch with failover:** for a metadata refresh, download all required repo DBs from one mirror snapshot; if any required DB fails, restart the refresh with the next mirror rather than mixing mirrors. For independent package downloads, retain the chosen mirror snapshot and fail over package requests to a compatible mirror only when package filename/signature checks still validate.
8. **Commit atomically and record provenance:** store selected mirror URL, observed `lastsync`, status `last_check`, fetch time, and degradation flags. Only replace the previous mirrorlist/cache after validation succeeds. If all candidates fail, preserve last-known-good data and surface a clear error/degraded state.
9. **Update health:** record success/failure and latency; reset or decay penalties on success; open a circuit breaker for repeatedly failing mirrors; probe half-open after cooldown.

### 3.2 Error classification, retries, and backoff

Use a total deadline and a small per-source attempt budget. Retry only idempotent requests/transfers that can be safely resumed or restarted.

| Condition | Same mirror retry? | Fail over? | Recommended handling |
| --- | --- | --- | --- |
| DNS failure, connect timeout, reset, truncated transfer | At most once after a short jittered delay | Yes | Treat as transient; move to next mirror if budget short. |
| HTTP 408, 500, 502, 504 | Yes, bounded | Yes | Exponential backoff with full jitter; cap delay; respect total deadline. |
| HTTP 429 or 503 | Do not hammer | Yes | Honor `Retry-After` (seconds or HTTP-date) as a minimum cooldown; choose another mirror rather than blocking on a long wait [S17][S18]. |
| HTTP 401/403 | No | Yes | Treat as denied/blocked; longer cooldown and diagnostics. |
| HTTP 404/410 | No repeated retry | Yes | Mark artifact missing for that mirror/snapshot; revalidate mirror freshness; rotate. If a repo DB 404s, mistrust that mirror’s snapshot. |
| Invalid signature, checksum, archive, or metadata parse error | No | Fail closed / only switch after preservation | Never weaken verification; quarantine mirror and report. |
| Status API 5xx/429/network error | Bounded retry | Use cached status | Keep last-known-good list up to a configured max stale age, visibly marked degraded. |
| Status API 304 | Yes (successful validation) | No | Reuse cached JSON; do not rewrite mirrorlist solely because validation succeeded [S17]. |

Suggested retry mechanics:

- **Transient retry budget:** up to 3 attempts total per request or mirror step, exponential base around 1 second, full jitter (`random(0, min(cap, base * 2^n))`), cap around 30 seconds for immediate retries. Honor `Retry-After` when present; if it exceeds the operation deadline, fail over immediately [S17].
- **Circuit breaker:** after e.g. 3 consecutive hard/transient failures, open for 5 minutes; double up to 1 hour on repeated failures; allow one half-open probe after cooldown. Separate per-artifact 404 state from whole-mirror health.
- **Timeouts:** use short connect/header/idle timeouts (e.g., 5–15 seconds) and an overall metadata deadline; package transfers should use a low-speed/stall timeout rather than a fixed total-duration timeout. Arch’s pacman exposes `DisableDownloadTimeout` for low-speed/timeout defaults, showing those defaults can conflict with proxies/gateways; make timeouts configurable [S10].
- **Concurrency:** serialize status refreshes; bound probes (small number) and downloads. Pacman’s `ParallelDownloads` is optional and its default is sequential if unset; increasing concurrency raises mirror load [S10].
- **Resume safety:** only resume a `.part` file when server validators (ETag/Last-Modified) and range response confirm the same representation; otherwise discard and restart. Never concatenate an error page with a package.
- **No retry storms:** jitter retries across clients, add an in-flight request lock/deduplication, and never retry all mirrors in parallel on every failure.

## 4. Stale metadata handling

Maintain three distinct ages; do not conflate them:

1. **Status freshness:** `now - status.last_check`. The 24-hour `cutoff` bounds what status logs mean [S1][S2]. A cached response remains usable only within configured bounds.
2. **Mirror sync freshness:** `now - url.last_sync` (and direct `lastsync` when probed). `last_sync` may be null and should always be recomputed against current time.
3. **Local repository/cache freshness:** local sync DB/package cache timestamp versus the selected mirror’s current artifact validators (`Last-Modified`/ETag where available) and successful refresh time.

Rules:

- If status cache is older than its max-age, conditionally revalidate. If the network is down, allow a bounded last-known-good cache (proposed: up to 24 hours; configurable) only in degraded mode; age out individual mirrors dynamically.
- If `last_check` is old, do not infer that mirrors are still fresh because `last_sync` looked recent when cached. Recompute age at use time.
- If a direct `lastsync` probe disagrees with the status snapshot, prefer the direct observation for that mirror and update local health; re-fetch status later [S1][S4].
- If all candidates are stale, absent, or unknown, return a failure for mutating/install operations rather than silently mixing old DBs with new packages. Read-only/offline queries may proceed only when explicitly allowed, with warning.
- After switching mirrors or repairing a broken mirror, force a full metadata refresh from the new mirror. ArchWiki notes that forcing pacman DB refresh (`-Syy`) is normally wasteful and only justified in cases like switching a broken mirror, but switching coherently matters [S5].
- Never run partial upgrades: Arch only supports full system upgrades, and stale/mixed repository metadata can cause dependency/version failures [S5][S15].

## 5. Offline and custom mirrors

- **Offline/local repositories are first-class.** Pacman supports local `file://` repositories in `pacman.conf`; custom repositories can be built with `repo-add`, and offline installation workflows use local repositories plus cache/sync database copies [S10][S13].
- **Cache behavior:** `CacheDir` searches multiple directories in order and downloads to the first writable cache; package caches can support offline/recovery installs, but stale cache is not the same as fresh mirror metadata [S10][S13].
- **`CacheServer`:** pacman tries cache servers before regular servers, does not remove them from the pool on 404, and does not use them for database files [S10]. If pscku models cache servers, preserve those distinctions rather than treating a cache as a full mirror.
- **Custom mirror mode:** accept explicit mirror base URLs; append `$repo/os/$arch` if modeling pacman repository URLs. Do not require official status availability for custom mirrors. Probe an Arch-layout `lastsync` if present; otherwise use repository artifact `Last-Modified`/ETag, repeated successful observations, and user-configured freshness expectations. Absence of official metadata must be visible, not treated as a perfect score.
- **Unofficial mirrors** are not in the official `pacman-mirrorlist` and are not covered by Arch’s official status service; treat them as explicitly user-trusted overrides [S14].
- **Mode precedence:** offline/local source > explicitly pinned custom source > official status-ranked mirrors, unless the user explicitly requests otherwise. Offline mode must make zero network attempts. Custom-only mode must not silently escape to public mirrors on failure.
- **Security with custom mirrors:** preserve `SigLevel`/keyring verification and refuse silent protocol downgrade; a custom HTTP mirror is an explicit trust decision [S10][S15].

## 6. Politeness, rate limits, and uncertainty

Observed/documented constraints:

- Arch status responses carried `Cache-Control: max-age=311` and ETag; reflector defaults to a 300-second cache [S2][S4][S7]. Status checks run roughly every 15 minutes, so more frequent polling does not reveal materially fresher official data [S1][S2].
- Mirrorlist generation with status filtering shuffles results specifically to prevent users from overloading the first mirror [S4].
- ArchWiki asks users to run ranking tools sparingly (roughly no more than every 1–2 weeks) and warns about bandwidth costs to mirrors [S5][S6].
- Mirrors are independently operated; some enforce rate limits resulting in 403/slow transfers, but there is **no single documented numeric quota** for pscku across Arch mirrors or for the status API. A DeveloperWiki talk page discusses possible limits (e.g., 4 parallel downloads, 100–200 packages/minute per IP), but these were discussion suggestions, not adopted policy [S12].
- Send an identifying `User-Agent` (product/version and optional contact), request compressed JSON if supported, cache aggressively, use conditional GET, and avoid probing every mirror on every run. Honor `Retry-After` and stop/back off on repeated 403/429 responses [S17][S18].

Open uncertainties to track:

1. **Legacy API sunset:** deprecation headers point to v1, but no `Sunset` header was present on 2026-12-20; keep a versioned fallback and monitor headers [S2][S4].
2. **API v1 documentation:** no public OpenAPI/root index was found at `/api/v1/`; schema behavior was confirmed from ArchWeb source and live responses. Pin tests to returned version fields and tolerate additive fields [S2][S4].
3. **Actual per-mirror quotas:** not centrally published; limits may vary by operator, path, protocol, and time. Adaptive client-side behavior is safer than fixed assumptions [S12].
4. **Status refresh jitter:** observed `num_checks` and `check_frequency` vary; `last_check` can lag wall-clock time. Do not assume deterministic check completion times [S1][S2].
5. **Tier/metadata migration:** RFC 0029 proposes moving mirror definitions to a GitLab-managed source of truth and consuming JSON from it; the public status schema may evolve [S16]. Monitor `version` and deprecation headers.
6. **Custom mirror freshness:** there is no universal freshness file or status contract for custom/unofficial mirrors; policy must be explicit and validation-based [S13][S14].

## Sources (all accessed 2026-12-20 UTC)

- **[S1]** Arch Linux, *Mirror Status* (live page and status check at 2026-12-20 09:36 UTC). https://archlinux.org/mirrors/status/
- **[S2]** Arch Linux, *Mirror Status API v1* and legacy JSON endpoints (live responses/headers fetched 2026-12-20 09:58–10:00 UTC). https://archlinux.org/api/v1/mirrors/status/ ; https://archlinux.org/mirrors/status/json/ ; https://archlinux.org/api/v1/mirrors/status/tier/1/ ; https://archlinux.org/api/v1/mirrors/rwth-aachen.de/
- **[S3]** Arch Linux, *Pacman Mirrorlist Generator* (live). https://archlinux.org/mirrorlist/
- **[S4]** ArchWeb source at commit `265c138c8f0a4f3fde95d82d4c30dda9f22dd4a4` (2026-12-15): `mirrors/utils.py`, `mirrors/management/commands/mirrorcheck.py`, `mirrors/views/mirrorlist.py`, `mirrors/views/api.py`, `mirrors/models.py`, `api/routes/mirrors.py`, `api/schemas/mirrors.py`, `api/deprecation.py`. https://github.com/archlinux/archweb/tree/265c138c8f0a4f3fde95d82d4c30dda9f22dd4a4
- **[S5]** ArchWiki, *Mirrors*, revision `oldid=890690`, last edited 2026-11-16. https://wiki.archlinux.org/title/Mirrors?oldid=890690
- **[S6]** ArchWiki, *Reflector*, revision `oldid=891820`, last edited 2026-12-06. https://wiki.archlinux.org/title/Reflector?oldid=891820
- **[S7]** Xyne, *reflector* upstream page, help, and changelog (page updated 2025-01-22; latest version noted as 2023). https://xyne.dev/projects/reflector/
- **[S8]** Arch manual pages, `reflector(1)` (manual date 2020-08-19). https://man.archlinux.org/man/reflector.1.en
- **[S9]** Arch manual pages, `rankmirrors(8)`, pacman-contrib 1.13.1 (2025-12-11). https://man.archlinux.org/man/rankmirrors.8.en
- **[S10]** Arch manual pages, `pacman.conf(5)`, Pacman 7.1.0 (2026-10-24). https://man.archlinux.org/man/pacman.conf.5.en
- **[S11]** ArchWiki, *DeveloperWiki:NewMirrors*, revision `oldid=849826`, last edited 2025-10-19. https://wiki.archlinux.org/title/DeveloperWiki:NewMirrors?oldid=849826
- **[S12]** ArchWiki, *DeveloperWiki talk:NewMirrors*, revision `oldid=850617`, last edited 2025-10-25 (including rate-limit and tier discussion). https://wiki.archlinux.org/title/DeveloperWiki_talk:NewMirrors?oldid=850617
- **[S13]** ArchWiki, *Offline installation*, revision `oldid=891080`, last edited 2026-11-21. https://wiki.archlinux.org/title/Offline_installation?oldid=891080
- **[S14]** ArchWiki, *Unofficial mirrors*, revision `oldid=891294`, last edited 2026-11-26. https://wiki.archlinux.org/title/Unofficial_mirrors?oldid=891294
- **[S15]** ArchWiki, *pacman/Package signing*, revision `oldid=891693`, last edited 2026-12-03. https://wiki.archlinux.org/title/Pacman/Package_signing?oldid=891693
- **[S16]** Arch Linux RFC 0029, *Mirror Definition*, proposed 2023-11-20. https://rfc.archlinux.page/0029-mirror-definition/
- **[S17]** IETF RFC 9110, *HTTP Semantics*, June 2022 (`Retry-After`, `If-None-Match`, 304, 503). https://www.rfc-editor.org/rfc/rfc9110.html
- **[S18]** IETF RFC 6585, *Additional HTTP Status Codes*, April 2012 (429 Too Many Requests). https://www.rfc-editor.org/rfc/rfc6585.html
