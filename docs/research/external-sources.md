# External package sources beyond official repositories and AUR

**Status:** Research/design proposal, historically retained below. **v0.2.0 partial implementation:** the repository implements strict signed JSON manifest v1 parsing/catalog adaptation, the `pscku.sources.v1` registry and managed `/usr/bin/gpg` keyring workflow, verified loading (detached signature over exact raw bytes, bounded HTTPS/local-directory transport, `pscku.source.state.v1` state, content-addressed manifest/signature blobs, offline cached replay, and rollback/equivocation rejection), and read-only external `search`/`info` integration. The pacman-repository adapter, package artifact download/caching, dependency/planner metadata, and external artifact installation are **not** implemented; manifest v1 entries are identity-only (`description: null`). See [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md) for the implemented v0.2 behavior; this document's remaining proposal text is not a claim of implemented behavior.

## 1. Scope and terminology

pscku should be able to discover, resolve, and install Arch packages from user-configured third-party sources that are neither an official Arch repository nor the AUR. This document compares three candidate approaches and proposes a minimal, testable external-source contract.

Terminology used below:

- **Official repositories:** the configured official Arch repositories that pscku already consumes.
- **AUR:** the community source of `PKGBUILD` build scripts. The AUR contains build recipes rather than prebuilt binary packages, and ArchWiki warns that its contents are unofficial, not thoroughly vetted, and used at the user's own risk [5].
- **External source:** an explicitly configured, read-only source of prebuilt Arch packages outside the official repositories and the AUR. pscku never publishes to or mutates an external source.
- **Metadata:** the signed database or manifest that lists packages and their artifacts.
- **Artifact:** a package archive (for example, a `.pkg.tar.zst` file) downloaded from an external source.
- **Trust anchor:** the OpenPGP key fingerprint or local filesystem boundary that a user explicitly configured for a source. There is no implicit trust on first use.

Out of scope: building packages, writing repository databases, automatic key discovery/import, AUR build behavior (except where precedence interacts with it), and package installation mechanics owned by the package backend. Remote external sources are read-only and must fail closed on verification errors.

## 2. Option comparison

| Option | How it works | Strengths | Costs and risks | Proposed role |
| --- | --- | --- | --- | --- |
| **Custom pacman repository** | A publisher runs `repo-add` to create a tar-based package database (`.db.tar.*`, plus `.files.tar.*`), optionally signs the database with a detached OpenPGP `.sig`, and places package archives beside it. Packages can carry `.sig` files, which `repo-add` can embed in the database; `--include-sigs` also exists [2]. pacman consumes a `[repo]` section with `Server = ...`; `file://` is used for a local directory [1][3]. | Uses existing Arch tooling and package metadata; compatible with pacman and existing unofficial binary repositories; one OpenPGP trust/keyring model can cover database and packages [4]; mirrors and `$repo`/`$arch` layouts already exist [3][6]. | Database parsers must handle compression/extensions and Arch version semantics; signing is operationally optional in the wider ecosystem, and unsigned repositories are common enough that ArchWiki warns about them [6]; all database fields, including package filenames, remain untrusted input; repository-order policy matters and is independent of version [3]. | **Support through a compatibility adapter** that normalizes repository entries into pscku's internal catalog. Remote repositories must be signature-verified by default; local repositories use the same verification where signatures are configured. |
| **Signed JSON manifest v1** | A static JSON document describes the source and its packages; a detached OpenPGP signature covers the exact manifest bytes; each package entry pins a URL, SHA-256, and exact size. Artifacts are fetched over HTTPS or from a local directory. | Small, strict, versioned schema; explicit per-artifact digest and size; easy to validate, fuzz, and test with checked-in fixtures; does not require a full pacman database parser; works on static hosting; borrows the detached OpenPGP `.sig` convention already used by Arch tooling [2][8]. | New format and publisher tooling; minimal v1 does not carry dependency/planner metadata; extra state is needed for rollback detection and caching; URL/origin, signature, and freshness policy must be implemented carefully; not directly consumable by pacman. | **Canonical format for the external-source feature in v1.** Implementations should treat manifest validation and verification as a shared prerequisite for all native external-source operations. |
| **Local directory** | A user points pscku at a local filesystem path. The directory may hold a custom pacman repository, a signed manifest plus packages, or bare package archives. | Offline/air-gapped operation; no TLS, DNS, or SSRF surface; fast; useful for testing and self-built packages. | Trust is the filesystem, not signed metadata; mutable files, symlinks, and TOCTOU races are concerns; group/world-writable directories can be modified by other users; bare archives have no index, version selection, or provenance; directory traversal and archive extraction still require containment checks [10]. | **Support as a transport/locator for the signed manifest or pacman-repository formats.** Do not auto-resolve arbitrary loose `.pkg.tar.*` files as an external source in v1; explicit local package installation remains a backend operation. |

## 3. Recommendation

1. **Make signed JSON manifest v1 the normative external-source format for pscku.** It gives the smallest implementable contract with explicit integrity, size, origin, and trust rules, and is straightforward to test offline.
2. **Add a custom pacman repository adapter for interoperability.** Reuse the repository-database parser (or a dedicated read-only parser) and map entries into the same internal package model. Apply signature policy and untrusted-filename validation to it; never treat an unsigned remote repository as trusted by default.
3. **Treat a local directory as a local transport, not a third trust model.** It may contain a signed manifest v1 or a local custom pacman repository. Manifest URLs in local mode must be relative paths; the same signature, schema, hash, size, and containment rules apply. Bare loose-package directory scanning is deferred to explicit local installation.
4. **Keep source order and verification state explicit.** Every resolved candidate records its source identity, and the planner must not silently switch a package between sources or from a verified binary source to an AUR build.

## 4. Signed JSON manifest v1

### 4.1 Files and signature envelope

A manifest source consists of:

- `manifest.json`: UTF-8 JSON (RFC 8259 [11]) conforming to the schema below.
- `manifest.json.sig`: a detached OpenPGP signature over the **exact raw bytes** of `manifest.json` [14]. The signature is verified before JSON parsing; the raw bytes are not re-serialized or canonicalized. The default sibling name is `manifest.json.sig`; the source configuration may name another signature URL/path, but it is mandatory.
- Package artifacts referenced by the manifest's `url` fields.

For a remote source, both manifest and signature are fetched over HTTPS from the same origin. A missing signature (including an HTTP 404) is a hard failure, never "unsigned allowed". For a local manifest, the sibling signature is also required and verified against the configured trusted fingerprint(s). No key is fetched from a keyserver during verification, and there is no trust-on-first-use or `TrustAll` mode for external sources.

### 4.2 Minimal schema example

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

### 4.3 Field rules

`additionalProperties` is `false` at both the top level and inside each package entry; v1 has no optional extension fields. Unknown fields, wrong types, and `null` values are validation errors.

| Location | Field | Type | Required | Validation and meaning |
| --- | --- | --- | --- | --- |
| Top level | `schema` | string | yes | Must equal `pscku.manifest.v1` exactly. Any other value is rejected, not interpreted best-effort. |
| Top level | `name` | string | yes | Display/source label; must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. Never used as a filesystem path component; the configured source has its own safe `id`. |
| Top level | `revision` | integer | yes | Positive JSON integer, `1 <= revision <= 2^53-1`, monotonically increasing per configured source. Used for rollback/replay detection (Section 7). Must be an integer, not a float or string. |
| Top level | `generated_at` | string | yes | RFC 3339 UTC timestamp of the form `YYYY-MM-DDTHH:MM:SSZ`, validated as a real calendar date/time. Used for diagnostics and optional staleness policy, not as the primary rollback ordering. |
| Top level | `packages` | array | yes | Zero or more package entries, bounded by the configured maximum entry count. |
| Package | `name` | string | yes | 1-255 bytes, matching `^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$`. This follows the PKGBUILD package-name character set (alphanumerics and `@ . _ + -`, not starting with a dot or hyphen) [7]. No whitespace, separators, Unicode lookalikes, or control characters. |
| Package | `version` | string | yes | 1-255 bytes, restricted to the safe ASCII set `^[A-Za-z0-9@._+~:-]{1,255}$`, and semantically checked by the existing Arch version/`vercmp` handling. Full version handling must follow PKGBUILD rules (optional epoch, `pkgver`, `pkgrel`) [7]. It is metadata only, never a path component. |
| Package | `arch` | string | yes | 1-32 bytes matching `^[A-Za-z0-9_]{1,32}$`, aligned with the PKGBUILD `arch` character constraints (alphanumerics and `_`, with `any` used for architecture-independent packages) [7]. |
| Package | `filename` | string | yes | A single safe basename, 1-255 bytes, beginning with an alphanumeric, `@`, `_`, or `+`, followed by `[A-Za-z0-9@._+:-]*`, and ending in a valid makepkg package extension: `.pkg.tar` or `.pkg.tar` followed by `.gz`, `.bz2`, `.xz`, `.zst`, `.lzo`, `.lrz`, `.lz4`, `.lz`, or `.Z` [8]. Must not contain `/`, `\`, `%`, `?`, `#`, whitespace, control characters, or `..` path semantics; must resolve to the same basename after all checks. Must be unique within the manifest. |
| Package | `url` | string | yes | 1-2048 bytes, an RFC 3986 URI reference [12] satisfying the origin/path rules in Section 5.2. Relative references resolve against the manifest location; absolute HTTPS URLs are allowed only for configured allowed origins in remote mode. Local sources allow relative references only. No query, fragment, userinfo, backslash, or control characters. |
| Package | `sha256` | string | yes | Exactly 64 lowercase hexadecimal characters (`^[0-9a-f]{64}$`). SHA-256 is the FIPS 180-4 digest algorithm used to detect whether artifact bytes changed after publication [13]. |
| Package | `size` | integer | yes | Exact artifact length in bytes, `1 <= size <= min(2^53-1, configured max package bytes)`. The downloader must enforce this exact length and reject short or overlong responses. |

### 4.4 Validation rules beyond field syntax

- **Signature first:** Verify the detached OpenPGP signature over the raw manifest bytes using a configured trusted fingerprint before accepting the JSON. Reject signatures from unknown keys, invalid/expired signatures, revoked keys, and signatures that do not map to a configured trusted primary-key fingerprint. A source may configure multiple full fingerprints to support explicit key rotation; short key IDs and key discovery are not accepted.
- **Strict JSON parsing:** Require valid UTF-8 without a byte-order mark; reject duplicate object member names, trailing non-whitespace data, and nesting that exceeds the fixed schema depth. RFC 8259 notes that duplicate names have unpredictable behavior across implementations and that parsers may impose size/depth/string limits [11]. Apply bounded limits to manifest bytes, signature bytes, package count, and each string field before allocating from untrusted input.
- **All-or-nothing validation:** If any entry is invalid (for example, one bad filename, hash, URL, arch, or duplicate `(name, arch)`), reject the entire manifest. Do not import a valid subset.
- **Uniqueness:** Reject duplicate `(name, arch)` entries and duplicate `filename` values. Lookup for a target architecture prefers an exact matching `arch` entry over an `any` entry when both exist.
- **No path derivation:** The source `id`, manifest `name`, package `name`, `version`, and `filename` are never concatenated directly into an unchecked path. Cache paths are derived only after validating a safe id/basename and applying containment checks (Section 7 and Section 8).
- **No dependency metadata in v1:** The minimal manifest carries identity and artifact verification data only. Dependency and install metadata must come from the existing package/database parser operating on the verified archive or from the pacman-repository adapter; v1 must not infer dependencies from unverified files. Adding planner metadata would require a new schema version with its own validation and tests.

## 5. URL, origin, and trust rules

### 5.1 Source configuration requirements

A configured external source should carry, at minimum:

- A safe, unique local `id` matching `^[a-z0-9][a-z0-9_-]{0,31}$`, reserved names excluded (for example, official/AUR identities), used for state keys and as one validated path component in cache layout.
- A source kind (`manifest` or `pacman-repo`) and whether it is remote or local.
- Location: for remote sources, an absolute HTTPS manifest URL or repository server URL; for local sources, an absolute filesystem path. Credentials in URLs are forbidden.
- `trusted_fingerprints`: a non-empty list of full OpenPGP fingerprints for manifest signature verification (and the corresponding signature policy for the pacman-repo adapter). Keys are imported only through an explicit user action and are never auto-fetched during refresh.
- `allowed_package_origins`: optional list of exact HTTPS origins (scheme, lowercase host, optional explicit port) permitted for absolute artifact URLs; the manifest origin is implicitly allowed in remote mode.
- Explicit source ordering and an `enabled` flag, plus configurable limits (manifest size, signature size, package count, maximum package size, optional staleness threshold).

Trust material and source configuration must be protected from modification by other local users; a source definition that is group/world-writable must not be trusted silently.

### 5.2 Manifest and package URL rules

Remote source rules:

1. The manifest URL and its signature URL must be absolute `https` URLs with no userinfo, query, fragment, backslash, or control characters. Plain `http`, `ftp`, `file`, `data`, and other schemes are rejected. HTTPS certificate and hostname verification use the system trust store; there is no "insecure skip verify" switch.
2. Package `url` values may be:
   - **Relative URI references** with no scheme or authority, not starting with `//`, containing only path characters, with no query/fragment, no backslash, and no `.`/`..` segments after decoding. Resolve against the manifest URL's directory using RFC 3986 resolution [12], then verify the resolved path remains under that directory.
   - **Absolute URLs** only when the scheme is `https`, userinfo/query/fragment are absent, and the origin exactly matches the manifest origin or an entry in `allowed_package_origins`. Comparison is exact after normalized host/port parsing; suffix/substring host matching is forbidden.
3. Percent-encoded path separators or dot segments (for example `%2e%2e`, `%2f`, `%5c`) are rejected rather than decoded into path syntax. Network path/parser disagreement is treated as rejection.
4. Redirects are not followed for manifest, signature, or artifact fetches in v1. A 3xx response is an error. If redirect support is added later, every hop must be revalidated against the same scheme/origin/destination rules and the redirect count must be bounded.
5. Response headers are hints only: `Content-Type`, `Content-Length`, `ETag`, and filename headers are never trusted for integrity or identity. The exact signed manifest size/hash and per-artifact SHA-256/size are authoritative.

Local source rules:

1. The manifest path, signature path, and resolved artifact paths must be resolved inside the configured source directory. Symlinks or path components that escape the configured root are rejected. Use containment-preserving file APIs (for example Go's `os.Root` or Linux `openat2` with `RESOLVE_BENEATH` where available) rather than lexical checks alone [10].
2. Package `url` values must be relative references only. Absolute URLs, including `file://`, are rejected in local mode so a local source cannot cause network access.
3. The same manifest schema, detached signature, SHA-256, size, uniqueness, and all-or-nothing validation apply. For a local pacman repository, the same OpenPGP verification policy applies when signatures are configured; local unsigned mode is an explicit user opt-in with a visible trust warning, not an implicit default.

### 5.3 SSRF and destination-address controls

Even though external sources are configured by the user, manifest content is untrusted until verified, and a signed-but-compromised or misconfigured metadata source must not be able to probe the local machine or private network. Apply the OWASP SSRF defenses [9]:

- Restrict remote schemes to `https` and restrict hosts to the manifest origin or explicit `allowed_package_origins` as above.
- Resolve the hostname once, inspect all returned IPv4 and IPv6 addresses, normalize IPv4-mapped IPv6 (`::ffff:0:0/96`) and NAT64 forms before comparison, and reject the request if any address is loopback, private, link-local, multicast, unspecified, or another non-global special-purpose range [9]. Metadata-service endpoints such as `169.254.169.254`, `fd00:ec2::254`, and `metadata.google.internal` are covered by rejecting link-local/local host ranges [9].
- Connect only to the validated resolved address while preserving the original hostname for TLS SNI, certificate verification, and the HTTP `Host` header, preventing DNS rebinding between validation and connection [9]. Revalidate/apply the same policy to any future retry, fallback, or redirect handling.
- Do not honor ambient proxy settings in a way that bypasses destination validation for external-source fetches; if proxy support is added, document and test the resulting trust boundary.
- Apply bounded connect/read timeouts, bounded redirect count (zero in v1), bounded response body for manifests/signatures, and streaming byte-limited reads for packages. Local network/loopback mirrors are not allowed through remote-source URLs in v1; users needing offline or LAN access should use a local source path.

### 5.4 Custom pacman repository adapter rules

The pacman-repository adapter must apply the same remote URL/origin/SSRF constraints to its configured server URL and must reject credentials, plain HTTP, and non-HTTPS remote locations by default. ArchWiki explicitly warns that HTTP must not be used for unsigned repositories because of man-in-the-middle risk [6]. Database, package, and sidecar `.sig` verification should follow pacman's OpenPGP signature model with a default that requires signatures for external remote repositories; the default built-in pacman `SigLevel` is `Required TrustedOnly`, and `TrustAll` is a debugging weakening that must not be the default [3][4]. Distrust `%FILENAME%` and all other database fields as untrusted strings: validate basenames with the same rules as manifest `filename` before using them in cache paths, and never assume repository metadata is safe because the database signature is valid.

## 6. Source precedence and resolution

Sources have an explicit order, and an unqualified resolution selects the first source in that order that supplies a matching package for the target architecture. This mirrors pacman's repository-order precedence, where repositories listed first win for identical package names regardless of version number [3]. pscku should not silently "pick the highest version" across sources and thereby override source ordering.

Proposed default precedence for unqualified resolution:

1. **Official repositories**, in their configured order.
2. **Enabled external sources**, in the user's configured order (earlier wins regardless of version for identical names).
3. **AUR**, only as a build-source fallback when no enabled binary source above offers the package, or when the user explicitly requests an AUR package.

Rules and guardrails:

- **Official shadowing is opt-in.** By default, an external source must not replace an official package of the same name. A user may explicitly opt in by placing an external source before the official repositories in the source order or by selecting the source explicitly; the selection must display a clear warning naming the package, both versions, and the external source.
- **AUR is never silently substituted for a binary candidate.** If an official or enabled external source provides a matching binary package, the AUR build script for the same name is not selected automatically. External-source artifacts are prebuilt packages, not `PKGBUILD` inputs, and must not be routed through the AUR build pipeline.
- **Source order is primary; version is diagnostic.** Within a source, manifest uniqueness on `(name, arch)` prevents ambiguity. Across sources, source order wins regardless of version; warnings must still show the version delta when a higher-version source loses to a lower-version source.
- **Architecture matching.** A candidate matches when `arch` equals the target architecture or is `any`; exact architecture wins over `any` if both appear in the same source. Unsupported architectures are ignored with an explicit diagnostic.
- **Fail closed per source.** A disabled source, a source whose manifest failed signature/schema validation, or a source beyond its configured staleness policy for a new operation contributes no candidates. The rest of the operation may continue only if resolution is unambiguous and the failure is reported; no partial catalog from an invalid manifest is used.
- **Origin tracking.** Resolution and installed-package state should record the selected source `id` (and manifest revision where applicable) so upgrades do not silently flip a package to a different source. Changing source order or explicitly selecting a different source is a deliberate operation that should be surfaced to the user.

## 7. Caching and state

### 7.1 Manifest state

For each configured source, persist a small verified-state record containing at least:

- source `id` and source configuration fingerprint/material needed to notice trust or location changes;
- last accepted `revision`, raw manifest SHA-256, `generated_at`, and fetch timestamp;
- the trusted fingerprint that verified the accepted manifest signature;
- status of the most recent refresh attempt and its error category (network, signature, schema, trust, stale).

Refresh behavior:

1. Fetch manifest bytes and detached signature into temporary storage with hard size limits; verify signature over raw bytes, then schema/semantics. Only after both succeed may the accepted snapshot replace the cached verified snapshot atomically.
2. **Rollback/replay protection:** Reject a signed manifest whose `revision` is lower than the last accepted revision for that source `id`. Reject a manifest with the same `revision` but a different raw manifest SHA-256 (equivocation/republish). The same revision with identical bytes is idempotent. Only an explicit operator reset of that source's state may clear the stored revision; document that deleting state removes this protection.
3. Track `generated_at` for staleness warnings and an optional per-source maximum age. A stale verified snapshot may be shown read-only with a clearly marked stale status, but a new install/upgrade operation depending on that source requires an explicit offline/stale override or a successful refresh.
4. A failed refresh never overwrites the last verified snapshot with unverified bytes. Unverified temporary files are discarded. Conditional HTTP caching (`ETag`/`Last-Modified`) may avoid bytes on the wire, but a 304 response may only reuse already verified cached bytes and state.
5. Serialize refreshes per source and use atomic replacement of state/manifest files so concurrent pscku processes cannot interleave old and new state.

### 7.2 Artifact cache

- Cache artifacts by verified `sha256` (content-addressed), with validated original `filename`, `size`, source `id`, and fetch metadata stored as metadata rather than as the path key. If the backend requires a friendly filename in a staging/cache directory, derive it only after basename validation and store it under a fixed, contained directory.
- Download to a uniquely named temporary file created without following symlinks, stream bytes while computing SHA-256 and counting bytes, reject if the byte count exceeds `size` before completion, and reject short reads, hash mismatches, or hash/size mismatches at finalization. Commit to cache with an atomic rename only after both `size` and `sha256` match.
- Re-verify cached artifacts before use for installation, not just on download. A corrupted or tampered cache entry is removed/quarantined and reported; it is never passed to the package backend. Never trust filename, modification time, or previous validation alone.
- Do not store untrusted package metadata in fixed shared paths without source namespacing and containment checks. Cache/state directories should be user-owned with restrictive permissions (not group/world-writable), and temporary file handling must avoid symlink-following and TOCTOU issues [10].

## 8. Security and trust failure modes

| Failure mode | Example | Required mitigation | Test focus |
| --- | --- | --- | --- |
| **Unsigned or forged metadata** | MITM or mirror serves modified manifest; attacker swaps package URL or version. | HTTPS plus mandatory detached OpenPGP signature over raw manifest bytes; trust only configured full fingerprints; no keyserver lookup, TOFU, or `TrustAll`; reject unknown/invalid/expired/revoked signatures [4][9][14]. | Valid/invalid signatures, unknown key, wrong fingerprint, expired/revoked key, modified whitespace/byte, missing `.sig`, multiple signatures. |
| **Malicious package artifact** | Mirror serves a different package archive or truncated/overlong body with a valid-looking URL. | Require SHA-256 and exact size from the authenticated manifest; stream-hash and byte-count; abort early if body exceeds `size`; verify both before atomic cache commit and again before install [13]. | Correct bytes; one-byte change; truncation; extra trailing bytes; lying `Content-Length`; hash/size mismatch. |
| **Manifest rollback/freeze/replay** | Attacker replays an old signed manifest hiding security updates or reverting to a vulnerable version. | Persist last accepted `revision` and raw manifest hash; reject lower revision and same revision with different bytes; stale warnings/max-age policy; fail closed for new operations when refresh cannot verify [11][14]. | Revision downgrade, same-revision different bytes, same-revision identical bytes, higher revision, stale cache, state reset. |
| **Cross-source mix-and-match** | Package URL or metadata from source B is combined with trust/state from source A. | Namespace state/cache by validated source `id`; signature trust and allowed origins are per source; never resolve relative URLs outside the manifest's directory; record origin in resolution/state. | Two sources with same package/key; cross-origin URL rejection; origin retention across upgrade/resolution. |
| **Key/trust misconfiguration** | Short key ID, auto-imported key, or `TrustAll` accepts an unverified signer. | Configure full fingerprints; require non-empty trust config; no automatic key fetch; key rotation only by explicit config update; reject weak policy fields. | Missing/empty fingerprints, short ID rejection, unknown key, key rotation with multiple trusted fingerprints, revoked key. |
| **Path traversal via metadata fields** | `filename` or URL contains `../`, `/abs`, backslashes, encoded separators, or a symlink points outside cache; archive entries escape extraction root [10]. | Regex-restrict basenames/URLs; reject `.`/`..` and encoded separators before decoding; resolve and check containment; use containment-preserving open APIs (`os.Root`/`openat2` or equivalent); reject symlinks escaping root; for any archive extraction, reject absolute/`..` entries and escaping links [10]. | Every traversal vector in filenames/URLs/local paths; symlink fixtures; TOCTOU-resistant path API usage; archive extraction escape fixtures if extraction occurs. |
| **SSRF / metadata-service access** | Manifest package URL points to `169.254.169.254`, localhost, private network, or a public host resolving/rebinding to an internal IP; redirect to internal host. | HTTPS only; origin allowlist; reject redirects in v1; resolve and validate all IPs including IPv4-mapped/NAT64 normalization; connect to validated IP while preserving Host/SNI/cert verification; reject special-purpose ranges [9]. | Scheme/origin rejections; each special IP range; DNS rebinding via injected resolver; redirect responses; userinfo/parser-confusion URLs. |
| **Resource exhaustion/DoS** | Huge manifest, huge signature, enormous package count, giant `size`, slow/streaming body, or decompression bomb. | Bounded manifest/signature/response sizes, entry count, string lengths, max package size, timeouts; stream reads; never parse/allocate unbounded input; apply archive processing limits if metadata is extracted [11][9]. | Oversized manifest/signature/body; max-count boundary; huge `size`; slow stream; early abort leaves no cache file. |
| **JSON/parser ambiguity** | Duplicate keys, trailing data, wrong number type, invalid UTF-8/BOM, fields interpreted differently by publisher/client. | Strict UTF-8 JSON parse; reject duplicate member names, unknown fields, trailing data, floats for integers, and invalid types; validate raw bytes signature before parse [11]. | Duplicate keys, BOM, invalid UTF-8, trailing garbage, floats/nulls, unknown fields, wrong schema string. |
| **Unsigned or rogue pacman repository** | Third-party repository has no signatures or uses `TrustAll`; database metadata contains hostile filename. | Require signed remote databases/packages by default or explicit unsafe opt-in with warning; verify with configured trusted keys; validate `%FILENAME%` and other DB fields as untrusted; follow repository order rules [2][3][4][6]. | Signed/unsigned DB, bad package sig, `TrustAll` rejected default, hostile filename in DB fixture, repo order precedence. |
| **Local directory tampering** | Another local user modifies files; symlink swap; directory world-writable; local manifest points to remote URL. | Restrict local source permissions; reject escaping symlinks; use contained opens; require manifest signatures and relative URLs only in local mode; share hash/size verification; explicit opt-in for local unsigned repositories [10]. | Group/world-writable path policy, symlink escape, absolute URL rejection, local signature/hash failures. |
| **Precedence shadowing/dependency confusion** | Malicious external source publishes same package name as official/AUR and silently replaces it. | Official repositories first by default; external shadowing requires explicit reorder/selection with warning; AUR only as fallback; source origin recorded in state; invalid sources contribute no candidates. | Default official wins; explicit override warns; two external source order regardless of version; AUR fallback absent/present; invalid source excluded. |

## 9. Fixture-based test strategy

The following strategy is proposed for the future implementation; none of these tests or fixtures exist yet. Tests must be deterministic, require no public network access, and not touch the host package database or cache.

### 9.1 Fixture layout and provenance

- Check in a small fixture tree (for example under a package-level `testdata/external/` directory) containing:
  - test-only OpenPGP key material and public keys clearly marked as non-production fixtures;
  - signed valid manifests and signature files generated once from those test-only keys;
  - valid and intentionally invalid JSON manifests as small files;
  - tiny synthetic package archives with documented byte contents, SHA-256 values, and sizes;
  - optional synthetic pacman-repository fixtures shared with repository-DB adapter tests.
- Fixtures must be small and deterministic. Do not check in real distribution package archives or real user keys. A fixture manifest's `sha256` and `size` must be computed from the checked-in fixture artifact so tests catch fixture drift.
- Signature verification tests should work offline from checked-in signatures/keys (or a test helper that signs with an in-memory test key); they must not require a live keyserver or system `gpg` configuration. If an external signing tool is needed to regenerate fixtures, document that as a fixture-maintenance step, not a test runtime requirement.

### 9.2 Test matrix

| Area | Fixtures and inputs | Required assertions |
| --- | --- | --- |
| **Schema validation** | Minimal valid manifest; valid manifest with nested relative URL; missing/extra fields; wrong types; wrong `schema`; bad `name`, `version`, `arch`, `filename`, `sha256`, `size`; uppercase/short hash; `size` 0/negative/float/over limit; duplicate JSON keys; trailing data; BOM/invalid UTF-8; duplicate `(name, arch)` and duplicate `filename`; oversized package count/strings. | Valid cases parse to normalized entries. Every invalid case returns a structured validation error and produces no catalog entries (all-or-nothing). |
| **Signature and trust** | Valid signature by trusted primary key; signature by trusted subkey mapping to trusted primary; signature by unknown key; wrong fingerprint; missing `.sig`; truncated/corrupted signature; signature over modified byte or whitespace; signature over valid JSON but invalid signature; valid signature but malformed JSON; expired/revoked key fixture; multiple signatures with one trusted. | Valid trusted signatures accept; unknown/untrusted/expired/revoked/missing/invalid signatures reject before catalog use; signature verification is over exact raw bytes; malformed JSON still rejects with schema error after trust check (or reported distinctly); no automatic key fetching occurs. |
| **URL/origin/path rules** | Relative paths with and without subdirectories; `../`, `%2e%2e`, `%2f`, `%5c`, backslashes, leading `//`, `http`, `file`, `data`, `ftp`, userinfo, query/fragment; absolute HTTPS same-origin; absolute HTTPS allowed-origin; unlisted origin; suffix-confusion host; local mode absolute URL. | Only permitted relative paths and configured HTTPS origins resolve; all traversal/scheme/authority/parser-confusion cases reject; local mode rejects all absolute URLs; resolved paths stay under base directory. |
| **SSRF and transport** | Injected fake resolver/dialer and fake HTTP transport returning redirects, loopback/private/link-local/multicast/unspecified/IPv6 ULA/IPv6 link-local/metadata addresses, IPv4-mapped and NAT64 forms, and a public-then-private DNS-rebinding sequence; TLS failure fixture; oversized/slow response. | Blocked address families reject; validation connects to the validated pinned address with original Host/SNI; redirects reject with no follow; TLS verification failure rejects; timeouts and body caps reject without committing cache/state. No public network is used. |
| **Download integrity and cache** | Fake transport serving exact fixture bytes, one-byte-corrupted bytes, truncated body, extra trailing byte, false Content-Length, oversized stream; cache pre-populated with correct and corrupted artifacts; concurrent refresh processes. | Exact bytes commit only after size+hash match; every mismatch/truncation/overrun cleans temp files and never commits; cache hit is re-verified; corrupted cache entry is rejected/removed; state updates are atomic and serialized. |
| **Precedence and resolution** | Fake catalogs containing official, two external, and AUR candidates with identical names and differing versions; exact-arch vs `any`; disabled/invalid/stale source; explicit source override; source removal. | Official wins by default; external order wins regardless of version; AUR only fallback/explicit; explicit external shadowing emits warning; exact arch beats `any`; invalid/stale/disabled source never contributes; origin is preserved in result/state. |
| **Rollback and state** | Source state sequences: first revision 1; higher revision 2; downgrade to 1; same revision with different bytes; same revision with same bytes; failed signature/schema refresh after good state; stale manifest with/without offline override; explicit reset. | Downgrade and same-revision equivocation reject; higher revision updates atomically; idempotent same bytes accepted; failed refresh leaves last verified snapshot/status intact and never persists unverified bytes; staleness blocks new dependent operations unless explicitly overridden. |
| **Local source containment** | Local manifest with relative/absolute URLs; escaping symlink in source tree; symlinked manifest/package; group/world-writable path policy fixture; local unsigned repo opt-in vs default. | Relative paths inside root work; escapes/symlinks/absolute URLs reject using containment-preserving opens; local signature/hash rules apply; unsigned mode requires explicit opt-in and warns. |
| **Pacman repository adapter (if implemented)** | Checked-in small synthetic `.db.tar.*` fixtures with signed/unsigned database and packages, hostile `%FILENAME%`, duplicate packages across repository order, malformed archive extensions, plain HTTP server URL. | Signature policy enforced; hostile filenames rejected before cache use; repository order matches pacman semantics; plain HTTP/credentials rejected; malformed archives rejected; fixtures shared with repository-DB tests where possible. |

### 9.3 Fuzzing and property tests

- Add fuzz targets for manifest JSON parsing/validation, signature envelope handling, URL reference resolution/origin checks, and safe filename/basename validation. Assert that no input causes panic, unbounded allocation, or a resolved path escaping the configured root.
- Add property-style checks around containment and URL normalization (for example, every accepted resolved path is a descendant of the base directory; every accepted remote URL has scheme `https` and an allowed origin; every accepted package has a 64-hex `sha256` and positive bounded `size`).
- Keep integration-style tests hermetic: use temporary state/cache directories and injected transports/resolvers/dialers, with no calls to real package repositories, AUR, keyservers, or system pacman caches.

## 10. Limitations and deferred decisions

- Minimal manifest v1 does not include dependency, provide, conflict, or file-list metadata. If pscku's planner needs metadata before download in future, that should be a new manifest schema version with explicit validation rather than silently extending v1; otherwise use the existing package/database parser on verified artifacts.
- Custom pacman repository support depends on the repository-DB parser and its fixtures; this document defines the adapter's trust and URL requirements but not the parser implementation.
- Rollback protection is local-state based. Deleting state or using a fresh machine loses the last-revision memory; there is no transparency-log or timestamp authority in v1. Key revocation also depends on explicit user configuration updates.
- v1 requires manifest and JSON artifact URLs to omit query strings/fragments and forbids redirects and private-network destinations. Those constraints favor static, predictable sources; supporting signed temporary URLs, CDN redirects, or LAN mirrors would require an explicit design and threat-model update.
- Bare loose `.pkg.tar.*` package directories are intentionally not auto-indexed as external sources in v1. If needed later, they require their own version-selection, hash, TOCTOU, and provenance design.
- No CLI syntax, configuration filenames, cache directory path, or implementation language details are fixed here; those belong to the CLI, state, and platform designs.

## 11. Sources

All web sources were retrieved on 2026-12-20. Arch manual pages are from the Arch man pages service for pacman 7.1.0.

1. ArchWiki, "pacman/Tips and tricks" (section "Custom local repository" and "Installing packages from a CD/DVD or USB stick"), https://wiki.archlinux.org/title/Pacman/Tips_and_tricks#Custom_local_repository (oldid 891148).
2. Arch Linux manual page, `repo-add(8)`, https://man.archlinux.org/man/repo-add.8.en.
3. Arch Linux manual page, `pacman.conf(5)`, https://man.archlinux.org/man/pacman.conf.5.en.
4. ArchWiki, "Pacman/Package signing", https://wiki.archlinux.org/title/Pacman/Package_signing (oldid 891693).
5. ArchWiki, "Arch User Repository", https://wiki.archlinux.org/title/Arch_User_Repository (oldid 892324).
6. ArchWiki, "Unofficial user repositories", https://wiki.archlinux.org/title/Unofficial_user_repositories (oldid 892367).
7. Arch Linux manual page, `PKGBUILD(5)`, https://man.archlinux.org/man/PKGBUILD.5.en.
8. Arch Linux manual page, `makepkg.conf(5)`, https://man.archlinux.org/man/makepkg.conf.5.en.
9. OWASP Cheat Sheet Series, "Server-Side Request Forgery Prevention Cheat Sheet", https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html.
10. OWASP Cheat Sheet Series, "Path Traversal Prevention Cheat Sheet", https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html.
11. IETF RFC 8259, "The JavaScript Object Notation (JSON) Data Interchange Format" (Bray, December 2017), https://www.rfc-editor.org/rfc/rfc8259.
12. IETF RFC 3986, "Uniform Resource Identifier (URI): Generic Syntax" (Berners-Lee et al., January 2005), https://www.rfc-editor.org/rfc/rfc3986.
13. NIST FIPS 180-4, "Secure Hash Standard (SHS)" (August 2015), https://csrc.nist.gov/pubs/fips/180-4/upd1/final, https://doi.org/10.6028/NIST.FIPS.180-4.
14. IETF RFC 9580, "OpenPGP" (Wouters et al., July 2024), https://www.rfc-editor.org/rfc/rfc9580.
