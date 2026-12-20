# Logging, diagnostics, telemetry, and privacy for pscku

**Status:** Research/design proposal, historically retained below. **v0.2.0 partial implementation:** internal `logging` and `redact` packages implement bounded allowlisted JSONL logging/redaction helpers with package tests, and the CLI sanitizes JSON errors/diagnostics and writes the fixed root helper audit sink; however the v0.2 CLI does not wire structured user log files (reserved paths only), has no `logs`/`diagnostics`/`telemetry` commands, no crash upload, and no telemetry endpoint. Retention/rotation defaults and full verification plan below remain proposals. See [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md); the body is 2026-12-20 research history.
**Research date:** 2026-12-20  
**Scope:** pscku's own local logs, diagnostics bundles, crash reports, optional telemetry, data classification/redaction, retention/rotation, access/integrity, consent, and secure defaults. It includes integration constraints with `pacman`, `makepkg`, systemd-journald, and logrotate, but not the internal logging of those tools and not a legal opinion.  
**Method:** Read-only repository inspection and read-only probes of one Arch Linux host on 2026-12-20; official manuals, standards, and project documentation listed in Section 12 were checked on the same date. No code was changed, no packages were installed, no package transactions were run, and no host configuration was changed. No tests were run at that research baseline; v0.2 has tests for its narrowed logging/redaction helpers. Legal references are for design awareness; obtain qualified legal advice before operating any telemetry service.

## 1. Recommendation

1. **Separate the data flows.** Local operational logs, local security/audit events, on-demand diagnostics, crash reports, and remote telemetry have different purposes, recipients, and retention. Do not implement them as one "dump everything" debug channel.
2. **Secure defaults:** local user-only logs at `INFO`/`WARN`/`ERROR` are on; verbose/debug logging is opt-in and does not persist by default; diagnostics are generated only on explicit request with a redacted preview; remote telemetry and automatic crash upload are **off by default**, and v1 should not include a telemetry endpoint at all. `--offline` must make zero network connections, including telemetry, consistent with [cache-offline.md](cache-offline.md).
3. **Use structured, allowlisted events.** Emit JSON Lines using Go's standard-library `log/slog` JSON handler (available in the Go 1.23 toolchain targeted by `go.mod`) or an equivalent fixed JSON encoder. Build events from typed fields; never log arbitrary maps, raw `argv`, environment dumps, config files, or raw child-process output. `slog` supports `ReplaceAttr` and `LogValuer`, which can be used as redaction layers [14].
4. **Classify every field and redact before writing.** Apply an allowlist schema, typed secret values, key-based deny rules, and value scrubbers for URLs, tokens, paths, and personal data. Treat `pacman`, `makepkg`, `git`, HTTP, and package-controlled text as untrusted and potentially secret-bearing. Never rely on post-hoc scrubbing or on hashing low-entropy values as "anonymization."
5. **Store locally with restrictive permissions and bounded rotation.** Put user logs under `$XDG_STATE_HOME/pscku/logs/` with directory mode `0700` and file mode `0600` (XDG specifies `0700` for newly created base directories [17]); use internal size/age rotation, short default retention, and no dependency on root or system logrotate. Keep logs out of `/var/log`, `/var/log/pacman.log`, shared temp directories, and world-readable paths.
6. **Treat logs as untrusted input.** Structured JSON encoding, control-character stripping, bounded field/line sizes, and escaping when displaying logs prevent CR/LF log forging and terminal escape injection [1][10].
7. **Make integrity claims honestly.** Bounded, append-only logs plus an optional hash chain can detect some accidental or casual modification, but a same-user attacker can rewrite the log and anchor; local logs are not tamper-proof. Where stronger audit integrity is required, use administrator-managed system logging with journald Forward Secure Sealing (FSS) and `journalctl --verify`, or a separately designed forwarding/audit system [18][19].
8. **Obtain explicit, granular, revocable consent for any telemetry.** Consent is never bundled with installation, never pre-selected, shows the exact payload categories and retention, and is as easy to withdraw as to grant. Changes in purpose, endpoint, categories, or retention require fresh consent. This follows GDPR consent concepts where applicable and privacy-by-design/data-minimization guidance [12][24][25][26].
9. **Assume diagnostic bundles may become public.** A user may paste a bundle into a public issue tracker. Default to masking package names, paths, usernames, hostnames, URLs, and all child output; show a preview; warn that automated redaction is best-effort and the user must review before sharing.
10. **Expose simple controls** (names illustrative pending CLI design): inspect/purge logs, generate/preview diagnostics, inspect telemetry status, turn telemetry on/off, and clear local telemetry data. Purging logs must include rotated files, pending diagnostics, and queued telemetry; a state reset that destroys approvals/rollback state remains a separate destructive action.

## 2. Evidence baseline and observed host facts

Repository inspection (`git status`, file listing, `go.mod`):

- At the 2026-12-20 research baseline only `go.mod` (`module pscku`, `go 1.23`) and documents under `docs/research/` existed; v0.2.0 now contains Go source/tests including narrowed logging/redaction helpers, but still no diagnostics/telemetry command or telemetry infrastructure.
- Existing research contracts already require: private user-only cache/state, no credential-bearing URLs, redaction of URL userinfo/query values, and controlled build logs ([cache-offline.md](cache-offline.md), [external-sources.md](external-sources.md), [aur-workflow.md](aur-workflow.md), [build-sandbox.md](build-sandbox.md)). This document does not change those contracts; it adds a concrete logging/privacy contract consistent with them.

Read-only host probes on the verification host (2026-12-20):

- `pacman --version` reported `Pacman v7.1.0 - libalpm v16.0.1`; `pacman-conf LogFile` reported `/var/log/pacman.log`; `pacman.conf(5)` documents the default `LogFile = /var/log/pacman.log` [22].
- `stat` showed `/var/log/pacman.log` as `0644 root:root` and `/var/log` as `0755 root:root`. Package transaction history in pacman's default log is therefore world-readable on this host; pscku must not add more private data there or treat it as a private pscku log. pscku neither modifies pacman's configuration nor appends to `pacman.log`.
- The shell umask was `0022`, so creating log files without explicit modes would produce world-readable `0644` files. Explicit restrictive modes are required, not inherited defaults.
- `systemctl --version` reported `systemd 262`; `/etc/systemd/journald.conf` contained only the `[Journal]` header (no active overrides). `journald.conf(5)` and `journalctl(1)` for systemd 262.2 were used for journal behavior [18][19].
- `logrotate` is not installed on this host; the design therefore must not depend on it for pscku's user-local logs. `logrotate(8)` 3.22.0 is referenced only for administrator-managed logs [20].
- `go version` reported `go1.27.5` on the host, while `go.mod` targets Go 1.23. The `log/slog` features relied on (`JSONHandler`, `HandlerOptions.ReplaceAttr`, `LogValuer`) are part of the standard library targeted by the module; package documentation was checked against the current published version [14].
- `~/.local/state` existed with mode `0755`; `~/.local/state/pscku` did not exist. The XDG default for `$XDG_STATE_HOME` when unset is `$HOME/.local/state` [17].

Source-access limitation: the official EUR-Lex HTML pages for the GDPR and ePrivacy Directive did not render through the fetch tool on 2026-12-20. Their canonical CELEX/ELI URLs are cited below, and EU consent principles were cross-checked against the European Data Protection Board (EDPB) guidelines page that was retrieved [25]. Legal applicability still requires jurisdiction-specific review.

## 3. Data classification

Classification is by field and by context: a harmless field can become sensitive when combined with others (for example, a package name plus a hostname and exact timestamp), and untrusted external text can contain any class. The classes below are ordered from least to most sensitive; when in doubt, use the higher class and omit the field.

| Class | Meaning and examples in pscku | Allowed sinks and required handling |
| --- | --- | --- |
| **C0 — Public / non-sensitive** | pscku version, allowlisted operation/result enum, stable error code, duration bucket, feature flag, count of targets, OS family/architecture bucket, allowlisted event name. | Local logs and, if ever explicitly consented, telemetry. Still use an allowlist and length caps. Rare version/OS combinations can contribute to fingerprinting, so telemetry should coarsen them. |
| **C1 — Internal operational** | Component name, sandbox mode, backend exit code, cache hit/miss, retry count, log rotation/error counters, opaque random per-invocation ID. | Local logs; only explicitly approved aggregate counters may go to telemetry. Per-invocation IDs must not be stable across runs. |
| **C2 — Private metadata / personal-adjacent** | Package names, package bases, target lists, repository IDs, custom mirror hostnames, source URLs (origin/path), workspace and build paths, approval records, commit/file hashes, build logs, hostname, username, home-directory path, UID, GPG key IDs, git author name/email, IP addresses, exact local timestamps. | Local user-only logs and controlled workspace files only; excluded from telemetry. In diagnostics, masked by default; included only with explicit preview/opt-in. Search queries and general query text are **never** logged. Paths/URLs are coarsened before recording. |
| **C3 — Sensitive personal data** | Email addresses, contact/identity data, authentication identifiers, user-supplied personal strings, precise location/network identifiers, any C2/C3 combination that identifies a person. | Omit from logs where possible; redact with a fixed marker. Never sent to telemetry or automatically included in diagnostics. Local inclusion only if strictly required and explicitly configured, with short retention. |
| **C4 — Secrets / credentials** | Passwords and passphrases, API/access/refresh tokens, session IDs, `Authorization`/`Proxy-Authorization` headers, cookies, URL userinfo (`user:pass@`), token/signature/credential query parameters, bearer values, private keys, SSH/GPG agent material, askpass/sudo secrets, cloud/mirror credentials, environment secrets. | **Never logged, printed, cached in telemetry, or included in diagnostics.** Drop/replace before write; fail closed. Reject credential-bearing source URLs per [external-sources.md](external-sources.md). |
| **C5 — Restricted content** | Full source code, `PKGBUILD`/script contents, package payloads, configuration or environment dumps, raw child stdout/stderr, core dumps, private keys, full HTTP headers/bodies. | **Never in structured logs or telemetry.** Build logs are a separate controlled category because they may contain C4/C5 incidentally; store privately, sanitize what is practical, minimize retention, and never auto-upload. |

NIST SP 800-122 frames PII protection around identifying PII and applying safeguards proportionate to confidentiality impact [6]; RFC 6973 emphasizes data minimization and reducing identifiability as the primary privacy mitigations [12]; the NIST Privacy Framework provides a broader privacy risk-management structure [7]. OWASP's Logging Cheat Sheet lists source code, session IDs, access tokens, PII, passwords, URL userinfo/sensitive query values, database connection strings, keys, and legally restricted data as data that should not be recorded directly in logs, and notes that file paths, connection strings, internal addresses, and non-sensitive personal data may need special handling [1].

## 4. Event schema and concrete log fields

### 4.1 Encoding and limits

- Persist local structured logs as UTF-8, newline-delimited JSON (JSON Lines), one object per line, using standard JSON escaping (RFC 8259) [13]. `slog.JSONHandler` emits line-delimited JSON [14].
- Proposed hard limits: at most 16 KiB per serialized event/line, 1 KiB per string field, at most 16 attributes per event, and bounded array lengths. Truncate with an explicit marker (`"[TRUNCATED]"`) rather than writing an unbounded value.
- Every event has a fixed set of common fields; event-specific fields are allowlisted. Unknown fields are dropped rather than serialized.
- Timestamps use RFC 3339/ISO 8601 in UTC with millisecond precision (`2026-12-20T15:04:05.123Z`). OWASP recommends ISO 8601 with a UTC offset for portability [2]. Include a monotonic per-file `seq` where ordering matters; wall-clock timestamps alone are not tamper-evident.
- Control characters and ANSI escape sequences in untrusted values must be removed or escaped before display; persistent logs use JSON escaping as a second layer. See Sections 5.1 and 6.5.

### 4.2 Common fields

| Field | Type | Class | Rule |
| --- | --- | --- | --- |
| `schema_version` | string | C0 | Fixed schema version, e.g. `"1"`. Unknown versions are rejected on read. |
| `ts` | string | C0 | RFC 3339 UTC, millisecond precision. |
| `level` | enum | C0 | `DEBUG`, `INFO`, `WARN`, `ERROR` (allowlist). |
| `event` | string | C0 | Allowlisted dotted name, e.g. `build.finish`. Never constructed from user/package text. |
| `app_version` | string | C0 | pscku version, validated semver-like string. |
| `component` | enum | C0 | Allowlisted component (`cli`, `config`, `pacman`, `aur`, `builder`, `cache`, `external`, `logging`, `diagnostics`, `telemetry`). |
| `invocation_id` | string | C1 | Random 128-bit value generated per process, used only for local correlation. Omit if not needed; never stable across runs and never sent to telemetry. |
| `seq` | integer | C0 | Monotonic sequence within a log file; resets on a new file. |
| `redaction_version` | string | C0 | Version of the redaction ruleset that produced the record. |

### 4.3 Event catalog and explicit exclusions

All fields not shown for an event are disallowed. Suggested events:

| Event | Allowed fields | Explicitly never included |
| --- | --- | --- |
| `app.start` / `app.exit` | `mode` (`online`/`offline`), `profile` enum, `result`, `exit_code` (pscku), `duration_ms` | Hostname, username, UID, PID/PPID, full cwd, environment, config paths/values. |
| `command.start` / `command.finish` | `operation` enum, allowlisted flag booleans/counts, `target_count`, `result`, `error_code`, `duration_ms` | Raw `argv`, option values, search query text, package names (except local `target_names` as in 4.4). |
| `config.load` | `source_class` (`default`/`user`/`env`/`flag`), `result`, `error_code` | File contents, option values, credentials, proxy URLs, environment variables. |
| `repo.refresh` / `source.verify` | `source_kind` enum (`official`/`aur`/`external`/`custom`), `result`, `error_code`, `duration_ms`; local-only `source_id`/origin host as C2 | URL userinfo, query strings/fragments, auth headers, response bodies, mirror credentials. |
| `package.resolve` / `package.plan` | Counts (`requested`, `resolved`, `skipped`), `source_kind` counts, `result`, `error_code` | Search text, query text, full dependency/source URLs, local file contents. Local-only C2 package names are handled as in 4.4. |
| `transaction.start` / `transaction.finish` | `operation` enum (`install`/`remove`/`upgrade`/`preview`), `backend`, `result`, `exit_code`, `target_count`, `duration_ms` | Raw pacman stdout/stderr, prompts/answers, sudo/askpass secrets, package file contents. |
| `build.start` / `build.finish` | `sandbox` enum, `result`, `exit_code`, `duration_ms`, `artifact_count`, `log_retained` boolean | `PKGBUILD` content, source URLs, build scripts, environment, raw build log text, source archives. Local-only C2 package base/commit if needed. |
| `security.verification_failed` / `security.override_used` | `event`, `error_code`, `source_kind`, `operation`, `artifact_sha256` (if useful; C1/C2), `override_kind` enum | Credentials, raw signatures/keys, full paths, package contents. |
| `approval.changed` | `action` enum (`approve`/`reject`/`revoke`), `approval_kind`, opaque `approval_id`, local-only C2 package/commit reference | User identity/email, source code, approval prompt text. |
| `consent.changed` | `purpose` enum (`local_logs`, `diagnostics`, `crash_reports`, `usage_telemetry`), `action` enum (`grant`/`revoke`), `policy_version`, `redaction_version` | User identifier, IP address, device identifier, free-text reason. |
| `diagnostics.export` | `scope` enum, `redaction_version`, `destination_class` (`stdout`/`file`/`preview`), `result`, `byte_count` | Bundle contents, hostname, paths, secrets. |
| `telemetry.queue` / `telemetry.flush` | `category` enum, `record_count`, `result`, `error_code`; local-only endpoint origin if needed | Payload contents, stable identifier, IP address, package names, free text. No events if telemetry is disabled/offline. |
| `logging.error` | `component`, `error_code`, `dropped_count` | Raw OS error string containing paths/usernames/URLs; never the failed value itself. |

### 4.4 Local-only C2 fields and masking

- **Package names/targets:** Search/query text is never recorded. For mutating operations (`transaction.*`, `build.*`) and verification failures, local logs may record package names/package bases because troubleshooting is a legitimate local purpose. Mark them as C2, retain only in the user-owned local log, exclude them from all telemetry, and mask them by default in diagnostics (for example `pkg-1`, `pkg-2`, with a count) unless the user explicitly chooses to include names after preview.
- **Paths:** Record pscku-controlled paths symbolically (`<CONFIG>/pscku/config.json`, `<STATE>/pscku/logs/pscku.log`, `<CACHE>/pscku/...`, `<WORKSPACE>/<build-id>`). Collapse arbitrary user paths to `<WORKSPACE>` or `<REDACTED_PATH>`; do not log `/home/<username>`, home directories, usernames, or arbitrary basenames. Known system paths needed for diagnostics (for example `/etc/pacman.conf`, `/etc/pacman.d/mirrorlist`) may be logged locally as fixed allowlisted labels; everything else is redacted.
- **URLs:** Strip userinfo unconditionally; strip query and fragment values unconditionally. Keep only scheme and public origin for default official/AUR/mirror endpoints. For custom/private source hosts, log `<custom-source>` (or a local-only C2 source label) rather than the hostname, and never log tokens/signatures embedded in paths or queries. OpenTelemetry's URL conventions likewise state that user/password from the URL userinfo component MUST NOT be recorded and that sensitive query parameters must be scrubbed [23].
- **Host/user identity:** Do not log hostname, username, UID, email, or IP addresses by default. Diagnostics may include architecture and OS family; hostname and OS version are opt-in only. Raw child output that contains such values is sanitized before being stored in any pscku log.

### 4.5 Illustrative redacted records

These are examples of the intended shape, not executable samples or implemented output:

```json
{"schema_version":"1","ts":"2026-12-20T15:04:05.123Z","level":"INFO","event":"build.finish","app_version":"0.2.0","component":"builder","invocation_id":"c1f6b7e2a4d94e2f8b3c5a6d7e8f9012","seq":42,"operation":"build","result":"failed","error_code":"BUILD_EXIT_4","duration_ms":1234,"sandbox":"bwrap","exit_code":4,"log_retained":true,"redaction_version":"1"}
{"schema_version":"1","ts":"2026-12-20T15:04:06.001Z","level":"WARN","event":"source.verify","app_version":"0.2.0","component":"external","seq":43,"source_kind":"external","result":"failed","error_code":"SIGNATURE_INVALID","url_origin":"<custom-source>","redaction_version":"1"}
{"schema_version":"1","ts":"2026-12-20T15:04:07.500Z","level":"ERROR","event":"security.verification_failed","app_version":"0.2.0","component":"cache","seq":44,"operation":"install","error_code":"DIGEST_MISMATCH","path":"<CACHE>/pscku/objects/<digest>","redaction_version":"1"}
```

Notice that no package name, username, home path, URL query, credential, raw error text, or hostname appears in these examples.

## 5. Redaction rules

### 5.1 Construction and layering

Redaction is a write-path invariant, not a cleanup step on exported files. Use layered controls:

1. **Allowlisted typed events.** Build each event from a typed struct/constructor with schema-validated values. Do not pass arbitrary maps, `fmt.Sprintf`-assembled strings, or entire Go structs from external packages into the logger. OWASP warns against string concatenation into log messages and recommends structured formats and bounded input lengths [1].
2. **Typed secrets.** Wrap secret-bearing values in a type implementing `slog.LogValuer` that always returns a fixed marker such as `slog.StringValue("[REDACTED:secret]")`. The Go `log/slog` documentation explicitly gives redacting secret information (such as passwords) with `LogValuer` as a use case, and `HandlerOptions.ReplaceAttr` can modify attributes before output [14]. A small `Secret` type prevents accidental logging through `%v`, `slog.Any`, or debug prints when used consistently.
3. **Central attribute policy.** In the handler/`ReplaceAttr` layer, deny attributes whose normalized key matches secret-like names (`password`, `passphrase`, `secret`, `token`, `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `credential`, `api_key`, `apikey`, `private_key`, `session`, `signature`, `userinfo`, `env`, `environment`, `config`, `body`, `raw`, and equivalent variants). Deny unknown keys not present in the event schema.
4. **Value scrubbers for untrusted strings.** Any string derived from external sources (`pacman`, `makepkg`, `git`, HTTP responses, package metadata, paths, URLs) goes through a sanitizer that:
   - rejects/NUL-strips invalid UTF-8 and removes CR, LF, NUL, C0/C1 control characters, DEL, and ANSI/terminal escape sequences (or escapes them for display);
   - redacts URL userinfo, sensitive query/fragment values, and common credential patterns: `Authorization:`/`Proxy-Authorization:` headers, `Bearer ...`, Basic auth values, JWT-like three-part tokens, PEM private-key blocks, cloud presigned URL parameters (`X-Amz-*`, `sig`, `signature`, `token`, `key`, `password`, `passwd`, `secret`, `code`), proxy URLs with credentials;
   - redacts known personal paths/usernames/emails/IP addresses if they appear in free text (best-effort; never rely on this as the primary control);
   - bounds length (1 KiB/field) and marks truncation.
5. **Redact errors before formatting.** Log a stable `error_code` plus an allowlisted/short sanitized detail, not `err.Error()` or a wrapped error containing URLs, paths, or request headers. Do not dump environment variables or config values to explain a failure; avoid passing secrets through environment variables or diagnostic logs where avoidable [4]. Child-process stderr is C4/C5-bearing untrusted text; summarize it or store it only in a separately controlled, sanitized build log.
6. **Serialize with JSON encoding.** Use `slog.JSONHandler` or a fixed JSON encoder so control characters are escaped rather than interpreted. JSON encoding is a defense against CR/LF log injection, but still strip control characters and cap sizes at the field layer [1][10][14].
7. **Fail closed.** If validation or sanitization fails for a field, replace it with a fixed marker (`"[REDACTED:invalid]"`) or drop the field and emit a safe `logging.error` category. Never fall back to writing the raw value. If the logging sink fails (permissions, disk full, rotation failure), do not leak the failed value to stderr or fail the package operation; surface a bounded warning without sensitive content [1].

### 5.2 Field-by-field redaction rules

| Input category | Rule | Resulting value if a field is retained |
| --- | --- | --- |
| Password, passphrase, token, API key, session ID | Always drop; never hash or partially mask; no callback to debug output. | `"[REDACTED:secret]"` or field omitted. |
| `Authorization`/`Cookie`/proxy headers | Drop header values entirely; do not log header names that might reveal auth scheme beyond a generic marker unless needed for a stable error code. | `"[REDACTED:header]"` or omitted. |
| URL with userinfo/query/fragment | Parse and rebuild; never preserve userinfo/query/fragment. Public origins may keep scheme+host; private/custom origins become `<custom-source>`. | `https://example.invalid` or `<custom-source>`. |
| Local/workspace path | Map pscku XDG roots to symbolic labels; map arbitrary workspace paths to `<WORKSPACE>/<build-id>` or `<REDACTED_PATH>`; never include username/home. | `<STATE>/pscku/logs/pscku.log`; `<WORKSPACE>/build-7f3a`. |
| Arbitrary system path in child/error output | Keep only if exact fixed allowlisted path; otherwise redact directory components and normalize separators. | `/etc/pacman.conf` or `<REDACTED_PATH>`. |
| Username, UID, hostname, email, IP address | Omit from schema; best-effort scrub from untrusted text; never remote. | `"[REDACTED:personal]"` or omitted. |
| Package name / query text | Query text always dropped. Package names local C2 only for targeted operations; masked in diagnostics unless explicitly included after preview; excluded from telemetry. | `foo` (local only) or `pkg-1` in a diagnostic. |
| Raw child stdout/stderr/build log | Never embed in structured events; keep raw build output only in a controlled workspace file with `0600` and short retention; sanitize what is practical and treat as potentially secret-bearing. | Omitted from event; separate file path not contents. |
| Environment/config dump | Never dump; log only allowlisted key names/boolean presence if required, never values. | Omitted or `present: true` for a safe allowlisted setting. |
| Panic value/stack trace | Treat as C2/C4 (may contain paths, source lines, or values). Do not auto-log or auto-send; sanitize and preview any user-requested crash report. | Redacted report only. |

**Do not treat hashing as a universal anonymizer.** Usernames, hostnames, and many paths have low entropy and can be recovered by dictionary attack; prefer omission or coarse labels. If correlation is genuinely required, use a random opaque ID per invocation/report (not stable across runs), as RFC 6973 recommends for reducing linkability/correlation [12]. Never build a stable installation identifier for telemetry.

### 5.3 Redaction of URLs and paths — worked examples

```text
https://alice:s3cret@mirror.example/repo/os/x86_64/pkg.pkg.tar.zst?X-Amz-Signature=abcdef&token=xyz
  -> scheme/host only if public: https://mirror.example
  -> else: <custom-source>
  -> userinfo, query, fragment, and credential-bearing path values are never recorded

/home/alice/projects/medical-apps/PKGBUILD
  -> <WORKSPACE>/<redacted>  (or <REDACTED_PATH>)

/home/alice/.config/pscku/config.json
  -> <CONFIG>/pscku/config.json  (pscku-owned, fixed subpath)

Authorization: Bearer eyJhbGciOi...
  -> [REDACTED:header]
```

`external-sources.md` already requires rejecting credentials in source URLs and redacting userinfo/query values in logs/errors; this section defines the general mechanism for all of pscku.

## 6. Secure defaults, consent, retention, rotation, access, and integrity

### 6.1 Defaults

| Area | Proposed secure default | Notes |
| --- | --- | --- |
| Local persistent logging | Enabled at `INFO`/`WARN`/`ERROR` in `$XDG_STATE_HOME/pscku/logs/pscku.log` (JSONL), mode `0600` in a `0700` directory. | User can disable persistent logging while stderr still reports errors; no C4/C5 fields; explicit modes despite umask `0022`. |
| Console output | Human-readable diagnostics/errors on stderr; results stay on stdout. | Do not mix logs into machine-readable stdout; escape/truncate untrusted text. |
| Debug/trace logging | Off by default; `--debug`/equivalent writes to stderr only unless the user explicitly requests a log file. | Warn that debug output may contain C2 metadata; if persisted, short TTL and `0600`; never automatic upload. |
| Build logs | Not persisted by pscku unless `makepkg --log`/user-requested; stored inside the controlled build workspace. | Delete with workspace unless explicitly kept; treat as untrusted/secret-bearing; no auto-inclusion in diagnostics. |
| Diagnostics | On-demand command only; read-only probes; redacted preview before output/share; no network. | No background collection or hidden files unless user requests an output path; temporary pending files `0600`, 24-hour TTL. |
| Crash reports | Never uploaded automatically; local summary only by default. | User-initiated report generation with redaction + preview and explicit sharing; same protections as diagnostics. |
| Remote telemetry | **Off**; no endpoint in v1. If ever added: explicit opt-in, per-purpose, encrypted, minimized, documented, revocable. | No install-time consent, no pre-selected checkbox, no first-run auto-enable, no telemetry in CI/non-interactive/offline modes. |
| Environment/CLI overrides | A documented disable switch (for example `PSCKU_NO_TELEMETRY=1`) and `--offline` always override config; CLI flags override config for the invocation. | Disable must be honored before any queue flush/upload; withdrawing consent is as easy as granting. |
| Consent record | Local record of purpose, policy version, action, timestamp; no user identifier; stored in private state. | Consent changes logged as C0/C1 audit events; local only. |
| Updates/policy changes | New purpose, data category, endpoint, or retention requires renewed explicit consent; never silently opt in existing users. | Version the privacy notice/schema; document changes in release notes/changelog. |
| Child process output | Not copied into structured logs; only controlled/sanitized build log if requested. | Avoid log flooding and accidental exposure of scripts/URLs/secrets. |

### 6.2 Consent for optional diagnostics/telemetry

If pscku ever adds remote telemetry (not part of v1), the following are requirements rather than implementation claims:

- **Opt-in only, default off.** Installing or running pscku, accepting a license, or upgrading must not enable upload. The default is no network collection beyond the operation the user requested. Go telemetry is a useful precedent: default `local` stores data only on the local computer and does not upload; upload requires explicit opt-in (`go telemetry on`), and `off` disables even local collection [15]. pscku should go at least as far as "no upload by default" for all telemetry; local-only counters, if ever collected, must also be disclosed and clearable.
- **Granular purposes.** Separate toggles for usage/performance counters and crash reports. A user agreeing to one must not consent to the other. Do not bundle consent with terms or require telemetry to use the tool.
- **Informed and unambiguous.** Before enabling, show in plain language: purposes, exact categories/fields, examples of a complete payload, endpoint/hostname, frequency/sampling, retention, recipients/processors, how to inspect/preview, and how to withdraw/delete. The user takes a clear affirmative action; silence, pre-ticked boxes, or continued use are not consent. For EU users, GDPR Art. 4(11) defines consent as "any freely given, specific, informed and unambiguous indication" by statement or clear affirmative action; Art. 7 requires it to be demonstrable and withdrawable as easily as given, and Arts. 5 and 25 require data minimisation, storage limitation, integrity/confidentiality, and data protection by design/default [24][25]. Storing/accessing information on terminal equipment also implicates ePrivacy Directive Art. 5(3) (consent except for storage/access strictly necessary for a service explicitly requested by the user); obtain jurisdiction-specific legal advice on the boundary between strictly necessary local logs and optional telemetry [26].
- **Preview and control.** Provide a command to inspect the exact queued payload, clear local data, disable upload, and verify status. The UI must show the same bytes that would be sent; don't hide behind "anonymous" labels. OWASP's privacy guidance also stresses honesty and transparency when sensitive information such as logs cannot be fully protected [3]. Homebrew's analytics documentation is a useful transparency precedent: it discloses the exact fields sent, displays a notice before analytics are enabled so users can opt out, states that payloads contain no user identifier or IP-address field, and documents a 365-day retention period [16]. pscku should default to opt-in (stronger than opt-out) and shorter retention for any raw data.
- **Withdrawal.** Withdrawal stops future uploads immediately, deletes queued local data, and is reachable from the same place as consent. Because truly anonymous aggregates cannot be linked back to a user, document that past anonymous aggregates may not be individually retractable; minimize raw data and retention so this residual risk is small.
- **No dark patterns.** Do not re-ask after a refusal on every run; only re-ask when policy/categories materially change and the user has not opted out, and never imply features are broken without telemetry. No telemetry in automated tests, CI, package builds, or non-interactive scripts.
- **No offline leakage.** `--offline` must guarantee zero network calls; telemetry queue/flush must be disabled while offline and must never delay or fail the user operation when the network is unavailable (consistent with [cache-offline.md](cache-offline.md)).
- **Data minimization for any future telemetry.** Prefer aggregate counters and result/error enums over events. No package names, search queries, file paths, source URLs, hostnames, usernames, email addresses, credentials, raw logs, or free-text fields. Do not use a stable user/install ID; if de-duplication is needed, use a fresh random per-report ID. Coarsen time to day/week buckets and versions/OS to useful buckets, and sample uploads. Go telemetry's approved-counter model (only publicly reviewed counters upload, weekly reports, stack counters exclude user source content) is a concrete precedent [15].
- **Server-side obligations if an endpoint is ever built.** Use HTTPS with normal certificate validation; enforce a strict schema/size/rate limit and reject unknown fields; do not log source IPs to durable storage (process in memory or discard at edge); authenticate/authorize maintainer access; encrypt/control storage; retain raw records for a short maximum (proposed ≤30 days) and keep only non-identifying aggregates longer; publish the schema, example payload, retention, and aggregate reports; document controller/processor roles, lawful basis, privacy notice/contact, rights, and breach handling; execute data-processing agreements if third parties are involved; assess whether a DPIA is required for systematic monitoring or other high-risk processing [24]. If maintainers cannot operate these controls, do not add telemetry—ship local diagnostics only.

### 6.3 Retention and rotation (proposed defaults)

These are product defaults for review, not legal requirements or current behavior. Retention must be justified by purpose (storage limitation), bounded (no unbounded logs), and configurable for documented operational/legal needs [1][6][24].

| Data | Location / sink | Proposed default storage and rotation | Notes |
| --- | --- | --- | --- |
| Operational local log | `$XDG_STATE_HOME/pscku/logs/pscku.log` (JSONL) | Rotate at 1 MiB or daily; keep at most 5 files (≤5 MiB); delete files older than 14 days. | `0600` files, `0700` dir; local only; purge command covers all rotations. |
| Security/audit subset | `$XDG_STATE_HOME/pscku/logs/pscku-audit.log` (JSONL) | Rotate at 256 KiB; keep at most 4 files (≤1 MiB); delete older than 90 days. | Verification failures, approval changes, consent changes, override use; local only, still not tamper-proof. |
| Debug/trace | stderr by default; optional explicit file | If persisted: max 1 file, 2 MiB, deleted after 24 hours or on next start. | Off by default; higher sensitivity; never auto-uploaded. |
| Build logs | Controlled build workspace | Deleted with workspace unless explicitly retained; if kept, max 7 days and bounded size (proposed 10 MiB), `0600`. | May contain C4/C5 from untrusted `PKGBUILD`/tools; sanitize and never attach automatically. |
| Diagnostics bundle | stdout or explicit user-selected path; temporary pending file under `$XDG_STATE_HOME/pscku/diagnostics/` | Pending files `0600`, 24-hour TTL; deleted after send/cancel; no persistent copy by default. | User-selected output path is user-controlled; warn that shared bundles are public and may not be fully redactable. |
| Telemetry local queue | Not present unless user opts in | If enabled: bounded size, max 7 days, cleared on upload/disable/clear command. | Never created in offline/CI/disabled states. |
| Crash reports | Diagnostics-like flow | No automatic storage/upload; pending `0600`, 24h TTL; if a server exists, raw retention ≤30 days then aggregate. | Explicit preview and send only. |
| Rotated/archived/backup copies | Same as source | Inherit the same classification and retention; purge must include known rotations/pending queues. | Backups/snapshots may retain copies beyond local deletion; document this limitation. |

NIST SP 800-92 covers establishing log management policies/infrastructure and processes across the lifecycle [5]; OWASP's Logging Cheat Sheet says logs, temporary debug logs, and backups/copies/extractions must not be destroyed before the required retention period and must not be kept beyond it, and that disposal periods may be influenced by legal/regulatory/contractual obligations [1].

**Rotation mechanics.** Do not require root logrotate for per-user logs; implement bounded rotation in pscku:

- Create the log directory with `0700` and files with `0600` using explicit flags (`O_CREAT|O_EXCL` for creation, `O_APPEND|O_NOFOLLOW|O_CLOEXEC` for appends), checking ownership and rejecting symlinks, non-regular files, hard-linked files, or group/world-accessible directories/files. Do not rely on the process umask (`0022` observed on the host).
- Serialize append/rotation across concurrent pscku processes with an advisory lock (or per-process log file plus coalescing) so rotation cannot interleave with a partial write. Write complete lines under a bounded size; rotate by atomic rename within the directory, create the next file `0600`, and delete files beyond the age/count/size limits. Do not use `copytruncate`-style rotation that can lose writes.
- If an administrator chooses `logrotate(8)` for separately managed plain files, `logrotate` supports `create mode owner group`, `rotate`, `maxage`, `size`/`maxsize`, `compress`, and `su`; its manual recommends `su` when running as root on files/directories controlled by non-privileged users, and requires config files not be group/world-writable [20]. Compression does not reduce sensitivity; ensure rotated files keep `0600`. `shred` is off by default in logrotate; do not promise secure erasure—GNU `shred` cautions that it assumes filesystems/hardware overwrite in place, while backups/mirrors may retain copies [21].
- If pscku is ever run as an administrator-managed service logging to the systemd journal, journal retention/access is controlled by administrator journald configuration: `Storage=`, `SplitMode=`, `SystemMaxUse=`/`SystemMaxFiles=`, `MaxFileSec=`, and `MaxRetentionSec=` (`MaxRetentionSec` defaults to `0`, disabling time-based deletion) [18]. `journalctl(1)` documents that users get their private journals while the system journal is readable by root and groups such as `systemd-journal`, `adm`, and `wheel` [19]. pscku must not change journald configuration or silently write private user logs to a system journal with broader access.

### 6.4 Access control

- pscku itself remains unprivileged. Do not install it setuid/setgid and do not write logs or diagnostics through a privileged helper. If invoked as root, use a separate root-owned log path with `0700`/`0600`; never read or write a user's logs as root.
- Logs, rotated logs, pending diagnostics, consent records, and telemetry queues are private user data: owner-only access, no group/world read/write. Verify existing directory ownership/mode and refuse an insecure log root rather than fixing permissions in place on paths controlled by others.
- Use directory file descriptors and `O_NOFOLLOW`/safe path checks to avoid symlink and temp-directory attacks (same discipline as cache/state handling in [cache-offline.md](cache-offline.md)).
- Treat `pacman`'s default `/var/log/pacman.log` as administrator-owned. On the verification host it is world-readable (`0644`), which means package transaction history is not private from other local users; pscku should document this as an OS/tool privacy consideration rather than trying to change pacman's log permissions [22].
- Viewing logs is a security-sensitive operation: escape or strip terminal control sequences from untrusted strings, bound line length, and validate JSON/schema before rendering. Do not execute or source log content or format it with a shell.

### 6.5 Integrity and availability

- **Structured logs + validation:** JSON Lines with schema validation, allowlisted event names, fixed field types, and bounded lengths. Reject or quarantine malformed records on read/import rather than interpreting them.
- **Log injection:** Never construct messages by concatenating untrusted values; use fixed message templates and structured attributes. JSON encoding plus control-character removal prevents CR/LF forging and delimiter injection [1][10]. Treat untrusted external values as malicious input (CWE-117) [10].
- **Optional tamper evidence (best effort):** If local integrity evidence is required, add per-record `seq` and `prev_hash` (SHA-256 over the previous record's exact serialized bytes plus current record bytes per FIPS 180-4), and retain the current head digest in separate state; verification detects missing/modified middle records when a trusted head is available [8]. Do not describe this as secure audit or non-repudiation: a same-user attacker who can write logs can also rewrite the chain and the local head. Stronger integrity requires forwarding to an external append-only/administrator-controlled system or journald FSS with the verification key stored externally (`journalctl --setup-keys`, `Seal=yes`, `journalctl --verify --verify-key=`) [18][19].
- **Availability / DoS resistance:** Cap event size, rate-limit repeated events (coalesce with a suppressed count), never log per-line build output at `INFO`, and enforce size/age rotation so a malicious package or repeated failure cannot fill the disk. Logging failures must not fail the underlying operation or reveal sensitive data; test ENOSPC/EACCES/rotation failures. OWASP recommends ensuring logging cannot deplete resources and that logging failures do not leak information or break the application [1].
- **Clock/order:** Use UTC timestamps and monotonic `seq` per file; note that local wall clocks can jump and timestamps alone are not proof of order or integrity.

## 7. Threat analysis

| Threat | Mechanism / example in pscku | Required controls |
| --- | --- | --- |
| Secret leakage to logs (CWE-532) | Token/password in `argv`, environment, proxy/source URL, HTTP header, askpass/sudo input, or child tool debug output is written to a log/diagnostic/crash report. | Allowlisted fields; never log raw `argv`/env/config/headers; typed secrets; URL userinfo/query stripping; sanitize child output; `0600` logs; no auto-upload; canary-secret tests [9]. |
| Exposure of private personal information (CWE-359) | Home paths/usernames/hostnames/emails/IPs/GPG identities leak through logs or diagnostic bundles pasted publicly. | Omit personal fields from schema; coarsen paths; mask diagnostics by default; preview/warn before sharing; short retention; no telemetry with PII [11][12]. |
| Log injection / forging (CWE-117) | Malicious package metadata or child output contains CR/LF/ANSI/JSON-breaking text, creating fake entries or terminal escape attacks. | Structured JSON, fixed templates, control-character stripping/escaping, schema validation, length caps, safe rendering [1][10]. |
| Unauthorized local read | World-readable log/rotation files (umask `0022`), shared temp path, broad backup, or writing private data into `/var/log/pacman.log`. | Explicit `0700` dir/`0600` files, owner checks, no shared temp, user state dir, no private data in system logs; document backup/OS-log exposure [17][22]. |
| Symlink/hardlink/permission race | Another local user pre-creates log path/symlink or log dir is group/world-writable, causing writes to attacker-selected files or data disclosure. | `O_NOFOLLOW`, `O_EXCL` on create, regular-file/ownership checks, refuse insecure roots, dirfd-relative operations, lock rotation. |
| Tampering/deletion/repudiation | Malware or same-user process edits or deletes logs to hide verification failures or override use. | Bounded append-only logs, optional hash chain with explicit limitations, OS/journald FSS/forwarding for higher assurance, restrict permissions; do not overclaim integrity [18][19]. |
| Disk exhaustion / logging DoS | Malicious build output or repeated errors flood logs; rotation fails or disk fills. | Size/age/count caps, rate limiting/coalescing, no verbatim build output, non-fatal logging failure, bounded fields; test failure paths [1]. |
| Privacy inference/correlation | Package names, queries, source hosts, timestamps, or stable IDs reveal software/health/employer or link activity across time. | Local-only C2 fields, never log search text, mask diagnostics, no stable identifiers, coarsen/sampling in any telemetry, short retention, data minimization [12][15][16]. |
| Consent/scope creep/secondary use | Telemetry is enabled by default, bundled with install, silently adds new fields/endpoints, or is hard to disable. | Default off, explicit granular opt-in, preview exact payload, policy versioning/re-consent, easy withdrawal, no secondary use/marketing, no third-party trackers [12][24][25][26]. |
| Diagnostic bundle oversharing | User attaches a verbose bundle to a public issue containing paths, package list, host details, or raw logs. | Explicit generation, default masking, redacted preview, prominent warning that redaction is best-effort, no automatic attachment/upload, never include raw child output by default. |
| Network/endpoint compromise (if telemetry ever added) | MITM, credential/token in URL, server logs storing IPs, or compromised storage exposes users; anonymous endpoint abused/spammed. | HTTPS with certificate validation, no tokens in URLs, strip IPs before durable storage, strict schema/size/rate limits, access control/encryption, short raw retention, breach plan, legal/privacy review [24][26]. |
| Untrusted package content | Build scripts emit secrets/escape sequences or fake log lines; source URLs contain credentials. | Sandboxed builds per [build-sandbox.md](build-sandbox.md), treat output as untrusted, controlled build logs, reject credential-bearing URLs per [external-sources.md](external-sources.md), no automatic log/diagnostic upload. |
| Legal/regulatory non-compliance | Operating a telemetry endpoint or retaining personal data without lawful basis/notice/data-subject handling. | Minimize/avoid personal data; prepare privacy notice/controller analysis/DPA/DPIA as applicable; honor access/erasure/objection and breach obligations where GDPR applies [24][25][26]. Not legal advice. |

## 8. Relationship to existing pscku contracts

- **Pacman transactions:** pscku delegates to `pacman` per [pacman-backend.md](pacman-backend.md). pscku logs its own operation/result/exit code and should not copy raw pacman prompts/output into structured logs or claim pacman's `/var/log/pacman.log` as a private pscku log.
- **AUR builds:** `makepkg --log` writes a build log controlled by the workspace per [aur-workflow.md](aur-workflow.md) and [build-sandbox.md](build-sandbox.md). Treat that file as C5/secret-bearing: private permissions, workspace cleanup, explicit retention only, and no automatic inclusion in diagnostics or telemetry.
- **Cache/state:** Private cache/state paths and "no secrets in cache/state/logs" requirements in [cache-offline.md](cache-offline.md) continue to apply. Logs are not a cache; `logs purge` must not remove approvals/rollback state.
- **External sources:** Reject URL userinfo/credentials and redact query values per [external-sources.md](external-sources.md); source configuration may itself contain credentials and must never be logged.
- **Offline mode:** Consistent with cache/offline behavior, `--offline` means zero DNS/socket attempts; telemetry/diagnostics must not make network calls in that mode.
- **Desktop/systemd:** Core pscku must not require systemd/journald or D-Bus for logging [arch-compatibility.md](arch-compatibility.md). Journald integration, if ever offered, is optional and administrator-configured.

## 9. Verification plan for a future implementation

No tests were run for this 2026-12-20 research. v0.2.0 has deterministic tests for its narrowed logging/redaction helpers; for the broader design below, when implemented, deterministic tests should cover (using temp dirs, fake clocks, injectable transports/runners; no root, network, real pacman/makepkg, or host mutation):

- **Schema/allowlist:** every emitted event matches the schema; unknown keys/events are rejected or dropped; timestamps are RFC 3339 UTC; line/field/array limits hold; non-UTF-8 and NUL input fail closed.
- **Canary secrets:** generate values for passwords, tokens, API keys, URL userinfo, sensitive query parameters, `Authorization`/proxy headers, PEM blocks, JWTs, askpass/sudo values, environment variables, config contents, and child stdout/stderr; run them through every log/error/diagnostic path and assert they never appear in any sink or preview; assert marker output; assert sanitizer idempotence and fail-closed behavior on injected sanitizer errors.
- **Path/URL/personal data:** home/workspace paths collapse to symbolic labels; custom hosts/URL query/userinfo are stripped; usernames/hostnames/emails/IPs are absent; package names are local-only and masked by default in diagnostics.
- **Injection/display:** CRLF, ANSI escape sequences, Unicode control characters, delimiter attempts, and very large values cannot split a JSON line or inject terminal controls when displayed; logs remain one JSON object per line.
- **Filesystem/rotation:** with umask `0022`, created dir is `0700` and files are `0600`; symlinks/hardlinks/wrong-owner/world-writable roots are refused; rotation under concurrent writers loses no complete lines and leaves modes correct; age/size/count limits purge oldest files; ENOSPC/EACCES/rotation failure does not fail the operation or leak values.
- **Retention/purge:** fake-clock tests delete expired operational/debug/build/diagnostic/queue data; purge removes rotations and pending diagnostics/queues but not durable state/approvals; backup-copy caveat documented.
- **Consent/telemetry:** default/offline/CI/disabled modes make zero network calls (transport fails the test if called); no upload without explicit consent; preview equals queued bytes; revoke stops future upload and deletes local queue; material policy/endpoint/category change requires fresh consent; payload contains only approved aggregate fields and no stable identifier.
- **Integrity:** hash-chain test detects modified/deleted middle records when a trusted head is retained; missing/modified head cannot be detected locally (documented limitation).
- **Diagnostics:** generation is read-only; no raw child output/config/env/package names by default; output is `0600`; pending files expire; warnings/preview accurate.

## 10. Limitations and open decisions

- At the 2026-12-20 research baseline no Go code, benchmarks, or tests existed; v0.2.0 implements only the narrowed logging/redaction helpers and fixed helper audit with no benchmark/telemetry results. All defaults (14 days/5 MiB operational, 90 days/1 MiB audit, 7 days build logs, 30 days raw telemetry) remain proposals needing product/security/legal review and may change.
- CLI command names (`pscku logs`, `diagnostics`, `telemetry on/off`, environment variable names) are illustrative pending CLI design; they remain unimplemented in v0.2 and are not guaranteed.
- pscku v1 should not ship a telemetry endpoint without an owner, privacy notice, security controls, and legal basis. The controller/processor analysis and whether GDPR/ePrivacy or other laws apply are jurisdiction- and deployment-specific; this document is not legal advice.
- Local logs cannot guarantee integrity or confidentiality against a compromised same-user session, root, malware, backups/snapshots, or filesystem/hardware copies. Hash chains and `shred` do not change that [8][21]. For high-assurance audit, use administrator-managed external logging with separate trust and key control [18][19].
- Systemd journald defaults are version- and build-dependent; the man pages checked describe systemd 262.2 and may change. Administrator-owned journal configuration is outside pscku's control.
- `logrotate` was not installed on the verification host; pscku must not depend on it for user-local logs. The official `logrotate(8)` 3.22.0 manual was used for administrator-managed options [20].
- Diagnostics redaction is best-effort; novel secret formats or obfuscated personal data in untrusted build logs may evade scrubbers. Preview + explicit user review + default exclusion of raw child output are the primary safeguards.
- Local package-name logging is a usability/privacy trade-off; if product requirements prefer stricter defaults, set local package names off by default or retain them only at `DEBUG` with short TTL. Search/query text should remain never-logged.
- EUR-Lex HTML did not render via the fetch tool on 2026-12-20; canonical official URLs are cited and EDPB guidance was retrieved, but exact provision wording/application should be confirmed with primary legal sources/counsel.

## 11. Summary of proposed decisions

- **Data classification:** C0 public, C1 internal, C2 private metadata/personal-adjacent, C3 sensitive personal, C4 secrets/credentials, C5 restricted content; C4/C5 never logged, C2 local-only/masked in diagnostics, queries never logged.
- **Event format:** allowlisted JSONL schema with common fields (`schema_version`, `ts`, `level`, `event`, `app_version`, `component`, `seq`, `invocation_id`, `redaction_version`) and event-specific allowlisted fields; 16 KiB line / 1 KiB field caps.
- **Redaction:** typed secrets via `slog.LogValuer`, central `ReplaceAttr` deny rules, URL/path/control scrubbers, JSON encoding, fail closed, no raw `argv`/env/config/child output, no low-entropy hashing.
- **Defaults:** local logs on (`INFO`+), debug/diagnostics on demand, remote telemetry and crash upload off (no endpoint in v1), offline zero-network, explicit opt-in consent with preview/withdrawal.
- **Storage/retention/rotation:** `$XDG_STATE_HOME/pscku` `0700` dirs/`0600` files, bounded internal rotation, short age/size caps, controlled build logs, pending diagnostics 24h, purge includes rotations/queues; logrotate/journald only as administrator-managed integrations.
- **Access/integrity:** unprivileged only, no symlink/temp races, escape untrusted display text, bounded/rate-limited, non-fatal logging failures, honest integrity limitations; journald FSS/`--verify` for OS-level integrity where configured.

## 12. Sources

All URLs were accessed on 2026-12-20. Source versions/dates are as shown by the source; where a page did not render in the fetch tool, that limitation is noted in the text.

1. OWASP Cheat Sheet Series, "Logging Cheat Sheet", https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html (source reviewed: https://raw.githubusercontent.com/OWASP/CheatSheetSeries/master/cheatsheets/Logging_Cheat_Sheet.md).
2. OWASP Cheat Sheet Series, "Application Logging Vocabulary Cheat Sheet", https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html.
3. OWASP Cheat Sheet Series, "User Privacy Protection Cheat Sheet", https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html.
4. OWASP Cheat Sheet Series, "Secrets Management Cheat Sheet", https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html.
5. NIST, Special Publication 800-92, "Guide to Computer Security Log Management" (September 2006), https://csrc.nist.gov/pubs/sp/800/92/final.
6. NIST, Special Publication 800-122, "Guide to Protecting the Confidentiality of Personally Identifiable Information (PII)" (April 2010), https://csrc.nist.gov/pubs/sp/800/122/final.
7. NIST, "Privacy Framework" (Version 1.1), https://www.nist.gov/privacy-framework.
8. NIST, FIPS 180-4, "Secure Hash Standard (SHS)" (August 2015), https://csrc.nist.gov/pubs/fips/180-4/upd1/final.
9. MITRE CWE, "CWE-532: Insertion of Sensitive Information into Log File" (CWE 5.1), https://cwe.mitre.org/data/definitions/532.html.
10. MITRE CWE, "CWE-117: Improper Output Neutralization for Logs" (CWE 5.1), https://cwe.mitre.org/data/definitions/117.html.
11. MITRE CWE, "CWE-359: Exposure of Private Personal Information to an Unauthorized Actor" (CWE 5.1), https://cwe.mitre.org/data/definitions/359.html.
12. IETF RFC 6973, "Privacy Considerations for Internet Protocols" (July 2013), https://www.rfc-editor.org/rfc/rfc6973.html.
13. IETF RFC 8259, "The JavaScript Object Notation (JSON) Data Interchange Format" (December 2017), https://www.rfc-editor.org/rfc/rfc8259.
14. Go package documentation, `log/slog` (standard library; documentation version go1.27.5, published 2026-12-08; module targets Go 1.23), https://pkg.go.dev/log/slog.
15. Go, "Go Telemetry" documentation, https://go.dev/doc/telemetry; "Go Telemetry Privacy Policy" (last updated 2024-01-24), https://telemetry.go.dev/privacy.
16. Homebrew Documentation, "Anonymous Analytics", https://docs.brew.sh/Analytics.
17. Freedesktop.org, "XDG Base Directory Specification" (version 0.8, 2021-05-08), https://specifications.freedesktop.org/basedir-spec/latest/.
18. Arch Linux manual page, `journald.conf(5)` (systemd 262.2), https://man.archlinux.org/man/journald.conf.5.en.
19. Arch Linux manual page, `journalctl(1)` (systemd 262.2), https://man.archlinux.org/man/journalctl.1.en.
20. Arch Linux manual page, `logrotate(8)` (logrotate 3.22.0), https://man.archlinux.org/man/logrotate.8.en.
21. Linux man-pages, GNU coreutils `shred(1)` (coreutils 9.12), https://man7.org/linux/man-pages/man1/shred.1.html.
22. Arch Linux manual page, `pacman.conf(5)` (Pacman 7.1.0), https://man.archlinux.org/man/pacman.conf.5.en.
23. OpenTelemetry, "Semantic conventions for URL — Sensitive information", https://opentelemetry.io/docs/specs/semconv/url/.
24. European Union, Regulation (EU) 2016/679 (General Data Protection Regulation), EUR-Lex ELI/CELEX: https://eur-lex.europa.eu/eli/reg/2016/679/oj (official HTML did not render through the fetch tool on 2026-12-20).
25. European Data Protection Board, "Guidelines 05/2020 on consent under Regulation 2016/679" (4 May 2020), https://www.edpb.europa.eu/our-work-tools/our-documents/guidelines/guidelines-052020-consent-under-regulation-2016679_en.
26. European Union, Directive 2002/58/EC on privacy and electronic communications (as amended), EUR-Lex ELI: https://eur-lex.europa.eu/eli/dir/2002/58/ec/oj (official HTML did not render through the fetch tool on 2026-12-20; legal applicability requires counsel review).
