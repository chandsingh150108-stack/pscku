# Configuration file format, schema, and resolution for pscku

**Status:** Research complete (decision-ready proposal), historically retained below. **v0.2.0 partial implementation:** the strict JSON `pscku.config.v1` loader exists (`internal/config`, `internal/paths`, `internal/strictjson`) with schema/type/enum/unknown/duplicate/trailing-data rejection, fixed system/user/explicit discovery, profiles/includes/limits, environment overrides, and fail-closed ownership/mode checks; the implemented key surface is narrowed to `ui`, `network`, `sources.order`, and `aur.build.*` as documented in [`../usage.md`](../usage.md). TOML/other formats, arbitrary feature-extension schemas, and the full migration/validation matrix below remain proposals. See [`../../CHANGELOG.md`](../../CHANGELOG.md); the body is 2026-12-20 research history, not a claim of implemented behavior beyond this note.
**Scope:** pscku's user/system configuration file syntax, schema and versioning, validation and error recovery, CLI/environment/file precedence, profiles, includes, secure defaults, migration, and examples.
**Date verified:** 2026-12-20
**Method:** Repository inspection and read-only local toolchain probes; external sources fetched and checked on 2026-12-20. No code, configuration, package transactions, installs, or host changes were made.

## 1. Summary and recommendations

1. **Use strict JSON (RFC 8259) as the only configuration file syntax for `pscku.config.v1`.** Files use the `.json` extension. Comments, trailing commas, JSONC/JSON5 extensions, and duplicate member names are rejected. This preserves the repository's stdlib-only v1 constraint and reuses the same strict-JSON discipline already chosen for external manifests and cache/state records.
2. **Give every config document a required exact schema identifier:** `"schema": "pscku.config.v1"`. An unknown, missing, or newer schema is a hard error, never parsed on a best-effort basis.
3. **Use fixed discovery locations and fail closed:**
   - User config: `$XDG_CONFIG_HOME/pscku/config.json`, defaulting to `$HOME/.config/pscku/config.json` when the variable is unset, empty, or relative (relative XDG paths are ignored per the XDG specification [6]).
   - System config: `/etc/pscku/config.json`.
   - No current-working-directory/project-local auto-discovery. An explicitly selected file requires `--config PATH` or `PSCKU_CONFIG=PATH`.
4. **Resolution order for a setting is:** CLI flag > allowlisted environment override > active profile > user config > system config > built-in default. Config-file selection and profile selection have their own precedence tables below.
5. **Profiles are named overlays declared in `profiles`, not separate files or inheritance chains.** The selected profile table is merged leaf-wise over the base config. Arrays in an overlay replace base arrays; they never append.
6. **Includes are explicit, non-globbing paths at the top level of a config file.** They are applied depth-first left-to-right before the including file, are bounded in depth/count/size, and cycles or duplicate inclusion are errors. Included files may not select a profile.
7. **Validation is strict and all-or-nothing.** Duplicate JSON member names, unknown keys, `null`, wrong types, out-of-range/oversized values, invalid UTF-8/BOM, trailing data, malformed includes, and unknown profiles all reject the whole configuration before any network, child process, privilege, cache, or state action.
8. **Never rewrite or auto-repair a config file.** Migration is an explicit, user-reviewed operation; an older binary refuses a newer schema rather than guessing. Within v1, only backward-compatible optional additions are allowed; semantics/default/type/removal changes require `pscku.config.v2`.
9. **Dangerous package-manager controls are not configurable in v1.** `--nodeps`, `--overwrite`, `--dbonly`, `--noscriptlet`, automatic yes/`--noconfirm`, signature weakening (`TrustAll`), sandbox disabling, integrity-check bypasses, and arbitrary executable/helper paths must not have config keys. Unknown-key rejection makes attempts to set them explicit errors.
10. **The main trade-off is accepted explicitly:** JSON has no comments or trailing commas. TOML v1.1.0 is the better human-editing format, but it requires an external Go parser and would change the v1 zero-module constraint; it is the runner-up if that constraint is deliberately revised.

## 2. Verified context and constraints

Repository and host facts checked read-only on 2026-12-20:

- At the checked research baseline commit `e558139`, `go.mod` declared `module pscku` and `go 1.23`; there were no `.go` files, config samples, or implementation packages then. v0.2.0 now has Go source/tests and the narrowed config loader noted in the status header.
- `go version` on the local host reported `go1.27.5-X:nodwarf5 linux/amd64`. The module baseline remains Go 1.23, so the design may not assume APIs added after 1.23; in particular, newer `encoding/json/v2` behavior cannot be assumed to be available in the declared baseline.
- `docs/research/minimal-runtime.md` records a hard v1 constraint of **no external Go modules** and a one-shot, unprivileged Go CLI. That constraint is the main differentiator in the format comparison.
- `docs/research/external-sources.md` and `docs/research/cache-offline.md` already use strict, versioned JSON with explicit schema identifiers for signed manifests, cache entries, and durable state. This document follows the same convention for user configuration.
- Existing design decisions that the schema must not contradict:
  - Official repository resolution and pacman configuration remain delegated to `pacman`/`pacman-conf`; pscku does not parse `pacman.conf` itself (`docs/research/pacman-backend.md`).
  - Source precedence defaults to official repositories, then enabled external sources, then AUR (`docs/research/external-sources.md`).
  - Offline mode is explicit; online is the default (`docs/research/cache-offline.md`).
  - Untrusted AUR builds default to bubblewrap, no build network, and no automatic install after build (`docs/research/build-sandbox.md`, `docs/research/aur-workflow.md`).

This research did not run a pscku binary (none existed at that baseline), test a parser, or verify third-party library support for any format. Numeric limits in this document are **proposed initial budgets**, not measured requirements.

## 3. Format comparison and recommendation

### 3.1 Comparison

| Format | Human editing and structure | Typing and duplicate handling | Parser/supply-chain cost for pscku | Risks and fit |
|---|---|---|---|---|
| **TOML v1.0.0 / v1.1.0** | Comments (`#`), bare/quoted keys, tables, arrays of tables, inline tables, trailing commas in arrays (and in inline tables since 1.1.0) [1][2]. | Explicit strings, integers, floats, booleans, dates/times; no `null`; duplicate keys/tables invalid; mixed-type arrays are allowed [1][2]. Integer/float range handling is implementation-sensitive (64-bit/binary64 recommendations) [1][2]. | Go standard library has no TOML parser [8]; a vetted third-party module and supply-chain review are required, conflicting with the v1 no-external-module constraint. | Best human ergonomics and good fit for profiles/tables, but the dependency cost is decisive for v1 under the current constraint. Runner-up if the module policy changes. |
| **YAML 1.2.2** | Comments, indentation/flow styles, multiple documents, tags, anchors and aliases [3]. | Tag resolution and schema choice determine scalar types; mappings require unique keys by the data model, but key equality involves node/tag semantics [3]. Aliases can create shared/cyclic graphs [3]. | Requires a third-party Go module; large parser surface; YAML 1.1-era implicit-typing habits and parser differences add interoperability risk [3]. | Rich but unnecessarily complex for a package-manager config; anchors, tags, multi-document streams, cyclic graphs, and implicit typing are all avoidable attack/complexity surface. Rejected. |
| **JSON (RFC 8259)** | No comments or trailing commas; objects/arrays/strings/numbers/booleans/null with strict grammar [4]. | Names within an object SHOULD be unique; duplicate names have unpredictable behavior across implementations [4]. Numbers are interoperable exactly only within the `±(2^53−1)` integer range; parsers may impose limits on depth, size, and number range [4]. | `encoding/json` ships with Go [7][8]. Go v1 defaults are permissive (duplicate names allowed, invalid UTF-8 replaced, case-insensitive struct matching, unknown fields ignored) [7], so pscku still needs a strict validation layer rather than bare `json.Unmarshal`. | Minimal, widely implemented, schema-friendly, consistent with the repository's existing strict-JSON artifacts. Main cost is no comments and more punctuation; acceptable for a small config surface with published examples. **Recommended for v1.** |
| **JSONC / JSON5 / HCL / KDL / INI / custom TOML subset** | JSONC/JSON5 add comments/trailing commas without an IETF standard; HCL/KDL add large language/expression surfaces; INI has no standard nesting/typing; a custom subset becomes an owned parser and interoperability hazard. | Non-standard or heterogeneous; repeatedly requires bespoke validation. | Extra dependency or high maintenance/security burden; not justified. | Rejected. Do not auto-detect or accept multiple config syntaxes in v1; a dual parser doubles validation/security surface. |

### 3.2 Recommendation rationale

**Recommendation: strict JSON (`pscku.config.v1`) for all config files in v1.**

Why JSON wins for this project:

- The Go standard library provides `encoding/json`; no TOML or YAML parser is in the standard library [7][8]. Adding TOML/YAML would require revising a hard v1 constraint in `minimal-runtime.md` and reviewing a dependency's parser behavior.
- Strict JSON validation can be implemented with the standard library plus a small explicit token/UTF-8/size-checking layer. The implementation must not rely on permissive defaults: Go v1 `encoding/json` permits duplicate names, replaces invalid UTF-8 with U+FFFD, matches struct fields case-insensitively, and ignores unknown fields unless told otherwise [7]. Go 1.27's v2 package documents stricter defaults (case-sensitive matching, errors for duplicate names and invalid UTF-8), but the module baseline is Go 1.23 [7]; therefore strict behavior must be enforced by pscku's loader and tested directly.
- The config surface is small and structured: fixed settings, small arrays, and profile objects. JSON's lack of comments is a documentation/UX cost, not a correctness blocker. Examples and error diagnostics should compensate; comments should not be smuggled in via non-standard syntax.
- Strict JSON already fits the repository's existing signed-manifest and state conventions (`docs/research/external-sources.md`, `docs/research/cache-offline.md`): one parsing/validation model for untrusted structured input.
- TOML v1.1.0 would be the preferred successor if pscku later permits a pinned third-party parser and accepts the supply-chain review. It must then be one format only, with a schema-versioned migration, not an alternate accepted syntax in v1.

### 3.3 JSON strictness subset for pscku

pscku accepts only a constrained subset of RFC 8259 JSON [4]:

- Root value MUST be a JSON object. Top-level scalars/arrays are rejected.
- UTF-8 only. Reject a leading UTF-8 BOM, invalid byte sequences, and ill-formed Unicode scalar escapes (including unpaired UTF-16 surrogates). RFC 8259 allows parsers to ignore a BOM and notes unpredictable behavior for unpaired surrogates [4]; pscku chooses strict rejection.
- Exactly RFC 8259 whitespace and grammar; **no comments, no trailing commas, no single-quoted strings, no unquoted keys, no `NaN`/`Infinity`, no trailing data** after the root value.
- Duplicate member names at any object depth are errors, even though RFC 8259 only says names SHOULD be unique and implementations differ [4].
- `null` is rejected everywhere in v1. A field is either absent (use the lower layer/default) or has a value of its declared type.
- Numbers are accepted only where a field is declared numeric. For v1 core settings there are no numeric fields; if future fields use numbers, integers must be exact and within the schema-declared range (not decoded through `float64`). RFC 8259 warns about exact interoperability beyond `±(2^53−1)` [4].
- All strings are length-bounded and must be valid UTF-8. Config strings are data only: no shell evaluation, command substitution, or variable/tilde/glob expansion.
- Object member order is semantically irrelevant. For deterministic diagnostics and serialization, implementations should process/print object members in sorted key order.

## 4. File locations and admission

### 4.1 Locations

| Layer | Path | Notes |
|---|---|---|
| System config | `/etc/pscku/config.json` | Administrator policy/base layer; fixed path, not searched through `$XDG_CONFIG_DIRS`. Missing file is normal. |
| User config | `$XDG_CONFIG_HOME/pscku/config.json` (default `$HOME/.config/pscku/config.json`) | User layer; overrides system layer. Per XDG, unset/empty uses `$HOME/.config`, and a relative `$XDG_CONFIG_HOME` is ignored as invalid [6]. |
| Explicit config | Path from `--config PATH` or `PSCKU_CONFIG=PATH` | Replaces both system and user discovery; the explicit file and its includes become the only file layer. Relative paths resolve against the process startup working directory. |

Additional location rules:

- If `$HOME` is unset/empty and `$XDG_CONFIG_HOME` is not a usable absolute path, the user layer is skipped with a warning diagnostic; system config/explicit config/defaults still load. Explicit config selection does not require `$HOME`.
- **No automatic loading from the current working directory**, `$PWD`, repository-local files, or project directories. A config in an untrusted source checkout must never alter package sources, build backends, or helper behavior unless the user explicitly selects it with `--config`/`PSCKU_CONFIG`.
- `$XDG_CONFIG_DIRS` is intentionally not searched in v1; the system path is fixed to `/etc/pscku/config.json` so admin policy has one predictable location. The user layer remains higher priority than the system layer, consistent with XDG's ordering concept [6].
- A path of `-` or a non-regular file (directory, FIFO, device, socket) is rejected. Standard input is not a config source.
- Explicit config that does not exist is an error. A missing default path is normal and silently skipped.

### 4.2 File ownership, mode, and read rules

- Open each config/include file once, read it with a hard byte limit, and parse only those bytes. Do not re-read config during an operation; the loaded effective config is a frozen snapshot for that invocation.
- After opening (following symlinks only to the final target), require the target to be a regular file.
- Reject any config file that is group- or world-writable (mode `& 0o022 != 0`).
- System config and files included from it must be owned by effective UID 0 (root).
- User and explicit config files (and their includes) must be owned by the effective UID or UID 0. A file owned by another non-root user is rejected.
- Symlinks are allowed to support dotfile repositories, but the symlink target must itself satisfy the regular-file, ownership, and mode checks above. Check the opened file descriptor, not only the path, to avoid a check/use mismatch.
- An existing but unreadable config at a default location is an error, not a silent skip. This deliberately favors fail-closed behavior over silently losing administrator/user policy; missing files alone are normal. (The XDG specification permits skipping unreadable search files [6]; pscku chooses stricter behavior for its two fixed config paths and documents it.)
- pscku v1 never creates, copies, edits, or deletes user/system config. A future writer must create directories with mode `0700` per XDG guidance [6] and write files atomically through a same-directory temporary file plus rename; that is out of scope here.

## 5. Precedence and resolution rules

### 5.1 Config source selection

Highest priority wins; the first matching rule selects the file source(s):

| Priority | Mechanism | Behavior |
|---:|---|---|
| 1 | CLI `--no-config` | Disable all file discovery and `PSCKU_CONFIG`. Also ignore `PSCKU_PROFILE` and reject `--profile` or `--config` combined with `--no-config` as a CLI usage error. Allowlisted non-profile environment overrides (for example `PSCKU_OFFLINE`) and CLI value flags still apply over defaults. |
| 2 | CLI `--config PATH` | Use only `PATH` (plus its includes); ignore `PSCKU_CONFIG`, `/etc/pscku/config.json`, and user discovery. |
| 3 | Environment `PSCKU_CONFIG` | If present and non-empty, same effect as `--config PATH`. If `--config` is also given, the CLI path wins and `PSCKU_CONFIG` is ignored. |
| 4 | Auto-discovery | If both exist, apply `/etc/pscku/config.json` first (base), then `$XDG_CONFIG_HOME/pscku/config.json` (override). |

Notes:

- `--config` and `PSCKU_CONFIG` paths are literal paths. No `~` expansion, `$VAR` expansion, URI/HTTP loading, or globbing. For `PSCKU_CONFIG` and `PSCKU_PROFILE` environment values, an empty string is treated as unset; `PSCKU_OFFLINE` follows its own strict non-empty rule in Section 5.4.
- `--no-config`/`--config` are mutually exclusive; passing both is a usage error before any config or side effect.
- CLI flags and environment selection variables are parsed before any config file is opened so a bad/ambiguous selection is reported immediately.

### 5.2 Profile selection

Highest priority wins:

| Priority | Mechanism | Behavior |
|---:|---|---|
| 1 | CLI `--profile NAME` | Selects profile `NAME`; invalid name or unknown profile is an error. |
| 2 | Environment `PSCKU_PROFILE` | Used when non-empty and no CLI `--profile`; empty string is treated as unset. Ignored when `--no-config` is active. |
| 3 | Effective file `profile` value | Value from the merged base config root files. A higher config layer overrides a lower layer's `profile` value; if the user config omits `profile`, the system value remains. A higher layer can explicitly select `"default"` to override a lower layer's profile. Included files may not set `profile`. |
| 4 | Built-in default | Profile name `"default"`. The `profiles.default` table is optional; if present it is applied like any other profile. |

- Profile names must match `^[a-z0-9][a-z0-9_-]{0,31}$`; names are case-sensitive.
- `--no-config` forces built-in `"default"` and ignores `PSCKU_PROFILE`; combining `--no-config` with `--profile` is a usage error.
- Selecting a profile that is not declared (other than the always-available empty `"default"`) is an error that names the profile and, when small enough, the available profile names.

### 5.3 Value precedence

For any individual setting, the effective value is chosen in this order (highest first):

1. Explicit CLI flag/value for that setting.
2. Allowlisted environment variable override that maps to that setting.
3. Value in the active profile overlay (after all profile declarations have been merged across config layers).
4. Value in the user config base (including its includes, with the user file last).
5. Value in the system config base (including its includes, with the system file last).
6. Built-in default.

Nested objects merge leaf-wise; arrays are replaced as a whole. If a setting is absent from a layer, resolution falls through to the next lower layer. The effective active profile is applied **after** system+user base merge and **before** environment and CLI overrides. `NO_COLOR` is handled specially as described below.

### 5.4 Environment variables (allowlist only)

There is **no generic `PSCKU_<SETTING>` mangling**. Only these variables are consulted:

| Variable | Maps to / effect | Parsing and precedence |
|---|---|---|
| `PSCKU_CONFIG` | Config source selection | Non-empty path; empty = unset. Lower priority than CLI `--config`/`--no-config`. |
| `PSCKU_PROFILE` | Profile selection | Non-empty valid profile name; empty = unset. Lower priority than CLI `--profile`; ignored with `--no-config`. |
| `PSCKU_OFFLINE` | `network.offline` boolean override | Accepts exactly lowercase `"true"`, `"false"`, `"1"`, or `"0"`. Any other value (including surrounding whitespace) is an environment configuration error. Empty/invalid is an error if the variable is present; unset means no override. Higher priority than profile/file, lower than an explicit CLI `--offline`/equivalent flag. |
| `NO_COLOR` | Color suppression convention | Standard semantics: if present and non-empty, it disables default color output [9]. It affects effective `ui.color = "auto"` by resolving to no color. Explicit `ui.color = "always"` in config/profile or an explicit CLI `--color always` overrides `NO_COLOR`, consistent with the NO_COLOR FAQ's guidance that user config/CLI may override it [9]. |

Rules:

- Unknown `PSCKU_*` variables have no effect and are ignored; they are not errors and never become settings. This avoids accidental capture of typos or unrelated environment variables.
- Environment values are literal; no expansion, trimming, or path normalization beyond the resolution rules above.
- Environment overrides are read once at startup. They are not passed through to package-manager children as config; existing child-environment sanitization rules remain in force (`docs/research/minimal-runtime.md`, `docs/research/aur-workflow.md`, `docs/research/build-sandbox.md`).
- `XDG_CONFIG_HOME` and `HOME` affect only discovery paths as described in Section 4; they are not setting overrides.

### 5.5 Deterministic resolution algorithm

1. Parse CLI arguments and validate mutually exclusive selection flags (including profile-name syntax and `--no-config` conflicts). `--version`/`--help` may be handled without loading config so a broken config does not prevent diagnosis; operational commands proceed with the steps below.
2. Select the config file source (Section 5.1): `--no-config`, `--config PATH`, `PSCKU_CONFIG`, or system+user discovery.
3. Open, read, and parse each selected root file and recursively its includes under the admission/size/include rules (Sections 4, 8, and 10). Validate syntax and schema for **every** loaded file, including every declared profile structurally; this also validates any file `profile` field.
4. Merge system base then user base (or the single explicit file layer) using the merge rules in Section 9.
5. Resolve the active profile name from the merged base using Section 5.2 (CLI `--profile` > `PSCKU_PROFILE` > merged root `profile` > built-in `"default"`). Validate that the selected profile exists; deep-merge its declaration over the base if present. After selection, validate the effective overlay semantically.
6. Apply allowlisted environment overrides.
7. Apply explicit CLI value overrides.
8. Run feature/host preflight checks appropriate to the selected configuration (for example build-backend availability) before any side effect; a config value never silently falls back to an unsafe or different backend.
9. Freeze the immutable effective config for the invocation. Do not reload it if files change mid-run.

## 6. Schema v1 (`pscku.config.v1`)

### 6.1 Envelope and core settings

This document fixes the envelope and merge/validation semantics. Feature-owned documents must register additional setting tables before implementation; any key not in the registered schema is an unknown-key error. In v1 there are no free-form extension maps.

| Location | Field | Type / allowed values | Required | Default | Rules |
|---|---|---|---|---|---|
| Root | `schema` | string, exactly `"pscku.config.v1"` | Yes, in every file | — | Missing or other value is a hard error. Included files must declare it too. |
| Root | `profile` | string matching profile-name regex | No | `"default"` | Allowed only in a root selected config file (system/user/explicit), **not** in an included file. |
| Root | `include` | array of strings | No | `[]` | Allowed in root and included files. Paths only; no globs/URLs/expansions; see Section 8. |
| Root | `profiles` | object mapping profile name to overlay object | No | `{}` | Allowed in root and included files; max 32 declarations; overlay objects contain only registered setting keys (no `schema`/`profile`/`include`/`profiles`). |
| Root | `ui` | object | No | see below | Setting table. |
| `ui` | `color` | string: `"auto"`, `"always"`, `"never"` | No | `"auto"` | `auto` respects TTY detection and non-empty `NO_COLOR`; `always`/`never` are explicit. |
| `ui` | `verbosity` | string: `"quiet"`, `"normal"`, `"verbose"` | No | `"normal"` | Presentation only; never changes transaction or trust behavior. |
| Root | `network` | object | No | see below | Setting table. |
| `network` | `offline` | boolean | No | `false` | Online by default; `true` selects the explicit offline mode contract in `docs/research/cache-offline.md`. |
| Root | `sources` | object | No | see below | Setting table. |
| `sources` | `order` | array of strings, must be a permutation of exactly `"official"`, `"external"`, `"aur"` | No | `["official","external","aur"]` | Duplicates/omissions/unknown tokens are errors. Ordering `"external"` before `"official"` is accepted as an explicit shadowing opt-in and produces a warning diagnostic, matching `docs/research/external-sources.md`. |
| Root | `aur` | object | No | see below | Setting table. |
| `aur` | `build` | object | No | see below | Setting table. |
| `aur.build` | `backend` | string: `"bwrap"`, `"nspawn"`, `"podman"` | No | `"bwrap"` | Selection only; no arbitrary command/path. Unavailable/unsupported selected backend fails preflight, never silently falls back (`docs/research/build-sandbox.md`). |
| `aur.build` | `network` | boolean | No | `false` | Default build network is disconnected. |
| `aur.build` | `install_after_build` | boolean | No | `false` | Installation remains a separate explicit step (`docs/research/aur-workflow.md`). |

All settings are optional except `schema`; every setting has a built-in default. Objects may not contain unknown keys. Strings are exact and case-sensitive (for example `"Auto"` and `"never "` are invalid enum values).

Non-configurable by design in v1 (attempting these keys is an unknown-key error): pacman `--nodeps`, `--overwrite`, `--dbonly`, `--noscriptlet`, `--noconfirm`/automatic confirmation, `--disable-sandbox*`, signature-policy weakening (`TrustAll`/`Never`), `makepkg` integrity-bypass switches (`--skipinteg`, `--skipchecksums`, `--skippgpcheck`), arbitrary executable/helper paths, and credential/secret fields. These remain CLI/administrator decisions governed by existing subsystem contracts.

### 6.2 Complete valid example

`/home/me/.config/pscku/config.json`:

```json
{
  "schema": "pscku.config.v1",
  "profile": "work",
  "include": ["conf.d/output.json"],
  "profiles": {
    "work": {
      "ui": {"color": "always"},
      "aur": {"build": {"network": true}}
    },
    "offline-review": {
      "network": {"offline": true},
      "aur": {"build": {"backend": "bwrap", "network": false}}
    }
  },
  "ui": {"color": "auto", "verbosity": "normal"},
  "network": {"offline": false},
  "sources": {"order": ["official", "external", "aur"]},
  "aur": {
    "build": {
      "backend": "bwrap",
      "network": false,
      "install_after_build": false
    }
  }
}
```

An included file `/home/me/.config/pscku/conf.d/output.json`:

```json
{
  "schema": "pscku.config.v1",
  "ui": {"color": "never"}
}
```

Because the including file is applied after its includes (Section 8), the user base has `ui.color = "auto"`; selecting profile `work` (via file `profile = "work"`, `PSCKU_PROFILE=work`, or `--profile work`) overlays `ui.color = "always"` and `aur.build.network = true`.

## 7. Profiles

Rules:

1. Profiles are declared only under the root `profiles` object. The profile name keys must match `^[a-z0-9][a-z0-9_-]{0,31}$`; duplicate names within one JSON object are already rejected by duplicate-key validation. Profile declarations from included files and config layers merge as ordinary objects by name (system definition fields persist unless overridden by a higher layer).
2. A profile's value must be an object containing only registered setting keys. `schema`, `profile`, `include`, and `profiles` are forbidden inside a profile. Profiles have no inheritance/`extends` mechanism, cannot include files, and cannot define other profiles.
3. Profile `"default"` is a reserved selection name but may be declared as `profiles.default`; when the selected profile is `"default"` and that declaration exists, it is overlaid like any other profile. Built-in defaults apply if it does not exist.
4. Selection is defined solely by Section 5.2. Files cannot conditionally activate profiles; there are no hostname/environment automatic profile triggers in v1.
5. Overlay merge is leaf-wise: nested objects merge, arrays replace, scalars replace. An unselected profile is structurally validated (keys/types/enums/ranges) so typos are not hidden, but feature/host capability checks apply only to the selected effective profile.
6. A profile can redefine `sources.order`, `network.offline`, `ui.*`, and `aur.build.*` because these are settings. It cannot remove a system include or introduce a profile-specific include.
7. If `--profile`/`PSCKU_PROFILE` selects an unknown name, fail with an error naming the selection source (CLI or environment) and the unknown name.

## 8. Includes

Rules:

1. `include` is a top-level array of path strings (max 16 entries; total loaded files across roots/includes max 16). It is allowed in root files and recursively in included files. It is forbidden inside profile overlays.
2. Each entry is a literal filesystem path. Empty strings, NUL/control characters, and URI schemes are rejected. Characters such as `*`, `?`, `[`, `~`, or `$` receive no glob, tilde, or variable expansion; an otherwise valid path is looked up literally as written. pscku performs **no expansion** and no shell-style wildcard matching.
3. Relative include paths resolve against the directory containing the including file (after making that path absolute), not against the process working directory. Absolute paths are allowed.
4. Every included file must be a complete config document with `"schema": "pscku.config.v1"` and must pass the same admission/ownership/mode checks as the including root's layer. It may define settings, `profiles`, and nested `include` lists, but it **must not** contain `profile` (selection belongs only to root config files).
5. Processing order is deterministic post-order, left-to-right: for each include in listed order, process that file and all its includes first, then apply the included file's settings; after all includes of the current file, apply the current file's own settings. Thus later includes override earlier includes, and the including file overrides all of its includes. Duplicate/cyclic canonical paths are errors naming the include chain.
6. Enforce limits: maximum include depth 8 (a file at depth 8 may not include further), maximum 16 total loaded config files, maximum 256 KiB per file, maximum 1 MiB total config bytes. Exceeding a limit is an error with the offending path/chain; do not truncate and continue.
7. Includes are resolved and read before merge; they cannot be fetched remotely, generated, or conditionally loaded.
8. Errors in an included file reject the entire configuration and report the include chain, for example `config.json -> conf.d/extra.json`.

## 9. Merge semantics

- **Objects:** merge recursively key by key. A higher layer may add a key or replace a leaf value; object values on both sides recurse.
- **Scalars and enums:** higher layer replaces lower layer. There is no type coercion: a higher-layer string cannot replace a lower-layer boolean.
- **Arrays:** higher layer replaces the entire array. Arrays are never appended/concatenated across layers or profiles. For a setting array, `[]` is an explicit empty override if the schema permits it; for `sources.order`, every declaration must be a complete permutation, so a partial or empty override is an error. `include` is not a merged setting: each file's include list is expanded in place before that file is applied (Section 8).
- **`profiles` table:** definitions merge as ordinary nested objects across files/layers. A user profile declaration for an existing system profile changes only the fields it specifies; omitted fields remain from the system declaration. Selecting a profile applies the merged declaration once over the merged base.
- **Absent vs `null`:** absent fields fall through; `null` is invalid and never means "unset" or "inherit".
- **Unknown keys:** an unknown key in any layer/profile is an error even if a lower layer would ignore it; do not keep an invalid higher layer partially applied.
- **Duplicates in one JSON object:** rejected during parsing before merge, so two same-layer definitions can never rely on order.
- **Deterministic order:** the effective merge order is fixed by Sections 5.1–5.3 and 8; no filesystem directory enumeration order or hash-map iteration order may influence the result or diagnostics.

## 10. Validation, error handling, and recovery

### 10.1 Validation pipeline and failure behavior

Validation is performed by a strict loader before any pscku operation can perform network access, spawn a child, elevate, write cache/state, or display a transaction plan:

1. **Acquisition checks:** selection precedence/flags, path resolution, regular-file/ownership/mode checks, bounded read, exact byte snapshot.
2. **Syntax checks:** UTF-8 validity (reject BOM), JSON grammar only, no trailing data, duplicate member names, depth limit, size/string/array limits, unpaired-surrogate rejection.
3. **Schema checks:** exact `schema` identifier in every document, allowed keys only, exact types, enum membership, numeric range/integer checks (if any), array/string/object limits, profile status/name regex, structural include fields.
4. **Structural profile validation:** validate all profile declarations in every loaded document; a typo or bad type in an unselected profile is still an error. Do not run capability-dependent checks on unselected profiles.
5. **Include expansion/merge checks:** cycle/duplicate/depth/file-count checks, profile selection existence, overlay merge, validation of selected effective values.
6. **Environment/CLI parsing:** strict parse of allowlisted overrides; CLI controls override computed values.
7. **Feature semantic/host preflight:** cross-field rules and capability checks on the final effective config (for example selected backend availability) before side effects.

Any failure in any phase rejects the **entire effective configuration**. There is no "load what you can", no fallback to built-in defaults when a discovered/selected file exists but is malformed, and no prompting the user to continue with defaults. If system config is valid and user config is broken, the operation fails; silently ignoring the user's broken config could drop user policy. Missing default files are the only normal skip.

### 10.2 Strict-decoder requirements (Go implementation guidance)

Because Go 1.23's `encoding/json` v1 behavior is permissive by documentation [7], a future implementation must not decode directly into structs as its only validation:

- Reject invalid UTF-8 and BOM before/while parsing; do not inherit v1's U+FFFD replacement behavior.
- Detect duplicate member names at every object level; do not rely on last-wins behavior.
- Disallow unknown fields and use exact case-sensitive key matching; do not inherit v1's case-insensitive struct field matching [7].
- Reject trailing values and parse numbers losslessly (for example `json.Number`/token scanning) if numeric fields are added; do not route integers through `float64` without range checks.
- Treat `null` as invalid for every v1 field even if Go decoding would ignore it for a non-pointer type [7].
- Keep all validation pure and deterministic; tests should use fixtures and fuzz/property cases for duplicate keys, escaped duplicate keys (e.g. `"a"` and `"\u0061"`), invalid UTF-8, unpaired surrogates, deep nesting, oversized strings/arrays/files, and include cycles, without invoking any external tool or host state.

### 10.3 Proposed resource limits

These are initial budgets to be validated by implementation tests; they are deliberately small because config is human-authored and bounded:

| Item | Proposed limit |
|---|---|
| Bytes per config/include file | 256 KiB |
| Total config bytes (all loaded files) | 1 MiB |
| Loaded config files (roots + includes) | 16 |
| Include nesting depth | 8 |
| JSON nesting depth | 32 |
| String length (UTF-8 bytes) | 4096 |
| Array elements (any array) | 1024 |
| Profiles | 32 |
| Include entries per file | 16 |
| Errors reported per invocation | 20 (deterministic ordering; syntax failure stops that file) |

### 10.4 Error model and UX guidance

Config diagnostics are a distinct error category from package operations and child exit statuses; the CLI contract owns the eventual numeric exit code, but every config error must be nonzero and must stop before side effects. Each diagnostic should expose:

- stable machine-readable `code` (examples: `config.unreadable`, `config.permission`, `config.syntax`, `config.duplicate_key`, `config.limit`, `config.schema_missing`, `config.schema_unsupported`, `config.unknown_key`, `config.type`, `config.enum`, `config.range`, `config.profile_unknown`, `config.include_cycle`, `config.include_forbidden_key`, `config.env_value`);
- human message identifying the **file**, **key path** (JSON Pointer-style such as `/profiles/work/ui/color` or `/ui/color`), and 1-based line/column when the parser can attribute an offset;
- expected vs actual category/type (do not echo credential-like values; config has no secret fields, but still bound/escape unknown key text and avoid dumping the whole file);
- actionable hint or allowed values (for example `expected "auto", "always", or "never"`);
- include chain/layer source when helpful (`included from ...`, `from system config`, `from active profile work`, `from environment PSCKU_OFFLINE`).

Recommended human-readable error shape (stderr, color controlled by `ui.color`/`NO_COLOR`/CLI):

```text
pscku: configuration error in /home/me/.config/pscku/config.json
  /network/offline: expected boolean, got string "yes"  [config.type]
  hint: use true or false without quotes
```

Behavior rules for UX/error recovery:

- **Do not prompt.** Configuration errors are fatal/non-interactive; do not ask to continue with defaults or to rewrite the file.
- **Do not auto-repair, auto-migrate, or modify the file.** Preserve the user's bytes; report what to change. If a future migration command exists, it must require an explicit output path and never silently overwrite a live config.
- **Report all discoverable semantic errors** after syntax/schema shape is valid, up to the limit, in deterministic path order; syntax errors stop that file's structural pass and point to the earliest offending offset.
- **Help/version exemption:** if the CLI supports `--help`/`--version`, those should not require loading user/system config so users can identify the binary even with a broken config; all operational commands validate config first.
- **Diagnostics must not leak environment/config secrets** or dump raw environment; only the specific offending key/value category or bounded excerpt is shown.
- When a config is rejected, suggest the smallest concrete correction (type/enum/remove unknown key/fix include path) rather than printing an unhelpful parser trace.

### 10.5 Representative invalid inputs

| Invalid input | Expected diagnostic |
|---|---|
| `{"schema":"pscku.config.v1","schema":"pscku.config.v1"}` | `config.duplicate_key` at `/schema`; duplicates are never last-wins. |
| `{"schema":"pscku.config.v1","ui":{"color":"Auto"}}` | `config.enum` at `/ui/color`; values are exact lowercase strings. |
| `{"schema":"pscku.config.v1","network":{"offline":"yes"}}` | `config.type` at `/network/offline`; JSON string is not a boolean. |
| `{"schema":"pscku.config.v1","ui":{"color":null}}` | `config.type`/null rejection at `/ui/color`; `null` is not an "unset" sentinel. |
| `{"schema":"pscku.config.v1","sources":{"order":["official","official"]}}` | `config.enum`/schema error at `/sources/order`; must be a permutation of the three source classes. |
| `{"schema":"pscku.config.v1","profiles":{"work":{"include":["x.json"]}}}` | `config.unknown_key`/profile error at `/profiles/work/include`; includes are forbidden in profiles. |
| `{"schema":"pscku.config.v1","include":["cycle.json"]}` where `cycle.json` includes `config.json` | `config.include_cycle` with chain `config.json -> cycle.json -> config.json`. |
| `{"schema":"pscku.config.v1","ui":{"color":"always"}}` with a comment or trailing comma | `config.syntax`; comments/trailing commas are not part of RFC 8259 JSON. |
| Missing `schema` or `"schema":"pscku.config.v2"` | `config.schema_missing` / `config.schema_unsupported`; no best-effort parse. |
| `"include": ["https://example.invalid/config.json"]` | invalid include path (not fetched as a URL). |
| Explicit `--config /no/such/file.json` | `config.unreadable`; only missing default files are silently skipped. |
| Config file mode `0664` (group-writable) | `config.permission`; ownership/mode admission fails before parsing. |

## 11. Schema versioning, change rules, and migration

### 11.1 Versioning rules

- `pscku.config.v1` identifies the complete semantic contract for the envelope, key types, defaults, merge order, profile/include behavior, and validation. The value is an exact string, not a floating minor version.
- **Allowed within v1 (no schema string change):**
  - adding a new optional setting/table with a documented default that preserves existing behavior when absent;
  - clarifying error messages/documentation or adding diagnostics/tests;
  - adding a new enum member only if older v1 binaries reject unknown values (they do) and the feature does not alter existing values' meaning/defaults. Such a config is not usable by older binaries, which fail closed with an unknown-value error rather than misinterpreting it.
- **Requires a new schema identifier (`pscku.config.v2`):**
  - removing or renaming any key; changing a key's type, allowed values in an incompatible way, default, meaning, merge semantics, profile/include semantics, or precedence;
  - making a previously optional field required;
  - changing the file format, schema identifier format, or root type.
- **Unknown/future schema handling:** any value other than the recognized supported schema(s) is a hard `config.schema_unsupported` error. A v1 binary must never parse v2 files, guess missing fields, or downgrade them. Newer binaries reject schema strings they do not implement (including typos).
- **Older binaries and new v1 optional keys:** strict unknown-key rejection means an old v1 binary fails with a clear unknown-key diagnostic on a config using a newer optional key. This is intentional fail-closed behavior; it prevents silently ignoring a setting that may affect package sources, trust, or safety.

### 11.2 Migration and backward compatibility

No earlier shipped config schema exists at this research baseline; prototype/unreleased files must not be treated as a compatibility burden. Unknown legacy shapes receive a clear schema error rather than guessed conversion.

For future schema transitions:

1. **Support window:** a release supports its current schema N and, at most, the immediately previous schema N-1 for reading/migration. Older schemas are unsupported with an explicit error. Newer schemas are always unsupported by older binaries.
2. **Pure in-memory migration:** recognized old-schema documents are migrated table-to-table before validation/merge, without resolving includes, reading extra files, executing commands, or accessing the network. Migrations must be deterministic and covered by fixtures for every accepted old form.
3. **No silent semantic changes:** migration preserves explicitly set values and the old version's effective behavior for unset settings when a new version changes a default (materialize the old effective value only where required and document it). Intentional security fixes/default changes must be called out in release notes and never silently weakened to preserve an insecure legacy value.
4. **Ambiguity is an error:** if an old key and its replacement new key both appear in the same layer/profile, fail with an ambiguity error; do not pick one by order/precedence.
5. **Deprecation warnings:** loading an N-1 document emits a bounded warning naming deprecated keys and the expected schema migration path. Warnings go to stderr/diagnostics, not stdout, and never change exit status by themselves.
6. **Never auto-rewrite:** loading never modifies a file. An explicit future migration command may print migrated JSON to stdout or write only to a user-specified new output path via atomic temp+rename, preserving the original; it must not overwrite the live config in place. The exact CLI command name is out of scope and not claimed here.
7. **Backup/rollback:** because a v2 file is refused by a v1 binary, users must keep a copy/version-controlled history before migrating; pscku cannot make an older binary read a newer schema.

## 12. Secure defaults and threat notes

### 12.1 Defaults

| Setting | Default | Basis |
|---|---|---|
| `ui.color` | `"auto"` | No forced ANSI color; `NO_COLOR` suppresses auto color [9]. |
| `ui.verbosity` | `"normal"` | No noisy default; no behavior change. |
| `network.offline` | `false` | Online is the documented default mode, with explicit offline opt-in (`docs/research/cache-offline.md`). |
| `sources.order` | `["official","external","aur"]` | Official repositories first, external next, AUR fallback (`docs/research/external-sources.md`). |
| `aur.build.backend` | `"bwrap"` | Recommended rootless isolation default; selected backend must be available or fail closed (`docs/research/build-sandbox.md`). |
| `aur.build.network` | `false` | Untrusted builds get disconnected network by default (`docs/research/build-sandbox.md`). |
| `aur.build.install_after_build` | `false` | Installation is separate and explicit (`docs/research/aur-workflow.md`, `docs/research/pacman-backend.md`). |

### 12.2 Security invariants

- **No implicit local config:** working directory/project config is never auto-loaded, preventing a malicious repository from changing package source order, build backend, or settings merely by being entered.
- **Data, not code:** config is parsed as data; strings are never evaluated by a shell, expanded as `$VAR`, or treated as executable commands. Command helpers and backend executables remain fixed/probed by subsystem code, not user-config free-form paths.
- **No policy weakening through config:** pscku must not expose pacman signature/sandbox/dependency-override flags or makepkg integrity-bypass flags as config settings. Existing user/admin pacman configuration stays authoritative; pscku never rewrites it (`docs/research/pacman-backend.md`).
- **Least surprise for includes:** no globs, no remote loading, bounded depth/size, explicit include ordering, and cycle/duplicate errors avoid unbounded expansion and ambiguous order.
- **Fail closed:** invalid, unreadable, oversized, wrong-schema, or wrong-owner config stops the invocation; there is no partial application or fallback that could drop a security-relevant setting.
- **Secret handling:** v1 schema has no credential/secret fields; unknown keys are rejected. Diagnostics must not dump full configs, environment, or arbitrary values. Do not put tokens in config even if future fields permit URLs: existing external-source rules require rejecting URL userinfo/credentials (`docs/research/external-sources.md`).
- **File permission checks protect against other local users, not the same user.** A process running as the same UID can read/modify user config and environment; this model does not claim to resist same-user malware. Administrator policy belongs in root-owned system config. This matches the trust-boundary caveats in `docs/research/cache-offline.md`.
- **No elevation of config loading:** config is read by the unprivileged pscku process before any elevation boundary; elevated children receive fixed argv/environment constructed by subsystem code, not parsed config strings (see `docs/research/minimal-runtime.md`).

## 13. Worked resolution example

Assume:

- Built-in defaults as in Section 12.1.
- System `/etc/pscku/config.json`: `ui.color = "never"`, `network.offline = true`.
- User `~/.config/pscku/config.json`: includes `conf.d/output.json` (`ui.color = "always"`), sets `profile = "work"`, `network.offline = false`, and declares:

```json
{
  "schema": "pscku.config.v1",
  "profile": "work",
  "include": ["conf.d/output.json"],
  "profiles": {
    "work": {
      "ui": {"color": "always"},
      "aur": {"build": {"network": true}}
    }
  },
  "ui": {"color": "auto"},
  "network": {"offline": false},
  "aur": {"build": {"network": false}}
}
```

- Environment: `PSCKU_OFFLINE=1`.
- CLI: `--color never`.

Resolution:

| Stage | `ui.color` | `network.offline` | `aur.build.network` | `aur.build.backend` | `sources.order` |
|---|---|---|---|---|---|
| Built-in defaults | `auto` | `false` | `false` | `bwrap` | official, external, aur |
| System file | `never` | `true` | `false` | `bwrap` | official, external, aur |
| User includes (`conf.d/output.json`) | `always` | `true` | `false` | `bwrap` | official, external, aur |
| User file (overrides includes) | `auto` | `false` | `false` | `bwrap` | official, external, aur |
| Profile `work` overlay | `always` | `false` | `true` | `bwrap` | official, external, aur |
| Environment `PSCKU_OFFLINE=1` | `always` | `true` | `true` | `bwrap` | official, external, aur |
| CLI `--color never` | `never` | `true` | `true` | `bwrap` | official, external, aur |

Final effective values: `ui.color="never"`, `network.offline=true`, `aur.build.network=true`, `aur.build.backend="bwrap"`, `sources.order` default. Note that if `PSCKU_PROFILE` had been set to `offline-review` while `--profile` was absent, the profile overlay would use that declaration instead; if `--profile work` were present, CLI profile selection would win over `PSCKU_PROFILE` and the file's `profile` value.

## 14. Limitations and open implementation decisions

- At the 2026-12-20 research baseline no config parser, loader, schema registry, CLI flag table, or tests existed yet. v0.2.0 now implements the narrowed config loader and tests noted in the status header; this document remains the broader design contract and does not claim the full proposed validation behavior was executed.
- The JSON recommendation is contingent on the v1 stdlib-only constraint in `docs/research/minimal-runtime.md`. If the maintainers approve a vetted external TOML parser, TOML v1.1.0 is the preferred human-editing format, but a migration/versioning decision and one-format-only rule would still apply. Library maturity/limits for TOML v1.1.0 were not evaluated here.
- Proposed numeric limits (Section 10.3) are conservative starting budgets, not measured requirements; tests should calibrate them without weakening fail-closed behavior.
- Exact CLI flag names and numeric exit-code assignments are owned by the CLI contract; `--config`, `--no-config`, `--profile`, `--color`, and `--offline` are used here as representative names to make precedence unambiguous. Feature-owned tables/keys (for example external-source definitions) must be registered centrally before implementation and follow the v1 change rules in Section 11.
- Config loading and path containment should reuse the repository's existing safe-open/containment and file-admission guidance in `docs/research/external-sources.md` and `docs/research/cache-offline.md`; this document only sets config-specific policy.
- Error line/column precision depends on the strict JSON tokenizer implementation; key paths are mandatory even if a feature validation error has no single token offset.

## 15. Sources

All external sources accessed **2026-12-20**.

### External authoritative sources

1. TOML Language Team, **TOML v1.0.0 specification** (published 2021-01-11): <https://toml.io/en/v1.0.0>. (Syntax, comments, keys/tables, duplicate-key invalidity, mixed-type arrays, integer/float recommendations, UTF-8 requirement, inline table rules.)
2. TOML Language Team, **TOML v1.1.0 specification** (published 2025-12-18): <https://toml.io/en/v1.1.0>. (Current version; whole-file UTF-8 requirement, multiline inline tables/trailing commas, optional seconds, escape additions, integer/float implementation notes.)
3. YAML Language Development Team, **YAML Ain't Markup Language (YAML) version 1.2.2** (revision 2021-10-01): <https://yaml.org/spec/1.2.2/>. (Tags/type resolution, mappings and unique keys, anchors/aliases and cyclic/shared representation graphs, multiple documents, 1.1-to-1.2 history.)
4. T. Bray (ed.), **RFC 8259: The JavaScript Object Notation (JSON) Data Interchange Format**, IETF, December 2017: <https://www.rfc-editor.org/rfc/rfc8259>. (Grammar, duplicate object names and interoperability warning, UTF-8/BOM, numeric interoperability range, parser size/depth limits, security considerations.)
5. **JSON Schema 2020-12 core and validation meta-schema**: <https://json-schema.org/draft/2020-12/schema>. (Schema vocabulary/format reference; optional for documenting/editor-tooling the JSON schema; not proposed as a runtime dependency.)
6. Freedesktop.org, **XDG Base Directory Specification**, version 0.8 (2021-05-08): <https://specifications.freedesktop.org/basedir-spec/latest/>. (`$XDG_CONFIG_HOME`, default `$HOME/.config`, absolute-path rule and ignoring relative paths, precedence of user config over system config dirs, `0700` directory creation, read/search behavior.)
7. The Go Authors, **Go standard library documentation: `encoding/json`** (go1.27.5, published 2026-12-08): <https://pkg.go.dev/encoding/json>. (Go v1 defaults: duplicate names permitted, invalid UTF-8 replaced, case-insensitive struct matching, unknown fields ignored unless disabled; migration notes describing `encoding/json/v2` stricter behavior.)
8. The Go Authors, **Go Standard library package index** (go1.27.5): <https://pkg.go.dev/std>. (Confirms `encoding/json` is in the standard library and no TOML/YAML parser package is part of it.)
9. **NO_COLOR** convention: <https://no-color.org/> (page last updated 2026-12-10). (`NO_COLOR` non-empty behavior and FAQ guidance that user config/CLI can override it.)
10. Arch Linux manual pages, **`pacman.conf(5)`** (Pacman 7.1.0): <https://man.archlinux.org/man/pacman.conf.5.en>. (Prior-art configuration semantics: full-line `#` comments only, case-sensitive CamelCase directives, `Include` with `glob(7)`, repository order, top-to-bottom/left-to-right option processing, default paths, signature policy defaults.)
11. Arch Linux manual pages, **`makepkg.conf(5)`** (Pacman 7.1.0): <https://man.archlinux.org/man/makepkg.conf.5.en>. (Prior-art system/drop-in/user config layering and per-user priority.)
12. The Go Authors, **Go standard library documentation: `os`** (go1.27.5): <https://pkg.go.dev/os>. (File/permission and `os.Root`/rooted-open reference; note that APIs newer than the module's Go 1.23 baseline require an explicit toolchain decision as recorded in `docs/research/test-strategy.md`.)

### Repository documents read (2026-12-20)

- `docs/research/minimal-runtime.md` — stdlib-only v1 constraint, one-shot unprivileged process, XDG state/config/cache, failure handling.
- `docs/research/pacman-backend.md` — pacman/pacman-conf ownership, no second `pacman.conf` parser, safe flags, no signature/sandbox weakening.
- `docs/research/external-sources.md` — strict signed JSON manifest conventions, source precedence and shadowing warning, path/URL restrictions.
- `docs/research/cache-offline.md` — strict JSON state records, online default vs explicit offline mode, permissions and trust boundaries.
- `docs/research/build-sandbox.md` — bubblewrap default, network-disabled builds, backend preflight/fail-closed behavior.
- `docs/research/aur-workflow.md` — separate install step, build environment/argument policy.
- `docs/research/test-strategy.md` — Go 1.23 API baseline vs supported toolchain, environment isolation, config-directory test seams, fixture guidance.
