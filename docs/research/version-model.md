# Package version modeling and comparison for pscku

**Status:** Research complete (decision-ready), historically retained below. **v0.2.0 partial implementation:** `internal/version` implements Arch epoch/pkgver/pkgrel parsing, libalpm-style comparison, and constraint parsing/checking used by planning; the external manifest schema separately validates version text and carries no dependency metadata. The broader data model/API, fixture program, and all edge-case policies below remain guidance/proposals; see [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).
**Scope:** Arch package version syntax (`epoch`, `pkgver`, `pkgrel`), `libalpm`/`vercmp` ordering, dependency/provision/conflict constraint matching, and the consequences for dependency resolution and pscku's data model. The research body does not change package state.
**Date verified:** 2026-12-20

## 1. Summary and recommendations

- **Treat Arch versions as opaque, validated byte strings for identity and comparison.** Do not use SemVer, floating point, integer parsing, or locale collation. The canonical comparison rule is `libalpm`'s `alpm_pkg_vercmp` / `vercmp(8)` algorithm, not a generic version parser.
- **Model full package versions and constraint versions separately.** A package version is normally `[epoch:]pkgver-pkgrel`; a dependency bound may omit `epoch` and/or `pkgrel`, and omission of `pkgrel` has special semantics: `pkgrel` is compared only when **both** operands supply one. `1.0-2` compares equal to `1.0`, so `foo>1.0` does **not** match package version `1.0-2`.
- **Expose epoch, pkgver, and pkgrel as string-valued components, with presence flags.** Epoch and numeric segments can be arbitrarily long (upstream tests use 31-digit epochs), and leading zeroes are significant only textually. Never truncate to 64-bit integers.
- **Separate validation from comparison.** The library comparator accepts malformed strings and has surprising behavior on them; pscku should validate names/versions/constraints at its boundaries, reject empty or ambiguous operands, and never feed untrusted non-ASCII bytes to comparison logic.
- **Constraint matching is `literal package name+version OR provided version`.** Versioned provisions can satisfy versioned dependencies; unversioned provisions cannot. A provision's declared version is compared, not the providing package's own version. Conflict checks use the same provider-aware predicate; `replaces` uses literal package matching only.
- **Do not use version comparison as a sort/dedup key across mixed full/partial versions.** Equality is not transitive when one side lacks `pkgrel`: `1.0-1 == 1.0 == 1.0-2`, but `1.0-1 < 1.0-2`. Validate/normalize input or perform pairwise comparisons only.
- **Delegate final resolution policy where possible.** Pacman/libalpm chooses literal packages by repository order, then providers with prompts/defaults; it does not pick the "highest version" across repositories. Known upstream cases (for example simultaneous ranges on one virtual name) are intentionally not solved by version comparison alone.
- **Follow Arch's upgrade safety rules:** upgrades require `compare(sync, local) > 0`; equality is a no-op; downgrades require explicit opt-in. Epoch overrides `pkgver`/`pkgrel`, so removing an epoch can prevent an upgrade.

## 2. Version syntax and metadata semantics

### 2.1 Components

`PKGBUILD(5)` and the v7.1.0 makepkg linters define the fields as follows [3][17]:

| Component | Documented form | Validation details in makepkg 7.1.0 | Notes |
|---|---|---|---|
| `pkgver` | Upstream version; non-empty | Must not contain whitespace, `/`, `:`, or `-`; must be ASCII [17]. The man page lists the same forbidden characters [3]. | The accepted ASCII set is broader than letters/numbers/periods/underscores: characters such as `+`, `~`, `_`, and even operator-like ASCII can pass the linter. ArchWiki recommends matching upstream and replacing upstream hyphens with `_` [18]. |
| `pkgrel` | Positive integer, optionally `x.y` [3] | Linter accepts `integer[.integer]` and does not reject `0` or leading zeroes; must not be empty [17]. | `pkgrel` is distro-build-specific. It resets to `1` on a new upstream version [18]. `1.1` is larger than `1`; `1.01` compares equal to `1.1`. |
| `epoch` | Positive integer per `PKGBUILD(5)`, default `0` [3]; ArchWiki says non-negative integer, default `0` [18] | Linter pattern accepts an empty value or a digit-only string, including `0` and leading zeroes [17]. | `makepkg` prints `epoch:` only when `epoch > 0` in shell arithmetic [16]. Explicit `0:` and omitted epoch compare equally. Very large epochs are supported by the comparator. |

The full package version stored in package metadata is produced as follows [16]:

- If `epoch > 0`: `epoch:pkgver-pkgrel`
- Otherwise: `pkgver-pkgrel`

`PKGBUILD(5)` also describes scriptlet arguments as a "full version string": `pkgver-pkgrel`, or `epoch:pkgver-pkgrel` if epoch is non-zero [3]. The dependency version portion follows the same general syntax but frequently omits `pkgrel`, and may omit `epoch`.

A constraint full-version operand is therefore best modeled as:

```text
constraint_version := [decimal_epoch ":"] pkgver ["-" pkgrel]
```

where `decimal_epoch` and `pkgrel` are decimal digit strings (with `pkgrel` optionally containing one dot and a second digit string), and `pkgver` obeys the PKGBUILD character restrictions above. For strict pscku-created data, non-empty ASCII and canonical decimal values should be required. For reading existing repository metadata, compatibility with what `makepkg`/`libalpm` accept may be wider; see Section 7.

### 2.2 Metadata and parsing cautions

- `libalpm` reads package-version and dependency fields as raw strings and parses dependencies with `alpm_dep_from_string` [11][7]. It does not independently reject every malformed combination.
- A package archive filename (`name-version-rel-arch.pkg.tar.*`) is not a safe parsing source because package names may contain hyphens; metadata `%VERSION%` / the package version field is authoritative.
- Never derive canonical identity by running the comparator. Different raw strings can compare equal (`1.0` vs `1.0-1`, `2.0` vs `2_0`, `1.01` vs `1.1`), while equality itself is not transitive on mixed full/partial versions (Section 3.4).
- Treat versions as untrusted input when they come from repository metadata: bound lengths, require ASCII/no control characters, and do not pass arbitrary UTF-8 to code using C `ctype` functions (Section 3.4).

## 3. `alpm`-style version comparison

### 3.1 Entry points and return contract

- `vercmp(8)` prints the relationship between two version strings: `< 0` if the first is older, `0` if equal, `> 0` if newer [2]. In practice the CLI prints `-1`, `0`, or `1`.
- `alpm_pkg_vercmp(const char *a, const char *b)` in `libalpm` returns `1` if `a` is newer, `0` if equal, `-1` if `b` is newer; differing epochs override all later comparison, and missing epoch is treated as `0` [5][6].
- The algorithm in `lib/libalpm/version.c` is derived from RPM's `rpmvercmp`/EVR handling, adapted for Arch [6].

### 3.2 Parsing `[epoch:]version[-release]`

The v7.1.0 `parseEVR` routine in `version.c` [6]:

1. Scans leading ASCII digits.
2. Splits release at the **last** hyphen in the remaining/whole string (`strrchr(s, '-')`); if there is no hyphen, release is absent.
3. If the character after the leading digit run is `:`, the leading digits are the epoch and the rest is the version. An empty prefix before `:` is treated as epoch `"0"` by the library. If the leading digit run is not followed by `:`, epoch is assumed `"0"` and the whole input is the version portion.
4. `alpm_pkg_vercmp` compares epoch with `rpmvercmp`; if equal, compares version; if still equal, compares release **only if both release pointers are non-NULL** [5][6]. If either side has no release, the release comparison is skipped entirely.

Consequences:

- A colon that is not a leading epoch delimiter is just another non-alphanumeric separator in the version string (`1.0:2` compares equal to `1.0.2`).
- Only the last hyphen separates `pkgrel`; earlier hyphens remain in the version text and are treated as separators by `rpmvercmp`. Valid `pkgver` values forbid hyphens, but malformed metadata can exercise this path.
- Missing release is not "release 0"; comparison is simply not performed when either side omits it.

### 3.3 Segment comparison algorithm

`rpmvercmp` [6]:

1. If the strings are byte-for-byte equal, return `0`.
2. Repeatedly, while both strings have remaining content:
   - Skip non-alphanumeric characters (separators). Note the number of separator bytes skipped since the end of the previous segment.
   - If either string is now exhausted, stop the loop.
   - If the two separator run lengths differ, the side with the **shorter** run compares older (`-1`); the side with the longer run compares newer (`1`). For example, `2.0 < 2..0`.
   - Determine the segment type from the first string's current character: ASCII digit means numeric, otherwise alphabetic. Consume the corresponding digit/alpha run in each string.
   - If the second string has no segment of that type, a numeric segment beats an alphabetic segment (numeric is newer); otherwise alphabetical mismatch is ordered accordingly.
   - Numeric segments: strip leading `0` bytes; the segment with more remaining digits is greater; if lengths tie, compare digit bytes lexicographically. This supports arbitrarily long numbers without overflow and treats `01` as equal to `1`.
   - Alphabetic segments: compare with `strcmp` on the extracted segment (ASCII byte order; uppercase letters sort before lowercase; a shorter prefix sorts older, e.g. `p < pre < rc`).
   - If segments are equal, restore the saved boundary characters and continue.
3. If both strings are exhausted, return `0`. Otherwise the final rule in `version.c` is effectively:

```c
if ((!*one && !isalpha(*two)) || isalpha(*one))
    return -1;
return 1;
```

This produces several non-obvious outcomes:

- Remaining alphabetic text makes that version **older** than an ended string: `1.0rc < 1.0`, `1a < 1`.
- Remaining non-alphabetic text (a trailing separator such as `.`) makes that version **newer**: `1.0. > 1.0`, `.1 > 1`.
- A trailing separator followed by text is handled by the earlier separator-length comparisons/final rule; this is why `1.0 < 1.0.a < 1.0.1` [1][2].
- Numeric beats alphabetic when segment types differ: `1a < 1.1`.
- `~` has **no special Debian-style meaning**; it is an ordinary non-alphanumeric separator. Therefore `1.0~rc1 > 1.0`, unlike `1.0rc1 < 1.0`. This is a common packaging trap.
- `+` and `_` are also ordinary separators, so `1.0+1 == 1.0.1` and `2.0 == 2_0`.

The implementation uses C `isalnum`/`isdigit`/`isalpha` and `strcmp`. For valid Arch ASCII versions under the C locale these are ASCII predicates/byte comparisons. Non-ASCII bytes passed as signed `char` can invoke locale-dependent behavior or undefined `ctype` behavior; pscku should validate ASCII before comparison and pin `LC_ALL=C` for any `vercmp` subprocess.

### 3.4 Ordering properties and edge behavior

- **Epoch dominance:** `2:1.0-1 > 1:3.6-1`, regardless of the version parts [2]. Missing epoch equals `0:`; `01:` equals `1:`; arbitrarily long epochs compare as decimal digit strings.
- **`pkgver` dominance over `pkgrel`:** `1.0a-2 < 1.0-1` because the version portion differs before release is considered.
- **Release subrelease ordering:** `1.0-1 < 1.0-1.1 < 1.0-1.10`; `1.0-1.01 == 1.0-1.1`.
- **Equality is not transitive on partial versions:** `vercmp 1.0-1 1.0` = `0`, `vercmp 1.0 1.0-2` = `0`, but `vercmp 1.0-1 1.0-2` = `-1` (observed locally and implied by the release-skip rule [6]). A direct comparator is therefore not a strict weak ordering on arbitrary mixes of versions with and without `pkgrel`; do not use it as a map key or sort comparator without validating/normalizing inputs.
- **Malformed inputs are accepted by the comparator:** empty strings, leading/trailing separators, multiple operators/colons, malformed releases, and non-canonical epochs can produce arbitrary-looking ordering rather than errors. For example, observed `vercmp "" a` returns `1` while `vercmp "" 1` returns `-1`; `vercmp 1.0- 1.0` returns `0`; `vercmp 1.0- 1.0-0` returns `-1`. These are not contracts to preserve for pscku-authored data; reject invalid inputs at the API boundary.
- **No integer width assumption:** upstream `epoch005.py` tests epochs with 31 digits [14], and numeric segments use length/lexical comparison after stripping zeroes [6]. Use decimal strings/arbitrary precision.

## 4. Constraints, provisioning, conflicts, and matching

### 4.1 Dependency specification parsing

`PKGBUILD(5)` defines dependency and constraint entries as `name<>version` where `<>` is one of `>=`, `<=`, `=`, `>`, `<`; there is no whitespace inside the entry [3]. It applies to `depends`/`makedepends`/`checkdepends`, and the same format is used by `conflicts` and `replaces`; `provides` uses `name` or `name=version`, and `>`/`<` provisions are invalid [3]. `optdepends` entries carry descriptive reasons and are informational only, not used by dependency resolution [3].

`libalpm`'s `alpm_dep_from_string` [7] implements a looser parser:

1. If the string contains `": "` (colon followed by a space), the suffix after that delimiter is stored as the optional description; the delimiter search avoids treating an epoch colon as a description separator. The remainder (before `": "`) is parsed for name/operator/version.
2. It searches for the first `<` in the remainder; if followed by `=`, operator is `<=`; otherwise `<`, and version starts immediately after the operator.
3. Only if no `<` is found does it search for `>`; similarly `>=`/`>`.
4. Only if neither is found does it search for `=`; the `=` operator is `=`.
5. Otherwise operator is `ANY` and version is absent. The name is the prefix before the operator; the version is the substring after the operator to the end/description delimiter.

The parser does not validate name syntax, version syntax, whitespace, or a single operator. Observed read-only probes against local `libalpm 16.0.1` show the following behavior:

| Input string | Parsed name | Parsed op | Parsed version | Parsed description | Note |
|---|---|---|---|---|---|
| `foo` | `foo` | `ANY` | absent | absent | Unversioned dependency |
| `foo>=1.0` | `foo` | `GE` | `1.0` | absent | Normal constraint |
| `foo>=1:2.0-1` | `foo` | `GE` | `1:2.0-1` | absent | Epoch and release supported |
| `foo>=1:2.0-1: need API` | `foo` | `GE` | `1:2.0-1` | `need API` | Description delimiter `": "` |
| `foo=1:desc` | `foo` | `EQ` | `1:desc` | absent | Colon without space is part of version, not a description |
| `foo=>1` | `foo=` | `GT` | `1` | absent | `>` found before `=`; malformed input is misinterpreted |
| `foo>=1<2` | `foo>=1` | `LT` | `2` | absent | `<` search takes precedence even after `>=` |
| `foo>=1>2` | `foo` | `GE` | `1>2` | absent | `>` search first; version contains `>` |
| `foo>=` | `foo` | `GE` | empty string | absent | Empty version accepted by library; makepkg lint has a known gap for empty dependency versions [17] |
| `foo > 1` | `foo ` | `GT` | ` 1` | absent | Whitespace is not rejected by library |
| `=1` | empty string | `EQ` | `1` | absent | Empty name accepted by library |

Strict pscku input parsing should recognize longest operators (`>=`, `<=` before `>`/`<`), require a valid non-empty package name and valid version, reject whitespace/extra operators/empty operands, and treat only `": "` as the description delimiter. A compatibility layer for existing repository metadata may need to replicate the upstream parser or report malformed metadata explicitly; that policy is unresolved in Section 7.

### 4.2 Matching predicates

From `lib/libalpm/deps.c` and `alpm.h` [5][7]:

- `alpm_depend_t` has `name`, optional `version`, optional `desc`, and `mod` in `{ANY, EQ, GE, LE, GT, LT}` [5].
- For a literal package `pkg` and dependency `dep`, `_alpm_depcmp_literal` requires byte-identical name (with hash fast-path) and then:
  - `ANY`: true;
  - otherwise `cmp = alpm_pkg_vercmp(pkg.version, dep.version)` and:
    - `EQ`: `cmp == 0`
    - `GE`: `cmp >= 0`
    - `LE`: `cmp <= 0`
    - `GT`: `cmp > 0`
    - `LT`: `cmp < 0`
- For provisions, `_alpm_depcmp_provides(dep, provisions)`:
  - If dependency is `ANY`, only the provision name must match; any version on the provision is irrelevant.
  - If dependency is versioned (`mod != ANY`), the provision must have the same name and a version, and the provision's `mod` must be `EQ` (i.e. `name=version`). It then applies the same `dep_vercmp(provision.version, dep.mod, dep.version)` comparison.
  - An unversioned provision therefore **cannot** satisfy a versioned dependency.
- `_alpm_depcmp(pkg, dep)` returns `literal OR provides` [7]. A package's own version is irrelevant when satisfying via a provision; a versioned provision can declare any version. Self-provision entries are OR-ed with the literal check, so a package with a failing literal version but a satisfying self-provide matches `_alpm_depcmp` (a pathological metadata case; resolver lookup treats same-name providers differently, see below).
- Provision strings are parsed with the same `alpm_dep_from_string` [11], but only `name` (`ANY`) and `name=version` (`EQ`) are valid Arch provisions [3]. A malformed `>=`/`<=`/`>`/`<` provision parses to a non-`EQ` mod and will not satisfy versioned dependencies; do not silently treat it as valid.

Relation-specific use:

| Field | Matching predicate in pacman 7.1.0 | Important consequence |
|---|---|---|
| `depends` / `makedepends` / `checkdepends` | `_alpm_depcmp` through `alpm_checkdeps` and resolver lookups [7] | Literal or versioned provision can satisfy; unversioned provision only satisfies unversioned dependency. |
| `conflicts` | `_alpm_depcmp` for other packages; same package name skipped in `check_conflict` [9] | A conflict can match via another package's `provides`, not only its `pkgname`; a self-conflict entry on the same package name is skipped in target/db conflict comparison. |
| `provides` | Parsed as `ANY` or `EQ`; versioned matching checks provision version [7][3] | Provision version is independent of providing package's package version. Versioned provision with `pkgrel` omission follows release-skip rules. |
| `replaces` | `_alpm_depcmp_literal` in sysupgrade path [10] | Only literal package name+version matches; normal sync does not use `replaces` [3][1]. |
| `optdepends` | Informational metadata [3] | Description suffix does not participate in resolution. |

### 4.3 Constraint matching examples

Expected outcomes below follow the `_alpm_depcmp` rules from v7.1.0. Parsing and `alpm_pkg_vercmp` calls were checked locally against `libalpm 16.0.1` using read-only probes; no package transactions were run.

| Package metadata | Dependency constraint | Expected | Why |
|---|---|---|---|
| `foo` version `1.5-2` | `foo>=1.5` | match | `1.5-2` vs `1.5`: missing release ignores release; equal, so `>=` true |
| `foo` version `1.5-2` | `foo>1.5` | **no match** | Same release-skip rule makes comparison equal, so `>` is false |
| `foo` version `1.5-2` | `foo>1.5-1` | match | Both release parts present; `1.5-2 > 1.5-1` |
| `foo` version `1.5-2` | `foo=1.5` | match | Release ignored when absent from one side |
| `foo` version `1.5-2` | `foo=1.5-1` | no match | Both releases present and unequal |
| `foo` version `1.5-2` | `foo>=1.5: need API` | match | `": need API"` is description, ignored for matching |
| `bar` version `1:1.0-1` | `bar>=1.0` | match | Epoch 1 vs default 0 makes `bar` newer |
| `bar` version `1:1.0-1` | `bar=1:1.0` | match | Epoch equal, version equal, release absent on constraint so ignored |
| `bar` version `1:1.0-1` | `bar=1.0` | **no match** | Constraint epoch defaults to 0, so 1 != 0 |
| `baz` version `1.0-1` | `baz=0:1.0-1` | match | Explicit epoch 0 equals missing epoch |
| `baz` version `1:1.0-1` | `baz=01:1.0-1` | match | Leading zeroes ignored on numeric epoch comparison |
| `qux` version `1.01-1` | `qux=1.1` | match | Numeric segment leading zeroes ignored; release ignored |
| `x` version `2_0-1` | `x=2.0` | match | `_` and `.` are both one-byte separators |
| `y` version `1.0-1.1` | `y>1.0-1` | match | Both releases present; `1.1 > 1` via extra numeric segment |
| `y` version `1.0-1.1` | `y=1.0-1.0` | no match | Both releases compared; `1.1 != 1.0` |
| `z` version `1.0a-1` | `z<1.0-1` | match | `pkgver` portion `1.0a < 1.0`; release not reached |
| `t` version `1.0~rc1-1` | `t>1.0-1` | match | `~` is a separator, not a pre-release marker; `1.0~rc1 > 1.0` |
| `u` version `1.0A-1` | `u<1.0a-1` | match | ASCII `strcmp`: `A` (0x41) sorts before `a` (0x61) |
| `p` version `9-1`, provides `virt` (unversioned) | `virt` | match | `ANY` dependency matches provision name only |
| `p` version `9-1`, provides `virt` (unversioned) | `virt>=0` | **no match** | Unversioned provision cannot satisfy a versioned dependency |
| `q` version `1-1`, provides `virt=2.0` | `virt>=2.0` | match | Versioned provision satisfies versioned dependency |
| `q` version `1-1`, provides `virt=2.0` | `virt=2.0-1` | match | Provision has no release, dependency does; release comparison skipped, equal |
| `q` version `1-1`, provides `virt=2.0` | `virt>2.0` | **no match** | `2.0` vs `2.0` is equal, so `>` is false |
| `q` version `1-1`, provides `virt=2.0` | `virt>=3` | no match | `2.0 < 3` |
| `r` version `0.1-1`, provides `lib=5.0` | `lib=5.0` | match | Provision version is compared, not package version `0.1-1` |
| `s` version `1.0-1`, provides `s=2.0` | `s>=2.0` | match via `provides` | `_alpm_depcmp` ORs literal failure with matching self-provision |

### 4.4 Test vectors for comparison

All comparison outputs below were verified with local `vercmp` (pacman 7.1.0.r9.g54d9411-4) under `LC_ALL=C` and match the v7.1.0 `version.c` algorithm. `-1` means version 1 is older; `1` means newer; `0` means equal.

| # | version 1 | version 2 | Expected | Edge demonstrated |
|---|---|---|---|---|
| 1 | `1.0a` | `1.0b` | `-1` | Alpha segments compare lexicographically |
| 2 | `1.0rc` | `1.0` | `-1` | Remaining alpha text makes version older |
| 3 | `1.0` | `1.0.a` | `-1` | Extra `.a` after ended version makes it newer |
| 4 | `1.0.a` | `1.0.1` | `-1` | Alpha segment vs numeric segment; numeric is newer |
| 5 | `1` | `1.0` | `-1` | Extra numeric segment makes `1.0` newer |
| 6 | `2.0` | `2_0` | `0` | Separator characters interchangeable when run lengths match |
| 7 | `1.0+1` | `1.0.1` | `0` | `+` is an ordinary separator |
| 8 | `2.0` | `2..0` | `-1` | Longer separator run (2 vs 1) sorts newer |
| 9 | `2___a` | `2_a` | `1` | Longer separator run sorts newer |
| 10 | `1.01` | `1.1` | `0` | Leading zeroes stripped in numeric segment |
| 11 | `1.0a` | `1.0A` | `1` | Uppercase sorts before lowercase; lowercase is newer here |
| 12 | `1.0~rc1` | `1.0` | `1` | `~` is not `~`-prerelease; trailing separator+text sorts newer |
| 13 | `1.0rc1` | `1.0` | `-1` | Alphabetic suffix sorts older (contrast with `~`) |
| 14 | `1a` | `1.0` | `-1` | Segment/separator behavior makes alpha suffix older |
| 15 | `1` | `1a` | `1` | Remaining alpha makes `1a` older than `1` |
| 16 | `1.0-1` | `1.0` | `0` | Release ignored when absent from one side |
| 17 | `1.5-1` | `1.5-2` | `-1` | Release compared when both present |
| 18 | `1.5` | `1.5-2` | `0` | Release ignored when absent from one side |
| 19 | `1.0-1` | `1.0-1.1` | `-1` | `pkgrel` subrelease adds a numeric segment |
| 20 | `1.0-1.1` | `1.0-1.10` | `-1` | Subrelease numeric segments compare numerically (`1 < 10`) |
| 21 | `1.0-1.01` | `1.0-1.1` | `0` | Leading zeroes ignored in release segment |
| 22 | `1.0a-2` | `1.0-1` | `-1` | `pkgver` precedence over `pkgrel` |
| 23 | `1:1.0` | `0:1.1` | `1` | Epoch overrides version entirely |
| 24 | `2:1.0-1` | `1:3.6-1` | `1` | Manpage epoch example [2] |
| 25 | `0:1.0` | `1.0` | `0` | Missing epoch equals `0:` |
| 26 | `01:1.0` | `1:1.0` | `0` | Leading zeroes ignored in epoch |
| 27 | `:1.0` | `0:1.0` | `0` | Empty epoch prefix is treated as `0` by libalpm; reject in strict mode |
| 28 | `123456789012345678901234567890:1` | `123456789012345678901234567891:1` | `-1` | Arbitrarily long epoch; no 64-bit truncation |
| 29 | `1.0:2` | `1.0.2` | `0` | Colon away from epoch position is just a separator |
| 30 | `1.0.` | `1.0` | `1` | Trailing non-alpha separator makes version newer |
| 31 | `.1` | `1` | `1` | Leading separator participates in separator-length comparison |
| 32 | `1.0-` | `1.0` | `0` | Empty release is ignored when other side lacks release |
| 33 | `1.0-` | `1.0-0` | `-1` | Both have release; empty release sorts below `0` |
| 34 | `1.0-rc1` | `1.0-1` | `-1` | Malformed alpha release vs numeric release: alpha sorts older |
| 35 | `` (empty) | `1` | `-1` | Malformed empty input accepted by library; reject at pscku boundary |
| 36 | `` (empty) | `a` | `1` | Malformed empty input has surprising asymmetry; never rely on it |

Additional upstream vectors are in `test/util/vercmptest.sh` (92 assertions, including mirrored comparisons) [13]; use those as the baseline compatibility corpus.

## 5. Dependency resolution implications

### 5.1 Upgrade and downgrade decisions

- `alpm_sync_get_new_version` and sysupgrade compare sync package version to local using `_alpm_pkg_compare_versions`, which is `alpm_pkg_vercmp(sync->version, local->version)` [8][10]. Positive means upgrade; zero means no action; negative means local is newer and is reported/warned unless downgrades are enabled (`-Suu`) [1][10].
- Epoch dominates: a sync package with a higher epoch upgrades even if its `pkgver` looks lower (`epoch001.py`, `epoch003.py`) [14]. If a maintainer removes an epoch, a sync package with epoch 0 will not upgrade a local epoch-1 package; upstream `epoch012.py` documents the resulting "no upgrade" behavior [14].
- `-Qu` reports version differences only and does not evaluate `Replaces`; sysupgrade checks replacers before literal version comparison [1][10].
- `--needed` treats an existing package with equal version as already installed; equality uses the same comparator and therefore inherits `pkgrel` omission behavior when comparing against partial-version inputs.

### 5.2 Resolution order and version constraints

From `resolvedep` / `alpm_checkdeps` in `deps.c` [7] and `alpm_find_dbs_satisfier` in `alpm.h` [5]:

1. **Literal package names first, repository order.** For each sync database that permits the relevant operation (`Install`/`Upgrade` usage), `resolvedep` looks up a literal package with the dependency's exact name and tests its version with `_alpm_depcmp_literal`. The first qualifying literal wins; a later repository with a higher version does not override an earlier repo's literal. `IgnorePkg` handling can skip or prompt.
2. **Providers second.** If no literal qualifies, it scans package caches for packages whose `provides` satisfy the dependency, excluding packages with the same name as the dependency name in the provider scan (literal-name packages were already considered). Multiple providers produce a provider-selection question; the library/pacman default is the first provider when no callback chooses. An already-installed provider can be returned early instead of prompting.
3. **Installed/unchanged packages and transaction checks.** `alpm_checkdeps` checks dependencies of upgrade/target packages against the upgrade list, untouched local packages, and `--assume-installed` entries. It also has a reverse-dependency mode to detect whether removing/upgrading a package would break another package's dependency, reporting the causing package. The dependency graph used for ordering and conflict checks uses the same `_alpm_depcmp` predicate [7][10].
4. **No "highest version across repos" solver.** Version ordering chooses between local/sync versions for upgrade decisions and tests constraints, but repository/source order and explicit provider selection decide which candidate package is chosen. pscku's own preview/planner should preserve this policy rather than silently selecting the maximum version across sources (consistent with the existing `pacman-backend.md` and `external-sources.md` source-order guidance).

Special cases and limitations:

- **`--nodeps` / `--assume-installed`:** pacman documents `-d`/`--nodeps` as skipping dependency version checks while still checking package names; double `-d` skips all dependency checks. `--assume-installed package=version` adds a virtual provision to satisfy dependencies [1]. In libalpm, `--assume-installed` entries are parsed as dependency specs and the API accepts `EQ` (and `ANY`); versioned assume entries act as equality provisions, not as real installed packages [12]. pscku should not automatically expose or use these to silence version mismatches.
- **Multiple constraints on one virtual name:** ArchWiki notes multiple restrictions can be expressed by repeating a dependency, e.g. `foobar>=1.8.0` and `foobar<2.0.0` [18]. However upstream `test/pacman/tests/deprange001.py` is marked `expectfailure = True`: it asserts that `dependency>=3` and `dependency<=4` should require a single satisfying provider, while separate local providers of `dependency=2` and `dependency=5` can satisfy the two constraints independently in pacman 7.1.0 [15]. Do not build pscku's own dependency checker on the assumption that pacman enforces co-satisfaction of ranges on one virtual name.
- **Same-name self-provides differ between predicates and resolver:** `_alpm_depcmp` ORs literal and provisions (so a package with matching provides can satisfy `alpm_find_satisfier` / `alpm_checkdeps`), while `resolvedep`'s provider scan excludes packages whose package name equals the dependency name [7]. If pscku implements its own resolver-like lookup, mirror this distinction or reject self-provides as malformed metadata.
- **Conflicts and replaces:** conflicts use provider-aware `_alpm_depcmp` against other packages (with same-name self-conflict skipped) [9], so a conflict can match a virtual provision. `replaces` in sysupgrade uses literal `_alpm_depcmp_literal` only [10], and `replaces` is not applied by ordinary sync/install operations [3].
- **Dependency graph cycles/order:** `_alpm_sortbydeps` detects cycles and logs warnings; version comparisons influence which packages are considered to depend on each other. Do not infer dependency satisfying relationships from package names or versions alone; use the same provider/literal predicate [7].

## 6. Recommended implementation-neutral data/API model

The following is a language-neutral contract suggestion; it intentionally does not prescribe Go types or package layout.

### 6.1 Core value types

| Concept | Minimum fields | Invariants / behavior |
|---|---|---|
| `PackageName` | raw ASCII string | PKGBUILD character set: alphanumerics plus `@ . _ + -`, not starting with `-` or `.` [3]. Compare exact bytes (case-sensitive in libalpm name matching); no trimming or case folding. |
| `VersionString` | raw ASCII string; optional derived `ParsedVersion` for UI/diagnostics | Preserve raw bytes exactly for display, persistence, and source identity. Validate non-empty, ASCII printable (no whitespace/control), and Arch component syntax at ingress. Do not normalize away zeroes/separators in stored metadata. |
| `ParsedVersion` | optional `epoch` decimal string, `pkgver` string, optional `pkgrel` string, presence flags | Only a derived view; raw string remains authoritative. Must preserve whether `epoch` and `pkgrel` were explicitly present. Decimal components are arbitrary-precision strings, not machine integers or floats. |
| `ConstraintOp` | enum `ANY`, `EQ`, `GE`, `LE`, `GT`, `LT` | `ANY` iff no bound version is present. Never guess an operator from whitespace/ordering. |
| `VersionConstraint` | `op` and optional `bound: VersionString` | Bound may be a partial version (no release or epoch). `ANY` has no bound. For strict parsing, bound is non-empty and unambiguous. |
| `DependencySpec` | `name: PackageName`, `op: ConstraintOp`, optional `version: VersionString`, optional `description` | `description` is UI/informational only and never affects matching. Invariant: `op == ANY` iff `version` is absent. Parse operators longest-match; reject extra operators/missing operands. |
| `Provision` | `name: PackageName`, optional `version: VersionString` | Valid Arch provision is either unversioned (`ANY`) or exactly versioned (`EQ`). Do not store `>`/`<`/`>=`/`<=` as valid provisions. |
| `PackageMetadata` | name, raw version, provides list, dependency/conflict/replaces lists | Version is the package's full metadata string; each relation is a `DependencySpec` (or `Provision` for provides). Keep relation field kind explicit so callers cannot apply conflict/provides/replaces semantics interchangeably. |
| `MatchResult` | matched boolean; via `LITERAL` or `PROVIDES`; optional matched provision; maybe diagnostic | Providers never auto-select a package; return match facts to the policy/resolver layer. |

### 6.2 Interfaces and behavior

Conceptually expose:

```text
ValidatePackageName(raw) -> error
ValidateVersion(raw, kind) -> error             // kind = FULL_PACKAGE or CONSTRAINT_BOUND
ParseDependencySpec(raw, mode) -> DependencySpec or error
ParseProvision(raw, mode) -> Provision or error
CompareVersions(a, b) -> {Less, Equal, Greater} or error  // alpm/vercmp-compatible
SatisfiesLiteral(pkg, dep) -> bool
SatisfiesProvision(provision, dep) -> bool
SatisfiesPackage(pkg, dep) -> MatchResult        // literal OR provisions
```

Rules for implementations:

- **Comparator parity:** `CompareVersions` must match `alpm_pkg_vercmp`/`vercmp` on valid Arch versions. Either delegate to the host's `vercmp`/libalpm under `LC_ALL=C` or implement the algorithm in Section 3 byte-for-byte and differential-test it against upstream `vercmptest.sh` plus the vectors above. Do not import a SemVer comparator.
- **Validation modes:** strict mode for pscku-generated/CLI input rejects empty names/versions, whitespace, control/non-ASCII bytes, empty epoch prefix, missing operator operands, and extra/ambiguous operators. A compatibility mode for reading third-party metadata may accept the same raw strings libalpm accepts, but must return structured diagnostics rather than silently presenting a malformed constraint as valid. Extra ASCII characters in `pkgver` that collide with `<`, `>`, or `=` should be rejected or flagged as unconstrainable in constraints.
- **No identity by comparison:** use exact `(source/repository, name, raw version)` or similar raw identity for maps/dedup/state. Do not hash/equate by `CompareVersions == Equal`; remember non-transitivity with partial releases. If sorting is required, validate that all entries are full versions with release or define a separate total-order display key that does not affect matching.
- **Release presence is semantic:** a constraint bound without `pkgrel` means "compare epoch+pkgver only"; do not synthesize `-0`. When comparing full package versions for upgrades, both normally have releases; still keep the underlying comparator rule.
- **No integer conversion:** epoch and numeric segment comparisons operate on decimal strings (strip leading zeroes, compare length then lexicographically). Preserve original strings for output.
- **ASCII/C locale:** reject or isolate non-ASCII before comparison; if invoking CLI tools, pass `LC_ALL=C` and never use shell interpolation.
- **No resolver policy inside the value model:** `SatisfiesPackage` reports matching facts; repository order, installed state, provider prompts, ignore rules, conflict resolution, and whether to downgrade belong to the planner/pacman boundary. This keeps the version contract reusable across official-repo, external-source, and AUR metadata without silently changing precedence.

### 6.3 Suggested diagnostic/state boundaries

- Store raw version/constraint strings in persisted state and cache; derived parsed components can be recomputed and must not overwrite raw values.
- Return typed validation errors (for example, malformed name, malformed constraint, invalid provision, invalid/empty version, ambiguous operator) instead of collapsing them into a generic compare error; allow callers to distinguish user input errors from malformed repository metadata.
- If both a compatibility parser and strict parser are offered, make the selected mode explicit in call sites and tests; never silently downgrade malformed metadata to `ANY` or a guessed operator.

## 7. Edge cases and unresolved decisions

1. **Validation laxness vs documentation:** `PKGBUILD(5)` says positive integer epoch default 0, ArchWiki says non-negative integer default 0, while the 7.1.0 makepkg linter accepts empty/digit-only epoch strings and digit-only `pkgrel` including `0`/leading zeroes [3][17][18]. `get_full_version` uses shell arithmetic `(( epoch > 0 ))`, so leading-zero epoch values can behave unexpectedly in shell arithmetic even if they pass the linter [16]. Decide whether pscku strictly enforces canonical non-negative decimal values for inputs it creates and accepts existing values permissively for compatibility.
2. **Malformed dependency strings from third-party repositories:** libalpm accepts empty versions (makepkg lint has an explicit skip/known issue for empty versions in its source comment), whitespace, empty names, multiple operators, and versions containing operator characters [7][17]. Decide whether pscku's repository parser should replicate libalpm's exact parse (to predict pacman behavior), reject the package with a diagnostic, or flag it as unconstrainable. Any choice should be tested against fixtures.
3. **Permissive `pkgver` character set and operator ambiguity:** the documented/linted `pkgver` restrictions forbid `: / - whitespace` but not `<`, `>`, or `=`. A version containing one of those can pass basic validation yet cannot be represented unambiguously in a dependency string because `alpm_dep_from_string` searches for operators before version validation. pscku should reject such characters in constraint operands and define behavior for package metadata containing them.
4. **Empty epoch/colon edge cases:** `:1.0` is treated as epoch 0 by libalpm, and `foo=1:desc` has no description delimiter (colon is part of the version, potentially making epoch `1` and pkgver `desc`). Strict mode should reject empty epoch prefixes and require `": "` for descriptions; compatibility mode should document these parses.
5. **Unversioned vs versioned virtual dependencies:** users frequently expect a package providing `foo` without a version to satisfy `foo>=0`. Libalpm does not: versioned dependencies require a versioned provision (`foo=version`) [3][7]. Display this clearly in diagnostics; an unversioned provider is not a wildcard version.
6. **Provision `pkgrel` omission:** `virt=2.0` satisfies `virt=2.0-1` because release comparison is skipped when one side omits release, and `virt>2.0` is false for the same reason. If pscku displays release-specific guarantees, warn that constraints/provisions lacking pkgrel ignore the package release.
7. **Multiple ranges on the same virtual name:** upstream `deprange001.py` is marked expected failure for the requirement that one package satisfy both `>=3` and `<=4` [15]. Decide whether pscku's planning/validation layer inherits pacman's per-constraint checks (recommended for behavior parity) or adds a stricter warning/error that may differ from pacman; test both cases.
8. **Same-name provider handling:** `_alpm_depcmp` can match a package's own `provides` even when its literal name version fails, while `resolvedep` skips same-name packages in its provider scan [7]. Decide whether to reject self-provisions or replicate the different matching/lookup paths.
9. **Non-ASCII and locale:** C `ctype`/`strcmp` behavior on non-ASCII bytes is not part of Arch's documented version domain; valid PKGBUILD versions are required to be ASCII [17]. Keep ASCII validation mandatory and run any `vercmp` subprocess with `LC_ALL=C`. Decide how to report/ignore repository metadata with non-ASCII versions (reject is safest).
10. **Equality non-transitivity and sorting:** if a UI or resolver sorts versions that mix partial constraints (no release) and full package versions, the comparator is not a valid ordering. Define a display-only ordering or validate/normalize before sorting; never use comparator equality for deduplication/identity.
11. **Comparison of malformed/empty inputs:** libalpm's comparator accepts empty strings and odd separator syntax with surprising asymmetric results (for example `"" > "a"`). Reject empty versions at API boundaries; keep compatibility behavior only in an explicitly named low-level comparator if needed for diagnosing upstream data.
12. **Size/resource limits:** upstream functions `strdup` and scan unbounded input. pscku should enforce reasonable maximum lengths for names, versions, constraints, and descriptions before parsing or invoking `vercmp`; reuse existing package metadata limits where defined.

## 8. Verification notes and testing guidance for a future implementation

No product code or tests were created by this 2026-12-20 research. v0.2.0 implements and tests the narrowed version/constraint helpers noted in the status header; for the broader model and future pscku code:

- Start the comparator test suite by porting `test/util/vercmptest.sh` (92 mirrored assertions) [13] and add the vectors in Section 4.4, including malformed-input rejection separately from comparator compatibility tests.
- Make constraint-matching tests table-driven using the rows in Section 4.3; include literal, versioned provision, unversioned provision, conflict-by-provides, literal-only replaces, epoch/release omission, and malformed-input cases.
- If implementing a native comparator, differentially test it against local `vercmp` or `libalpm` on a corpus of valid full versions and constraint bounds; use `LC_ALL=C` and ASCII-only fixtures. Tests must not execute real package transactions or require root/network.
- Keep raw strings in fixtures; assert both comparison outcomes and parsed fields (name, operator, bound, description) so parser drift is visible.
- Treat changes to operator parsing, pkgrel presence handling, epoch parsing, or `vercmp` terminal rules as compatibility-sensitive; update the explicit version-model contract and fixtures together.

## 9. Sources

All web sources were accessed on **2026-12-20**. Local checks used the installed Arch host baseline `pacman 7.1.0.r9.g54d9411-4` with `libalpm 16.0.1`; read-only `vercmp`/`pacman` probes and Python `ctypes` calls to locally installed `libalpm.so.16` were used. No package installs, transactions, or host configuration changes were performed.

1. Arch Linux man page, `pacman(8)`, https://man.archlinux.org/man/pacman.8.en (installed man page from pacman 7.1.0 also checked locally; version-comparison and `--deptest`/transaction-option sections).
2. Arch Linux man page, `vercmp(8)`, https://man.archlinux.org/man/vercmp.8.en (installed local `vercmp` man page and `vercmp --help` also checked).
3. Arch Linux man page, `PKGBUILD(5)`, https://man.archlinux.org/man/PKGBUILD.5.en (installed man page checked locally; `pkgver`, `pkgrel`, `epoch`, `depends`, `provides`, `conflicts`, `replaces`, scriptlet full-version sections).
4. Arch Linux man page, `libalpm_depends(3)`, https://man.archlinux.org/man/libalpm_depends.3.en.
5. Pacman v7.1.0 source, `lib/libalpm/alpm.h`, https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/alpm.h (and local `/usr/include/alpm.h`), especially `alpm_depmod_t`, `alpm_depend_t`, `alpm_pkg_vercmp`.
6. Pacman v7.1.0 source, `lib/libalpm/version.c`, https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/version.c (`parseEVR`, `rpmvercmp`, `alpm_pkg_vercmp`).
7. Pacman v7.1.0 source, `lib/libalpm/deps.c`, https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/deps.c (`alpm_dep_from_string`, `dep_vercmp`, `_alpm_depcmp_literal`, `_alpm_depcmp_provides`, `_alpm_depcmp`, `resolvedep`, `alpm_checkdeps`, `_alpm_resolvedeps`).
8. Pacman v7.1.0 source, `lib/libalpm/package.c`, https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/package.c (`_alpm_pkg_compare_versions`).
9. Pacman v7.1.0 source, `lib/libalpm/conflict.c`, https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/conflict.c (`check_conflict`, self-name skip, `_alpm_depcmp` use).
10. Pacman v7.1.0 source, `lib/libalpm/sync.c`, https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/sync.c (`alpm_sync_get_new_version`, `check_literal`, `check_replacers`, sysupgrade behavior).
11. Pacman v7.1.0 source, `lib/libalpm/be_sync.c`, https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/be_sync.c (dependency/provides/conflicts/replaces fields parsed with `alpm_dep_from_string`; `%VERSION%` handling).
12. Pacman v7.1.0 source, `lib/libalpm/handle.c`, https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/handle.c (`alpm_option_add_assumeinstalled` accepts `EQ`/`ANY`), and `src/pacman/conf.c` for CLI parsing of `--assume-installed`.
13. Pacman v7.1.0 test, `test/util/vercmptest.sh`, https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/test/util/vercmptest.sh.
14. Pacman v7.1.0 tests, `test/pacman/tests/epoch001.py`, `epoch003.py`, `epoch005.py`, `epoch010.py`, `epoch012.py`, https://gitlab.archlinux.org/pacman/pacman/-/tree/v7.1.0/test/pacman/tests (epoch upgrade/downgrade and large-epoch behavior).
15. Pacman v7.1.0 test, `test/pacman/tests/deprange001.py`, https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/test/pacman/tests/deprange001.py (marked `expectfailure = True` for multiple constraints on one virtual name).
16. Pacman v7.1.0 makepkg source, `scripts/libmakepkg/util/pkgbuild.sh.in`, https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/scripts/libmakepkg/util/pkgbuild.sh.in (`get_full_version`).
17. Pacman v7.1.0 makepkg lint sources: `scripts/libmakepkg/lint_pkgbuild/epoch.sh.in`, `pkgrel.sh.in`, `pkgver.sh.in`, `fullpkgver.sh.in`, `depends.sh.in`, https://gitlab.archlinux.org/pacman/pacman/-/tree/v7.1.0/scripts/libmakepkg/lint_pkgbuild (validation regexes and empty-dependency-version comment).
18. ArchWiki, "PKGBUILD", https://wiki.archlinux.org/title/PKGBUILD (accessed 2026-12-20) and "Arch package guidelines", https://wiki.archlinux.org/title/Arch_package_guidelines (accessed 2026-12-20; community-maintained secondary references).
