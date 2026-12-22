# pscku licensing and supply-chain compliance research

**Status:** Informational research and recommended process, not legal advice, dated 2026-12-20 and historically retained below. **Current repository status (post-v0.5.0 main):** the repository now has a root [`LICENSE`](../../LICENSE) under the GNU General Public License, version 2 only (`GPL-2.0-only`). **Historical v0.2.0 repository posture:** Go source, tests, scripts, and docs now exist under stdlib-only module `pscku` (no third-party `require` directives or `go.sum`); at this update the repository still has no root `LICENSE`, `COPYING`, `NOTICE`, `CONTRIBUTING`, or `REUSE.toml` file (maintainers must choose a license; default copyright applies). Historical v0.2.0 unlicensed posture statements below remain historical/informational and not legal advice. The analysis below remains informational process guidance, not legal advice or a compliance audit; see [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).
**Date verified:** 2026-12-20  
**Scope:** pscku's own repository, Go toolchain and third-party Go modules, consumed Arch Linux package/repository data, AUR package sources, distribution artifacts, and contribution policy.

> **Caveat:** This document is informational only and is **not legal advice**. License compatibility, copyright ownership, derivative-work boundaries, and source-offer obligations are fact-specific and jurisdiction-specific. Consult qualified legal counsel before relicensing, distributing binaries, bundling GPL/LGPL/AGPL components, or relying on a compatibility conclusion.

## 1. Executive summary and current posture

At the time of this 2026-12-20 research, the repository was an early-stage Go module with no implemented product code; v0.2.0 now contains Go source, tests, scripts, and docs as noted in the status header:

- `go.mod` contains only `module pscku` and `go 1.23`; there are **no third-party `require` directives** and no `go.sum`. The Go standard library and toolchain are the only Go components in scope today.
- There is **no root `LICENSE`**, `COPYING`, `NOTICE`, `README`, `CONTRIBUTING`, or `REUSE.toml` file in the repository. Under the default copyright rule described by GitHub, the absence of a license means no one is granted permission to reproduce, distribute, or create derivative works; that is not an open-source license posture [23].
- The local Arch host reports `pacman` 7.1.0.r9.g54d9411-4 with `Licenses: GPL-2.0-or-later`; the `PKGBUILD(5)` manual footer independently lists the package as GPL-2.0-or-later [18][25]. The backend research recommends invoking the `pacman` CLI as a separate process rather than linking `libalpm`; v0.2.0 implements the fixed pacman CLI wrapper for official operations while linking libalpm remains unimplemented (`docs/research/pacman-backend.md`).
- Arch official package metadata uses SPDX license identifiers for package `license` values [16][17][18]. Arch package sources and AUR submissions have an additional package-source license layer: Arch RFC 0040 proposes 0BSD for Arch package sources, and current AUR submission guidance asks for a `LICENSE` and/or `REUSE.toml` and encourages 0BSD [19][20][21]. Older or unlicensed AUR repositories remain a provenance risk and require per-package review.
- The host `licenses` package provides SPDX license texts under `/usr/share/licenses/spdx/` (for example `GPL-2.0-or-later.txt` and `GPL-3.0-or-later.txt`) [25]. That does not replace a package's own notice obligations, but it is a useful source for Arch-compatible license text files.

**Recommended immediate actions (proposed, not performed here):**

1. Choose pscku's own license and add a root `LICENSE` plus a README license section; do not leave the repository unlicensed by default.
2. Add SPDX headers to source and documentation files and adopt a `LICENSES/` directory, optionally following REUSE 3.3.
3. Add a `CONTRIBUTING.md` with an explicit inbound=outbound contribution policy and either DCO 1.1 sign-off or a CLA decision.
4. Maintain the license inventory template in Section 3 and update it whenever a Go module, fixture, package-data sample, or distribution artifact changes.
5. Decide distribution scenarios (source-only, binary, Arch package/AUR, container/VM, linked `libalpm`) before publishing artifacts, because source-offer and notice duties depend on what is conveyed.
6. Treat license compliance as separate from signature/integrity verification: a correctly signed package can still carry a license incompatible with pscku's intended distribution.

## 2. Evidence baseline and method

No code was changed, no packages were installed, no package transactions were run, and no host configuration was changed. The following read-only observations were used, together with the public sources listed in Section 10:

- Read `go.mod`, `.gitignore`, repository file list, and existing `docs/research/` files; checked the repository root and `docs/` for `LICENSE*`, `COPYING*`, `NOTICE*`, `CONTRIBUTING*`, and `REUSE.toml`; none were present for the project.
- Ran read-only `pacman -Qi pacman`, `pacman -Qi glibc`, and `pacman -Ql licenses` to inspect local package license metadata and Arch's SPDX license text location. `pacman -Qi pacman` reported `Licenses: GPL-2.0-or-later`; `pacman -Ql licenses` listed `/usr/share/licenses/spdx/` text files.
- Ran `go version` and `go help version` to record the local toolchain and the verified `go version -m` module-info facility. `command -v` checks found no `reuse`, `go-licenses`, or `syft` executable on the host; commands using those tools below are proposals, not executed verification.
- Web sources were accessed on **2026-12-20**; local installed GNU license texts under `/usr/share/licenses/spdx/` were also inspected on that date and matched the official section numbering. ArchWiki pages are community-maintained and are identified separately from official manuals, RFCs, and license texts.

## 3. License inventory template

Copy this table into a release or dependency-review record. One row should exist for every component that is copied into, linked into, executed by, or redistributed with pscku, and for every third-party data set or fixture checked into the repository. Keep **raw** upstream metadata alongside the **normalized** SPDX expression; do not silently overwrite an upstream expression.

### 3.1 Component inventory template

| Field | Required content |
| --- | --- |
| Component / module | Name and module path (Go module path, package name, data set name). |
| Version / immutable revision | Version and commit/tag; pseudo-version or AUR commit SHA where applicable. |
| Source / provenance | Upstream URL, module proxy or repository, AUR package base, or local path; include signature/checksum references. |
| Relationship | Own code, runtime dependency, build/test tool, vendored source, consumed metadata, test fixture, documentation excerpt, or container OS package. |
| Conveyed? | Whether pscku redistributes it (source, binary, container/VM, archive) or only invokes/reads it on the user's machine. |
| Raw license metadata | Exact upstream `license` field / metadata string as found; record legacy or non-SPDX values verbatim. |
| SPDX expression | Normalized valid SPDX expression, or `NOASSERTION` / `LicenseRef-*` with explanation; note choices (`OR`) and exceptions (`WITH`). |
| License text / notice files | Paths in the component or repository, e.g. `LICENSE`, `COPYING`, `NOTICE`, `LICENSES/<ID>.txt`; store file hash or commit reference. |
| Attribution / notice obligations | Copyright notices to retain, NOTICE file requirements, modified-file notices, patent/trademark terms. |
| Compatibility / distribution decision | Approved / needs review / rejected, with reviewer and date; note whether legal review is required. |
| Source-offer obligation | Yes/no/not applicable, and where the corresponding source or written offer is maintained. |
| Review status | Reviewer, date, open questions, next review trigger (upgrade, license change, new distribution format). |

### 3.2 Illustrative current inventory (not a complete legal audit)

| Component | Version/source | Relationship | License findings | Conveyed in a standalone pscku binary? | Notes |
| --- | --- | --- | --- | --- | --- |
| pscku repository contents | repository `HEAD`, no root license file observed | own code/docs | No project license declared yet | Source repository and any built binary | Must choose a license; default copyright otherwise [23]. |
| Go standard library and toolchain | local `go` toolchain; module declares `go 1.23` | compiled into pscku binary / build tool | BSD-3-Clause (`go.dev/LICENSE`) [10] | Standard library code is normally included in a Go binary | Include Go copyright/license/disclaimer in binary documentation or materials; verify with counsel. |
| Third-party Go modules | none in `go.mod` at time of writing | future dependencies | Not applicable yet | N/A | Add each future module to this table; keep `go.sum` and review license/notice files [22]. |
| `pacman` (system CLI) | host package 7.1.0.r9.g54d9411-4 | external process invoked by pscku per current design; not linked | GPL-2.0-or-later [18][25] | Not conveyed by a pscku-only source/binary distribution | Separate-program/aggregation analysis depends on communication; not a legal conclusion [11]. |
| `libalpm` | part of the `pacman` package on the verified host | not used by the current CLI-wrapper design | GPL-2.0-or-later [18][25] | Would be conveyed/linked if cgo/libalpm were adopted | Linking changes the combined-work analysis; legal review before adopting [11]. |
| Arch official package archives/metadata | configured repositories on user's host | consumed/queried at runtime; not bundled | Per-package `license` field, normally SPDX expressions [16][17][18] | Only if pscku bundles packages or metadata | Package metadata repository copyright/licensing is not clearly stated; see open questions. |
| AUR package repositories | `https://aur.archlinux.org/<pkgbase>.git` | consumed during future AUR workflow | Per-package upstream `license` plus package-source `LICENSE`/`REUSE.toml` (0BSD encouraged) [19][20][21] | Only if fixtures/caches are redistributed | Do not assume every AUR package has a clear license; older packages may have none. |
| ArchWiki / Arch RFC excerpts | research references | documentation input | ArchWiki: GFDL-1.3-or-later unless noted; Arch RFCs: CC-BY-SA-4.0 [15][18][19][20] | Only if copied into pscku documentation | Prefer paraphrasing and citing; any copied text needs license/attribution review. |

## 4. SPDX, REUSE, notice, and repository metadata practices

### 4.1 SPDX identifiers and license expressions

- The SPDX License List provides standardized short identifiers, full names, license texts, and canonical URLs; the live list showed version `3.29.0 2026-09-16` on the access date [2]. Use current canonical identifiers rather than informal names such as “BSD-style” or bare `GPL` where the SPDX list has a precise identifier [5].
- SPDX license expressions support `OR` (choice), `AND` (must comply with both; commonly used for components under different licenses), `WITH` exceptions, `+`, `LicenseRef-*` for licenses not in the list, and parentheses. Operator precedence is `+`, then `WITH`, then `AND`, then `OR`; `AND` and `OR` require surrounding whitespace or parentheses [3][4]. For GNU licenses, use the explicit `-only` or `-or-later` suffix; do not use a bare identifier such as `GPL-2.0` [5].
- SPDX identifiers are case-insensitive for matching, but canonical case should be preserved for readability and URLs; operators are specified as case-sensitive, with the current specification allowing all-uppercase or all-lowercase forms (`AND`/`and`, `OR`/`or`, `WITH`/`with`) [3][4]. Validate expressions with an SPDX-aware parser rather than splitting on spaces.
- Keep the **raw** value from upstream metadata and store a normalized SPDX expression separately. Arch RFC 0016 specifies SPDX expressions for `license` values in PKGBUILDs, with examples such as `Apache-2.0`, `GPL-2.0-or-later`, `LGPL-2.1-only OR MIT`, and `GPL-2.0-or-later WITH Classpath-exception-2.0` [16]. ArchWiki notes a transitional period during which old identifiers may still be encountered [17]; the current `PKGBUILD(5)` man page still contains an older illustrative `license=('GPL')` example [18]. Therefore, a consumer such as pscku must not assume every package's metadata is valid or canonical SPDX, and must not rewrite upstream metadata without recording the change.
- `NOASSERTION`, missing `license`, `LicenseRef-*`, `custom:*`, and non-SPDX legacy strings indicate that a human review is needed; absence of a license is not permission to copy [7][17][18].

### 4.2 REUSE 3.3 practices

REUSE Specification 3.3 (dated 2024-11-14) defines a machine-readable, per-file approach to copyright and licensing [6]:

- Provide a License File for every license used, placed in a root `LICENSES/` directory and named with the SPDX identifier plus an extension, for example `LICENSES/GPL-3.0-or-later.txt`. The files must be plain text; `REUSE.toml` is not a covered file, and the tool ignores root `COPYING`/`LICENSE` files for its own compliance checks [6].
- Associate licensing information with every covered file, preferably through a comment header containing `SPDX-FileCopyrightText` and `SPDX-License-Identifier`; examples:
  ```text
  // SPDX-FileCopyrightText: 2026 pscku contributors
  // SPDX-License-Identifier: <chosen-license>
  ```
  For uncommentable files, use a same-name `.license` sidecar or a `REUSE.toml` `[[annotations]]` entry. Covered-file rules exclude things such as VCS metadata, VCS-ignored files, license files, and the `REUSE.toml` itself [6].
- Use `REUSE.toml` with `version = 1` for bulk annotations (for example, generated fixtures or binary data) and choose `precedence` (`closest`, `aggregate`, or `override`) deliberately [6]. REUSE's FAQ warns that REUSE declares licensing metadata; it does **not** resolve license compatibility or audit dependency licenses [7].
- Arch RFC 0052 proposes REUSE 3.3 linting for Arch package sources and shows `SPDX-License-Identifier: 0BSD` headers plus `REUSE.toml` for auxiliary/upstream patch files [20]. This is a useful model for pscku if it adopts REUSE, but pscku must first choose its own license.
- The REUSE tool can lint compliance and generate an SPDX document (`reuse lint`, `reuse spdx -o reuse.spdx`) [6][7]. It was **not installed** on the verified host, so no REUSE command was run for this research.

### 4.3 Attribution and notice practices

- **MIT**: the license text requires the copyright notice and permission notice to be included in all copies or substantial portions of the software; preserve the complete notice in source and binary distributions [9].
- **BSD-3-Clause / Go license**: the Go LICENSE (BSD-3-Clause) requires retaining the copyright notice, list of conditions, and disclaimer; for binary redistribution, those must be reproduced in documentation and/or other materials provided with the distribution [10]. If pscku ships a compiled Go binary, include the Go license/notice in the release's notices or documentation conservatively; confirm with counsel.
- **Apache-2.0**: Section 4 requires giving recipients a copy of the license, causing modified files to carry prominent change notices, retaining copyright/patent/trademark/attribution notices, and reproducing any `NOTICE` file's attribution notices in a readable location; Section 6 does not grant trademark rights [8]. Maintain a `NOTICE` or `THIRD_PARTY_NOTICES` file for Apache-2.0 dependencies and for any upstream NOTICE content.
- **0BSD**: the Arch package-source proposal uses 0BSD specifically for its simple, permissive terms without attribution requirements [19]. Even where attribution is not legally required, retaining `SPDX-FileCopyrightText`/`SPDX-License-Identifier` metadata and license texts is good provenance practice.
- **General notice practice:** keep license texts verbatim; do not remove or alter existing copyright notices when adding SPDX tags [5]. Ship a `THIRD_PARTY_NOTICES` or equivalent file with source and binary releases, generated from the inventory, and include it in container images or archives where third-party code is conveyed.

### 4.4 Repository metadata licensing

- GitHub's documentation states that without a license, default copyright law applies and others may not reproduce, distribute, or create derivative works; it recommends a root `LICENSE` file and notes that GitHub uses Licensee to compare the repository's `LICENSE` file against known licenses [23]. Avoid relying on a host's license badge as the sole license record; put the authoritative license text in the repository and keep complexity documented in README.
- Go modules do not have a `license` directive in `go.mod`: the module reference lists directives such as `module`, `go`, `toolchain`, `require`, `replace`, `exclude`, `retract`, and `tool` [22]. License information travels with the repository's `LICENSE` files and source headers; it is not encoded by `go.mod`. For third-party modules, read the actual module source/zip's license files rather than inferring from the module path or repository UI.
- Arch package metadata exposes per-package license values (for example, local `pacman -Qi pacman` showed `GPL-2.0-or-later`) [25]; ArchWiki directs packages to use SPDX license identifiers and provides common SPDX texts through the `licenses` package under `/usr/share/licenses/spdx/`, with custom license texts under `/usr/share/licenses/<pkgname>/` [17][25].
- ArchWiki content is available under GFDL-1.3-or-later unless otherwise noted, and Arch RFC pages state CC-BY-SA-4.0 [15][18][19][20]. Do not copy long passages from those sources into pscku documentation without checking attribution/share-alike requirements; the research documents in this repository should prefer paraphrase and citation.
- The licensing status of AUR metadata/API results, and of aggregated official repository database metadata if pscku ever redistributes it, is not clearly resolved by the sources reviewed here. Treat copying such data into checked-in fixtures or distributions as an open question requiring maintainer/legal review; prefer synthetic or clearly licensed test fixtures.

## 5. Compatibility and obligations analysis

Compatibility is a legal and factual question, not a simple “permissive vs copyleft” lookup. The table is a triage aid; confirm concrete combinations with qualified counsel and current FSF/SPDX guidance. OSI approval indicates that a license meets the Open Source Definition, not that it is compatible with every other license [1]. The FSF notes that an “aggregate” of separate programs can include GPL-incompatible programs, while whether two programs form one combined work depends on communication mechanism and semantics; containers alone do not change that analysis [11].

| License family / example | Typical obligations when distributing | Compatibility and pscku notes |
| --- | --- | --- |
| `0BSD`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC` | Preserve copyright and license/notice text as required by the specific license; do not use names for endorsement where the license says so. MIT/Go-style BSD-3 require notice reproduction in copies/materials [9][10]. 0BSD has no attribution condition [19]. | Usually straightforward for a permissively licensed project; still track exact notice text and any third-party `NOTICE` files. Do not treat “BSD-style” as one license. |
| `Apache-2.0` (also with exceptions via `WITH`) | Copy license; mark modified files; retain notices; include `NOTICE` attribution if present; patent grant/termination and trademark limits apply [8]. | More obligations than MIT/BSD; include full license and NOTICE handling in release notices. Check compatibility with any copyleft license before combining; review the exact SPDX expression and any exception. |
| `LGPL-2.1-only/or-later`, `LGPL-3.0-only/or-later`, `MPL-2.0` | LGPL combined-work and relinking/source requirements depend on linking and conveyance; the FSF FAQ discusses supplying object format for relinking under static linking and source conveyance when the library is conveyed with the application [11][15]. MPL-2.0 is file-level copyleft: source-form distribution and modifications remain under MPL, and executable-form distribution must also make the source available and tell recipients how to obtain it [26]. | Review before static linking into a Go binary, vendoring, or modifying files. Go's default static binary and future cgo/libalpm choices matter; if pscku conveys an LGPL library or modified MPL file, plan source/relink compliance. |
| `GPL-2.0-only`, `GPL-2.0-or-later`, `GPL-3.0-only`, `GPL-3.0-or-later` | If pscku combines GPL code into a covered work and conveys it, the combined work and Corresponding Source obligations can apply; GPLv2 §3 and GPLv3 §6 provide source-delivery options (accompanying source, written offer, network offer, etc.) [12][13]. | GPLv2-only and GPLv3-only are not compatible with each other; GPLv2-or-later can be used under GPLv3 [11]. Linking GPL code statically or dynamically is treated by the FSF as a combined work [11]. Copying GPL code into pscku is very different from invoking an external program. |
| `AGPL-3.0-only`, `AGPL-3.0-or-later` | AGPLv3 §13 requires a modified version that supports remote network interaction to prominently offer remote users an opportunity to receive Corresponding Source; other GPLv3 conveying obligations also apply [13][14]. | The current pscku concept is a local CLI, not a network service, but any future server/daemon mode or incorporated AGPL component needs review. The FSF notes the remote-interaction trigger is fact-specific (for example, a program designed to accept network requests) [11]. |
| `LicenseRef-*`, custom, nonfree, missing license, or `NOASSERTION` | Terms are unknown or may prohibit redistribution/modification; no license generally means no permission to copy [7]. | Do not add to pscku, fixtures, or distribution without explicit review and permission. Record the reason and obtain legal/maintainer decision; do not infer rights from availability on a public host. |

### 5.1 Current pscku boundary: external `pacman` process vs linked library

The current backend research recommends argv-based execution of the host's `pacman` CLI behind a runner interface, not linking `libalpm` (`docs/research/pacman-backend.md`). The FSF FAQ says that an aggregate can contain separate programs with different licenses, and that pipes/sockets/command-line arguments are communication mechanisms normally used between separate programs, while intimate data exchange or shared address-space linking can indicate a combined work [11]. That supports a reasoned position that a pscku binary invoking system `pacman` is separate from `pacman`, but it is **not a definitive legal conclusion**; the FSF itself says the line is ultimately a legal question [11].

If pscku later links `libalpm` via cgo, imports GPL headers/code, or copies pacman code into pscku, the analysis changes. `pacman` and its `libalpm` are GPL-2.0-or-later on the verified host [18][25]. The FSF FAQ states that linking a GPL-covered work statically or dynamically with other modules makes a combined work and that GPL terms cover the whole combination [11]. This would likely require pscku to adopt a GPL-compatible license and satisfy source-offer obligations; obtain legal review before such a change.

### 5.2 Source-offer obligations in practice

Source-offer obligations are triggered by conveying object code under GPL/AGPL/LGPL terms; they are not triggered merely by installing separate packages on a user's system or by pscku reading metadata locally. When pscku or a distribution artifact conveys copyleft binaries:

- **GPLv2 §3**: convey complete corresponding machine-readable source, or a written offer valid for at least three years to provide it for no more than physical distribution cost, or (for noncommercial distribution only) pass along the source offer received; offering equivalent access to source from the same designated place counts as source distribution [12].
- **GPLv3 §6**: convey Corresponding Source with the object code under one of the listed methods (physical product plus durable source medium; written offer valid at least three years and for as long as support/parts are offered; occasional noncommercial copy of the offer; designated-place equivalent access to source, including a network server no-further-charge option; or peer-to-peer with source-location information). “Corresponding Source” includes scripts and interface files needed to generate, install, and run the work; User Products may also require Installation Information [13].
- **AGPLv3 §13**: add the remote-network source-offer obligation for modified versions supporting such interaction [14].
- **LGPL combined works**: LGPLv3 §4–5 describe Combined Work and Combined Library options, including conveying minimal corresponding source and application code that permits relinking with a modified library; the FSF FAQ summarizes static relinking and dynamic-library conveyance considerations [11][15].

For any such artifact, record the exact source tag/commit, build commands/toolchain, corresponding source locations, and the person/legal entity responsible for honoring the offer. A vague promise to “provide source on request” without a controlled offer record is an operational risk.

## 6. Distribution scenarios

The obligations below depend on which artifact is conveyed and what it contains. “Not legal advice” applies to every scenario; use this as a checklist for counsel and maintainer decisions, not as a substitute for review.

### Scenario A — Source repository or source archive only

- **Content:** pscku source, docs, tests/fixtures, vendored code if any; no compiled binaries.
- **Actions:** include the chosen root `LICENSE`; add SPDX headers/`LICENSES/` if adopting REUSE; include third-party license/notice files for vendored source; do not check in unlicensed or poorly licensed AUR/ArchWiki excerpts; document contribution terms in `CONTRIBUTING.md` [6][7][23][24].
- **Source offer:** Generally no source-offer obligation for pscku's own permissive code. If the repository distributes GPL/AGPL source (including vendored GPL code), include the license and corresponding source as required; if source is distributed, the license terms still apply [11][12][13].
- **Watch-outs:** A repository with no license is default copyright; adding a LICENSE later does not automatically relicense third-party code that was previously copied into it.

### Scenario B — Standalone pscku binary (no bundled pacman)

- **Content:** compiled Go pscku executable; statically includes Go standard library/runtime; external system `pacman` is not conveyed.
- **Actions:** ship pscku's `LICENSE`; include Go's BSD-3-Clause license/notice in documentation or materials provided with the binary [10]; include notices/license texts for every third-party Go module actually compiled in; include a generated `THIRD_PARTY_NOTICES`/SBOM; publish checksums/signatures and release source tag [22].
- **Source offer:** For pscku's own permissively licensed code, none beyond its license. Do not assume an obligation for the user's installed `pacman` when it is not conveyed; if pscku ever links/copies GPL/LGPL code into the binary, reassess under Scenario E [11].
- **Watch-outs:** `CGO_ENABLED=0` changes linkage, not the need to include Go's license notice. Record the exact Go toolchain and module versions; `go version -m` exposes embedded module build info for inventory [22].

### Scenario C — Arch package or AUR packaging of pscku

- **Content:** a package source repository containing a `PKGBUILD` (and possibly `.install`, patches, service files) that builds/installs pscku. The package-source license and the upstream pscku code license are distinct layers.
- **Actions:** set the package `license=()` to the actual SPDX expression for the built software [16][17][18]; add a `LICENSE` and/or `REUSE.toml` for the package source, with 0BSD encouraged by current AUR guidance [19][20][21]; include license files under `/usr/share/licenses/$pkgname/` where required for custom licenses [17]; ensure the PKGBUILD does not imply a different license for pscku upstream code. If submitting to AUR, note that packages missing a license or using a different package-source license than 0BSD are not eligible for promotion to official repositories according to RFC 0040/current guidelines [19][21].
- **Source offer:** If the package conveys pscku binary, Scenario B applies; if it conveys any GPL/LGPL dependency, Scenario D/E analysis applies to that dependency.
- **Watch-outs:** Do not assume an AUR package's `license` array licenses the `PKGBUILD` text itself; review both the upstream project license and the package-source `LICENSE`/`REUSE.toml`.

### Scenario D — Container, VM image, ISO, or bundle containing pacman and Arch packages

- **Content:** pscku plus a userland including `pacman` (GPL-2.0-or-later), glibc (local metadata reports `GPL-2.0-or-later` and `LGPL-2.1-or-later`), and potentially many other packages under permissive, copyleft, or custom licenses [25].
- **Actions:** inventory every package and its license; include license texts and notices (Arch installs SPDX texts under `/usr/share/licenses/spdx/` and package-specific texts under `/usr/share/licenses/<pkgname>/` [17][25]); include source or a compliant source offer for GPL/LGPL/AGPL components as applicable; preserve Arch package metadata and origin; document the image distributor and source-offer process; review all licenses that are not permissive/OSI-approved; do not assume “mere aggregation” eliminates obligations for the GPL binaries you are conveying [1][11][12][13][15].
- **Source offer:** Likely required for GPLv2/GPLv3/AGPL binaries conveyed in the image; use Scenario 5.2 methods and ensure source remains available for the required period. For LGPL libraries conveyed with the application, review relinking/source duties [11][15].
- **Watch-outs:** Container layers may include package caches, build tools, or base images with additional licenses. Containerization does not change the FSF's aggregate/single-work analysis [11].

### Scenario E — Linking `libalpm`/cgo, vendoring GPL code, or copying pacman code

- **Content:** pscku binary includes or is linked with GPL-2.0-or-later code from pacman/libalpm, or copied GPL source/headers.
- **Actions:** pause and obtain legal review before distribution. The FSF's position is that static or dynamic linking GPL code creates a combined work subject to GPL terms [11]; pscku's own license and source-availability posture would need to be compatible. Include GPL-2.0-or-later license text, attribution, and Corresponding Source/offer for the combined work; review GPLv2 vs GPLv3 version selection carefully (`-only` vs `-or-later`) [11][12][13].
- **Source offer:** Likely required for the combined work; do not rely on the current CLI-wrapper analysis after changing linkage. If pscku chooses GPL-2.0-or-later as its own license, check whether that is the desired outcome rather than an accidental consequence.
- **Watch-outs:** Importing a header or copying a small function can still raise the same questions; document the exact code provenance and get counsel's view.

### Scenario F — Runtime metadata caches, AUR snapshots, fixtures, and documentation excerpts

- **Content:** cached Arch repository metadata, AUR RPC responses, AUR PKGBUILD/repository snapshots, ArchWiki excerpts, or Arch RFC excerpts checked into tests/docs.
- **Actions:** do not commit runtime caches by default; add cache directories to `.gitignore`; use synthetic or clearly licensed fixtures; for any copied AUR package source, verify the package repository's `LICENSE`/`REUSE.toml` and upstream file licenses (including patches) [19][20][21]; for documentation excerpts, check GFDL-1.3-or-later (ArchWiki) or CC-BY-SA-4.0 (Arch RFC) obligations and prefer paraphrase/citation [15][18][19][20]. If a fixture is copied from a source with no license, do not use it without permission [7].
- **Source offer:** Usually not applicable to metadata lookup/caching on the user's machine; copying third-party code or data into a distributed repository/artifact can change the analysis. Treat the licensing of aggregated repository/AUR metadata as an open question.

## 7. Contribution policy recommendations

At this update the repository still has no `CONTRIBUTING.md`, CLA, DCO requirement, or license file. A practical policy, once maintainers choose a license, should include:

- **License statement and headers:** require new source/doc files to carry the project license SPDX header and `SPDX-FileCopyrightText`; require contributors not to remove existing notices [5][6].
- **Inbound = outbound:** state that contributions are submitted under the project's chosen license; require contributors to have the right to submit their work. The Developer Certificate of Origin 1.1 provides a standard certification mechanism, including requirement for a sign-off and confirmation that the contribution may be submitted under the indicated open-source license [24]. Decide whether to require a `Signed-off-by` trailer via DCO or use a CLA; do not claim a CLA exists before one is adopted.
- **Third-party code and data:** require disclosure of copied code/fixtures/data, their source URL, commit/version, license, notice requirements, and whether the contributor modified them (Apache-2.0 §4(b) requires modified-file notices) [8]. Prohibit adding code with no license or unknown provenance without review [7].
- **Dependency additions:** require an inventory row per new module/data source, a license check, inclusion in notices/SBOM, and maintainer approval for non-permissive or ambiguous licenses.
- **Documentation contributions:** decide whether docs use the same license as code or a separate documentation license; document the choice in `README`/`CONTRIBUTING` and keep third-party excerpt licenses distinct (ArchWiki GFDL, Arch RFC CC-BY-SA) [18][19].
- **Review/CI:** propose a REUSE lint or SPDX validation check for new files, plus a dependency-license inventory review on PRs that change `go.mod`/`go.sum` or fixtures. The tools are not yet installed or configured; mark them as proposed CI work.

## 8. Practical ongoing compliance process

1. **On every pull request:** review `go.mod`/`go.sum` changes and fixture/data additions; add or update inventory rows; inspect the module's actual `LICENSE`/`COPYING`/`NOTICE` files; update `THIRD_PARTY_NOTICES`; run SPDX expression validation and, if adopted, REUSE linting. Do not merge dependencies with unknown or unapproved licenses.
2. **On every release:** generate and archive an SBOM (for example, an SPDX document; REUSE can generate one when installed, and Go build info can supplement module inventory with `go version -m`) [7][22]; ship license texts and notices; record the source tag and build toolchain; publish checksums/signatures; if copyleft code is conveyed, archive corresponding source and update the source-offer record before publishing the binary/image.
3. **Dependency integrity:** keep `go.sum` under review; understand any `GOSUMDB`, `GONOSUMDB`, `GOPRIVATE`, or proxy changes; if vendoring is adopted, preserve vendored license files and `vendor/modules.txt`; verify module origin and versions separately from license compatibility [22]. License metadata does not replace pacman/AUR signature and source verification rules.
4. **Periodic review:** at least each release and periodically between releases, refresh the SPDX License List version reference, recheck upstream license changes, review AUR package-source `LICENSE`/REUSE changes for packages pscku consumes, remove unused dependencies, and re-evaluate open questions. The live SPDX list observed during this research was 3.29.0 (2026-09-16) [2].
5. **Recordkeeping:** keep the inventory, notices, SBOM, source-offer records, and decisions in the repository or release archive with dates and owners; record when no third-party code is present rather than leaving the state implicit.
6. **Escalation:** flag any of the trigger events in Section 9 to maintainers/legal before distribution; do not resolve ambiguous compatibility or source-offer questions solely by running a scanner.

## 9. Open questions requiring maintainer or legal review

1. **Project license choice:** Which SPDX license should pscku use for code and documentation? Consider permissive options compatible with a standalone Go CLI, versus GPL-compatible licensing if `libalpm` linking or GPL code copying is ever contemplated [11][23]. Decide copyright holder string and whether docs use a separate license.
2. **`pacman`/`libalpm` boundary:** Is the intended “invoke external `pacman` via argv” model legally sufficient as separate-program use for the planned distribution, and what triggers review if pscku adds cgo, shared libraries, copied headers/code, or structured IPC? Obtain legal confirmation before relying on the FSF's general aggregate/plug-in discussion [11].
3. **Distribution scope:** Will pscku be distributed only as source and a standalone binary, or also as an Arch package/AUR package, container/VM, ISO, or bundled toolchain? Who is the distributor responsible for source offers and notices in each case? [11][12][13][18][21]
4. **Go binary notice practice:** Should releases always include the Go BSD-3-Clause license text in `NOTICE`/documentation even for dynamically linked or externally linked builds? Confirm the conservative practice for the actual build modes used [10].
5. **Dependency license policy:** Which licenses are pre-approved for future Go modules (for example, MIT/BSD/Apache-2.0/0BSD), which require maintainer review (LGPL, MPL, GPL, AGPL), and are any non-permissive/commercial/custom terms acceptable? Address `LicenseRef-*`, legacy Arch identifiers, and missing-license modules.
6. **AUR and package metadata redistribution:** Are any AUR PKGBUILDs, AUR API payloads, or official repository database records planned to be checked in as fixtures or cached in a distributed artifact? Clarify their licensing status and whether old AUR packages without `LICENSE`/REUSE can be used; obtain permission or replace with synthetic fixtures where unclear [7][19][20][21].
7. **Documentation/data licensing:** Confirm how ArchWiki (GFDL-1.3-or-later) and Arch RFC (CC-BY-SA-4.0) material may be quoted or adapted in pscku docs, and whether pscku docs require a share-alike-compatible license if excerpts are copied [15][18][19][20].
8. **Contribution mechanism:** DCO 1.1 sign-off versus a CLA; whether corporate contributors need a separate agreement; whether the project will enforce sign-off in CI; how contributions to docs/fixtures are licensed [24].
9. **Arch packaging of pscku:** If pscku is submitted to the AUR or official repositories, what package-source license and `REUSE.toml`/`LICENSE` arrangement will be used (0BSD is encouraged for AUR submissions), and how will package `license=()` map to pscku's upstream license? [17][19][21]
10. **Notification and source-offer ownership:** If any artifact conveys GPL/LGPL/AGPL code, who owns the written offer/network source location, how long will it be maintained, and how will source be matched to each binary release? [11][12][13][15]

## 10. Sources

All web sources were accessed on **2026-12-20** unless otherwise stated. Local observations were made read-only on the same date.

1. Open Source Initiative, *The Open Source Definition* (version 1.9; page last modified 2024-02-16), https://opensource.org/osd (accessed 2026-12-20).
2. SPDX, *SPDX License List* (live list version 3.29.0, 2026-09-16), https://spdx.org/licenses/ (accessed 2026-12-20).
3. SPDX, *SPDX Specification 3.0.1*, Annex B “SPDX license expressions (Normative)”, https://spdx.github.io/spdx-spec/v3.0.1/annexes/spdx-license-expressions/ (accessed 2026-12-20).
4. SPDX, *SPDX Specification v2.3.1*, Annex D “SPDX license expressions (Normative)”, https://spdx.github.io/spdx-spec/v2.3.1/SPDX-license-expressions/ (accessed 2026-12-20).
5. SPDX, *Handling License Info / SPDX License IDs* (page last updated 2026-02-24), https://spdx.dev/ids/ and https://spdx.dev/learn/handling-license-info/ (accessed 2026-12-20).
6. Free Software Foundation Europe, *REUSE Specification – Version 3.3* (2024-11-14), https://reuse.software/spec-3.3/ (accessed 2026-12-20).
7. Free Software Foundation Europe, *REUSE Frequently Asked Questions*, https://reuse.software/faq/ (accessed 2026-12-20).
8. Apache Software Foundation, *Apache License, Version 2.0* (January 2004), https://www.apache.org/licenses/LICENSE-2.0 (accessed 2026-12-20).
9. SPDX, *MIT License* license page, https://spdx.org/licenses/MIT.html (accessed 2026-12-20).
10. The Go Authors, *Go LICENSE* (BSD-3-Clause), https://go.dev/LICENSE (accessed 2026-12-20).
11. Free Software Foundation, *Frequently Asked Questions about the GNU Licenses*, https://www.gnu.org/licenses/gpl-faq.html (accessed 2026-12-20; specific anchors used include `#WhatIsCompatible`, `#MereAggregation`, `#AggregateContainers`, `#GPLPlugins`, `#GPLInProprietarySystem`, `#GPLStaticVsDynamic`, `#LGPLStaticVsDynamic`, `#v2v3Compatibility`, `#AllCompatibility`, `#LicenseCopyOnly`, `#NoticeInSourceFile`, `#AGPLv3InteractingRemotely`). The FSF states this FAQ is not legal advice.
12. Free Software Foundation, *GNU General Public License, version 2* (section 3), https://www.gnu.org/licenses/old-licenses/gpl-2.0.html (verified 2026-12-20 using the local copy in `/usr/share/licenses/spdx/GPL-2.0-or-later.txt`; the local text confirmed the section 3 source-delivery options).
13. Free Software Foundation, *GNU General Public License, version 3* (section 6 and Corresponding Source definition), https://www.gnu.org/licenses/gpl-3.0.html (verified 2026-12-20 using the local copy in `/usr/share/licenses/spdx/GPL-3.0-or-later.txt`; the local text confirmed the section 6 options).
14. Free Software Foundation, *GNU Affero General Public License, version 3* (section 13), https://www.gnu.org/licenses/agpl-3.0.html (accessed 2026-12-20; local text in `/usr/share/licenses/spdx/AGPL-3.0-or-later.txt` verified section 13).
15. Free Software Foundation, *GNU Lesser General Public License, version 3* (sections 4–5), https://www.gnu.org/licenses/lgpl-3.0.html (accessed 2026-12-20; local text in `/usr/share/licenses/spdx/LGPL-3.0-or-later.txt` verified sections 4–5).
16. Arch Linux RFC 0016, *Use SPDX license identifiers in PKGBUILDs* (proposed 2022-11-17), https://rfc.archlinux.page/0016-spdx-license-identifiers/ (accessed 2026-12-20).
17. ArchWiki, *PKGBUILD* (license section; permanent revision oldid 882712, last edited 2026-08-05), https://wiki.archlinux.org/title/PKGBUILD (accessed 2026-12-20). ArchWiki content is GFDL-1.3-or-later unless otherwise noted.
18. Arch Linux manual, `PKGBUILD(5)` (Pacman 7.1.0, 2026-10-24), https://man.archlinux.org/man/PKGBUILD.5.en (accessed 2026-12-20). The manual footer lists the `core/pacman` package license as GPL-2.0-or-later.
19. Arch Linux RFC 0040, *License Package Sources* (proposed 2024-08-07), https://rfc.archlinux.page/0040-license-package-sources/ (accessed 2026-12-20). The RFC page states Arch RFCs are licensed CC-BY-SA-4.0; its licensing discussion is not legal advice.
20. Arch Linux RFC 0052, *REUSE for package license linting* (proposed 2025-03-11), https://rfc.archlinux.page/0052-reuse/ (accessed 2026-12-20).
21. ArchWiki, *AUR submission guidelines* (permanent revision oldid 891182, last edited 2026-11-23), https://wiki.archlinux.org/title/AUR_submission_guidelines (accessed 2026-12-20).
22. The Go Authors, *Go Modules Reference* (including `go.mod` grammar, `#checksum-database`, and `#vendoring`), https://go.dev/ref/mod (accessed 2026-12-20). Local `go help version` verified the `go version -m`/`-json` module build-info options.
23. GitHub Docs, *Licensing a repository*, https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository (accessed 2026-12-20). GitHub notes it is not providing legal advice.
24. Developer Certificate of Origin, *Version 1.1*, https://developercertificate.org/ (accessed 2026-12-20).
25. Local read-only observations on the verified Arch Linux host (2026-12-20): `go.mod` (`module pscku`, `go 1.23`); repository file check; `pacman -Qi pacman` (`7.1.0.r9.g54d9411-4`, `Licenses: GPL-2.0-or-later`); `pacman -Qi glibc` (`GPL-2.0-or-later`, `LGPL-2.1-or-later`); `pacman -Ql licenses` (SPDX text files under `/usr/share/licenses/spdx/`); `go help version`; and availability check for `reuse`, `go-licenses`, and `syft` (none present). No package transactions or host modifications were performed.
26. Mozilla Foundation, *Mozilla Public License, Version 2.0* (sections 3.1–3.4), https://www.mozilla.org/en-US/MPL/2.0/ (accessed 2026-12-20).
