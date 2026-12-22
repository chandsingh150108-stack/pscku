package e2e

// Release/docs/version contract assertions for pscku v0.5.0.
//
// Derived from docs/design/orphans-test-v0.5.md section 11 and
// docs/design/orphans-release-v0.5.md sections 10 and 12. This test checks
// version/build metadata, the built binary's compiled default version and
// remove help, release notes/CHANGELOG/README/usage/design tokens, package
// layout and unchanged ownership boundaries, the corrected external-contract
// fixture path, and that every relative markdown link/anchor in the changed
// docs resolves. It does not run make release/checksum verification here; those
// commands, when run, are recorded separately.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"
)

var v05ReleaseChangedDocs = []string{
	"README.md",
	"CHANGELOG.md",
	"docs/usage.md",
	"docs/research/licensing.md",
	"docs/research/remove-orphans.md",
	"docs/release/v0.5.0.md",
	"docs/design/cli-contract.md",
	"docs/design/security-model.md",
	"docs/design/transaction-planner.md",
	"docs/design/orphans-cli-v0.5.md",
	"docs/design/orphans-architecture-v0.5.md",
	"docs/design/orphans-test-v0.5.md",
	"docs/design/orphans-audit-resolutions-v0.5.md",
	"docs/design/orphans-release-v0.5.md",
}

func v05ReleaseModuleRoot(t *testing.T) string {
	t.Helper()
	root, err := findModuleRoot()
	if err != nil {
		t.Fatalf("find module root: %v", err)
	}
	return root
}

func v05ReleaseReadFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func v05ReleaseRequireTokens(t *testing.T, label, content string, tokens ...string) {
	t.Helper()
	for _, token := range tokens {
		if !strings.Contains(content, token) {
			t.Errorf("%s missing required token %q", label, token)
		}
	}
}

func v05ReleaseRequireAbsent(t *testing.T, label, content string, tokens ...string) {
	t.Helper()
	for _, token := range tokens {
		if strings.Contains(content, token) {
			t.Errorf("%s unexpectedly contains forbidden token %q", label, token)
		}
	}
}

type v05ReleaseDocCheck struct {
	path     string
	required []string
	absent   []string
}

func v05ReleaseRunBinary(t *testing.T, bin, dir string, env []string, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("binary %v timed out: %v", args, ctx.Err())
	}
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("binary %v failed to run: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func TestV05OrphansReleaseDocsVersion(t *testing.T) {
	root := v05ReleaseModuleRoot(t)

	t.Run("version and build metadata", func(t *testing.T) {
		buildinfo := v05ReleaseReadFile(t, filepath.Join(root, "internal", "buildinfo", "buildinfo.go"))
		v05ReleaseRequireTokens(t, "internal/buildinfo/buildinfo.go", buildinfo,
			`Version = "0.5.0"`,
			"Version=0.5.0",
			"v0.5 release version",
		)
		v05ReleaseRequireAbsent(t, "internal/buildinfo/buildinfo.go", buildinfo, `Version = "0.4.0"`)

		buildinfoTest := v05ReleaseReadFile(t, filepath.Join(root, "internal", "buildinfo", "buildinfo_test.go"))
		v05ReleaseRequireTokens(t, "internal/buildinfo/buildinfo_test.go", buildinfoTest,
			`"0.5.0"`,
			`"pscku 0.5.0"`,
		)
		v05ReleaseRequireAbsent(t, "internal/buildinfo/buildinfo_test.go", buildinfoTest, `"pscku 0.4.0"`)

		script := v05ReleaseReadFile(t, filepath.Join(root, "scripts", "build-release.sh"))
		v05ReleaseRequireTokens(t, "scripts/build-release.sh", script, `"0.5.0-dev"`)
		v05ReleaseRequireAbsent(t, "scripts/build-release.sh", script, `"0.4.0-dev"`)

		ci := v05ReleaseReadFile(t, filepath.Join(root, ".github", "workflows", "ci.yml"))
		v05ReleaseRequireTokens(t, ".github/workflows/ci.yml", ci,
			"PSCKU_VERSION: 0.5.0",
			`^pscku 0\.5\.0( |$)`,
			`'"name":"pscku","version":"0.5.0"'`,
		)
		v05ReleaseRequireAbsent(t, ".github/workflows/ci.yml", ci,
			"PSCKU_VERSION: 0.4.0",
			`^pscku 0\.4\.0( |$)`,
			`'"name":"pscku","version":"0.4.0"'`,
		)

		gomod := v05ReleaseReadFile(t, filepath.Join(root, "go.mod"))
		v05ReleaseRequireTokens(t, "go.mod", gomod, "module pscku", "go 1.23")

		// Existing fake-toolchain helper verifies the untagged/no-override
		// release-script fallback is exactly 0.5.0-dev.
		v02ContractCheckReleaseScriptFallback(t)
	})

	t.Run("built binary compiled default version and remove help", func(t *testing.T) {
		bin := requireBinary(t)
		envRoot := t.TempDir()
		for _, name := range []string{"home", "config", "state", "cache", "tmp"} {
			dir := filepath.Join(envRoot, name)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatalf("mkdir %s: %v", dir, err)
			}
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatalf("chmod %s: %v", dir, err)
			}
		}
		env := []string{
			"HOME=" + filepath.Join(envRoot, "home"),
			"XDG_CONFIG_HOME=" + filepath.Join(envRoot, "config"),
			"XDG_STATE_HOME=" + filepath.Join(envRoot, "state"),
			"XDG_CACHE_HOME=" + filepath.Join(envRoot, "cache"),
			"TMPDIR=" + filepath.Join(envRoot, "tmp"),
			"PATH=/usr/bin:/bin",
			"LC_ALL=C",
			"LANG=C",
			"TZ=UTC",
			"NO_COLOR=1",
			"TERM=dumb",
		}

		stdout, stderr, code := v05ReleaseRunBinary(t, bin, envRoot, env, "--version")
		if code != 0 || stderr != "" || stdout != "pscku 0.5.0\n" {
			t.Fatalf("compiled-default --version = code %d stdout %q stderr %q, want code 0 stdout %q", code, stdout, stderr, "pscku 0.5.0\n")
		}

		stdout, stderr, code = v05ReleaseRunBinary(t, bin, envRoot, env, "--json", "version")
		if code != 0 || stderr != "" {
			t.Fatalf("compiled-default --json version = code %d stderr %q", code, stderr)
		}
		var envelope map[string]any
		if err := json.Unmarshal([]byte(stdout), &envelope); err != nil {
			t.Fatalf("parse --json version envelope %q: %v", stdout, err)
		}
		if envelope["schema"] != "pscku.output.v1" || envelope["ok"] != true || envelope["command"] != "version" {
			t.Fatalf("unexpected version envelope: %v", envelope)
		}
		data, ok := envelope["data"].(map[string]any)
		if !ok || len(data) != 2 || data["name"] != "pscku" || data["version"] != "0.5.0" {
			t.Fatalf("version data = %v, want exactly name=pscku version=0.5.0", envelope["data"])
		}

		stdout, stderr, code = v05ReleaseRunBinary(t, bin, envRoot, env, "help", "remove")
		if code != 0 || stderr != "" {
			t.Fatalf("help remove = code %d stderr %q", code, stderr)
		}
		v05ReleaseRequireTokens(t, "built binary help remove", stdout,
			"pscku remove <pkg>... [options]",
			"pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options]",
		)
		for _, path := range []string{
			filepath.Join(envRoot, "state", "pscku"),
			filepath.Join(envRoot, "config", "pscku"),
			filepath.Join(envRoot, "cache", "pscku"),
		} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("version/help created %s (err=%v)", path, err)
			}
		}
	})

	t.Run("repository license", func(t *testing.T) {
		license := v05ReleaseReadFile(t, filepath.Join(root, "LICENSE"))
		v05ReleaseRequireTokens(t, "LICENSE", license,
			"GNU GENERAL PUBLIC LICENSE",
			"Version 2, June 1991",
			"TERMS AND CONDITIONS FOR COPYING, DISTRIBUTION AND MODIFICATION",
			"How to Apply These Terms to Your New Programs",
		)
		if !strings.HasSuffix(license, "\n") {
			t.Errorf("LICENSE missing final newline")
		}
		readme := v05ReleaseReadFile(t, filepath.Join(root, "README.md"))
		v05ReleaseRequireTokens(t, "README.md", readme,
			"GPL-2.0-only",
			"[`LICENSE`](LICENSE)",
		)
	})

	t.Run("release notes and changed documentation tokens", func(t *testing.T) {
		checks := []v05ReleaseDocCheck{
			{
				path: "docs/release/v0.5.0.md",
				required: []string{
					"# pscku v0.5.0 release notes",
					"Release line: **v0.5.0**",
					"Date: **2026-12-22**",
					"remove --orphans",
					"--include-foreign",
					"--include-optional",
					"--keep",
					"per-invocation",
					"pacman -Qii --color never",
					"pacman -Slq --color never",
					"pacmanconf.LoadStrict",
					"preflight",
					"ALPM_DB_VERSION",
					"/usr/bin/pacman",
					"LimitedExecRunner",
					"LC_ALL=C",
					"LANG=C",
					"policy.root_execution_denied",
					`{"command":"remove"}`,
					"--dry-run",
					"environment-free",
					"--root",
					"usage.unsupported_flag",
					"policy.root_override_denied",
					`{"operation":"remove","reason":"alternate_root_unsupported"}`,
					"config.syntax",
					"config.unreadable",
					"pacman_config_unreadable",
					"local_db_unavailable",
					"local_db_version_invalid",
					"orphan_preflight_permission",
					"environment.permission",
					"environment.missing_tool",
					"installed_metadata_invalid",
					"installed_reason_unknown",
					"dependency_preservation_failed",
					"graph_limit_exceeded",
					"target_limit_exceeded",
					"sync_repository_missing",
					"sync_db_unavailable",
					"policy.refused",
					"plan.stale",
					"plan_digest_mismatch",
					"revalidation_failed",
					"plan_context_drift",
					"policy.source_unsupported",
					"usage.invalid_argument",
					"usage.invalid_target",
					"usage.missing_argument",
					"usage.unknown_flag",
					"usage.conflict",
					"Unicode Cc/Cf",
					"invalid UTF-8",
					"too_many_values",
					"value_bytes_exceeded",
					"value_index",
					"1024",
					"64 KiB",
					"256",
					"16384",
					"262144",
					"131072",
					"16 MiB",
					"4 MiB",
					"64/256/4096",
					"67108864",
					"metadata.stale",
					"remove.include_foreign",
					"remove.include_optional",
					"remove.hold_excluded",
					"remove.backup_files",
					"pscku: warning: <message> [<code>]",
					"using existing sync databases; orphan classification may be stale; refresh is never automatic",
					"--include-foreign allows removal of foreign packages",
					"--include-optional allows removal of optional dependencies",
					"one or more dependency packages matching HoldPkg were protected",
					"modified backup files may be saved as .pacsave during removal",
					"orphans",
					"plan_digest",
					"freshness",
					"no_op",
					"fetched_at",
					"age_seconds",
					"clock rollback",
					"protected (0):",
					"no orphan candidates; nothing to remove",
					"command.start",
					"transaction.start",
					"transaction.finish",
					"command.finish",
					`operation:"remove"`,
					`backend:"pacman"`,
					"target_count",
					"schema_version",
					"redaction_version",
					"MaxAttributes",
					"pscku-helper",
					"full-upgrade",
					"pacman -R --color never --",
					"internal/orphan",
					"internal/orphanacq",
					"internal/pacparse",
					"internal/pacman/limited_runner.go",
					"internal/plannerbridge",
					"internal/app/orphans.go",
					"internal/cliargs",
					"internal/officialsearch",
					"internal/orphans",
					"internal/app/external_v02_contract_test.go",
					"0.4-1",
					"0.5.0-dev",
					"PSCKU_VERSION=0.5.0",
					"make test",
					"make vet",
					"make fmt-check",
					"make build",
					"make release",
					"make clean",
					"gofmt -l",
					"go vet ./...",
					"go test -count=1 ./...",
					"go test -race -count=1 ./...",
					"env -u PSCKU_VERSION make release",
					"sha256sum -c SHA256SUMS",
					"./dist/pscku --version",
					"./dist/pscku --json version",
					"Verification observed for this release",
					"Final tagged-tree verification",
					"What was not verified here",
					"Known limitations in v0.5.0",
					"real root",
					"helper",
					"pacman package transaction",
					"live AUR/network",
					"native Linux/arm64 runtime",
					"Go 1.23",
					"push, publish, deploy, or signing",
					"v0.4.0.md",
					"v0.3.0.md",
					"v0.2.0.md",
					"v0.1.0.md",
					"../design/orphans-cli-v0.5.md",
					"../design/orphans-architecture-v0.5.md",
					"../design/orphans-test-v0.5.md",
					"../design/orphans-audit-resolutions-v0.5.md",
					"../design/orphans-release-v0.5.md",
					"../usage.md",
					"../../CHANGELOG.md",
					"d65f95fbc82a4248b183f4c796727cef6f85402c",
					"1..18 decimal digits",
					"1..32 bytes",
					"MaxDependencyMatchWork",
					"MaxRelationEntriesTotal",
					"ErrStrictSyntax",
					"consent.required",
					"self-reference",
					"Residual upstream race",
					"recycled PID/PGID",
					"scratch annotated",
				},
				absent: []string{
					"internal/e2e/external_v02_contract_test.go",
					"331ecfc22d7516e03070fa80146151d23d6b237e",
					"c7d1e401ed8b9f27347ed8160927c13060c43419",
					"b9dbb31751f50baa40d43c6d8903004af8adf0cec7cbe2d4eaa9403461f45df4",
					"8379450e2615d2b42dbbab0a5804189bcccbfc6d7741c209c8eae386b2e97e08",
					"c18bd8051e43583f709384b7ce9d134cf5b2ca6e6d37c167cfb580fc78902275",
					"6b39a872b6d9089052c74ac8182deb2b6cf6bae30cf8c6bda244f0d996d85d94",
					"1..32 decimal digits",
					"1..32 digits",
					"1..32 bytes decimal digits",
					"created by the release finalization task",
				},
			},
			{
				path: "CHANGELOG.md",
				required: []string{
					"[`docs/release/v0.5.0.md`](docs/release/v0.5.0.md)",
					"[`docs/release/v0.4.0.md`](docs/release/v0.4.0.md)",
					"[`docs/release/v0.3.0.md`](docs/release/v0.3.0.md)",
					"[`docs/release/v0.2.0.md`](docs/release/v0.2.0.md)",
					"[`docs/release/v0.1.0.md`](docs/release/v0.1.0.md)",
					"## [0.5.0]",
					"## [0.4.0]",
					"## [0.3.0]",
					"## [0.2.0]",
					"## [0.1.0]",
					"### Components",
					"### Additive error codes and schema",
					"### Behavior change",
					"### Compatibility notes",
					"### Verification observed on code commit",
					"### Known limitations",
					"remove --orphans",
					"--include-foreign",
					"--include-optional",
					"--keep",
					"per-invocation",
					"pacman -Qii --color never",
					"pacman -Slq --color never",
					"pacmanconf.LoadStrict",
					"preflight",
					"policy.root_execution_denied",
					`{"command":"remove"}`,
					"policy.root_override_denied",
					`{"operation":"remove","reason":"alternate_root_unsupported"}`,
					"No new canonical error codes are added",
					"additive CLI error reason/detail mappings",
					"warning codes",
					"no logging schema/events/fields change",
					"schema_version",
					"redaction_version",
					"MaxAttributes",
					`"1"`,
					"internal/orphan",
					"internal/orphanacq",
					"internal/pacman/limited_runner.go",
					"internal/plannerbridge",
					"internal/app/orphans.go",
					"internal/officialsearch",
					"internal/orphans",
					"0.5.0-dev",
					"PSCKU_VERSION=0.5.0",
					"internal/app/external_v02_contract_test.go",
					"0.4-1",
					"docs/release/v0.4.0.md",
					"docs/release/v0.5.0.md",
					"d65f95fbc82a4248b183f4c796727cef6f85402c",
					"1..18 decimal digits",
					"1..32 bytes",
					"MaxDependencyMatchWork",
					"self-reference",
					"Residual upstream race",
					"recycled PID/PGID",
				},
				absent: []string{
					"internal/e2e/external_v02_contract_test.go",
					"331ecfc22d7516e03070fa80146151d23d6b237e",
					"c7d1e401ed8b9f27347ed8160927c13060c43419",
					"b9dbb31751f50baa40d43c6d8903004af8adf0cec7cbe2d4eaa9403461f45df4",
					"8379450e2615d2b42dbbab0a5804189bcccbfc6d7741c209c8eae386b2e97e08",
					"c18bd8051e43583f709384b7ce9d134cf5b2ca6e6d37c167cfb580fc78902275",
					"6b39a872b6d9089052c74ac8182deb2b6cf6bae30cf8c6bda244f0d996d85d94",
					"1..32 decimal digits",
					"1..32 digits",
					"1..32 bytes decimal digits",
					"created by the release finalization task",
				},
			},
			{
				path: "README.md",
				required: []string{
					"v0.5.0",
					"docs/release/v0.5.0.md",
					"docs/release/v0.4.0.md",
					"remove --orphans",
					"--include-foreign",
					"--include-optional",
					"--keep",
					"pacmanconf.LoadStrict",
					"pacman -Qii --color never",
					"pacman -Slq --color never",
					"docs/design/orphans-cli-v0.5.md",
					"docs/design/orphans-architecture-v0.5.md",
					"docs/design/orphans-test-v0.5.md",
					"docs/design/orphans-audit-resolutions-v0.5.md",
					"0.5.0-dev",
					"PSCKU_VERSION=0.5.0",
					"unchanged",
					"policy.root_execution_denied",
					"policy.root_override_denied",
					"GPL-2.0-only",
					"[`LICENSE`](LICENSE)",
				},
				absent: []string{
					"internal/e2e/external_v02_contract_test.go",
				},
			},
			{
				path: "docs/usage.md",
				required: []string{
					"# pscku v0.5 usage guide",
					"v0.5.0",
					"release/v0.5.0.md",
					"remove --orphans",
					"--include-foreign",
					"--include-optional",
					"--keep",
					"pacman -Qii --color never",
					"pacman -Slq --color never",
					"pacmanconf.LoadStrict",
					"ALPM_DB_VERSION",
					"policy.root_execution_denied",
					`{"command":"remove"}`,
					"policy.root_override_denied",
					`{"operation":"remove","reason":"alternate_root_unsupported"}`,
					"usage.unsupported_flag",
					"config.syntax",
					"config.unreadable",
					"plan.stale",
					"metadata.stale",
					"remove.include_foreign",
					"remove.include_optional",
					"remove.hold_excluded",
					"remove.backup_files",
					"pscku: warning: <message> [<code>]",
					"protected (0):",
					"no orphan candidates; nothing to remove",
					"remove --orphans plan <plan_digest>",
					"0.5.0-dev",
					"PSCKU_VERSION=0.5.0",
					"design/orphans-cli-v0.5.md",
					"design/orphans-architecture-v0.5.md",
					"design/orphans-test-v0.5.md",
					"design/orphans-audit-resolutions-v0.5.md",
					"Security guarantees and v0.5 limitations",
					"#remove---orphans",
					"1..18 decimal digits",
					"1..32 bytes",
					"MaxDependencyMatchWork",
					"67108864",
					"ErrStrictSyntax",
					"Residual upstream race",
				},
				absent: []string{
					"internal/e2e/external_v02_contract_test.go",
					"1..32 decimal digits",
					"1..32 digits",
					"1..32 bytes decimal digits",
				},
			},
			{
				path: "docs/design/orphans-cli-v0.5.md",
				required: []string{
					"# pscku v0.5 orphan-removal CLI/UX contract",
					"remove --orphans",
					"--include-foreign",
					"--include-optional",
					"--keep",
					"pacman -Qii --color never",
					"pacman -Slq --color never",
					"pacmanconf.LoadStrict",
					"policy.root_execution_denied",
					`{"command":"remove"}`,
					"policy.root_override_denied",
					`{"operation":"remove","reason":"alternate_root_unsupported"}`,
					"pscku: warning: <message> [<code>]",
					"orphans-audit-resolutions-v0.5.md",
					"internal/orphans",
					"1024",
					"64 KiB",
					"256",
					"MaxDependencyMatchWork",
					"MaxRelationEntriesTotal",
					"ErrStrictSyntax",
					"1..18 decimal digits",
					"1..32 bytes",
				},
				absent: []string{
					"internal/e2e/external_v02_contract_test.go",
					"1..32 decimal digits",
					"1..32 digits",
					"1..32 bytes decimal digits",
				},
			},
			{
				path: "docs/design/orphans-architecture-v0.5.md",
				required: []string{
					"# pscku v0.5 orphan-removal architecture and algorithm contract",
					"internal/orphan",
					"internal/orphanacq",
					"internal/pacparse",
					"internal/pacman/limited_runner.go",
					"internal/plannerbridge",
					"internal/app/orphans.go",
					"internal/officialsearch",
					"internal/orphans",
					"LimitedExecRunner",
					"LoadStrict",
					"ParseQii",
					"ParseNameList",
					"pacman -Qii --color never",
					"pacman -Slq --color never",
					"policy.root_execution_denied",
					"policy.root_override_denied",
					"orphans-audit-resolutions-v0.5.md",
					"MaxDependencyMatchWork",
					"MaxRelationEntriesTotal",
					"1..18 ASCII decimal digits",
					"Residual upstream race",
				},
				absent: []string{
					"internal/e2e/external_v02_contract_test.go",
					"1..32 decimal digits",
					"1..32 digits",
					"1..32 bytes decimal digits",
				},
			},
			{
				path: "docs/design/orphans-test-v0.5.md",
				required: []string{
					"# pscku v0.5 orphan-removal deterministic test strategy",
					"TestV05OrphansReleaseDocsVersion",
					"internal/e2e/orphans_release_test.go",
					"internal/app/external_v02_contract_test.go",
					"0.4-1",
					"internal/orphans",
					"internal/officialsearch",
					"config-path seam",
					"orphans-audit-resolutions-v0.5.md",
					"perf_audit_fixes_test.go",
					"MaxDependencyMatchWork",
					"1..18 ASCII decimal digits",
				},
				absent: []string{
					"1..32 decimal digits",
					"1..32 digits",
					"1..32 bytes decimal digits",
					"created by the release finalization task",
					"pending finalization",
				},
			},
			{
				path: "docs/design/orphans-audit-resolutions-v0.5.md",
				required: []string{
					"# pscku v0.5 orphan-removal audit resolutions (normative appendix)",
					"internal/orphan",
					"internal/orphanacq",
					"internal/pacparse",
					"internal/pacman/limited_runner.go",
					"internal/plannerbridge",
					"internal/app/orphans.go",
					"internal/officialsearch",
					"internal/orphans",
					"internal/app/external_v02_contract_test.go",
					"0.4-1",
					"policy.root_execution_denied",
					"policy.root_override_denied",
					"pacman -Qii --color never",
					"pacman -Slq --color never",
					"MaxDependencyMatchWork",
					"1..18 ASCII decimal digits",
					"d65f95fbc82a4248b183f4c796727cef6f85402c",
					"self-reference",
				},
				absent: []string{
					"1..32 decimal digits",
					"1..32 digits",
					"1..32 bytes decimal digits",
					"created by the release finalization task",
				},
			},
			{
				path: "docs/design/orphans-release-v0.5.md",
				required: []string{
					"Finalization status",
					"remove --orphans",
					"internal/orphan",
					"internal/orphanacq",
					"internal/pacman/limited_runner.go",
					"internal/officialsearch",
					"internal/orphans",
					"internal/app/external_v02_contract_test.go",
					"0.4-1",
					"pacmanconf.LoadStrict",
					"policy.root_execution_denied",
					"policy.root_override_denied",
					"0.5.0-dev",
					"PSCKU_VERSION=0.5.0",
					"docs/release/v0.5.0.md",
					"orphans-audit-resolutions-v0.5.md",
					"MaxDependencyMatchWork",
					"1..18 ASCII decimal digits",
					"d65f95fbc82a4248b183f4c796727cef6f85402c",
					"self-reference",
				},
				absent: []string{
					"internal/e2e/external_v02_contract_test.go",
					"pending the separate finalization task",
					"pending separate finalization task",
					"pending finalization",
					"not created or updated yet",
					"1..32 decimal digits",
					"1..32 digits",
					"1..32 bytes decimal digits",
					"created by the release finalization task",
					"nonexistent nonexistent",
				},
			},
			{
				path: "docs/design/cli-contract.md",
				required: []string{
					"**v0.5.0 implementation notes:**",
					"remove --orphans",
					"policy.root_execution_denied",
					`{"command":"remove"}`,
					"policy.root_override_denied",
					`{"operation":"remove","reason":"alternate_root_unsupported"}`,
					"pacmanconf.LoadStrict",
					"pacman -Qii --color never",
					"pacman -Slq --color never",
					"orphans-audit-resolutions-v0.5.md",
					"usage.unsupported_flag",
					"--keep",
					"1024",
					"MaxDependencyMatchWork",
					"1..18 ASCII decimal digits",
					"ErrStrictSyntax",
				},
				absent: []string{
					"internal/e2e/external_v02_contract_test.go",
					"1..32 decimal digits",
					"1..32 digits",
					"1..32 bytes decimal digits",
				},
			},
			{
				path: "docs/design/security-model.md",
				required: []string{
					"**v0.5.0 implementation notes:**",
					"remove --orphans",
					"policy.root_execution_denied",
					`{"command":"remove"}`,
					"policy.root_override_denied",
					`{"operation":"remove","reason":"alternate_root_unsupported"}`,
					"Orphan-only v0.5 supersession",
					"v0.5 orphan-only supersession",
					"orphans-audit-resolutions-v0.5.md",
					"pscku: warning: <message> [<code>]",
					"MaxDependencyMatchWork",
					"1..18 decimal digits",
					"1..32 bytes",
					"Residual upstream race",
				},
				absent: []string{
					"internal/e2e/external_v02_contract_test.go",
					"1..32 decimal digits",
					"1..32 digits",
					"1..32 bytes decimal digits",
				},
			},
			{
				path: "docs/design/transaction-planner.md",
				required: []string{
					"**v0.5.0 implementation notes:**",
					"internal/plannerbridge",
					"internal/orphan",
					"internal/orphanacq",
					"`--recursive`/`--no-save` remain deferred",
					"fixed helper is unchanged",
					"logging schema/events are unchanged",
					"Historical v0.2/v0.3/v0.4 text and the document body below remain preserved",
					"orphans-audit-resolutions-v0.5.md",
				},
				absent: []string{
					"internal/e2e/external_v02_contract_test.go",
				},
			},
		}

		for _, check := range checks {
			content := v05ReleaseReadFile(t, filepath.Join(root, filepath.FromSlash(check.path)))
			v05ReleaseRequireTokens(t, check.path, content, check.required...)
			v05ReleaseRequireAbsent(t, check.path, content, check.absent...)
		}

		changelog := v05ReleaseReadFile(t, filepath.Join(root, "CHANGELOG.md"))
		idx050 := strings.Index(changelog, "\n## [0.5.0]\n")
		idx040 := strings.Index(changelog, "\n## [0.4.0]\n")
		if idx050 < 0 || idx040 < 0 || idx050 >= idx040 {
			t.Fatalf("CHANGELOG.md ordering invalid: ## [0.5.0] index=%d ## [0.4.0] index=%d", idx050, idx040)
		}

		researchLines := strings.Split(v05ReleaseReadFile(t, filepath.Join(root, "docs", "research", "remove-orphans.md")), "\n")
		if len(researchLines) < 4 {
			t.Fatalf("docs/research/remove-orphans.md has too few lines: %d", len(researchLines))
		}
		statusLine := researchLines[2]
		v05ReleaseRequireTokens(t, "docs/research/remove-orphans.md line 3", statusLine,
			"v0.5.0 implementation status",
			"remove --orphans",
			"--include-foreign",
			"--include-optional",
			"--keep",
			"orphans-audit-resolutions-v0.5.md",
			"CHANGELOG.md",
		)
	})

	t.Run("package layout and unchanged boundaries", func(t *testing.T) {
		requiredPaths := []string{
			"internal/orphan",
			"internal/orphan/select.go",
			"internal/orphan/fnmatch.go",
			"internal/orphan/snapshot.go",
			"internal/orphan/errors.go",
			"internal/orphanacq",
			"internal/orphanacq/acquire.go",
			"internal/orphanacq/preflight.go",
			"internal/orphanacq/errors.go",
			"internal/pacparse/orphan.go",
			"internal/pacman/limited_runner.go",
			"internal/pacmanconf/strict.go",
			"internal/plannerbridge/orphans.go",
			"internal/app/orphans.go",
			"internal/cliargs",
			"internal/app",
			"internal/officialsearch/official.go",
			"cmd/pscku",
			"cmd/pscku-helper",
		}
		for _, rel := range requiredPaths {
			path := filepath.Join(root, filepath.FromSlash(rel))
			if _, err := os.Stat(path); err != nil {
				t.Errorf("required package layout path %s: %v", rel, err)
			}
		}

		if _, err := os.Stat(filepath.Join(root, "internal", "orphans")); !os.IsNotExist(err) {
			t.Fatalf("internal/orphans must not exist (stat err=%v)", err)
		}
		for _, top := range []string{"internal", "cmd"} {
			walkErr := filepath.Walk(filepath.Join(root, top), func(path string, info os.FileInfo, err error) error {
				if err != nil {
					return err
				}
				if info.IsDir() {
					if info.Name() == "orphans" && strings.HasSuffix(filepath.ToSlash(path), "/internal/orphans") {
						t.Errorf("forbidden internal/orphans directory exists at %s", path)
					}
					return nil
				}
				if !strings.HasSuffix(info.Name(), ".go") {
					return nil
				}
				data, readErr := os.ReadFile(path)
				if readErr != nil {
					return readErr
				}
				forbiddenImport := "\"pscku/internal/" + "orphans\""
				if strings.Contains(string(data), forbiddenImport) {
					t.Errorf("%s imports forbidden pscku/internal/orphans", path)
				}
				return nil
			})
			if walkErr != nil {
				t.Fatalf("walk %s for forbidden package references: %v", top, walkErr)
			}
		}

		// internal/officialsearch is unchanged from v0.4.0: exact files, exact
		// digests, and no orphan acquisition/parsing additions.
		officialDir := filepath.Join(root, "internal", "officialsearch")
		entries, err := os.ReadDir(officialDir)
		if err != nil {
			t.Fatalf("read internal/officialsearch: %v", err)
		}
		var gotNames []string
		for _, entry := range entries {
			if !entry.IsDir() {
				gotNames = append(gotNames, entry.Name())
			}
		}
		sort.Strings(gotNames)
		wantNames := []string{"official.go", "official_test.go", "regression_test.go"}
		if strings.Join(gotNames, ",") != strings.Join(wantNames, ",") {
			t.Fatalf("internal/officialsearch files = %v, want %v", gotNames, wantNames)
		}
		wantHashes := map[string]string{
			"official.go":        "7499cb0cfeb0ba6619af7bd4d6e5b2ee47ddf139d93d5a11e352557dad6098b1",
			"official_test.go":   "a0e49edc488bc1ce605381aca59ac30ef82110b26545a517665d2fc0e0e21919",
			"regression_test.go": "2d09139fb3429c85f83a580ac2ad103d25673f757543966d27a79d66f9680926",
		}
		for _, name := range wantNames {
			data, readErr := os.ReadFile(filepath.Join(officialDir, name))
			if readErr != nil {
				t.Fatalf("read internal/officialsearch/%s: %v", name, readErr)
			}
			sum := sha256.Sum256(data)
			if got := hex.EncodeToString(sum[:]); got != wantHashes[name] {
				t.Errorf("internal/officialsearch/%s digest = %s, want unchanged %s", name, got, wantHashes[name])
			}
			content := string(data)
			v05ReleaseRequireAbsent(t, "internal/officialsearch/"+name, content,
				`"pscku/internal/orphan"`,
				"pscku/internal/orphanacq",
				"ParseQii",
				"ParseNameList",
				"LimitedExecRunner",
				"LoadStrict",
			)
		}
	})

	t.Run("corrected external contract path and fixture", func(t *testing.T) {
		appPath := filepath.Join(root, "internal", "app", "external_v02_contract_test.go")
		content := v05ReleaseReadFile(t, appPath)
		v05ReleaseRequireTokens(t, "internal/app/external_v02_contract_test.go", content,
			`"dup 0.4-1\n"`,
			`"0.4-1"`,
			"installed_version",
		)
		if count := strings.Count(content, "0.4-1"); count < 2 {
			t.Fatalf("internal/app/external_v02_contract_test.go contains %d occurrences of 0.4-1, want at least 2", count)
		}
		if _, err := os.Stat(filepath.Join(root, "internal", "e2e", "external_v02_contract_test.go")); !os.IsNotExist(err) {
			t.Fatalf("nonexistent e2e external-contract path unexpectedly exists (err=%v)", err)
		}

		allowedExplanatory := map[string]bool{
			"docs/design/orphans-audit-resolutions-v0.5.md": true,
			"docs/design/orphans-test-v0.5.md":              true,
		}
		for _, rel := range v05ReleaseChangedDocs {
			content := v05ReleaseReadFile(t, filepath.Join(root, filepath.FromSlash(rel)))
			if strings.Contains(content, "internal/e2e/external_v02_contract_test.go") {
				if !allowedExplanatory[rel] {
					t.Errorf("%s references nonexistent internal/e2e/external_v02_contract_test.go", rel)
				} else if !strings.Contains(strings.ToLower(content), "nonexistent") {
					t.Errorf("%s mentions internal/e2e/external_v02_contract_test.go without marking it nonexistent", rel)
				}
			}
		}
		for _, rel := range []string{
			"docs/release/v0.5.0.md",
			"CHANGELOG.md",
			"docs/design/orphans-release-v0.5.md",
			"docs/design/orphans-test-v0.5.md",
		} {
			content := v05ReleaseReadFile(t, filepath.Join(root, filepath.FromSlash(rel)))
			v05ReleaseRequireTokens(t, rel, content,
				"internal/app/external_v02_contract_test.go",
				"0.4-1",
			)
		}
	})

	t.Run("markdown relative links and anchors resolve", func(t *testing.T) {
		total := 0
		var errors []string
		for _, rel := range v05ReleaseChangedDocs {
			docPath := filepath.Join(root, filepath.FromSlash(rel))
			content := v05ReleaseReadFile(t, docPath)
			links := v05ReleaseRelativeLinks(content)
			for _, target := range links {
				total++
				if reason := v05ReleaseCheckLink(root, docPath, target); reason != "" {
					errors = append(errors, rel+" -> "+target+": "+reason)
				}
			}
		}
		if len(errors) > 0 {
			t.Fatalf("relative link/anchor check failed (%d errors across %d links):\n%s", len(errors), total, strings.Join(errors, "\n"))
		}
		t.Logf("checked %d relative links/anchors across %d changed docs; 0 errors", total, len(v05ReleaseChangedDocs))
	})
}

var (
	v05ReleaseFenceRe   = regexp.MustCompile("(?s)```.*?```")
	v05ReleaseInlineRe  = regexp.MustCompile("`[^`\\n]*`")
	v05ReleaseLinkRe    = regexp.MustCompile(`\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)`)
	v05ReleaseSchemeRe  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	v05ReleaseHeadingRe = regexp.MustCompile(`^\s{0,3}#{1,6}\s+(.*?)\s*#*\s*$`)
)

func v05ReleaseRelativeLinks(content string) []string {
	content = v05ReleaseFenceRe.ReplaceAllString(content, "")
	content = v05ReleaseInlineRe.ReplaceAllString(content, "")
	matches := v05ReleaseLinkRe.FindAllStringSubmatch(content, -1)
	targets := make([]string, 0, len(matches))
	for _, match := range matches {
		target := match[1]
		if strings.HasPrefix(target, "<") && strings.HasSuffix(target, ">") && len(target) >= 2 {
			target = target[1 : len(target)-1]
		}
		if target == "" || strings.HasPrefix(target, "//") || v05ReleaseSchemeRe.MatchString(target) {
			continue
		}
		targets = append(targets, target)
	}
	return targets
}

func v05ReleaseCheckLink(root, docPath, target string) string {
	pathPart := target
	fragment := ""
	if idx := strings.Index(target, "#"); idx >= 0 {
		pathPart = target[:idx]
		fragment = target[idx+1:]
	}
	if pathPart == "" {
		if fragment == "" {
			return "empty anchor target"
		}
		if anchors, err := v05ReleaseAnchors(docPath); err != nil {
			return err.Error()
		} else if !anchors[fragment] {
			return "missing self anchor #" + fragment
		}
		return ""
	}
	resolved := filepath.Clean(filepath.Join(filepath.Dir(docPath), filepath.FromSlash(pathPart)))
	if _, err := os.Stat(resolved); err != nil {
		return "missing file target " + filepath.ToSlash(resolved)
	}
	if fragment != "" && strings.HasSuffix(strings.ToLower(pathPart), ".md") {
		anchors, err := v05ReleaseAnchors(resolved)
		if err != nil {
			return err.Error()
		}
		if !anchors[fragment] {
			return "missing anchor #" + fragment
		}
	}
	return ""
}

func v05ReleaseAnchors(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	content := v05ReleaseFenceRe.ReplaceAllString(string(data), "")
	anchors := map[string]bool{}
	for _, line := range strings.Split(content, "\n") {
		match := v05ReleaseHeadingRe.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		anchors[v05ReleaseSlug(match[1])] = true
	}
	return anchors, nil
}

func v05ReleaseSlug(heading string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(heading)) {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), r == '_', r == '-':
			b.WriteRune(r)
		case unicode.IsSpace(r):
			b.WriteByte('-')
		}
	}
	return b.String()
}
