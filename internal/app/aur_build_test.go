package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"pscku/internal/aur"
	"pscku/internal/aurreview"
	"pscku/internal/buildsandbox"
	"pscku/internal/opsjournal"
)

func satisfiedHostInstalled() map[string]string {
	return map[string]string{
		"checktool-1.0-1": "%NAME%\nchecktool\n\n%VERSION%\n1.0-1\n",
		"glibc-2.39-1":    "%NAME%\nglibc\n\n%VERSION%\n2.39-1\n",
		"make-4.4-1":      "%NAME%\nmake\n\n%VERSION%\n4.4-1\n",
	}
}

func approvalFilesFromFakeTree(files map[string]fakeGitFile) []aurreview.File {
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	out := make([]aurreview.File, 0, len(paths))
	for _, path := range paths {
		file := files[path]
		out = append(out, aurreview.File{
			Path:   path,
			Mode:   file.mode,
			SHA256: aurreview.HashBytes(file.content),
		})
	}
	return out
}

func saveBuildApproval(t *testing.T, e *testEnv, pkgbase, commit string, files map[string]fakeGitFile) *aurreview.Approval {
	t.Helper()
	approval, err := aurreview.NewApproval(pkgbase, commit, approvalFilesFromFakeTree(files), fixedNow)
	if err != nil {
		t.Fatalf("new approval: %v", err)
	}
	store := aurreview.NewStore(stateApprovalsDir(e), e.deps.Now)
	saved, err := store.Save(context.Background(), approval)
	if err != nil {
		t.Fatalf("save approval: %v", err)
	}
	return saved
}

func newAURBuildEnv(t *testing.T, commits map[string]map[string]fakeGitFile, head string) (*testEnv, *fakeGitRunner, *fakeBuildRunner, *fakeHostProbe) {
	t.Helper()
	e := newTestEnv(t)
	setAURResolve(e, map[string]string{"foo": "foo"})
	git := newFakeGitRunner(commits, head)
	e.deps.GitRunner = git
	runner, probe := installFakeBuildDeps(e)
	probe.setInstalled(satisfiedHostInstalled())
	return e, git, runner, probe
}

func writeFakeArtifact(runner *fakeBuildRunner, filename string, content []byte) {
	runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
		if err := os.WriteFile(filepath.Join(inv.OutputDir, filename), content, 0o600); err != nil {
			return buildsandbox.BuildResult{}, err
		}
		return buildsandbox.BuildResult{}, nil
	}
}

func aurArgsContain(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func TestAURBuildSuccessAfterReviewApproval(t *testing.T) {
	files := standardReviewFiles()
	artifactContent := []byte("fake package artifact bytes")
	git := newFakeGitRunner(map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	e := newTestEnv(t)
	e.enableTTY()
	e.setStdin("approve\n")
	setAURResolve(e, map[string]string{"foo": "foo"})
	e.deps.GitRunner = git
	runner, probe := installFakeBuildDeps(e)
	probe.setInstalled(satisfiedHostInstalled())

	// Approve the exact commit through the strict review workflow.
	if code, _, errOut := e.run("--json", "aur", "review", "foo"); code != 0 {
		t.Fatalf("review exit=%d stderr=%s", code, errOut)
	}
	if _, err := os.Lstat(approvalFilePath(e, "foo", testCommitA)); err != nil {
		t.Fatalf("review approval missing: %v", err)
	}

	writeFakeArtifact(runner, "foo-1.0-1-x86_64.pkg.tar.zst", artifactContent)
	before := tempEntriesPrefix(t, aurBuildTempParentPattern)
	code, out, errOut := e.run("--json", "aur", "build", "foo")
	if code != 0 {
		t.Fatalf("aur build exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if env["command"] != "aur.build" || env["ok"] != true {
		t.Fatalf("aur build envelope = %v", env)
	}
	data := env["data"].(map[string]any)
	wantKey := aurreview.ApprovalKey("foo", testCommitA)
	if data["pkgbase"] != "foo" || data["commit"] != testCommitA || data["approval"] != wantKey {
		t.Fatalf("aur build data = %v", data)
	}
	artifacts, ok := data["artifacts"].([]any)
	if !ok || len(artifacts) != 1 {
		t.Fatalf("artifacts = %v", data["artifacts"])
	}
	artifact := artifacts[0].(map[string]any)
	if artifact["filename"] != "foo-1.0-1-x86_64.pkg.tar.zst" ||
		artifact["sha256"] != aurreview.HashBytes(artifactContent) ||
		artifact["size"] != float64(len(artifactContent)) {
		t.Fatalf("artifact = %v", artifact)
	}

	calls := runner.recorded()
	if len(calls) != 1 {
		t.Fatalf("build runner calls = %d, want 1", len(calls))
	}
	inv := calls[0]
	if inv.NetworkEnabled {
		t.Fatalf("network unexpectedly enabled without --allow-network")
	}
	if !aurArgsContain(inv.Args, "--unshare-net") {
		t.Fatalf("network-disabled invocation missing --unshare-net: %v", inv.Args)
	}
	for _, forbidden := range []string{"--install", "--syncdeps", "--noconfirm", "--skipinteg"} {
		if aurArgsContain(inv.Args, forbidden) {
			t.Fatalf("build invocation leaked forbidden arg %q: %v", forbidden, inv.Args)
		}
	}
	if inv.OutputDir == "" || inv.WorkspaceDir == "" {
		t.Fatalf("invocation missing dirs: %+v", inv)
	}
	if _, err := os.Lstat(filepath.Dir(inv.OutputDir)); !os.IsNotExist(err) {
		t.Fatalf("build temp parent not cleaned up: %v", err)
	}
	assertNoNewTempEntries(t, aurBuildTempParentPattern, before)

	if e.elev.callCount() != 0 || e.runner.callCount() != 0 {
		t.Fatalf("aur build invoked elevation or pacman: elev=%d pacman=%d", e.elev.callCount(), e.runner.callCount())
	}
	if probe.totalCalls() == 0 {
		t.Fatalf("preflight host probes were not used")
	}
	if _, err := os.Lstat(filepath.Join(e.root, "state", "pscku", "v1", "consents")); !os.IsNotExist(err) {
		t.Fatalf("build without --allow-network wrote consent state: %v", err)
	}
}

func TestAURBuildHumanSummary(t *testing.T) {
	files := standardReviewFiles()
	e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	if _, err := os.Stat(approvalFilePath(e, "foo", testCommitA)); err == nil {
		t.Fatal("unexpected approval before helper")
	}
	saveBuildApproval(t, e, "foo", testCommitA, files)
	content := []byte("artifact")
	writeFakeArtifact(runner, "foo-1.0-1-x86_64.pkg.tar.zst", content)
	code, out, errOut := e.run("aur", "build", "foo")
	if code != 0 {
		t.Fatalf("human aur build exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{
		"Built foo at " + testCommitA,
		"Approval: " + aurreview.ApprovalKey("foo", testCommitA),
		"Artifact: foo-1.0-1-x86_64.pkg.tar.zst",
		"sha256 " + aurreview.HashBytes(content),
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("human build output missing %q: %q", want, out)
		}
	}
}

func TestAURBuildConfigPolicyBeforeCalls(t *testing.T) {
	cases := []struct {
		name       string
		buildCfg   string
		offlineArg bool
		wantExit   int
		wantCode   string
	}{
		{"nspawn backend", `{"backend":"nspawn"}`, false, 3, "sandbox.unavailable"},
		{"podman backend", `{"backend":"podman"}`, false, 3, "sandbox.unavailable"},
		{"network true", `{"network":true}`, false, 5, "policy.refused"},
		{"install after build", `{"install_after_build":true}`, false, 5, "policy.install_after_build_unsupported"},
		{"invalid backend enum", `{"backend":"docker"}`, false, 3, "config.enum"},
		{"wrong network type", `{"network":"yes"}`, false, 3, "config.type"},
		{"unknown build key", `{"disable_sandbox":true}`, false, 3, "config.unknown_key"},
		{"config gate precedes offline", `{"network":true}`, true, 5, "policy.refused"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := standardReviewFiles()
			e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
			writeAURConfig(t, e, tc.buildCfg)
			argv := []string{"--json"}
			if tc.offlineArg {
				argv = append(argv, "--offline")
			}
			argv = append(argv, "aur", "build", "foo")
			code, out, errOut := e.run(argv...)
			if code != tc.wantExit {
				t.Fatalf("exit=%d want %d stderr=%s", code, tc.wantExit, errOut)
			}
			env := decodeEnvelope(t, out)
			if c := envelopeErrorCode(t, env); c != tc.wantCode {
				t.Fatalf("code=%s want %s", c, tc.wantCode)
			}
			if len(e.aur.infoCalls) != 0 || git.callCount() != 0 || probe.totalCalls() != 0 ||
				runner.callCount() != 0 || e.elev.callCount() != 0 || e.runner.callCount() != 0 {
				t.Fatalf("config refusal invoked external boundary: aur=%d git=%d host=%d build=%d elev=%d pacman=%d",
					len(e.aur.infoCalls), git.callCount(), probe.totalCalls(), runner.callCount(), e.elev.callCount(), e.runner.callCount())
			}
		})
	}
}

func TestAURBuildOfflineAndMissingDependencies(t *testing.T) {
	files := standardReviewFiles()
	t.Run("offline flag", func(t *testing.T) {
		e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, files)
		code, out, errOut := e.run("--json", "--offline", "aur", "build", "foo")
		if code != 3 {
			t.Fatalf("offline build exit=%d want 3 stderr=%s", code, errOut)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "source.unavailable" {
			t.Fatalf("offline build code=%s", c)
		}
		if len(e.aur.infoCalls) != 0 || git.callCount() != 0 || probe.totalCalls() != 0 || runner.callCount() != 0 {
			t.Fatalf("offline build invoked external boundary")
		}
	})

	t.Run("offline config", func(t *testing.T) {
		e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, files)
		writeUserConfig(t, e, `{"schema":"pscku.config.v1","network":{"offline":true}}`)
		code, out, _ := e.run("--json", "aur", "build", "foo")
		if code != 3 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "source.unavailable" {
			t.Fatalf("offline config build code/exit = %d %s", code, out)
		}
		if len(e.aur.infoCalls) != 0 || git.callCount() != 0 || probe.totalCalls() != 0 || runner.callCount() != 0 {
			t.Fatalf("offline config build invoked external boundary")
		}
	})

	t.Run("missing git runner", func(t *testing.T) {
		e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.deps.GitRunner = nil
		code, out, _ := e.run("--json", "aur", "build", "foo")
		if code != 3 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "environment.missing_tool" {
			t.Fatalf("missing git code/exit = %d %s", code, out)
		}
		if len(e.aur.infoCalls) != 0 || probe.totalCalls() != 0 || runner.callCount() != 0 {
			t.Fatalf("missing git runner invoked later boundary")
		}
	})

	t.Run("missing build host", func(t *testing.T) {
		e, git, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.deps.BuildHost = buildsandbox.Host{}
		code, out, _ := e.run("--json", "aur", "build", "foo")
		if code != 3 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "sandbox.unavailable" {
			t.Fatalf("missing host code/exit = %d %s", code, out)
		}
		if len(e.aur.infoCalls) != 0 || git.callCount() != 0 || runner.callCount() != 0 {
			t.Fatalf("missing build host invoked later boundary")
		}
	})

	t.Run("missing build runner", func(t *testing.T) {
		e, git, _, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.deps.BuildRunner = nil
		code, out, _ := e.run("--json", "aur", "build", "foo")
		if code != 3 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "sandbox.unavailable" {
			t.Fatalf("missing runner code/exit = %d %s", code, out)
		}
		if len(e.aur.infoCalls) != 0 || git.callCount() != 0 || probe.totalCalls() != 0 {
			t.Fatalf("missing build runner invoked later boundary")
		}
	})
}

func TestAURBuildApprovalGateBeforeWorkspace(t *testing.T) {
	filesA := standardReviewFiles()
	filesB := testTree(map[string]string{
		".SRCINFO": testSRCINFO,
		"PKGBUILD": "pkgname=foo\npkgver=9.0\n",
	})

	t.Run("missing approval even with commit", func(t *testing.T) {
		e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: filesA}, testCommitA)
		before := tempEntriesPrefix(t, aurBuildTempParentPattern)
		for _, argv := range [][]string{
			{"--json", "aur", "build", "foo"},
			{"--json", "aur", "build", "foo", "--commit", testCommitA},
		} {
			code, out, errOut := e.run(argv...)
			if code != 5 {
				t.Fatalf("%v exit=%d want 5 stderr=%s", argv, code, errOut)
			}
			env := decodeEnvelope(t, out)
			if c := envelopeErrorCode(t, env); c != "review.required" {
				t.Fatalf("%v code=%s", argv, c)
			}
			diags := envelopeDiagnostics(t, env)
			if len(diags) != 1 || diags[0]["code"] != "planner.review.required" {
				t.Fatalf("%v diagnostics = %v", argv, diags)
			}
			if probe.totalCalls() != 0 || runner.callCount() != 0 ||
				e.elev.callCount() != 0 || e.runner.callCount() != 0 {
				t.Fatalf("%v ran preflight/build/elevation before approval gate", argv)
			}
			if _, err := os.Lstat(stateApprovalsDir(e)); !os.IsNotExist(err) {
				t.Fatalf("%v created approvals state: %v", argv, err)
			}
			assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
		}
	})

	t.Run("mismatched approval tree", func(t *testing.T) {
		e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: filesA}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, filesA)
		git.setCommit(testCommitA, filesB)
		before := tempEntriesPrefix(t, aurBuildTempParentPattern)
		code, out, errOut := e.run("--json", "aur", "build", "foo")
		if code != 5 {
			t.Fatalf("mismatched approval exit=%d want 5 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "verification.failed" {
			t.Fatalf("mismatched approval code=%s", c)
		}
		diags := envelopeDiagnostics(t, env)
		if len(diags) != 1 || diags[0]["code"] != "planner.review.invalid_approval" {
			t.Fatalf("mismatched approval diagnostics = %v", diags)
		}
		if probe.totalCalls() != 0 || runner.callCount() != 0 {
			t.Fatalf("mismatched approval reached preflight/build")
		}
		assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
	})

	t.Run("corrupt approval record", func(t *testing.T) {
		e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: filesA}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, filesA)
		path := approvalFilePath(e, "foo", testCommitA)
		if err := os.WriteFile(path, []byte("not-json"), 0o600); err != nil {
			t.Fatalf("corrupt approval: %v", err)
		}
		code, out, _ := e.run("--json", "aur", "build", "foo")
		if code != 5 {
			t.Fatalf("corrupt approval exit=%d want 5", code)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "verification.failed" {
			t.Fatalf("corrupt approval code=%s", c)
		}
		diags := envelopeDiagnostics(t, env)
		if len(diags) != 1 || diags[0]["code"] != "planner.review.invalid_approval" {
			t.Fatalf("corrupt approval diagnostics = %v", diags)
		}
		if probe.totalCalls() != 0 || runner.callCount() != 0 {
			t.Fatalf("corrupt approval reached preflight/build")
		}
	})

	t.Run("missing approval for different explicit commit", func(t *testing.T) {
		e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{
			testCommitA: filesA,
			testCommitB: filesA,
		}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, filesA)
		code, out, _ := e.run("--json", "aur", "build", "foo", "--commit", testCommitB)
		if code != 5 {
			t.Fatalf("missing approval commit B exit=%d want 5", code)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "review.required" {
			t.Fatalf("missing approval commit B code=%s", c)
		}
		if probe.totalCalls() != 0 || runner.callCount() != 0 {
			t.Fatalf("missing approval commit B reached preflight/build")
		}
	})
}

func TestAURBuildDependencyUnmetDiagnostics(t *testing.T) {
	files := standardReviewFiles()
	e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	saveBuildApproval(t, e, "foo", testCommitA, files)
	probe.setInstalled(map[string]string{})
	before := tempEntriesPrefix(t, aurBuildTempParentPattern)

	code, out, errOut := e.run("--json", "aur", "build", "foo")
	if code != 1 {
		t.Fatalf("dependency unmet exit=%d want 1 stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "build.failed" {
		t.Fatalf("dependency unmet code=%s", c)
	}
	details := envelopeErrorDetails(t, env)
	if details["dependency"] == nil || details["dependency_kind"] == nil || details["pkgbase"] != "foo" {
		t.Fatalf("legacy dependency details missing: %v", details)
	}
	diags := envelopeDiagnostics(t, env)
	if len(diags) != 3 {
		t.Fatalf("dependency diagnostics = %v", diags)
	}
	seen := map[string]string{}
	for _, diag := range diags {
		if diag["code"] != "planner.build.dependency_unmet" {
			t.Fatalf("diagnostic code = %v", diag["code"])
		}
		if msg, _ := diag["message"].(string); msg == "" {
			t.Fatalf("diagnostic missing message: %v", diag)
		}
		if hint, _ := diag["hint"].(string); hint == "" {
			t.Fatalf("diagnostic missing hint: %v", diag)
		}
		dd, ok := diag["details"].(map[string]any)
		if !ok {
			t.Fatalf("diagnostic details = %v", diag)
		}
		dep, _ := dd["dependency"].(string)
		kind, _ := dd["dependency_kind"].(string)
		if dep == "" || dd["pkgbase"] != "foo" || dd["declaring_package"] != "foo" {
			t.Fatalf("diagnostic dependency fields = %v", dd)
		}
		if kind != "build" && kind != "check" {
			t.Fatalf("diagnostic dependency kind = %q", kind)
		}
		seen[dep] = kind
	}
	if seen["glibc"] != "build" || seen["make"] != "build" || seen["checktool"] != "check" {
		t.Fatalf("unmet dependency mapping = %v", seen)
	}
	if runner.callCount() != 0 {
		t.Fatalf("build runner ran despite unmet dependencies")
	}
	if probe.totalCalls() == 0 {
		t.Fatalf("preflight did not run before dependency unmet failure")
	}
	assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
}

func TestAURBuildRunnerAndArtifactErrors(t *testing.T) {
	files := standardReviewFiles()

	t.Run("runner error maps build timeout", func(t *testing.T) {
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, files)
		runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
			return buildsandbox.BuildResult{TimedOut: true}, &buildsandbox.Error{
				Kind:       buildsandbox.ErrBuildFailed,
				Code:       "build.failed",
				Diagnostic: "build.timeout",
				Message:    "sandboxed makepkg build timed out",
				Details:    map[string]string{"reason": "timeout"},
				Err:        errors.New("raw child secret output"),
			}
		}
		before := tempEntriesPrefix(t, aurBuildTempParentPattern)
		code, out, errOut := e.run("--json", "aur", "build", "foo")
		if code != 1 {
			t.Fatalf("runner error exit=%d want 1 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "build.failed" {
			t.Fatalf("runner error code=%s", c)
		}
		if strings.Contains(out+errOut, "raw child secret output") {
			t.Fatalf("runner raw cause leaked: out=%q err=%q", out, errOut)
		}
		details := envelopeErrorDetails(t, env)
		if details["reason"] != "timeout" {
			t.Fatalf("timeout details = %v", details)
		}
		diags := envelopeDiagnostics(t, env)
		if len(diags) != 1 || diags[0]["code"] != "build.timeout" {
			t.Fatalf("timeout diagnostics = %v", diags)
		}
		assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
	})

	t.Run("missing artifacts", func(t *testing.T) {
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, files)
		runner.fn = nil // succeed without writing package output.
		before := tempEntriesPrefix(t, aurBuildTempParentPattern)
		code, out, errOut := e.run("--json", "aur", "build", "foo")
		if code != 1 {
			t.Fatalf("missing artifacts exit=%d want 1 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "build.failed" {
			t.Fatalf("missing artifacts code=%s", c)
		}
		diags := envelopeDiagnostics(t, env)
		if len(diags) != 1 || diags[0]["code"] != "build.output_invalid" {
			t.Fatalf("missing artifacts diagnostics = %v", diags)
		}
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
		assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
	})
}

func TestAURBuildNetworkConsentFlows(t *testing.T) {
	files := standardReviewFiles()

	t.Run("non tty allow network refused", func(t *testing.T) {
		e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, files)
		e.setStdin("y\n")
		before := tempEntriesPrefix(t, aurBuildTempParentPattern)
		code, out, errOut := e.run("--json", "--allow-network", "aur", "build", "foo")
		if code != 5 {
			t.Fatalf("non-TTY allow network exit=%d want 5 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "consent.required" {
			t.Fatalf("non-TTY allow network code=%s", c)
		}
		diags := envelopeDiagnostics(t, env)
		if len(diags) != 1 || diags[0]["code"] != "build.network_approval_required" {
			t.Fatalf("non-TTY allow network diagnostics = %v", diags)
		}
		if strings.Contains(errOut, "[y/N]") {
			t.Fatalf("non-TTY network build wrote prompt: %q", errOut)
		}
		if runner.callCount() != 0 {
			t.Fatalf("non-TTY network build invoked runner")
		}
		if probe.totalCalls() == 0 {
			t.Fatalf("preflight should precede interactive network consent")
		}
		if _, err := os.Lstat(filepath.Join(e.root, "state", "pscku", "v1", "consents")); !os.IsNotExist(err) {
			t.Fatalf("non-TTY network build wrote consent: %v", err)
		}
		assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
	})

	t.Run("no input allow network refused", func(t *testing.T) {
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, files)
		e.enableTTY()
		e.setStdin("y\n")
		code, out, errOut := e.run("--json", "--no-input", "--allow-network", "aur", "build", "foo")
		if code != 5 {
			t.Fatalf("no-input allow network exit=%d want 5", code)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "consent.required" {
			t.Fatalf("no-input allow network code=%s", c)
		}
		if strings.Contains(errOut, "[y/N]") {
			t.Fatalf("no-input network build wrote prompt: %q", errOut)
		}
		if runner.callCount() != 0 {
			t.Fatalf("no-input network build invoked runner")
		}
	})

	t.Run("declined confirmation cancels", func(t *testing.T) {
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, files)
		e.enableTTY()
		e.setStdin("n\n")
		code, out, errOut := e.run("--json", "--allow-network", "aur", "build", "foo")
		if code != 5 {
			t.Fatalf("declined network exit=%d want 5 stderr=%s", code, errOut)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "cancelled" {
			t.Fatalf("declined network code=%s", c)
		}
		if !strings.Contains(errOut, "[y/N]") {
			t.Fatalf("network prompt missing: %q", errOut)
		}
		if runner.callCount() != 0 {
			t.Fatalf("declined network invoked runner")
		}
		if _, err := os.Lstat(filepath.Join(e.root, "state", "pscku", "v1", "consents")); !os.IsNotExist(err) {
			t.Fatalf("declined network wrote consent: %v", err)
		}
	})

	t.Run("eof cancels", func(t *testing.T) {
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, files)
		e.enableTTY()
		e.setStdin("")
		code, out, _ := e.run("--json", "--allow-network", "aur", "build", "foo")
		if code != 5 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "cancelled" {
			t.Fatalf("EOF network consent code/exit = %d %s", code, out)
		}
		if runner.callCount() != 0 {
			t.Fatalf("EOF network consent invoked runner")
		}
	})

	t.Run("approved records consent before execution", func(t *testing.T) {
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		approval := saveBuildApproval(t, e, "foo", testCommitA, files)
		e.enableTTY()
		e.setStdin("y\n")
		content := []byte("network artifact")
		writeFakeArtifact(runner, "foo-1.0-1-x86_64.pkg.tar.zst", content)
		before := tempEntriesPrefix(t, aurBuildTempParentPattern)
		code, out, errOut := e.run("--json", "--allow-network", "aur", "build", "foo")
		if code != 0 {
			t.Fatalf("approved network build exit=%d stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != true {
			t.Fatalf("approved network envelope = %v", env)
		}
		if !strings.Contains(errOut, "[y/N]") {
			t.Fatalf("network prompt missing: %q", errOut)
		}
		calls := runner.recorded()
		if len(calls) != 1 {
			t.Fatalf("runner calls = %d, want 1", len(calls))
		}
		if !calls[0].NetworkEnabled {
			t.Fatalf("approved network invocation not network enabled")
		}
		if aurArgsContain(calls[0].Args, "--unshare-net") {
			t.Fatalf("network-enabled invocation still contains --unshare-net: %v", calls[0].Args)
		}

		consentsDir := filepath.Join(e.root, "state", "pscku", "v1", "consents")
		entries, err := os.ReadDir(consentsDir)
		if err != nil {
			t.Fatalf("read consents dir: %v", err)
		}
		if len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), "aur-build-network-") ||
			!strings.HasSuffix(entries[0].Name(), ".json") {
			t.Fatalf("consent entries = %v", entries)
		}
		consentPath := filepath.Join(consentsDir, entries[0].Name())
		info, err := os.Lstat(consentPath)
		if err != nil {
			t.Fatalf("stat consent: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("consent mode = %04o, want 0600", info.Mode().Perm())
		}
		journal, err := opsjournal.Open(opsjournal.Options{Root: filepath.Join(e.root, "state", "pscku"), Now: e.deps.Now})
		if err != nil {
			t.Fatalf("open journal: %v", err)
		}
		ref := strings.TrimSuffix(entries[0].Name(), ".json")
		consent, err := journal.LoadConsent(ref)
		if err != nil {
			t.Fatalf("load consent: %v", err)
		}
		if consent.Schema != opsjournal.ConsentSchema || consent.ConsentKind != opsjournal.ConsentAURBuildNetwork ||
			consent.Actor != fmt.Sprintf("uid:%d", e.euid) || !consent.TTYAttested ||
			!consent.CreatedAt.Equal(fixedNow) {
			t.Fatalf("consent record = %+v", consent)
		}
		wantDigest, err := aurreview.DigestFiles(approval.Files)
		if err != nil {
			t.Fatalf("digest files: %v", err)
		}
		for key, want := range map[string]string{
			"pkgbase":      "foo",
			"commit":       testCommitA,
			"operation":    "aur.build",
			"approval_key": aurreview.ApprovalKey("foo", testCommitA),
			"files_digest": wantDigest,
		} {
			if got, _ := consent.Subject[key].(string); got != want {
				t.Fatalf("consent subject[%s] = %q, want %q (%v)", key, got, want, consent.Subject)
			}
		}
		assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
	})

	t.Run("consent persistence failure blocks build", func(t *testing.T) {
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, files)
		e.enableTTY()
		e.setStdin("y\n")
		consentsDir := filepath.Join(e.root, "state", "pscku", "v1", "consents")
		if err := os.WriteFile(consentsDir, []byte("blocker"), 0o600); err != nil {
			t.Fatalf("create consent blocker: %v", err)
		}
		before := tempEntriesPrefix(t, aurBuildTempParentPattern)
		code, out, errOut := e.run("--json", "--allow-network", "aur", "build", "foo")
		if code != 1 {
			t.Fatalf("consent persistence failure exit=%d want 1 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "io.error" {
			t.Fatalf("consent persistence failure code=%s", c)
		}
		if runner.callCount() != 0 {
			t.Fatalf("build runner invoked despite consent persistence failure")
		}
		assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
	})

}

func TestAURBuildResolveAndFetchErrors(t *testing.T) {
	files := standardReviewFiles()

	t.Run("choice required", func(t *testing.T) {
		e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
			return []aur.Package{
				{ID: 1, Name: "foo", PackageBase: "zbase", Version: "1-1"},
				{ID: 2, Name: "foo", PackageBase: "abase", Version: "1-1"},
			}, nil
		}
		code, out, _ := e.run("--json", "aur", "build", "foo")
		if code != 5 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "choice.required" {
			t.Fatalf("build choice code/exit = %d %s", code, out)
		}
		if git.callCount() != 0 || probe.totalCalls() != 0 || runner.callCount() != 0 {
			t.Fatalf("build choice invoked git/build")
		}
	})

	t.Run("package not found", func(t *testing.T) {
		e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
			return nil, nil
		}
		code, out, _ := e.run("--json", "aur", "build", "foo")
		if code != 4 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "package.not_found" {
			t.Fatalf("build not found code/exit = %d %s", code, out)
		}
		if git.callCount() != 0 || probe.totalCalls() != 0 || runner.callCount() != 0 {
			t.Fatalf("build not found invoked git/build")
		}
	})

	t.Run("upstream failed", func(t *testing.T) {
		e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
			return nil, errors.New("AUR down")
		}
		code, out, _ := e.run("--json", "aur", "build", "foo")
		if code != 1 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "upstream.failed" {
			t.Fatalf("build upstream code/exit = %d %s", code, out)
		}
		if git.callCount() != 0 || probe.totalCalls() != 0 || runner.callCount() != 0 {
			t.Fatalf("build upstream invoked git/build")
		}
	})

	t.Run("explicit missing commit", func(t *testing.T) {
		e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		code, out, _ := e.run("--json", "aur", "build", "foo", "--commit", testCommitB)
		if code != 4 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "review.not_found" {
			t.Fatalf("build missing commit code/exit = %d %s", code, out)
		}
		if probe.totalCalls() != 0 || runner.callCount() != 0 {
			t.Fatalf("build missing commit reached preflight/build")
		}
	})

	t.Run("resolved head failure", func(t *testing.T) {
		e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitB)
		code, out, _ := e.run("--json", "aur", "build", "foo")
		if code != 1 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "upstream.failed" {
			t.Fatalf("build resolved head failure code/exit = %d %s", code, out)
		}
		if probe.totalCalls() != 0 || runner.callCount() != 0 {
			t.Fatalf("build resolved head failure reached preflight/build")
		}
	})
}
