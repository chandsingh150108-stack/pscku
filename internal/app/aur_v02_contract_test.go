package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"pscku/internal/aurgit"
	"pscku/internal/aurmeta"
	"pscku/internal/aurreview"
	"pscku/internal/buildsandbox"
	"pscku/internal/config"
	"pscku/internal/elevation"
	"pscku/internal/errs"
	"pscku/internal/jsonout"
	"pscku/internal/opsjournal"
	"pscku/internal/tty"
)

const v02ContractAURSRCINFO = `pkgbase = foo
	pkgver = 1.0
	pkgrel = 1
	arch = x86_64
	makedepends = make
	checkdepends = checktool

pkgname = foo
	makedepends = glibc
`

func v02ContractAURReviewTree() map[string]fakeGitFile {
	return testTree(map[string]string{
		".SRCINFO":   v02ContractAURSRCINFO,
		"PKGBUILD":   "pkgname=foo\npkgver=1.0\n",
		".install":   "post_install() { :; }\n",
		"bin/helper": "#!/bin/sh\necho hi\n",
	})
}

func v02ContractAURApprovalsDir(e *testEnv) string {
	return filepath.Join(e.root, "state", "pscku", "v1", "approvals")
}

func v02ContractAURConsentsDir(e *testEnv) string {
	return filepath.Join(e.root, "state", "pscku", "v1", "consents")
}

func v02ContractAURApprovalRecordPath(e *testEnv, pkgbase, commit string) string {
	return filepath.Join(v02ContractAURApprovalsDir(e), aurreview.ApprovalKey(pkgbase, commit)+".json")
}

func v02ContractAURMkdirPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir private %q: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod private %q: %v", path, err)
	}
}

func v02ContractAURWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %q: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %q: %v", path, err)
	}
}

func v02ContractAURApprovalFiles(files map[string]fakeGitFile) []aurreview.File {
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

func v02ContractAURSaveApproval(t *testing.T, e *testEnv, pkgbase, commit string, files map[string]fakeGitFile) *aurreview.Approval {
	t.Helper()
	approval, err := aurreview.NewApproval(pkgbase, commit, v02ContractAURApprovalFiles(files), fixedNow)
	if err != nil {
		t.Fatalf("new approval: %v", err)
	}
	saved, err := aurreview.NewStore(v02ContractAURApprovalsDir(e), e.deps.Now).Save(context.Background(), approval)
	if err != nil {
		t.Fatalf("save approval: %v", err)
	}
	return saved
}

func v02ContractAURWriteArtifacts(runner *fakeBuildRunner, artifacts map[string][]byte) {
	names := make([]string, 0, len(artifacts))
	for name := range artifacts {
		names = append(names, name)
	}
	sort.Strings(names)
	runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
		for _, name := range names {
			if err := os.WriteFile(filepath.Join(inv.OutputDir, name), artifacts[name], 0o600); err != nil {
				return buildsandbox.BuildResult{}, err
			}
		}
		return buildsandbox.BuildResult{}, nil
	}
}

func v02ContractAURDirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %q: %v", dir, err)
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		out = append(out, entry.Name())
	}
	sort.Strings(out)
	return out
}

func v02ContractAURWarnings(t *testing.T, env map[string]any) []map[string]any {
	t.Helper()
	raw, ok := env["warnings"].([]any)
	if !ok {
		t.Fatalf("warnings array missing: %v", env)
	}
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		warning, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("warning entry is not an object: %v", item)
		}
		out = append(out, warning)
	}
	return out
}

func v02ContractAURHasWarning(warnings []map[string]any, code string) bool {
	for _, warning := range warnings {
		if warning["code"] == code {
			return true
		}
	}
	return false
}

func v02ContractAURRequireNoSubstrings(t *testing.T, text string, forbidden ...string) {
	t.Helper()
	for _, value := range forbidden {
		if strings.Contains(text, value) {
			t.Fatalf("sensitive value %q leaked into output %q", value, text)
		}
	}
}

type v02ContractAURCountingReader struct {
	reads int
}

func (r *v02ContractAURCountingReader) Read(p []byte) (int, error) {
	r.reads++
	return 0, io.EOF
}

func v02ContractAUREmitFailure(t *testing.T, fail *appFailure) (map[string]any, string) {
	t.Helper()
	if fail == nil {
		t.Fatal("nil app failure")
	}
	var stdout, stderr bytes.Buffer
	writer := jsonout.New(&stdout, &stderr, jsonout.Options{
		JSON:    true,
		Verbose: true,
		NoColor: true,
	})
	if err := writer.EmitError("aur.build", fail.err); err != nil {
		t.Fatalf("emit failure: %v", err)
	}
	env := decodeEnvelope(t, stdout.String())
	return env, stdout.String() + stderr.String()
}

func v02ContractAURRunBuildFailure(t *testing.T, e *testEnv, runner *fakeBuildRunner, probe *fakeHostProbe, wantExit int, wantCode, wantDiag string, argv ...string) map[string]any {
	t.Helper()
	before := tempEntriesPrefix(t, aurBuildTempParentPattern)
	code, out, errOut := e.run(argv...)
	if code != wantExit {
		t.Fatalf("%v exit=%d want %d stderr=%s", argv, code, wantExit, errOut)
	}
	env := decodeEnvelope(t, out)
	if actual := envelopeErrorCode(t, env); actual != wantCode {
		t.Fatalf("%v code=%s want %s stderr=%s", argv, actual, wantCode, errOut)
	}
	if wantDiag != "" {
		diags := envelopeDiagnostics(t, env)
		if len(diags) != 1 || diags[0]["code"] != wantDiag {
			t.Fatalf("%v diagnostics=%v want %s", argv, diags, wantDiag)
		}
	}
	if probe.totalCalls() != 0 || runner.callCount() != 0 ||
		e.elev.callCount() != 0 || e.runner.callCount() != 0 {
		t.Fatalf("%v reached host/build/elevation/pacman: host=%d build=%d elev=%d pacman=%d",
			argv, probe.totalCalls(), runner.callCount(), e.elev.callCount(), e.runner.callCount())
	}
	assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
	return env
}

func TestV02ContractAURReviewGateOrderingAndValidation(t *testing.T) {
	files := v02ContractAURReviewTree()

	t.Run("invalid config precedes offline tty and external calls", func(t *testing.T) {
		e := newTestEnv(t)
		setAURResolve(e, map[string]string{"foo": "foo"})
		git := newFakeGitRunner(map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.deps.GitRunner = git
		e.setStdin("approve\n")
		writeUserConfig(t, e, `{"schema":"pscku.config.v1","broken":`)

		code, out, errOut := e.run("--json", "--offline", "--no-input", "aur", "review", "foo")
		if code != 3 {
			t.Fatalf("invalid config review exit=%d want 3 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if actual := envelopeErrorCode(t, env); actual != "config.syntax" {
			t.Fatalf("invalid config review code=%s, want config.syntax", actual)
		}
		if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 || git.callCount() != 0 {
			t.Fatalf("invalid config invoked AUR/git: info=%d search=%d git=%d",
				len(e.aur.infoCalls), len(e.aur.searchCalls), git.callCount())
		}
		if strings.Contains(errOut, `(type "approve" to confirm):`) {
			t.Fatalf("invalid config wrote approval prompt: %q", errOut)
		}
		if _, err := os.Lstat(v02ContractAURApprovalsDir(e)); !os.IsNotExist(err) {
			t.Fatalf("invalid config touched approvals state: %v", err)
		}
	})

	t.Run("offline precedes tty tools and rpc", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			cliFlag  bool
			writeCfg bool
		}{
			{name: "cli offline", cliFlag: true},
			{name: "config offline", writeCfg: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				setAURResolve(e, map[string]string{"foo": "foo"})
				e.deps.GitRunner = nil // tool availability must not be checked first
				e.setStdin("approve\n")
				if tc.writeCfg {
					writeUserConfig(t, e, `{"schema":"pscku.config.v1","network":{"offline":true}}`)
				}
				argv := []string{"--json", "--no-input"}
				if tc.cliFlag {
					argv = append(argv, "--offline")
				}
				argv = append(argv, "aur", "review", "foo")

				code, out, errOut := e.run(argv...)
				if code != 3 {
					t.Fatalf("offline review exit=%d want 3 stderr=%s", code, errOut)
				}
				env := decodeEnvelope(t, out)
				if actual := envelopeErrorCode(t, env); actual != "source.unavailable" {
					t.Fatalf("offline review code=%s, want source.unavailable", actual)
				}
				details := envelopeErrorDetails(t, env)
				if details["operation"] != "aur.review" || details["pkgbase"] != "foo" || details["offline"] != true {
					t.Fatalf("offline review details=%v", details)
				}
				if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 {
					t.Fatalf("offline review invoked AUR metadata: info=%d search=%d",
						len(e.aur.infoCalls), len(e.aur.searchCalls))
				}
				if strings.Contains(errOut, `(type "approve" to confirm):`) {
					t.Fatalf("offline review wrote prompt: %q", errOut)
				}
				if _, err := os.Lstat(v02ContractAURApprovalsDir(e)); !os.IsNotExist(err) {
					t.Fatalf("offline review touched approvals state: %v", err)
				}
			})
		}
	})

	t.Run("operand validation precedes offline", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			wantCode string
		}{
			{
				name:     "invalid pkgbase",
				argv:     []string{"--json", "--offline", "aur", "review", "bad/name"},
				wantCode: "usage.invalid_target",
			},
			{
				name:     "invalid explicit commit",
				argv:     []string{"--json", "--offline", "aur", "review", "foo", "--commit", "abc"},
				wantCode: "usage.invalid_argument",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				setAURResolve(e, map[string]string{"foo": "foo"})
				git := newFakeGitRunner(map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
				e.deps.GitRunner = git
				code, out, _ := e.run(tc.argv...)
				if code != 2 {
					t.Fatalf("%s exit=%d want 2", tc.name, code)
				}
				if actual := envelopeErrorCode(t, decodeEnvelope(t, out)); actual != tc.wantCode {
					t.Fatalf("%s code=%s want %s", tc.name, actual, tc.wantCode)
				}
				if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 || git.callCount() != 0 {
					t.Fatalf("%s invoked AUR/git", tc.name)
				}
			})
		}
	})

	t.Run("non-interactive variants fail review.required before calls", func(t *testing.T) {
		cases := []struct {
			name  string
			setup func(*testEnv)
			argv  []string
		}{
			{
				name: "non tty",
				setup: func(e *testEnv) {
					e.setStdin("approve\n")
				},
				argv: []string{"--json", "aur", "review", "foo"},
			},
			{
				name: "no input on tty",
				setup: func(e *testEnv) {
					e.enableTTY()
					e.setStdin("approve\n")
				},
				argv: []string{"--json", "--no-input", "aur", "review", "foo"},
			},
			{
				name: "tty without stdin stream",
				setup: func(e *testEnv) {
					e.enableTTY()
					e.deps.Stdin = nil
				},
				argv: []string{"--json", "aur", "review", "foo"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				setAURResolve(e, map[string]string{"foo": "foo"})
				git := newFakeGitRunner(map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
				e.deps.GitRunner = git
				tc.setup(e)
				before := tempEntriesPrefix(t, reviewTempParentPattern)

				code, out, errOut := e.run(tc.argv...)
				if code != 5 {
					t.Fatalf("review precondition exit=%d want 5 stderr=%s", code, errOut)
				}
				env := decodeEnvelope(t, out)
				if actual := envelopeErrorCode(t, env); actual != "review.required" {
					t.Fatalf("review precondition code=%s", actual)
				}
				details := envelopeErrorDetails(t, env)
				if details["operation"] != "aur.review" || details["pkgbase"] != "foo" ||
					details["reason"] != "interactive_review_required" {
					t.Fatalf("review precondition details=%v", details)
				}
				if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 || git.callCount() != 0 {
					t.Fatalf("review precondition invoked AUR/git: info=%d search=%d git=%d",
						len(e.aur.infoCalls), len(e.aur.searchCalls), git.callCount())
				}
				if strings.Contains(errOut, `(type "approve" to confirm):`) {
					t.Fatalf("review precondition wrote prompt: %q", errOut)
				}
				if _, err := os.Lstat(v02ContractAURApprovalsDir(e)); !os.IsNotExist(err) {
					t.Fatalf("review precondition touched approvals state: %v", err)
				}
				assertNoNewTempEntries(t, reviewTempParentPattern, before)
			})
		}
	})
}

func TestV02ContractAURReviewStreamsAndExactApprovalPrompt(t *testing.T) {
	files := v02ContractAURReviewTree()
	wantPrompt := fmt.Sprintf(`Approve AUR review for foo at %s (type "approve" to confirm): `, testCommitA)

	t.Run("human presentation on stdout and prompt on stderr", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.setStdin("approve\n")
		setAURResolve(e, map[string]string{"foo": "foo"})
		git := newFakeGitRunner(map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.deps.GitRunner = git

		code, out, errOut := e.run("aur", "review", "foo")
		if code != 0 {
			t.Fatalf("human review exit=%d stderr=%s", code, errOut)
		}
		if !strings.Contains(out, "PACKAGE REVIEW") || !strings.Contains(out, "PKGBUILD") {
			t.Fatalf("human review presentation missing from stdout: %q", out)
		}
		if !strings.Contains(out, "Recorded AUR review approval for foo at "+testCommitA) {
			t.Fatalf("human review success line missing: %q", out)
		}
		if strings.Contains(out, wantPrompt) {
			t.Fatalf("human review prompt leaked to stdout: %q", out)
		}
		if strings.Contains(errOut, "PACKAGE REVIEW") {
			t.Fatalf("human review presentation leaked to stderr: %q", errOut)
		}
		if strings.Count(errOut, wantPrompt) != 1 {
			t.Fatalf("human review exact prompt count=%d want 1 stderr=%q", strings.Count(errOut, wantPrompt), errOut)
		}
		if _, err := os.Lstat(v02ContractAURApprovalRecordPath(e, "foo", testCommitA)); err != nil {
			t.Fatalf("human review approval record missing: %v", err)
		}
	})

	t.Run("json presentation on stderr and envelope only on stdout", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.setStdin("approve\n")
		setAURResolve(e, map[string]string{"foo": "foo"})
		git := newFakeGitRunner(map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.deps.GitRunner = git

		code, out, errOut := e.run("--json", "aur", "review", "foo")
		if code != 0 {
			t.Fatalf("json review exit=%d stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if env["command"] != "aur.review" || env["ok"] != true {
			t.Fatalf("json review envelope=%v", env)
		}
		if strings.Contains(out, "PACKAGE REVIEW") || strings.Contains(out, wantPrompt) {
			t.Fatalf("json review presentation leaked to stdout: %q", out)
		}
		if !strings.Contains(errOut, "PACKAGE REVIEW") {
			t.Fatalf("json review presentation missing from stderr: %q", errOut)
		}
		if strings.Count(errOut, wantPrompt) != 1 {
			t.Fatalf("json review exact prompt count=%d want 1 stderr=%q", strings.Count(errOut, wantPrompt), errOut)
		}
		if strings.Index(errOut, "PACKAGE REVIEW") > strings.Index(errOut, wantPrompt) {
			t.Fatalf("json review rendered presentation after prompt: %q", errOut)
		}
		if _, err := os.Lstat(v02ContractAURApprovalRecordPath(e, "foo", testCommitA)); err != nil {
			t.Fatalf("json review approval record missing: %v", err)
		}
	})

	t.Run("rejected inputs never persist approval", func(t *testing.T) {
		cases := []struct {
			name  string
			input string
		}{
			{name: "reject no", input: "no\n"},
			{name: "wrong case", input: "Approve\n"},
			{name: "trailing space", input: "approve \n"},
			{name: "leading space", input: " approve\n"},
			{name: "wrong word yes", input: "yes\n"},
			{name: "explicit cancel", input: "cancel\n"},
			{name: "blank line", input: "\n"},
			{name: "partial approve eof", input: "approve"},
			{name: "empty eof", input: ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				e.enableTTY()
				e.setStdin(tc.input)
				setAURResolve(e, map[string]string{"foo": "foo"})
				git := newFakeGitRunner(map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
				e.deps.GitRunner = git
				before := tempEntriesPrefix(t, reviewTempParentPattern)

				code, out, errOut := e.run("--json", "aur", "review", "foo")
				if code != 5 {
					t.Fatalf("rejected input exit=%d want 5 stderr=%s", code, errOut)
				}
				env := decodeEnvelope(t, out)
				if actual := envelopeErrorCode(t, env); actual != "cancelled" {
					t.Fatalf("rejected input code=%s want cancelled", actual)
				}
				if strings.Count(errOut, wantPrompt) != 1 {
					t.Fatalf("rejected input prompt count=%d want 1 stderr=%q", strings.Count(errOut, wantPrompt), errOut)
				}
				if _, err := os.Lstat(v02ContractAURApprovalRecordPath(e, "foo", testCommitA)); !os.IsNotExist(err) {
					t.Fatalf("rejected input wrote approval record: %v", err)
				}
				if _, err := os.Lstat(v02ContractAURApprovalsDir(e)); !os.IsNotExist(err) {
					t.Fatalf("rejected input created approvals dir: %v", err)
				}
				assertNoNewTempEntries(t, reviewTempParentPattern, before)
			})
		}
	})
}

func TestV02ContractAURReviewPriorDiffAndWarningRetention(t *testing.T) {
	filesA := v02ContractAURReviewTree()
	filesB := testTree(map[string]string{
		".SRCINFO":   v02ContractAURSRCINFO,
		"PKGBUILD":   "pkgname=foo\npkgver=2.0\n",
		".install":   "post_install() { :; }\n",
		"bin/helper": "#!/bin/sh\necho hi\n",
	})

	e := newTestEnv(t)
	e.enableTTY()
	e.setStdin("nope\n")
	setAURResolve(e, map[string]string{"foo": "foo"})
	git := newFakeGitRunner(map[string]map[string]fakeGitFile{
		testCommitA: filesA,
		testCommitB: filesB,
	}, testCommitA)
	e.deps.GitRunner = git
	v02ContractAURSaveApproval(t, e, "foo", testCommitA, filesA)
	corruptPath := filepath.Join(v02ContractAURApprovalsDir(e), strings.Repeat("f", 64)+".json")
	v02ContractAURWriteFile(t, corruptPath, []byte("not-json"), 0o600)
	git.setHead(testCommitB)
	before := tempEntriesPrefix(t, reviewTempParentPattern)

	code, out, errOut := e.run("--json", "aur", "review", "foo")
	if code != 5 {
		t.Fatalf("prior diff non-approval exit=%d want 5 stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if actual := envelopeErrorCode(t, env); actual != "cancelled" {
		t.Fatalf("prior diff non-approval code=%s", actual)
	}
	warnings := v02ContractAURWarnings(t, env)
	if !v02ContractAURHasWarning(warnings, aurreview.ScanWarningApprovalCorrupt) {
		t.Fatalf("corrupt scan warning not retained on failure: %v", warnings)
	}
	if !strings.Contains(errOut, "Prior commit: "+testCommitA) {
		t.Fatalf("prior commit not rendered: %q", errOut)
	}
	if !strings.Contains(errOut, "-pkgver=1.0") || !strings.Contains(errOut, "+pkgver=2.0") {
		t.Fatalf("prior diff not rendered: %q", errOut)
	}
	if _, err := os.Lstat(v02ContractAURApprovalRecordPath(e, "foo", testCommitB)); !os.IsNotExist(err) {
		t.Fatalf("cancelled prior review wrote commit B approval: %v", err)
	}
	assertNoNewTempEntries(t, reviewTempParentPattern, before)
}

func TestV02ContractAURReviewSaveFailureCleanup(t *testing.T) {
	files := v02ContractAURReviewTree()

	t.Run("same commit mismatched prior refuses overwrite and cleans temp", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.setStdin("approve\n")
		setAURResolve(e, map[string]string{"foo": "foo"})
		git := newFakeGitRunner(map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.deps.GitRunner = git
		priorFiles := testTree(map[string]string{"PKGBUILD": "pkgname=foo\npkgver=1.0\n"})
		v02ContractAURSaveApproval(t, e, "foo", testCommitA, priorFiles)
		recordPath := v02ContractAURApprovalRecordPath(e, "foo", testCommitA)
		oldRaw, err := os.ReadFile(recordPath)
		if err != nil {
			t.Fatalf("read prior approval: %v", err)
		}
		before := tempEntriesPrefix(t, reviewTempParentPattern)

		code, out, errOut := e.run("--json", "aur", "review", "foo")
		if code != 5 {
			t.Fatalf("save overwrite refusal exit=%d want 5 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if actual := envelopeErrorCode(t, env); actual != "verification.failed" {
			t.Fatalf("save overwrite refusal code=%s want verification.failed", actual)
		}
		diags := envelopeDiagnostics(t, env)
		if len(diags) != 1 || diags[0]["code"] != "planner.review.invalid_approval" {
			t.Fatalf("save overwrite refusal diagnostics=%v", diags)
		}
		warnings := v02ContractAURWarnings(t, env)
		if !v02ContractAURHasWarning(warnings, "review.prior_unavailable") {
			t.Fatalf("prior unavailable warning not retained on save failure: %v", warnings)
		}
		if !strings.Contains(errOut, "--- /dev/null") || !strings.Contains(errOut, "+++ b/PKGBUILD") {
			t.Fatalf("complete diff for mismatched same-commit prior not rendered: %q", errOut)
		}
		newRaw, err := os.ReadFile(recordPath)
		if err != nil {
			t.Fatalf("read approval after failure: %v", err)
		}
		if !bytes.Equal(oldRaw, newRaw) {
			t.Fatalf("existing approval record was modified after save refusal")
		}
		assertNoNewTempEntries(t, reviewTempParentPattern, before)
	})

	t.Run("blocked save lock retains corrupt warning and cleans temp", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.setStdin("approve\n")
		setAURResolve(e, map[string]string{"foo": "foo"})
		git := newFakeGitRunner(map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.deps.GitRunner = git
		approvalsDir := v02ContractAURApprovalsDir(e)
		v02ContractAURMkdirPrivate(t, approvalsDir)
		corruptPath := filepath.Join(approvalsDir, strings.Repeat("e", 64)+".json")
		v02ContractAURWriteFile(t, corruptPath, []byte("not-json"), 0o600)
		lockDir := v02ContractAURApprovalRecordPath(e, "foo", testCommitA) + ".lock"
		v02ContractAURMkdirPrivate(t, lockDir)
		beforeDir := v02ContractAURDirNames(t, approvalsDir)
		before := tempEntriesPrefix(t, reviewTempParentPattern)

		code, out, errOut := e.run("--json", "aur", "review", "foo")
		if code != 3 {
			t.Fatalf("blocked save lock exit=%d want 3 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if actual := envelopeErrorCode(t, env); actual != "environment.state_unavailable" {
			t.Fatalf("blocked save lock code=%s want environment.state_unavailable", actual)
		}
		warnings := v02ContractAURWarnings(t, env)
		if !v02ContractAURHasWarning(warnings, aurreview.ScanWarningApprovalCorrupt) {
			t.Fatalf("corrupt scan warning not retained on save failure: %v", warnings)
		}
		if _, err := os.Lstat(v02ContractAURApprovalRecordPath(e, "foo", testCommitA)); !os.IsNotExist(err) {
			t.Fatalf("blocked save wrote approval record: %v", err)
		}
		afterDir := v02ContractAURDirNames(t, approvalsDir)
		if strings.Join(beforeDir, ",") != strings.Join(afterDir, ",") {
			t.Fatalf("approvals directory changed after blocked save: before=%v after=%v", beforeDir, afterDir)
		}
		assertNoNewTempEntries(t, reviewTempParentPattern, before)
	})
}

func TestV02ContractAURBuildConfigAndPreconditionOrdering(t *testing.T) {
	files := v02ContractAURReviewTree()

	t.Run("ValidateAURBuild refusal precedes offline tools rpc and execution", func(t *testing.T) {
		cases := []struct {
			name      string
			buildCfg  string
			wantExit  int
			wantCode  string
			wantField string
		}{
			{name: "nspawn backend", buildCfg: `{"backend":"nspawn"}`, wantExit: 3, wantCode: "sandbox.unavailable", wantField: "/aur/build/backend"},
			{name: "podman backend", buildCfg: `{"backend":"podman"}`, wantExit: 3, wantCode: "sandbox.unavailable", wantField: "/aur/build/backend"},
			{name: "network config", buildCfg: `{"network":true}`, wantExit: 5, wantCode: "policy.refused", wantField: "/aur/build/network"},
			{name: "install after build", buildCfg: `{"install_after_build":true}`, wantExit: 5, wantCode: "policy.install_after_build_unsupported", wantField: "/aur/build/install_after_build"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
				writeAURConfig(t, e, tc.buildCfg)
				e.setStdin("y\n")
				before := tempEntriesPrefix(t, aurBuildTempParentPattern)

				code, out, errOut := e.run("--json", "--offline", "--allow-network", "aur", "build", "foo")
				if code != tc.wantExit {
					t.Fatalf("%s exit=%d want %d stderr=%s", tc.name, code, tc.wantExit, errOut)
				}
				env := decodeEnvelope(t, out)
				if actual := envelopeErrorCode(t, env); actual != tc.wantCode {
					t.Fatalf("%s code=%s want %s", tc.name, actual, tc.wantCode)
				}
				details := envelopeErrorDetails(t, env)
				if details["field"] != tc.wantField {
					t.Fatalf("%s config error field=%v want %s", tc.name, details["field"], tc.wantField)
				}
				if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 || git.callCount() != 0 ||
					probe.totalCalls() != 0 || runner.callCount() != 0 ||
					e.elev.callCount() != 0 || e.runner.callCount() != 0 {
					t.Fatalf("%s config refusal invoked external boundary: aur=%d/%d git=%d host=%d build=%d elev=%d pacman=%d",
						tc.name, len(e.aur.infoCalls), len(e.aur.searchCalls), git.callCount(),
						probe.totalCalls(), runner.callCount(), e.elev.callCount(), e.runner.callCount())
				}
				if strings.Contains(errOut, "[y/N]") {
					t.Fatalf("%s config refusal wrote network prompt: %q", tc.name, errOut)
				}
				if _, err := os.Lstat(v02ContractAURApprovalsDir(e)); !os.IsNotExist(err) {
					t.Fatalf("%s config refusal touched approvals state: %v", tc.name, err)
				}
				assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
			})
		}
	})

	t.Run("missing tools cannot override config refusal", func(t *testing.T) {
		e, _, _, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		writeAURConfig(t, e, `{"network":true}`)
		e.deps.GitRunner = nil
		e.deps.BuildHost = buildsandbox.Host{}
		e.deps.BuildRunner = nil

		code, out, errOut := e.run("--json", "aur", "build", "foo")
		if code != 5 {
			t.Fatalf("config vs tools refusal exit=%d want 5 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if actual := envelopeErrorCode(t, env); actual != "policy.refused" {
			t.Fatalf("config vs tools refusal code=%s want policy.refused", actual)
		}
		details := envelopeErrorDetails(t, env)
		if details["field"] != "/aur/build/network" {
			t.Fatalf("config vs tools refusal field=%v", details["field"])
		}
		if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 ||
			e.elev.callCount() != 0 || e.runner.callCount() != 0 {
			t.Fatalf("config vs tools refusal invoked external boundary")
		}
	})

	t.Run("operand validation precedes ValidateAURBuild", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			wantCode string
		}{
			{
				name:     "invalid explicit commit syntax",
				argv:     []string{"--json", "aur", "build", "foo", "--commit", "abc"},
				wantCode: "usage.invalid_argument",
			},
			{
				name:     "invalid pkgbase",
				argv:     []string{"--json", "aur", "build", "bad/name"},
				wantCode: "usage.invalid_target",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
				writeAURConfig(t, e, `{"network":true}`)
				code, out, _ := e.run(tc.argv...)
				if code != 2 {
					t.Fatalf("%s exit=%d want 2", tc.name, code)
				}
				if actual := envelopeErrorCode(t, decodeEnvelope(t, out)); actual != tc.wantCode {
					t.Fatalf("%s code=%s want %s", tc.name, actual, tc.wantCode)
				}
				if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 || git.callCount() != 0 ||
					probe.totalCalls() != 0 || runner.callCount() != 0 ||
					e.elev.callCount() != 0 || e.runner.callCount() != 0 {
					t.Fatalf("%s operand validation invoked external boundary", tc.name)
				}
			})
		}
	})

	t.Run("offline precedes tools rpc and network consent", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			cliFlag  bool
			writeCfg bool
		}{
			{name: "cli offline", cliFlag: true},
			{name: "config offline", writeCfg: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
				v02ContractAURSaveApproval(t, e, "foo", testCommitA, files)
				if tc.writeCfg {
					writeUserConfig(t, e, `{"schema":"pscku.config.v1","network":{"offline":true}}`)
				}
				e.deps.BuildHost = buildsandbox.Host{}
				e.deps.BuildRunner = nil
				e.setStdin("y\n")
				argv := []string{"--json"}
				if tc.cliFlag {
					argv = append(argv, "--offline")
				}
				argv = append(argv, "--allow-network", "aur", "build", "foo")
				before := tempEntriesPrefix(t, aurBuildTempParentPattern)

				code, out, errOut := e.run(argv...)
				if code != 3 {
					t.Fatalf("offline build exit=%d want 3 stderr=%s", code, errOut)
				}
				env := decodeEnvelope(t, out)
				if actual := envelopeErrorCode(t, env); actual != "source.unavailable" {
					t.Fatalf("offline build code=%s want source.unavailable", actual)
				}
				details := envelopeErrorDetails(t, env)
				if details["operation"] != "aur.build" || details["pkgbase"] != "foo" || details["offline"] != true {
					t.Fatalf("offline build details=%v", details)
				}
				if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 || git.callCount() != 0 ||
					probe.totalCalls() != 0 || runner.callCount() != 0 ||
					e.elev.callCount() != 0 || e.runner.callCount() != 0 {
					t.Fatalf("offline build invoked external boundary")
				}
				if strings.Contains(errOut, "[y/N]") {
					t.Fatalf("offline build wrote network prompt: %q", errOut)
				}
				if _, err := os.Lstat(v02ContractAURConsentsDir(e)); !os.IsNotExist(err) {
					t.Fatalf("offline build wrote consent state: %v", err)
				}
				assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
			})
		}
	})
}

func TestV02ContractAURBuildExplicitCommitAndApprovalGate(t *testing.T) {
	files := v02ContractAURReviewTree()

	t.Run("explicit missing commit fails review.not_found before approval workspace preflight and runner", func(t *testing.T) {
		e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		v02ContractAURSaveApproval(t, e, "foo", testCommitA, files)
		env := v02ContractAURRunBuildFailure(t, e, runner, probe, 4, "review.not_found", "planner.review.not_found",
			"--json", "aur", "build", "foo", "--commit", testCommitB)
		details := envelopeErrorDetails(t, env)
		if details["commit"] != testCommitB {
			t.Fatalf("missing commit details=%v", details)
		}
		if len(e.aur.infoCalls) != 1 || git.callCount() == 0 {
			t.Fatalf("missing commit resolution calls: aur=%d git=%d", len(e.aur.infoCalls), git.callCount())
		}
		if _, err := os.Lstat(v02ContractAURApprovalRecordPath(e, "foo", testCommitA)); err != nil {
			t.Fatalf("existing approval A was removed by failed commit B build: %v", err)
		}
	})

	t.Run("missing approval blocks without and with explicit commit", func(t *testing.T) {
		for _, extra := range [][]string{nil, {"--commit", testCommitA}} {
			e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
			argv := append([]string{"--json", "aur", "build", "foo"}, extra...)
			v02ContractAURRunBuildFailure(t, e, runner, probe, 5, "review.required", "planner.review.required", argv...)
			if _, err := os.Lstat(v02ContractAURApprovalsDir(e)); !os.IsNotExist(err) {
				t.Fatalf("%v missing approval touched approvals state: %v", argv, err)
			}
			if _, err := os.Lstat(v02ContractAURConsentsDir(e)); !os.IsNotExist(err) {
				t.Fatalf("%v missing approval wrote consent state: %v", argv, err)
			}
		}
	})

	t.Run("legacy approval schema and truncated shape are rejected as invalid approval", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{
				name: "legacy schema",
				raw: fmt.Sprintf(
					`{"schema":"pscku.aur.approval.v0","pkgbase":"foo","commit":%q,"files":[{"path":"PKGBUILD","mode":"100644","sha256":%q}],"created_at":"2026-12-20T10:00:00Z"}`,
					testCommitA, aurreview.HashBytes([]byte("pkgname=foo\npkgver=1.0\n"))),
			},
			{
				name: "legacy truncated shape",
				raw:  fmt.Sprintf(`{"schema":"pscku.aur.approval.v1","pkgbase":"foo","commit":%q}`, testCommitA),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
				approvalsDir := v02ContractAURApprovalsDir(e)
				v02ContractAURMkdirPrivate(t, approvalsDir)
				recordPath := v02ContractAURApprovalRecordPath(e, "foo", testCommitA)
				v02ContractAURWriteFile(t, recordPath, []byte(tc.raw), 0o600)

				v02ContractAURRunBuildFailure(t, e, runner, probe, 5, "verification.failed", "planner.review.invalid_approval",
					"--json", "aur", "build", "foo", "--commit", testCommitA)
			})
		}
	})

	t.Run("unsafe approval record permissions rejected before build", func(t *testing.T) {
		e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		v02ContractAURSaveApproval(t, e, "foo", testCommitA, files)
		recordPath := v02ContractAURApprovalRecordPath(e, "foo", testCommitA)
		if err := os.Chmod(recordPath, 0o644); err != nil {
			t.Fatalf("chmod approval record: %v", err)
		}

		v02ContractAURRunBuildFailure(t, e, runner, probe, 5, "verification.failed", "planner.review.invalid_approval",
			"--json", "aur", "build", "foo", "--commit", testCommitA)
	})

	t.Run("mismatched reviewed tree is invalid approval not review.required", func(t *testing.T) {
		e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		v02ContractAURSaveApproval(t, e, "foo", testCommitA, files)
		mutated := v02ContractAURReviewTree()
		pkgbuild := mutated["PKGBUILD"]
		pkgbuild.mode = aurreview.ModeExecutable
		mutated["PKGBUILD"] = pkgbuild
		git.setCommit(testCommitA, mutated)

		v02ContractAURRunBuildFailure(t, e, runner, probe, 5, "verification.failed", "planner.review.invalid_approval",
			"--json", "aur", "build", "foo", "--commit", testCommitA)
	})

	t.Run("approval gate precedes srcinfo parsing", func(t *testing.T) {
		noSRCINFO := testTree(map[string]string{"PKGBUILD": "pkgname=foo\npkgver=1.0\n"})
		e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: noSRCINFO}, testCommitA)

		v02ContractAURRunBuildFailure(t, e, runner, probe, 5, "review.required", "planner.review.required",
			"--json", "aur", "build", "foo", "--commit", testCommitA)
	})
}

func TestV02ContractAURBuildDefaultSandboxSuccessData(t *testing.T) {
	files := v02ContractAURReviewTree()
	e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	v02ContractAURSaveApproval(t, e, "foo", testCommitA, files)
	content := []byte("default sandbox artifact bytes")
	v02ContractAURWriteArtifacts(runner, map[string][]byte{
		"foo-1.0-1-x86_64.pkg.tar.zst": content,
	})
	before := tempEntriesPrefix(t, aurBuildTempParentPattern)

	code, out, errOut := e.run("--json", "aur", "build", "foo")
	if code != 0 {
		t.Fatalf("default build exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if env["command"] != "aur.build" || env["ok"] != true {
		t.Fatalf("default build envelope=%v", env)
	}
	data := env["data"].(map[string]any)
	wantKey := aurreview.ApprovalKey("foo", testCommitA)
	if data["pkgbase"] != "foo" || data["commit"] != testCommitA || data["approval"] != wantKey {
		t.Fatalf("default build data=%v", data)
	}
	artifacts, ok := data["artifacts"].([]any)
	if !ok || len(artifacts) != 1 {
		t.Fatalf("default build artifacts=%v", data["artifacts"])
	}
	artifact := artifacts[0].(map[string]any)
	if artifact["filename"] != "foo-1.0-1-x86_64.pkg.tar.zst" ||
		artifact["sha256"] != aurreview.HashBytes(content) ||
		artifact["size"] != float64(len(content)) {
		t.Fatalf("default build artifact=%v", artifact)
	}

	calls := runner.recorded()
	if len(calls) != 1 {
		t.Fatalf("default build runner calls=%d want 1", len(calls))
	}
	invocation := calls[0]
	if invocation.Binary != buildsandbox.BwrapPath || invocation.Dir != "/" ||
		invocation.NetworkEnabled || invocation.SeccompFD != buildsandbox.SeccompFD ||
		invocation.Backend != buildsandbox.BackendBwrap ||
		invocation.RootfsTemplate != buildsandbox.RootfsTemplatePath {
		t.Fatalf("default build invocation=%+v", invocation)
	}
	for _, want := range []string{
		"--unshare-net", "--unshare-user", "--unshare-pid", "--seccomp", "--clearenv",
		"--overlay-src", "--tmpfs", "--bind", buildsandbox.MakepkgPath, "--cleanbuild", "--log",
		"HOME=/home/builder", "PKGDEST=/out", "TMPDIR=/tmp",
	} {
		if !aurArgsContain(invocation.Args, want) && !aurArgsContain(invocation.Env, want) {
			t.Fatalf("fixed sandbox invocation missing %q: args=%v env=%v", want, invocation.Args, invocation.Env)
		}
	}
	for _, forbidden := range []string{
		"--install", "--syncdeps", "--noconfirm", "--skipinteg", "--skipchecksums",
		"--skippgpcheck", "--nodeps", "--force", "--ignorearch", "--unshare-all",
	} {
		if aurArgsContain(invocation.Args, forbidden) {
			t.Fatalf("fixed sandbox invocation leaked forbidden arg %q: %v", forbidden, invocation.Args)
		}
	}
	if aurArgsContain(invocation.Env, "HOME="+e.env["HOME"]) {
		t.Fatalf("fixed sandbox invocation leaked host HOME: %v", invocation.Env)
	}
	if probe.totalCalls() == 0 {
		t.Fatal("preflight host probes were not used")
	}
	if e.elev.callCount() != 0 || e.runner.callCount() != 0 {
		t.Fatalf("default build invoked elevation or pacman: elev=%d pacman=%d", e.elev.callCount(), e.runner.callCount())
	}
	if _, err := os.Lstat(v02ContractAURConsentsDir(e)); !os.IsNotExist(err) {
		t.Fatalf("default build without --allow-network wrote consent state: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(invocation.WorkspaceDir)); !os.IsNotExist(err) {
		t.Fatalf("build workspace parent not cleaned up: %v", err)
	}
	assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
}

func TestV02ContractAURBuildNetworkConsentOrdering(t *testing.T) {
	files := v02ContractAURReviewTree()
	wantPrompt := fmt.Sprintf("Allow network access for sandboxed AUR build of foo at %s (default No) [y/N] ", testCommitA)

	t.Run("approved persists one consent before execution", func(t *testing.T) {
		e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		approval := v02ContractAURSaveApproval(t, e, "foo", testCommitA, files)
		e.enableTTY()
		e.setStdin("yes\n")
		consentsDir := v02ContractAURConsentsDir(e)
		artifacts := map[string][]byte{
			"foo-1.0-1-x86_64.pkg.tar.zst":       []byte("approved network artifact one"),
			"foo-debug-1.0-1-x86_64.pkg.tar.zst": []byte("approved network artifact two"),
		}
		names := make([]string, 0, len(artifacts))
		for name := range artifacts {
			names = append(names, name)
		}
		sort.Strings(names)
		runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
			entries, err := os.ReadDir(consentsDir)
			if err != nil {
				return buildsandbox.BuildResult{}, fmt.Errorf("consents unavailable before execution: %w", err)
			}
			if len(entries) != 1 {
				return buildsandbox.BuildResult{}, fmt.Errorf("consent count before execution = %d, want 1", len(entries))
			}
			for _, name := range names {
				if err := os.WriteFile(filepath.Join(inv.OutputDir, name), artifacts[name], 0o600); err != nil {
					return buildsandbox.BuildResult{}, err
				}
			}
			return buildsandbox.BuildResult{}, nil
		}
		before := tempEntriesPrefix(t, aurBuildTempParentPattern)

		code, out, errOut := e.run("--json", "--allow-network", "aur", "build", "foo")
		if code != 0 {
			t.Fatalf("approved network build exit=%d stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if env["command"] != "aur.build" || env["ok"] != true {
			t.Fatalf("approved network envelope=%v", env)
		}
		data := env["data"].(map[string]any)
		if data["pkgbase"] != "foo" || data["commit"] != testCommitA ||
			data["approval"] != aurreview.ApprovalKey("foo", testCommitA) {
			t.Fatalf("approved network data=%v", data)
		}
		rawArtifacts, ok := data["artifacts"].([]any)
		if !ok || len(rawArtifacts) != len(names) {
			t.Fatalf("approved network artifacts=%v", data["artifacts"])
		}
		for i, name := range names {
			artifact := rawArtifacts[i].(map[string]any)
			content := artifacts[name]
			if artifact["filename"] != name ||
				artifact["sha256"] != aurreview.HashBytes(content) ||
				artifact["size"] != float64(len(content)) {
				t.Fatalf("approved network artifact[%d]=%v want %s", i, artifact, name)
			}
		}
		if strings.Count(errOut, wantPrompt) != 1 {
			t.Fatalf("network prompt count=%d want 1 stderr=%q", strings.Count(errOut, wantPrompt), errOut)
		}
		if strings.Contains(out, "[y/N]") {
			t.Fatalf("network prompt leaked to stdout: %q", out)
		}

		entries, err := os.ReadDir(consentsDir)
		if err != nil {
			t.Fatalf("read consents dir: %v", err)
		}
		if len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), "aur-build-network-") ||
			!strings.HasSuffix(entries[0].Name(), ".json") {
			t.Fatalf("consent entries=%v want exactly one aur-build-network-*.json", entries)
		}
		consentPath := filepath.Join(consentsDir, entries[0].Name())
		info, err := os.Lstat(consentPath)
		if err != nil {
			t.Fatalf("stat consent: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("consent mode=%04o want 0600", info.Mode().Perm())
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
		if consent.Schema != opsjournal.ConsentSchema ||
			consent.ConsentKind != opsjournal.ConsentAURBuildNetwork ||
			consent.ConsentRef != ref || consent.Actor != fmt.Sprintf("uid:%d", e.euid) ||
			!consent.TTYAttested || !consent.CreatedAt.Equal(fixedNow) {
			t.Fatalf("consent record=%+v", consent)
		}
		digest, err := aurreview.DigestFiles(approval.Files)
		if err != nil {
			t.Fatalf("digest approval files: %v", err)
		}
		for key, want := range map[string]string{
			"pkgbase":      "foo",
			"commit":       testCommitA,
			"operation":    "aur.build",
			"approval_key": aurreview.ApprovalKey("foo", testCommitA),
			"files_digest": digest,
		} {
			if got, _ := consent.Subject[key].(string); got != want {
				t.Fatalf("consent subject[%s]=%q want %q (%v)", key, got, want, consent.Subject)
			}
		}

		calls := runner.recorded()
		if len(calls) != 1 {
			t.Fatalf("approved network runner calls=%d want 1", len(calls))
		}
		invocation := calls[0]
		if invocation.Binary != buildsandbox.BwrapPath || !invocation.NetworkEnabled {
			t.Fatalf("approved network invocation=%+v", invocation)
		}
		if aurArgsContain(invocation.Args, "--unshare-net") {
			t.Fatalf("approved network invocation retained --unshare-net: %v", invocation.Args)
		}
		for _, forbidden := range []string{"--install", "--syncdeps", "--noconfirm", "--skipinteg"} {
			if aurArgsContain(invocation.Args, forbidden) {
				t.Fatalf("approved network invocation leaked forbidden arg %q: %v", forbidden, invocation.Args)
			}
		}
		if probe.totalCalls() == 0 {
			t.Fatal("preflight host probes were not used before network consent")
		}
		if e.elev.callCount() != 0 || e.runner.callCount() != 0 {
			t.Fatalf("approved network build invoked elevation or pacman: elev=%d pacman=%d", e.elev.callCount(), e.runner.callCount())
		}
		assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
	})

	t.Run("declined inputs never build or persist consent", func(t *testing.T) {
		cases := []struct {
			name  string
			input string
		}{
			{name: "decline no", input: "n\n"},
			{name: "blank line", input: "\n"},
			{name: "invalid answer", input: "maybe\n"},
			{name: "partial yes eof", input: "yes"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
				v02ContractAURSaveApproval(t, e, "foo", testCommitA, files)
				e.enableTTY()
				e.setStdin(tc.input)
				before := tempEntriesPrefix(t, aurBuildTempParentPattern)

				code, out, errOut := e.run("--json", "--allow-network", "aur", "build", "foo")
				if code != 5 {
					t.Fatalf("declined network exit=%d want 5 stderr=%s", code, errOut)
				}
				env := decodeEnvelope(t, out)
				if actual := envelopeErrorCode(t, env); actual != "cancelled" {
					t.Fatalf("declined network code=%s want cancelled", actual)
				}
				if strings.Count(errOut, wantPrompt) != 1 {
					t.Fatalf("declined network prompt count=%d want 1 stderr=%q", strings.Count(errOut, wantPrompt), errOut)
				}
				if probe.totalCalls() == 0 {
					t.Fatal("preflight host probes did not precede network consent")
				}
				if runner.callCount() != 0 || e.elev.callCount() != 0 || e.runner.callCount() != 0 {
					t.Fatalf("declined network invoked build/elevation/pacman: build=%d elev=%d pacman=%d",
						runner.callCount(), e.elev.callCount(), e.runner.callCount())
				}
				if _, err := os.Lstat(v02ContractAURConsentsDir(e)); !os.IsNotExist(err) {
					t.Fatalf("declined network wrote consent state: %v", err)
				}
				assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
			})
		}
	})

	t.Run("noninteractive allow-network fails consent.required before build", func(t *testing.T) {
		cases := []struct {
			name  string
			setup func(*testEnv)
			argv  []string
		}{
			{
				name: "non tty",
				setup: func(e *testEnv) {
					e.setStdin("y\n")
				},
				argv: []string{"--json", "--allow-network", "aur", "build", "foo"},
			},
			{
				name: "no input on tty",
				setup: func(e *testEnv) {
					e.enableTTY()
					e.setStdin("y\n")
				},
				argv: []string{"--json", "--no-input", "--allow-network", "aur", "build", "foo"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
				v02ContractAURSaveApproval(t, e, "foo", testCommitA, files)
				tc.setup(e)
				before := tempEntriesPrefix(t, aurBuildTempParentPattern)

				code, out, errOut := e.run(tc.argv...)
				if code != 5 {
					t.Fatalf("noninteractive network exit=%d want 5 stderr=%s", code, errOut)
				}
				env := decodeEnvelope(t, out)
				if actual := envelopeErrorCode(t, env); actual != "consent.required" {
					t.Fatalf("noninteractive network code=%s want consent.required", actual)
				}
				diags := envelopeDiagnostics(t, env)
				if len(diags) != 1 || diags[0]["code"] != "build.network_approval_required" {
					t.Fatalf("noninteractive network diagnostics=%v", diags)
				}
				if strings.Contains(errOut, "[y/N]") || strings.Contains(errOut, wantPrompt) {
					t.Fatalf("noninteractive network wrote prompt: %q", errOut)
				}
				if probe.totalCalls() == 0 {
					t.Fatal("preflight host probes did not precede noninteractive network refusal")
				}
				if runner.callCount() != 0 || e.elev.callCount() != 0 || e.runner.callCount() != 0 {
					t.Fatalf("noninteractive network invoked build/elevation/pacman")
				}
				if _, err := os.Lstat(v02ContractAURConsentsDir(e)); !os.IsNotExist(err) {
					t.Fatalf("noninteractive network wrote consent state: %v", err)
				}
				assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
			})
		}
	})

	t.Run("consent persistence failure blocks execution", func(t *testing.T) {
		e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		v02ContractAURSaveApproval(t, e, "foo", testCommitA, files)
		e.enableTTY()
		e.setStdin("yes\n")
		consentsDir := v02ContractAURConsentsDir(e)
		v02ContractAURWriteFile(t, consentsDir, []byte("blocker"), 0o600)
		before := tempEntriesPrefix(t, aurBuildTempParentPattern)

		code, out, errOut := e.run("--json", "--allow-network", "aur", "build", "foo")
		if code != 1 {
			t.Fatalf("consent persistence failure exit=%d want 1 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if actual := envelopeErrorCode(t, env); actual != "io.error" {
			t.Fatalf("consent persistence failure code=%s want io.error", actual)
		}
		details := envelopeErrorDetails(t, env)
		if details["reason"] != "consent_persistence_failed" {
			t.Fatalf("consent persistence failure details=%v", details)
		}
		if probe.totalCalls() == 0 {
			t.Fatal("preflight host probes did not precede consent persistence failure")
		}
		if runner.callCount() != 0 || e.elev.callCount() != 0 || e.runner.callCount() != 0 {
			t.Fatalf("consent persistence failure invoked build/elevation/pacman")
		}
		assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
	})
}

func TestV02ContractAURBuildDependencyUnmetDiagnostics(t *testing.T) {
	srcinfo := `pkgbase = foo
	pkgver = 1
	pkgrel = 1
	arch = x86_64
	makedepends = zeta>=2
	checkdepends = base-check

pkgname = foo
	makedepends = alpha-tool

pkgname = foo-extra
	checkdepends = extra-check
	makedepends = extra-tool>=9
`
	files := testTree(map[string]string{
		".SRCINFO": srcinfo,
		"PKGBUILD": "pkgbase=foo\npkgver=1\npkgrel=1\n",
	})
	e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	v02ContractAURSaveApproval(t, e, "foo", testCommitA, files)
	probe.setInstalled(map[string]string{
		"zeta-1.0-1": "%NAME%\nzeta\n\n%VERSION%\n1.0-1\n",
	})
	before := tempEntriesPrefix(t, aurBuildTempParentPattern)

	code, out, errOut := e.run("--json", "aur", "build", "foo")
	if code != 1 {
		t.Fatalf("dependency unmet exit=%d want 1 stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if actual := envelopeErrorCode(t, env); actual != "build.failed" {
		t.Fatalf("dependency unmet code=%s want build.failed", actual)
	}
	details := envelopeErrorDetails(t, env)
	if details["dependency"] != "alpha-tool" || details["dependency_kind"] != "build" || details["pkgbase"] != "foo" {
		t.Fatalf("top-level first unmet dependency details=%v", details)
	}
	if _, exists := details["declaring_package"]; exists {
		t.Fatalf("unexpected top-level declaring_package detail: %v", details)
	}
	diags := envelopeDiagnostics(t, env)
	if len(diags) != 5 {
		t.Fatalf("dependency diagnostics count=%d want 5: %v", len(diags), diags)
	}
	type wantDiag struct {
		dependency string
		kind       string
		declaring  string
		message    string
	}
	want := []wantDiag{
		{dependency: "alpha-tool", kind: "build", declaring: "foo", message: "unmet AUR build dependency: alpha-tool"},
		{dependency: "zeta", kind: "build", declaring: "foo", message: "unmet AUR build dependency: zeta"},
		{dependency: "extra-tool", kind: "build", declaring: "foo-extra", message: "unmet AUR build dependency: extra-tool"},
		{dependency: "base-check", kind: "check", declaring: "foo", message: "unmet AUR check dependency: base-check"},
		{dependency: "extra-check", kind: "check", declaring: "foo-extra", message: "unmet AUR check dependency: extra-check"},
	}
	const wantHint = "provision the required dependency in the fixed administrator-provisioned build rootfs; v1 never auto-installs AUR build/check dependencies"
	for i, item := range diags {
		if item["code"] != "planner.build.dependency_unmet" ||
			item["severity"] != "error" || item["stage"] != "build" ||
			item["subject"] != "foo" || item["hint"] != wantHint ||
			item["message"] != want[i].message {
			t.Fatalf("dependency diagnostic[%d] shape=%v want %+v", i, item, want[i])
		}
		diagDetails, ok := item["details"].(map[string]any)
		if !ok {
			t.Fatalf("dependency diagnostic[%d] details missing: %v", i, item)
		}
		if diagDetails["dependency"] != want[i].dependency ||
			diagDetails["dependency_kind"] != want[i].kind ||
			diagDetails["pkgbase"] != "foo" ||
			diagDetails["declaring_package"] != want[i].declaring {
			t.Fatalf("dependency diagnostic[%d] details=%v want %+v", i, diagDetails, want[i])
		}
	}
	if runner.callCount() != 0 || e.elev.callCount() != 0 || e.runner.callCount() != 0 {
		t.Fatalf("dependency unmet invoked build/elevation/pacman: build=%d elev=%d pacman=%d",
			runner.callCount(), e.elev.callCount(), e.runner.callCount())
	}
	if probe.totalCalls() == 0 {
		t.Fatal("preflight host probes did not run before dependency failure")
	}
	assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
}

func TestV02ContractAURBuildRunnerAndArtifactFailureCleanup(t *testing.T) {
	files := v02ContractAURReviewTree()

	t.Run("runner failure maps build.failed redacts secrets and cleans temp", func(t *testing.T) {
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		v02ContractAURSaveApproval(t, e, "foo", testCommitA, files)
		runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
			return buildsandbox.BuildResult{}, &buildsandbox.Error{
				Kind:       buildsandbox.ErrBuildFailed,
				Code:       "build.failed",
				Diagnostic: "build.failed",
				Message:    "sandboxed makepkg build failed password=hunter2",
				Details: map[string]string{
					"exit_code": "7",
					"reason":    "nonzero_exit",
					"password":  "pw-secret-value",
					"token":     "tok-secret-value",
				},
				Err: errors.New("raw-child-secret-output"),
			}
		}
		before := tempEntriesPrefix(t, aurBuildTempParentPattern)

		code, out, errOut := e.run("--json", "aur", "build", "foo")
		if code != 1 {
			t.Fatalf("runner failure exit=%d want 1 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if actual := envelopeErrorCode(t, env); actual != "build.failed" {
			t.Fatalf("runner failure code=%s want build.failed", actual)
		}
		details := envelopeErrorDetails(t, env)
		if details["exit_code"] != "7" || details["reason"] != "nonzero_exit" {
			t.Fatalf("runner failure details=%v", details)
		}
		if details["password"] == "pw-secret-value" || details["token"] == "tok-secret-value" {
			t.Fatalf("runner failure leaked sensitive details: %v", details)
		}
		diags := envelopeDiagnostics(t, env)
		if len(diags) != 1 || diags[0]["code"] != "build.failed" || diags[0]["stage"] != "build" ||
			diags[0]["severity"] != "error" || diags[0]["message"] == "" || diags[0]["hint"] == "" {
			t.Fatalf("runner failure diagnostics=%v", diags)
		}
		v02ContractAURRequireNoSubstrings(t, out+errOut,
			"hunter2", "pw-secret-value", "tok-secret-value", "raw-child-secret-output")
		if runner.callCount() != 1 {
			t.Fatalf("runner failure calls=%d want 1", runner.callCount())
		}
		if e.elev.callCount() != 0 || e.runner.callCount() != 0 {
			t.Fatalf("runner failure invoked elevation or pacman")
		}
		assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
	})

	t.Run("artifact failures map output_invalid and clean temp", func(t *testing.T) {
		cases := []struct {
			name  string
			write func(outputDir string) error
		}{
			{
				name: "symlink entry",
				write: func(outputDir string) error {
					return os.Symlink("target-secret", filepath.Join(outputDir, "foo-1.0-1-x86_64.pkg.tar.zst"))
				},
			},
			{
				name: "unexpected extension",
				write: func(outputDir string) error {
					return os.WriteFile(filepath.Join(outputDir, "notes.txt"), []byte("secret-content"), 0o600)
				},
			},
			{
				name: "zero byte artifact",
				write: func(outputDir string) error {
					return os.WriteFile(filepath.Join(outputDir, "foo-1.0-1-x86_64.pkg.tar.zst"), nil, 0o600)
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
				v02ContractAURSaveApproval(t, e, "foo", testCommitA, files)
				runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
					if err := tc.write(inv.OutputDir); err != nil {
						return buildsandbox.BuildResult{}, err
					}
					return buildsandbox.BuildResult{}, nil
				}
				before := tempEntriesPrefix(t, aurBuildTempParentPattern)

				code, out, errOut := e.run("--json", "aur", "build", "foo")
				if code != 1 {
					t.Fatalf("artifact failure exit=%d want 1 stderr=%s", code, errOut)
				}
				env := decodeEnvelope(t, out)
				if actual := envelopeErrorCode(t, env); actual != "build.failed" {
					t.Fatalf("artifact failure code=%s want build.failed", actual)
				}
				diags := envelopeDiagnostics(t, env)
				if len(diags) != 1 || diags[0]["code"] != "build.output_invalid" {
					t.Fatalf("artifact failure diagnostics=%v", diags)
				}
				v02ContractAURRequireNoSubstrings(t, out+errOut, "target-secret", "secret-content")
				if runner.callCount() != 1 {
					t.Fatalf("artifact failure calls=%d want 1", runner.callCount())
				}
				if e.elev.callCount() != 0 || e.runner.callCount() != 0 {
					t.Fatalf("artifact failure invoked elevation or pacman")
				}
				assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
			})
		}
	})

	t.Run("plain runner error maps runtime.error without leak and cleans temp", func(t *testing.T) {
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		v02ContractAURSaveApproval(t, e, "foo", testCommitA, files)
		runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
			return buildsandbox.BuildResult{}, errors.New("raw-plain-runner-secret password=hunter2")
		}
		before := tempEntriesPrefix(t, aurBuildTempParentPattern)

		code, out, errOut := e.run("--json", "aur", "build", "foo")
		if code != 1 {
			t.Fatalf("plain runner error exit=%d want 1 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if actual := envelopeErrorCode(t, env); actual != "runtime.error" {
			t.Fatalf("plain runner error code=%s want runtime.error", actual)
		}
		v02ContractAURRequireNoSubstrings(t, out+errOut, "raw-plain-runner-secret", "hunter2")
		if runner.callCount() != 1 {
			t.Fatalf("plain runner error calls=%d want 1", runner.callCount())
		}
		if e.elev.callCount() != 0 || e.runner.callCount() != 0 {
			t.Fatalf("plain runner error invoked elevation or pacman")
		}
		assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
	})
}

func TestV02ContractAURInstallFailClosedVariants(t *testing.T) {
	files := v02ContractAURReviewTree()

	t.Run("valid operands fail closed with zero external calls", func(t *testing.T) {
		cases := []struct {
			name     string
			setup    func(*testEnv)
			argv     []string
			wantExit int
			wantCode string
			wantRead int
		}{
			{
				name:     "non-interactive",
				setup:    func(e *testEnv) {},
				argv:     []string{"--json", "aur", "install", "foo"},
				wantExit: 5,
				wantCode: "policy.verified_staging_unavailable",
			},
			{
				name: "interactive",
				setup: func(e *testEnv) {
					e.enableTTY()
				},
				argv:     []string{"--json", "aur", "install", "foo"},
				wantExit: 5,
				wantCode: "policy.verified_staging_unavailable",
			},
			{
				name: "interactive no input",
				setup: func(e *testEnv) {
					e.enableTTY()
				},
				argv:     []string{"--json", "--no-input", "aur", "install", "foo"},
				wantExit: 5,
				wantCode: "policy.verified_staging_unavailable",
			},
			{
				name:     "yes flag rejected",
				setup:    func(e *testEnv) {},
				argv:     []string{"--json", "aur", "install", "foo", "--yes"},
				wantExit: 2,
				wantCode: "usage.unsupported_flag",
			},
			{
				name:     "commit flag rejected",
				setup:    func(e *testEnv) {},
				argv:     []string{"--json", "aur", "install", "foo", "--commit", testCommitA},
				wantExit: 2,
				wantCode: "usage.unsupported_flag",
			},
			{
				name:     "allow network flag rejected",
				setup:    func(e *testEnv) {},
				argv:     []string{"--json", "aur", "install", "foo", "--allow-network"},
				wantExit: 2,
				wantCode: "usage.unsupported_flag",
			},
			{
				name:     "offline",
				setup:    func(e *testEnv) {},
				argv:     []string{"--json", "--offline", "aur", "install", "foo"},
				wantExit: 5,
				wantCode: "policy.verified_staging_unavailable",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
				reader := &v02ContractAURCountingReader{}
				e.deps.Stdin = reader
				tc.setup(e)
				before := tempEntriesPrefix(t, aurBuildTempParentPattern)

				code, out, errOut := e.run(tc.argv...)
				if code != tc.wantExit {
					t.Fatalf("%s exit=%d want %d stderr=%s", tc.name, code, tc.wantExit, errOut)
				}
				env := decodeEnvelope(t, out)
				if actual := envelopeErrorCode(t, env); actual != tc.wantCode {
					t.Fatalf("%s code=%s want %s", tc.name, actual, tc.wantCode)
				}
				if tc.wantCode == "policy.verified_staging_unavailable" {
					details := envelopeErrorDetails(t, env)
					if details["pkgbase"] != "foo" {
						t.Fatalf("%s details=%v", tc.name, details)
					}
					if hint, _ := details["hint"].(string); hint == "" {
						t.Fatalf("%s missing refusal hint: %v", tc.name, details)
					}
				}
				if reader.reads != tc.wantRead {
					t.Fatalf("%s read stdin %d times, want %d", tc.name, reader.reads, tc.wantRead)
				}
				if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 || git.callCount() != 0 ||
					probe.totalCalls() != 0 || runner.callCount() != 0 ||
					e.elev.callCount() != 0 || e.runner.callCount() != 0 {
					t.Fatalf("%s invoked external boundary: aur=%d/%d git=%d host=%d build=%d elev=%d pacman=%d",
						tc.name, len(e.aur.infoCalls), len(e.aur.searchCalls), git.callCount(),
						probe.totalCalls(), runner.callCount(), e.elev.callCount(), e.runner.callCount())
				}
				if strings.Contains(errOut, "[y/N]") || strings.Contains(errOut, `(type "approve" to confirm):`) ||
					strings.Contains(errOut, "Allow network access") {
					t.Fatalf("%s wrote an unexpected prompt: %q", tc.name, errOut)
				}
				if _, err := os.Lstat(v02ContractAURApprovalsDir(e)); !os.IsNotExist(err) {
					t.Fatalf("%s touched approvals state: %v", tc.name, err)
				}
				if _, err := os.Lstat(v02ContractAURConsentsDir(e)); !os.IsNotExist(err) {
					t.Fatalf("%s wrote consent state: %v", tc.name, err)
				}
				assertNoNewTempEntries(t, aurBuildTempParentPattern, before)
			})
		}
	})

	t.Run("root execution refused before config or external calls", func(t *testing.T) {
		e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		reader := &v02ContractAURCountingReader{}
		e.deps.Stdin = reader
		e.enableTTY()
		e.euid = 0
		missingConfig := filepath.Join(e.root, "missing-config.json")

		code, out, errOut := e.run("--json", "--config", missingConfig, "aur", "install", "foo")
		if code != 5 {
			t.Fatalf("root aur install exit=%d want 5 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if actual := envelopeErrorCode(t, env); actual != "policy.root_execution_denied" {
			t.Fatalf("root aur install code=%s want policy.root_execution_denied", actual)
		}
		details := envelopeErrorDetails(t, env)
		if details["command"] != "aur.install" {
			t.Fatalf("root aur install details=%v", details)
		}
		if reader.reads != 0 {
			t.Fatalf("root aur install read stdin %d times", reader.reads)
		}
		if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 || git.callCount() != 0 ||
			probe.totalCalls() != 0 || runner.callCount() != 0 ||
			e.elev.callCount() != 0 || e.runner.callCount() != 0 {
			t.Fatalf("root aur install invoked external boundary")
		}
		if strings.Contains(errOut, "[y/N]") || strings.Contains(errOut, "Allow network access") {
			t.Fatalf("root aur install wrote prompt: %q", errOut)
		}
	})

	t.Run("operand validation fails closed before external calls", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			wantCode string
		}{
			{
				name:     "missing operand",
				argv:     []string{"--json", "aur", "install"},
				wantCode: "usage.missing_argument",
			},
			{
				name:     "extra operand",
				argv:     []string{"--json", "aur", "install", "foo", "bar"},
				wantCode: "usage.invalid_argument",
			},
			{
				name:     "invalid pkgbase",
				argv:     []string{"--json", "aur", "install", "bad/name"},
				wantCode: "usage.invalid_target",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e, git, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
				code, out, _ := e.run(tc.argv...)
				if code != 2 {
					t.Fatalf("%s exit=%d want 2", tc.name, code)
				}
				if actual := envelopeErrorCode(t, decodeEnvelope(t, out)); actual != tc.wantCode {
					t.Fatalf("%s code=%s want %s", tc.name, actual, tc.wantCode)
				}
				if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 || git.callCount() != 0 ||
					probe.totalCalls() != 0 || runner.callCount() != 0 ||
					e.elev.callCount() != 0 || e.runner.callCount() != 0 {
					t.Fatalf("%s invoked external boundary", tc.name)
				}
			})
		}
	})
}

func TestV02ContractAURErrorMappingRedactionAndCodes(t *testing.T) {
	longSecret := "hunter2-value"
	cases := []struct {
		name       string
		err        error
		wantExit   int
		wantCode   string
		wantDiag   string
		forbidden  []string
		checkExtra func(*testing.T, map[string]any)
	}{
		{
			name: "aurgit review not found wrapped cause",
			err: fmt.Errorf("outer password=outer-secret %w", &aurgit.Error{
				Code:    aurgit.CodeReviewNotFound,
				Op:      "fetch",
				Pkgbase: "foo",
				Commit:  testCommitA,
				Reason:  "requested commit not found; https://alice:topsecret@example.invalid/x password=" + longSecret,
				Err:     errors.New("raw-git-secret"),
			}),
			wantExit:  4,
			wantCode:  "review.not_found",
			wantDiag:  "planner.review.not_found",
			forbidden: []string{"outer-secret", "alice", "topsecret", longSecret, "raw-git-secret"},
		},
		{
			name: "aurgit verification unsafe tree preserves diagnostic",
			err: &aurgit.Error{
				Code:       aurgit.CodeVerificationFailed,
				Diagnostic: aurgit.DiagnosticUnsafeTree,
				Op:         "read_tree",
				Pkgbase:    "foo",
				Commit:     testCommitA,
				Reason:     "unsafe mode; password=" + longSecret,
				Err:        errors.New("raw-tree-secret"),
			},
			wantExit:  5,
			wantCode:  "verification.failed",
			wantDiag:  "planner.review.unsafe_tree",
			forbidden: []string{longSecret, "raw-tree-secret"},
		},
		{
			name:      "aurgit unknown code falls back to runtime",
			err:       &aurgit.Error{Code: "weird.code", Op: "fetch", Reason: "password=" + longSecret, Err: errors.New("raw-unknown-git")},
			wantExit:  1,
			wantCode:  "runtime.error",
			forbidden: []string{longSecret, "raw-unknown-git"},
		},
		{
			name: "aurreview approval required preserves code",
			err: &aurreview.ReviewError{
				Code:       aurreview.CodeReviewRequired,
				Diagnostic: aurreview.DiagnosticReviewRequired,
				ExitCode:   5,
				Pkgbase:    "foo",
				Commit:     testCommitA,
				Reason:     "no approval record; password=" + longSecret,
			},
			wantExit:  5,
			wantCode:  "review.required",
			wantDiag:  "planner.review.required",
			forbidden: []string{longSecret},
		},
		{
			name: "aurreview store invalid approval preserves diagnostic",
			err: &aurreview.StoreError{
				Code:       "verification.failed",
				Diagnostic: aurreview.DiagnosticInvalidApproval,
				Reason:     "corrupt record token=tok-store-secret",
				Err:        errors.New("raw-store-secret"),
			},
			wantExit:  5,
			wantCode:  "verification.failed",
			wantDiag:  "planner.review.invalid_approval",
			forbidden: []string{"tok-store-secret", "raw-store-secret"},
		},
		{
			name: "aurreview store lock busy",
			err: &aurreview.StoreError{
				Code:   "environment.lock_busy",
				Reason: "lock busy token=tok-lock-secret",
			},
			wantExit:  3,
			wantCode:  "environment.lock_busy",
			forbidden: []string{"tok-lock-secret"},
		},
		{
			name: "buildsandbox dependency unmet preserves diagnostics",
			err: &buildsandbox.Error{
				Kind:       buildsandbox.ErrDependencyUnmet,
				Code:       "build.failed",
				Diagnostic: "planner.build.dependency_unmet",
				Message:    "missing dependency password=" + longSecret,
				Details: map[string]string{
					"dependency":      "makedep",
					"dependency_kind": "build",
					"pkgbase":         "foo",
					"password":        "pw-build-secret",
					"reason":          "missing",
				},
				Unmet: []buildsandbox.UnmetDependency{{
					Name:             "makedep",
					Kind:             buildsandbox.DependencyKindBuild,
					DeclaringPackage: "foo",
					Reason:           buildsandbox.DependencyReasonMissing,
				}},
				Err: errors.New("raw-build-secret"),
			},
			wantExit:  1,
			wantCode:  "build.failed",
			wantDiag:  "planner.build.dependency_unmet",
			forbidden: []string{longSecret, "pw-build-secret", "raw-build-secret"},
			checkExtra: func(t *testing.T, env map[string]any) {
				t.Helper()
				details := envelopeErrorDetails(t, env)
				if details["dependency"] != "makedep" || details["dependency_kind"] != "build" || details["reason"] != "missing" {
					t.Fatalf("dependency mapped details=%v", details)
				}
			},
		},
		{
			name: "aurmeta error preserves code and redacts details",
			err: &aurmeta.Error{
				ErrorCode:  "choice.required",
				ExitStatus: 5,
				Message:    "choose provider password=" + longSecret,
				Details: map[string]any{
					"hint":   "choose an exact pkgbase",
					"secret": "raw-aurmeta-secret",
					"token":  "tok-aurmeta-secret",
				},
				Cause: errors.New("raw-aurmeta-cause"),
			},
			wantExit:  5,
			wantCode:  "choice.required",
			forbidden: []string{longSecret, "raw-aurmeta-secret", "tok-aurmeta-secret", "raw-aurmeta-cause"},
		},
		{
			name: "config error preserves code and path",
			err: &config.Error{
				Code:    config.CodeUnknownKey,
				Message: "unknown config key password=" + longSecret,
				Path:    "/aur/build/unknown",
				Source:  "user",
				Hint:    "remove the unknown key",
				Err:     errors.New("raw-config-secret"),
			},
			wantExit:  3,
			wantCode:  "config.unknown_key",
			forbidden: []string{longSecret, "raw-config-secret"},
			checkExtra: func(t *testing.T, env map[string]any) {
				t.Helper()
				details := envelopeErrorDetails(t, env)
				if details["field"] != "/aur/build/unknown" || details["source"] != "user" {
					t.Fatalf("config mapped details=%v", details)
				}
			},
		},
		{
			name: "tty error preserves code and redacts reason",
			err: &tty.Error{
				Code:   tty.CodeConsentRequired,
				Reason: "--no-input password=" + longSecret,
			},
			wantExit:  5,
			wantCode:  "consent.required",
			forbidden: []string{longSecret},
			checkExtra: func(t *testing.T, env map[string]any) {
				t.Helper()
				details := envelopeErrorDetails(t, env)
				if reason, _ := details["reason"].(string); reason == "" {
					t.Fatalf("tty mapped details missing reason: %v", details)
				}
			},
		},
		{
			name: "opsjournal error preserves canonical code",
			err: &opsjournal.Error{
				Code:    opsjournal.CodeStateCorrupt,
				Message: "corrupt password=" + longSecret,
				Path:    "/state/secret-path",
				Err:     errors.New("raw-journal-secret"),
			},
			wantExit:  1,
			wantCode:  "state.corrupt",
			forbidden: []string{longSecret, "raw-journal-secret"},
		},
		{
			name: "elevation error preserves code and helper exit",
			err: &elevation.Error{
				Code:        errs.CodeElevationDenied,
				ProcessExit: 42,
				Op:          "elevate",
				Reason:      "denied password=" + longSecret,
			},
			wantExit:  5,
			wantCode:  "elevation.denied",
			forbidden: []string{longSecret},
			checkExtra: func(t *testing.T, env map[string]any) {
				t.Helper()
				details := envelopeErrorDetails(t, env)
				if details["helper_exit_code"] != float64(42) {
					t.Fatalf("elevation mapped details=%v", details)
				}
			},
		},
		{
			name:      "plain error redacts completely",
			err:       errors.New("password=" + longSecret + " raw-plain-secret"),
			wantExit:  1,
			wantCode:  "runtime.error",
			forbidden: []string{longSecret, "raw-plain-secret"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fail := mapError(tc.err)
			if fail == nil {
				t.Fatal("mapError returned nil")
			}
			if fail.exit != tc.wantExit {
				t.Fatalf("mapped exit=%d want %d", fail.exit, tc.wantExit)
			}
			env, combined := v02ContractAUREmitFailure(t, fail)
			if actual := envelopeErrorCode(t, env); actual != tc.wantCode {
				t.Fatalf("mapped code=%s want %s", actual, tc.wantCode)
			}
			if tc.wantDiag != "" {
				diags := envelopeDiagnostics(t, env)
				if len(diags) != 1 || diags[0]["code"] != tc.wantDiag {
					t.Fatalf("mapped diagnostics=%v want %s", diags, tc.wantDiag)
				}
			}
			v02ContractAURRequireNoSubstrings(t, combined, tc.forbidden...)
			if tc.checkExtra != nil {
				tc.checkExtra(t, env)
			}
		})
	}
}
