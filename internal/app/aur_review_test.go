package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"pscku/internal/aur"
	"pscku/internal/aurreview"
)

func standardReviewFiles() map[string]fakeGitFile {
	return testTree(map[string]string{
		".SRCINFO":   testSRCINFO,
		"PKGBUILD":   "pkgname=foo\npkgver=1.0\n",
		".install":   "post_install() { :; }\n",
		"bin/helper": "#!/bin/sh\necho hi\n",
	})
}

func newAURReviewEnv(t *testing.T, commits map[string]map[string]fakeGitFile, head string) (*testEnv, *fakeGitRunner) {
	t.Helper()
	e := newTestEnv(t)
	e.enableTTY()
	e.setStdin("approve\n")
	setAURResolve(e, map[string]string{"foo": "foo"})
	git := newFakeGitRunner(commits, head)
	e.deps.GitRunner = git
	return e, git
}

func approvalFilePath(e *testEnv, pkgbase, commit string) string {
	return filepath.Join(e.root, "state", "pscku", "v1", "approvals", aurreview.ApprovalKey(pkgbase, commit)+".json")
}

func stateApprovalsDir(e *testEnv) string {
	return filepath.Join(e.root, "state", "pscku", "v1", "approvals")
}

func tempEntriesPrefix(t *testing.T, prefix string) map[string]struct{} {
	t.Helper()
	entries, err := os.ReadDir(os.TempDir())
	if err != nil {
		t.Fatalf("read temp dir: %v", err)
	}
	out := make(map[string]struct{})
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			out[entry.Name()] = struct{}{}
		}
	}
	return out
}

func assertNoNewTempEntries(t *testing.T, prefix string, before map[string]struct{}) {
	t.Helper()
	after := tempEntriesPrefix(t, prefix)
	for name := range after {
		if _, ok := before[name]; !ok {
			t.Fatalf("temporary path left behind: %s%s", prefix, name)
		}
	}
}

func envelopeErrorDetails(t *testing.T, env map[string]any) map[string]any {
	t.Helper()
	errObj, ok := env["error"].(map[string]any)
	if !ok {
		t.Fatalf("missing error object: %v", env)
	}
	details, ok := errObj["details"].(map[string]any)
	if !ok {
		t.Fatalf("missing error details: %v", errObj)
	}
	return details
}

func envelopeDiagnostics(t *testing.T, env map[string]any) []map[string]any {
	t.Helper()
	details := envelopeErrorDetails(t, env)
	raw, ok := details["diagnostics"].([]any)
	if !ok {
		t.Fatalf("details.diagnostics missing: %v", details)
	}
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		diag, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("diagnostic is not an object: %v", item)
		}
		out = append(out, diag)
	}
	return out
}

func TestAURReviewJSONSuccessStreamsApprovalAndCleanup(t *testing.T) {
	files := standardReviewFiles()
	before := tempEntriesPrefix(t, reviewTempParentPattern)
	e, git := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)

	code, out, errOut := e.run("--json", "aur", "review", "foo")
	if code != 0 {
		t.Fatalf("aur review exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if env["command"] != "aur.review" || env["ok"] != true {
		t.Fatalf("aur review envelope = %v", env)
	}
	if strings.Contains(out, "PACKAGE REVIEW") {
		t.Fatalf("JSON stdout must not include review presentation: %q", out)
	}
	if !strings.Contains(errOut, "PACKAGE REVIEW") {
		t.Fatalf("JSON review presentation missing from stderr: %q", errOut)
	}
	if !strings.Contains(errOut, `(type "approve" to confirm):`) {
		t.Fatalf("approval prompt missing from stderr: %q", errOut)
	}
	if strings.Index(errOut, "PACKAGE REVIEW") > strings.Index(errOut, `(type "approve" to confirm):`) {
		t.Fatalf("review presentation must be shown before prompt: %q", errOut)
	}
	if !strings.Contains(errOut, ".install") || !strings.Contains(errOut, "Risk") {
		t.Fatalf("review presentation should include files and risks: %q", errOut)
	}
	for _, want := range []string{"PKGBUILD", ".SRCINFO", "bin/helper"} {
		if !strings.Contains(errOut, want) {
			t.Fatalf("review presentation missing %q: %q", want, errOut)
		}
	}
	if len(git.recorded()) == 0 {
		t.Fatalf("review did not use injected git runner")
	}
	if len(e.aur.infoCalls) != 1 {
		t.Fatalf("AUR info calls = %d, want 1 pkgbase resolution", len(e.aur.infoCalls))
	}

	data := env["data"].(map[string]any)
	approvalObj, ok := data["approval"].(map[string]any)
	if !ok {
		t.Fatalf("data.approval = %v", data)
	}
	if approvalObj["schema"] != aurreview.SchemaApprovalV1 ||
		approvalObj["pkgbase"] != "foo" || approvalObj["commit"] != testCommitA ||
		approvalObj["created_at"] != fixedNow.UTC().Format("2006-01-02T15:04:05Z07:00") {
		t.Fatalf("approval = %v", approvalObj)
	}
	rawFiles, ok := approvalObj["files"].([]any)
	if !ok || len(rawFiles) != len(files) {
		t.Fatalf("approval files = %v", approvalObj["files"])
	}
	gotPaths := make([]string, 0, len(rawFiles))
	gotModes := map[string]string{}
	for _, raw := range rawFiles {
		f := raw.(map[string]any)
		gotPaths = append(gotPaths, f["path"].(string))
		gotModes[f["path"].(string)] = f["mode"].(string)
	}
	wantPaths := make([]string, 0, len(files))
	for path := range files {
		wantPaths = append(wantPaths, path)
	}
	sort.Strings(wantPaths)
	if strings.Join(gotPaths, ",") != strings.Join(wantPaths, ",") {
		t.Fatalf("approval paths = %v, want %v", gotPaths, wantPaths)
	}
	if gotModes["bin/helper"] != aurreview.ModeExecutable || gotModes["PKGBUILD"] != aurreview.ModeRegular {
		t.Fatalf("approval modes = %v", gotModes)
	}

	path := approvalFilePath(e, "foo", testCommitA)
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("approval record missing: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("approval record mode = %04o, want 0600", info.Mode().Perm())
	}
	dirInfo, err := os.Lstat(stateApprovalsDir(e))
	if err != nil {
		t.Fatalf("approvals dir missing: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("approvals dir mode = %04o, want 0700", dirInfo.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read approval record: %v", err)
	}
	parsed, err := aurreview.ParseApproval(raw)
	if err != nil {
		t.Fatalf("parse stored approval: %v", err)
	}
	if parsed.Pkgbase != "foo" || parsed.Commit != testCommitA || len(parsed.Files) != len(files) {
		t.Fatalf("stored approval = %+v", parsed)
	}
	assertNoNewTempEntries(t, reviewTempParentPattern, before)
}

func TestAURReviewHumanPresentationAndPromptStreams(t *testing.T) {
	files := standardReviewFiles()
	e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	// Use default "approve" stdin, human mode.
	code, out, errOut := e.run("aur", "review", "foo")
	if code != 0 {
		t.Fatalf("human aur review exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "PACKAGE REVIEW") || !strings.Contains(out, "PKGBUILD") {
		t.Fatalf("human review presentation missing from stdout: %q", out)
	}
	if !strings.Contains(out, "Recorded AUR review approval for foo at "+testCommitA) {
		t.Fatalf("human success line missing from stdout: %q", out)
	}
	if strings.Contains(errOut, "PACKAGE REVIEW") {
		t.Fatalf("human review presentation must go to stdout, not stderr: %q", errOut)
	}
	if !strings.Contains(errOut, `(type "approve" to confirm):`) {
		t.Fatalf("human prompt missing from stderr: %q", errOut)
	}
	if _, err := os.Lstat(approvalFilePath(e, "foo", testCommitA)); err != nil {
		t.Fatalf("approval record missing after human review: %v", err)
	}
}

func TestAURReviewPreconditionsBeforeCalls(t *testing.T) {
	files := standardReviewFiles()
	cases := []struct {
		name       string
		setup      func(*testEnv)
		argv       []string
		wantExit   int
		wantCode   string
		checkNoTTY bool
	}{
		{
			name: "no tty",
			setup: func(e *testEnv) {
				e.setStdin("approve\n")
			},
			argv:     []string{"--json", "aur", "review", "foo"},
			wantExit: 5,
			wantCode: "review.required",
		},
		{
			name: "stdin only",
			setup: func(e *testEnv) {
				e.enableTTY()
				e.deps.TTY.Stderr = false
				e.setStdin("approve\n")
			},
			argv:     []string{"--json", "aur", "review", "foo"},
			wantExit: 5,
			wantCode: "review.required",
		},
		{
			name: "stderr only",
			setup: func(e *testEnv) {
				e.enableTTY()
				e.deps.TTY.Stdin = false
				e.setStdin("approve\n")
			},
			argv:     []string{"--json", "aur", "review", "foo"},
			wantExit: 5,
			wantCode: "review.required",
		},
		{
			name: "no input flag",
			setup: func(e *testEnv) {
				e.enableTTY()
				e.setStdin("approve\n")
			},
			argv:     []string{"--json", "--no-input", "aur", "review", "foo"},
			wantExit: 5,
			wantCode: "review.required",
		},
		{
			name: "offline flag",
			setup: func(e *testEnv) {
				e.enableTTY()
				e.setStdin("approve\n")
			},
			argv:     []string{"--json", "--offline", "aur", "review", "foo"},
			wantExit: 3,
			wantCode: "source.unavailable",
		},
		{
			name: "offline config",
			setup: func(e *testEnv) {
				e.enableTTY()
				e.setStdin("approve\n")
				writeUserConfig(t, e, `{"schema":"pscku.config.v1","network":{"offline":true}}`)
			},
			argv:     []string{"--json", "aur", "review", "foo"},
			wantExit: 3,
			wantCode: "source.unavailable",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			setAURResolve(e, map[string]string{"foo": "foo"})
			git := newFakeGitRunner(map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
			e.deps.GitRunner = git
			tc.setup(e)
			code, out, errOut := e.run(tc.argv...)
			if code != tc.wantExit {
				t.Fatalf("exit=%d want %d stderr=%s", code, tc.wantExit, errOut)
			}
			env := decodeEnvelope(t, out)
			if c := envelopeErrorCode(t, env); c != tc.wantCode {
				t.Fatalf("code=%s want %s", c, tc.wantCode)
			}
			if strings.Contains(errOut, `(type "approve" to confirm):`) {
				t.Fatalf("precondition failure must not prompt: %q", errOut)
			}
			if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 || git.callCount() != 0 {
				t.Fatalf("precondition failure invoked metadata/git")
			}
			if _, err := os.Lstat(stateApprovalsDir(e)); !os.IsNotExist(err) {
				t.Fatalf("precondition failure touched approvals state: %v", err)
			}
		})
	}
}

func TestAURReviewValidationResolveAndMissingRunner(t *testing.T) {
	files := standardReviewFiles()

	t.Run("invalid commit", func(t *testing.T) {
		e, git := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		code, out, _ := e.run("--json", "aur", "review", "foo", "--commit", "abc")
		if code != 2 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "usage.invalid_argument" {
			t.Fatalf("invalid commit code/exit = %d %s", code, out)
		}
		if len(e.aur.infoCalls) != 0 || git.callCount() != 0 {
			t.Fatalf("invalid commit invoked metadata/git")
		}
	})

	t.Run("choice required", func(t *testing.T) {
		e, git := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
			return []aur.Package{
				{ID: 1, Name: "foo", PackageBase: "zbase", Version: "1-1"},
				{ID: 2, Name: "foo", PackageBase: "abase", Version: "1-1"},
			}, nil
		}
		code, out, _ := e.run("--json", "aur", "review", "foo")
		if code != 5 {
			t.Fatalf("choice exit=%d want 5", code)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "choice.required" {
			t.Fatalf("choice code=%s", c)
		}
		if git.callCount() != 0 {
			t.Fatalf("ambiguous resolve invoked git")
		}
	})

	t.Run("package not found", func(t *testing.T) {
		e, git := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
			return nil, nil
		}
		code, out, _ := e.run("--json", "aur", "review", "foo")
		if code != 4 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "package.not_found" {
			t.Fatalf("not found code/exit = %d %s", code, out)
		}
		if git.callCount() != 0 {
			t.Fatalf("missing package invoked git")
		}
	})

	t.Run("upstream failed", func(t *testing.T) {
		e, git := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
			return nil, errors.New("upstream down")
		}
		code, out, _ := e.run("--json", "aur", "review", "foo")
		if code != 1 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "upstream.failed" {
			t.Fatalf("upstream code/exit = %d %s", code, out)
		}
		if git.callCount() != 0 {
			t.Fatalf("upstream failure invoked git")
		}
	})

	t.Run("missing git runner", func(t *testing.T) {
		e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		e.deps.GitRunner = nil
		code, out, errOut := e.run("--json", "aur", "review", "foo")
		if code != 3 {
			t.Fatalf("missing git runner exit=%d want 3 stderr=%s", code, errOut)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "environment.missing_tool" {
			t.Fatalf("missing git runner code = %s", c)
		}
		if len(e.aur.infoCalls) != 1 {
			t.Fatalf("resolve calls = %d, want 1", len(e.aur.infoCalls))
		}
		if strings.Contains(errOut, `(type "approve" to confirm):`) {
			t.Fatalf("missing runner fired prompt")
		}
	})
}

func TestAURReviewExactCommitAndMetadataErrors(t *testing.T) {
	t.Run("explicit missing commit", func(t *testing.T) {
		e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: standardReviewFiles()}, testCommitA)
		code, out, errOut := e.run("--json", "aur", "review", "foo", "--commit", testCommitB)
		if code != 4 {
			t.Fatalf("missing commit exit=%d want 4 stderr=%s", code, errOut)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "review.not_found" {
			t.Fatalf("missing commit code = %s", c)
		}
		if strings.Contains(errOut, `(type "approve" to confirm):`) {
			t.Fatalf("missing commit fired prompt")
		}
		if _, err := os.Lstat(approvalFilePath(e, "foo", testCommitB)); !os.IsNotExist(err) {
			t.Fatalf("missing commit wrote approval: %v", err)
		}
	})

	cases := []struct {
		name string
		tree map[string]string
		link bool
		want string
	}{
		{
			name: "srcinfo missing",
			tree: map[string]string{"PKGBUILD": "pkgname=foo\n"},
			want: "srcinfo_missing",
		},
		{
			name: "srcinfo parse failed",
			tree: map[string]string{".SRCINFO": "this is not valid\n", "PKGBUILD": "pkgname=foo\n"},
			want: "srcinfo_parse_failed",
		},
		{
			name: "srcinfo pkgbase mismatch",
			tree: map[string]string{".SRCINFO": "pkgbase = other\npkgver = 1\npkgrel = 1\n", "PKGBUILD": "pkgname=foo\n"},
			want: "srcinfo_pkgbase_mismatch",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := testTree(tc.tree)
			e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
			code, out, errOut := e.run("--json", "aur", "review", "foo")
			if code != 5 {
				t.Fatalf("%s exit=%d want 5 stderr=%s", tc.name, code, errOut)
			}
			env := decodeEnvelope(t, out)
			if c := envelopeErrorCode(t, env); c != "verification.failed" {
				t.Fatalf("%s code = %s", tc.name, c)
			}
			diags := envelopeDiagnostics(t, env)
			if len(diags) != 1 || diags[0]["code"] != "planner.review.invalid_metadata" {
				t.Fatalf("%s diagnostics = %v", tc.name, diags)
			}
			details := envelopeErrorDetails(t, env)
			if details["reason"] != tc.want {
				t.Fatalf("%s reason = %v, want %s", tc.name, details["reason"], tc.want)
			}
			if strings.Contains(errOut, `(type "approve" to confirm):`) {
				t.Fatalf("%s fired prompt", tc.name)
			}
			if _, err := os.Lstat(stateApprovalsDir(e)); !os.IsNotExist(err) {
				t.Fatalf("%s touched state: %v", tc.name, err)
			}
		})
	}

	t.Run("unsafe tree mode", func(t *testing.T) {
		files := standardReviewFiles()
		files["link"] = fakeGitFile{mode: "120000", content: []byte("target")}
		e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		code, out, errOut := e.run("--json", "aur", "review", "foo")
		if code != 5 {
			t.Fatalf("unsafe tree exit=%d want 5 stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "verification.failed" {
			t.Fatalf("unsafe tree code = %s", c)
		}
		diags := envelopeDiagnostics(t, env)
		if len(diags) != 1 || diags[0]["code"] != "planner.review.unsafe_tree" {
			t.Fatalf("unsafe tree diagnostics = %v", diags)
		}
	})
}

func TestAURReviewPromptCancelDoesNotWriteApproval(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"wrong word", "nope\n"},
		{"empty eof", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: standardReviewFiles()}, testCommitA)
			e.setStdin(tc.input)
			code, out, errOut := e.run("--json", "aur", "review", "foo")
			if code != 5 {
				t.Fatalf("cancel exit=%d want 5 stderr=%s", code, errOut)
			}
			env := decodeEnvelope(t, out)
			if c := envelopeErrorCode(t, env); c != "cancelled" {
				t.Fatalf("cancel code = %s", c)
			}
			if !strings.Contains(errOut, `(type "approve" to confirm):`) {
				t.Fatalf("cancel did not prompt: %q", errOut)
			}
			if _, err := os.Lstat(approvalFilePath(e, "foo", testCommitA)); !os.IsNotExist(err) {
				t.Fatalf("cancelled review wrote approval: %v", err)
			}
			if _, err := os.Lstat(stateApprovalsDir(e)); !os.IsNotExist(err) {
				t.Fatalf("cancelled review created approvals directory: %v", err)
			}
		})
	}
}

func TestAURReviewPriorDiffWarningsAndUnavailable(t *testing.T) {
	filesA := testTree(map[string]string{
		".SRCINFO": testSRCINFO,
		"PKGBUILD": "pkgname=foo\npkgver=1.0\n",
	})
	filesB := testTree(map[string]string{
		".SRCINFO": testSRCINFO,
		"PKGBUILD": "pkgname=foo\npkgver=2.0\n",
		"NEWFILE":  "added\n",
	})

	t.Run("prior diff and store warnings", func(t *testing.T) {
		git := newFakeGitRunner(map[string]map[string]fakeGitFile{
			testCommitA: filesA,
			testCommitB: filesB,
		}, testCommitA)
		e := newTestEnv(t)
		e.enableTTY()
		e.setStdin("approve\n")
		setAURResolve(e, map[string]string{"foo": "foo"})
		e.deps.GitRunner = git

		code, _, errOut := e.run("--json", "aur", "review", "foo")
		if code != 0 {
			t.Fatalf("initial review exit=%d stderr=%s", code, errOut)
		}
		// Add a corrupt approval record to exercise retained scan warnings.
		corruptPath := filepath.Join(stateApprovalsDir(e), strings.Repeat("f", 64)+".json")
		if err := os.WriteFile(corruptPath, []byte("not-json"), 0o600); err != nil {
			t.Fatalf("write corrupt approval: %v", err)
		}
		if err := os.Chmod(corruptPath, 0o600); err != nil {
			t.Fatalf("chmod corrupt approval: %v", err)
		}
		git.setHead(testCommitB)
		e.setStdin("approve\n")

		code, out, errOut := e.run("--json", "aur", "review", "foo")
		if code != 0 {
			t.Fatalf("second review exit=%d stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		warnings, _ := env["warnings"].([]any)
		foundCorrupt := false
		for _, raw := range warnings {
			w := raw.(map[string]any)
			if w["code"] == aurreview.ScanWarningApprovalCorrupt {
				foundCorrupt = true
			}
		}
		if !foundCorrupt {
			t.Fatalf("scan warning not retained: %v", warnings)
		}
		if !strings.Contains(errOut, "Prior commit: "+testCommitA) {
			t.Fatalf("prior commit not shown: %q", errOut)
		}
		if !strings.Contains(errOut, "-pkgver=1.0") || !strings.Contains(errOut, "+pkgver=2.0") {
			t.Fatalf("prior diff not rendered: %q", errOut)
		}
		if _, err := os.Lstat(approvalFilePath(e, "foo", testCommitB)); err != nil {
			t.Fatalf("second approval missing: %v", err)
		}
	})

	t.Run("prior unavailable shows full diff", func(t *testing.T) {
		git := newFakeGitRunner(map[string]map[string]fakeGitFile{testCommitA: filesA}, testCommitA)
		e := newTestEnv(t)
		e.enableTTY()
		e.setStdin("approve\n")
		setAURResolve(e, map[string]string{"foo": "foo"})
		e.deps.GitRunner = git
		code, _, errOut := e.run("--json", "aur", "review", "foo")
		if code != 0 {
			t.Fatalf("initial review exit=%d stderr=%s", code, errOut)
		}
		// Only commit B is now fetchable; prior commit A is unavailable.
		git.setCommit(testCommitB, filesB)
		git.mu.Lock()
		delete(git.commits, testCommitA)
		git.mu.Unlock()
		git.setHead(testCommitB)
		e.setStdin("approve\n")

		code, out, errOut := e.run("--json", "aur", "review", "foo")
		if code != 0 {
			t.Fatalf("prior unavailable review exit=%d stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		warnings, _ := env["warnings"].([]any)
		found := false
		for _, raw := range warnings {
			if raw.(map[string]any)["code"] == "review.prior_unavailable" {
				found = true
			}
		}
		if !found {
			t.Fatalf("prior unavailable warning missing: %v", warnings)
		}
		if !strings.Contains(errOut, "Prior commit: none") {
			t.Fatalf("prior commit should be none: %q", errOut)
		}
		if !strings.Contains(errOut, "--- /dev/null") || !strings.Contains(errOut, "+++ b/PKGBUILD") {
			t.Fatalf("full diff from nil prior not shown: %q", errOut)
		}
	})

	t.Run("same commit prior yields empty diff", func(t *testing.T) {
		git := newFakeGitRunner(map[string]map[string]fakeGitFile{testCommitA: filesA}, testCommitA)
		e := newTestEnv(t)
		e.enableTTY()
		setAURResolve(e, map[string]string{"foo": "foo"})
		e.deps.GitRunner = git
		e.setStdin("approve\n")
		if code, _, errOut := e.run("--json", "aur", "review", "foo"); code != 0 {
			t.Fatalf("initial review exit=%d stderr=%s", code, errOut)
		}
		e.setStdin("approve\n")
		code, out, errOut := e.run("--json", "aur", "review", "foo")
		if code != 0 {
			t.Fatalf("repeat review exit=%d stderr=%s", code, errOut)
		}
		_ = decodeEnvelope(t, out)
		if !strings.Contains(errOut, "Prior commit: "+testCommitA) {
			t.Fatalf("same commit prior not shown: %q", errOut)
		}
		if !strings.Contains(errOut, "Diff files (0):") {
			t.Fatalf("same commit diff should be empty: %q", errOut)
		}
	})
}

type failingWriter struct{}

func (failingWriter) Write(p []byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestAURReviewRenderFailureMapsRuntimeError(t *testing.T) {
	files := standardReviewFiles()
	e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	e.deps.Stdout = failingWriter{}
	code, _, errOut := e.run("aur", "review", "foo")
	if code != 1 {
		t.Fatalf("render failure exit=%d want 1 stderr=%s", code, errOut)
	}
	if !strings.Contains(errOut, "runtime.error") {
		t.Fatalf("render failure stderr missing runtime.error: %q", errOut)
	}
	if _, err := os.Lstat(approvalFilePath(e, "foo", testCommitA)); !os.IsNotExist(err) {
		t.Fatalf("render failure wrote approval: %v", err)
	}
}

func TestAURReviewStoredApprovalRecordMatchesReviewedTree(t *testing.T) {
	files := standardReviewFiles()
	e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	code, out, errOut := e.run("--json", "aur", "review", "foo")
	if code != 0 {
		t.Fatalf("review exit=%d stderr=%s", code, errOut)
	}
	_ = decodeEnvelope(t, out)
	raw, err := os.ReadFile(approvalFilePath(e, "foo", testCommitA))
	if err != nil {
		t.Fatalf("read approval: %v", err)
	}
	approval, err := aurreview.ParseApproval(raw)
	if err != nil {
		t.Fatalf("parse approval: %v", err)
	}
	if err := aurreview.ValidateApproval(approval); err != nil {
		t.Fatalf("validate approval: %v", err)
	}
	for _, f := range approval.Files {
		want, ok := files[f.Path]
		if !ok {
			t.Fatalf("approval includes unexpected path %q", f.Path)
		}
		if f.Mode != want.mode {
			t.Fatalf("approval mode %q = %s, want %s", f.Path, f.Mode, want.mode)
		}
		if f.SHA256 != aurreview.HashBytes(want.content) {
			t.Fatalf("approval hash %q mismatch", f.Path)
		}
	}
}
