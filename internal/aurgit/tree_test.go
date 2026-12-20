package aurgit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"pscku/internal/aurreview"
)

func expectedSHA(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestReadTreeSuccessAndDeterministicOrder(t *testing.T) {
	entries := []struct {
		mode string
		oid  string
		path string
		data string
	}{
		{"100755", oid2, "bin/run", "#!/bin/sh\necho hi\n"},
		{"100644", oid1, "a.txt", "alpha"},
		{"100644", oid3, "A.txt", "upper"},
	}
	var ls strings.Builder
	contents := map[string][]byte{}
	for _, e := range entries {
		ls.WriteString(treeRecord(e.mode, "blob", e.oid, e.path))
		contents[e.oid] = []byte(e.data)
	}
	fr := &fakeRunner{}
	w := newTestWorkspace(t, fr)
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		switch gitSubcmd(inv.Args) {
		case "ls-tree":
			return Result{Stdout: []byte(ls.String())}, nil
		case "cat-file":
			rest := stripGitConfig(inv.Args)
			if len(rest) != 3 || rest[1] != "blob" {
				t.Fatalf("unexpected cat-file args: %#v", rest)
			}
			data, ok := contents[rest[2]]
			if !ok {
				t.Fatalf("unknown oid %q", rest[2])
			}
			return Result{Stdout: data}, nil
		default:
			t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
			return Result{}, nil
		}
	}

	tree, err := w.ReadTree(context.Background(), testCommit)
	if err != nil {
		t.Fatalf("ReadTree: %v", err)
	}
	if tree.Commit != testCommit {
		t.Fatalf("Tree.Commit = %q", tree.Commit)
	}
	wantPaths := []string{"A.txt", "a.txt", "bin/run"}
	if len(tree.Files) != len(wantPaths) {
		t.Fatalf("files = %d, want %d", len(tree.Files), len(wantPaths))
	}
	for i, p := range wantPaths {
		if tree.Files[i].Path != p {
			t.Fatalf("file[%d].Path = %q, want %q (tree must be byte-sorted)", i, tree.Files[i].Path, p)
		}
	}
	wantModes := []string{aurreview.ModeRegular, aurreview.ModeRegular, aurreview.ModeExecutable}
	wantOIDs := []string{oid3, oid1, oid2}
	wantData := []string{"upper", "alpha", "#!/bin/sh\necho hi\n"}
	for i := range tree.Files {
		f := tree.Files[i]
		if f.Mode != wantModes[i] || f.OID != wantOIDs[i] {
			t.Fatalf("file[%d] = %+v, want mode %q oid %q", i, f, wantModes[i], wantOIDs[i])
		}
		if f.SHA256 != expectedSHA([]byte(wantData[i])) || f.Size != int64(len(wantData[i])) {
			t.Fatalf("file[%d] digest/size = %q/%d, want %q/%d", i, f.SHA256, f.Size, expectedSHA([]byte(wantData[i])), len(wantData[i]))
		}
	}
	wantApproval := []aurreview.File{
		{Path: "A.txt", Mode: aurreview.ModeRegular, SHA256: expectedSHA([]byte("upper"))},
		{Path: "a.txt", Mode: aurreview.ModeRegular, SHA256: expectedSHA([]byte("alpha"))},
		{Path: "bin/run", Mode: aurreview.ModeExecutable, SHA256: expectedSHA([]byte("#!/bin/sh\necho hi\n"))},
	}
	if got := tree.ApprovalFiles(); !reflect.DeepEqual(got, wantApproval) {
		t.Fatalf("ApprovalFiles = %#v, want %#v", got, wantApproval)
	}
	if got := w.Tree(); !reflect.DeepEqual(got, tree) {
		t.Fatalf("Workspace.Tree() = %#v, want %#v", got, tree)
	}

	calls := fr.Calls()
	if len(calls) != 4 {
		t.Fatalf("calls = %d, want ls-tree+3 cat-file", len(calls))
	}
	checkGitArgs(t, calls[0].args, "ls-tree", "-r", "-z", "--full-tree", testCommit)
	if calls[0].maxStdout != MaxLsTreeBytes {
		t.Fatalf("ls-tree max stdout = %d, want %d", calls[0].maxStdout, MaxLsTreeBytes)
	}
	if !calls[0].hasDeadline || calls[0].timeout < TimeoutLocal-2*time.Second || calls[0].timeout > TimeoutLocal+2*time.Second {
		t.Fatalf("ls-tree timeout = %v (has=%v)", calls[0].timeout, calls[0].hasDeadline)
	}
	repoDir := calls[0].dir
	checkWorkspaceEnv(t, calls[0].env, w.Dir())
	for i, oid := range wantOIDs {
		c := calls[1+i]
		checkGitArgs(t, c.args, "cat-file", "blob", oid)
		if c.maxStdout != MaxTreeBlobBytes {
			t.Fatalf("cat-file[%d] max stdout = %d, want %d", i, c.maxStdout, MaxTreeBlobBytes)
		}
		if c.dir != repoDir {
			t.Fatalf("cat-file[%d] dir = %q, want %q", i, c.dir, repoDir)
		}
		if !c.hasDeadline || c.timeout > TimeoutLocal+2*time.Second {
			t.Fatalf("cat-file[%d] timeout = %v", i, c.timeout)
		}
	}

	// Deterministic repeated parse yields identical result.
	fr.Reset()
	again, err := w.ReadTree(context.Background(), testCommit)
	if err != nil || !reflect.DeepEqual(again, tree) {
		t.Fatalf("second ReadTree = (%#v,%v), want identical", again, err)
	}
}

func TestReadTreeEmpty(t *testing.T) {
	fr := &fakeRunner{}
	w := newTestWorkspace(t, fr)
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		if gitSubcmd(inv.Args) != "ls-tree" {
			t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
		}
		return Result{Stdout: nil}, nil
	}
	tree, err := w.ReadTree(context.Background(), testCommit)
	if err != nil {
		t.Fatalf("ReadTree empty: %v", err)
	}
	if len(tree.Files) != 0 || len(tree.ApprovalFiles()) != 0 {
		t.Fatalf("empty tree files = %#v", tree.Files)
	}
	if calls := fr.Calls(); len(calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(calls))
	}
}

func TestReadTreeRejectsUnsafeEntries(t *testing.T) {
	longPath := strings.Repeat("abcdefghij", 410) // 4100 bytes, components <=255
	deepPath := strings.Repeat("a/", 256) + "b"   // 257 components
	bigComponent := strings.Repeat("c", 256)
	cases := []struct {
		name string
		out  string
	}{
		{"symlink", treeRecord("120000", "blob", oid1, "link")},
		{"gitlink", treeRecord("160000", "commit", oid1, "sub")},
		{"mode 100664", treeRecord("100664", "blob", oid1, "f")},
		{"mode 100600", treeRecord("100600", "blob", oid1, "f")},
		{"type tree", treeRecord("040000", "tree", oid1, "dir")},
		{"type commit", treeRecord("100644", "commit", oid1, "f")},
		{"traversal path", treeRecord("100644", "blob", oid1, "../escape")},
		{"absolute path", treeRecord("100644", "blob", oid1, "/etc/passwd")},
		{"dot component", treeRecord("100644", "blob", oid1, "a/./b")},
		{"empty component", treeRecord("100644", "blob", oid1, "a//b")},
		{"backslash path", treeRecord("100644", "blob", oid1, "a\\b")},
		{"control path", treeRecord("100644", "blob", oid1, "bad\nname")},
		{"invalid utf8 path", treeRecord("100644", "blob", oid1, string([]byte{'b', 0xff}))},
		{"path bytes limit", treeRecord("100644", "blob", oid1, longPath)},
		{"path depth limit", treeRecord("100644", "blob", oid1, deepPath)},
		{"path component limit", treeRecord("100644", "blob", oid1, bigComponent)},
		{"duplicate path", treeRecord("100644", "blob", oid1, "same") + treeRecord("100644", "blob", oid2, "same")},
		{"uppercase oid", treeRecord("100644", "blob", strings.Repeat("A", 40), "f")},
		{"short oid", treeRecord("100644", "blob", oid1[:39], "f")},
		{"nonhex oid", treeRecord("100644", "blob", "g"+oid1[1:], "f")},
		{"empty path", treeRecord("100644", "blob", oid1, "")},
		{"missing tab", "100644 blob " + oid1 + "PKGBUILD\x00"},
		{"extra header field", "100644 blob " + oid1 + " extra\tPKGBUILD\x00"},
		{"missing NUL terminator", "100644 blob " + oid1 + "\tPKGBUILD"},
		{"empty record", "\x00"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fr := &fakeRunner{}
			w := newTestWorkspace(t, fr)
			fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
				if gitSubcmd(inv.Args) == "ls-tree" {
					return Result{Stdout: []byte(tc.out)}, nil
				}
				t.Fatalf("cat-file called for rejected tree")
				return Result{}, nil
			}
			_, err := w.ReadTree(context.Background(), testCommit)
			ae := assertCode(t, err, CodeVerificationFailed)
			if ae.Diagnostic != DiagnosticUnsafeTree {
				t.Fatalf("diagnostic = %q, want %q", ae.Diagnostic, DiagnosticUnsafeTree)
			}
			if ae.Pkgbase != "example" || ae.Commit != testCommit || ae.Op != "read_tree" {
				t.Fatalf("error fields = %+v", ae)
			}
			calls := fr.Calls()
			if len(calls) != 1 || gitSubcmd(calls[0].args) != "ls-tree" {
				t.Fatalf("calls = %#v, want only ls-tree", calls)
			}
		})
	}
}

func TestReadTreeEntryLimit(t *testing.T) {
	var b strings.Builder
	for i := 0; i <= MaxTreeEntries; i++ { // one more than allowed
		b.WriteString(treeRecord("100644", "blob", oid1, "f"+itoa(i)))
	}
	fr := &fakeRunner{}
	w := newTestWorkspace(t, fr)
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		if gitSubcmd(inv.Args) == "ls-tree" {
			return Result{Stdout: []byte(b.String())}, nil
		}
		t.Fatalf("cat-file called at entry limit")
		return Result{}, nil
	}
	_, err := w.ReadTree(context.Background(), testCommit)
	ae := assertCode(t, err, CodeVerificationFailed)
	if ae.Diagnostic != DiagnosticUnsafeTree {
		t.Fatalf("diagnostic = %q", ae.Diagnostic)
	}
	if calls := fr.Calls(); len(calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(calls))
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestReadTreeOutputLimits(t *testing.T) {
	t.Run("ls-tree output limit", func(t *testing.T) {
		big := bytes.Repeat([]byte{'x'}, int(MaxLsTreeBytes)+1)
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			if gitSubcmd(inv.Args) == "ls-tree" {
				return Result{Stdout: big}, nil
			}
			t.Fatalf("cat-file called after ls-tree limit")
			return Result{}, nil
		}
		_, err := w.ReadTree(context.Background(), testCommit)
		ae := assertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("diagnostic = %q", ae.Diagnostic)
		}
	})

	t.Run("blob size limit", func(t *testing.T) {
		big := bytes.Repeat([]byte{'a'}, int(MaxTreeBlobBytes)+1)
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "ls-tree":
				return Result{Stdout: []byte(treeRecord("100644", "blob", oid1, "big"))}, nil
			case "cat-file":
				return Result{Stdout: big}, nil
			default:
				t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		_, err := w.ReadTree(context.Background(), testCommit)
		ae := assertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("diagnostic = %q", ae.Diagnostic)
		}
	})

	t.Run("total tree bytes limit", func(t *testing.T) {
		// 5 * 53 MiB = 265 MiB > 256 MiB while each blob is under 64 MiB.
		blob := bytes.Repeat([]byte{'t'}, 53<<20)
		var ls strings.Builder
		for i, oid := range []string{oid1, oid2, oid3, oid4, oid5} {
			ls.WriteString(treeRecord("100644", "blob", oid, "file"+itoa(i)))
		}
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		catCalls := 0
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "ls-tree":
				return Result{Stdout: []byte(ls.String())}, nil
			case "cat-file":
				catCalls++
				return Result{Stdout: blob}, nil
			default:
				t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		_, err := w.ReadTree(context.Background(), testCommit)
		ae := assertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("diagnostic = %q", ae.Diagnostic)
		}
		if catCalls != 5 {
			t.Fatalf("cat-file calls = %d, want 5 (fifth exceeds total)", catCalls)
		}
	})
}

func TestReadTreeFailuresAndCancellation(t *testing.T) {
	t.Run("ls-tree nonzero means commit not found", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{ExitCode: 128, Stderr: []byte("SENSITIVE")}, nil
		}
		_, err := w.ReadTree(context.Background(), testCommit)
		ae := assertCode(t, err, CodeReviewNotFound)
		if strings.Contains(ae.Error(), "SENSITIVE") {
			t.Fatalf("leaked stderr: %v", ae)
		}
	})

	t.Run("ls-tree runner error", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{}, errors.New("boom SENSITIVE")
		}
		_, err := w.ReadTree(context.Background(), testCommit)
		ae := assertCode(t, err, CodeRuntimeError)
		if strings.Contains(ae.Error(), "SENSITIVE") {
			t.Fatalf("leaked runner error: %v", ae)
		}
	})

	t.Run("cat-file nonzero and runner errors", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		lsOut := []byte(treeRecord("100644", "blob", oid1, "f"))
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			if gitSubcmd(inv.Args) == "ls-tree" {
				return Result{Stdout: lsOut}, nil
			}
			return Result{ExitCode: 1}, nil
		}
		_, err := w.ReadTree(context.Background(), testCommit)
		assertCode(t, err, CodeVerificationFailed)

		fr.Reset()
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			if gitSubcmd(inv.Args) == "ls-tree" {
				return Result{Stdout: lsOut}, nil
			}
			return Result{}, &Error{Code: CodeMissingTool, Reason: "git unavailable"}
		}
		_, err = w.ReadTree(context.Background(), testCommit)
		assertCode(t, err, CodeMissingTool)
	})

	t.Run("invalid commit and nil context", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		for _, bad := range []string{"", "abc", strings.ToUpper(testCommit), testCommit[:39]} {
			_, err := w.ReadTree(context.Background(), bad)
			assertCode(t, err, CodeVerificationFailed)
		}
		_, err := w.ReadTree(nil, testCommit) //nolint:staticcheck
		assertCode(t, err, CodeRuntimeError)
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("invalid calls = %d, want 0", len(calls))
		}
	})

	t.Run("cancellation", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := w.ReadTree(ctx, testCommit)
		assertCode(t, err, CodeCancelled)
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("pre-canceled calls = %d, want 0", len(calls))
		}

		fr.Reset()
		lsOut := []byte(treeRecord("100644", "blob", oid1, "f"))
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			if gitSubcmd(inv.Args) == "ls-tree" {
				return Result{Stdout: lsOut}, nil
			}
			return Result{}, context.Canceled
		}
		_, err = w.ReadTree(context.Background(), testCommit)
		assertCode(t, err, CodeCancelled)
		if calls := fr.Calls(); len(calls) != 2 {
			t.Fatalf("canceled calls = %d, want 2", len(calls))
		}
	})
}
