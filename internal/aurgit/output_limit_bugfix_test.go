package aurgit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// productionOutputLimitError mirrors the typed error returned by ExecRunner
// when either stdout or stderr exceeds its configured bound.
func productionOutputLimitError() error {
	return newError(CodeRuntimeError, "exec", "", "", "git output exceeds limit", errOutputLimit)
}

func TestOutputLimitOverflowMapsToUnsafeTree(t *testing.T) {
	lsOut := []byte(treeRecord("100644", "blob", oid1, "PKGBUILD"))

	t.Run("ls-tree wrapped overflow during ReadTree", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			if gitSubcmd(inv.Args) != "ls-tree" {
				t.Fatalf("unexpected subcommand %q after ls-tree overflow", gitSubcmd(inv.Args))
			}
			return Result{}, fmt.Errorf("SENSITIVE-CHILD-OUTPUT: %w", productionOutputLimitError())
		}
		_, err := w.ReadTree(context.Background(), testCommit)
		ae := assertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("diagnostic = %q, want %q", ae.Diagnostic, DiagnosticUnsafeTree)
		}
		if ae.Reason != "ls-tree output exceeds limit" {
			t.Fatalf("reason = %q, want %q", ae.Reason, "ls-tree output exceeds limit")
		}
		if ae.Op != "read_tree" || ae.Pkgbase != "example" || ae.Commit != testCommit {
			t.Fatalf("error fields = %+v", ae)
		}
		if strings.Contains(ae.Error(), "SENSITIVE") {
			t.Fatalf("leaked child output: %v", ae)
		}
		if calls := fr.Calls(); len(calls) != 1 {
			t.Fatalf("calls = %d, want only ls-tree", len(calls))
		}
		if tree := w.Tree(); tree.Commit != "" || len(tree.Files) != 0 {
			t.Fatalf("overflow tree was stored: %#v", tree)
		}
	})

	t.Run("ls-tree wrapped overflow during ReadFile", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			if gitSubcmd(inv.Args) != "ls-tree" {
				t.Fatalf("unexpected subcommand %q after ls-tree overflow", gitSubcmd(inv.Args))
			}
			return Result{}, productionOutputLimitError()
		}
		_, err := w.ReadFile(context.Background(), testCommit, "PKGBUILD", 1024)
		ae := assertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("diagnostic = %q, want %q", ae.Diagnostic, DiagnosticUnsafeTree)
		}
		if ae.Reason != "ls-tree output exceeds limit" {
			t.Fatalf("reason = %q, want %q", ae.Reason, "ls-tree output exceeds limit")
		}
		if ae.Op != "read_file" || ae.Pkgbase != "example" || ae.Commit != testCommit {
			t.Fatalf("error fields = %+v", ae)
		}
		if calls := fr.Calls(); len(calls) != 1 {
			t.Fatalf("calls = %d, want only ls-tree", len(calls))
		}
	})

	t.Run("cat-file wrapped overflow during ReadTree", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "ls-tree":
				return Result{Stdout: lsOut}, nil
			case "cat-file":
				return Result{}, fmt.Errorf("SENSITIVE-CHILD-OUTPUT: %w", productionOutputLimitError())
			default:
				t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		_, err := w.ReadTree(context.Background(), testCommit)
		ae := assertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("diagnostic = %q, want %q", ae.Diagnostic, DiagnosticUnsafeTree)
		}
		if ae.Reason != "blob exceeds size limit" {
			t.Fatalf("reason = %q, want %q", ae.Reason, "blob exceeds size limit")
		}
		if ae.Op != "read_tree" || ae.Pkgbase != "example" || ae.Commit != testCommit {
			t.Fatalf("error fields = %+v", ae)
		}
		if strings.Contains(ae.Error(), "SENSITIVE") {
			t.Fatalf("leaked child output: %v", ae)
		}
		if calls := fr.Calls(); len(calls) != 2 {
			t.Fatalf("calls = %d, want ls-tree plus cat-file", len(calls))
		}
		if tree := w.Tree(); tree.Commit != "" || len(tree.Files) != 0 {
			t.Fatalf("overflow tree was stored: %#v", tree)
		}
	})

	t.Run("cat-file wrapped overflow during ReadFile", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "ls-tree":
				return Result{Stdout: lsOut}, nil
			case "cat-file":
				return Result{}, productionOutputLimitError()
			default:
				t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		_, err := w.ReadFile(context.Background(), testCommit, "PKGBUILD", 1024)
		ae := assertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("diagnostic = %q, want %q", ae.Diagnostic, DiagnosticUnsafeTree)
		}
		if ae.Reason != "blob exceeds size limit" {
			t.Fatalf("reason = %q, want %q", ae.Reason, "blob exceeds size limit")
		}
		if ae.Op != "read_file" || ae.Pkgbase != "example" || ae.Commit != testCommit {
			t.Fatalf("error fields = %+v", ae)
		}
		if calls := fr.Calls(); len(calls) != 2 {
			t.Fatalf("calls = %d, want ls-tree plus cat-file", len(calls))
		}
	})
}

func TestNonLimitGitErrorsRetainExistingMappings(t *testing.T) {
	lsOut := []byte(treeRecord("100644", "blob", oid1, "PKGBUILD"))

	cases := []struct {
		name       string
		subcmd     string
		runErr     error
		result     Result
		wantCode   string
		wantReason string
		wantDiag   string
	}{
		{
			name:       "ls-tree generic wrapped exec error",
			subcmd:     "ls-tree",
			runErr:     fmt.Errorf("SENSITIVE %w", newError(CodeRuntimeError, "exec", "", "", "git execution failed", errors.New("boom"))),
			wantCode:   CodeRuntimeError,
			wantReason: "git execution failed",
		},
		{
			name:       "ls-tree missing tool",
			subcmd:     "ls-tree",
			runErr:     &Error{Code: CodeMissingTool, Reason: "SENSITIVE"},
			wantCode:   CodeMissingTool,
			wantReason: "git executable unavailable",
		},
		{
			name:       "ls-tree cancellation",
			subcmd:     "ls-tree",
			runErr:     fmt.Errorf("SENSITIVE %w", context.Canceled),
			wantCode:   CodeCancelled,
			wantReason: "operation cancelled",
		},
		{
			name:       "ls-tree nonzero exit",
			subcmd:     "ls-tree",
			result:     Result{ExitCode: 128, Stderr: []byte("SENSITIVE")},
			wantCode:   CodeReviewNotFound,
			wantReason: "commit tree not found",
		},
		{
			name:       "cat-file generic wrapped exec error",
			subcmd:     "cat-file",
			runErr:     newError(CodeRuntimeError, "exec", "", "", "git execution failed", errors.New("boom")),
			wantCode:   CodeRuntimeError,
			wantReason: "git execution failed",
		},
		{
			name:       "cat-file missing tool",
			subcmd:     "cat-file",
			runErr:     &Error{Code: CodeMissingTool, Reason: "SENSITIVE"},
			wantCode:   CodeMissingTool,
			wantReason: "git executable unavailable",
		},
		{
			name:       "cat-file cancellation",
			subcmd:     "cat-file",
			runErr:     context.Canceled,
			wantCode:   CodeCancelled,
			wantReason: "operation cancelled",
		},
		{
			name:       "cat-file nonzero exit",
			subcmd:     "cat-file",
			result:     Result{ExitCode: 1, Stderr: []byte("SENSITIVE")},
			wantCode:   CodeVerificationFailed,
			wantReason: "git cat-file failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, op := range []string{"read_tree", "read_file"} {
				t.Run(op, func(t *testing.T) {
					fr := &fakeRunner{}
					w := newTestWorkspace(t, fr)
					fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
						sub := gitSubcmd(inv.Args)
						if sub == "ls-tree" && tc.subcmd == "ls-tree" {
							return tc.result, tc.runErr
						}
						if sub == "ls-tree" && tc.subcmd == "cat-file" {
							return Result{Stdout: lsOut}, nil
						}
						if sub == "cat-file" && tc.subcmd == "cat-file" {
							return tc.result, tc.runErr
						}
						t.Fatalf("unexpected subcommand %q", sub)
						return Result{}, nil
					}

					var err error
					if op == "read_tree" {
						_, err = w.ReadTree(context.Background(), testCommit)
					} else {
						_, err = w.ReadFile(context.Background(), testCommit, "PKGBUILD", 1024)
					}
					ae := assertCode(t, err, tc.wantCode)
					if ae.Reason != tc.wantReason {
						t.Fatalf("reason = %q, want %q", ae.Reason, tc.wantReason)
					}
					if ae.Diagnostic != tc.wantDiag {
						t.Fatalf("diagnostic = %q, want %q", ae.Diagnostic, tc.wantDiag)
					}
					if ae.Op != op || ae.Pkgbase != "example" || ae.Commit != testCommit {
						t.Fatalf("error fields = %+v", ae)
					}
					if strings.Contains(ae.Error(), "SENSITIVE") || strings.Contains(ae.Error(), "boom") {
						t.Fatalf("leaked runner detail: %v", ae)
					}
				})
			}
		})
	}
}
