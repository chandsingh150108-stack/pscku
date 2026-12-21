package app

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"pscku/internal/aurreview"
	"pscku/internal/logging"
)

const (
	aurReviewLogInvocationID = "fedcba9876543210fedcba9876543210"
	aurReviewLogAppVersion   = "0.4.0-test"
)

// aurReviewLogCapture installs an in-memory logger factory so tests can assert
// the exact operational and audit records emitted by aur review.
type aurReviewLogCapture struct {
	op    bytes.Buffer
	audit bytes.Buffer
	calls int
}

func installAURReviewLogCapture(e *testEnv) *aurReviewLogCapture {
	c := &aurReviewLogCapture{}
	e.deps.NewLogger = func(cfg logging.Config) (*logging.Logger, error) {
		c.calls++
		return logging.New(logging.Config{
			Writer:       &c.op,
			AuditWriter:  &c.audit,
			Now:          cfg.Now,
			AppVersion:   cfg.AppVersion,
			Component:    cfg.Component,
			InvocationID: cfg.InvocationID,
			Level:        cfg.Level,
			Quiet:        cfg.Quiet,
		})
	}
	return c
}

func aurReviewExpectedAuditRecord(key, pkgbase, commit string) string {
	return fmt.Sprintf(
		`{"schema_version":"1","ts":"2026-12-20T10:00:00.000Z","level":"INFO","event":"approval.changed","app_version":"%s","component":"cli","invocation_id":"%s","seq":1,"action":"approve","approval_kind":"aur_review","approval_id":"%s","commit":"%s","package_base":"%s","redaction_version":"1"}`+"\n",
		aurReviewLogAppVersion, aurReviewLogInvocationID, key, commit, pkgbase,
	)
}

func configureAURReviewLogIdentity(e *testEnv) {
	e.deps.AppVersion = aurReviewLogAppVersion
	e.deps.InvocationID = aurReviewLogInvocationID
}

type aurReviewFailWriter struct{}

func (aurReviewFailWriter) Write([]byte) (int, error) {
	return 0, errors.New("aur-review-log-sink-canary failure")
}

func TestAURReviewLoggingEmitsSingleAuditRecordOnNewApproval(t *testing.T) {
	files := standardReviewFiles()
	e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	configureAURReviewLogIdentity(e)
	capture := installAURReviewLogCapture(e)

	code, out, errOut := e.run("--json", "aur", "review", "foo")
	if code != 0 {
		t.Fatalf("aur review exit=%d stderr=%s", code, errOut)
	}
	_ = decodeEnvelope(t, out)

	key := aurreview.ApprovalKey("foo", testCommitA)
	want := aurReviewExpectedAuditRecord(key, "foo", testCommitA)
	if got := capture.audit.String(); got != want {
		t.Fatalf("audit records = %q, want %q", got, want)
	}
	if capture.op.Len() != 0 {
		t.Fatalf("aur review emitted operational records: %q", capture.op.String())
	}
	if capture.calls != 1 {
		t.Fatalf("logger factory calls = %d, want 1", capture.calls)
	}
	if info, err := os.Lstat(approvalFilePath(e, "foo", testCommitA)); err != nil {
		t.Fatalf("approval record missing: %v", err)
	} else if info.Mode().Perm() != 0o600 {
		t.Fatalf("approval mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestAURReviewLoggingIdempotentExistingApprovalEmitsNothing(t *testing.T) {
	files := standardReviewFiles()
	e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	saveBuildApproval(t, e, "foo", testCommitA, files)
	path := approvalFilePath(e, "foo", testCommitA)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read initial approval: %v", err)
	}
	configureAURReviewLogIdentity(e)
	capture := installAURReviewLogCapture(e)

	code, out, errOut := e.run("--json", "aur", "review", "foo")
	if code != 0 {
		t.Fatalf("idempotent aur review exit=%d stderr=%s", code, errOut)
	}
	_ = decodeEnvelope(t, out)

	if capture.audit.Len() != 0 {
		t.Fatalf("idempotent review emitted audit records: %q", capture.audit.String())
	}
	if capture.op.Len() != 0 {
		t.Fatalf("idempotent review emitted operational records: %q", capture.op.String())
	}
	if capture.calls != 0 {
		t.Fatalf("logger factory calls = %d, want 0", capture.calls)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read approval after review: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("idempotent review rewrote existing approval record")
	}
}

func TestAURReviewLoggingNoRecordOnDeclineOrFailure(t *testing.T) {
	cases := []struct {
		name     string
		argv     []string
		wantExit int
		wantCode string
		setup    func(*testEnv, *fakeGitRunner)
	}{
		{
			name:     "declined confirmation",
			argv:     []string{"--json", "aur", "review", "foo"},
			wantExit: 5,
			wantCode: "cancelled",
			setup: func(e *testEnv, _ *fakeGitRunner) {
				e.setStdin("no\n")
			},
		},
		{
			name:     "offline precondition",
			argv:     []string{"--json", "--offline", "aur", "review", "foo"},
			wantExit: 3,
			wantCode: "source.unavailable",
		},
		{
			name:     "missing exact commit",
			argv:     []string{"--json", "aur", "review", "foo", "--commit", testCommitB},
			wantExit: 4,
			wantCode: "review.not_found",
		},
		{
			name:     "render failure",
			argv:     []string{"aur", "review", "foo"},
			wantExit: 1,
			wantCode: "runtime.error",
			setup: func(e *testEnv, _ *fakeGitRunner) {
				e.deps.Stdout = failingWriter{}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := standardReviewFiles()
			e, git := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
			configureAURReviewLogIdentity(e)
			if tc.setup != nil {
				tc.setup(e, git)
			}
			capture := installAURReviewLogCapture(e)

			code, out, errOut := e.run(tc.argv...)
			if code != tc.wantExit {
				t.Fatalf("exit=%d want %d stderr=%s", code, tc.wantExit, errOut)
			}
			if tc.name != "render failure" {
				env := decodeEnvelope(t, out)
				if c := envelopeErrorCode(t, env); c != tc.wantCode {
					t.Fatalf("error code=%s want %s", c, tc.wantCode)
				}
			}
			if capture.audit.Len() != 0 {
				t.Fatalf("failed review emitted audit records: %q", capture.audit.String())
			}
			if capture.op.Len() != 0 {
				t.Fatalf("failed review emitted operational records: %q", capture.op.String())
			}
			if capture.calls != 0 {
				t.Fatalf("logger factory calls = %d, want 0", capture.calls)
			}
			if _, err := os.Lstat(approvalFilePath(e, "foo", testCommitA)); !os.IsNotExist(err) {
				t.Fatalf("failed review wrote approval: %v", err)
			}
		})
	}
}

func TestAURReviewLoggingSaveErrorEmitsNothing(t *testing.T) {
	files := standardReviewFiles()
	e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	// Create a private approvals directory with the exact key, then corrupt the
	// record so SaveWithStatus fails closed after the review prompt.
	saveBuildApproval(t, e, "foo", testCommitA, files)
	corruptPath := approvalFilePath(e, "foo", testCommitA)
	if err := os.WriteFile(corruptPath, []byte("not-json"), 0o600); err != nil {
		t.Fatalf("corrupt approval: %v", err)
	}
	if err := os.Chmod(corruptPath, 0o600); err != nil {
		t.Fatalf("chmod corrupt approval: %v", err)
	}
	configureAURReviewLogIdentity(e)
	capture := installAURReviewLogCapture(e)

	code, out, errOut := e.run("--json", "aur", "review", "foo")
	if code != 5 {
		t.Fatalf("save failure exit=%d want 5 stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "verification.failed" {
		t.Fatalf("save failure error code=%s want verification.failed", c)
	}
	if capture.audit.Len() != 0 {
		t.Fatalf("save failure emitted audit records: %q", capture.audit.String())
	}
	if capture.op.Len() != 0 {
		t.Fatalf("save failure emitted operational records: %q", capture.op.String())
	}
	if capture.calls != 0 {
		t.Fatalf("logger factory calls = %d, want 0", capture.calls)
	}
	raw, err := os.ReadFile(corruptPath)
	if err != nil {
		t.Fatalf("read corrupt record: %v", err)
	}
	if string(raw) != "not-json" {
		t.Fatalf("save failure modified existing record: %q", string(raw))
	}
}

func TestAURReviewLoggingPrivacyOnlyAuditFields(t *testing.T) {
	const (
		contentCanary = "AUR-REVIEW-CANARY-content-5c1d9e"
		pathCanary    = "canary-path-8b2f"
	)
	files := standardReviewFiles()
	files["PKGBUILD"] = fakeGitFile{
		mode:    "100644",
		content: []byte("pkgname=foo\npkgver=1.0\n# " + contentCanary + "\n"),
	}
	files["share/"+pathCanary+".txt"] = fakeGitFile{
		mode:    "100644",
		content: []byte(contentCanary + "\n"),
	}
	e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	configureAURReviewLogIdentity(e)
	capture := installAURReviewLogCapture(e)

	code, out, errOut := e.run("--json", "aur", "review", "foo")
	if code != 0 {
		t.Fatalf("aur review exit=%d stderr=%s", code, errOut)
	}
	_ = decodeEnvelope(t, out)

	want := aurReviewExpectedAuditRecord(aurreview.ApprovalKey("foo", testCommitA), "foo", testCommitA)
	if got := capture.audit.String(); got != want {
		t.Fatalf("audit records = %q, want %q", got, want)
	}
	if capture.op.Len() != 0 {
		t.Fatalf("aur review emitted operational records: %q", capture.op.String())
	}
	for _, buf := range []string{capture.audit.String(), capture.op.String()} {
		for _, canary := range []string{contentCanary, pathCanary} {
			if strings.Contains(buf, canary) {
				t.Fatalf("log leaked canary %q: %q", canary, buf)
			}
		}
		for _, field := range []string{`"path":`, `"source_id":`, `"url_origin":`, `"target_names":`, `"operation":`, `"error_code":`} {
			if strings.Contains(buf, field) {
				t.Fatalf("log contains unexpected field %s: %q", field, buf)
			}
		}
	}
}

func TestAURReviewLoggingFailureIsNonFatal(t *testing.T) {
	cases := []struct {
		name      string
		newLogger func(logging.Config) (*logging.Logger, error)
	}{
		{
			name: "factory error",
			newLogger: func(logging.Config) (*logging.Logger, error) {
				return nil, errors.New("aur-review-log-factory-canary failed")
			},
		},
		{
			name: "audit sink failure",
			newLogger: func(cfg logging.Config) (*logging.Logger, error) {
				return logging.New(logging.Config{
					Writer:       aurReviewFailWriter{},
					AuditWriter:  aurReviewFailWriter{},
					Now:          cfg.Now,
					AppVersion:   cfg.AppVersion,
					Component:    cfg.Component,
					InvocationID: cfg.InvocationID,
					Level:        cfg.Level,
					Quiet:        cfg.Quiet,
				})
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := standardReviewFiles()
			e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
			configureAURReviewLogIdentity(e)
			e.deps.NewLogger = tc.newLogger

			code, out, errOut := e.run("--json", "aur", "review", "foo")
			if code != 0 {
				t.Fatalf("review with logging failure exit=%d stderr=%s", code, errOut)
			}
			env := decodeEnvelope(t, out)
			if env["ok"] != true {
				t.Fatalf("review with logging failure envelope = %v", env)
			}
			if _, err := os.Lstat(approvalFilePath(e, "foo", testCommitA)); err != nil {
				t.Fatalf("logging failure prevented approval persistence: %v", err)
			}
			if strings.Contains(errOut, "aur-review-log") {
				t.Fatalf("logging failure leaked to stderr: %q", errOut)
			}
		})
	}
}
