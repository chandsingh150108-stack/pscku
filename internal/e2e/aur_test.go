package e2e

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"pscku/internal/aurgit"
)

type countingGitRunner struct {
	mu    sync.Mutex
	calls int
}

func (c *countingGitRunner) Run(ctx context.Context, inv aurgit.Invocation) (aurgit.Result, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return aurgit.Result{ExitCode: 1}, errors.New("unexpected git invocation")
}

func (c *countingGitRunner) callCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func assertNoAURBoundaries(t *testing.T, e *testEnv, git *countingGitRunner) {
	t.Helper()
	if git != nil && git.callCount() != 0 {
		t.Fatalf("refused AUR command invoked git runner %d times", git.callCount())
	}
	if e.runner.callCount() != 0 {
		t.Fatalf("refused AUR command invoked pacman runner: %v", e.runner.recorded())
	}
	if e.elev.callCount() != 0 {
		t.Fatalf("refused AUR command invoked elevation")
	}
	if e.gpg.callCount() != 0 {
		t.Fatalf("refused AUR command invoked keyring runner")
	}
	if e.aur.searchCallCount() != 0 || e.aur.infoCallCount() != 0 {
		t.Fatalf("refused AUR command invoked AUR metadata client: search=%d info=%d",
			e.aur.searchCallCount(), e.aur.infoCallCount())
	}
}

func writeAURBuildConfig(t *testing.T, e *testEnv, build string) {
	t.Helper()
	writeUserConfig(t, e, `{"schema":"pscku.config.v1","aur":{"build":`+build+`}}`)
}

func TestAURReviewNonTTYRequiredNoSideEffects(t *testing.T) {
	cases := []struct {
		name  string
		json  bool
		setup func(*testEnv)
		argv  []string
	}{
		{
			name: "json no tty",
			json: true,
			argv: []string{"--json", "aur", "review", "foo"},
		},
		{
			name: "human no tty",
			argv: []string{"aur", "review", "foo"},
		},
		{
			name: "no-input flag",
			json: true,
			setup: func(e *testEnv) {
				e.enableTTY()
				e.setStdin("approve\n")
			},
			argv: []string{"--json", "--no-input", "aur", "review", "foo"},
		},
		{
			name: "stderr not tty",
			json: true,
			setup: func(e *testEnv) {
				e.enableTTY()
				e.deps.TTY.Stderr = false
				e.setStdin("approve\n")
			},
			argv: []string{"--json", "aur", "review", "foo"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			git := &countingGitRunner{}
			e.deps.GitRunner = git
			if tc.setup != nil {
				tc.setup(e)
			}
			before := snapshotTree(t, e.root)

			code, out, errOut := e.run(tc.argv...)
			if tc.json {
				_, details := requireErrorEnvelope(t, code, out, errOut, 5, "review.required", "aur.review")
				if len(details) != 3 || details["operation"] != "aur.review" ||
					details["pkgbase"] != "foo" || details["reason"] != "interactive_review_required" {
					t.Fatalf("aur review details = %v", details)
				}
				if _, legacy := details["implemented"]; legacy {
					t.Fatalf("aur review must not report legacy implemented detail: %v", details)
				}
			} else {
				requireHumanError(t, code, out, errOut, 5, "review.required")
			}
			if strings.Contains(errOut, "PACKAGE REVIEW") || strings.Contains(errOut, `type "approve" to confirm`) {
				t.Fatalf("non-TTY review rendered presentation or prompt: %q", errOut)
			}
			assertNoAURBoundaries(t, e, git)
			if after := snapshotTree(t, e.root); !equalStrings(before, after) {
				t.Fatalf("non-TTY review modified filesystem:\nbefore=%v\nafter=%v", before, after)
			}
			assertNoSecretLeak(t, out, errOut)
		})
	}
}

func TestAURReviewOfflineAndUsageGatesNoSideEffects(t *testing.T) {
	t.Run("offline flag precedes TTY and metadata", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.setStdin("approve\n")
		git := &countingGitRunner{}
		e.deps.GitRunner = git
		before := snapshotTree(t, e.root)

		code, out, errOut := e.run("--json", "--offline", "aur", "review", "foo")
		_, details := requireErrorEnvelope(t, code, out, errOut, 3, "source.unavailable", "aur.review")
		if len(details) != 3 || details["operation"] != "aur.review" ||
			details["pkgbase"] != "foo" || details["offline"] != true {
			t.Fatalf("offline aur review details = %v", details)
		}
		if strings.Contains(errOut, "PACKAGE REVIEW") || strings.Contains(errOut, `type "approve" to confirm`) {
			t.Fatalf("offline review rendered presentation or prompt: %q", errOut)
		}
		assertNoAURBoundaries(t, e, git)
		if after := snapshotTree(t, e.root); !equalStrings(before, after) {
			t.Fatalf("offline review modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		assertNoSecretLeak(t, out, errOut)
	})

	t.Run("offline config precedes TTY and metadata", func(t *testing.T) {
		e := newTestEnv(t)
		writeUserConfig(t, e, `{"schema":"pscku.config.v1","network":{"offline":true}}`)
		e.enableTTY()
		e.setStdin("approve\n")
		git := &countingGitRunner{}
		e.deps.GitRunner = git
		before := snapshotTree(t, e.root)

		code, out, errOut := e.run("--json", "aur", "review", "foo")
		_, details := requireErrorEnvelope(t, code, out, errOut, 3, "source.unavailable", "aur.review")
		if len(details) != 3 || details["operation"] != "aur.review" ||
			details["pkgbase"] != "foo" || details["offline"] != true {
			t.Fatalf("offline-config aur review details = %v", details)
		}
		assertNoAURBoundaries(t, e, git)
		if after := snapshotTree(t, e.root); !equalStrings(before, after) {
			t.Fatalf("offline-config review modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		assertNoSecretLeak(t, out, errOut)
	})

	t.Run("human offline", func(t *testing.T) {
		e := newTestEnv(t)
		git := &countingGitRunner{}
		e.deps.GitRunner = git
		before := snapshotTree(t, e.root)

		code, out, errOut := e.run("--offline", "aur", "review", "foo")
		requireHumanError(t, code, out, errOut, 3, "source.unavailable")
		assertNoAURBoundaries(t, e, git)
		if after := snapshotTree(t, e.root); !equalStrings(before, after) {
			t.Fatalf("human offline review modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		assertNoSecretLeak(t, out, errOut)
	})

	usageCases := []struct {
		name string
		argv []string
		code string
	}{
		{"invalid pkgbase", []string{"--json", "aur", "review", "bad/name"}, "usage.invalid_target"},
		{"missing operand", []string{"--json", "aur", "review"}, "usage.missing_argument"},
		{"extra operand", []string{"--json", "aur", "review", "foo", "bar"}, "usage.invalid_argument"},
		{"unsupported flag", []string{"--json", "aur", "review", "foo", "--root", "/tmp"}, "usage.unsupported_flag"},
	}
	for _, tc := range usageCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			git := &countingGitRunner{}
			e.deps.GitRunner = git
			before := snapshotTree(t, e.root)

			code, out, errOut := e.run(tc.argv...)
			requireErrorEnvelope(t, code, out, errOut, 2, tc.code, "aur.review")
			assertNoAURBoundaries(t, e, git)
			if after := snapshotTree(t, e.root); !equalStrings(before, after) {
				t.Fatalf("usage-refused review modified filesystem:\nbefore=%v\nafter=%v", before, after)
			}
			assertNoSecretLeak(t, out, errOut)
		})
	}
}

func TestAURBuildOfflineAndSecurityGatesNoSideEffects(t *testing.T) {
	cases := []struct {
		name        string
		userConfig  string
		argv        []string
		wantExit    int
		wantCode    string
		wantOffline bool
	}{
		{
			name:        "offline flag",
			argv:        []string{"--json", "--offline", "aur", "build", "foo"},
			wantExit:    3,
			wantCode:    "source.unavailable",
			wantOffline: true,
		},
		{
			name:        "offline config",
			userConfig:  `{"schema":"pscku.config.v1","network":{"offline":true}}`,
			argv:        []string{"--json", "aur", "build", "foo"},
			wantExit:    3,
			wantCode:    "source.unavailable",
			wantOffline: true,
		},
		{
			name:       "nspawn backend",
			userConfig: `{"schema":"pscku.config.v1","aur":{"build":{"backend":"nspawn"}}}`,
			argv:       []string{"--json", "aur", "build", "foo"},
			wantExit:   3,
			wantCode:   "sandbox.unavailable",
		},
		{
			name:       "podman backend",
			userConfig: `{"schema":"pscku.config.v1","aur":{"build":{"backend":"podman"}}}`,
			argv:       []string{"--json", "aur", "build", "foo"},
			wantExit:   3,
			wantCode:   "sandbox.unavailable",
		},
		{
			name:       "network true refused",
			userConfig: `{"schema":"pscku.config.v1","aur":{"build":{"network":true}}}`,
			argv:       []string{"--json", "aur", "build", "foo"},
			wantExit:   5,
			wantCode:   "policy.refused",
		},
		{
			name:       "install after build refused",
			userConfig: `{"schema":"pscku.config.v1","aur":{"build":{"install_after_build":true}}}`,
			argv:       []string{"--json", "aur", "build", "foo"},
			wantExit:   5,
			wantCode:   "policy.install_after_build_unsupported",
		},
		{
			name:       "invalid backend enum",
			userConfig: `{"schema":"pscku.config.v1","aur":{"build":{"backend":"docker"}}}`,
			argv:       []string{"--json", "aur", "build", "foo"},
			wantExit:   3,
			wantCode:   "config.enum",
		},
		{
			name:       "wrong network type",
			userConfig: `{"schema":"pscku.config.v1","aur":{"build":{"network":"yes"}}}`,
			argv:       []string{"--json", "aur", "build", "foo"},
			wantExit:   3,
			wantCode:   "config.type",
		},
		{
			name:       "unknown build key",
			userConfig: `{"schema":"pscku.config.v1","aur":{"build":{"disable_sandbox":true}}}`,
			argv:       []string{"--json", "aur", "build", "foo"},
			wantExit:   3,
			wantCode:   "config.unknown_key",
		},
		{
			name:       "config gate precedes offline",
			userConfig: `{"schema":"pscku.config.v1","aur":{"build":{"network":true}}}`,
			argv:       []string{"--json", "--offline", "aur", "build", "foo"},
			wantExit:   5,
			wantCode:   "policy.refused",
		},
		{
			name:     "offline missing operand",
			argv:     []string{"--json", "--offline", "aur", "build"},
			wantExit: 2,
			wantCode: "usage.missing_argument",
		},
		{
			name:     "invalid pkgbase",
			argv:     []string{"--json", "--offline", "aur", "build", "bad/name"},
			wantExit: 2,
			wantCode: "usage.invalid_target",
		},
		{
			name:     "extra operand",
			argv:     []string{"--json", "--offline", "aur", "build", "foo", "bar"},
			wantExit: 2,
			wantCode: "usage.invalid_argument",
		},
		{
			name:     "unsupported flag",
			argv:     []string{"--json", "--offline", "aur", "build", "foo", "--yes"},
			wantExit: 2,
			wantCode: "usage.unsupported_flag",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			if tc.userConfig != "" {
				writeUserConfig(t, e, tc.userConfig)
			}
			git := &countingGitRunner{}
			e.deps.GitRunner = git
			before := snapshotTree(t, e.root)

			code, out, errOut := e.run(tc.argv...)
			_, details := requireErrorEnvelope(t, code, out, errOut, tc.wantExit, tc.wantCode, "aur.build")
			if tc.wantOffline {
				if len(details) != 3 || details["operation"] != "aur.build" ||
					details["pkgbase"] != "foo" || details["offline"] != true {
					t.Fatalf("offline aur build details = %v", details)
				}
			}
			assertNoAURBoundaries(t, e, git)
			if after := snapshotTree(t, e.root); !equalStrings(before, after) {
				t.Fatalf("refused aur build modified filesystem:\nbefore=%v\nafter=%v", before, after)
			}
			assertNoSecretLeak(t, out, errOut)
		})
	}
}

func TestAURInstallFailClosedUnchanged(t *testing.T) {
	e := newTestEnv(t)
	git := &countingGitRunner{}
	e.deps.GitRunner = git
	before := snapshotTree(t, e.root)

	code, out, errOut := e.run("--json", "aur", "install", "foo")
	_, details := requireErrorEnvelope(t, code, out, errOut, 5, "policy.verified_staging_unavailable", "aur.install")
	if len(details) != 2 || details["pkgbase"] != "foo" {
		t.Fatalf("aur install details = %v", details)
	}
	hint, _ := details["hint"].(string)
	if !strings.Contains(hint, "no local package path is passed to root") {
		t.Fatalf("aur install details hint = %q", hint)
	}
	if !strings.Contains(errOut, "no local package path is passed to root") {
		t.Fatalf("aur install stderr missing fail-closed hint: %q", errOut)
	}
	assertNoAURBoundaries(t, e, git)
	assertNoSecretLeak(t, out, errOut)

	code, out, errOut = e.run("aur", "install", "foo")
	requireHumanError(t, code, out, errOut, 5, "policy.verified_staging_unavailable")
	if !strings.Contains(errOut, "no local package path is passed to root") {
		t.Fatalf("human aur install stderr missing fail-closed hint: %q", errOut)
	}
	assertNoAURBoundaries(t, e, git)
	assertNoSecretLeak(t, out, errOut)

	for _, tc := range []struct {
		name string
		argv []string
		code string
	}{
		{"missing operand", []string{"--json", "aur", "install"}, "usage.missing_argument"},
		{"extra operand", []string{"--json", "aur", "install", "foo", "bar"}, "usage.invalid_argument"},
		{"invalid pkgbase", []string{"--json", "aur", "install", "bad/name"}, "usage.invalid_target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := e.run(tc.argv...)
			requireErrorEnvelope(t, code, out, errOut, 2, tc.code, "aur.install")
			assertNoAURBoundaries(t, e, git)
			assertNoSecretLeak(t, out, errOut)
		})
	}
	if after := snapshotTree(t, e.root); !equalStrings(before, after) {
		t.Fatalf("fail-closed aur install modified filesystem:\nbefore=%v\nafter=%v", before, after)
	}
}

func TestAURMutatingCommandsRootRefusedBeforeConfig(t *testing.T) {
	for _, cmd := range []string{"review", "build", "install"} {
		t.Run(cmd, func(t *testing.T) {
			e := newTestEnv(t)
			e.euid = 0
			git := &countingGitRunner{}
			e.deps.GitRunner = git
			before := snapshotTree(t, e.root)
			missingConfig := filepath.Join(e.root, "missing-config.json")

			code, out, errOut := e.run("--json", "--config", missingConfig, "aur", cmd, "foo")
			_, details := requireErrorEnvelope(t, code, out, errOut, 5, "policy.root_execution_denied", "aur."+cmd)
			if details["command"] != "aur."+cmd {
				t.Fatalf("root aur %s details = %v", cmd, details)
			}
			assertNoAURBoundaries(t, e, git)
			if after := snapshotTree(t, e.root); !equalStrings(before, after) {
				t.Fatalf("root aur %s refusal modified filesystem:\nbefore=%v\nafter=%v", cmd, before, after)
			}
			assertNoSecretLeak(t, out, errOut)
		})
	}
}

func TestBinaryAURSecurityGatesOfflineSafe(t *testing.T) {
	b := newBinaryEnv(t, "success")
	networkCfg := filepath.Join(b.root, "network.json")
	fileMode600(t, networkCfg, `{"schema":"pscku.config.v1","aur":{"build":{"network":true}}}`)
	installCfg := filepath.Join(b.root, "install-after-build.json")
	fileMode600(t, installCfg, `{"schema":"pscku.config.v1","aur":{"build":{"install_after_build":true}}}`)
	backendCfg := filepath.Join(b.root, "backend.json")
	fileMode600(t, backendCfg, `{"schema":"pscku.config.v1","aur":{"build":{"backend":"nspawn"}}}`)

	cases := []struct {
		name     string
		argv     []string
		wantExit int
		wantCode string
	}{
		{"network config refused", []string{"--json", "--config", networkCfg, "aur", "build", "foo"}, 5, "policy.refused"},
		{"install after build refused", []string{"--json", "--config", installCfg, "aur", "build", "foo"}, 5, "policy.install_after_build_unsupported"},
		{"nspawn backend refused", []string{"--json", "--config", backendCfg, "aur", "build", "foo"}, 3, "sandbox.unavailable"},
		{"offline build", []string{"--json", "--offline", "aur", "build", "foo"}, 3, "source.unavailable"},
		{"offline review", []string{"--json", "--offline", "aur", "review", "foo"}, 3, "source.unavailable"},
		{"non-tty review", []string{"--json", "aur", "review", "foo"}, 5, "review.required"},
		{"install fail closed", []string{"--json", "aur", "install", "foo"}, 5, "policy.verified_staging_unavailable"},
		{"invalid build pkgbase", []string{"--json", "--offline", "aur", "build", "bad/name"}, 2, "usage.invalid_target"},
		{"missing build pkgbase", []string{"--json", "--offline", "aur", "build"}, 2, "usage.missing_argument"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := b.run(tc.argv...)
			wantCommand := "aur.build"
			for _, arg := range tc.argv {
				if arg == "review" {
					wantCommand = "aur.review"
				} else if arg == "install" {
					wantCommand = "aur.install"
				}
			}
			requireErrorEnvelope(t, code, out, errOut, tc.wantExit, tc.wantCode, wantCommand)
			assertNoSecretLeak(t, out, errOut)
		})
	}
	b.assertNoShimCalls()
}
