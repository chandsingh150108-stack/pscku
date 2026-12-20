package app

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"pscku/internal/aurgit"
	"pscku/internal/aurmeta"
	"pscku/internal/aurreview"
	"pscku/internal/buildsandbox"
	"pscku/internal/errs"
)

func marshalFailure(t *testing.T, f *appFailure) (map[string]any, string) {
	t.Helper()
	if f == nil {
		t.Fatal("nil failure")
	}
	raw, err := json.Marshal(f.err)
	if err != nil {
		t.Fatalf("marshal failure: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("decode failure JSON: %v", err)
	}
	return obj, string(raw)
}

func failureDiagnostics(t *testing.T, obj map[string]any) []map[string]any {
	t.Helper()
	details, ok := obj["details"].(map[string]any)
	if !ok {
		t.Fatalf("failure missing details: %v", obj)
	}
	raw, ok := details["diagnostics"].([]any)
	if !ok {
		t.Fatalf("failure missing diagnostics: %v", details)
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

func TestMapErrorAURGitErrors(t *testing.T) {
	cases := []struct {
		name     string
		err      *aurgit.Error
		wantCode string
		wantExit int
		wantDiag string
	}{
		{
			name:     "source unavailable",
			err:      &aurgit.Error{Code: aurgit.CodeSourceUnavailable, Op: "fetch", Pkgbase: "foo", Commit: testCommitA, Reason: "offline mode", Err: errors.New("raw-child-secret")},
			wantCode: "source.unavailable", wantExit: 3,
		},
		{
			name:     "upstream failed",
			err:      &aurgit.Error{Code: aurgit.CodeUpstreamFailed, Op: "resolve_head", Pkgbase: "foo", Reason: "git ls-remote failed"},
			wantCode: "upstream.failed", wantExit: 1,
		},
		{
			name:     "review not found",
			err:      &aurgit.Error{Code: aurgit.CodeReviewNotFound, Op: "fetch", Pkgbase: "foo", Commit: testCommitA, Reason: "requested commit not found"},
			wantCode: "review.not_found", wantExit: 4, wantDiag: "planner.review.not_found",
		},
		{
			name:     "verification unsafe tree",
			err:      &aurgit.Error{Code: aurgit.CodeVerificationFailed, Diagnostic: aurgit.DiagnosticUnsafeTree, Op: "read_tree", Pkgbase: "foo", Commit: testCommitA, Reason: "unsupported tree entry mode"},
			wantCode: "verification.failed", wantExit: 5, wantDiag: "planner.review.unsafe_tree",
		},
		{
			name:     "missing tool",
			err:      &aurgit.Error{Code: aurgit.CodeMissingTool, Op: "exec", Reason: "git executable unavailable"},
			wantCode: "environment.missing_tool", wantExit: 3,
		},
		{
			name:     "io error",
			err:      &aurgit.Error{Code: aurgit.CodeIOError, Op: "workspace", Pkgbase: "foo", Reason: "create workspace"},
			wantCode: "io.error", wantExit: 1,
		},
		{
			name:     "runtime error",
			err:      &aurgit.Error{Code: aurgit.CodeRuntimeError, Op: "fetch", Pkgbase: "foo", Reason: "git init failed"},
			wantCode: "runtime.error", wantExit: 1,
		},
		{
			name:     "cancelled",
			err:      &aurgit.Error{Code: aurgit.CodeCancelled, Op: "fetch", Pkgbase: "foo", Reason: "context cancelled"},
			wantCode: "cancelled", wantExit: 5,
		},
		{
			name:     "unknown code falls back",
			err:      &aurgit.Error{Code: "weird.code", Op: "fetch", Pkgbase: "foo"},
			wantCode: "runtime.error", wantExit: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := mapError(tc.err)
			if f == nil {
				t.Fatal("mapError returned nil")
			}
			if f.exit != tc.wantExit {
				t.Fatalf("exit=%d want %d", f.exit, tc.wantExit)
			}
			obj, raw := marshalFailure(t, f)
			if obj["code"] != tc.wantCode {
				t.Fatalf("code=%v want %s", obj["code"], tc.wantCode)
			}
			if strings.Contains(raw, "raw-child-secret") {
				t.Fatalf("wrapped cause leaked into failure: %s", raw)
			}
			if tc.wantDiag != "" {
				diags := failureDiagnostics(t, obj)
				if len(diags) != 1 || diags[0]["code"] != tc.wantDiag {
					t.Fatalf("diagnostics = %v, want %s", diags, tc.wantDiag)
				}
				if diags[0]["severity"] != errs.SeverityError || diags[0]["stage"] == "" {
					t.Fatalf("diagnostic shape = %v", diags[0])
				}
			}
		})
	}
}

func TestMapErrorAURReviewErrors(t *testing.T) {
	longReason := strings.Repeat("é", 800)

	required := mapError(&aurreview.ReviewError{
		Code:       aurreview.CodeReviewRequired,
		Diagnostic: aurreview.DiagnosticReviewRequired,
		ExitCode:   5,
		Pkgbase:    "foo",
		Commit:     testCommitA,
		Reason:     "no approval record exists for exact pkgbase and commit",
	})
	if required.exit != 5 {
		t.Fatalf("review required exit=%d", required.exit)
	}
	obj, _ := marshalFailure(t, required)
	if obj["code"] != "review.required" {
		t.Fatalf("review required code=%v", obj["code"])
	}
	diags := failureDiagnostics(t, obj)
	if len(diags) != 1 || diags[0]["code"] != "planner.review.required" {
		t.Fatalf("review required diagnostics = %v", diags)
	}

	notFound := mapError(&aurreview.ReviewError{
		Code:     aurreview.CodeReviewNotFound,
		Pkgbase:  "foo",
		Commit:   testCommitA,
		Reason:   "queried approval record does not exist",
		ExitCode: 4,
	})
	obj, _ = marshalFailure(t, notFound)
	if notFound.exit != 4 || obj["code"] != "review.not_found" {
		t.Fatalf("review not found exit/code = %d %v", notFound.exit, obj)
	}
	diags = failureDiagnostics(t, obj)
	if len(diags) != 1 || diags[0]["code"] != "planner.review.not_found" {
		t.Fatalf("review not found diagnostics = %v", diags)
	}

	invalid := mapError(&aurreview.ReviewError{
		Code:       aurreview.CodeVerificationFailed,
		Diagnostic: aurreview.DiagnosticInvalidApproval,
		ExitCode:   5,
		Pkgbase:    "foo",
		Commit:     testCommitA,
		Reason:     longReason,
	})
	if invalid.exit != 5 {
		t.Fatalf("invalid approval exit=%d", invalid.exit)
	}
	obj, raw := marshalFailure(t, invalid)
	if obj["code"] != "verification.failed" {
		t.Fatalf("invalid approval code=%v", obj["code"])
	}
	if len(raw) > 8192 {
		t.Fatalf("invalid approval failure not bounded: %d bytes", len(raw))
	}
	diags = failureDiagnostics(t, obj)
	if len(diags) != 1 || diags[0]["code"] != "planner.review.invalid_approval" {
		t.Fatalf("invalid approval diagnostics = %v", diags)
	}
	details := obj["details"].(map[string]any)
	reason, _ := details["reason"].(string)
	if len(reason) > maxAURReasonBytes+3 || !utf8.ValidString(reason) || !strings.HasSuffix(reason, "...") {
		t.Fatalf("bounded reason = %q (len %d)", reason, len(reason))
	}

	storeInvalid := mapError(&aurreview.StoreError{
		Code:       "verification.failed",
		Diagnostic: aurreview.DiagnosticInvalidApproval,
		Reason:     "existing approval record differs",
		Err:        errors.New("raw-child-secret"),
	})
	if storeInvalid.exit != 5 {
		t.Fatalf("store invalid exit=%d", storeInvalid.exit)
	}
	obj, raw = marshalFailure(t, storeInvalid)
	if obj["code"] != "verification.failed" || strings.Contains(raw, "raw-child-secret") {
		t.Fatalf("store invalid failure = %s", raw)
	}
	diags = failureDiagnostics(t, obj)
	if len(diags) != 1 || diags[0]["code"] != "planner.review.invalid_approval" {
		t.Fatalf("store invalid diagnostics = %v", diags)
	}

	storeCases := []struct {
		err      *aurreview.StoreError
		wantCode string
		wantExit int
	}{
		{&aurreview.StoreError{Code: "environment.state_unavailable", Reason: "approvals directory unavailable"}, "environment.state_unavailable", 3},
		{&aurreview.StoreError{Code: "environment.lock_busy", Reason: "approval record lock busy"}, "environment.lock_busy", 3},
		{&aurreview.StoreError{Code: "io.error", Reason: "write approval record"}, "io.error", 1},
		{&aurreview.StoreError{Code: "weird.code"}, "runtime.error", 1},
	}
	for _, tc := range storeCases {
		f := mapError(tc.err)
		if f.exit != tc.wantExit {
			t.Fatalf("%s exit=%d want %d", tc.err.Code, f.exit, tc.wantExit)
		}
		obj, _ := marshalFailure(t, f)
		if obj["code"] != tc.wantCode {
			t.Fatalf("%s code=%v want %s", tc.err.Code, obj["code"], tc.wantCode)
		}
	}
}

func TestMapErrorBuildDependencyUnmetDiagnostics(t *testing.T) {
	t.Run("direct unmet list", func(t *testing.T) {
		be := &buildsandbox.Error{
			Kind:       buildsandbox.ErrDependencyUnmet,
			Code:       "build.failed",
			Diagnostic: "planner.build.dependency_unmet",
			Message:    "build/check dependency unmet in fixed rootfs: 2 unmet (1 build, 1 check)",
			Details: map[string]string{
				"dependency":      "glibc",
				"dependency_kind": "build",
				"pkgbase":         "foo",
				"reason":          "legacy_reason",
				"exit_code":       "7",
			},
			Unmet: []buildsandbox.UnmetDependency{
				{Name: "glibc", Constraint: ">=2", Kind: buildsandbox.DependencyKindBuild, DeclaringPackage: "foo", Reason: buildsandbox.DependencyReasonMissing},
				{Name: "checktool", Kind: buildsandbox.DependencyKindCheck, DeclaringPackage: "foo-sub", Reason: buildsandbox.DependencyReasonVersionUnmet},
			},
			Err: errors.New("raw-child-secret"),
		}
		f := mapError(be)
		if f.exit != 1 {
			t.Fatalf("dependency unmet exit=%d want 1", f.exit)
		}
		obj, raw := marshalFailure(t, f)
		if obj["code"] != "build.failed" {
			t.Fatalf("dependency unmet code=%v", obj["code"])
		}
		if strings.Contains(raw, "raw-child-secret") {
			t.Fatalf("dependency unmet leaked cause: %s", raw)
		}
		details := obj["details"].(map[string]any)
		for k, want := range map[string]string{
			"dependency": "glibc", "dependency_kind": "build", "pkgbase": "foo",
			"reason": "legacy_reason", "exit_code": "7",
		} {
			if got, _ := details[k].(string); got != want {
				t.Fatalf("legacy detail %s = %v, want %s", k, details[k], want)
			}
		}
		diags := failureDiagnostics(t, obj)
		if len(diags) != 2 {
			t.Fatalf("dependency diagnostics = %v", diags)
		}
		wantDeclaring := []string{"foo", "foo-sub"}
		wantKind := []string{"build", "check"}
		wantName := []string{"glibc", "checktool"}
		for i, diag := range diags {
			if diag["code"] != "planner.build.dependency_unmet" || diag["severity"] != errs.SeverityError ||
				diag["stage"] != errs.StageBuild || diag["message"] == "" || diag["hint"] == "" {
				t.Fatalf("diag[%d] shape = %v", i, diag)
			}
			dd := diag["details"].(map[string]any)
			if dd["dependency"] != wantName[i] || dd["dependency_kind"] != wantKind[i] ||
				dd["pkgbase"] != "foo" || dd["declaring_package"] != wantDeclaring[i] {
				t.Fatalf("diag[%d] details = %v", i, dd)
			}
		}
	})

	t.Run("dependency issues unwrap", func(t *testing.T) {
		inner := &buildsandbox.Error{
			Kind:       buildsandbox.ErrDependencyUnmet,
			Code:       "build.failed",
			Diagnostic: "planner.build.dependency_unmet",
			Unmet: []buildsandbox.UnmetDependency{
				{Name: "make", Kind: buildsandbox.DependencyKindBuild, DeclaringPackage: "foo"},
			},
		}
		outer := &buildsandbox.Error{
			Kind:       buildsandbox.ErrBuildFailed,
			Code:       "build.failed",
			Diagnostic: "planner.build.dependency_unmet",
			Message:    "wrapped dependency failure",
			Details:    map[string]string{"pkgbase": "foo"},
			Err:        inner,
		}
		f := mapError(outer)
		obj, _ := marshalFailure(t, f)
		diags := failureDiagnostics(t, obj)
		if len(diags) != 1 || diags[0]["code"] != "planner.build.dependency_unmet" {
			t.Fatalf("wrapped dependency diagnostics = %v", diags)
		}
		dd := diags[0]["details"].(map[string]any)
		if dd["dependency"] != "make" || dd["dependency_kind"] != "build" ||
			dd["pkgbase"] != "foo" || dd["declaring_package"] != "foo" {
			t.Fatalf("wrapped dependency details = %v", dd)
		}
	})

	t.Run("legacy detail fallback", func(t *testing.T) {
		be := &buildsandbox.Error{
			Kind:       buildsandbox.ErrDependencyUnmet,
			Code:       "build.failed",
			Diagnostic: "planner.build.dependency_unmet",
			Message:    "dependency unmet",
			Details: map[string]string{
				"dependency":      "make",
				"dependency_kind": "build",
				"pkgbase":         "foo",
			},
		}
		f := mapError(be)
		obj, _ := marshalFailure(t, f)
		diags := failureDiagnostics(t, obj)
		if len(diags) != 1 {
			t.Fatalf("fallback diagnostics = %v", diags)
		}
		dd := diags[0]["details"].(map[string]any)
		if dd["dependency"] != "make" || dd["dependency_kind"] != "build" ||
			dd["declaring_package"] != "foo" {
			t.Fatalf("fallback diagnostic details = %v", dd)
		}
	})
}

func TestMapErrorBuildSandboxErrors(t *testing.T) {
	cases := []struct {
		name     string
		err      *buildsandbox.Error
		wantCode string
		wantExit int
		wantDiag string
	}{
		{
			name: "sandbox unavailable",
			err: &buildsandbox.Error{
				Kind: buildsandbox.ErrSandboxUnavailable, Code: "sandbox.unavailable",
				Diagnostic: "build.sandbox_unavailable", Message: "fixed rootfs template is unavailable",
				Details: map[string]string{"missing_capabilities": "seccomp", "reason": "rootfs_metadata_invalid"},
			},
			wantCode: "sandbox.unavailable", wantExit: 3, wantDiag: "build.sandbox_unavailable",
		},
		{
			name: "config enum",
			err: &buildsandbox.Error{
				Kind: buildsandbox.ErrConfig, Code: "config.enum",
				Diagnostic: "config.enum", Message: "aur.build.backend must be one of bwrap, nspawn, podman",
			},
			wantCode: "config.enum", wantExit: 3, wantDiag: "config.enum",
		},
		{
			name: "policy refused",
			err: &buildsandbox.Error{
				Kind: buildsandbox.ErrPolicyRefused, Code: "policy.refused",
				Diagnostic: "policy.refused", Message: "aur.build.network=true is refused in v1",
			},
			wantCode: "policy.refused", wantExit: 5, wantDiag: "policy.refused",
		},
		{
			name: "install after build unsupported",
			err: &buildsandbox.Error{
				Kind: buildsandbox.ErrInstallAfterBuildUnsupported, Code: "policy.install_after_build_unsupported",
				Diagnostic: "policy.install_after_build_unsupported", Message: "install after build is unsupported",
			},
			wantCode: "policy.install_after_build_unsupported", wantExit: 5, wantDiag: "policy.install_after_build_unsupported",
		},
		{
			name: "network approval required",
			err: &buildsandbox.Error{
				Kind: buildsandbox.ErrNetworkApprovalRequired, Code: "consent.required",
				Diagnostic: "build.network_approval_required", Message: "network approval required",
			},
			wantCode: "consent.required", wantExit: 5, wantDiag: "build.network_approval_required",
		},
		{
			name: "cancelled",
			err: &buildsandbox.Error{
				Kind: buildsandbox.ErrCanceled, Code: "cancelled", Diagnostic: "cancelled", Message: "build canceled",
			},
			wantCode: "cancelled", wantExit: 5, wantDiag: "cancelled",
		},
		{
			name: "build timeout",
			err: &buildsandbox.Error{
				Kind: buildsandbox.ErrBuildFailed, Code: "build.failed", Diagnostic: "build.timeout",
				Message: "sandboxed makepkg build timed out", Details: map[string]string{"reason": "timeout"},
				Err: errors.New("raw-child-secret"),
			},
			wantCode: "build.failed", wantExit: 1, wantDiag: "build.timeout",
		},
		{
			name: "output invalid",
			err: &buildsandbox.Error{
				Kind: buildsandbox.ErrBuildFailed, Code: "build.failed", Diagnostic: "build.output_invalid",
				Message: "build produced no package artifacts",
			},
			wantCode: "build.failed", wantExit: 1, wantDiag: "build.output_invalid",
		},
		{
			name:     "kind fallback config",
			err:      &buildsandbox.Error{Kind: buildsandbox.ErrConfig, Message: "bad config"},
			wantCode: "config.syntax", wantExit: 3,
		},
		{
			name:     "kind fallback policy refused",
			err:      &buildsandbox.Error{Kind: buildsandbox.ErrPolicyRefused, Message: "refused"},
			wantCode: "policy.refused", wantExit: 5,
		},
		{
			name:     "kind fallback cancelled",
			err:      &buildsandbox.Error{Kind: buildsandbox.ErrCanceled, Message: "canceled"},
			wantCode: "cancelled", wantExit: 5,
		},
		{
			name:     "empty error runtime fallback",
			err:      &buildsandbox.Error{Message: "mystery"},
			wantCode: "runtime.error", wantExit: 1,
		},
		{
			name:     "unknown code runtime fallback",
			err:      &buildsandbox.Error{Code: "weird.code", Message: "mystery"},
			wantCode: "runtime.error", wantExit: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := mapError(tc.err)
			if f.exit != tc.wantExit {
				t.Fatalf("exit=%d want %d", f.exit, tc.wantExit)
			}
			obj, raw := marshalFailure(t, f)
			if obj["code"] != tc.wantCode {
				t.Fatalf("code=%v want %s", obj["code"], tc.wantCode)
			}
			if strings.Contains(raw, "raw-child-secret") {
				t.Fatalf("build error leaked cause: %s", raw)
			}
			if tc.wantDiag != "" {
				diags := failureDiagnostics(t, obj)
				if len(diags) != 1 || diags[0]["code"] != tc.wantDiag {
					t.Fatalf("diagnostics=%v want %s", diags, tc.wantDiag)
				}
				if diags[0]["message"] == "" || diags[0]["hint"] == "" {
					t.Fatalf("diagnostic missing message/hint: %v", diags[0])
				}
				dd := diags[0]["details"].(map[string]any)
				if tc.name == "build timeout" && dd["reason"] != "timeout" {
					t.Fatalf("timeout diagnostic details = %v", dd)
				}
				if tc.name == "sandbox unavailable" && dd["missing_capabilities"] != "seccomp" {
					t.Fatalf("sandbox diagnostic details = %v", dd)
				}
				details := obj["details"].(map[string]any)
				if tc.name == "sandbox unavailable" && details["reason"] != "rootfs_metadata_invalid" {
					t.Fatalf("legacy sandbox details = %v", details)
				}
			}
		})
	}
}

func TestMapErrorAURMetaAndHelpers(t *testing.T) {
	am := mapError(aurmeta.NewChoiceRequiredError("foo", []string{"zeta", "alpha"}))
	if am.exit != 5 {
		t.Fatalf("aurmeta choice exit=%d", am.exit)
	}
	obj, _ := marshalFailure(t, am)
	if obj["code"] != "choice.required" {
		t.Fatalf("aurmeta choice code=%v", obj["code"])
	}
	details := obj["details"].(map[string]any)
	if details["hint"] == nil {
		t.Fatalf("aurmeta hint not mapped: %v", details)
	}

	nf := mapError(aurmeta.NewPackageNotFoundError([]string{"foo"}))
	if nf.exit != 4 {
		t.Fatalf("aurmeta notfound exit=%d", nf.exit)
	}
	obj, _ = marshalFailure(t, nf)
	if obj["code"] != "package.not_found" {
		t.Fatalf("aurmeta notfound code=%v", obj["code"])
	}

	up := mapError(&aurmeta.Error{ErrorCode: "upstream.failed", Message: "AUR upstream request failed"})
	if up.exit != 1 {
		t.Fatalf("aurmeta upstream fallback exit=%d", up.exit)
	}

	if mapAURError(nil) != nil || mapError(nil) != nil {
		t.Fatal("nil error mapping must return nil")
	}
	plain := mapError(errors.New("raw child output secret"))
	_, raw := marshalFailure(t, plain)
	if plain.exit != 1 || strings.Contains(raw, "raw child output secret") {
		t.Fatalf("plain error mapping = %s", raw)
	}

	if got, err := hostArchNameFor("amd64"); err != nil || got != "x86_64" {
		t.Fatalf("hostArchNameFor(amd64) = %q, %v", got, err)
	}
	if got, err := hostArchNameFor("arm64"); err != nil || got != "aarch64" {
		t.Fatalf("hostArchNameFor(arm64) = %q, %v", got, err)
	}
	if got, err := hostArchNameFor("riscv64"); err == nil || got != "" {
		t.Fatalf("hostArchNameFor(riscv64) = %q, %v", got, err)
	}

	// Helper failure constructors keep canonical codes, diagnostics, and bounds.
	metaFail := invalidAURMetadataFailure("aur.build", "foo", testCommitA, strings.Repeat("x", 900))
	if metaFail.exit != 5 {
		t.Fatalf("invalid metadata exit=%d", metaFail.exit)
	}
	obj, _ = marshalFailure(t, metaFail)
	if obj["code"] != "verification.failed" {
		t.Fatalf("invalid metadata code=%v", obj["code"])
	}
	diags := failureDiagnostics(t, obj)
	if len(diags) != 1 || diags[0]["code"] != "planner.review.invalid_metadata" {
		t.Fatalf("invalid metadata diagnostics=%v", diags)
	}
	if reason := obj["details"].(map[string]any)["reason"].(string); len(reason) > maxAURReasonBytes+3 {
		t.Fatalf("invalid metadata reason not bounded: %d", len(reason))
	}

	approvalFail := invalidAURApprovalFailure("foo", testCommitA, "materialized files differ")
	obj, _ = marshalFailure(t, approvalFail)
	diags = failureDiagnostics(t, obj)
	if approvalFail.exit != 5 || obj["code"] != "verification.failed" ||
		len(diags) != 1 || diags[0]["code"] != "planner.review.invalid_approval" {
		t.Fatalf("invalid approval helper = %d %s", approvalFail.exit, obj)
	}

	consentFail := aurBuildConsentFailure("foo", testCommitA)
	obj, _ = marshalFailure(t, consentFail)
	diags = failureDiagnostics(t, obj)
	if consentFail.exit != 5 || obj["code"] != "consent.required" ||
		len(diags) != 1 || diags[0]["code"] != "build.network_approval_required" {
		t.Fatalf("consent failure helper = %d %s", consentFail.exit, obj)
	}

	cancelFail := aurBuildCancelledFailure("foo", testCommitA, "declined")
	if cancelFail.exit != 5 {
		t.Fatalf("cancel helper exit=%d", cancelFail.exit)
	}
	obj, _ = marshalFailure(t, cancelFail)
	if obj["code"] != "cancelled" {
		t.Fatalf("cancel helper code=%v", obj["code"])
	}

	persistFail := aurBuildConsentPersistFailure("foo", testCommitA)
	obj, _ = marshalFailure(t, persistFail)
	if persistFail.exit != 1 || obj["code"] != "io.error" {
		t.Fatalf("persist failure helper = %d %v", persistFail.exit, obj)
	}

	sandboxFail := aurSandboxUnavailableFailure("foo", testCommitA, "unsupported_architecture")
	obj, _ = marshalFailure(t, sandboxFail)
	diags = failureDiagnostics(t, obj)
	if sandboxFail.exit != 3 || obj["code"] != "sandbox.unavailable" ||
		len(diags) != 1 || diags[0]["code"] != "build.sandbox_unavailable" {
		t.Fatalf("sandbox helper = %d %s", sandboxFail.exit, obj)
	}

	toolFail := aurMissingToolFailure("aur.build", "git runner")
	obj, _ = marshalFailure(t, toolFail)
	if toolFail.exit != 3 || obj["code"] != "environment.missing_tool" {
		t.Fatalf("missing tool helper = %d %v", toolFail.exit, obj)
	}

	bounded := boundedAURReason(strings.Repeat("é", 800) + "\npassword=secret")
	if !utf8.ValidString(bounded) || len(bounded) > maxAURReasonBytes+3 || strings.Contains(bounded, "secret") {
		t.Fatalf("boundedAURReason = %q", bounded)
	}
}
