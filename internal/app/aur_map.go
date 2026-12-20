package app

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"pscku/internal/aurgit"
	"pscku/internal/aurmeta"
	"pscku/internal/aurreview"
	"pscku/internal/buildsandbox"
	"pscku/internal/errs"
)

const maxAURReasonBytes = 512

// mapAURError maps typed AUR/AUR-build errors to canonical CLI failures.
// It must be called before the generic runtime fallback in mapError.
func mapAURError(err error) *appFailure {
	if err == nil {
		return nil
	}
	if fail := mapAURGitError(err); fail != nil {
		return fail
	}
	if fail := mapAURReviewStoreError(err); fail != nil {
		return fail
	}
	if fail := mapAURReviewError(err); fail != nil {
		return fail
	}
	if fail := mapBuildSandboxError(err); fail != nil {
		return fail
	}
	if fail := mapAURMetaError(err); fail != nil {
		return fail
	}
	return nil
}

func boundedAURReason(s string) string {
	s = errs.SanitizeText(s)
	if len(s) <= maxAURReasonBytes {
		return s
	}
	cut := maxAURReasonBytes
	for cut > 0 && cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func aurGitStage(op string) string {
	switch op {
	case "resolve_head", "ls-remote":
		return errs.StageResolve
	case "read_tree", "read_file", "verify_commit", "try_fetch":
		return errs.StageVerify
	default:
		return errs.StageFetch
	}
}

func mapAURGitError(err error) *appFailure {
	var ae *aurgit.Error
	if !errors.As(err, &ae) || ae == nil {
		return nil
	}
	code := ae.Code
	if code == "" || !errs.IsCanonicalCode(code) {
		code = errs.CodeRuntimeError
	}
	message := "AUR Git operation failed"
	hint := "retry the AUR operation"
	switch code {
	case "source.unavailable":
		message = "AUR git source is unavailable in the requested mode"
		hint = "run online to fetch the exact AUR commit; no persistent AUR workspace cache exists"
	case "upstream.failed":
		message = "AUR upstream git operation failed"
		hint = "verify network connectivity and retry the exact commit resolution"
	case "review.not_found":
		message = "the requested AUR commit or file was not found in the fetched repository"
		hint = "verify the exact full commit SHA exists in the AUR repository"
	case "verification.failed":
		message = "AUR git tree or file verification failed"
		hint = "re-run pscku aur review for a validated exact commit; unsafe or oversized trees are refused"
	case "environment.missing_tool":
		message = "required git executable or runner is unavailable"
		hint = "install git at the fixed /usr/bin/git path or use RunMain"
	case "io.error":
		message = "AUR git workspace operation failed"
		hint = "check temporary workspace filesystem availability"
	case "runtime.error":
		message = "AUR git operation failed"
		hint = "retry the AUR review or build operation"
	case "cancelled":
		message = "AUR operation was canceled"
		hint = "retry when ready"
	}
	details := map[string]any{}
	if ae.Op != "" {
		details["git_operation"] = ae.Op
	}
	if ae.Pkgbase != "" {
		details["pkgbase"] = ae.Pkgbase
	}
	if ae.Commit != "" {
		details["commit"] = ae.Commit
	}
	if ae.Reason != "" {
		details["reason"] = boundedAURReason(ae.Reason)
	}
	diagCode := ae.Diagnostic
	if diagCode == "" {
		switch code {
		case "review.not_found":
			diagCode = "planner.review.not_found"
		case "verification.failed":
			diagCode = "verify.approval_mismatch"
		}
	}
	if diagCode != "" {
		diag := errs.NewErrorDiagnostic(diagCode, aurGitStage(ae.Op), message)
		if ae.Pkgbase != "" {
			diag = diag.WithSubject(ae.Pkgbase)
		}
		diagDetails := map[string]any{}
		if ae.Reason != "" {
			diagDetails["reason"] = boundedAURReason(ae.Reason)
		}
		if ae.Op != "" {
			diagDetails["git_operation"] = ae.Op
		}
		if len(diagDetails) > 0 {
			diag = diag.WithDetails(diagDetails)
		}
		details["diagnostics"] = []errs.Diagnostic{*diag}
	}
	return newFailure(code, message, hint, details, errs.ExitForCode(code))
}

func mapAURReviewError(err error) *appFailure {
	var re *aurreview.ReviewError
	if !errors.As(err, &re) || re == nil {
		return nil
	}
	code := string(re.Code)
	if code == "" || !errs.IsCanonicalCode(code) {
		code = errs.CodeRuntimeError
	}
	message := "AUR review gate failed"
	hint := "run pscku aur review for the exact pkgbase and commit"
	diagCode := string(re.Diagnostic)
	switch code {
	case "review.required":
		message = "interactive AUR review approval is required"
		hint = "run pscku aur review interactively for the exact pkgbase and commit"
		if diagCode == "" {
			diagCode = "planner.review.required"
		}
	case "review.not_found":
		message = "the referenced AUR review approval record was not found"
		hint = "run pscku aur review for the exact commit to create an approval record"
		if diagCode == "" {
			diagCode = "planner.review.not_found"
		}
	case "verification.failed":
		message = "AUR approval record is invalid or does not match the reviewed package"
		hint = "re-run pscku aur review for the exact commit and changed files"
		if diagCode == "" {
			diagCode = "planner.review.invalid_approval"
		}
	}
	exit := re.ExitCode
	if exit == 0 {
		exit = errs.ExitForCode(code)
	}
	reason := boundedAURReason(re.Reason)
	details := map[string]any{}
	if re.Pkgbase != "" {
		details["pkgbase"] = re.Pkgbase
	}
	if re.Commit != "" {
		details["commit"] = re.Commit
	}
	if reason != "" {
		details["reason"] = reason
	}
	if diagCode != "" {
		diag := errs.NewErrorDiagnostic(diagCode, errs.StageVerify, message)
		if re.Pkgbase != "" {
			diag = diag.WithSubject(re.Pkgbase)
		}
		diagDetails := map[string]any{}
		if reason != "" {
			diagDetails["reason"] = reason
		}
		if re.Pkgbase != "" {
			diagDetails["pkgbase"] = re.Pkgbase
		}
		if re.Commit != "" {
			diagDetails["commit"] = re.Commit
		}
		if len(diagDetails) > 0 {
			diag = diag.WithDetails(diagDetails)
		}
		diag = diag.WithHint(hint)
		details["diagnostics"] = []errs.Diagnostic{*diag}
	}
	return newFailure(code, message, hint, details, exit)
}

func mapAURReviewStoreError(err error) *appFailure {
	var se *aurreview.StoreError
	if !errors.As(err, &se) || se == nil {
		return nil
	}
	code := se.Code
	if code == "" || !errs.IsCanonicalCode(code) {
		code = errs.CodeRuntimeError
	}
	message := "AUR approval state operation failed"
	hint := "inspect the durable pscku state directory and retry"
	stage := errs.StageRecordState
	switch code {
	case "verification.failed":
		message = "AUR approval record is invalid or insecure"
		hint = "run pscku aur review for the exact commit to create a clean approval record"
		stage = errs.StageVerify
	case "environment.state_unavailable":
		message = "durable AUR approval state is unavailable or unsafe"
		hint = "ensure XDG_STATE_HOME points to a private user-owned state directory"
	case "environment.lock_busy":
		message = "AUR approval state lock is busy"
		hint = "wait for the concurrent pscku operation to finish and retry"
	case "io.error":
		message = "AUR approval state operation failed"
		hint = "check durable state filesystem availability and retry"
	}
	reason := boundedAURReason(se.Reason)
	details := map[string]any{}
	if reason != "" {
		details["reason"] = reason
	}
	diagCode := string(se.Diagnostic)
	if code == "verification.failed" && diagCode == "" {
		diagCode = "planner.review.invalid_approval"
	}
	if code != "verification.failed" && se.Diagnostic == "" {
		diagCode = ""
	}
	if diagCode != "" {
		diagMsg := message
		if code == "verification.failed" {
			diagMsg = "AUR approval record is invalid or does not match the reviewed package"
		}
		diag := errs.NewErrorDiagnostic(diagCode, stage, diagMsg)
		diagDetails := map[string]any{}
		if reason != "" {
			diagDetails["reason"] = reason
		}
		if len(diagDetails) > 0 {
			diag = diag.WithDetails(diagDetails)
		}
		if code == "verification.failed" {
			diag = diag.WithHint("re-run pscku aur review for the exact commit and changed files")
		}
		details["diagnostics"] = []errs.Diagnostic{*diag}
	}
	return newFailure(code, message, hint, details, errs.ExitForCode(code))
}

func buildSandboxStage(diag string, code string) string {
	switch {
	case diag == "build.failed", diag == "build.timeout", diag == "build.output_invalid",
		diag == "build.network_approval_required", diag == "cancelled",
		code == errs.CodeBuildFailed, code == errs.CodeConsentRequired, code == errs.CodeCancelled:
		return errs.StageBuild
	case diag == "sandbox.unavailable", diag == "config.enum", diag == "config.type",
		diag == "config.unknown_key", diag == "config.duplicate_key", diag == "config.syntax",
		code == errs.CodeConfigEnum || code == errs.CodeConfigType ||
			code == errs.CodeConfigUnknownKey || code == errs.CodeConfigSyntax ||
			code == errs.CodeConfigDuplicateKey || code == errs.CodeSandboxUnavailable:
		return errs.StageResolve
	default:
		return errs.StageBuild
	}
}

func mapBuildSandboxError(err error) *appFailure {
	var be *buildsandbox.Error
	if !errors.As(err, &be) || be == nil {
		return nil
	}
	unmet := append([]buildsandbox.UnmetDependency(nil), be.Unmet...)
	if len(unmet) == 0 {
		unmet = buildsandbox.DependencyIssues(err)
	}

	code := be.Code
	if code == "" {
		switch {
		case errors.Is(be.Kind, buildsandbox.ErrConfig):
			code = errs.CodeConfigSyntax
		case errors.Is(be.Kind, buildsandbox.ErrSandboxUnavailable):
			code = errs.CodeSandboxUnavailable
		case errors.Is(be.Kind, buildsandbox.ErrInstallAfterBuildUnsupported):
			code = errs.CodePolicyInstallAfterBuildUnsupported
		case errors.Is(be.Kind, buildsandbox.ErrPolicyRefused):
			code = errs.CodePolicyRefused
		case errors.Is(be.Kind, buildsandbox.ErrNetworkApprovalRequired):
			code = errs.CodeConsentRequired
		case errors.Is(be.Kind, buildsandbox.ErrCanceled):
			code = errs.CodeCancelled
		case errors.Is(be.Kind, buildsandbox.ErrDependencyUnmet),
			errors.Is(be.Kind, buildsandbox.ErrBuildFailed):
			code = errs.CodeBuildFailed
		default:
			code = errs.CodeRuntimeError
		}
	}
	if !errs.IsCanonicalCode(code) {
		code = errs.CodeRuntimeError
	}

	details := make(map[string]any, len(be.Details)+1)
	for k, v := range be.Details {
		details[k] = v
	}

	dependencyFailure := len(unmet) > 0 ||
		errors.Is(be.Kind, buildsandbox.ErrDependencyUnmet) ||
		be.Diagnostic == "planner.build.dependency_unmet"
	if dependencyFailure {
		code = errs.CodeBuildFailed
		basePkg := buildDetailString(details, "pkgbase")
		if len(unmet) == 0 {
			unmet = []buildsandbox.UnmetDependency{{
				Name:             buildDetailString(details, "dependency"),
				Kind:             buildDetailString(details, "dependency_kind"),
				DeclaringPackage: buildDetailString(details, "declaring_package"),
			}}
		}
		diags := make([]errs.Diagnostic, 0, len(unmet))
		for _, u := range unmet {
			name := u.Name
			if name == "" {
				name = buildDetailString(details, "dependency")
			}
			kind := u.Kind
			if kind == "" {
				kind = buildDetailString(details, "dependency_kind")
			}
			declaring := u.DeclaringPackage
			if declaring == "" {
				declaring = buildDetailString(details, "declaring_package")
			}
			pkgbase := basePkg
			if pkgbase == "" {
				pkgbase = declaring
			}
			if declaring == "" {
				declaring = pkgbase
			}
			msg := fmt.Sprintf("unmet AUR %s dependency: %s", kind, name)
			if kind == "" {
				msg = fmt.Sprintf("unmet AUR build/check dependency: %s", name)
			}
			hint := "provision the required dependency in the fixed administrator-provisioned build rootfs; v1 never auto-installs AUR build/check dependencies"
			diagDetails := map[string]any{
				"dependency":        name,
				"dependency_kind":   kind,
				"pkgbase":           pkgbase,
				"declaring_package": declaring,
			}
			diag := errs.NewErrorDiagnostic("planner.build.dependency_unmet", errs.StageBuild, msg).
				WithDetails(diagDetails).
				WithHint(hint)
			if pkgbase != "" {
				diag = diag.WithSubject(pkgbase)
			}
			diags = append(diags, *diag)
		}
		details["diagnostics"] = diags
		message := be.Message
		if message == "" {
			message = "AUR build failed: required build/check dependencies are unmet"
		}
		hint := "provision missing build/check dependencies in the fixed bwrap rootfs; v1 never auto-installs AUR build dependencies"
		return newFailure(errs.CodeBuildFailed, message, hint, details, errs.ExitRuntime)
	}

	message := be.Message
	hint := "inspect the AUR build failure details and retry"
	switch code {
	case errs.CodeSandboxUnavailable:
		if message == "" {
			message = "AUR build sandbox is unavailable"
		}
		hint = "ensure the fixed /usr/bin/bwrap sandbox and administrator-provisioned rootfs template are available"
	case errs.CodePolicyRefused:
		if message == "" {
			message = "AUR build policy refused the request"
		}
		hint = "use the fixed bwrap sandbox; network builds require per-invocation --allow-network with interactive stdin+stderr TTY approval"
	case errs.CodePolicyInstallAfterBuildUnsupported:
		if message == "" {
			message = "install-after-build is unsupported"
		}
		hint = "installation is a separate explicit step; v1 never installs after build"
	case errs.CodeConsentRequired:
		if message == "" {
			message = "interactive confirmation is required for network-enabled AUR builds"
		}
		hint = "run with stdin and stderr on an interactive TTY without --no-input and confirm explicitly"
	case errs.CodeCancelled:
		if message == "" {
			message = "AUR build was cancelled"
		}
		hint = "retry when ready"
	case errs.CodeConfigEnum, errs.CodeConfigType, errs.CodeConfigUnknownKey,
		errs.CodeConfigDuplicateKey, errs.CodeConfigSyntax:
		if message == "" {
			message = "AUR build configuration is invalid"
		}
		hint = "fix the reported aur.build configuration value"
	case errs.CodeBuildFailed:
		if message == "" {
			message = "AUR build failed"
		}
		hint = "inspect the reported build failure details; v1 never falls back to unsandboxed builds"
	}

	if be.Diagnostic != "" {
		diag := errs.NewErrorDiagnostic(be.Diagnostic, buildSandboxStage(be.Diagnostic, code), message)
		if pkgbase := buildDetailString(details, "pkgbase"); pkgbase != "" {
			diag = diag.WithSubject(pkgbase)
		}
		diagDetails := map[string]any{}
		for k, v := range details {
			if k == "diagnostics" {
				continue
			}
			diagDetails[k] = v
		}
		if len(diagDetails) > 0 {
			diag = diag.WithDetails(diagDetails)
		}
		diag = diag.WithHint(hint)
		details["diagnostics"] = []errs.Diagnostic{*diag}
	}
	return newFailure(code, message, hint, details, errs.ExitForCode(code))
}

func buildDetailString(details map[string]any, key string) string {
	if v, ok := details[key].(string); ok {
		return v
	}
	return ""
}

func mapAURMetaError(err error) *appFailure {
	var aurErr *aurmeta.Error
	if !errors.As(err, &aurErr) || aurErr == nil {
		return nil
	}
	exit := aurErr.ExitStatus
	if exit == 0 {
		exit = errs.ExitForCode(aurErr.ErrorCode)
	}
	details := cloneDetails(aurErr.Details)
	return newFailure(aurErr.ErrorCode, aurErr.Message, hintFromDetails(details), details, exit)
}

func invalidAURMetadataFailure(operation, pkgbase, commit, reason string) *appFailure {
	reason = boundedAURReason(reason)
	msg := "AUR .SRCINFO metadata is missing or invalid"
	hint := "ensure the exact commit contains a valid .SRCINFO whose pkgbase matches the requested package"
	diagDetails := map[string]any{"reason": reason}
	if pkgbase != "" {
		diagDetails["pkgbase"] = pkgbase
	}
	if commit != "" {
		diagDetails["commit"] = commit
	}
	diag := errs.NewErrorDiagnostic("planner.review.invalid_metadata", errs.StageVerify, msg).
		WithDetails(diagDetails).
		WithHint(hint)
	if pkgbase != "" {
		diag = diag.WithSubject(pkgbase)
	}
	details := map[string]any{
		"operation":   operation,
		"pkgbase":     pkgbase,
		"commit":      commit,
		"reason":      reason,
		"diagnostics": []errs.Diagnostic{*diag},
	}
	return newFailure(errs.CodeVerificationFailed, msg, hint, details, errs.ExitPolicy)
}

func invalidAURApprovalFailure(pkgbase, commit, reason string) *appFailure {
	reason = boundedAURReason(reason)
	msg := "AUR approval record is invalid or does not match the current reviewed files"
	hint := "re-run pscku aur review for the exact commit and changed files"
	diagDetails := map[string]any{"reason": reason}
	if pkgbase != "" {
		diagDetails["pkgbase"] = pkgbase
	}
	if commit != "" {
		diagDetails["commit"] = commit
	}
	diag := errs.NewErrorDiagnostic("planner.review.invalid_approval", errs.StageVerify, msg).
		WithDetails(diagDetails).
		WithHint(hint)
	if pkgbase != "" {
		diag = diag.WithSubject(pkgbase)
	}
	details := map[string]any{
		"operation":   "aur.build",
		"pkgbase":     pkgbase,
		"commit":      commit,
		"reason":      reason,
		"diagnostics": []errs.Diagnostic{*diag},
	}
	return newFailure(errs.CodeVerificationFailed, msg, hint, details, errs.ExitPolicy)
}

func aurBuildConsentFailure(pkgbase, commit string) *appFailure {
	msg := "network-enabled AUR build requires explicit interactive confirmation"
	hint := "run with stdin and stderr on an interactive TTY without --no-input and type an explicit yes"
	diag := errs.NewErrorDiagnostic("build.network_approval_required", errs.StageBuild, msg).
		WithHint(hint)
	if pkgbase != "" {
		diag = diag.WithSubject(pkgbase)
	}
	details := map[string]any{
		"operation":   "aur.build",
		"pkgbase":     pkgbase,
		"commit":      commit,
		"reason":      "interactive_confirmation_required",
		"diagnostics": []errs.Diagnostic{*diag},
	}
	return newFailure(errs.CodeConsentRequired, msg, hint, details, errs.ExitPolicy)
}

func aurBuildCancelledFailure(pkgbase, commit, reason string) *appFailure {
	return newFailure(
		errs.CodeCancelled,
		"AUR build was cancelled",
		"retry when ready",
		map[string]any{
			"operation": "aur.build",
			"pkgbase":   pkgbase,
			"commit":    commit,
			"reason":    boundedAURReason(reason),
		},
		errs.ExitPolicy,
	)
}

func aurBuildConsentPersistFailure(pkgbase, commit string) *appFailure {
	return newFailure(
		errs.CodeIOError,
		"AUR build network consent could not be persisted",
		"inspect the durable pscku state directory before retrying; the build was not started",
		map[string]any{
			"operation": "aur.build",
			"pkgbase":   pkgbase,
			"commit":    commit,
			"reason":    "consent_persistence_failed",
		},
		errs.ExitRuntime,
	)
}

func aurSandboxUnavailableFailure(pkgbase, commit, reason string) *appFailure {
	msg := "AUR build sandbox is unavailable"
	hint := "ensure the fixed /usr/bin/bwrap sandbox and administrator-provisioned rootfs template are available"
	diag := errs.NewErrorDiagnostic("build.sandbox_unavailable", errs.StageResolve, msg).
		WithDetails(map[string]any{"reason": boundedAURReason(reason)}).
		WithHint(hint)
	if pkgbase != "" {
		diag = diag.WithSubject(pkgbase)
	}
	details := map[string]any{
		"operation":   "aur.build",
		"pkgbase":     pkgbase,
		"commit":      commit,
		"reason":      boundedAURReason(reason),
		"diagnostics": []errs.Diagnostic{*diag},
	}
	return newFailure(errs.CodeSandboxUnavailable, msg, hint, details, errs.ExitConfig)
}

func aurMissingToolFailure(operation, tool string) *appFailure {
	return newFailure(
		errs.CodeEnvironmentMissingTool,
		"required AUR tool or runner is not configured: "+strings.TrimSpace(tool),
		"use RunMain or inject the fixed dependency for deterministic tests",
		map[string]any{"operation": operation, "tool": tool},
		errs.ExitConfig,
	)
}
