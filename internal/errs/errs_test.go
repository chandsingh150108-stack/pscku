package errs

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestCanonicalCodeMapping(t *testing.T) {
	t.Parallel()
	cases := []struct {
		code   string
		family string
		exit   int
	}{
		// Usage.
		{CodeUsageNoCommand, FamilyUsage, ExitUsage},
		{CodeUsageUnknownCommand, FamilyUsage, ExitUsage},
		{CodeUsageUnknownFlag, FamilyUsage, ExitUsage},
		{CodeUsageMissingArgument, FamilyUsage, ExitUsage},
		{CodeUsageInvalidArgument, FamilyUsage, ExitUsage},
		{CodeUsageInvalidTarget, FamilyUsage, ExitUsage},
		{CodeUsageConflict, FamilyUsage, ExitUsage},
		{CodeUsageUnsupportedFlag, FamilyUsage, ExitUsage},

		// Config/environment.
		{CodeConfigUnreadable, FamilyConfig, ExitConfig},
		{CodeConfigPermission, FamilyConfig, ExitConfig},
		{CodeConfigSyntax, FamilyConfig, ExitConfig},
		{CodeConfigDuplicateKey, FamilyConfig, ExitConfig},
		{CodeConfigLimit, FamilyConfig, ExitConfig},
		{CodeConfigSchemaMissing, FamilyConfig, ExitConfig},
		{CodeConfigSchemaUnsupported, FamilyConfig, ExitConfig},
		{CodeConfigUnknownKey, FamilyConfig, ExitConfig},
		{CodeConfigType, FamilyConfig, ExitConfig},
		{CodeConfigEnum, FamilyConfig, ExitConfig},
		{CodeConfigRange, FamilyConfig, ExitConfig},
		{CodeConfigProfileUnknown, FamilyConfig, ExitConfig},
		{CodeConfigIncludeCycle, FamilyConfig, ExitConfig},
		{CodeConfigIncludeForbiddenKey, FamilyConfig, ExitConfig},
		{CodeConfigEnvValue, FamilyConfig, ExitConfig},
		{CodeEnvironmentUnsupported, FamilyConfig, ExitConfig},
		{CodeEnvironmentMissingTool, FamilyConfig, ExitConfig},
		{CodeEnvironmentPermission, FamilyConfig, ExitConfig},
		{CodeEnvironmentLockBusy, FamilyConfig, ExitConfig},
		{CodeEnvironmentStateUnavailable, FamilyConfig, ExitConfig},
		{CodeElevationUnavailable, FamilyConfig, ExitConfig},
		{CodeSandboxUnavailable, FamilyConfig, ExitConfig},
		{CodeOfflineRefused, FamilyConfig, ExitConfig},
		{CodeOfflineMetadataUnavailable, FamilyConfig, ExitConfig},
		{CodeSourceUnavailable, FamilyConfig, ExitConfig},

		// Not found.
		{CodePackageNotFound, FamilyNotFound, ExitNotFound},
		{CodeRepositoryNotFound, FamilyNotFound, ExitNotFound},
		{CodeSourceNotFound, FamilyNotFound, ExitNotFound},
		{CodeReviewNotFound, FamilyNotFound, ExitNotFound},
		{CodeDependencyUnresolved, FamilyNotFound, ExitNotFound},
		{CodeStateOperationNotFound, FamilyNotFound, ExitNotFound},

		// Refused/policy.
		{CodeConsentRequired, FamilyPolicy, ExitPolicy},
		{CodeChoiceRequired, FamilyPolicy, ExitPolicy},
		{CodeReviewRequired, FamilyPolicy, ExitPolicy},
		{CodeVerificationFailed, FamilyPolicy, ExitPolicy},
		{CodePolicyRefused, FamilyPolicy, ExitPolicy},
		{CodePolicyHoldPkg, FamilyPolicy, ExitPolicy},
		{CodePolicyRootOverrideDenied, FamilyPolicy, ExitPolicy},
		{CodePolicyRootExecutionDenied, FamilyPolicy, ExitPolicy},
		{CodePolicyVerifiedStagingUnavailable, FamilyPolicy, ExitPolicy},
		{CodePolicyUnattendedUnsupported, FamilyPolicy, ExitPolicy},
		{CodePolicySourceUnsupported, FamilyPolicy, ExitPolicy},
		{CodePolicyMetadataUnavailable, FamilyPolicy, ExitPolicy},
		{CodePolicyInstallAfterBuildUnsupported, FamilyPolicy, ExitPolicy},
		{CodePlanStale, FamilyPolicy, ExitPolicy},
		{CodeStateUnresolvedOperation, FamilyPolicy, ExitPolicy},
		{CodeElevationDenied, FamilyPolicy, ExitPolicy},
		{CodeHelperRejected, FamilyPolicy, ExitPolicy},
		{CodeSourceExists, FamilyPolicy, ExitPolicy},
		{CodeCancelled, FamilyPolicy, ExitPolicy},

		// Runtime.
		{CodeRuntimeError, FamilyRuntime, ExitRuntime},
		{CodeIOError, FamilyRuntime, ExitRuntime},
		{CodeUpstreamFailed, FamilyRuntime, ExitRuntime},
		{CodeBuildFailed, FamilyRuntime, ExitRuntime},
		{CodeTransactionFailed, FamilyRuntime, ExitRuntime},
		{CodeTransactionPartial, FamilyRuntime, ExitRuntime},
		{CodeTransactionUnknown, FamilyRuntime, ExitRuntime},
		{CodeTransactionInterrupted, FamilyRuntime, ExitRuntime},
		{CodeStateCorrupt, FamilyRuntime, ExitRuntime},
		{CodeCacheCorrupt, FamilyRuntime, ExitRuntime},
		{CodeCacheLimit, FamilyRuntime, ExitRuntime},
		{CodeLogsCorrupt, FamilyRuntime, ExitRuntime},
		{CodeDoctorFindings, FamilyRuntime, ExitRuntime},

		// Interrupted.
		{CodeInterrupted, FamilyInterrupted, ExitInterrupted},
	}

	if len(cases) != len(canonicalFamilies) {
		t.Fatalf("test table has %d codes, canonicalFamilies has %d", len(cases), len(canonicalFamilies))
	}
	seen := make(map[string]bool, len(cases))
	for _, tc := range cases {
		if seen[tc.code] {
			t.Fatalf("duplicate test case for code %q", tc.code)
		}
		seen[tc.code] = true
		if !IsCanonicalCode(tc.code) {
			t.Errorf("IsCanonicalCode(%q) = false, want true", tc.code)
		}
		if got := FamilyForCode(tc.code); got != tc.family {
			t.Errorf("FamilyForCode(%q) = %q, want %q", tc.code, got, tc.family)
		}
		if got := ExitForCode(tc.code); got != tc.exit {
			t.Errorf("ExitForCode(%q) = %d, want %d", tc.code, got, tc.exit)
		}
		if got := ExitForFamily(tc.family); got != tc.exit {
			t.Errorf("ExitForFamily(%q) = %d, want %d", tc.family, got, tc.exit)
		}
		err := NewError(tc.code, "test message")
		if err.Code != tc.code || err.Family != tc.family || err.ExitCode != tc.exit {
			t.Errorf("NewError(%q) = code %q family %q exit %d; want %q %q %d",
				tc.code, err.Code, err.Family, err.ExitCode, tc.code, tc.family, tc.exit)
		}
		if err.Message != "test message" {
			t.Errorf("NewError(%q).Message = %q, want %q", tc.code, err.Message, "test message")
		}
		if err.Details == nil {
			t.Errorf("NewError(%q).Details is nil", tc.code)
		}
		if got := ExitCode(err); got != tc.exit {
			t.Errorf("ExitCode(%s) = %d, want %d", tc.code, got, tc.exit)
		}
	}
}

func TestCacheErrorCodesAndStateCorruptPreserved(t *testing.T) {
	t.Parallel()
	for _, code := range []string{CodeCacheCorrupt, CodeCacheLimit} {
		if code != "cache.corrupt" && code != "cache.limit" {
			t.Fatalf("unexpected cache code constant %q", code)
		}
		if !IsCanonicalCode(code) {
			t.Fatalf("IsCanonicalCode(%q) = false", code)
		}
		if got := FamilyForCode(code); got != FamilyRuntime {
			t.Fatalf("FamilyForCode(%q) = %q, want %q", code, got, FamilyRuntime)
		}
		if got := ExitForCode(code); got != ExitRuntime {
			t.Fatalf("ExitForCode(%q) = %d, want %d", code, got, ExitRuntime)
		}
		err := NewError(code, "cache failure")
		if err.Code != code || err.Family != FamilyRuntime || err.ExitCode != ExitRuntime {
			t.Fatalf("NewError(%q) = %+v", code, err)
		}
	}
	if CodeCacheCorrupt == CodeStateCorrupt || CodeCacheLimit == CodeStateCorrupt {
		t.Fatal("cache codes must not alias state.corrupt")
	}
	if got := FamilyForCode(CodeStateCorrupt); got != FamilyRuntime {
		t.Fatalf("FamilyForCode(state.corrupt) = %q", got)
	}
	if got := ExitForCode(CodeStateCorrupt); got != ExitRuntime {
		t.Fatalf("ExitForCode(state.corrupt) = %d", got)
	}
	stateErr := NewError(CodeStateCorrupt, "repair state corrupt")
	if stateErr.Code != CodeStateCorrupt || stateErr.Family != FamilyRuntime || stateErr.ExitCode != ExitRuntime {
		t.Fatalf("state.corrupt mapping changed: %+v", stateErr)
	}
	_, err := json.Marshal(NewError(CodeCacheCorrupt, "cache corrupt"))
	if err != nil {
		t.Fatalf("marshal cache.corrupt: %v", err)
	}
}

func TestCanonicalCodesHelper(t *testing.T) {
	t.Parallel()
	codes := CanonicalCodes()
	if len(codes) != len(canonicalFamilies) {
		t.Fatalf("CanonicalCodes() returned %d codes, want %d", len(codes), len(canonicalFamilies))
	}
	if !sortedStrings(codes) {
		t.Fatalf("CanonicalCodes() is not sorted: %v", codes)
	}
	for _, code := range codes {
		if !IsCanonicalCode(code) {
			t.Errorf("CanonicalCodes() included non-canonical code %q", code)
		}
	}
	// Returned slice must be a copy.
	codes[0] = "mutated"
	if IsCanonicalCode("mutated") {
		t.Fatal("mutating CanonicalCodes result affected canonical map")
	}
	if IsCanonicalCode("custom.unknown") {
		t.Fatal("IsCanonicalCode(unknown) = true, want false")
	}
}

func TestPrefixAndUnknownMapping(t *testing.T) {
	t.Parallel()
	cases := []struct {
		code       string
		wantFamily string
		wantExit   int
	}{
		{"usage.future", FamilyUsage, ExitUsage},
		{"config.future", FamilyConfig, ExitConfig},
		{"environment.future", FamilyConfig, ExitConfig},
		{"offline.future", FamilyConfig, ExitConfig},
		{"sandbox.future", FamilyConfig, ExitConfig},
		{"package.future", FamilyNotFound, ExitNotFound},
		{"repository.future", FamilyNotFound, ExitNotFound},
		{"dependency.future", FamilyNotFound, ExitNotFound},
		{"policy.future", FamilyPolicy, ExitPolicy},
		{"consent.future", FamilyPolicy, ExitPolicy},
		{"choice.future", FamilyPolicy, ExitPolicy},
		{"review.future", FamilyPolicy, ExitPolicy},
		{"verification.future", FamilyPolicy, ExitPolicy},
		{"plan.future", FamilyPolicy, ExitPolicy},
		{"state.future", FamilyPolicy, ExitPolicy},
		{"elevation.future", FamilyPolicy, ExitPolicy},
		{"helper.future", FamilyPolicy, ExitPolicy},
		{"source.future", FamilyPolicy, ExitPolicy},
		{"runtime.future", FamilyRuntime, ExitRuntime},
		{"io.future", FamilyRuntime, ExitRuntime},
		{"upstream.future", FamilyRuntime, ExitRuntime},
		{"build.future", FamilyRuntime, ExitRuntime},
		{"transaction.future", FamilyRuntime, ExitRuntime},
		{"doctor.future", FamilyRuntime, ExitRuntime},
		{"custom.future", FamilyRuntime, ExitRuntime},
		{"interrupted", FamilyInterrupted, ExitInterrupted},
		{"cancelled", FamilyPolicy, ExitPolicy},
		{"", FamilyRuntime, ExitRuntime},
		{"Usage.BAD", FamilyRuntime, ExitRuntime},
		{"has space", FamilyRuntime, ExitRuntime},
		{"bad\ncode", FamilyRuntime, ExitRuntime},
	}
	for _, tc := range cases {
		if got := FamilyForCode(tc.code); got != tc.wantFamily {
			t.Errorf("FamilyForCode(%q) = %q, want %q", tc.code, got, tc.wantFamily)
		}
		if got := ExitForCode(tc.code); got != tc.wantExit {
			t.Errorf("ExitForCode(%q) = %d, want %d", tc.code, got, tc.wantExit)
		}
	}
	if got := ExitForFamily(FamilySuccess); got != ExitSuccess {
		t.Errorf("ExitForFamily(success) = %d, want 0", got)
	}
	if got := ExitForFamily("unknown"); got != ExitRuntime {
		t.Errorf("ExitForFamily(unknown) = %d, want 1", got)
	}
	if got := ExitForCode("not a code!"); got != ExitRuntime {
		t.Errorf("ExitForCode(invalid) = %d, want 1", got)
	}
}

func TestConstructorsAndHelpers(t *testing.T) {
	t.Parallel()

	base := NewErrorWithDetails(CodePackageNotFound, "package missing", map[string]any{"target": "foo"})
	if base.Code != CodePackageNotFound || base.Family != FamilyNotFound || base.ExitCode != ExitNotFound {
		t.Fatalf("unexpected base error: %+v", base)
	}
	if got := New(CodeUsageNoCommand, "missing command"); got.Code != CodeUsageNoCommand || got.ExitCode != ExitUsage {
		t.Errorf("New() = %+v", got)
	}
	if got := NewUsageError("", "bad usage"); got.Code != CodeUsageInvalidArgument || got.Family != FamilyUsage || got.ExitCode != ExitUsage {
		t.Errorf("NewUsageError default = %+v", got)
	}
	if got := NewUsageError(CodeUsageConflict, "conflict"); got.Code != CodeUsageConflict {
		t.Errorf("NewUsageError explicit = %+v", got)
	}
	if got := NewRuntimeError("", "boom"); got.Code != CodeRuntimeError || got.Family != FamilyRuntime || got.ExitCode != ExitRuntime {
		t.Errorf("NewRuntimeError default = %+v", got)
	}
	if got := NewConfigError(CodeConfigSyntax, "bad config"); got.Family != FamilyConfig || got.ExitCode != ExitConfig {
		t.Errorf("NewConfigError = %+v", got)
	}
	if got := NewNotFoundError(CodeRepositoryNotFound, "missing repo"); got.Family != FamilyNotFound || got.ExitCode != ExitNotFound {
		t.Errorf("NewNotFoundError = %+v", got)
	}
	if got := NewPolicyError(CodePolicyRefused, "refused"); got.Family != FamilyPolicy || got.ExitCode != ExitPolicy {
		t.Errorf("NewPolicyError = %+v", got)
	}
	if got := NewInterruptedError("interrupted"); got.Code != CodeInterrupted || got.Family != FamilyInterrupted || got.ExitCode != ExitInterrupted {
		t.Errorf("NewInterruptedError = %+v", got)
	}

	chained := base.WithSubject("pkg=foo").WithHint("run search").WithRetryable(RetryAfterReplan)
	if chained.Subject != "pkg=foo" || chained.Hint != "run search" || chained.Retryable != RetryAfterReplan {
		t.Errorf("chained fields = %+v", chained)
	}
	if base.Subject != "" || base.Hint != "" || base.Retryable != "" {
		t.Errorf("original error mutated by With*: %+v", base)
	}
	if got := base.WithRetryable("bogus").Retryable; got != RetryNone {
		t.Errorf("invalid retryable normalized to %q, want %q", got, RetryNone)
	}
	if got := base.WithSubject("password=hunter2").Subject; strings.Contains(got, "hunter2") {
		t.Errorf("subject leaked secret: %q", got)
	}

	sentinel := errors.New("cause")
	withCause := base.WithCause(sentinel)
	if !errors.Is(withCause, sentinel) {
		t.Error("WithCause did not wrap cause")
	}
	if withCause.Code != base.Code || withCause.Message != base.Message {
		t.Errorf("WithCause altered code/message: %+v", withCause)
	}

	var nilErr *Error
	if got := nilErr.Error(); got != "" {
		t.Errorf("nil Error.Error() = %q, want empty", got)
	}
	if got := nilErr.Unwrap(); got != nil {
		t.Errorf("nil Error.Unwrap() = %v, want nil", got)
	}
	if got := nilErr.EnvelopeError(); got != nil {
		t.Errorf("nil Error.EnvelopeError() = %v, want nil", got)
	}
}

func TestWrappingNormalizeAndSafety(t *testing.T) {
	t.Parallel()
	sentinel := errors.New("raw failure password=hunter2 --token=supersecret")
	inner := WrapError(CodePolicyRefused, "request refused", sentinel)
	if !errors.Is(inner, sentinel) {
		t.Fatal("errors.Is failed for wrapped cause")
	}
	if inner.Unwrap() != sentinel {
		t.Fatal("Unwrap did not return original cause")
	}
	if got := inner.Error(); strings.Contains(got, "hunter2") || strings.Contains(got, "supersecret") {
		t.Fatalf("Error() leaked cause text: %q", got)
	}
	if got := ExitCode(inner); got != ExitPolicy {
		t.Fatalf("ExitCode(inner) = %d, want %d", got, ExitPolicy)
	}
	outer := fmt.Errorf("outer secret=hunter2: %w", inner)
	if got := ExitCode(outer); got != ExitPolicy {
		t.Fatalf("ExitCode(outer) = %d, want %d", got, ExitPolicy)
	}
	var found *Error
	if !errors.As(outer, &found) {
		t.Fatal("errors.As failed to find wrapped *Error")
	}
	if found.Code != CodePolicyRefused {
		t.Errorf("errors.As found code %q, want %q", found.Code, CodePolicyRefused)
	}
	normalizedWrapped := Normalize(outer)
	if normalizedWrapped.Code != CodePolicyRefused || normalizedWrapped.ExitCode != ExitPolicy {
		t.Errorf("Normalize(outer) = %+v", normalizedWrapped)
	}
	if !errors.Is(normalizedWrapped, sentinel) {
		t.Error("Normalize(outer) lost inner cause chain")
	}
	if !errors.Is(normalizedWrapped, inner) {
		t.Error("Normalize(outer) lost wrapped typed error identity")
	}

	raw := errors.New("dial tcp: password=hunter2 token=supersecret")
	normalized := Normalize(raw)
	if normalized.Code != CodeRuntimeError || normalized.Family != FamilyRuntime || normalized.ExitCode != ExitRuntime {
		t.Errorf("Normalize(raw) = %+v", normalized)
	}
	if normalized.Message != "an unexpected internal error occurred" {
		t.Errorf("Normalize(raw).Message = %q", normalized.Message)
	}
	if strings.Contains(normalized.Error(), "hunter2") || strings.Contains(normalized.Error(), "supersecret") {
		t.Errorf("Normalize(raw).Error() leaked text: %q", normalized.Error())
	}
	if !errors.Is(normalized, raw) {
		t.Error("Normalize(raw) did not retain cause")
	}
	if got := ExitCode(normalized); got != ExitRuntime {
		t.Errorf("ExitCode(Normalize(raw)) = %d, want 1", got)
	}
	if got := ExitCode(raw); got != ExitRuntime {
		t.Errorf("ExitCode(raw) = %d, want 1", got)
	}
	if Normalize(nil) != nil {
		t.Error("Normalize(nil) is non-nil")
	}
	if got := ExitCode(nil); got != ExitSuccess {
		t.Errorf("ExitCode(nil) = %d, want 0", got)
	}

	typed := &Error{Code: CodeUsageUnknownFlag, Message: "bad flag", Family: FamilyPolicy, ExitCode: ExitPolicy}
	normTyped := Normalize(fmt.Errorf("outer: %w", typed))
	if normTyped.Code != CodeUsageUnknownFlag || normTyped.Family != FamilyUsage || normTyped.ExitCode != ExitUsage {
		t.Errorf("Normalize(wrapped typed) = %+v", normTyped)
	}

	// Foreign ExitCode() methods must not pass through raw child statuses.
	child := childExitError{code: 127}
	if got := ExitCode(child); got != ExitRuntime {
		t.Errorf("ExitCode(child) = %d, want 1", got)
	}
	childWrapped := fmt.Errorf("child failed: %w", child)
	if got := ExitCode(childWrapped); got != ExitRuntime {
		t.Errorf("ExitCode(wrapped child) = %d, want 1", got)
	}
	normChild := Normalize(childWrapped)
	if normChild.Code != CodeRuntimeError || strings.Contains(normChild.Error(), "child failed") {
		t.Errorf("Normalize(childWrapped) = %+v (%q)", normChild, normChild.Error())
	}
}

type childExitError struct{ code int }

func (e childExitError) Error() string { return fmt.Sprintf("child exited %d", e.code) }
func (e childExitError) ExitCode() int { return e.code }

func TestUnknownErrorHandling(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
	}{
		{"plain", errors.New("boom")},
		{"secret", errors.New("argv=[pscku --password hunter2] env={PASSWORD=hunter2}")},
		{"child", childExitError{code: 1}},
		{"wrapped", fmt.Errorf("context: %w", errors.New("boom"))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Normalize(tc.err)
			if got == nil {
				t.Fatal("Normalize returned nil")
			}
			if got.Code != CodeRuntimeError || got.Family != FamilyRuntime || got.ExitCode != ExitRuntime {
				t.Errorf("unexpected normalized error: %+v", got)
			}
			if got.Message != "an unexpected internal error occurred" {
				t.Errorf("Message = %q", got.Message)
			}
			if got.Details == nil || len(got.Details) != 0 {
				t.Errorf("Details = %#v, want empty non-nil map", got.Details)
			}
			if gotc := ExitCode(tc.err); gotc != ExitRuntime {
				t.Errorf("ExitCode = %d, want 1", gotc)
			}
			b, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			for _, leak := range []string{"hunter2", "boom", "context:", "child exited"} {
				if strings.Contains(string(b), leak) || strings.Contains(got.Error(), leak) {
					t.Errorf("normalized error leaked %q: %s / %s", leak, b, got.Error())
				}
			}
		})
	}
}

func TestErrorJSON(t *testing.T) {
	t.Parallel()
	err := NewError(CodeUsageNoCommand, "missing command")
	b, marshalErr := json.Marshal(err)
	if marshalErr != nil {
		t.Fatalf("marshal: %v", marshalErr)
	}
	want := `{"code":"usage.no_command","family":"usage","exit_code":2,"message":"missing command","details":{}}`
	if string(b) != want {
		t.Errorf("Error JSON = %s, want %s", b, want)
	}

	full := NewErrorWithDetails(CodePolicyUnattendedUnsupported, "mutation refused", map[string]any{
		"reason":   "no tty",
		"password": "hunter2",
	}).WithSubject("install").WithHint("run on a TTY").WithRetryable(RetryNone).WithCause(errors.New("argv=[--password hunter2]"))
	b, marshalErr = json.Marshal(full)
	if marshalErr != nil {
		t.Fatalf("marshal full: %v", marshalErr)
	}
	wantFull := `{"code":"policy.unattended_unsupported","family":"policy","exit_code":5,"message":"mutation refused","subject":"install","details":{"password":"[redacted]","reason":"no tty"},"hint":"run on a TTY","retryable":"none"}`
	if string(b) != wantFull {
		t.Errorf("full Error JSON = %s, want %s", b, wantFull)
	}
	if strings.Contains(string(b), "hunter2") {
		t.Errorf("Error JSON leaked secret: %s", b)
	}

	manual := Error{
		Code:      "Usage.EVIL\n",
		Message:   "password=hunter2\nnext line",
		Subject:   "https://user:pass@example.invalid/pkg",
		Details:   map[string]any{"env": "PASSWORD=hunter2", "ok": true},
		Hint:      "--password hunter2",
		Retryable: "bogus",
	}
	b, marshalErr = json.Marshal(manual)
	if marshalErr != nil {
		t.Fatalf("marshal manual: %v", marshalErr)
	}
	for _, leak := range []string{"hunter2", "pass@", "PASSWORD=", "Usage.EVIL"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("manual Error JSON leaked %q: %s", leak, b)
		}
	}
	if !strings.Contains(string(b), `"code":"runtime.error"`) ||
		!strings.Contains(string(b), `"family":"runtime"`) ||
		!strings.Contains(string(b), `"exit_code":1`) ||
		!strings.Contains(string(b), `"retryable":"none"`) {
		t.Errorf("manual Error JSON did not normalize safely: %s", b)
	}
}

func TestDiagnosticContract(t *testing.T) {
	t.Parallel()
	d := NewWarningDiagnostic("planner.cycle.runtime", StageResolve, "dependency cycle detected").
		WithSubject("a to b to a").
		WithDetails(map[string]any{"cycle": []string{"a", "b", "a"}, "token": "hunter2"}).
		WithHint("ordering deterministically").
		WithRetryable(RetryAfterReplan)
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"severity":"warning","code":"planner.cycle.runtime","stage":"resolve","message":"dependency cycle detected","subject":"a to b to a","details":{"cycle":["a","b","a"],"token":"[redacted]"},"hint":"ordering deterministically","retryable":"after_replan"}`
	if string(b) != want {
		t.Errorf("Diagnostic JSON = %s, want %s", b, want)
	}

	optional := NewErrorDiagnostic("planner.package.not_found", StageAll, "package missing")
	b, err = json.Marshal(optional)
	if err != nil {
		t.Fatalf("marshal optional: %v", err)
	}
	wantOptional := `{"severity":"error","code":"planner.package.not_found","stage":"all","message":"package missing","details":{}}`
	if string(b) != wantOptional {
		t.Errorf("minimal Diagnostic JSON = %s, want %s", b, wantOptional)
	}

	for _, tc := range []struct {
		name      string
		severity  string
		stage     string
		retryable string
		wantSev   string
		wantStage string
		wantRetry string
	}{
		{"invalid all", "fatal", "RESOLVE", "maybe", SeverityError, StageAll, RetryNone},
		{"warning", SeverityWarning, StageBuild, RetryBoundedIdempotent, SeverityWarning, StageBuild, RetryBoundedIdempotent},
		{"empty", "", "", "", SeverityError, StageAll, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := NewDiagnostic(tc.severity, CodeRuntimeError, tc.stage, "").WithRetryable(tc.retryable)
			if got.Severity != tc.wantSev || got.Stage != tc.wantStage || got.Retryable != tc.wantRetry {
				t.Errorf("NewDiagnostic normalized = %+v", got)
			}
			if got.Message != "an error occurred" {
				t.Errorf("empty message normalized to %q", got.Message)
			}
		})
	}

	base := NewErrorDiagnostic(CodeDependencyUnresolved, StageResolve, "missing dep")
	changed := base.WithSubject("foo").WithDetails(map[string]any{"dependency": "bar"}).WithHint("install bar").WithRetryable(RetryAfterReplan)
	if base.Subject != "" || len(base.Details) != 0 || base.Hint != "" || base.Retryable != "" {
		t.Errorf("original Diagnostic mutated: %+v", base)
	}
	if changed.Subject != "foo" || changed.Details["dependency"] != "bar" || changed.Hint != "install bar" || changed.Retryable != RetryAfterReplan {
		t.Errorf("changed Diagnostic = %+v", changed)
	}

	errVal := NewErrorWithDetails(CodePlanStale, "plan changed", map[string]any{"digest": "abc"}).
		WithSubject("plan").
		WithHint("re-run dry-run").
		WithRetryable(RetryAfterReplan)
	fromErr := DiagnosticFromError(errVal, StageVerify)
	if fromErr.Severity != SeverityError || fromErr.Code != CodePlanStale || fromErr.Stage != StageVerify ||
		fromErr.Subject != "plan" || fromErr.Hint != "re-run dry-run" || fromErr.Retryable != RetryAfterReplan ||
		fromErr.Details["digest"] != "abc" {
		t.Errorf("DiagnosticFromError = %+v", fromErr)
	}
	if DiagnosticFromError(nil, StageAll) != nil {
		t.Error("DiagnosticFromError(nil) is non-nil")
	}
}

func TestEnvelopeContract(t *testing.T) {
	t.Parallel()

	type searchData struct {
		Items []string `json:"items"`
	}
	success := NewSuccessEnvelope("search", searchData{Items: []string{}})
	b, err := json.Marshal(success)
	if err != nil {
		t.Fatalf("marshal success: %v", err)
	}
	wantSuccess := `{"schema":"pscku.output.v1","ok":true,"command":"search","data":{"items":[]},"error":null,"warnings":[]}`
	if string(b) != wantSuccess {
		t.Errorf("success envelope = %s, want %s", b, wantSuccess)
	}

	successNilData := NewSuccessEnvelope("version", nil)
	b, err = json.Marshal(successNilData)
	if err != nil {
		t.Fatalf("marshal success nil data: %v", err)
	}
	wantNilData := `{"schema":"pscku.output.v1","ok":true,"command":"version","data":null,"error":null,"warnings":[]}`
	if string(b) != wantNilData {
		t.Errorf("success nil-data envelope = %s, want %s", b, wantNilData)
	}

	failureErr := NewErrorWithDetails(CodePolicyUnattendedUnsupported, "non-interactive package mutations are not supported in v1", map[string]any{
		"operation": "install",
		"reason":    "a controlling interactive TTY is required and --no-input/non-TTY is refused before elevation",
	}).WithSubject("install").WithHint("run interactively").WithRetryable(RetryNone)
	cmd := "install"
	failure := NewFailureEnvelope(&cmd, failureErr)
	b, err = json.Marshal(failure)
	if err != nil {
		t.Fatalf("marshal failure: %v", err)
	}
	wantFailure := `{"schema":"pscku.output.v1","ok":false,"command":"install","data":null,"error":{"code":"policy.unattended_unsupported","message":"non-interactive package mutations are not supported in v1","details":{"operation":"install","reason":"a controlling interactive TTY is required and --no-input/non-TTY is refused before elevation"}},"warnings":[]}`
	if string(b) != wantFailure {
		t.Errorf("failure envelope = %s, want %s", b, wantFailure)
	}
	for _, forbidden := range []string{`"family"`, `"exit_code"`, `"subject"`, `"hint"`, `"retryable"`} {
		if strings.Contains(string(b), forbidden) {
			t.Errorf("failure envelope exposed non-contract field %s: %s", forbidden, b)
		}
	}

	nullCmd := NewFailureEnvelope(nil, NewError(CodeUsageUnknownCommand, "unknown command"))
	b, err = json.Marshal(nullCmd)
	if err != nil {
		t.Fatalf("marshal null command failure: %v", err)
	}
	if !strings.Contains(string(b), `"command":null`) {
		t.Errorf("failure envelope command should be null: %s", b)
	}

	forCmd := NewFailureEnvelopeForCommand("aur.build", NewError(CodeReviewRequired, "review required"))
	b, err = json.Marshal(forCmd)
	if err != nil {
		t.Fatalf("marshal failure for command: %v", err)
	}
	if !strings.Contains(string(b), `"command":"aur.build"`) {
		t.Errorf("failure envelope command = %s", b)
	}

	rawFailure := NewFailureEnvelope(nil, errors.New("argv=[--password hunter2] env={TOKEN=abc}"))
	b, err = json.Marshal(rawFailure)
	if err != nil {
		t.Fatalf("marshal raw failure: %v", err)
	}
	for _, leak := range []string{"hunter2", "TOKEN=abc", "argv="} {
		if strings.Contains(string(b), leak) {
			t.Errorf("raw failure envelope leaked %q: %s", leak, b)
		}
	}
	if !strings.Contains(string(b), `"code":"runtime.error"`) {
		t.Errorf("raw failure envelope code = %s", b)
	}

	nilFailure := NewFailureEnvelope(nil, nil)
	b, err = json.Marshal(nilFailure)
	if err != nil {
		t.Fatalf("marshal nil failure: %v", err)
	}
	if !strings.Contains(string(b), `"code":"runtime.error"`) || !strings.Contains(string(b), `"ok":false`) {
		t.Errorf("nil-error failure envelope = %s", b)
	}

	// Warnings are sanitized and remain an array.
	success.AddWarning("usage.future", "token=hunter2")
	success.AddWarning("", "")
	b, err = json.Marshal(success)
	if err != nil {
		t.Fatalf("marshal warnings: %v", err)
	}
	if strings.Contains(string(b), "hunter2") {
		t.Errorf("warning leaked secret: %s", b)
	}
	if !strings.Contains(string(b), `"warnings":[{"code":"usage.future","message":"token=[redacted]"},{"code":"runtime.error","message":"an error occurred"}]`) {
		t.Errorf("warnings shape = %s", b)
	}

	// Blocked preview diagnostics are retained in error.details.
	blockedErr := NewErrorWithDetails(CodePolicyRefused, "plan blocked", map[string]any{
		"operation":   "install",
		"plan_status": "BLOCKED",
		"diagnostics": []Diagnostic{
			*NewErrorDiagnostic("planner.conflict.inner", StageResolve, "conflict with installed package").
				WithSubject("foo").
				WithDetails(map[string]any{"password": "hunter2"}),
		},
	})
	blocked := NewFailureEnvelope(&cmd, blockedErr)
	b, err = json.Marshal(blocked)
	if err != nil {
		t.Fatalf("marshal blocked: %v", err)
	}
	if strings.Contains(string(b), "hunter2") {
		t.Errorf("blocked diagnostics leaked secret: %s", b)
	}
	for _, want := range []string{`"plan_status":"BLOCKED"`, `"diagnostics":[`, `"severity":"error"`, `"stage":"resolve"`, `"subject":"foo"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("blocked diagnostics missing %s: %s", want, b)
		}
	}

	// Direct Envelope marshaling still enforces stable defaults/order.
	direct := Envelope{OK: true, Command: &cmd, Data: map[string]any{"ok": true}, Error: &EnvelopeError{Code: CodeRuntimeError, Message: "ignored"}, Warnings: nil}
	b, err = json.Marshal(direct)
	if err != nil {
		t.Fatalf("marshal direct: %v", err)
	}
	if !strings.HasPrefix(string(b), `{"schema":"pscku.output.v1","ok":true,"command":"install","data":{"ok":true},"error":null,"warnings":[]}`) {
		t.Errorf("direct envelope normalization = %s", b)
	}
	directFail := Envelope{OK: false, Command: nil, Data: map[string]any{"should": "drop"}, Error: &EnvelopeError{Code: "Usage.BAD", Message: "password=hunter2", Details: map[string]any{"argv": []string{"--password", "hunter2"}}}, Warnings: nil}
	b, err = json.Marshal(directFail)
	if err != nil {
		t.Fatalf("marshal direct fail: %v", err)
	}
	if !strings.HasPrefix(string(b), `{"schema":"pscku.output.v1","ok":false,"command":null,"data":null,"error":{"code":"runtime.error","message":"password=[redacted]","details":{"argv":"[redacted]"}},"warnings":[]}`) {
		t.Errorf("direct failure envelope normalization = %s", b)
	}
}

func TestSanitizationAndBounds(t *testing.T) {
	t.Parallel()

	textCases := []struct {
		name   string
		input  string
		leaks  []string
		absent []string
		want   string
	}{
		{
			name:   "credential assignments",
			input:  "login failed password=hunter2 token=abc123 api_key: xyz",
			leaks:  []string{"hunter2", "abc123", "xyz"},
			absent: []string{"password=hunter2", "token=abc123"},
		},
		{
			name:  "url userinfo",
			input: "fetch https://alice:hunter2@example.invalid/path",
			leaks: []string{"alice", "hunter2"},
			want:  "fetch https://[redacted]@example.invalid/path",
		},
		{
			name:  "auth header",
			input: "Authorization: Bearer abc.def.ghi",
			leaks: []string{"abc.def.ghi"},
			want:  "Authorization: [redacted]",
		},
		{
			name:  "bearer",
			input: "using Bearer abc.def.ghi now",
			leaks: []string{"abc.def.ghi"},
			want:  "using Bearer [redacted] now",
		},
		{
			name:   "flag",
			input:  "pscku --password hunter2 --token=abc install foo",
			leaks:  []string{"hunter2", "abc"},
			absent: []string{"--password hunter2"},
		},
		{
			name:  "argv dump",
			input: "argv: [-S --password hunter2] failed",
			leaks: []string{"hunter2"},
			want:  "argv: [redacted] failed",
		},
		{
			name:  "env dump",
			input: "env={PASSWORD=hunter2} failed",
			leaks: []string{"hunter2"},
			want:  "env: [redacted] failed",
		},
		{
			name:  "env assignment",
			input: "PASSWORD=hunter2 failed",
			leaks: []string{"hunter2"},
			want:  "PASSWORD=[redacted] failed",
		},
		{
			name:  "control characters",
			input: "line1\nline2\tline3\x00\x07",
			want:  "line1 line2 line3",
		},
		{
			name:  "plain",
			input: "package 'foo' was not found",
			want:  "package 'foo' was not found",
		},
	}
	for _, tc := range textCases {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeText(tc.input)
			for _, leak := range tc.leaks {
				if strings.Contains(got, leak) {
					t.Errorf("SanitizeText leaked %q: %q", leak, got)
				}
			}
			for _, missing := range tc.absent {
				if strings.Contains(got, missing) {
					t.Errorf("SanitizeText still contains %q: %q", missing, got)
				}
			}
			if tc.want != "" && got != tc.want {
				t.Errorf("SanitizeText(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}

	original := map[string]any{
		"target":   "foo",
		"password": "hunter2",
		"nested":   map[string]any{"token": "abc", "ok": true},
		"env":      map[string]string{"PASSWORD": "hunter2"},
		"argv":     []string{"pscku", "--password", "hunter2"},
		"error":    errors.New("password=hunter2"),
		"url":      "https://user:pass@example.invalid/x",
		"channel": struct {
			Name string `json:"name"`
		}{Name: "stable"},
		"secret_values": []string{"password=hunter2", "plain"},
	}
	sanitized := SanitizeDetails(original)
	b, err := json.Marshal(sanitized)
	if err != nil {
		t.Fatalf("marshal sanitized: %v", err)
	}
	for _, leak := range []string{"hunter2", "pass@", "abc\"", "--password"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("sanitized details leaked %q: %s", leak, b)
		}
	}
	if sanitized["target"] != "foo" {
		t.Errorf("normal detail changed: %#v", sanitized["target"])
	}
	if sanitized["password"] != redactedValue || sanitized["env"] != redactedValue || sanitized["argv"] != redactedValue || sanitized["error"] != redactedValue {
		t.Errorf("sensitive details not redacted: %#v", sanitized)
	}
	nested, ok := sanitized["nested"].(map[string]any)
	if !ok || nested["token"] != redactedValue || nested["ok"] != true {
		t.Errorf("nested details = %#v", sanitized["nested"])
	}
	channel, ok := sanitized["channel"].(map[string]any)
	if !ok || channel["name"] != "stable" {
		t.Errorf("struct detail = %#v", sanitized["channel"])
	}
	// Input must not be mutated.
	if original["password"] != "hunter2" || original["nested"].(map[string]any)["token"] != "abc" {
		t.Errorf("SanitizeDetails mutated input: %#v", original)
	}
	if got := SanitizeDetails(nil); got == nil || len(got) != 0 {
		t.Errorf("SanitizeDetails(nil) = %#v", got)
	}

	// Bound long strings.
	long := strings.Repeat("a", maxMessageBytes+100)
	msgErr := NewError(CodeRuntimeError, long)
	if len(msgErr.Message) > maxMessageBytes || !strings.HasSuffix(msgErr.Message, "...") {
		t.Errorf("long message not truncated: len=%d suffix=%q", len(msgErr.Message), msgErr.Message[len(msgErr.Message)-3:])
	}
	detailLong := sanitizeDetails(map[string]any{"blob": strings.Repeat("b", maxDetailStringBytes+100)})
	if got := detailLong["blob"].(string); len(got) > maxDetailStringBytes || !strings.HasSuffix(got, "...") {
		t.Errorf("long detail string not truncated: len=%d", len(got))
	}

	// Bound slice and map sizes deterministically.
	manyItems := make([]any, maxDetailItems+10)
	for i := range manyItems {
		manyItems[i] = i
	}
	boundedItems := sanitizeDetails(map[string]any{"items": manyItems})["items"].([]any)
	if len(boundedItems) != maxDetailItems+1 || boundedItems[len(boundedItems)-1] != truncatedValue {
		t.Errorf("slice bound = len %d last %#v", len(boundedItems), boundedItems[len(boundedItems)-1])
	}
	manyMap := make(map[string]any, maxDetailEntries+10)
	for i := 0; i < maxDetailEntries+10; i++ {
		manyMap[fmt.Sprintf("k%03d", i)] = i
	}
	boundedMap := sanitizeDetails(manyMap)
	if len(boundedMap) != maxDetailEntries+1 || boundedMap["_truncated"] != true {
		t.Errorf("map bound = len %d truncated %#v", len(boundedMap), boundedMap["_truncated"])
	}

	// Deep nesting is bounded without panicking.
	var deep any = "leaf"
	for i := 0; i < maxDetailDepth+5; i++ {
		deep = map[string]any{"next": deep}
	}
	deepOut, err := json.Marshal(sanitizeDetails(map[string]any{"root": deep}))
	if err != nil {
		t.Fatalf("marshal deep: %v", err)
	}
	if !strings.Contains(string(deepOut), "_truncated") && !strings.Contains(string(deepOut), truncatedValue) {
		t.Errorf("deep details not bounded: %s", deepOut)
	}

	// Invalid/control/empty keys are sanitized.
	keyOut := sanitizeDetails(map[string]any{"": "v", "bad\nkey": "v"})
	if _, ok := keyOut["field"]; !ok {
		t.Errorf("empty key not normalized: %#v", keyOut)
	}
	if _, ok := keyOut["bad key"]; !ok {
		t.Errorf("control key not normalized: %#v", keyOut)
	}
}

func sortedStrings(in []string) bool {
	return reflect.DeepEqual(in, append([]string(nil), sortStrings(in)...))
}

func sortStrings(in []string) []string {
	out := append([]string(nil), in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
