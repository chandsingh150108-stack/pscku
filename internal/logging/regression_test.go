package logging

import (
	"strings"
	"testing"
)

func TestRegressionJSONQuotedSecretsRedacted(t *testing.T) {
	const canary = "CANARY_LOG_JSON_7731"
	for _, in := range []string{
		`{"password":"` + canary + `"}`,
		`{"access_token":"` + canary + `"}`,
		`{"private_key":"` + canary + `"}`,
		`{"access_key":"` + canary + `"}`,
		`{"session_id":"` + canary + `"}`,
		`{"authorization":"` + canary + `"}`,
		`{"cookie":"` + canary + `"}`,
	} {
		if out := Sanitize(in); strings.Contains(out, canary) {
			t.Fatalf("Sanitize leaked canary for %q: %q", in, out)
		}
	}
	diag := Diagnostic{
		Severity: "error",
		Code:     "runtime.error",
		Stage:    "resolve",
		Message:  `{"password":"` + canary + `"}`,
		Details: map[string]any{
			"access_key": canary, "askpass": canary, "pwd": canary, "pass": canary,
			"note": `{"password":"` + canary + `"}`,
		},
	}
	out, err := RenderDiagnostic(diag)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), canary) {
		t.Fatalf("RenderDiagnostic leaked canary: %s", out)
	}
}
