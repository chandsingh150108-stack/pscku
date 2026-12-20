package logging

import (
	"strings"
	"testing"
)

func TestRegressionJSONQuotedSecretsRedacted(t *testing.T) {
	const canary = "CANARY_LOG_JSON_7731"
	if out := Sanitize(`{"password":"` + canary + `"}`); strings.Contains(out, canary) {
		t.Fatalf("Sanitize leaked canary: %q", out)
	}
	diag := Diagnostic{
		Severity: "error",
		Code:     "runtime.error",
		Stage:    "resolve",
		Message:  `{"password":"` + canary + `"}`,
		Details:  map[string]any{"note": `{"password":"` + canary + `"}`},
	}
	out, err := RenderDiagnostic(diag)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), canary) {
		t.Fatalf("RenderDiagnostic leaked canary: %s", out)
	}
}
