package jsonout

import (
	"bytes"
	"strings"
	"testing"
)

func TestRegressionSecretsRedactedInJSONAndPEM(t *testing.T) {
	const canary = "CANARY_JSON_PEM_SECRET_9271"
	cases := []string{
		`{"password":"` + canary + `"}`,
		`{"token":"` + canary + `"}`,
		`{"access_token":"` + canary + `"}`,
		`{"refresh_token":"` + canary + `"}`,
		`{"auth_token":"` + canary + `"}`,
		`{"authorization":"` + canary + `"}`,
		`{"cookie":"` + canary + `"}`,
		`--password ` + canary,
		"-----BEGIN PRIVATE KEY-----\n" + canary + "\n-----END PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----\n" + canary,
	}
	for _, in := range cases {
		if out := Redact(in); strings.Contains(out, canary) {
			t.Fatalf("Redact leaked canary for %q: %q", in, out)
		}
	}

	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{JSON: true})
	if err := w.EmitError("search", Error{
		Code:    "runtime.error",
		Message: `{"password":"` + canary + `"}`,
		Details: map[string]any{
			"password":   canary,
			"askpass":    canary,
			"session_id": canary,
			"access_key": canary,
			"pwd":        canary,
			"pass":       canary,
			"nested":     map[string]any{"api_key": canary},
			"note":       `{"password":"` + canary + `"}`,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout.String(), canary) || strings.Contains(stderr.String(), canary) {
		t.Fatalf("leaked canary: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}
