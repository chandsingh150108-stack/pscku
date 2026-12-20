package errs

import (
	"strings"
	"testing"
)

func TestRegressionPEMAndJSONSecretsRedacted(t *testing.T) {
	const canary = "CANARY_ERRS_SECRET_7731"
	for _, in := range []string{
		`{"password":"` + canary + `"}`,
		`{"access_token":"` + canary + `"}`,
		`{"refresh_token":"` + canary + `"}`,
		`{"auth_token":"` + canary + `"}`,
		`{"authorization":"` + canary + `"}`,
		`{"cookie":"` + canary + `"}`,
		"-----BEGIN PRIVATE KEY-----\n" + canary + "\n-----END PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----\n" + canary,
	} {
		if out := SanitizeText(in); strings.Contains(out, canary) {
			t.Fatalf("SanitizeText leaked canary for %q: %q", in, out)
		}
	}
	out := SanitizeDetails(map[string]any{
		"password": canary, "askpass": canary, "access_key": canary,
		"session_id": canary, "pwd": canary, "pass": canary,
		"note": `{"token":"` + canary + `"}`,
	})
	for _, v := range out {
		if s, ok := v.(string); ok && strings.Contains(s, canary) {
			t.Fatalf("SanitizeDetails leaked canary: %#v", out)
		}
	}
}
