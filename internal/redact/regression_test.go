package redact

import (
	"strings"
	"testing"
)

func TestRegressionFlagSpaceSecretRedacted(t *testing.T) {
	const canary = "CANARY_FLAG_SPACE_5512"
	if out := SanitizeText("--password " + canary); strings.Contains(out, canary) {
		t.Fatalf("flag-space secret leaked: %q", out)
	}
	if !IsSecretKey("askpass") {
		t.Fatal("askpass key not classified as secret")
	}
	if out := SanitizeText(`{"access_token":"` + canary + `"}`); strings.Contains(out, canary) {
		t.Fatalf("JSON access_token leaked: %q", out)
	}
}
