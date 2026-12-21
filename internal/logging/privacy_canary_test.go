package logging

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestPrivacyCanaryAllEventsAndFields(t *testing.T) {
	const leak = "CANARY_LEAK_7731"
	payloads := []string{
		"password=" + leak,
		"Authorization: Bearer " + leak,
		"https://alice:" + leak + "@mirror.example/repo?token=" + leak + "#frag",
		"-----BEGIN PRIVATE KEY-----\n" + leak + "\n-----END PRIVATE KEY-----",
		leak + "@example.invalid",
		"/home/" + leak + "/private/file",
		"192.0.2.77",
		"sk-" + leak,
		"cookie=" + leak,
		"Basic dXNlcjpwYXNzQ0FOQVJZ",
		"eyJhbGciOiJIUzI1NiJ9." + leak + ".abcdefghijklmnop",
	}
	master := Fields{
		Mode:             payloads[0],
		Profile:          payloads[1],
		Operation:        payloads[2],
		Result:           payloads[3],
		ErrorCode:        payloads[4],
		DurationMS:       int64Ptr(12),
		ExitCode:         intPtr(0),
		TargetCount:      intPtr(2),
		Requested:        intPtr(1),
		Resolved:         intPtr(1),
		Skipped:          intPtr(0),
		SourceKind:       payloads[0],
		SourceClass:      payloads[5],
		SourceID:         payloads[6],
		Sandbox:          payloads[7],
		Backend:          payloads[8],
		ArtifactCount:    intPtr(1),
		LogRetained:      boolPtr(false),
		URLOrigin:        payloads[2],
		Path:             payloads[5],
		Action:           payloads[9],
		ApprovalKind:     payloads[10],
		ApprovalID:       payloads[0],
		Purpose:          payloads[1],
		PolicyVersion:    payloads[4],
		Scope:            payloads[7],
		DestinationClass: payloads[2],
		ByteCount:        int64Ptr(12),
		Category:         payloads[8],
		RecordCount:      intPtr(1),
		Commit:           leak,
		PackageBase:      payloads[0],
		ArtifactSHA256:   payloads[7],
		OverrideKind:     payloads[5],
		DroppedCount:     intPtr(0),
		TargetNames: []string{
			payloads[0], payloads[4], payloads[7], payloads[1],
		},
	}

	dir := testDir(t)
	l, err := New(Config{
		Dir:          dir,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		AppVersion:   "1.0.0",
		Component:    ComponentCLI,
		InvocationID: "privacy-all-events",
	})
	if err != nil {
		t.Fatal(err)
	}
	for event := range eventSpecs {
		if err := l.Warn(event, master); err != nil {
			t.Fatalf("Warn(%s): %v", event, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	checkedFiles := 0
	seenCanaries := []string{leak, "CANARYTOKEN", "CANARY_LEAK", "dXNlcjpwYXNz", "192.0.2.77", "sk-" + leak, "sk-CANARY"}
	for _, ent := range entries {
		path := filepath.Join(dir, ent.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", ent.Name(), err)
		}
		if strings.HasSuffix(ent.Name(), ".lock") {
			if len(data) != 0 {
				t.Fatalf("lock sidecar has content: %q", data)
			}
			fi, err := os.Lstat(path)
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("lock %s mode: %v %v", ent.Name(), fi, err)
			}
			continue
		}
		checkedFiles++
		for _, c := range seenCanaries {
			if bytes.Contains(data, []byte(c)) {
				t.Fatalf("canary %q leaked into %s: %s", c, ent.Name(), data)
			}
		}
		if bytes.ContainsAny(data, "\x00\x01\x1b\x7f") {
			t.Fatalf("raw control in %s: %q", ent.Name(), data)
		}
		fi, err := os.Lstat(path)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode: %v %v", ent.Name(), fi, err)
		}
		lines := readLines(t, path)
		for _, line := range lines {
			if _, err := validateStrictRecord([]byte(line + "\n")); err != nil {
				t.Fatalf("invalid record in %s: %v: %s", ent.Name(), err, line)
			}
			for _, r := range line {
				if r == 0x2028 || r == 0x2029 || r == 0x061c || r == 0x200e || r == 0x200f || r == 0x202e || r == 0x2066 {
					t.Fatalf("format control U+%04X in log line", r)
				}
			}
		}
	}
	if checkedFiles < 2 {
		t.Fatalf("expected operational and audit log files, checked %d", checkedFiles)
	}
}

func TestPrivacySecretWrapperAndDiagnosticCanaries(t *testing.T) {
	const leak = "CANARY_DIAG_9911"
	secret := Secret(leak)
	if strings.Contains(fmt.Sprintf("%v|%#v|%s", secret, secret, secret), leak) {
		t.Fatal("Secret fmt leaked")
	}
	if encoded, err := json.Marshal(secret); err != nil || bytes.Contains(encoded, []byte(leak)) {
		t.Fatalf("Secret JSON leaked: %s %v", encoded, err)
	}
	if text, err := secret.MarshalText(); err != nil || bytes.Contains(text, []byte(leak)) {
		t.Fatalf("Secret text leaked: %s %v", text, err)
	}
	if val := secret.LogValue(); strings.Contains(fmt.Sprint(val.Any()), leak) || strings.Contains(val.String(), leak) {
		t.Fatalf("Secret LogValue leaked: %v", val)
	}
	// Secret-like keys are always replaced regardless of value shape.
	diag := Diagnostic{
		Severity:  "error",
		Code:      "verification.failed",
		Stage:     "verify",
		Message:   "password=" + leak + " \r\n\x00\x1b[31m\u202epassword=" + leak,
		Subject:   "Authorization: Bearer " + leak,
		Hint:      "https://alice:" + leak + "@mirror.example/?token=" + leak,
		Retryable: "after_replan",
		Details: map[string]any{
			"password":      leak + "\n{\"event\":\"forged\"}",
			"access_token":  leak,
			"note":          "cookie=" + leak + "\u200e" + leak,
			"url":           "https://alice:" + leak + "@example.invalid/path?token=" + leak,
			"email":         leak + "@example.invalid",
			"path_value":    "/home/" + leak + "/x",
			"nested":        map[string]any{"secret_key": leak, "text": "Bearer " + leak},
			"items":         []any{"password=" + leak, "safe"},
			"bool_value":    true,
			"numeric_value": float64(1.5),
		},
	}
	rendered, err := RenderDiagnostic(diag)
	if err != nil {
		t.Fatalf("RenderDiagnostic: %v", err)
	}
	if bytes.Contains(rendered, []byte(leak)) {
		t.Fatalf("diagnostic leaked canary: %s", rendered)
	}
	if bytes.ContainsAny(rendered, "\r\n\x00\x1b") {
		t.Fatalf("diagnostic contains raw control: %q", rendered)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rendered, &decoded); err != nil {
		t.Fatal(err)
	}
	details, ok := decoded["details"].(map[string]any)
	if !ok {
		t.Fatalf("details missing: %#v", decoded)
	}
	for _, key := range []string{"password", "access_token", "nested"} {
		if key != "nested" && details[key] != MarkerSecret {
			t.Fatalf("secret detail %s = %v, want marker", key, details[key])
		}
	}
	nested, _ := details["nested"].(map[string]any)
	if nested["secret_key"] != MarkerSecret {
		t.Fatalf("nested secret detail = %v", nested["secret_key"])
	}

	bad := []Diagnostic{
		{Severity: "ERROR", Code: "a.b", Stage: "verify", Message: "x"},
		{Severity: "error", Code: "A.b", Stage: "verify", Message: "x"},
		{Severity: "error", Code: "a.b", Stage: "Verify", Message: "x"},
		{Severity: "error", Code: "a.b", Stage: "verify", Message: "x", Retryable: "maybe"},
		{Severity: "error", Code: "a.b", Stage: "verify", Message: " \x00\r\n "},
		{Severity: "error", Code: "a.b", Stage: "verify", Message: "x", Details: map[string]any{"Upper": "v"}},
		{Severity: "error", Code: "a.b", Stage: "verify", Message: "x", Details: map[string]any{"bad": make(chan int)}},
		{Severity: "error", Code: "a.b", Stage: "verify", Message: "x", Details: map[string]any{"n": -1}},
	}
	for i, d := range bad {
		if _, err := RenderDiagnostic(d); err == nil {
			t.Fatalf("invalid diagnostic %d accepted", i)
		}
	}
}

func TestPrivacyControlInjectionAndSanitizerIdempotence(t *testing.T) {
	const leak = "CANARY_INJECT_5522"
	dirtyInputs := []string{
		"line1\r\n{\"event\":\"forged\",\"password\":\"" + leak + "\"}\nx",
		"a\x00b \x1b[31mpassword=" + leak + "\u202e\u2066\u061c\u200e\u200f",
		"Bearer " + leak + "\r\nAuthorization: Bearer " + leak,
		"https://alice:" + leak + "@mirror.example/path?token=" + leak,
	}
	for _, in := range dirtyInputs {
		out := Sanitize(in)
		if !utf8.ValidString(out) {
			t.Fatalf("invalid UTF-8 after sanitize: %q", out)
		}
		if strings.Contains(out, leak) {
			t.Fatalf("canary leaked from %q: %q", in, out)
		}
		if strings.ContainsAny(out, "\r\n\x00\x1b\x1f\x7f") {
			t.Fatalf("raw control survived %q: %q", in, out)
		}
		for _, r := range out {
			if r == 0x061c || r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x2028 || r == 0x2029 {
				t.Fatalf("format control U+%04X survived: %q", r, out)
			}
		}
		if again := Sanitize(out); again != out {
			t.Fatalf("Sanitize not idempotent: %q -> %q -> %q", in, out, again)
		}
	}

	var buf bytes.Buffer
	l, err := New(Config{
		Writer:       &buf,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		AppVersion:   "1.0.0",
		Component:    ComponentCLI,
		InvocationID: "inject-record",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Info(EventSourceVerify, Fields{
		SourceKind: "external",
		Result:     "failed",
		ErrorCode:  "bad\n{\"event\":\"forged\"}\x1b[31m" + leak,
		SourceID:   "\u202edefault\u2066\r\n" + leak,
		URLOrigin:  "https://alice:" + leak + "@mirror.example/x?token=" + leak + "\n{\"event\":\"forged\"}",
	}); err != nil {
		t.Fatalf("Log injection fields: %v", err)
	}
	raw := buf.String()
	if strings.Count(raw, "\n") != 1 {
		t.Fatalf("record injection split lines: %q", raw)
	}
	if strings.Contains(raw, leak) {
		t.Fatalf("canary leaked in injected record: %s", raw)
	}
	if strings.Contains(raw, `"event":"forged"`) {
		t.Fatalf("forged event field present: %s", raw)
	}
	line := strings.TrimSuffix(raw, "\n")
	if _, err := validateStrictRecord([]byte(line + "\n")); err != nil {
		t.Fatalf("injected record failed strict validation: %v: %s", err, line)
	}
	obj := decodeLine(t, line)
	if obj["event"] != "source.verify" {
		t.Fatalf("event changed: %#v", obj["event"])
	}
	if obj["url_origin"] != MarkerURL {
		t.Fatalf("malicious URL origin not failed closed: %#v", obj["url_origin"])
	}
}
