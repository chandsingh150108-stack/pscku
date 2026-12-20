package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }
func boolPtr(v bool) *bool    { return &v }
func fixedClock(t time.Time) func() time.Time {
	return func() time.Time { return t }
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if len(data) == 0 {
		return nil
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		t.Fatalf("%s does not end with newline: %q", path, data)
	}
	if bytes.Contains(data, []byte("\r")) {
		t.Fatalf("%s contains raw CR", path)
	}
	raw := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	for i, line := range raw {
		if line == "" {
			t.Fatalf("%s line %d is empty", path, i+1)
		}
		if len(line)+1 > MaxRecordBytes {
			t.Fatalf("%s line %d is %d bytes, exceeds %d", path, i+1, len(line)+1, MaxRecordBytes)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("%s line %d is not valid JSON: %v: %q", path, i+1, err, line)
		}
	}
	return raw
}

func decodeLine(t *testing.T, line string) map[string]any {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		t.Fatalf("unmarshal line: %v", err)
	}
	return obj
}

func TestLogWritesAllowlistedPrivateJSONL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	clockTime := time.Date(2026, 12, 20, 15, 4, 5, 987654321, time.FixedZone("X", 3600))
	const inv = "0123456789abcdef0123456789abcdef"

	l, err := New(Config{
		Dir:          dir,
		Now:          fixedClock(clockTime),
		AppVersion:   "0.1.2",
		Component:    ComponentCLI,
		InvocationID: inv,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// New creates only the private directory; no log file yet.
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("lstat dir: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %04o, want 0700", info.Mode().Perm())
	}
	if _, err := os.Lstat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("log file should not exist before first write: %v", err)
	}

	if err := l.Log(LevelInfo, EventAppStart, Fields{
		Mode:       "online",
		Profile:    "default",
		Result:     "ok",
		ExitCode:   intPtr(0),
		DurationMS: int64Ptr(1234),
		// Disallowed for app.start; must be dropped.
		ErrorCode: "usage.invalid_argument",
		Path:      "/home/alice/private/PKGBUILD",
	}); err != nil {
		t.Fatalf("Log app.start: %v", err)
	}
	if err := l.Log(LevelInfo, EventAppExit, Fields{
		Mode:       "online",
		Result:     "ok",
		ExitCode:   intPtr(0),
		DurationMS: int64Ptr(50),
	}); err != nil {
		t.Fatalf("Log app.exit: %v", err)
	}
	// Security events route to the separate audit sink.
	if err := l.Warn(EventSecurityVerificationFailed, Fields{
		ErrorCode:  "verification.failed",
		SourceKind: "external",
		Operation:  "install",
	}); err != nil {
		t.Fatalf("Log audit: %v", err)
	}

	logPath := filepath.Join(dir, FileName)
	auditPath := filepath.Join(dir, AuditFileName)
	for _, path := range []string{logPath, auditPath, filepath.Join(dir, FileName+".lock")} {
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("lstat %s: %v", path, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %04o, want 0600", path, fi.Mode().Perm())
		}
		if !fi.Mode().IsRegular() {
			t.Fatalf("%s is not a regular file", path)
		}
	}

	lines := readLines(t, logPath)
	if len(lines) != 2 {
		t.Fatalf("operational lines = %d, want 2", len(lines))
	}
	obj := decodeLine(t, lines[0])
	// 15:04:05.987+01:00 -> 14:04:05.987Z in UTC.
	if obj["ts"] != "2026-12-20T14:04:05.987Z" {
		t.Errorf("ts = %v", obj["ts"])
	}
	want := map[string]any{
		"schema_version":    "1",
		"level":             "INFO",
		"event":             "app.start",
		"app_version":       "0.1.2",
		"component":         "cli",
		"invocation_id":     inv,
		"redaction_version": "1",
		"mode":              "online",
		"profile":           "default",
		"result":            "ok",
		"exit_code":         float64(0),
		"duration_ms":       float64(1234),
		"seq":               float64(1),
	}
	for k, v := range want {
		if obj[k] != v {
			t.Errorf("field %q = %#v, want %#v", k, obj[k], v)
		}
	}
	for _, absent := range []string{"error_code", "path"} {
		if _, ok := obj[absent]; ok {
			t.Errorf("disallowed field %q was serialized", absent)
		}
	}
	// Only allowlisted fields appear.
	allowed := map[string]bool{
		"schema_version": true, "ts": true, "level": true, "event": true,
		"app_version": true, "component": true, "invocation_id": true, "seq": true,
		"mode": true, "profile": true, "result": true, "exit_code": true,
		"duration_ms": true, "redaction_version": true,
	}
	for k := range obj {
		if !allowed[k] {
			t.Errorf("unexpected field %q in record", k)
		}
	}
	if !strings.HasPrefix(lines[0], `{"schema_version":"1","ts":"2026-12-20T14:04:05.987Z"`) {
		t.Errorf("unexpected field order/prefix: %s", lines[0])
	}
	obj2 := decodeLine(t, lines[1])
	if obj2["seq"] != float64(2) || obj2["event"] != "app.exit" {
		t.Errorf("second record = %#v", obj2)
	}

	auditLines := readLines(t, auditPath)
	if len(auditLines) != 1 {
		t.Fatalf("audit lines = %d, want 1", len(auditLines))
	}
	auditObj := decodeLine(t, auditLines[0])
	if auditObj["event"] != "security.verification_failed" || auditObj["level"] != "WARN" {
		t.Errorf("audit record = %#v", auditObj)
	}
	if auditObj["url_origin"] != nil || auditObj["path"] != nil {
		t.Errorf("unexpected URL/path in audit record: %#v", auditObj)
	}

	if err := l.Log(LevelInfo, Event("unknown.event"), Fields{}); err == nil {
		t.Fatal("unknown event should fail")
	}
	if err := l.Log(Level("BOGUS"), EventAppStart, Fields{}); err == nil {
		t.Fatal("invalid level should fail")
	}
}

func TestLogDirFromEnv(t *testing.T) {
	env := map[string]string{"XDG_STATE_HOME": "/state", "HOME": "/home/u"}
	got, err := LogDirFromEnv(func(k string) string { return env[k] })
	if err != nil || got != "/state/pscku/logs" {
		t.Fatalf("XDG result = %q, %v", got, err)
	}
	env["XDG_STATE_HOME"] = "relative"
	got, err = LogDirFromEnv(func(k string) string { return env[k] })
	if err != nil || got != "/home/u/.local/state/pscku/logs" {
		t.Fatalf("HOME fallback = %q, %v", got, err)
	}
	env["HOME"] = ""
	if _, err := LogDirFromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("expected unavailable state directory error")
	}
	if _, err := LogDirFromEnv(nil); err == nil {
		t.Fatal("expected nil env lookup error")
	}
}

func TestSecretCanariesRedactedEverywhere(t *testing.T) {
	const canary = "CANARY-S3CR3T-9f3a"
	cases := []struct {
		name   string
		input  string
		expect string
	}{
		{"password kv", "password=" + canary, MarkerSecret},
		{"password space", "password " + canary, MarkerSecret},
		{"token phrase", "token is " + canary, MarkerSecret},
		{"api key kv", "api_key: \"" + canary + "\"", MarkerSecret},
		{"session kv", "session_id=" + canary, MarkerSecret},
		{"presigned query", "https://mirror.example/repo?X-Amz-Signature=" + canary, "https://mirror.example"},
		{"bare query", "file?X-Amz-Signature=" + canary, MarkerSecret},
		{"query token", "https://mirror.example/repo?token=" + canary, "https://mirror.example"},
		{"url userinfo", "https://alice:" + canary + "@mirror.example/path?token=" + canary + "#frag", "https://mirror.example"},
		{"authorization header", "Authorization: Bearer " + canary, MarkerHeader},
		{"proxy header", "Proxy-Authorization: Basic " + canary, MarkerHeader},
		{"cookie header", "Set-Cookie: session=" + canary, MarkerHeader},
		{"bearer", "Bearer " + canary, MarkerToken},
		{"basic", "Basic dXNlcjpwYXNz", MarkerToken},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9." + canary + ".abcdefghijklmnop", MarkerToken},
		{"prefixed token", "sk-" + canary, MarkerToken},
		{"pem block", "-----BEGIN PRIVATE KEY-----\n" + canary + "\n-----END PRIVATE KEY-----", MarkerPrivateKey},
		{"pem unterminated", "-----BEGIN PRIVATE KEY-----\n" + canary, MarkerPrivateKey},
		{"email", "contact " + canary + "@example.invalid", MarkerPersonal},
		{"ipv4", "peer 192.0.2.55", MarkerPersonal},
		{"home path", "/home/" + canary + "/private/file", MarkerPath},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := Sanitize(tc.input)
			if strings.Contains(out, canary) {
				t.Fatalf("canary leaked: %q -> %q", tc.input, out)
			}
			if strings.Contains(out, "dXNlcjpwYXNz") {
				t.Fatalf("basic credential leaked: %q", out)
			}
			if strings.Contains(out, "192.0.2.55") {
				t.Fatalf("ip leaked: %q", out)
			}
			if !strings.Contains(out, tc.expect) {
				t.Errorf("expected marker/origin %q in %q", tc.expect, out)
			}
			if again := Sanitize(out); again != out {
				t.Errorf("sanitizer not idempotent: %q -> %q", out, again)
			}
		})
	}

	// Diagnostic rendering paths: message, subject, hint, and details.
	longMsg := "failed password=" + canary + " Authorization: Bearer " + canary +
		" https://alice:" + canary + "@mirror.example/?token=" + canary + " /home/" + canary + "/x"
	d := Diagnostic{
		Severity:  "error",
		Code:      "verification.failed",
		Stage:     "verify",
		Message:   longMsg,
		Subject:   "token=" + canary,
		Hint:      "email " + canary + "@example.invalid",
		Retryable: "bounded_idempotent",
		Details: map[string]any{
			"password":  canary,
			"note":      "Bearer " + canary,
			"path":      "/home/" + canary + "/build",
			"url":       "https://user:" + canary + "@example.invalid/p?token=" + canary,
			"nested":    map[string]any{"api_key": canary, "value": "password=" + canary},
			"items":     []any{"token=" + canary, "safe-value"},
			"safe_flag": true,
		},
	}
	data, err := RenderDiagnostic(d)
	if err != nil {
		t.Fatalf("RenderDiagnostic: %v", err)
	}
	if bytes.Contains(data, []byte(canary)) || bytes.Contains(data, []byte("alice")) {
		t.Fatalf("canary leaked in diagnostic: %s", data)
	}
	if !bytes.Contains(data, []byte(MarkerSecret)) || !bytes.Contains(data, []byte(MarkerHeader)) {
		t.Fatalf("expected markers in diagnostic: %s", data)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("diagnostic JSON invalid: %v", err)
	}
	details := decoded["details"].(map[string]any)
	if details["password"] != MarkerSecret {
		t.Errorf("secret-keyed detail = %v", details["password"])
	}
	if details["safe_flag"] != true {
		t.Errorf("safe detail lost: %#v", details["safe_flag"])
	}

	// Logger paths (operational + audit sinks on disk).
	dir := filepath.Join(t.TempDir(), "logs")
	l, err := New(Config{
		Dir:          dir,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		AppVersion:   "1.0.0",
		Component:    ComponentExternal,
		InvocationID: "0123456789abcdef0123456789abcdef",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	logs := []struct {
		event  Event
		fields Fields
	}{
		{EventSourceVerify, Fields{
			SourceKind: "external",
			Result:     "failed",
			ErrorCode:  "password=" + canary,
			URLOrigin:  "https://alice:" + canary + "@mirror.example/repo?token=" + canary,
			SourceID:   "token=" + canary,
		}},
		{EventBuildFinish, Fields{
			Sandbox:     "bwrap",
			Result:      "failed",
			PackageBase: "password=" + canary,
			Commit:      canary,
			ExitCode:    intPtr(1),
		}},
	}
	for _, entry := range logs {
		if err := l.Warn(entry.event, entry.fields); err != nil {
			t.Fatalf("log %s: %v", entry.event, err)
		}
	}
	// Secret-like values in event fields must not leak to either sink.
	if err := l.Warn(EventTransactionFinish, Fields{
		Operation:   "install",
		Result:      "failed",
		TargetNames: []string{"token=" + canary, canary + "@example.invalid", "valid-pkg"},
	}); err != nil {
		t.Fatalf("log transaction: %v", err)
	}
	if err := l.Warn(EventSecurityOverrideUsed, Fields{
		ErrorCode:    "override.used",
		SourceKind:   "external",
		Operation:    "install",
		OverrideKind: "password=" + canary,
		TargetNames:  []string{"password=" + canary},
	}); err != nil {
		t.Fatalf("log audit: %v", err)
	}
	for _, path := range []string{filepath.Join(dir, FileName), filepath.Join(dir, AuditFileName)} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if bytes.Contains(data, []byte(canary)) {
			t.Fatalf("canary leaked to %s: %s", path, data)
		}
		readLines(t, path)
	}

	// Typed secret wrapper.
	if s := fmt.Sprintf("%v|%#v", Secret(canary), Secret(canary)); strings.Contains(s, canary) {
		t.Fatalf("Secret formatting leaked: %q", s)
	}
	if encoded, err := json.Marshal(Secret(canary)); err != nil || bytes.Contains(encoded, []byte(canary)) {
		t.Fatalf("Secret JSON leaked: %s %v", encoded, err)
	}
	if txt, err := Secret(canary).MarshalText(); err != nil || bytes.Contains(txt, []byte(canary)) {
		t.Fatalf("Secret text leaked: %s %v", txt, err)
	}
}

func TestControlCharacterInjectionCannotSplitLines(t *testing.T) {
	dirty := "ok\r\n{\"event\":\"forged\"}\x1b[31mred\x1b[0m\x00\x7f\u2028\u2029\u202e"
	clean := Sanitize(dirty)
	if strings.ContainsAny(clean, "\r\n\x00\x7f\x1b") {
		t.Fatalf("control characters survived: %q", clean)
	}
	if strings.Contains(clean, "forged") {
		// The payload text may remain as inert escaped/space-separated text,
		// but it must never break out into a second record.
		if strings.Count(clean, "\n") != 0 {
			t.Fatalf("newline injection survived: %q", clean)
		}
	}
	if strings.Contains(clean, "\u2028") || strings.Contains(clean, "\u2029") || strings.Contains(clean, "\u202e") {
		t.Fatalf("unicode control survived: %q", clean)
	}

	data, err := RenderDiagnostic(Diagnostic{
		Severity: "warning",
		Code:     "planner.dependency.ignored",
		Stage:    "resolve",
		Message:  "line1\r\nline2\x1b[2J\x00end",
		Subject:  "pkg\r\ninjected",
	})
	if err != nil {
		t.Fatalf("RenderDiagnostic: %v", err)
	}
	if bytes.ContainsAny(data, "\r\n\x00\x1b") {
		t.Fatalf("control byte in diagnostic JSON: %q", data)
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		t.Fatalf("invalid diagnostic JSON: %v", err)
	}
	if msg, _ := obj["message"].(string); strings.ContainsAny(msg, "\r\n\x00\x1b") {
		t.Fatalf("control in message: %q", msg)
	}

	// Invalid UTF-8 fails closed to a valid string with a marker.
	invalid := string([]byte{0xff, 0xfe, 'a', 'b'})
	out := Sanitize(invalid)
	if !utf8.ValidString(out) {
		t.Fatalf("sanitized invalid UTF-8 output is not valid: %q", out)
	}
	if !strings.Contains(out, MarkerInvalid) {
		t.Errorf("expected invalid-encoding marker, got %q", out)
	}

	// Logged records stay one JSON object per line with no raw controls.
	var buf bytes.Buffer
	l, err := New(Config{
		Writer:       &buf,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		AppVersion:   "1.0.0",
		Component:    ComponentCLI,
		InvocationID: "invocation-control",
	})
	if err != nil {
		t.Fatalf("New(Writer): %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := l.Info(EventSourceVerify, Fields{
			SourceKind: "external",
			Result:     "failed",
			URLOrigin:  "https://user:" + dirty + "@example.invalid/path",
			SourceID:   dirty,
		}); err != nil {
			t.Fatalf("Log: %v", err)
		}
	}
	raw := buf.Bytes()
	if bytes.ContainsAny(raw, "\x00\x1b\x7f") {
		t.Fatalf("raw control byte in log output: %q", raw)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("line count = %d, want 3", len(lines))
	}
	for i, line := range lines {
		if strings.ContainsAny(line, "\r\x1b\x00\x7f") {
			t.Fatalf("line %d contains control: %q", i, line)
		}
		obj := decodeLine(t, line)
		if obj["event"] != "source.verify" {
			t.Fatalf("line %d event = %v", i, obj["event"])
		}
	}
}

func TestSanitizeTruncationAndUTF8Boundary(t *testing.T) {
	long := strings.Repeat("é", MaxFieldBytes)
	out := Sanitize(long)
	if len(out) > MaxFieldBytes {
		t.Fatalf("len(out) = %d, want <= %d", len(out), MaxFieldBytes)
	}
	if !strings.HasSuffix(out, MarkerTruncated) {
		t.Fatalf("expected truncation marker, got suffix %q", out[len(out)-20:])
	}
	if !utf8.ValidString(out) {
		t.Fatal("truncated output is not valid UTF-8")
	}
	ascii := strings.Repeat("a", MaxFieldBytes+50)
	out2 := Sanitize(ascii)
	if len(out2) != MaxFieldBytes || !strings.HasSuffix(out2, MarkerTruncated) {
		t.Fatalf("ascii truncation: len=%d suffix=%q", len(out2), out2[len(out2)-20:])
	}
	// Sanitizing an already clean, short value is a no-op.
	if got := Sanitize("plain text"); got != "plain text" {
		t.Fatalf("plain text changed: %q", got)
	}
}

func TestRotationBoundedAndRetainsCompleteLines(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	now := time.Unix(1700000000, 0).UTC()
	cfg := Config{
		Dir:          dir,
		Now:          func() time.Time { return now },
		AppVersion:   "1.0.0",
		Component:    ComponentPacman,
		InvocationID: "rotation-invocation",
		Operational: Rotation{
			MaxBytes: 900,
			MaxFiles: 4,
			MaxAge:   14 * 24 * time.Hour,
		},
	}
	l, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	const writes = 40
	for i := 0; i < writes; i++ {
		if err := l.Info(EventCommandFinish, Fields{
			Operation:   "install",
			Result:      "ok",
			ErrorCode:   "usage.invalid_argument",
			DurationMS:  int64Ptr(int64(i)),
			TargetCount: intPtr(i),
		}); err != nil {
			t.Fatalf("Log %d: %v", i, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var files []string
	for _, e := range entries {
		name := e.Name()
		if name == FileName+".lock" {
			continue
		}
		if name == FileName || strings.HasPrefix(name, FileName+".") {
			files = append(files, name)
		}
	}
	if len(files) > 4 {
		t.Fatalf("retained log files = %d (%v), want <= 4", len(files), files)
	}
	if len(files) < 2 {
		t.Fatalf("expected rotation to create files, got %v", files)
	}
	totalLines := 0
	for _, name := range files {
		path := filepath.Join(dir, name)
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("lstat %s: %v", name, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %04o", name, fi.Mode().Perm())
		}
		if fi.Size() > 900 {
			t.Fatalf("%s size %d exceeds MaxBytes 900", name, fi.Size())
		}
		lines := readLines(t, path)
		totalLines += len(lines)
		for i, line := range lines {
			obj := decodeLine(t, line)
			if _, ok := obj["seq"]; !ok {
				t.Fatalf("%s line %d missing seq", name, i)
			}
		}
	}
	if totalLines >= writes {
		t.Fatalf("retention did not discard old lines: %d retained of %d", totalLines, writes)
	}
	if _, err := os.Lstat(filepath.Join(dir, fmt.Sprintf("%s.4", FileName))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rotation exceeded MaxFiles: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, FileName)); err != nil {
		t.Fatalf("active file missing: %v", err)
	}

	// Age retention: age a rotated file beyond MaxAge and trigger cleanup.
	if _, err := os.Lstat(filepath.Join(dir, FileName+".1")); err != nil {
		// Ensure a rotation has occurred by writing one more record.
		if err := l.Info(EventCommandFinish, Fields{Operation: "install", Result: "ok"}); err != nil {
			t.Fatalf("extra Log: %v", err)
		}
	}
	rot1 := filepath.Join(dir, FileName+".1")
	if _, err := os.Lstat(rot1); err == nil {
		// ModTime is real time; move fake clock past MaxAge.
		now = now.Add(30 * 24 * time.Hour)
		if err := l.Info(EventCommandFinish, Fields{Operation: "install", Result: "ok"}); err != nil {
			t.Fatalf("Log after age advance: %v", err)
		}
		if _, err := os.Lstat(rot1); !errors.Is(err, os.ErrNotExist) {
			// A new .1 may have been created by the write if rotation occurred;
			// verify its age was reset or that the old inode was removed.
			fi, statErr := os.Lstat(rot1)
			if statErr == nil && now.Sub(fi.ModTime()) > 14*24*time.Hour {
				t.Fatalf("expired rotated file survived cleanup: %v", fi.ModTime())
			}
		}
	}
}

func TestMaxFilesOneRotationRemainsBounded(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	l, err := New(Config{
		Dir:          dir,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		AppVersion:   "1.0.0",
		Component:    ComponentCLI,
		InvocationID: "maxfiles-one",
		Operational:  Rotation{MaxBytes: 800, MaxFiles: 1, MaxAge: time.Hour},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for i := 0; i < 10; i++ {
		if err := l.Info(EventCommandFinish, Fields{Operation: "install", Result: "ok"}); err != nil {
			t.Fatalf("Log %d: %v", i, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	logCount := 0
	for _, e := range entries {
		if e.Name() == FileName || strings.HasPrefix(e.Name(), FileName+".") && e.Name() != FileName+".lock" {
			logCount++
		}
	}
	if logCount > 1 {
		t.Fatalf("MaxFiles=1 retained %d log files", logCount)
	}
	fi, err := os.Lstat(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatalf("active log missing: %v", err)
	}
	if fi.Size() > 800 {
		t.Fatalf("active size %d > 800", fi.Size())
	}
	readLines(t, filepath.Join(dir, FileName))
}

func TestConcurrentWritesAtomicAcrossLoggers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	clock := fixedClock(time.Unix(1700000000, 0).UTC())
	const loggers = 3
	const perLogger = 12
	var wg sync.WaitGroup
	errCh := make(chan error, loggers*perLogger)
	for li := 0; li < loggers; li++ {
		l, err := New(Config{
			Dir:          dir,
			Now:          clock,
			AppVersion:   "1.0.0",
			Component:    ComponentCLI,
			InvocationID: fmt.Sprintf("concurrent-%d", li),
		})
		if err != nil {
			t.Fatalf("New %d: %v", li, err)
		}
		for wi := 0; wi < perLogger; wi++ {
			wg.Add(1)
			go func(l *Logger, li, wi int) {
				defer wg.Done()
				errCh <- l.Info(EventCommandStart, Fields{
					Operation:   "install",
					Result:      "ok",
					TargetCount: intPtr(wi + 1),
				})
			}(l, li, wi)
		}
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent log failed: %v", err)
		}
	}
	lines := readLines(t, filepath.Join(dir, FileName))
	want := loggers * perLogger
	if len(lines) != want {
		t.Fatalf("lines = %d, want %d", len(lines), want)
	}
	seen := make(map[uint64]bool, want)
	for i, line := range lines {
		obj := decodeLine(t, line)
		seq := uint64(obj["seq"].(float64))
		if seen[seq] {
			t.Fatalf("duplicate seq %d at line %d", seq, i)
		}
		seen[seq] = true
		if seq != uint64(i+1) {
			t.Fatalf("line %d seq = %d, want %d", i, seq, i+1)
		}
	}
}

func TestConcurrentWritesWriterLineAtomic(t *testing.T) {
	var buf bytes.Buffer
	l, err := New(Config{
		Writer:       &buf,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		AppVersion:   "1.0.0",
		Component:    ComponentCLI,
		InvocationID: "writer-concurrent",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	const goroutines = 4
	const perGoroutine = 10
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*perGoroutine)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				errCh <- l.Info(EventCommandFinish, Fields{Operation: "search", Result: "ok"})
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("writer log failed: %v", err)
		}
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != goroutines*perGoroutine {
		t.Fatalf("writer lines = %d, want %d", len(lines), goroutines*perGoroutine)
	}
	for i, line := range lines {
		obj := decodeLine(t, line)
		if obj["seq"] != float64(i+1) {
			t.Fatalf("writer line %d seq = %v", i, obj["seq"])
		}
	}
}

func TestDisabledQuietAndLevelFiltering(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "never-created")
	disabled, err := New(Config{Disabled: true, Dir: missingDir, Component: ComponentCLI})
	if err != nil {
		t.Fatalf("New disabled: %v", err)
	}
	if err := disabled.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
		t.Fatalf("disabled Log: %v", err)
	}
	if _, err := os.Lstat(missingDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disabled logger created directory: %v", err)
	}

	var buf bytes.Buffer
	quiet, err := New(Config{
		Writer:       &buf,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		AppVersion:   "1.0.0",
		Component:    ComponentCLI,
		InvocationID: "quiet-inv",
		Quiet:        true,
	})
	if err != nil {
		t.Fatalf("New quiet: %v", err)
	}
	if err := quiet.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
		t.Fatalf("quiet Info: %v", err)
	}
	if err := quiet.Debug(EventAppStart, Fields{Mode: "online"}); err != nil {
		t.Fatalf("quiet Debug: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("quiet logger emitted info/debug: %q", buf.String())
	}
	if err := quiet.Warn(EventAppExit, Fields{Mode: "online", Result: "ok"}); err != nil {
		t.Fatalf("quiet Warn: %v", err)
	}
	if buf.Len() == 0 {
		t.Fatal("quiet logger suppressed warning")
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 1 || decodeLine(t, lines[0])["level"] != "WARN" {
		t.Fatalf("unexpected quiet output: %q", buf.String())
	}

	var dbg bytes.Buffer
	debug, err := New(Config{
		Writer:       &dbg,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		AppVersion:   "1.0.0",
		Component:    ComponentCLI,
		InvocationID: "debug-inv",
		Level:        LevelDebug,
	})
	if err != nil {
		t.Fatalf("New debug: %v", err)
	}
	if err := debug.Debug(EventAppStart, Fields{Mode: "offline"}); err != nil {
		t.Fatalf("Debug: %v", err)
	}
	if dbg.Len() == 0 {
		t.Fatal("debug level did not emit debug")
	}
}

type failingWriter struct {
	err error
}

func (w failingWriter) Write(p []byte) (int, error) { return 0, w.err }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) / 2, nil }

func TestFailSafePermissionsSymlinksAndErrors(t *testing.T) {
	t.Run("disabled without dir", func(t *testing.T) {
		l, err := New(Config{Disabled: true})
		if err != nil || l == nil {
			t.Fatalf("disabled New = %v, %v", l, err)
		}
	})

	t.Run("insecure dir rejected", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "logs")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := New(Config{Dir: dir, Component: ComponentCLI}); err == nil {
			t.Fatal("expected insecure dir rejection")
		}
	})

	t.Run("symlink dir rejected", func(t *testing.T) {
		base := t.TempDir()
		real := filepath.Join(base, "real")
		if err := os.Mkdir(real, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "logs")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		if _, err := New(Config{Dir: link, Component: ComponentCLI}); err == nil {
			t.Fatal("expected symlink dir rejection")
		}
	})

	t.Run("relative dir rejected", func(t *testing.T) {
		if _, err := New(Config{Dir: "relative/logs", Component: ComponentCLI}); err == nil {
			t.Fatal("expected relative dir rejection")
		}
	})

	t.Run("empty dir rejected", func(t *testing.T) {
		if _, err := New(Config{Component: ComponentCLI}); err == nil {
			t.Fatal("expected empty dir rejection")
		}
	})

	t.Run("symlink log file rejected without touching target", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "logs")
		l, err := New(Config{Dir: dir, Now: fixedClock(time.Unix(1, 0).UTC()), Component: ComponentCLI, InvocationID: "symlink-file"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		target := filepath.Join(t.TempDir(), "victim.txt")
		if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, FileName)); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
			t.Fatal("expected symlink log file error")
		}
		data, err := os.ReadFile(target)
		if err != nil || string(data) != "untouched" {
			t.Fatalf("symlink target modified: %q %v", data, err)
		}
	})

	t.Run("insecure log file mode rejected", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "logs")
		l, err := New(Config{Dir: dir, Now: fixedClock(time.Unix(1, 0).UTC()), Component: ComponentCLI, InvocationID: "mode-file"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		path := filepath.Join(dir, FileName)
		if err := os.WriteFile(path, []byte(""), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
			t.Fatal("expected insecure log file mode error")
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
			t.Fatalf("Log after fixing mode: %v", err)
		}
	})

	t.Run("hardlinked log file rejected", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "logs")
		l, err := New(Config{Dir: dir, Now: fixedClock(time.Unix(1, 0).UTC()), Component: ComponentCLI, InvocationID: "link-file"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		path := filepath.Join(dir, FileName)
		if err := os.WriteFile(path, []byte(""), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(path, filepath.Join(dir, "extra-link")); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
			t.Fatal("expected hardlink rejection")
		}
	})

	t.Run("symlink rotated file fails safely", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "logs")
		l, err := New(Config{
			Dir:          dir,
			Now:          fixedClock(time.Unix(1, 0).UTC()),
			Component:    ComponentCLI,
			InvocationID: "symlink-rotation",
			Operational:  Rotation{MaxBytes: 800, MaxFiles: 3, MaxAge: time.Hour},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		target := filepath.Join(t.TempDir(), "target.txt")
		if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, FileName+".1")); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
			t.Fatal("expected rotated symlink failure")
		}
		data, err := os.ReadFile(target)
		if err != nil || string(data) != "untouched" {
			t.Fatalf("rotation symlink target modified: %q %v", data, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("active log should not have been created on rotation failure: %v", err)
		}
	})

	t.Run("corrupt trailing record fails closed", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "logs")
		l, err := New(Config{Dir: dir, Now: fixedClock(time.Unix(1, 0).UTC()), Component: ComponentCLI, InvocationID: "corrupt-tail"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		path := filepath.Join(dir, FileName)
		if err := os.WriteFile(path, []byte("not-json\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
			t.Fatal("expected corrupt trailing record failure")
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != "not-json\n" {
			t.Fatalf("corrupt log modified: %q %v", data, err)
		}
	})

	t.Run("failing and short writers are non-fatal and leak nothing", func(t *testing.T) {
		const canary = "WRITER-CANARY-123"
		l, err := New(Config{
			Writer:       failingWriter{err: errors.New("disk full " + canary)},
			Now:          fixedClock(time.Unix(1, 0).UTC()),
			Component:    ComponentCLI,
			InvocationID: "fail-writer",
		})
		if err != nil {
			t.Fatalf("New failing writer: %v", err)
		}
		err = l.Info(EventAppStart, Fields{Mode: "online"})
		if err == nil {
			t.Fatal("expected writer failure")
		}
		if strings.Contains(err.Error(), canary) {
			t.Fatalf("error leaked writer text: %v", err)
		}
		short, err := New(Config{
			Writer:       shortWriter{},
			Now:          fixedClock(time.Unix(1, 0).UTC()),
			Component:    ComponentCLI,
			InvocationID: "short-writer",
		})
		if err != nil {
			t.Fatalf("New short writer: %v", err)
		}
		if err := short.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
			t.Fatal("expected short write error")
		}
		var _ io.Writer = failingWriter{}
	})
}

func TestDiagnosticCanonicalRendering(t *testing.T) {
	valid := Diagnostic{
		Severity:  "warning",
		Code:      "planner.dependency.ignored",
		Stage:     "resolve",
		Message:   "dependency candidate ignored: h\u00e9llo",
		Subject:   "pkg-1",
		Hint:      "retry later",
		Retryable: "after_replan",
		Details: map[string]any{
			"dependency": "libfoo",
			"count":      2,
			"ratio":      0.5,
			"retryable":  true,
			"items":      []string{"a", "b"},
			"nested":     map[string]any{"inner": "value"},
		},
	}
	data, err := RenderDiagnostic(valid)
	if err != nil {
		t.Fatalf("RenderDiagnostic: %v", err)
	}
	if bytes.Contains(data, []byte(`"schema"`)) {
		t.Fatalf("diagnostic must not contain schema field: %s", data)
	}
	if bytes.ContainsAny(data, "\r\n") {
		t.Fatalf("diagnostic contains newline: %q", data)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for k := range decoded {
		for _, r := range k {
			if r >= 'A' && r <= 'Z' {
				t.Errorf("uppercase field name %q", k)
			}
		}
	}
	if decoded["severity"] != "warning" || decoded["code"] != "planner.dependency.ignored" ||
		decoded["stage"] != "resolve" || decoded["retryable"] != "after_replan" {
		t.Fatalf("unexpected canonical fields: %#v", decoded)
	}
	if _, ok := decoded["details"].(map[string]any); !ok {
		t.Fatalf("details missing: %#v", decoded)
	}

	// Uppercase enums / fields / invalid values fail closed.
	bad := []Diagnostic{
		{Severity: "ERROR", Code: "a.b", Stage: "resolve", Message: "x"},
		{Severity: "error", Code: "Bad.Code", Stage: "resolve", Message: "x"},
		{Severity: "error", Code: "a", Stage: "resolve", Message: "x"},
		{Severity: "error", Code: "a.b", Stage: "Resolve", Message: "x"},
		{Severity: "error", Code: "a.b", Stage: "resolve", Message: "x", Retryable: "maybe"},
		{Severity: "error", Code: "a.b", Stage: "resolve", Message: " \x00\r\n "},
		{Severity: "error", Code: "a.b", Stage: "resolve", Message: "x", Details: map[string]any{"Upper": "v"}},
		{Severity: "error", Code: "a.b", Stage: "resolve", Message: "x", Details: map[string]any{"bad": make(chan int)}},
		{Severity: "error", Code: "a.b", Stage: "resolve", Message: "x", Details: map[string]any{"n": -1}},
		{Severity: "error", Code: "a.b", Stage: "resolve", Message: "x", Details: map[string]any{"n": map[string]any{"deep": map[string]any{"a": map[string]any{"b": map[string]any{"c": map[string]any{"d": "too deep"}}}}}}},
	}
	for i, d := range bad {
		if _, err := RenderDiagnostic(d); err == nil {
			t.Errorf("bad diagnostic %d unexpectedly accepted", i)
		}
	}
	// Too many keys / oversized details.
	many := make(map[string]any, maxDetailKeys+1)
	for i := 0; i <= maxDetailKeys; i++ {
		many[fmt.Sprintf("k%d", i)] = "v"
	}
	if _, err := RenderDiagnostic(Diagnostic{Severity: "error", Code: "a.b", Stage: "all", Message: "x", Details: many}); err == nil {
		t.Error("expected too-many-detail-keys error")
	}
	big := map[string]any{}
	for i := 0; i < 12; i++ {
		big[fmt.Sprintf("k%d", i)] = strings.Repeat("a", MaxFieldBytes)
	}
	if _, err := RenderDiagnostic(Diagnostic{Severity: "error", Code: "a.b", Stage: "all", Message: "x", Details: big}); err == nil {
		t.Error("expected oversized-details error")
	}

	// Long message is bounded and marked.
	longMsg := strings.Repeat("z", MaxFieldBytes*2)
	rendered, err := RenderDiagnostic(Diagnostic{
		Severity: "error",
		Code:     "a.b",
		Stage:    "all",
		Message:  longMsg,
	})
	if err != nil {
		t.Fatalf("RenderDiagnostic long: %v", err)
	}
	var longDecoded map[string]any
	if err := json.Unmarshal(rendered, &longDecoded); err != nil {
		t.Fatal(err)
	}
	if msg, _ := longDecoded["message"].(string); len(msg) > MaxFieldBytes || !strings.HasSuffix(msg, MarkerTruncated) {
		t.Fatalf("long message not bounded/marked: len=%d", len(msg))
	}
}
