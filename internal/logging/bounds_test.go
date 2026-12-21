package logging

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

func TestHardeningConstantsExact(t *testing.T) {
	if SchemaVersion != "1" || RedactionVersion != "1" {
		t.Fatalf("schema/redaction versions changed: %q %q", SchemaVersion, RedactionVersion)
	}
	if MaxRecordBytes != 16384 || MaxFieldBytes != 1024 || MaxAttributes != 16 || MaxArrayItems != 16 {
		t.Fatalf("record/field limits changed: %d %d %d %d", MaxRecordBytes, MaxFieldBytes, MaxAttributes, MaxArrayItems)
	}
	if MaxLockWait != 500*time.Millisecond || MaxScanEntries != 1024 || MaxInputBytes != 65536 {
		t.Fatalf("hardening limits changed: %v %d %d", MaxLockWait, MaxScanEntries, MaxInputBytes)
	}
	if MaxOperationalBytes != 1048576 || MaxOperationalFiles != 5 || MaxOperationalAge != 336*time.Hour {
		t.Fatalf("operational caps changed: %d %d %v", MaxOperationalBytes, MaxOperationalFiles, MaxOperationalAge)
	}
	if MaxAuditBytes != 262144 || MaxAuditFiles != 4 || MaxAuditAge != 2160*time.Hour {
		t.Fatalf("audit caps changed: %d %d %v", MaxAuditBytes, MaxAuditFiles, MaxAuditAge)
	}
	if FileName != "pscku.log" || AuditFileName != "pscku-audit.log" {
		t.Fatalf("file names changed: %q %q", FileName, AuditFileName)
	}
}

func TestHardeningRotationBoundsClamping(t *testing.T) {
	newWriterLogger := func(t *testing.T, cfg Config) *Logger {
		t.Helper()
		var buf bytes.Buffer
		var auditBuf bytes.Buffer
		cfg.Writer = &buf
		cfg.AuditWriter = &auditBuf
		cfg.Now = fixedClock(time.Unix(1700000000, 0).UTC())
		cfg.Component = ComponentCLI
		if cfg.InvocationID == "" {
			cfg.InvocationID = "rotation-bounds"
		}
		l, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return l
	}

	l := newWriterLogger(t, Config{})
	if l.op.rotation.MaxBytes != MaxOperationalBytes || l.op.rotation.MaxFiles != MaxOperationalFiles || l.op.rotation.MaxAge != MaxOperationalAge {
		t.Fatalf("zero operational rotation = %+v", l.op.rotation)
	}
	if l.audit.rotation.MaxBytes != MaxAuditBytes || l.audit.rotation.MaxFiles != MaxAuditFiles || l.audit.rotation.MaxAge != MaxAuditAge {
		t.Fatalf("zero audit rotation = %+v", l.audit.rotation)
	}

	l = newWriterLogger(t, Config{
		Operational: Rotation{MaxBytes: MaxOperationalBytes * 4, MaxFiles: 64, MaxAge: 9000 * time.Hour},
		Audit:       Rotation{MaxBytes: MaxAuditBytes * 4, MaxFiles: 64, MaxAge: 9000 * time.Hour},
	})
	if l.op.rotation.MaxBytes != MaxOperationalBytes || l.op.rotation.MaxFiles != MaxOperationalFiles || l.op.rotation.MaxAge != MaxOperationalAge {
		t.Fatalf("oversized operational rotation not clamped: %+v", l.op.rotation)
	}
	if l.audit.rotation.MaxBytes != MaxAuditBytes || l.audit.rotation.MaxFiles != MaxAuditFiles || l.audit.rotation.MaxAge != MaxAuditAge {
		t.Fatalf("oversized audit rotation not clamped: %+v", l.audit.rotation)
	}

	l = newWriterLogger(t, Config{
		Operational: Rotation{MaxBytes: 800, MaxFiles: 2, MaxAge: time.Hour},
		Audit:       Rotation{MaxBytes: 900, MaxFiles: 3, MaxAge: 2 * time.Hour},
	})
	if l.op.rotation.MaxBytes != 800 || l.op.rotation.MaxFiles != 2 || l.op.rotation.MaxAge != time.Hour {
		t.Fatalf("below-cap operational rotation changed: %+v", l.op.rotation)
	}
	if l.audit.rotation.MaxBytes != 900 || l.audit.rotation.MaxFiles != 3 || l.audit.rotation.MaxAge != 2*time.Hour {
		t.Fatalf("below-cap audit rotation changed: %+v", l.audit.rotation)
	}

	for _, cfg := range []Config{
		{Operational: Rotation{MaxBytes: -1}},
		{Operational: Rotation{MaxFiles: -1}},
		{Operational: Rotation{MaxAge: -1}},
		{Audit: Rotation{MaxBytes: -1}},
		{Audit: Rotation{MaxFiles: -1}},
		{Audit: Rotation{MaxAge: -1}},
		{LockWait: -time.Nanosecond},
	} {
		var buf bytes.Buffer
		cfg.Writer = &buf
		cfg.Component = ComponentCLI
		cfg.InvocationID = "neg"
		if _, err := New(cfg); err == nil {
			t.Fatalf("negative rotation/lock wait accepted: %+v", cfg)
		}
	}

	l = newWriterLogger(t, Config{LockWait: 10 * MaxLockWait})
	if l.op.lockWait != MaxLockWait {
		t.Fatalf("over-cap LockWait = %v", l.op.lockWait)
	}
	l = newWriterLogger(t, Config{LockWait: 25 * time.Millisecond})
	if l.op.lockWait != 25*time.Millisecond {
		t.Fatalf("below-cap LockWait = %v", l.op.lockWait)
	}
	l = newWriterLogger(t, Config{})
	if l.op.lockWait != MaxLockWait {
		t.Fatalf("default LockWait = %v", l.op.lockWait)
	}
	if l.op.euid == nil || l.op.euid() != os.Geteuid() {
		t.Fatalf("default euid seam not os.Geteuid")
	}
	l = newWriterLogger(t, Config{Euid: func() int { return 4242 }})
	if l.op.euid() != 4242 {
		t.Fatalf("injected euid seam not used")
	}
}

func masterTestFields() Fields {
	return Fields{
		Mode:             "online",
		Profile:          "default",
		Operation:        "install",
		Result:           "ok",
		ErrorCode:        "build.failed",
		DurationMS:       int64Ptr(12),
		ExitCode:         intPtr(0),
		TargetCount:      intPtr(2),
		Requested:        intPtr(1),
		Resolved:         intPtr(1),
		Skipped:          intPtr(0),
		SourceKind:       "aur",
		SourceClass:      "user",
		SourceID:         "official1",
		Sandbox:          "bwrap",
		Backend:          "pacman",
		ArtifactCount:    intPtr(1),
		LogRetained:      boolPtr(false),
		URLOrigin:        "https://mirror.example",
		Path:             "/etc/pacman.conf",
		Action:           "approve",
		ApprovalKind:     "aur_review",
		ApprovalID:       "abc_DEF-1.2",
		Purpose:          "diagnostics",
		PolicyVersion:    "1.2.3",
		Scope:            "local",
		DestinationClass: "file",
		ByteCount:        int64Ptr(12),
		Category:         "aur",
		RecordCount:      intPtr(1),
		Commit:           strings.Repeat("a", 40),
		PackageBase:      "pkg-base_1@x",
		ArtifactSHA256:   strings.Repeat("b", 64),
		OverrideKind:     "root_override",
		DroppedCount:     intPtr(0),
		TargetNames:      []string{"pkg-one", "pkg@two", "pkg_three"},
	}
}

func TestHardeningAllEventsEmitConformantRecords(t *testing.T) {
	if len(eventSpecs) != 21 {
		t.Fatalf("event catalog size = %d, want 21", len(eventSpecs))
	}
	for event, spec := range eventSpecs {
		event := event
		spec := spec
		t.Run(string(event), func(t *testing.T) {
			var buf bytes.Buffer
			l, err := New(Config{
				Writer:       &buf,
				Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
				AppVersion:   "1.2.3",
				Component:    ComponentCLI,
				InvocationID: "0123456789abcdef0123456789abcdef",
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := l.Log(LevelInfo, event, masterTestFields()); err != nil {
				t.Fatalf("Log(%s): %v", event, err)
			}
			raw := buf.String()
			if !strings.HasSuffix(raw, "\n") || strings.Count(raw, "\n") != 1 {
				t.Fatalf("writer output not one line: %q", raw)
			}
			if _, err := validateStrictRecord([]byte(raw)); err != nil {
				t.Fatalf("emitted record failed strict validation: %v: %s", err, raw)
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(strings.TrimSuffix(raw, "\n")), &obj); err != nil {
				t.Fatal(err)
			}
			if obj["event"] != string(event) || obj["schema_version"] != "1" || obj["redaction_version"] != "1" {
				t.Fatalf("envelope mismatch: %s", raw)
			}
			if _, ok := obj["path"]; ok {
				t.Fatalf("reserved path emitted: %s", raw)
			}
			_, hasErrorCode := obj["error_code"]
			if want := spec.has(fieldErrorCode); hasErrorCode != want {
				t.Fatalf("error_code presence = %v, want %v: %s", hasErrorCode, want, raw)
			}
			common := map[string]bool{
				"schema_version": true, "ts": true, "level": true, "event": true,
				"app_version": true, "component": true, "invocation_id": true,
				"seq": true, "redaction_version": true,
			}
			for key := range obj {
				if common[key] {
					continue
				}
				if !spec.has(key) {
					t.Fatalf("event %s emitted unallowlisted field %q: %s", event, key, raw)
				}
			}
			if !strings.HasPrefix(raw, `{"schema_version":"1","ts":"2023-11-14T22:13:20.000Z","level":"INFO","event":"`+string(event)+`"`) {
				t.Fatalf("field order/prefix unexpected: %s", raw)
			}
		})
	}
}

func TestHardeningErrorCodeOrderingAndAllowlist(t *testing.T) {
	var buf bytes.Buffer
	l, err := New(Config{
		Writer:       &buf,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		AppVersion:   "1.0.0",
		Component:    ComponentCLI,
		InvocationID: "error-code-order",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Warn(EventTransactionFinish, Fields{
		Operation: "install",
		Backend:   "pacman",
		Result:    "failure",
		ErrorCode: "transaction.failed",
	}); err != nil {
		t.Fatalf("transaction.finish error_code: %v", err)
	}
	line := buf.String()
	if !strings.Contains(line, `"operation":"install","result":"failure","error_code":"transaction.failed"`) ||
		!strings.Contains(line, `"error_code":"transaction.failed","backend":"pacman"`) {
		t.Fatalf("error_code not in canonical slot after result: %s", line)
	}
	if _, err := validateStrictRecord([]byte(line)); err != nil {
		t.Fatalf("strict validation: %v", err)
	}

	for _, event := range []Event{EventTransactionStart, EventTransactionFinish, EventBuildStart, EventBuildFinish} {
		buf.Reset()
		fields := masterTestFields()
		fields.Result = "failure"
		fields.ErrorCode = "runtime.error"
		if err := l.Info(event, fields); err != nil {
			t.Fatalf("%s with error_code: %v", event, err)
		}
		if !strings.Contains(buf.String(), `"error_code":"runtime.error"`) {
			t.Fatalf("%s error_code missing: %s", event, buf.String())
		}
	}
	// An event that does not allow error_code drops it.
	buf.Reset()
	if err := l.Info(EventAppStart, Fields{Mode: "online", ErrorCode: "runtime.error"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `"error_code"`) {
		t.Fatalf("disallowed error_code emitted: %s", buf.String())
	}
	if !eventSpecs[EventCommandStart].has(fieldErrorCode) || !eventSpecs[EventCommandFinish].has(fieldErrorCode) {
		t.Fatal("command.* error_code allowlist changed")
	}
}

func TestHardeningTargetNamesMax16(t *testing.T) {
	logNames := func(t *testing.T, names []string) string {
		t.Helper()
		var buf bytes.Buffer
		l, err := New(Config{
			Writer:       &buf,
			Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
			Component:    ComponentCLI,
			InvocationID: "target-names",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventTransactionStart, Fields{
			Operation:   "install",
			Backend:     "pacman",
			TargetNames: names,
		}); err != nil {
			t.Fatalf("Log: %v", err)
		}
		line := strings.TrimSuffix(buf.String(), "\n")
		if _, err := validateStrictRecord([]byte(line + "\n")); err != nil {
			t.Fatalf("invalid emitted record: %v: %s", err, line)
		}
		return line
	}
	var names16 []string
	for i := 0; i < 16; i++ {
		names16 = append(names16, "pkg-"+strings.Repeat("a", 1)+string(rune('a'+i)))
	}
	line := logNames(t, names16)
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		t.Fatal(err)
	}
	arr, ok := obj["target_names"].([]any)
	if !ok || len(arr) != 16 {
		t.Fatalf("16 target_names not emitted: %#v", obj["target_names"])
	}
	// 17 raw items reject the whole array without scanning past the first 16.
	tooMany := append(append([]string(nil), names16...), "seventeen")
	line = logNames(t, tooMany)
	obj = make(map[string]any)
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		t.Fatal(err)
	}
	if _, present := obj["target_names"]; present {
		t.Fatalf("17 target_names emitted: %s", line)
	}
	// Invalid items are dropped individually; valid ones remain.
	mixed := append([]string(nil), names16[:3]...)
	mixed[0] = "token=CANARY_VALUE"
	mixed[1] = strings.Repeat("a", MaxInputBytes+1)
	line = logNames(t, mixed)
	obj = make(map[string]any)
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		t.Fatal(err)
	}
	arr, ok = obj["target_names"].([]any)
	if !ok || len(arr) != 1 || arr[0] != names16[2] {
		t.Fatalf("mixed target_names = %#v", obj["target_names"])
	}
	// Empty list is omitted.
	line = logNames(t, nil)
	if strings.Contains(line, `"target_names"`) {
		t.Fatalf("empty target_names emitted: %s", line)
	}
}

func TestHardeningSanitizerInputBoundsAndControls(t *testing.T) {
	controls := []rune{
		'\r', '\n', '\t', 0x00, 0x01, 0x1f, 0x7f, 0x85,
		0x00ad, 0x061c, 0x200e, 0x200f, 0x2028, 0x2029,
		0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
		0x2066, 0x2067, 0x2068, 0x2069, 0xfeff,
	}
	for _, r := range controls {
		out := Sanitize("X" + string(r) + "Y")
		if !utf8.ValidString(out) {
			t.Fatalf("control U+%04X produced invalid UTF-8: %q", r, out)
		}
		if strings.ContainsRune(out, r) {
			t.Fatalf("control U+%04X survived sanitization: %q", r, out)
		}
		if r == '\r' || r == '\n' || r == '\t' {
			if out != "X Y" {
				t.Fatalf("U+%04X mapped to %q, want space", r, out)
			}
		} else if out != "XY" {
			t.Fatalf("U+%04X not stripped: %q", r, out)
		}
	}
	secret := "\u202epassword=CANARY_BIDI_1234\x00 \u202eBearer CANARY_TOKEN_9999"
	out := Sanitize(secret)
	if strings.Contains(out, "CANARY_BIDI_1234") || strings.Contains(out, "CANARY_TOKEN_9999") {
		t.Fatalf("canary leaked after control stripping: %q", out)
	}
	if got := Sanitize("pass\u200eword=OBFUSCATED_CANARY_7777\x00token=OBFUSCATED_CANARY_8888"); strings.Contains(got, "OBFUSCATED_CANARY") {
		t.Fatalf("inline-control obfuscated canary leaked: %q", got)
	}
	for _, r := range out {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) {
			t.Fatalf("control rune U+%04X in sanitized output: %q", r, out)
		}
	}

	huge := strings.Repeat("a", MaxInputBytes*2)
	out = Sanitize(huge)
	if len(out) > MaxFieldBytes || !strings.HasSuffix(out, MarkerTruncated) {
		t.Fatalf("huge Sanitize output len=%d suffix=%q", len(out), out[max(0, len(out)-20):])
	}

	var buf bytes.Buffer
	l, err := New(Config{
		Writer:       &buf,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		Component:    ComponentCLI,
		InvocationID: "bounds-sanitize",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Over-limit regex-constrained fields are omitted, not marked truncated.
	if err := l.Info(EventSourceVerify, Fields{
		SourceKind: "external",
		Result:     "failed",
		ErrorCode:  "e" + strings.Repeat("a", MaxInputBytes),
		SourceID:   strings.Repeat("s", MaxInputBytes+1),
		URLOrigin:  "https://mirror.example/" + strings.Repeat("p", MaxInputBytes),
	}); err != nil {
		t.Fatalf("Log oversized fields: %v", err)
	}
	line := strings.TrimSuffix(buf.String(), "\n")
	if _, err := validateStrictRecord([]byte(line + "\n")); err != nil {
		t.Fatalf("record with oversized fields invalid: %v: %s", err, line)
	}
	if strings.Contains(line, `"error_code"`) || strings.Contains(line, `"source_id"`) {
		t.Fatalf("oversized regex fields emitted: %s", line)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		t.Fatal(err)
	}
	if obj["url_origin"] != MarkerURL {
		t.Fatalf("oversized url_origin = %v, want %s", obj["url_origin"], MarkerURL)
	}
	if strings.Contains(line, MarkerTruncated) {
		t.Fatalf("regex-constrained field contains truncation marker: %s", line)
	}

	// Oversized diagnostics message is bounded and marked, valid JSON.
	longMsg := strings.Repeat("z", MaxInputBytes+100)
	rendered, err := RenderDiagnostic(Diagnostic{
		Severity: "error",
		Code:     "a.b",
		Stage:    "all",
		Message:  longMsg,
	})
	if err != nil {
		t.Fatalf("RenderDiagnostic huge: %v", err)
	}
	if len(rendered) > MaxRecordBytes {
		t.Fatalf("diagnostic rendered size %d > MaxRecordBytes", len(rendered))
	}
	var diag map[string]any
	if err := json.Unmarshal(rendered, &diag); err != nil {
		t.Fatal(err)
	}
	msg, _ := diag["message"].(string)
	if len(msg) > MaxFieldBytes || !strings.HasSuffix(msg, MarkerTruncated) {
		t.Fatalf("long diagnostic message len=%d suffix=%q", len(msg), msg[max(0, len(msg)-20):])
	}
}

func TestHardeningURIPathPreclipAndValidation(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain origin", "https://mirror.example", "https://mirror.example"},
		{"path query stripped", "https://mirror.example/repo?token=CANARY", "https://mirror.example"},
		{"userinfo stripped", "https://alice:CANARY@mirror.example/x", "https://mirror.example"},
		{"uppercase scheme", "HTTPS://Mirror.Example", "https://Mirror.Example"},
		{"marker", MarkerURL, MarkerURL},
		{"invalid", "not a url", MarkerURL},
		{"long path yields bounded origin", "https://mirror.example/" + strings.Repeat("p", MaxFieldBytes*2), "https://mirror.example"},
		{"origin over field limit", "https://" + strings.Repeat("p", MaxFieldBytes+1), MarkerURL},
		{"over input limit", "https://mirror.example/" + strings.Repeat("p", MaxInputBytes), MarkerURL},
		{"control", "https://mirror.example\x01", MarkerURL},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			l, err := New(Config{
				Writer:       &buf,
				Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
				Component:    ComponentCLI,
				InvocationID: "url-origin",
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := l.Info(EventSourceVerify, Fields{
				SourceKind: "external",
				Result:     "failed",
				URLOrigin:  tc.in,
				Path:       "/home/alice/secret",
			}); err != nil {
				t.Fatalf("Log: %v", err)
			}
			line := strings.TrimSuffix(buf.String(), "\n")
			if _, err := validateStrictRecord([]byte(line + "\n")); err != nil {
				t.Fatalf("record invalid: %v: %s", err, line)
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(line), &obj); err != nil {
				t.Fatal(err)
			}
			if obj["url_origin"] != tc.want {
				t.Fatalf("url_origin = %#v, want %q", obj["url_origin"], tc.want)
			}
			if _, ok := obj["path"]; ok {
				t.Fatalf("path field emitted: %s", line)
			}
		})
	}

	pathCases := []struct {
		in   string
		want string
	}{
		{"<STATE>/cache/file", "<STATE>/cache/file"},
		{"<STATE>", "<STATE>"},
		{"/etc/pacman.conf", "/etc/pacman.conf"},
		{"/etc/pacman.d/mirrorlist", "/etc/pacman.d/mirrorlist"},
		{"/home/alice/secret", MarkerPath},
		{"relative/path", MarkerPath},
		{"<STATE>/bad\x01", MarkerPath},
		{"<STATE>/" + strings.Repeat("a", MaxFieldBytes), MarkerPath},
		{strings.Repeat("a", MaxInputBytes+1), MarkerPath},
	}
	for _, tc := range pathCases {
		if got := sanitizePathField(tc.in); got != tc.want {
			t.Errorf("sanitizePathField(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
