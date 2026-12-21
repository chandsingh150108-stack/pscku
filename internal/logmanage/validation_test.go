package logmanage

import (
	"encoding/json"
	"strings"
	"testing"
)

func strPtr(s string) *string { return &s }

var commonOrder = []string{
	"schema_version", "ts", "level", "event", "app_version", "component",
	"invocation_id", "seq", "redaction_version",
}

func defaultCommon() map[string]string {
	return map[string]string{
		"schema_version":    `"1"`,
		"ts":                `"2026-12-20T15:04:05.123Z"`,
		"level":             `"INFO"`,
		"event":             `"app.start"`,
		"app_version":       `"0.4.0"`,
		"component":         `"cli"`,
		"invocation_id":     `"0123456789abcdef0123456789abcdef"`,
		"seq":               `1`,
		"redaction_version": `"1"`,
	}
}

func makeRecordRaw(event string, eventFields []string, overrides map[string]*string) string {
	vals := defaultCommon()
	vals["event"] = `"` + event + `"`
	for k, raw := range overrides {
		if raw == nil {
			delete(vals, k)
		} else {
			vals[k] = *raw
		}
	}
	parts := make([]string, 0, len(vals)+len(eventFields))
	for _, k := range commonOrder {
		if raw, ok := vals[k]; ok {
			parts = append(parts, `"`+k+`":`+raw)
		}
	}
	parts = append(parts, eventFields...)
	return "{" + strings.Join(parts, ",") + "}\n"
}

func makeRecord(event string, eventFields []string) []byte {
	return []byte(makeRecordRaw(event, eventFields, nil))
}

func eventFieldJSON(ev string) []string {
	switch ev {
	case "app.start", "app.exit":
		return []string{`"mode":"online"`, `"profile":"default"`, `"result":"success"`, `"exit_code":0`, `"duration_ms":12`}
	case "command.start", "command.finish":
		return []string{`"operation":"install"`, `"result":"success"`, `"error_code":"runtime.error"`, `"duration_ms":1`, `"target_count":2`}
	case "config.load":
		return []string{`"source_class":"user"`, `"result":"success"`, `"error_code":"config.syntax"`}
	case "repo.refresh", "source.verify":
		return []string{`"source_kind":"external"`, `"result":"success"`, `"error_code":"runtime.error"`, `"duration_ms":5`, `"url_origin":"https://mirror.example"`, `"source_id":"custom-1"`}
	case "package.resolve", "package.plan":
		return []string{`"requested":3`, `"resolved":2`, `"skipped":1`, `"source_kind":"aur"`, `"result":"success"`, `"error_code":"package.not_found"`}
	case "transaction.start", "transaction.finish":
		return []string{`"operation":"full-upgrade"`, `"backend":"pacman"`, `"result":"success"`, `"error_code":"transaction.failed"`, `"exit_code":1`, `"target_count":4`, `"duration_ms":9`, `"target_names":["pkg-a","@org/pkg_b+1"]`}
	case "build.start", "build.finish":
		return []string{`"sandbox":"bwrap"`, `"result":"success"`, `"error_code":"build.failed"`, `"exit_code":0`, `"duration_ms":10`, `"artifact_count":2`, `"log_retained":false`, `"package_base":"example"`, `"commit":"0123456789abcdef0123456789abcdef01234567"`}
	case "security.verification_failed":
		return []string{`"error_code":"verification.failed"`, `"source_kind":"aur"`, `"operation":"install"`, `"artifact_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"`, `"target_names":["pkg"]`}
	case "security.override_used":
		return []string{`"error_code":"policy.refused"`, `"source_kind":"aur"`, `"operation":"install"`, `"override_kind":"checksum"`, `"target_names":["pkg"]`}
	case "approval.changed":
		return []string{`"action":"approve"`, `"approval_kind":"aur_review"`, `"approval_id":"abc.DEF-123"`, `"package_base":"pkg"`, `"commit":"0123456789abcdef0123456789abcdef01234567"`}
	case "consent.changed":
		return []string{`"purpose":"diagnostics"`, `"action":"grant"`, `"policy_version":"v1.0"`}
	case "diagnostics.export":
		return []string{`"scope":"all"`, `"destination_class":"file"`, `"result":"success"`, `"byte_count":1024`}
	case "telemetry.queue", "telemetry.flush":
		return []string{`"category":"usage"`, `"record_count":5`, `"result":"success"`, `"error_code":"runtime.error"`}
	case "logging.error":
		return []string{`"error_code":"io.error"`, `"dropped_count":2`}
	}
	return nil
}

var allEvents = []string{
	"app.start", "app.exit", "command.start", "command.finish", "config.load",
	"repo.refresh", "source.verify", "package.resolve", "package.plan",
	"transaction.start", "transaction.finish", "build.start", "build.finish",
	"security.verification_failed", "security.override_used", "approval.changed",
	"consent.changed", "diagnostics.export", "telemetry.queue", "telemetry.flush",
	"logging.error",
}

func TestValidateAll21Events(t *testing.T) {
	if len(eventSpecs) != 21 || len(allEvents) != 21 {
		t.Fatalf("event count = %d/%d", len(eventSpecs), len(allEvents))
	}
	for _, ev := range allEvents {
		line := makeRecord(ev, eventFieldJSON(ev))
		payload, reason := validateRecordLine(line, MaxRecordBytes)
		if reason != "" {
			t.Fatalf("event %s rejected: %s line=%s", ev, reason, line)
		}
		if payload.Event != ev || payload.SchemaVersion != "1" || payload.RedactionVersion != "1" || payload.Seq != 1 {
			t.Fatalf("event %s payload = %+v", ev, payload)
		}
	}
}

func TestValidateEventAllowedFieldsExact(t *testing.T) {
	for _, ev := range allEvents {
		fields := eventFieldJSON(ev)
		// Add reserved legacy path: always unknown_field.
		line := makeRecord(ev, append(append([]string{}, fields...), `"path":"<REDACTED_PATH>"`))
		if _, reason := validateRecordLine(line, MaxRecordBytes); reason != reasonUnknownField {
			t.Fatalf("event %s with path reason=%q want unknown_field", ev, reason)
		}
		// Add a field not allowed for this event.
		disallowed := "mode"
		if eventSpecs[ev].has(disallowed) {
			disallowed = "approval_id"
		}
		line = makeRecord(ev, append(append([]string{}, fields...), `"`+disallowed+`":"approve"`))
		if _, reason := validateRecordLine(line, MaxRecordBytes); reason != reasonUnknownField {
			t.Fatalf("event %s with disallowed %s reason=%q want unknown_field", ev, disallowed, reason)
		}
	}
}

func TestValidateCommonFieldRules(t *testing.T) {
	cases := []struct {
		name string
		line []byte
		want string
	}{
		{"valid minimal", makeRecord("app.start", nil), ""},
		{"schema_version 2", []byte(makeRecordRaw("app.start", nil, map[string]*string{"schema_version": strPtr(`"2"`)})), reasonInvalidValue},
		{"schema_version number", []byte(makeRecordRaw("app.start", nil, map[string]*string{"schema_version": strPtr(`1`)})), reasonWrongType},
		{"ts bad calendar", []byte(makeRecordRaw("app.start", nil, map[string]*string{"ts": strPtr(`"2026-02-30T15:04:05.123Z"`)})), reasonInvalidValue},
		{"ts offset", []byte(makeRecordRaw("app.start", nil, map[string]*string{"ts": strPtr(`"2026-12-20T15:04:05.123+00:00"`)})), reasonInvalidValue},
		{"ts too many ms", []byte(makeRecordRaw("app.start", nil, map[string]*string{"ts": strPtr(`"2026-12-20T15:04:05.1234Z"`)})), reasonInvalidValue},
		{"level bad", []byte(makeRecordRaw("app.start", nil, map[string]*string{"level": strPtr(`"TRACE"`)})), reasonInvalidValue},
		{"level debug", []byte(makeRecordRaw("app.start", nil, map[string]*string{"level": strPtr(`"DEBUG"`)})), ""},
		{"event empty", []byte(makeRecordRaw("", nil, map[string]*string{"event": strPtr(`""`)})), reasonInvalidValue},
		{"event unknown", []byte(makeRecordRaw("bogus.event", nil, nil)), reasonInvalidValue},
		{"event wrong type", []byte(makeRecordRaw("app.start", nil, map[string]*string{"event": strPtr(`1`)})), reasonWrongType},
		{"app_version empty", []byte(makeRecordRaw("app.start", nil, map[string]*string{"app_version": strPtr(`""`)})), reasonInvalidValue},
		{"app_version 64 ok", []byte(makeRecordRaw("app.start", nil, map[string]*string{"app_version": strPtr(`"` + strings.Repeat("a", 64) + `"`)})), ""},
		{"app_version 65 invalid", []byte(makeRecordRaw("app.start", nil, map[string]*string{"app_version": strPtr(`"` + strings.Repeat("a", 65) + `"`)})), reasonInvalidValue},
		{"component bad", []byte(makeRecordRaw("app.start", nil, map[string]*string{"component": strPtr(`"bogus"`)})), reasonInvalidValue},
		{"component builder", []byte(makeRecordRaw("app.start", nil, map[string]*string{"component": strPtr(`"builder"`)})), ""},
		{"invocation absent ok", []byte(makeRecordRaw("app.start", nil, map[string]*string{"invocation_id": nil})), ""},
		{"invocation 64 ok", []byte(makeRecordRaw("app.start", nil, map[string]*string{"invocation_id": strPtr(`"` + strings.Repeat("A", 64) + `"`)})), ""},
		{"invocation 65 bad", []byte(makeRecordRaw("app.start", nil, map[string]*string{"invocation_id": strPtr(`"` + strings.Repeat("A", 65) + `"`)})), reasonInvalidValue},
		{"invocation space", []byte(makeRecordRaw("app.start", nil, map[string]*string{"invocation_id": strPtr(`"bad id"`)})), reasonInvalidValue},
		{"seq zero", []byte(makeRecordRaw("app.start", nil, map[string]*string{"seq": strPtr(`0`)})), reasonInvalidValue},
		{"seq negative", []byte(makeRecordRaw("app.start", nil, map[string]*string{"seq": strPtr(`-1`)})), reasonInvalidValue},
		{"seq fraction", []byte(makeRecordRaw("app.start", nil, map[string]*string{"seq": strPtr(`1.0`)})), reasonInvalidValue},
		{"seq exponent", []byte(makeRecordRaw("app.start", nil, map[string]*string{"seq": strPtr(`1e2`)})), reasonInvalidValue},
		{"seq max uint64", []byte(makeRecordRaw("app.start", nil, map[string]*string{"seq": strPtr(`18446744073709551615`)})), ""},
		{"seq overflow", []byte(makeRecordRaw("app.start", nil, map[string]*string{"seq": strPtr(`18446744073709551616`)})), reasonInvalidValue},
		{"seq string", []byte(makeRecordRaw("app.start", nil, map[string]*string{"seq": strPtr(`"1"`)})), reasonWrongType},
		{"seq null", []byte(makeRecordRaw("app.start", nil, map[string]*string{"seq": strPtr(`null`)})), reasonWrongType},
		{"redaction 2", []byte(makeRecordRaw("app.start", nil, map[string]*string{"redaction_version": strPtr(`"2"`)})), reasonInvalidValue},
		{"field too large", []byte(makeRecordRaw("app.start", nil, map[string]*string{"app_version": strPtr(`"` + strings.Repeat("a", 1025) + `"`)})), reasonFieldTooLarge},
		{"decoded control", []byte(makeRecordRaw("app.start", nil, map[string]*string{"component": strPtr(`"c\u000ali"`)})), reasonInvalidValue},
		{"unpaired surrogate", []byte(makeRecordRaw("app.start", nil, map[string]*string{"app_version": strPtr(`"a\ud800"`)})), reasonInvalidValue},
		{"bad escape", []byte(makeRecordRaw("app.start", nil, map[string]*string{"app_version": strPtr(`"a\q"`)})), reasonInvalidValue},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, reason := validateRecordLine(tc.line, MaxRecordBytes)
			if reason != tc.want {
				t.Fatalf("reason = %q, want %q (line=%q)", reason, tc.want, tc.line)
			}
		})
	}
	for _, key := range []string{"schema_version", "ts", "level", "event", "app_version", "component", "seq", "redaction_version"} {
		raw := makeRecordRaw("app.start", nil, map[string]*string{key: nil})
		if _, reason := validateRecordLine([]byte(raw), MaxRecordBytes); reason != reasonMissingField {
			t.Fatalf("missing %s reason=%q want missing_field", key, reason)
		}
	}
}

func TestValidateEventFieldRules(t *testing.T) {
	app := func(fields ...string) []byte { return makeRecord("app.start", fields) }
	cmd := func(fields ...string) []byte { return makeRecord("command.start", fields) }
	build := func(fields ...string) []byte { return makeRecord("build.finish", fields) }
	tx := func(fields ...string) []byte { return makeRecord("transaction.finish", fields) }
	approval := func(fields ...string) []byte { return makeRecord("approval.changed", fields) }
	diag := func(fields ...string) []byte { return makeRecord("diagnostics.export", fields) }
	consent := func(fields ...string) []byte { return makeRecord("consent.changed", fields) }
	secFail := func(fields ...string) []byte { return makeRecord("security.verification_failed", fields) }
	source := func(fields ...string) []byte { return makeRecord("source.verify", fields) }
	pkg := func(fields ...string) []byte { return makeRecord("package.resolve", fields) }

	cases := []struct {
		name string
		line []byte
		want string
	}{
		{"mode bad", app(`"mode":"maybe"`), reasonInvalidValue},
		{"mode ok offline", app(`"mode":"offline"`), ""},
		{"profile bad upper", app(`"profile":"Default"`), reasonInvalidValue},
		{"profile ok", app(`"profile":"a_b-1"`), ""},
		{"result bad", app(`"result":"Success"`), reasonInvalidValue},
		{"result ok", app(`"result":"cancelled"`), ""},
		{"error_code bad", cmd(`"error_code":".bad"`), reasonInvalidValue},
		{"error_code ok", cmd(`"error_code":"runtime.error"`), ""},
		{"operation bad", cmd(`"operation":"install-all"`), reasonInvalidValue},
		{"operation full-upgrade", cmd(`"operation":"full-upgrade"`), ""},
		{"numeric negative", cmd(`"target_count":-1`), reasonInvalidValue},
		{"numeric fraction", cmd(`"duration_ms":1.0`), reasonInvalidValue},
		{"numeric exponent", cmd(`"duration_ms":1e2`), reasonInvalidValue},
		{"numeric max", cmd(`"duration_ms":9007199254740992`), ""},
		{"numeric over max", cmd(`"duration_ms":9007199254740993`), reasonInvalidValue},
		{"numeric string", cmd(`"target_count":"2"`), reasonWrongType},
		{"exit code bool", app(`"exit_code":true`), reasonWrongType},
		{"source_kind bad", source(`"source_kind":"local"`), reasonInvalidValue},
		{"source_kind ok", source(`"source_kind":"official"`), ""},
		{"source_class bad", []byte(makeRecordRaw("config.load", []string{`"source_class":"bogus"`}, nil)), reasonInvalidValue},
		{"source_id bad", source(`"source_id":"Bad"`), reasonInvalidValue},
		{"sandbox bad", build(`"sandbox":"firejail"`), reasonInvalidValue},
		{"sandbox ok", build(`"sandbox":"podman"`), ""},
		{"backend bad", tx(`"backend":"Bad Backend"`), reasonInvalidValue},
		{"log_retained string", build(`"log_retained":"false"`), reasonWrongType},
		{"log_retained bool", build(`"log_retained":true`), ""},
		{"url_origin marker", source(`"url_origin":"<custom-source>"`), ""},
		{"url_origin origin", source(`"url_origin":"https://mirror.example:8443"`), ""},
		{"url_origin path", source(`"url_origin":"https://mirror.example/path"`), reasonInvalidValue},
		{"action bad", approval(`"action":"delete"`), reasonInvalidValue},
		{"action ok", consent(`"action":"revoke"`), ""},
		{"approval_id ok", approval(`"approval_id":"Abc_1-2.3"`), ""},
		{"approval_id bad", approval(`"approval_id":"bad/id"`), reasonInvalidValue},
		{"purpose bad", consent(`"purpose":"marketing"`), reasonInvalidValue},
		{"purpose ok", consent(`"purpose":"usage_telemetry"`), ""},
		{"policy_version bad", consent(`"policy_version":"V1"`), reasonInvalidValue},
		{"scope bad", diag(`"scope":"Bad Scope"`), reasonInvalidValue},
		{"destination bad", diag(`"destination_class":"network"`), reasonInvalidValue},
		{"destination ok", diag(`"destination_class":"preview"`), ""},
		{"byte_count fraction", diag(`"byte_count":1.5`), reasonInvalidValue},
		{"category bad", []byte(makeRecordRaw("telemetry.queue", []string{`"category":"Bad!"`}, nil)), reasonInvalidValue},
		{"record_count negative", []byte(makeRecordRaw("telemetry.flush", []string{`"record_count":-2`}, nil)), reasonInvalidValue},
		{"commit 40 ok", approval(`"commit":"0123456789abcdef0123456789abcdef01234567"`), ""},
		{"commit 64 ok", build(`"commit":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"`), ""},
		{"commit upper bad", approval(`"commit":"0123456789ABCDEF0123456789abcdef01234567"`), reasonInvalidValue},
		{"commit short", approval(`"commit":"0123"`), reasonInvalidValue},
		{"package_base bad", approval(`"package_base":"bad pkg"`), reasonInvalidValue},
		{"package_base ok", approval(`"package_base":"@scope/pkg_name+1"`), ""},
		{"artifact sha bad", secFail(`"artifact_sha256":"abc"`), reasonInvalidValue},
		{"artifact sha ok", secFail(`"artifact_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"`), ""},
		{"override_kind bad", []byte(makeRecordRaw("security.override_used", []string{`"override_kind":"Bad"`}, nil)), reasonInvalidValue},
		{"dropped_count ok", []byte(makeRecordRaw("logging.error", []string{`"dropped_count":0`}, nil)), ""},
		{"target_names empty", tx(`"target_names":[]`), reasonInvalidValue},
		{"target_names string", tx(`"target_names":"pkg"`), reasonWrongType},
		{"target_names bad item", tx(`"target_names":["pkg","bad name"]`), reasonInvalidValue},
		{"target_names number item", tx(`"target_names":[1]`), reasonWrongType},
		{"target_names 16 ok", tx(`"target_names":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p"]`), ""},
		{"target_names too large", tx(`"target_names":["` + strings.Repeat("a", 1025) + `"]`), reasonFieldTooLarge},
		{"requested fraction", pkg(`"requested":2.5`), reasonInvalidValue},
		{"resolved string", pkg(`"resolved":"2"`), reasonWrongType},
		{"skipped over max", pkg(`"skipped":9007199254740993`), reasonInvalidValue},
		{"profile too long", app(`"profile":"` + strings.Repeat("a", 33) + `"`), reasonInvalidValue},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, reason := validateRecordLine(tc.line, MaxRecordBytes)
			if reason != tc.want {
				t.Fatalf("reason = %q want %q line=%s", reason, tc.want, tc.line)
			}
		})
	}
	// target_names with 17 items.
	items := make([]string, 17)
	for i := range items {
		items[i] = `"p"`
	}
	if _, reason := validateRecordLine(tx(`"target_names":[`+strings.Join(items, ",")+`]`), MaxRecordBytes); reason != reasonInvalidValue {
		t.Fatalf("17 target_names reason=%q", reason)
	}
}

func TestValidateClosedRecordReasons(t *testing.T) {
	valid := makeRecord("app.start", []string{`"mode":"online"`})
	withoutNL := strings.TrimSuffix(string(valid), "\n")

	cases := []struct {
		name string
		raw  []byte
		want string
	}{
		{"record_too_large", make([]byte, MaxRecordBytes+1), reasonRecordTooLarge},
		{"unterminated_record", []byte(withoutNL), reasonUnterminated},
		{"blank_line", []byte("\n"), reasonBlankLine},
		{"invalid_utf8 byte", []byte("\xff\n"), reasonInvalidUTF8},
		{"invalid_utf8 bom", []byte("\xef\xbb\xbf{}\n"), reasonInvalidUTF8},
		{"control c0", []byte("{\x01}\n"), reasonControlCharacter},
		{"control del", []byte("{\x7f}\n"), reasonControlCharacter},
		{"control c1", []byte("{\"\u0085\"}\n"), reasonControlCharacter},
		{"control u2028", []byte("{\"\u2028\"}\n"), reasonControlCharacter},
		{"control bidi", []byte("{\"\u202e\"}\n"), reasonControlCharacter},
		{"invalid_json leading space", []byte(" " + withoutNL + "\n"), reasonInvalidJSON},
		{"invalid_json embedded space", []byte(`{"schema_version": "1"}` + "\n"), reasonInvalidJSON},
		{"invalid_json syntax", []byte(`{"a" 1}` + "\n"), reasonInvalidJSON},
		{"duplicate_key", []byte(`{"a":1,"a":2}` + "\n"), reasonDuplicateKey},
		{"duplicate_key nested", []byte(`{"a":{"x":1,"x":2}}` + "\n"), reasonDuplicateKey},
		{"not_object array", []byte("[]\n"), reasonNotObject},
		{"not_object string", []byte("\"x\"\n"), reasonNotObject},
		{"not_object number", []byte("1\n"), reasonNotObject},
		{"not_object bool", []byte("true\n"), reasonNotObject},
		{"not_object null", []byte("null\n"), reasonNotObject},
		{"trailing_data token", []byte(`{} {}` + "\n"), reasonTrailingData},
		{"trailing_data space", []byte(`{} ` + "\n"), reasonTrailingData},
		{"missing_field", []byte(makeRecordRaw("app.start", nil, map[string]*string{"seq": nil})), reasonMissingField},
		{"unknown_field path", []byte(makeRecordRaw("app.start", []string{`"path":"x"`}, nil)), reasonUnknownField},
		{"wrong_type null", []byte(makeRecord("app.start", []string{`"mode":null`})), reasonWrongType},
		{"invalid_value bad enum", []byte(makeRecordRaw("app.start", []string{`"mode":"bad"`}, nil)), reasonInvalidValue},
		{"field_too_large", []byte(makeRecordRaw("app.start", nil, map[string]*string{"app_version": strPtr(`"` + strings.Repeat("a", 1025) + `"`)})), reasonFieldTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, reason := validateRecordLine(tc.raw, MaxRecordBytes)
			if reason != tc.want {
				t.Fatalf("reason = %q want %q", reason, tc.want)
			}
		})
	}

	// too_many_attributes: >16 event-specific keys.
	many := []string{`"mode":"online"`}
	for i := 0; i < 16; i++ {
		many = append(many, `"k`+itoa4(i)+`":"x"`)
	}
	if _, reason := validateRecordLine(makeRecord("app.start", many), MaxRecordBytes); reason != reasonTooManyAttributes {
		t.Fatalf(">16 attrs reason = %q, want too_many_attributes", reason)
	}
}

func TestValidationPayloadFieldMapping(t *testing.T) {
	line := makeRecord("build.finish", []string{
		`"sandbox":"bwrap"`, `"result":"failure"`, `"error_code":"build.failed"`,
		`"exit_code":4`, `"duration_ms":1234`, `"artifact_count":3`,
		`"log_retained":false`, `"package_base":"example"`,
		`"commit":"0123456789abcdef0123456789abcdef01234567"`,
	})
	payload, reason := validateRecordLine(line, MaxRecordBytes)
	if reason != "" {
		t.Fatalf("reason=%s", reason)
	}
	if payload.Sandbox != "bwrap" || payload.Result != "failure" || payload.ErrorCode != "build.failed" ||
		payload.ExitCode == nil || *payload.ExitCode != 4 || payload.DurationMS == nil || *payload.DurationMS != 1234 ||
		payload.ArtifactCount == nil || *payload.ArtifactCount != 3 || payload.LogRetained == nil || *payload.LogRetained ||
		payload.PackageBase != "example" || len(payload.Commit) != 40 {
		t.Fatalf("payload mapping = %+v", payload)
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		t.Fatal(err)
	}
	if _, has := obj["path"]; has {
		t.Fatalf("payload unexpectedly includes path")
	}
	if obj["log_retained"] != false {
		t.Fatalf("log_retained = %v", obj["log_retained"])
	}
}
