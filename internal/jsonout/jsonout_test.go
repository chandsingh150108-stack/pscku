package jsonout

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

func decodeOneEnvelope(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	if len(raw) == 0 {
		t.Fatal("stdout is empty; expected one JSON envelope")
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatalf("stdout must end with a trailing newline: %q", raw)
	}
	if bytes.Count(raw, []byte("\n")) != 1 {
		t.Fatalf("envelope must be a single line document with one trailing newline; got %d newlines", bytes.Count(raw, []byte("\n")))
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode envelope: %v; raw=%q", err, raw)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		t.Fatalf("stdout contains more than one JSON document (err=%v extra=%v)", err, extra)
	}
	if doc["schema"] != Schema {
		t.Fatalf("schema = %#v, want %q", doc["schema"], Schema)
	}
	return doc
}

func mustContain(t *testing.T, haystack, needle, label string) {
	t.Helper()
	if !strings.Contains(haystack, needle) {
		t.Fatalf("%s does not contain %q:\n%s", label, needle, haystack)
	}
}

func mustNotContain(t *testing.T, haystack, needle, label string) {
	t.Helper()
	if strings.Contains(haystack, needle) {
		t.Fatalf("%s unexpectedly contains %q:\n%s", label, needle, haystack)
	}
}

func TestSuccessEnvelopeJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{JSON: true})

	desc := "café 日本語 🚀\x1b[31mred\x1b[0m\nline\t\r\x00\u202eend\xff"
	large := "large-" + strings.Repeat("x", 100000)
	data := map[string]any{
		"items": []any{
			map[string]any{
				"name":        "firefox",
				"description": desc,
				"large":       large,
				"count":       json.Number("3"),
			},
		},
	}

	if err := w.Warn(Warning{Code: "planner.hold.target", Message: "held\x1b[31m\nwarning password=warnsecret"}); err != nil {
		t.Fatalf("Warn: %v", err)
	}
	if err := w.EmitSuccess("search", data, Warning{Code: "extra", Message: "secondary token=toksecret"}); err != nil {
		t.Fatalf("EmitSuccess: %v", err)
	}

	doc := decodeOneEnvelope(t, stdout.Bytes())
	if doc["ok"] != true {
		t.Fatalf("ok = %#v, want true", doc["ok"])
	}
	if doc["command"] != "search" {
		t.Fatalf("command = %#v, want search", doc["command"])
	}
	if doc["error"] != nil {
		t.Fatalf("error = %#v, want null", doc["error"])
	}
	warnings, ok := doc["warnings"].([]any)
	if !ok || len(warnings) != 2 {
		t.Fatalf("warnings = %#v, want two entries", doc["warnings"])
	}
	firstWarning := warnings[0].(map[string]any)
	if firstWarning["code"] != "planner.hold.target" || firstWarning["message"] != `held\x1b[31m\nwarning password=[REDACTED]` {
		t.Fatalf("first warning = %#v", firstWarning)
	}

	items := doc["data"].(map[string]any)["items"].([]any)
	item := items[0].(map[string]any)
	if item["name"] != "firefox" {
		t.Fatalf("name = %#v", item["name"])
	}
	gotDesc, _ := item["description"].(string)
	wantDesc := "café 日本語 🚀\\x1b[31mred\\x1b[0m\nline\t\\r\\x00\\u202eend\ufffd"
	if gotDesc != wantDesc {
		t.Fatalf("description = %q, want %q", gotDesc, wantDesc)
	}
	if item["large"] != large {
		t.Fatalf("large field was not preserved: len=%d want %d", len(item["large"].(string)), len(large))
	}
	if item["count"] != json.Number("3") {
		t.Fatalf("count = %#v", item["count"])
	}

	if bytes.Contains(stdout.Bytes(), []byte{0x1b}) {
		t.Fatal("stdout contains a raw ESC byte")
	}
	for _, rawControl := range []byte{0x00, '\r'} {
		if bytes.Contains(stdout.Bytes(), []byte{rawControl}) {
			t.Fatalf("stdout contains raw control byte %#x", rawControl)
		}
	}
	mustContain(t, stdout.String(), "日本語", "json stdout")
	mustContain(t, stderr.String(), "pscku: warning: held", "stderr")
	mustContain(t, stderr.String(), "pscku: warning: secondary", "stderr")
	mustNotContain(t, stderr.String(), "warnsecret", "stderr")
	mustNotContain(t, stderr.String(), "toksecret", "stderr")
	if bytes.Contains(stderr.Bytes(), []byte{0x1b}) {
		t.Fatal("stderr contains a raw ESC byte")
	}
}

func TestErrorEnvelopeJSONAndStderrDiagnostic(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{JSON: true, Verbose: true, Color: ColorAlways, StderrIsTTY: true})

	if err := w.Warn(Warning{Code: "warn.code", Message: "stored warning"}); err != nil {
		t.Fatalf("Warn: %v", err)
	}
	failure := Error{
		Code:    "policy.unattended_unsupported",
		Message: "non-interactive \x1b[31mpassword=supersecret\x1b[0m refused",
		Details: map[string]any{
			"operation": "install",
			"nested": map[string]any{
				"url":  "https://alice:pw@example.com/path?token=abc&x=1#frag",
				"note": "Bearer abcdefghijklmnop",
				"huge": strings.Repeat("z", 5000),
			},
			"diagnostics": []any{
				map[string]any{"severity": "error", "code": "planner.dependency.missing", "stage": "resolve", "message": "missing\x1b[0m"},
			},
		},
		Hint: "retry with password=hintsecret",
	}
	if err := w.EmitError("install", failure, Warning{Code: "extra.code", Message: "extra token=tok123"}); err != nil {
		t.Fatalf("EmitError: %v", err)
	}

	doc := decodeOneEnvelope(t, stdout.Bytes())
	if doc["ok"] != false {
		t.Fatalf("ok = %#v, want false", doc["ok"])
	}
	if doc["command"] != "install" {
		t.Fatalf("command = %#v, want install", doc["command"])
	}
	if doc["data"] != nil {
		t.Fatalf("data = %#v, want null", doc["data"])
	}
	errObj, ok := doc["error"].(map[string]any)
	if !ok {
		t.Fatalf("error = %#v, want object", doc["error"])
	}
	if len(errObj) != 3 {
		t.Fatalf("error keys = %#v, want exactly code/message/details", errObj)
	}
	if _, has := errObj["hint"]; has {
		t.Fatal("error JSON must not contain human-only hint field")
	}
	if errObj["code"] != "policy.unattended_unsupported" {
		t.Fatalf("code = %#v", errObj["code"])
	}
	msg := errObj["message"].(string)
	mustContain(t, msg, `\x1b[31m`, "error message")
	mustContain(t, msg, "password=[REDACTED]", "error message")
	mustNotContain(t, msg, "supersecret", "error message")

	details := errObj["details"].(map[string]any)
	if details["operation"] != "install" {
		t.Fatalf("operation = %#v", details["operation"])
	}
	nested := details["nested"].(map[string]any)
	if nested["url"] != "https://[REDACTED]@example.com/path?[REDACTED]" {
		t.Fatalf("redacted url = %#v", nested["url"])
	}
	if nested["note"] != "Bearer [REDACTED]" {
		t.Fatalf("redacted note = %#v", nested["note"])
	}
	huge := nested["huge"].(string)
	if utf8.RuneCountInString(huge) > MaxDiagnosticRunes || !strings.HasSuffix(huge, "...") {
		t.Fatalf("huge diagnostic detail was not bounded/truncated: runes=%d suffix=%q", utf8.RuneCountInString(huge), huge[len(huge)-3:])
	}
	diag := details["diagnostics"].([]any)[0].(map[string]any)
	if diag["message"] != `missing\x1b[0m` {
		t.Fatalf("diag message = %#v", diag["message"])
	}

	warnings := doc["warnings"].([]any)
	if len(warnings) != 2 {
		t.Fatalf("warnings = %#v, want 2", warnings)
	}
	if warnings[0].(map[string]any)["code"] != "warn.code" || warnings[1].(map[string]any)["code"] != "extra.code" {
		t.Fatalf("warnings order/content = %#v", warnings)
	}

	rawOut := stdout.String()
	for _, secret := range []string{"supersecret", "alice:pw", "hintsecret", "tok123", "abcdefghijklmnop", "frag", "&x=1"} {
		mustNotContain(t, rawOut, secret, "json stdout")
	}
	if bytes.Contains(stdout.Bytes(), []byte{0x1b}) {
		t.Fatal("JSON stdout contains raw ESC/ANSI")
	}

	errText := stderr.String()
	mustContain(t, errText, "pscku: error: non-interactive", "stderr")
	mustContain(t, errText, "[policy.unattended_unsupported]", "stderr")
	mustContain(t, errText, "hint: retry with password=[REDACTED]", "stderr")
	mustContain(t, errText, "details: ", "stderr verbose")
	mustContain(t, errText, "pscku: warning: stored warning", "stderr")
	mustContain(t, errText, "pscku: warning: extra token=[REDACTED]", "stderr")
	for _, secret := range []string{"supersecret", "hintsecret", "tok123", "alice:pw", "abcdefghijklmnop"} {
		mustNotContain(t, errText, secret, "stderr")
	}
	if bytes.Contains(stderr.Bytes(), []byte{0x1b}) {
		t.Fatal("JSON-mode stderr contains raw ESC/ANSI")
	}
	mustNotContain(t, errText, `"schema"`, "stderr")
	if err := w.EmitSuccess("install", map[string]any{}); !errors.Is(err, ErrAlreadyEmitted) {
		t.Fatalf("second emit err = %v, want ErrAlreadyEmitted", err)
	}
	if doc2 := decodeOneEnvelope(t, stdout.Bytes()); doc2["ok"] != false {
		t.Fatalf("envelope changed after second emit: %#v", doc2)
	}
}

func TestErrorNullCommandAndEmptyDetails(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{JSON: true})
	if err := w.EmitError("", Error{Code: "usage.no_command", Message: "no command supplied"}); err != nil {
		t.Fatalf("EmitError: %v", err)
	}
	doc := decodeOneEnvelope(t, stdout.Bytes())
	if doc["command"] != nil {
		t.Fatalf("command = %#v, want null", doc["command"])
	}
	if doc["ok"] != false || doc["data"] != nil {
		t.Fatalf("unexpected envelope: %#v", doc)
	}
	raw := stdout.String()
	mustContain(t, raw, `"details":{}`, "json stdout")
	mustContain(t, raw, `"warnings":[]`, "json stdout")
	if !strings.HasPrefix(stderr.String(), "pscku: error: no command supplied [usage.no_command]\n") {
		t.Fatalf("human error = %q", stderr.String())
	}
}

func TestSuccessNilDataBecomesEmptyObject(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{JSON: true})
	if err := w.EmitSuccess("source.add", nil); err != nil {
		t.Fatalf("EmitSuccess: %v", err)
	}
	doc := decodeOneEnvelope(t, stdout.Bytes())
	data, ok := doc["data"].(map[string]any)
	if !ok || len(data) != 0 {
		t.Fatalf("data = %#v, want empty object", doc["data"])
	}
	mustContain(t, stdout.String(), `"data":{}`, "json stdout")
	mustContain(t, stdout.String(), `"warnings":[]`, "json stdout")
}

func TestInvalidInputsAndRetryBeforeEmission(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{JSON: true})

	if err := w.EmitSuccess("Bad", map[string]any{}); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("invalid command err = %v", err)
	}
	if err := w.EmitSuccess("search..x", map[string]any{}); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("invalid dotted command err = %v", err)
	}
	if err := w.EmitError("Bad", Error{Code: "x.y", Message: "m"}); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("invalid error command err = %v", err)
	}
	if err := w.EmitSuccess("search", map[string]any{"bad": make(chan int)}); err == nil {
		t.Fatal("expected marshal error for channel data")
	}
	if err := w.EmitError("install", Error{Code: "", Message: "missing code"}); !errors.Is(err, ErrInvalidError) {
		t.Fatalf("missing code err = %v, want ErrInvalidError", err)
	}
	if err := w.EmitError("install", Error{Code: "io.error", Message: "m", Details: map[string]any{"bad": make(chan int)}}); err == nil {
		t.Fatal("expected error-details encode error")
	}
	if stdout.Len() != 0 {
		t.Fatalf("failed emissions wrote to stdout: %q", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("failed emissions wrote to stderr: %q", stderr.String())
	}

	if err := w.EmitSuccess("search", map[string]any{"ok": true}); err != nil {
		t.Fatalf("retry EmitSuccess: %v", err)
	}
	doc := decodeOneEnvelope(t, stdout.Bytes())
	if doc["ok"] != true {
		t.Fatalf("ok = %#v", doc["ok"])
	}
	if err := w.EmitError("search", Error{Code: "usage.conflict", Message: "conflict"}); !errors.Is(err, ErrAlreadyEmitted) {
		t.Fatalf("second EmitError err = %v, want ErrAlreadyEmitted", err)
	}
	if err := w.Warn(Warning{Code: "late", Message: "too late"}); !errors.Is(err, ErrAlreadyEmitted) {
		t.Fatalf("late Warn err = %v, want ErrAlreadyEmitted", err)
	}
	_ = decodeOneEnvelope(t, stdout.Bytes())
}

func TestHumanOutputSeparationSanitizationTable(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{StderrIsTTY: true, Verbose: true})

	if err := w.WriteData("header café 日本語\nsecond \x1b[31mred\x1b[0m password=topsecret\tend\r\n"); err != nil {
		t.Fatalf("WriteData: %v", err)
	}
	if err := w.DataLine("row\x1b[0m\nembedded line https://alice:pw@example.com/p?q=secret#f url"); err != nil {
		t.Fatalf("DataLine: %v", err)
	}
	rows := [][]string{
		{"pkg\x1b[31m", "desc\nline password=secret"},
		{"日本語", "ok"},
		{"huge", strings.Repeat("a", 200)},
	}
	if err := w.Table([]string{"Name", "Note"}, rows); err != nil {
		t.Fatalf("Table: %v", err)
	}
	if err := w.Note("chatter phase"); err != nil {
		t.Fatalf("Note: %v", err)
	}
	if err := w.Progress("working"); err != nil {
		t.Fatalf("Progress: %v", err)
	}
	if err := w.Verbose("detail\x1b[0m"); err != nil {
		t.Fatalf("Verbose: %v", err)
	}
	if err := w.Warn(Warning{Code: "warn.code", Message: "warn password=pw"}); err != nil {
		t.Fatalf("Warn: %v", err)
	}
	if err := w.EmitSuccess("search", map[string]any{"JSONDATA_SHOULD_NOT_APPEAR": true}, Warning{Code: "extra", Message: "final warning"}); err != nil {
		t.Fatalf("EmitSuccess: %v", err)
	}
	if err := w.EmitSuccess("search", map[string]any{}); !errors.Is(err, ErrAlreadyEmitted) {
		t.Fatalf("second EmitSuccess err = %v", err)
	}
	if err := w.EmitError("search", Error{Code: "x.y", Message: "m"}); !errors.Is(err, ErrAlreadyEmitted) {
		t.Fatalf("EmitError after success err = %v", err)
	}

	out := stdout.String()
	errOut := stderr.String()
	mustContain(t, out, "header café 日本語", "stdout")
	mustContain(t, out, `second \x1b[31mred\x1b[0m password=[REDACTED]\tend\r`, "stdout")
	mustContain(t, out, "row\\x1b[0m\\nembedded line https://[REDACTED]@example.com/p?[REDACTED] url\n", "stdout")
	mustContain(t, out, "Name", "stdout")
	mustContain(t, out, "---------", "stdout")
	mustContain(t, out, `pkg\x1b[31m`, "stdout")
	mustContain(t, out, `desc\nline password=[REDACTED]`, "stdout")
	mustContain(t, out, "日本語", "stdout")
	mustNotContain(t, out, "topsecret", "stdout")
	mustNotContain(t, out, "alice:pw", "stdout")
	mustNotContain(t, out, "secret", "stdout")
	mustNotContain(t, out, "JSONDATA_SHOULD_NOT_APPEAR", "stdout")
	mustNotContain(t, out, "pscku: warning", "stdout")
	mustNotContain(t, out, "chatter phase", "stdout")
	if bytes.Contains(stdout.Bytes(), []byte{0x1b}) {
		t.Fatal("human stdout contains raw ESC/ANSI")
	}
	// The oversized table cell must be ellipsized to the bounded cell width.
	hugePrefix := "huge"
	if !strings.Contains(out, hugePrefix) {
		t.Fatal("table missing huge row")
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, strings.Repeat("a", 180)) {
			t.Fatalf("table cell was not bounded: %q", line)
		}
	}

	mustContain(t, errOut, "pscku: chatter phase\n", "stderr")
	mustContain(t, errOut, "pscku: working\n", "stderr")
	mustContain(t, errOut, `pscku: verbose: detail\x1b[0m`+"\n", "stderr")
	mustContain(t, errOut, "pscku: warning: warn password=[REDACTED] [warn.code]\n", "stderr")
	mustContain(t, errOut, "pscku: warning: final warning [extra]\n", "stderr")
	mustNotContain(t, errOut, "header café", "stderr")
	mustNotContain(t, errOut, "Name", "stderr")
	mustNotContain(t, errOut, "pw", "stderr")
	if bytes.Contains(stderr.Bytes(), []byte{0x1b}) {
		t.Fatal("human stderr contains raw ESC/ANSI")
	}

	// Table rendering is terminal-width independent: changing TTY/color/TERM
	// options must not alter stdout bytes.
	var stdout2, stderr2 bytes.Buffer
	w2 := New(&stdout2, &stderr2, Options{StderrIsTTY: false, StdoutIsTTY: true, TermDumb: true, NoColor: true, Quiet: true, MaxCellRunes: 10})
	if err := w2.Table([]string{"Name", "Note"}, rows); err != nil {
		t.Fatalf("Table w2: %v", err)
	}
	var stdout3, stderr3 bytes.Buffer
	w3 := New(&stdout3, &stderr3, Options{MaxCellRunes: 10})
	if err := w3.Table([]string{"Name", "Note"}, rows); err != nil {
		t.Fatalf("Table w3: %v", err)
	}
	if stdout2.String() != stdout3.String() {
		t.Fatalf("table output depends on presentation options:\n%q\n%q", stdout2.String(), stdout3.String())
	}
	if stderr2.Len() != 0 || stderr3.Len() != 0 {
		t.Fatal("Table wrote to stderr")
	}
}

func TestHumanErrorOnlyOnStderr(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{Verbose: true, Color: ColorAlways, NoColor: true})
	if err := w.EmitError("install", Error{
		Code:    "policy.refused",
		Message: "denied \x1b[31m password=secret",
		Details: map[string]any{"k": "v"},
		Hint:    "try password=hintsecret",
	}, Warning{Code: "warn.code", Message: "warn password=warnsecret"}); err != nil {
		t.Fatalf("EmitError: %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("human error wrote to stdout: %q", stdout.String())
	}
	errOut := stderr.String()
	mustContain(t, errOut, "pscku: warning: warn password=[REDACTED] [warn.code]\n", "stderr")
	mustContain(t, errOut, "pscku: error: denied", "stderr")
	mustContain(t, errOut, `\x1b[31m password=[REDACTED] [policy.refused]`, "stderr")
	mustContain(t, errOut, "hint: try password=[REDACTED]\n", "stderr")
	mustContain(t, errOut, `details: {"k":"v"}`+"\n", "stderr")
	mustNotContain(t, errOut, "secret", "stderr")
	if strings.Contains(errOut, "\x1b[") || bytes.Contains(stderr.Bytes(), []byte{0x1b}) {
		t.Fatal("NoColor human error contains ANSI")
	}
}

func TestJSONModeHumanMethodsNoOp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{JSON: true, Verbose: true, StderrIsTTY: true})
	if err := w.WriteData("HUMANLEAK body\n"); err != nil {
		t.Fatal(err)
	}
	if err := w.DataLine("HUMANLEAK line"); err != nil {
		t.Fatal(err)
	}
	if err := w.Table([]string{"HUMANLEAK"}, [][]string{{"HUMANLEAK"}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Progress("progress"); err != nil {
		t.Fatal(err)
	}
	if err := w.Note("note"); err != nil {
		t.Fatal(err)
	}
	if err := w.Verbose("verbose detail"); err != nil {
		t.Fatal(err)
	}
	if err := w.Warn(Warning{Code: "warn.code", Message: "warning"}); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteChildOutput("child line"); err != nil {
		t.Fatal(err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("JSON mode human/child methods wrote stdout before envelope: %q", stdout.String())
	}
	if err := w.EmitSuccess("search", map[string]any{"value": "ok"}); err != nil {
		t.Fatalf("EmitSuccess: %v", err)
	}
	doc := decodeOneEnvelope(t, stdout.Bytes())
	mustNotContain(t, stdout.String(), "HUMANLEAK", "json stdout")
	if doc["data"].(map[string]any)["value"] != "ok" {
		t.Fatalf("data = %#v", doc["data"])
	}
	errOut := stderr.String()
	mustContain(t, errOut, "pscku: verbose: verbose detail", "stderr")
	mustContain(t, errOut, "pscku: warning: warning [warn.code]", "stderr")
	mustContain(t, errOut, "child line", "stderr")
	mustNotContain(t, errOut, "progress", "stderr")
	mustNotContain(t, errOut, "note", "stderr")
	mustNotContain(t, errOut, "HUMANLEAK", "stderr")
}

func TestQuietVerboseNoColorOptions(t *testing.T) {
	t.Run("quiet suppresses chatter but not data warnings errors", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		w := New(&stdout, &stderr, Options{Quiet: true, Verbose: true, StderrIsTTY: true})
		_ = w.Note("note-hidden")
		_ = w.Progress("progress-hidden")
		_ = w.Verbose("verbose-hidden")
		_ = w.WriteData("requested data")
		_ = w.Warn(Warning{Code: "w", Message: "warning-visible"})
		if err := w.EmitSuccess("list", map[string]any{}); err != nil {
			t.Fatalf("EmitSuccess: %v", err)
		}
		if stdout.String() != "requested data\n" {
			t.Fatalf("quiet stdout = %q", stdout.String())
		}
		if stderr.String() != "pscku: warning: warning-visible [w]\n" {
			t.Fatalf("quiet stderr = %q", stderr.String())
		}

		var stdoutE, stderrE bytes.Buffer
		wE := New(&stdoutE, &stderrE, Options{Quiet: true, Verbose: true, StderrIsTTY: true})
		_ = wE.Note("hidden")
		_ = wE.Verbose("hidden")
		if err := wE.EmitError("install", Error{Code: "policy.refused", Message: "visible", Hint: "hint"}); err != nil {
			t.Fatalf("EmitError: %v", err)
		}
		if stdoutE.Len() != 0 {
			t.Fatalf("quiet error stdout = %q", stdoutE.String())
		}
		if stderrE.String() != "pscku: error: visible [policy.refused]\nhint: hint\n" {
			t.Fatalf("quiet error stderr = %q", stderrE.String())
		}
	})

	t.Run("verbose is opt-in and quiet wins", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		w := New(&stdout, &stderr, Options{})
		_ = w.Verbose("not-shown")
		if stderr.Len() != 0 {
			t.Fatalf("verbose output without flag: %q", stderr.String())
		}
		w2 := New(&stdout, &stderr, Options{Verbose: true})
		_ = w2.Verbose("shown")
		if stderr.String() != "pscku: verbose: shown\n" {
			t.Fatalf("verbose stderr = %q", stderr.String())
		}
	})

	t.Run("color precedence and no-color", func(t *testing.T) {
		colorCases := []struct {
			name string
			opts Options
			want bool
		}{
			{"auto-tty", Options{Color: ColorAuto, StderrIsTTY: true}, true},
			{"auto-nontty", Options{Color: ColorAuto}, false},
			{"auto-no-color-env", Options{Color: ColorAuto, StderrIsTTY: true, NoColorEnv: true}, false},
			{"auto-term-dumb", Options{Color: ColorAuto, StderrIsTTY: true, TermDumb: true}, false},
			{"always", Options{Color: ColorAlways}, true},
			{"always-no-color", Options{Color: ColorAlways, NoColor: true, StderrIsTTY: true}, false},
			{"never", Options{Color: ColorNever, StderrIsTTY: true}, false},
			{"json-always", Options{JSON: true, Color: ColorAlways, StderrIsTTY: true}, false},
		}
		for _, tc := range colorCases {
			t.Run(tc.name, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				w := New(&stdout, &stderr, tc.opts)
				if err := w.Warn(Warning{Code: "w", Message: "warning"}); err != nil {
					t.Fatalf("Warn: %v", err)
				}
				if tc.opts.JSON {
					if err := w.EmitSuccess("list", map[string]any{}); err != nil {
						t.Fatalf("EmitSuccess: %v", err)
					}
					mustNotContain(t, stdout.String(), "\x1b[", "json stdout")
				}
				hasColor := strings.Contains(stderr.String(), "\x1b[")
				if hasColor != tc.want {
					t.Fatalf("hasColor = %v, want %v; stderr=%q", hasColor, tc.want, stderr.String())
				}
				if !tc.want && bytes.Contains(stderr.Bytes(), []byte{0x1b}) {
					t.Fatal("non-color output contains raw ESC")
				}
			})
		}
	})
}

func TestRedactionCoverage(t *testing.T) {
	cases := []struct {
		in       string
		secrets  []string
		contains []string
	}{
		{
			in:       "password=supersecret next=ok",
			secrets:  []string{"supersecret"},
			contains: []string{"password=[REDACTED]", "next=ok"},
		},
		{
			in:       `password = "two words"`,
			secrets:  []string{"two words"},
			contains: []string{"password = [REDACTED]"},
		},
		{
			in:       "token: abc123; next=ok",
			secrets:  []string{"abc123"},
			contains: []string{"token: [REDACTED];", "next=ok"},
		},
		{
			in:       "Authorization: Bearer abcdefghijkl",
			secrets:  []string{"abcdefghijkl"},
			contains: []string{"Authorization: [REDACTED]"},
		},
		{
			in:       "use Bearer abcdef123456 now",
			secrets:  []string{"abcdef123456"},
			contains: []string{"use Bearer [REDACTED] now"},
		},
		{
			in:       "https://user:pass@example.com/path?token=secret&x=1#frag",
			secrets:  []string{"user:pass", "secret", "x=1", "frag"},
			contains: []string{"https://[REDACTED]@example.com/path?[REDACTED]"},
		},
		{
			in:       "https://example.com/path",
			contains: []string{"https://example.com/path"},
		},
		{
			in:       "api_key=abc123 client_secret: 'xyz'",
			secrets:  []string{"abc123", "xyz"},
			contains: []string{"api_key=[REDACTED]", "client_secret: [REDACTED]"},
		},
		{
			in:       "-----BEGIN PRIVATE KEY-----\nMIIEsecretdata\n-----END PRIVATE KEY-----",
			secrets:  []string{"MIIEsecretdata"},
			contains: []string{"[REDACTED PRIVATE KEY]"},
		},
	}
	for _, tc := range cases {
		got := Redact(tc.in)
		for _, secret := range tc.secrets {
			if strings.Contains(got, secret) {
				t.Fatalf("Redact(%q) leaked %q: %q", tc.in, secret, got)
			}
		}
		for _, want := range tc.contains {
			if !strings.Contains(got, want) {
				t.Fatalf("Redact(%q) = %q, want substring %q", tc.in, got, want)
			}
		}
	}
}

func TestChildOutputNeverStdoutAndBounded(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{JSON: true})

	if err := w.WriteChildOutput("pacman: \x1b[31mred\x1b[0m password=childsecret\n"); err != nil {
		t.Fatalf("WriteChildOutput: %v", err)
	}
	if err := w.StreamChildOutput(strings.NewReader("line1\x1b[0m\nline2\n")); err != nil {
		t.Fatalf("StreamChildOutput: %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("child output leaked to stdout before envelope: %q", stdout.String())
	}
	errOut := stderr.String()
	mustContain(t, errOut, `pacman: \x1b[31mred\x1b[0m password=[REDACTED]`, "stderr")
	mustContain(t, errOut, "line1\\x1b[0m\nline2\n", "stderr")
	mustNotContain(t, errOut, "childsecret", "stderr")
	if bytes.Contains(stderr.Bytes(), []byte{0x1b}) {
		t.Fatal("child stderr contains raw ESC/ANSI")
	}

	// Streaming is bounded and appends a clear truncation marker.
	var stdoutBig, stderrBig bytes.Buffer
	wBig := New(&stdoutBig, &stderrBig, Options{JSON: true})
	big := strings.Repeat("a", DefaultMaxChildBytes+4096) + "TAIL"
	if err := wBig.StreamChildOutput(strings.NewReader(big)); err != nil {
		t.Fatalf("StreamChildOutput big: %v", err)
	}
	if stdoutBig.Len() != 0 {
		t.Fatal("large child output leaked to stdout")
	}
	mustContain(t, stderrBig.String(), "[child output truncated]", "large stderr")
	mustNotContain(t, stderrBig.String(), "TAIL", "large stderr")
	if stderrBig.Len() > DefaultMaxChildBytes+128 {
		t.Fatalf("large child output not bounded: %d bytes", stderrBig.Len())
	}

	// Direct WriteChildOutput is also bounded.
	var stdoutDirect, stderrDirect bytes.Buffer
	wDirect := New(&stdoutDirect, &stderrDirect, Options{})
	if err := wDirect.WriteChildOutput(strings.Repeat("b", DefaultMaxChildBytes+100) + "TAIL"); err != nil {
		t.Fatalf("WriteChildOutput big: %v", err)
	}
	mustContain(t, stderrDirect.String(), "[child output truncated]", "direct stderr")
	mustNotContain(t, stderrDirect.String(), "TAIL", "direct stderr")
	if stdoutDirect.Len() != 0 {
		t.Fatal("direct child output leaked to stdout")
	}

	// After child output, the final envelope is still the only stdout document.
	if err := w.WriteChildOutput("more child output"); err != nil {
		t.Fatal(err)
	}
	if err := w.EmitSuccess("install", map[string]any{"completed": true}); err != nil {
		t.Fatalf("EmitSuccess: %v", err)
	}
	doc := decodeOneEnvelope(t, stdout.Bytes())
	if doc["command"] != "install" || doc["ok"] != true {
		t.Fatalf("envelope = %#v", doc)
	}
	mustNotContain(t, stdout.String(), "pacman", "json stdout")
	mustNotContain(t, stdout.String(), "more child output", "json stdout")
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("read boom") }

func TestStreamChildOutputReadError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{JSON: true})
	if err := w.StreamChildOutput(failingReader{}); err == nil {
		t.Fatal("expected read error")
	}
	if stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("read error wrote output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestTableEdgesAndBoundedCells(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{MaxCellRunes: 10})
	if err := w.Table(nil, nil); err != nil {
		t.Fatalf("empty Table: %v", err)
	}
	if stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatal("empty table wrote output")
	}

	if err := w.Table([]string{"VeryLongHeaderName"}, [][]string{{strings.Repeat("q", 20)}}); err != nil {
		t.Fatalf("long Table: %v", err)
	}
	out := stdout.String()
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected header, separator, row; got %q", out)
	}
	if lines[0] != "VeryLon..." {
		t.Fatalf("truncated header = %q", lines[0])
	}
	if lines[1] != "----------" {
		t.Fatalf("separator = %q", lines[1])
	}
	if lines[2] != "qqqqqqq..." {
		t.Fatalf("truncated row = %q", lines[2])
	}

	// Ragged rows and no headers.
	stdout.Reset()
	stderr.Reset()
	w2 := New(&stdout, &stderr, Options{MaxCellRunes: 10})
	if err := w2.Table(nil, [][]string{{"a"}, {"日本語", "b", "c"}}); err != nil {
		t.Fatalf("ragged Table: %v", err)
	}
	if got, want := stdout.String(), "a\n日本語  b  c\n"; got != want {
		t.Fatalf("ragged table = %q, want %q", got, want)
	}

	stdout.Reset()
	if err := w2.Table([]string{"Head"}, nil); err != nil {
		t.Fatalf("header-only Table: %v", err)
	}
	if got, want := stdout.String(), "Head\n----\n"; got != want {
		t.Fatalf("header-only table = %q, want %q", got, want)
	}
}

func TestUnicodeAndInvalidUTF8HumanEscaping(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{})
	if err := w.WriteData("ok 日本語 \u202e bidi \xff end\x07\n"); err != nil {
		t.Fatalf("WriteData: %v", err)
	}
	out := stdout.String()
	mustContain(t, out, "日本語", "stdout")
	mustContain(t, out, `\u202e`, "stdout")
	mustContain(t, out, `\xff`, "stdout")
	mustContain(t, out, `\x07`, "stdout")
	if !utf8.ValidString(out) {
		t.Fatal("sanitized human output is not valid UTF-8")
	}
	if strings.ContainsRune(out, '\u202e') {
		t.Fatal("bidi control survived escaping")
	}
	if !strings.HasSuffix(out, "end\\x07\n") {
		t.Fatalf("unexpected tail = %q", out)
	}
}

type errWriter struct{ calls int }

func (e *errWriter) Write(p []byte) (int, error) {
	e.calls++
	return 0, errors.New("write boom")
}

func TestWriteFailurePropagates(t *testing.T) {
	fw := &errWriter{}
	w := New(fw, &bytes.Buffer{}, Options{JSON: true})
	if err := w.EmitSuccess("search", map[string]any{"ok": true}); err == nil {
		t.Fatal("expected write error")
	}
	if err := w.EmitSuccess("search", map[string]any{"ok": true}); !errors.Is(err, ErrAlreadyEmitted) {
		t.Fatalf("after failed write, second emit err = %v, want ErrAlreadyEmitted", err)
	}
	if fw.calls != 1 {
		t.Fatalf("writer called %d times, want 1 attempted envelope write", fw.calls)
	}
}

func TestConcurrentEmitOneEnvelope(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{JSON: true})
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx] = w.EmitSuccess("list", map[string]any{"idx": idx})
		}(i)
	}
	close(start)
	wg.Wait()

	var successes, already int
	for _, err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrAlreadyEmitted):
			already++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if successes != 1 || already != 1 {
		t.Fatalf("successes=%d already=%d, want 1/1", successes, already)
	}
	_ = decodeOneEnvelope(t, stdout.Bytes())
}

func TestOptionsAccessors(t *testing.T) {
	opts := Options{JSON: true, Quiet: true}
	w := New(nil, nil, opts)
	if !w.JSONMode() {
		t.Fatal("JSONMode() = false")
	}
	got := w.Options()
	if !got.JSON || !got.Quiet {
		t.Fatalf("Options() = %#v", got)
	}
	if err := w.EmitSuccess("version", map[string]any{"name": "pscku", "version": "0.1.0"}); err != nil {
		t.Fatalf("nil stream EmitSuccess: %v", err)
	}
}

func TestZeroValueOptionsIsHumanNotJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	w := New(&stdout, &stderr, Options{})
	if w.JSONMode() {
		t.Fatal("zero Options selected JSON")
	}
	if err := w.DataLine("plain"); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "plain\n" {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if err := w.EmitSuccess("search", map[string]any{"ignored": true}); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "plain\n" {
		t.Fatalf("human EmitSuccess changed stdout: %q", stdout.String())
	}
}
