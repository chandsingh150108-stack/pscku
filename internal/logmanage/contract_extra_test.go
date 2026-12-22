package logmanage

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/cache"
)

// Independent contract tests for internal/logmanage. This file deliberately
// uses its own assertions/builders and only reuses the structural fixtures in
// fixtures_test.go (layout helpers, tree snapshots, FSOps fault helpers).

const (
	cxFixedTS  = "2026-12-20T15:04:05.123Z"
	cxFixedInv = "0123456789abcdef0123456789abcdef"
)

type cxKV struct {
	k   string
	raw string
}

func cxJSONString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// cxRecord builds a JSON object without a trailing newline. Common fields are
// emitted in canonical order; overrides replace/delete common fields.
func cxRecord(ev string, event []cxKV, overrides map[string]*string) string {
	common := []cxKV{
		{"schema_version", `"1"`},
		{"ts", cxJSONString(cxFixedTS)},
		{"level", `"INFO"`},
		{"event", cxJSONString(ev)},
		{"app_version", `"0.4.0"`},
		{"component", `"cli"`},
		{"invocation_id", cxJSONString(cxFixedInv)},
		{"seq", `1`},
	}
	out := make([]cxKV, 0, len(common)+len(event)+1)
	for _, kv := range common {
		if v, ok := overrides[kv.k]; ok {
			if v == nil {
				continue
			}
			out = append(out, cxKV{kv.k, *v})
			continue
		}
		out = append(out, kv)
	}
	out = append(out, event...)
	if v, ok := overrides["redaction_version"]; ok {
		if v != nil {
			out = append(out, cxKV{"redaction_version", *v})
		}
	} else {
		out = append(out, cxKV{"redaction_version", `"1"`})
	}
	parts := make([]string, 0, len(out))
	for _, kv := range out {
		parts = append(parts, cxJSONString(kv.k)+":"+kv.raw)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func cxPtrRaw(s string) *string { return &s }

func itoaDecimal(n int) string {
	if n == 0 {
		return "0"
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func cxSeqLine(seq int) []byte {
	line := cxRecord("app.start", []cxKV{{"mode", `"online"`}, {"result", `"success"`}},
		map[string]*string{"seq": cxPtrRaw(itoaDecimal(seq))})
	return []byte(line + "\n")
}

func cxWantLogError(t *testing.T, err error, code, op, reason string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected *Error code=%s op=%s reason=%s, got nil", code, op, reason)
	}
	var le *Error
	if !errors.As(err, &le) {
		t.Fatalf("err = %T %v, want *Error", err, err)
	}
	if le.Code != code || le.Operation != op || le.Reason != reason {
		t.Fatalf("error = %+v, want code=%s op=%s reason=%s", le, code, op, reason)
	}
	return le
}

func cxAssertDetails(t *testing.T, le *Error, want map[string]any) {
	t.Helper()
	got := le.Details()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("details = %#v, want %#v", got, want)
	}
}

func cxPreviewOK(t *testing.T, logsDir string, lim Limits) PurgePreview {
	t.Helper()
	p, err := PreviewPurge(context.Background(), logsDir, lim)
	if err != nil {
		t.Fatalf("PreviewPurge(%s): %v", logsDir, err)
	}
	return p
}

func cxShowOK(t *testing.T, ctx context.Context, logsDir string, lim Limits) ShowReport {
	t.Helper()
	rep, err := Show(ctx, logsDir, lim)
	if err != nil {
		t.Fatalf("Show: %v", err)
	}
	return rep
}

func cxStatusOK(t *testing.T, ctx context.Context, logsDir string, lim Limits) StatusReport {
	t.Helper()
	rep, err := Status(ctx, logsDir, lim)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	return rep
}

func cxTraceOps(sink *traceSink) []string {
	calls := sink.snapshot()
	out := make([]string, 0, len(calls))
	for _, c := range calls {
		out = append(out, c.Op)
	}
	return out
}

func cxTraceOpCount(sink *traceSink, op string) int {
	n := 0
	for _, c := range sink.snapshot() {
		if c.Op == op {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------------------
// 1. All closed logs.corrupt reasons, exact details, and no partial data.
// ---------------------------------------------------------------------------

func TestContractExtraAllCorruptReasonsExactDetailsAndDataNull(t *testing.T) {
	validPrefix := string(cxSeqLine(1))
	closedReasons := map[string]bool{
		reasonRecordTooLarge:    false,
		reasonUnterminated:      false,
		reasonBlankLine:         false,
		reasonInvalidUTF8:       false,
		reasonControlCharacter:  false,
		reasonInvalidJSON:       false,
		reasonDuplicateKey:      false,
		reasonNotObject:         false,
		reasonTrailingData:      false,
		reasonMissingField:      false,
		reasonUnknownField:      false,
		reasonWrongType:         false,
		reasonInvalidValue:      false,
		reasonFieldTooLarge:     false,
		reasonTooManyAttributes: false,
	}

	hugeValue := `"` + strings.Repeat("a", 1025) + `"`

	recordCases := []struct {
		name    string
		raw     []byte
		reason  string
		stream  Stream
		file    string
		line    int
		prefix  bool
		canary  string
		content string
	}{
		{
			name: "record_too_large exact boundary", raw: make([]byte, MaxRecordBytes+1),
			reason: reasonRecordTooLarge, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "record_too_large newline boundary", raw: append(bytes.Repeat([]byte("a"), int(MaxRecordBytes)), '\n'),
			reason: reasonRecordTooLarge, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "unterminated_record", raw: []byte(cxRecord("app.start", nil, nil)),
			reason: reasonUnterminated, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "blank_line", raw: []byte("\n"),
			reason: reasonBlankLine, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "invalid_utf8 bad byte", raw: []byte("\xff\n"),
			reason: reasonInvalidUTF8, stream: StreamOperational, file: "pscku.log", line: 1,
			content: "RAWFF",
		},
		{
			name: "invalid_utf8 bom", raw: []byte("\xef\xbb\xbf{}\n"),
			reason: reasonInvalidUTF8, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "control_character del", raw: []byte("{\x7f}\n"),
			reason: reasonControlCharacter, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "control_character c1", raw: []byte("{\"\u0085\"}\n"),
			reason: reasonControlCharacter, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "control_character u2028", raw: []byte("{\"\u2028\"}\n"),
			reason: reasonControlCharacter, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "control_character bidi", raw: []byte("{\"\u202e\"}\n"),
			reason: reasonControlCharacter, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "control_character arabic letter mark", raw: []byte("{\"\u061c\"}\n"),
			reason: reasonControlCharacter, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "invalid_json leading space", raw: []byte(" {\"a\":1}\n"),
			reason: reasonInvalidJSON, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "invalid_json embedded space", raw: []byte("{\"a\": 1}\n"),
			reason: reasonInvalidJSON, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "duplicate_key simple", raw: []byte("{\"a\":1,\"a\":2}\n"),
			reason: reasonDuplicateKey, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "duplicate_key nested", raw: []byte("{\"a\":{\"x\":1,\"x\":2}}\n"),
			reason: reasonDuplicateKey, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "not_object array", raw: []byte("[]\n"),
			reason: reasonNotObject, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "not_object string", raw: []byte("\"x\"\n"),
			reason: reasonNotObject, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "not_object number", raw: []byte("1\n"),
			reason: reasonNotObject, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "not_object null", raw: []byte("null\n"),
			reason: reasonNotObject, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "not_object bool", raw: []byte("true\n"),
			reason: reasonNotObject, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "trailing_data space", raw: []byte("{} \n"),
			reason: reasonTrailingData, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "trailing_data token", raw: []byte("{} {}\n"),
			reason: reasonTrailingData, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "missing_field seq", raw: []byte(cxRecord("app.start", nil, map[string]*string{"seq": nil}) + "\n"),
			reason: reasonMissingField, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "missing_field redaction", raw: []byte(cxRecord("app.start", nil, map[string]*string{"redaction_version": nil}) + "\n"),
			reason: reasonMissingField, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "unknown_field reserved path", raw: []byte(cxRecord("app.start", []cxKV{{"path", `"<REDACTED_PATH>"`}}, nil) + "\n"),
			reason: reasonUnknownField, stream: StreamOperational, file: "pscku.log", line: 1,
			canary: "REDACTED_PATH",
		},
		{
			name: "unknown_field audit rotation line 2", prefix: true,
			raw:    []byte(cxRecord("approval.changed", []cxKV{{"mode", `"online"`}}, nil) + "\n"),
			reason: reasonUnknownField, stream: StreamAudit, file: "pscku-audit.log.7", line: 2,
		},
		{
			name: "wrong_type null mode", raw: []byte(cxRecord("app.start", []cxKV{{"mode", "null"}}, nil) + "\n"),
			reason: reasonWrongType, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "wrong_type seq string", raw: []byte(cxRecord("app.start", nil, map[string]*string{"seq": cxPtrRaw(`"1"`)}) + "\n"),
			reason: reasonWrongType, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "invalid_value enum", raw: []byte(cxRecord("app.start", []cxKV{{"mode", `"maybe"`}}, nil) + "\n"),
			reason: reasonInvalidValue, stream: StreamOperational, file: "pscku.log", line: 1,
			canary: "maybe",
		},
		{
			name: "invalid_value unpaired surrogate", raw: []byte(cxRecord("app.start", nil, map[string]*string{"app_version": cxPtrRaw(`"a\ud800"`)}) + "\n"),
			reason: reasonInvalidValue, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "field_too_large", raw: []byte(cxRecord("app.start", nil, map[string]*string{"app_version": cxPtrRaw(hugeValue)}) + "\n"),
			reason: reasonFieldTooLarge, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "too_many_attributes", raw: []byte(cxRecord("app.start", []cxKV{
				{"mode", `"online"`}, {"x0", `"v"`}, {"x1", `"v"`}, {"x2", `"v"`}, {"x3", `"v"`},
				{"x4", `"v"`}, {"x5", `"v"`}, {"x6", `"v"`}, {"x7", `"v"`}, {"x8", `"v"`},
				{"x9", `"v"`}, {"x10", `"v"`}, {"x11", `"v"`}, {"x12", `"v"`}, {"x13", `"v"`},
				{"x14", `"v"`}, {"x15", `"v"`},
			}, nil) + "\n"),
			reason: reasonTooManyAttributes, stream: StreamOperational, file: "pscku.log", line: 1,
		},
		{
			name: "too_many_attributes rotation", raw: []byte(cxRecord("app.start", []cxKV{
				{"mode", `"online"`}, {"x0", `"v"`}, {"x1", `"v"`}, {"x2", `"v"`}, {"x3", `"v"`},
				{"x4", `"v"`}, {"x5", `"v"`}, {"x6", `"v"`}, {"x7", `"v"`}, {"x8", `"v"`},
				{"x9", `"v"`}, {"x10", `"v"`}, {"x11", `"v"`}, {"x12", `"v"`}, {"x13", `"v"`},
				{"x14", `"v"`}, {"x15", `"v"`},
			}, nil) + "\n"),
			reason: reasonTooManyAttributes, stream: StreamOperational, file: "pscku.log.999", line: 1,
		},
	}

	for _, tc := range recordCases {
		t.Run(tc.name, func(t *testing.T) {
			closedReasons[tc.reason] = true
			base, _, logsDir := makeLogsLayout(t, true)
			body := tc.raw
			if tc.prefix {
				body = append([]byte(validPrefix), tc.raw...)
			}
			writeLog(t, logsDir, tc.file, body)
			before := snapshotTree(t, base)

			rep, err := Show(context.Background(), logsDir, Limits{})
			if err == nil {
				t.Fatalf("Show succeeded, want logs.corrupt/%s", tc.reason)
			}
			le := cxWantLogError(t, err, codeLogsCorrupt, opShow, tc.reason)
			if !reflect.DeepEqual(rep, ShowReport{}) {
				t.Fatalf("Show returned partial report on error: %+v", rep)
			}
			if rep.Records != nil {
				t.Fatalf("Show error report records = %#v, want nil", rep.Records)
			}
			if le.Stream != tc.stream || le.File != tc.file || le.Line != tc.line {
				t.Fatalf("typed fields = stream=%q file=%q line=%d, want %q %q %d",
					le.Stream, le.File, le.Line, tc.stream, tc.file, tc.line)
			}
			cxAssertDetails(t, le, map[string]any{
				"operation": opShow,
				"stream":    string(tc.stream),
				"file":      tc.file,
				"line":      tc.line,
				"reason":    tc.reason,
			})
			msg := le.Error()
			if strings.Contains(msg, logsDir) || strings.Contains(msg, base) {
				t.Fatalf("error text leaked path: %q", msg)
			}
			for _, v := range le.Details() {
				if s, ok := v.(string); ok && strings.Contains(s, logsDir) {
					t.Fatalf("details leaked path: %#v", le.Details())
				}
			}
			if tc.canary != "" {
				if strings.Contains(msg, tc.canary) {
					t.Fatalf("error text leaked raw content: %q", msg)
				}
				for _, v := range le.Details() {
					if s, ok := v.(string); ok && strings.Contains(s, tc.canary) {
						t.Fatalf("details leaked raw content: %#v", le.Details())
					}
				}
			}
			if tc.content != "" && (strings.Contains(strings.ToLower(msg), strings.ToLower(tc.content))) {
				t.Fatalf("error leaked raw content marker: %q", msg)
			}
			assertTreeEqual(t, before, snapshotTree(t, base))
		})
	}

	for reason, seen := range closedReasons {
		if !seen {
			t.Fatalf("closed record reason %q was not exercised", reason)
		}
	}

	t.Run("show directory scan_limit exact null details and zero report", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		for i := 0; i < 3; i++ {
			writeLog(t, logsDir, "u"+itoaDecimal(i), nil)
		}
		before := snapshotTree(t, base)
		rep, err := Show(context.Background(), logsDir, Limits{MaxScanEntries: 2})
		le := cxWantLogError(t, err, codeLogsCorrupt, opShow, reasonScanLimit)
		if !reflect.DeepEqual(rep, ShowReport{}) {
			t.Fatalf("scan_limit returned report data: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{
			"operation": opShow, "stream": nil, "file": nil, "line": 0, "reason": reasonScanLimit,
		})
		assertTreeEqual(t, before, snapshotTree(t, base))
	})

	t.Run("preview scan_limit exact null details and zero preview", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		for i := 0; i < 3; i++ {
			writeLog(t, logsDir, "u"+itoaDecimal(i), nil)
		}
		before := snapshotTree(t, base)
		p, err := PreviewPurge(context.Background(), logsDir, Limits{MaxScanEntries: 2})
		le := cxWantLogError(t, err, codeLogsCorrupt, opPurge, reasonScanLimit)
		if !reflect.DeepEqual(p, PurgePreview{}) {
			t.Fatalf("scan_limit returned preview: %+v", p)
		}
		cxAssertDetails(t, le, map[string]any{
			"operation": opPurge, "stream": nil, "file": nil, "line": 0, "reason": reasonScanLimit,
		})
		assertTreeEqual(t, before, snapshotTree(t, base))
	})

	t.Run("preview revalidate_limit exact null details and zero preview", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", make([]byte, 11))
		before := snapshotTree(t, base)
		p, err := PreviewPurge(context.Background(), logsDir, Limits{PurgeMaxRevalidateBytes: 10})
		le := cxWantLogError(t, err, codeLogsCorrupt, opPurge, reasonRevalidateLimit)
		if !reflect.DeepEqual(p, PurgePreview{}) {
			t.Fatalf("revalidate_limit returned preview: %+v", p)
		}
		cxAssertDetails(t, le, map[string]any{
			"operation": opPurge, "stream": nil, "file": nil, "line": 0, "reason": reasonRevalidateLimit,
		})
		assertTreeEqual(t, before, snapshotTree(t, base))
	})

	t.Run("status never returns logs.corrupt", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte{0xff, 0x00, '\n'})
		for i := 0; i < 2; i++ {
			writeLog(t, logsDir, "u"+itoaDecimal(i), nil)
		}
		before := snapshotTree(t, base)
		rep, err := Status(context.Background(), logsDir, Limits{MaxScanEntries: 2})
		if err != nil {
			t.Fatalf("Status returned error for corrupt/truncated dir: %v", err)
		}
		if !rep.Exists || !rep.Truncated || rep.ScannedEntries != 2 {
			t.Fatalf("status report = %+v", rep)
		}
		assertTreeEqual(t, before, snapshotTree(t, base))
	})
}

// ---------------------------------------------------------------------------
// 2. Full 21-event schema matrix, boundaries, additive error_code, reserved path.
// ---------------------------------------------------------------------------

var cxEventAllowed = map[string][]string{
	"app.start":                    {"mode", "profile", "result", "exit_code", "duration_ms"},
	"app.exit":                     {"mode", "profile", "result", "exit_code", "duration_ms"},
	"command.start":                {"operation", "result", "error_code", "duration_ms", "target_count"},
	"command.finish":               {"operation", "result", "error_code", "duration_ms", "target_count"},
	"config.load":                  {"source_class", "result", "error_code"},
	"repo.refresh":                 {"source_kind", "result", "error_code", "duration_ms", "url_origin", "source_id"},
	"source.verify":                {"source_kind", "result", "error_code", "duration_ms", "url_origin", "source_id"},
	"package.resolve":              {"requested", "resolved", "skipped", "source_kind", "result", "error_code"},
	"package.plan":                 {"requested", "resolved", "skipped", "source_kind", "result", "error_code"},
	"transaction.start":            {"operation", "backend", "result", "error_code", "exit_code", "target_count", "duration_ms", "target_names"},
	"transaction.finish":           {"operation", "backend", "result", "error_code", "exit_code", "target_count", "duration_ms", "target_names"},
	"build.start":                  {"sandbox", "result", "error_code", "exit_code", "duration_ms", "artifact_count", "log_retained", "package_base", "commit"},
	"build.finish":                 {"sandbox", "result", "error_code", "exit_code", "duration_ms", "artifact_count", "log_retained", "package_base", "commit"},
	"security.verification_failed": {"error_code", "source_kind", "operation", "artifact_sha256", "target_names"},
	"security.override_used":       {"error_code", "source_kind", "operation", "override_kind", "target_names"},
	"approval.changed":             {"action", "approval_kind", "approval_id", "package_base", "commit"},
	"consent.changed":              {"purpose", "action", "policy_version"},
	"diagnostics.export":           {"scope", "destination_class", "result", "byte_count"},
	"telemetry.queue":              {"category", "record_count", "result", "error_code"},
	"telemetry.flush":              {"category", "record_count", "result", "error_code"},
	"logging.error":                {"error_code", "dropped_count"},
}

var cxFieldValid = map[string]string{
	"mode":              `"online"`,
	"profile":           `"default"`,
	"operation":         `"install"`,
	"result":            `"success"`,
	"error_code":        `"runtime.error"`,
	"duration_ms":       `1`,
	"exit_code":         `0`,
	"target_count":      `2`,
	"requested":         `3`,
	"resolved":          `2`,
	"skipped":           `1`,
	"source_kind":       `"aur"`,
	"source_class":      `"user"`,
	"source_id":         `"custom-1"`,
	"sandbox":           `"bwrap"`,
	"backend":           `"pacman"`,
	"artifact_count":    `2`,
	"log_retained":      `false`,
	"url_origin":        `"https://mirror.example"`,
	"action":            `"approve"`,
	"approval_kind":     `"aur_review"`,
	"approval_id":       `"abc.DEF-123"`,
	"purpose":           `"diagnostics"`,
	"policy_version":    `"v1.0"`,
	"scope":             `"all"`,
	"destination_class": `"file"`,
	"byte_count":        `1024`,
	"category":          `"usage"`,
	"record_count":      `5`,
	"commit":            `"0123456789abcdef0123456789abcdef01234567"`,
	"package_base":      `"example"`,
	"artifact_sha256":   `"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"`,
	"override_kind":     `"checksum"`,
	"dropped_count":     `2`,
	"target_names":      `["pkg-a","@org/pkg_b+1"]`,
}

var cxFieldWrongType = map[string]string{
	"mode":              `1`,
	"profile":           `1`,
	"operation":         `1`,
	"result":            `1`,
	"error_code":        `1`,
	"duration_ms":       `"1"`,
	"exit_code":         `"0"`,
	"target_count":      `"2"`,
	"requested":         `"3"`,
	"resolved":          `"2"`,
	"skipped":           `"1"`,
	"source_kind":       `1`,
	"source_class":      `1`,
	"source_id":         `1`,
	"sandbox":           `1`,
	"backend":           `1`,
	"artifact_count":    `"2"`,
	"log_retained":      `"false"`,
	"url_origin":        `1`,
	"action":            `1`,
	"approval_kind":     `1`,
	"approval_id":       `1`,
	"purpose":           `1`,
	"policy_version":    `1`,
	"scope":             `1`,
	"destination_class": `1`,
	"byte_count":        `"1024"`,
	"category":          `1`,
	"record_count":      `"5"`,
	"commit":            `1`,
	"package_base":      `1`,
	"artifact_sha256":   `1`,
	"override_kind":     `1`,
	"dropped_count":     `"2"`,
	"target_names":      `"pkg"`,
}

func cxEventKV(event string) []cxKV {
	allowed := cxEventAllowed[event]
	out := make([]cxKV, 0, len(allowed))
	for _, f := range allowed {
		out = append(out, cxKV{f, cxFieldValid[f]})
	}
	return out
}

func cxCheckLine(t *testing.T, line string, want string) (Payload, string) {
	t.Helper()
	payload, reason := validateRecordLine([]byte(line+"\n"), MaxRecordBytes)
	if reason != want {
		t.Fatalf("reason = %q, want %q for line=%s", reason, want, line)
	}
	return payload, reason
}

func TestContractExtraEventSchemaMatrixAndAdditiveErrorCode(t *testing.T) {
	if len(cxEventAllowed) != 21 {
		t.Fatalf("test matrix event count = %d, want 21", len(cxEventAllowed))
	}
	if len(cxFieldValid) != 35 || len(cxFieldWrongType) != 35 {
		t.Fatalf("field map sizes = %d/%d, want 35", len(cxFieldValid), len(cxFieldWrongType))
	}

	unionSet := map[string]bool{}
	for _, fields := range cxEventAllowed {
		for _, f := range fields {
			unionSet[f] = true
		}
	}
	union := make([]string, 0, len(unionSet))
	for f := range unionSet {
		union = append(union, f)
	}
	sort.Strings(union)

	for ev, allowed := range cxEventAllowed {
		ev, allowed := ev, allowed
		t.Run("event/"+ev, func(t *testing.T) {
			allowedSet := map[string]bool{}
			for _, f := range allowed {
				allowedSet[f] = true
			}

			// Minimal record with only required common fields.
			p, _ := cxCheckLine(t, cxRecord(ev, nil, nil), "")
			if p.Event != ev || p.SchemaVersion != "1" || p.RedactionVersion != "1" ||
				p.TS != cxFixedTS || p.Level != "INFO" || p.AppVersion != "0.4.0" ||
				p.Component != "cli" || p.InvocationID != cxFixedInv || p.Seq != 1 {
				t.Fatalf("minimal payload = %+v", p)
			}

			// All allowlisted event-specific fields present and accepted.
			full := cxEventKV(ev)
			p, _ = cxCheckLine(t, cxRecord(ev, full, nil), "")
			if p.Event != ev {
				t.Fatalf("full payload event = %q want %q", p.Event, ev)
			}

			// Every allowed field rejects wrong JSON type and null.
			for _, f := range allowed {
				wrong, ok := cxFieldWrongType[f]
				if !ok {
					t.Fatalf("missing wrong-type fixture for %s", f)
				}
				cxCheckLine(t, cxRecord(ev, []cxKV{{f, wrong}}, nil), reasonWrongType)
				cxCheckLine(t, cxRecord(ev, []cxKV{{f, "null"}}, nil), reasonWrongType)
			}

			// Reserved legacy path is unreachable on every event.
			cxCheckLine(t, cxRecord(ev, []cxKV{{"path", `"<REDACTED_PATH>"`}}, nil), reasonUnknownField)
			// Unknown common-looking key is rejected.
			cxCheckLine(t, cxRecord(ev, []cxKV{{"extra", `"x"`}}, nil), reasonUnknownField)

			// A field from another event is rejected as unknown_field.
			foreign := ""
			for _, f := range union {
				if !allowedSet[f] {
					foreign = f
					break
				}
			}
			if foreign == "" {
				t.Fatalf("no foreign field available for %s", ev)
			}
			cxCheckLine(t, cxRecord(ev, []cxKV{{foreign, cxFieldValid[foreign]}}, nil), reasonUnknownField)

			// error_code is additive on exactly the four transaction/build events.
			if allowedSet["error_code"] {
				cxCheckLine(t, cxRecord(ev, []cxKV{{"error_code", `"cancelled"`}}, nil), "")
			} else {
				cxCheckLine(t, cxRecord(ev, []cxKV{{"error_code", `"runtime.error"`}}, nil), reasonUnknownField)
			}
		})
	}

	t.Run("additive error_code rules on transaction and build", func(t *testing.T) {
		four := []string{"transaction.start", "transaction.finish", "build.start", "build.finish"}
		validCodes := []string{`"a"`, `"cancelled"`, `"runtime.error"`, `"build.failed"`, `"a.b_c-d"`, `"a.b.c"`}
		invalidCodes := []string{`""`, `"Cancelled"`, `".bad"`, `"bad."`, `"bad..code"`, `"bad code"`, `"1bad"`, `"bad/code"`, `"bad\u000a"`}
		longValid := `"a` + strings.Repeat("b", 1023) + `"`
		tooLong := `"a` + strings.Repeat("b", 1024) + `"`
		for _, ev := range four {
			for _, raw := range validCodes {
				cxCheckLine(t, cxRecord(ev, []cxKV{{"error_code", raw}}, nil), "")
			}
			for _, raw := range invalidCodes {
				cxCheckLine(t, cxRecord(ev, []cxKV{{"error_code", raw}}, nil), reasonInvalidValue)
			}
			cxCheckLine(t, cxRecord(ev, []cxKV{{"error_code", `1`}}, nil), reasonWrongType)
			cxCheckLine(t, cxRecord(ev, []cxKV{{"error_code", "null"}}, nil), reasonWrongType)
			cxCheckLine(t, cxRecord(ev, []cxKV{{"error_code", longValid}}, nil), "")
			cxCheckLine(t, cxRecord(ev, []cxKV{{"error_code", tooLong}}, nil), reasonFieldTooLarge)
		}

		// Canonical payload key slot: error_code immediately after result.
		line := cxRecord("build.finish", []cxKV{
			{"sandbox", `"bwrap"`}, {"result", `"failure"`}, {"error_code", `"build.failed"`},
			{"exit_code", `2`}, {"duration_ms", `10`}, {"artifact_count", `0`},
		}, nil)
		payload, reason := validateRecordLine([]byte(line+"\n"), MaxRecordBytes)
		if reason != "" {
			t.Fatalf("build.finish reason = %s", reason)
		}
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if strings.Contains(text, `"path"`) {
			t.Fatalf("payload marshaled reserved path: %s", text)
		}
		rIdx := strings.Index(text, `"result":"failure"`)
		eIdx := strings.Index(text, `"error_code":"build.failed"`)
		if rIdx < 0 || eIdx < 0 || eIdx != rIdx+len(`"result":"failure",`) {
			t.Fatalf("error_code not adjacent after result: %s", text)
		}
		// transaction.finish with exit_code/duration/error_code also keeps slot.
		line = cxRecord("transaction.finish", []cxKV{
			{"operation", `"full-upgrade"`}, {"backend", `"pacman"`}, {"result", `"cancelled"`},
			{"error_code", `"cancelled"`}, {"duration_ms", `4`}, {"exit_code", `130`},
			{"target_count", `1`}, {"target_names", `["pkg"]`},
		}, nil)
		payload, reason = validateRecordLine([]byte(line+"\n"), MaxRecordBytes)
		if reason != "" {
			t.Fatalf("transaction.finish reason = %s", reason)
		}
		data, err = json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		text = string(data)
		if !strings.Contains(text, `"result":"cancelled","error_code":"cancelled"`) {
			t.Fatalf("transaction error_code slot wrong: %s", text)
		}
		if payload.Operation != "full-upgrade" || payload.Backend != "pacman" ||
			payload.ExitCode == nil || *payload.ExitCode != 130 || payload.ErrorCode != "cancelled" {
			t.Fatalf("transaction payload mapping = %+v", payload)
		}
	})

	t.Run("global common field boundaries", func(t *testing.T) {
		// Missing each required common field.
		for _, key := range []string{"schema_version", "ts", "level", "event", "app_version", "component", "seq", "redaction_version"} {
			cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{key: nil}), reasonMissingField)
		}
		// invocation_id optional, boundary 1..64.
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"invocation_id": nil}), "")
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"invocation_id": cxPtrRaw(`"a"`)}), "")
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"invocation_id": cxPtrRaw(`"` + strings.Repeat("A", 64) + `"`)}), "")
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"invocation_id": cxPtrRaw(`""`)}), reasonInvalidValue)
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"invocation_id": cxPtrRaw(`"` + strings.Repeat("A", 65) + `"`)}), reasonInvalidValue)
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"invocation_id": cxPtrRaw(`"bad id"`)}), reasonInvalidValue)

		// schema_version exact "1".
		for _, raw := range []string{`"2"`, `"1 "`, `""`, `"01"`} {
			cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"schema_version": cxPtrRaw(raw)}), reasonInvalidValue)
		}
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"schema_version": cxPtrRaw(`1`)}), reasonWrongType)
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"schema_version": cxPtrRaw("null")}), reasonWrongType)

		// redaction_version exact "1".
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"redaction_version": cxPtrRaw(`"2"`)}), reasonInvalidValue)
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"redaction_version": cxPtrRaw(`1`)}), reasonWrongType)
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"redaction_version": cxPtrRaw("null")}), reasonWrongType)

		// ts exact UTC millisecond calendar boundaries.
		validTS := []string{
			`"2026-12-20T15:04:05.123Z"`,
			`"2024-02-29T23:59:59.999Z"`,
			`"2026-01-01T00:00:00.000Z"`,
		}
		for _, raw := range validTS {
			cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"ts": cxPtrRaw(raw)}), "")
		}
		invalidTS := []string{
			`"2025-02-29T00:00:00.000Z"`,
			`"2026-13-01T00:00:00.000Z"`,
			`"2026-12-20T24:00:00.000Z"`,
			`"2026-12-20T15:04:05Z"`,
			`"2026-12-20T15:04:05.12Z"`,
			`"2026-12-20T15:04:05.1234Z"`,
			`"2026-12-20T15:04:05.123+00:00"`,
			`"2026-12-20t15:04:05.123z"`,
			`"2026-12-20 15:04:05.123Z"`,
			`""`,
		}
		for _, raw := range invalidTS {
			cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"ts": cxPtrRaw(raw)}), reasonInvalidValue)
		}
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"ts": cxPtrRaw(`1`)}), reasonWrongType)
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"ts": cxPtrRaw("null")}), reasonWrongType)

		// level closed enum.
		for _, lvl := range []string{"DEBUG", "INFO", "WARN", "ERROR"} {
			cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"level": cxPtrRaw(cxJSONString(lvl))}), "")
		}
		for _, lvl := range []string{".debug", "TRACE", "FATAL", ""} {
			cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"level": cxPtrRaw(cxJSONString(lvl))}), reasonInvalidValue)
		}
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"level": cxPtrRaw(`1`)}), reasonWrongType)

		// event closed set / length.
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"event": cxPtrRaw(`""`)}), reasonInvalidValue)
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"event": cxPtrRaw(`"app.unknown"`)}), reasonInvalidValue)
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"event": cxPtrRaw(`1`)}), reasonWrongType)
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"event": cxPtrRaw(cxJSONString(strings.Repeat("a", 1025)))}), reasonFieldTooLarge)

		// app_version boundary 1..64 and regex.
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"app_version": cxPtrRaw(`"a"`)}), "")
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"app_version": cxPtrRaw(`"v1.2.3-rc+4"`)}), "")
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"app_version": cxPtrRaw(`"` + strings.Repeat("a", 64) + `"`)}), "")
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"app_version": cxPtrRaw(`"` + strings.Repeat("a", 65) + `"`)}), reasonInvalidValue)
		for _, raw := range []string{`""`, `".1"`, `"-1"`, `"_1"`, `"bad version"`, `"1/2"`} {
			cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"app_version": cxPtrRaw(raw)}), reasonInvalidValue)
		}
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"app_version": cxPtrRaw(`"` + strings.Repeat("a", 1025) + `"`)}), reasonFieldTooLarge)

		// component closed 10-value enum.
		for _, comp := range []string{"cli", "config", "pacman", "aur", "builder", "cache", "external", "logging", "diagnostics", "telemetry"} {
			cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"component": cxPtrRaw(cxJSONString(comp))}), "")
		}
		for _, comp := range []string{"", "CLI", "unknown", "log"} {
			cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"component": cxPtrRaw(cxJSONString(comp))}), reasonInvalidValue)
		}

		// seq integer 1..2^64-1, no fraction/exponent/sign/overflow.
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"seq": cxPtrRaw(`1`)}), "")
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"seq": cxPtrRaw(`18446744073709551615`)}), "")
		for _, raw := range []string{`0`, `-1`, `18446744073709551616`, `1.0`, `1e2`, `-0`} {
			cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"seq": cxPtrRaw(raw)}), reasonInvalidValue)
		}
		for _, raw := range []string{`"1"`, `null`, `true`} {
			cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"seq": cxPtrRaw(raw)}), reasonWrongType)
		}
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"seq": cxPtrRaw(`01`)}), reasonInvalidJSON)

		// Decoded field length applies to escape-decoded bytes.
		escaped := `"` + strings.Repeat(`\u0061`, 1025) + `"`
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"app_version": cxPtrRaw(escaped)}), reasonFieldTooLarge)
		// Decoded controls fail invalid_value.
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"app_version": cxPtrRaw(`"a\u0000"`)}), reasonInvalidValue)
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"app_version": cxPtrRaw(`"a\u2028"`)}), reasonInvalidValue)
		cxCheckLine(t, cxRecord("app.start", nil, map[string]*string{"app_version": cxPtrRaw(`"a\u0085"`)}), reasonInvalidValue)
	})

	t.Run("attribute count threshold exactly 16 vs 17", func(t *testing.T) {
		// 16 event-specific keys (1 allowed + 15 unknown): unknown_field, not too_many.
		fields16 := []cxKV{{"mode", `"online"`}}
		for i := 0; i < 15; i++ {
			fields16 = append(fields16, cxKV{"x" + itoaDecimal(i), `"v"`})
		}
		cxCheckLine(t, cxRecord("app.start", fields16, nil), reasonUnknownField)
		// 17 event-specific keys: too_many_attributes.
		fields17 := append(append([]cxKV{}, fields16...), cxKV{"x15", `"v"`})
		cxCheckLine(t, cxRecord("app.start", fields17, nil), reasonTooManyAttributes)
	})

	t.Run("closed operation enum includes full-upgrade", func(t *testing.T) {
		ops := []string{
			"search", "info", "install", "remove", "upgrade", "upgradeable", "list",
			"source.add", "source.list", "source.remove", "source.enable", "source.disable",
			"aur.search", "aur.info", "aur.review", "aur.build", "aur.install",
			"repair", "doctor", "version", "help", "preview", "build", "full-upgrade",
		}
		if len(ops) != 24 {
			t.Fatalf("operation list count = %d", len(ops))
		}
		for _, op := range ops {
			cxCheckLine(t, cxRecord("command.start", []cxKV{{"operation", cxJSONString(op)}}, nil), "")
			cxCheckLine(t, cxRecord("security.override_used", []cxKV{{"operation", cxJSONString(op)}}, nil), "")
		}
		for _, op := range []string{"", "Install", "install-all", "source.", "full_upgrade", "aur"} {
			cxCheckLine(t, cxRecord("command.start", []cxKV{{"operation", cxJSONString(op)}}, nil), reasonInvalidValue)
		}
		cxCheckLine(t, cxRecord("command.start", []cxKV{{"operation", `1`}}, nil), reasonWrongType)
	})

	t.Run("numeric fields boundaries 0..2^53", func(t *testing.T) {
		fieldEvent := map[string]string{
			"duration_ms":    "app.start",
			"exit_code":      "app.start",
			"target_count":   "command.start",
			"requested":      "package.resolve",
			"resolved":       "package.resolve",
			"skipped":        "package.resolve",
			"artifact_count": "build.start",
			"byte_count":     "diagnostics.export",
			"record_count":   "telemetry.queue",
			"dropped_count":  "logging.error",
		}
		if len(fieldEvent) != 10 {
			t.Fatalf("numeric field map count = %d", len(fieldEvent))
		}
		for field, ev := range fieldEvent {
			for _, raw := range []string{`0`, `9007199254740992`} {
				cxCheckLine(t, cxRecord(ev, []cxKV{{field, raw}}, nil), "")
			}
			for _, raw := range []string{`9007199254740993`, `-1`, `-0`, `9223372036854775808`, `1.0`, `1e2`, `0.0`} {
				cxCheckLine(t, cxRecord(ev, []cxKV{{field, raw}}, nil), reasonInvalidValue)
			}
			for _, raw := range []string{`"1"`, `null`, `true`, `false`} {
				cxCheckLine(t, cxRecord(ev, []cxKV{{field, raw}}, nil), reasonWrongType)
			}
			cxCheckLine(t, cxRecord(ev, []cxKV{{field, `01`}}, nil), reasonInvalidJSON)
		}
	})

	t.Run("enum and regex field boundaries", func(t *testing.T) {
		// mode
		for _, raw := range []string{`"online"`, `"offline"`} {
			cxCheckLine(t, cxRecord("app.start", []cxKV{{"mode", raw}}, nil), "")
		}
		for _, raw := range []string{`"maybe"`, `""`, `"ONLINE"`} {
			cxCheckLine(t, cxRecord("app.start", []cxKV{{"mode", raw}}, nil), reasonInvalidValue)
		}
		// profile
		for _, raw := range []string{`"a"`, `"` + strings.Repeat("a", 32) + `"`, `"a_b-1"`} {
			cxCheckLine(t, cxRecord("app.start", []cxKV{{"profile", raw}}, nil), "")
		}
		for _, raw := range []string{`"` + strings.Repeat("a", 33) + `"`, `""`, `"_a"`, `"Default"`, `"a b"`} {
			cxCheckLine(t, cxRecord("app.start", []cxKV{{"profile", raw}}, nil), reasonInvalidValue)
		}
		cxCheckLine(t, cxRecord("app.start", []cxKV{{"profile", `"` + strings.Repeat("a", 1025) + `"`}}, nil), reasonFieldTooLarge)
		// result
		cxCheckLine(t, cxRecord("app.start", []cxKV{{"result", `"a"`}}, nil), "")
		cxCheckLine(t, cxRecord("app.start", []cxKV{{"result", `"` + strings.Repeat("a", 32) + `"`}}, nil), "")
		for _, raw := range []string{`"` + strings.Repeat("a", 33) + `"`, `""`, `"Success"`, `"_ok"`, `"1ok"`, `"ok!"`} {
			cxCheckLine(t, cxRecord("app.start", []cxKV{{"result", raw}}, nil), reasonInvalidValue)
		}
		// source_kind / source_class / sandbox / action / purpose / destination_class
		for _, raw := range []string{`"official"`, `"aur"`, `"external"`, `"custom"`} {
			cxCheckLine(t, cxRecord("source.verify", []cxKV{{"source_kind", raw}}, nil), "")
		}
		for _, raw := range []string{`"local"`, `""`, `"AUR"`} {
			cxCheckLine(t, cxRecord("source.verify", []cxKV{{"source_kind", raw}}, nil), reasonInvalidValue)
		}
		for _, raw := range []string{`"default"`, `"user"`, `"env"`, `"flag"`} {
			cxCheckLine(t, cxRecord("config.load", []cxKV{{"source_class", raw}}, nil), "")
		}
		cxCheckLine(t, cxRecord("config.load", []cxKV{{"source_class", `"system"`}}, nil), reasonInvalidValue)
		for _, raw := range []string{`"bwrap"`, `"nspawn"`, `"podman"`} {
			cxCheckLine(t, cxRecord("build.start", []cxKV{{"sandbox", raw}}, nil), "")
		}
		cxCheckLine(t, cxRecord("build.start", []cxKV{{"sandbox", `"firejail"`}}, nil), reasonInvalidValue)
		for _, raw := range []string{`"approve"`, `"reject"`, `"revoke"`, `"grant"`} {
			cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"action", raw}}, nil), "")
		}
		cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"action", `"delete"`}}, nil), reasonInvalidValue)
		for _, raw := range []string{`"local_logs"`, `"diagnostics"`, `"crash_reports"`, `"usage_telemetry"`} {
			cxCheckLine(t, cxRecord("consent.changed", []cxKV{{"purpose", raw}}, nil), "")
		}
		cxCheckLine(t, cxRecord("consent.changed", []cxKV{{"purpose", `"marketing"`}}, nil), reasonInvalidValue)
		for _, raw := range []string{`"stdout"`, `"file"`, `"preview"`} {
			cxCheckLine(t, cxRecord("diagnostics.export", []cxKV{{"destination_class", raw}}, nil), "")
		}
		cxCheckLine(t, cxRecord("diagnostics.export", []cxKV{{"destination_class", `"network"`}}, nil), reasonInvalidValue)

		// 32-char token fields.
		tokenFields := []struct {
			ev    string
			field string
		}{
			{"command.start", "operation"},
			{"transaction.start", "backend"},
			{"diagnostics.export", "scope"},
			{"telemetry.queue", "category"},
			{"approval.changed", "approval_kind"},
			{"security.override_used", "override_kind"},
		}
		for _, tf := range tokenFields {
			if tf.field == "operation" {
				// Operation has its own closed set; boundary test uses valid closed entries.
				cxCheckLine(t, cxRecord(tf.ev, []cxKV{{tf.field, `"full-upgrade"`}}, nil), "")
				continue
			}
			cxCheckLine(t, cxRecord(tf.ev, []cxKV{{tf.field, `"a"`}}, nil), "")
			cxCheckLine(t, cxRecord(tf.ev, []cxKV{{tf.field, `"` + strings.Repeat("a", 32) + `"`}}, nil), "")
			cxCheckLine(t, cxRecord(tf.ev, []cxKV{{tf.field, `"` + strings.Repeat("a", 33) + `"`}}, nil), reasonInvalidValue)
			cxCheckLine(t, cxRecord(tf.ev, []cxKV{{tf.field, `"_a"`}}, nil), reasonInvalidValue)
			cxCheckLine(t, cxRecord(tf.ev, []cxKV{{tf.field, `"A"`}}, nil), reasonInvalidValue)
		}

		// source_id
		for _, raw := range []string{`"a"`, `"a_b-c1"`, `"` + strings.Repeat("z", 32) + `"`} {
			cxCheckLine(t, cxRecord("source.verify", []cxKV{{"source_id", raw}}, nil), "")
		}
		for _, raw := range []string{`"` + strings.Repeat("z", 33) + `"`, `""`, `"_a"`, `"A"`, `"a b"`} {
			cxCheckLine(t, cxRecord("source.verify", []cxKV{{"source_id", raw}}, nil), reasonInvalidValue)
		}

		// url_origin forms.
		for _, raw := range []string{
			`"<custom-source>"`,
			`"https://mirror.example"`,
			`"https://mirror.example:8443"`,
			`"http://[2001:db8::1]:8080"`,
			`"file://host"`,
		} {
			cxCheckLine(t, cxRecord("source.verify", []cxKV{{"url_origin", raw}}, nil), "")
		}
		for _, raw := range []string{
			`"https://mirror.example/path"`,
			`"https://mirror.example?x=1"`,
			`"https://mirror.example#frag"`,
			`"https://user@host"`,
			`"https://user:pass@host"`,
			`"HTTPS://mirror.example"`,
			`"mirror.example"`,
			`"file:///etc"`,
			`""`,
			`"<other>"`,
		} {
			cxCheckLine(t, cxRecord("source.verify", []cxKV{{"url_origin", raw}}, nil), reasonInvalidValue)
		}
		cxCheckLine(t, cxRecord("source.verify", []cxKV{{"url_origin", `"` + strings.Repeat("a", 1025) + `"`}}, nil), reasonFieldTooLarge)

		// approval_id boundary 1..128
		cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"approval_id", `"A"`}}, nil), "")
		cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"approval_id", `"` + strings.Repeat("A", 128) + `"`}}, nil), "")
		cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"approval_id", `"` + strings.Repeat("A", 129) + `"`}}, nil), reasonInvalidValue)
		for _, raw := range []string{`""`, `"bad/id"`, `"bad id"`, `"bad!"`} {
			cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"approval_id", raw}}, nil), reasonInvalidValue)
		}

		// policy_version boundary 1..32
		cxCheckLine(t, cxRecord("consent.changed", []cxKV{{"policy_version", `"a"`}}, nil), "")
		cxCheckLine(t, cxRecord("consent.changed", []cxKV{{"policy_version", `"a` + strings.Repeat("b", 31) + `"`}}, nil), "")
		cxCheckLine(t, cxRecord("consent.changed", []cxKV{{"policy_version", `"a` + strings.Repeat("b", 32) + `"`}}, nil), reasonInvalidValue)
		for _, raw := range []string{`""`, `"V1"`, `".v1"`, `"v 1"`} {
			cxCheckLine(t, cxRecord("consent.changed", []cxKV{{"policy_version", raw}}, nil), reasonInvalidValue)
		}

		// commit 40/64 lowercase hex only
		cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"commit", `"` + strings.Repeat("a", 40) + `"`}}, nil), "")
		cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"commit", `"` + strings.Repeat("a", 64) + `"`}}, nil), "")
		for _, n := range []int{0, 39, 41, 63, 65} {
			cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"commit", `"` + strings.Repeat("a", n) + `"`}}, nil), reasonInvalidValue)
		}
		for _, raw := range []string{`"` + strings.Repeat("A", 40) + `"`, `"` + strings.Repeat("g", 40) + `"`, `""`} {
			cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"commit", raw}}, nil), reasonInvalidValue)
		}
		cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"commit", `1`}}, nil), reasonWrongType)

		// artifact_sha256 exactly 64 lowercase hex
		cxCheckLine(t, cxRecord("security.verification_failed", []cxKV{{"artifact_sha256", `"` + strings.Repeat("f", 64) + `"`}}, nil), "")
		for _, n := range []int{0, 63, 65} {
			cxCheckLine(t, cxRecord("security.verification_failed", []cxKV{{"artifact_sha256", `"` + strings.Repeat("f", n) + `"`}}, nil), reasonInvalidValue)
		}
		for _, raw := range []string{`"` + strings.Repeat("F", 64) + `"`, `"` + strings.Repeat("z", 64) + `"`} {
			cxCheckLine(t, cxRecord("security.verification_failed", []cxKV{{"artifact_sha256", raw}}, nil), reasonInvalidValue)
		}

		// package_base boundary 1..128 and allowed character class
		cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"package_base", `"a"`}}, nil), "")
		cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"package_base", `"@scope/pkg_name+1.2-x"`}}, nil), "")
		cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"package_base", `"` + strings.Repeat("p", 128) + `"`}}, nil), "")
		cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"package_base", `"` + strings.Repeat("p", 129) + `"`}}, nil), reasonInvalidValue)
		for _, raw := range []string{`""`, `"bad pkg"`, `"bad!"`, `"bad:pkg"`, `"bad\\pkg"`} {
			cxCheckLine(t, cxRecord("approval.changed", []cxKV{{"package_base", raw}}, nil), reasonInvalidValue)
		}

		// log_retained bool only
		cxCheckLine(t, cxRecord("build.start", []cxKV{{"log_retained", `true`}}, nil), "")
		cxCheckLine(t, cxRecord("build.start", []cxKV{{"log_retained", `false`}}, nil), "")
		for _, raw := range []string{`"false"`, `0`, `null`, `[]`} {
			cxCheckLine(t, cxRecord("build.start", []cxKV{{"log_retained", raw}}, nil), reasonWrongType)
		}

		// target_names array 1..16, each 1..128 regex
		items16 := make([]string, 16)
		for i := range items16 {
			items16[i] = cxJSONString("p" + itoaDecimal(i))
		}
		cxCheckLine(t, cxRecord("transaction.finish", []cxKV{{"target_names", `["pkg"]`}}, nil), "")
		cxCheckLine(t, cxRecord("transaction.finish", []cxKV{{"target_names", `["@scope/pkg_name+1.2-x"]`}}, nil), "")
		cxCheckLine(t, cxRecord("transaction.finish", []cxKV{{"target_names", `["` + strings.Repeat("p", 128) + `"]`}}, nil), "")
		cxCheckLine(t, cxRecord("transaction.finish", []cxKV{{"target_names", `["` + strings.Repeat("p", 129) + `"]`}}, nil), reasonInvalidValue)
		cxCheckLine(t, cxRecord("transaction.finish", []cxKV{{"target_names", `["pkg","bad name"]`}}, nil), reasonInvalidValue)
		cxCheckLine(t, cxRecord("transaction.finish", []cxKV{{"target_names", `[""]`}}, nil), reasonInvalidValue)
		cxCheckLine(t, cxRecord("transaction.finish", []cxKV{{"target_names", `[1]`}}, nil), reasonWrongType)
		cxCheckLine(t, cxRecord("transaction.finish", []cxKV{{"target_names", `["pkg",null]`}}, nil), reasonWrongType)
		cxCheckLine(t, cxRecord("transaction.finish", []cxKV{{"target_names", `["` + strings.Repeat("p", 1025) + `"]`}}, nil), reasonFieldTooLarge)
		cxCheckLine(t, cxRecord("transaction.finish", []cxKV{{"target_names", `[]`}}, nil), reasonInvalidValue)
		cxCheckLine(t, cxRecord("transaction.finish", []cxKV{{"target_names", `["p",` + strings.Join(items16, ",") + `]`}}, nil), reasonInvalidValue)
		cxCheckLine(t, cxRecord("transaction.finish", []cxKV{{"target_names", `null`}}, nil), reasonWrongType)
	})
}

// ---------------------------------------------------------------------------
// 3. Show ordering, limits, bounded lookahead, truncation, and cancellation.
// ---------------------------------------------------------------------------

func TestContractExtraShowLimitsLookaheadBoundaryAndCancellation(t *testing.T) {
	t.Run("numeric rotation ordering including 18-digit suffix", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		files := []struct {
			name string
			seq  int
		}{
			{"pscku.log.999", 3},
			{"pscku.log.100", 1},
			{"pscku.log.20", 2},
			{"pscku.log.10", 4},
			{"pscku.log.2", 5},
			{"pscku.log.1", 6},
			{"pscku.log", 7},
			{"pscku-audit.log.999", 8},
			{"pscku-audit.log", 9},
		}
		for _, f := range files {
			writeLog(t, logsDir, f.name, cxSeqLine(f.seq))
		}
		unknowns := []string{
			"pscku.log.0", "pscku.log.01", "pscku.log.0001",
			"pscku.log.1000000000000000000", "pscku.log.1.tmp",
		}
		for _, name := range unknowns {
			writeLog(t, logsDir, name, []byte("ignored"))
		}
		before := snapshotTree(t, base)
		rep := cxShowOK(t, context.Background(), logsDir, Limits{})
		assertTreeEqual(t, before, snapshotTree(t, base))

		type wantRec struct {
			stream Stream
			file   string
			line   int
			seq    uint64
		}
		wants := []wantRec{
			{StreamOperational, "pscku.log.999", 1, 3},
			{StreamOperational, "pscku.log.100", 1, 1},
			{StreamOperational, "pscku.log.20", 1, 2},
			{StreamOperational, "pscku.log.10", 1, 4},
			{StreamOperational, "pscku.log.2", 1, 5},
			{StreamOperational, "pscku.log.1", 1, 6},
			{StreamOperational, "pscku.log", 1, 7},
			{StreamAudit, "pscku-audit.log.999", 1, 8},
			{StreamAudit, "pscku-audit.log", 1, 9},
		}
		if len(rep.Records) != len(wants) {
			t.Fatalf("records = %d want %d", len(rep.Records), len(wants))
		}
		for i, w := range wants {
			r := rep.Records[i]
			if r.Stream != w.stream || r.File != w.file || r.Line != w.line || r.Record.Seq != w.seq {
				t.Fatalf("record[%d] = %+v want %+v", i, r, w)
			}
		}
		var wantBytes int64
		for _, f := range files {
			wantBytes += int64(len(cxSeqLine(f.seq)))
		}
		if rep.ReturnedRecords != len(wants) || rep.ReturnedBytes != wantBytes ||
			rep.ScannedEntries != len(files)+len(unknowns) ||
			rep.ScanLimit != MaxScanEntries || rep.MaxRecords != MaxShowRecords ||
			rep.MaxBytes != MaxShowBytes || rep.UnknownEntries != len(unknowns) ||
			rep.Truncated || !rep.Exists {
			t.Fatalf("report = %+v, wantBytes=%d", rep, wantBytes)
		}
	})

	t.Run("record limit stops before invalid or oversized next line", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			next []byte
		}{
			{"invalid next line", []byte("not valid json\n")},
			{"oversized next line", append(bytes.Repeat([]byte("x"), int(MaxRecordBytes)+64), '\n')},
		} {
			t.Run(tc.name, func(t *testing.T) {
				base, _, logsDir := makeLogsLayout(t, true)
				l1, l2 := cxSeqLine(1), cxSeqLine(2)
				writeLog(t, logsDir, "pscku.log", append(append(append([]byte{}, l1...), l2...), tc.next...))
				before := snapshotTree(t, base)
				rep := cxShowOK(t, context.Background(), logsDir, Limits{MaxShowRecords: 2})
				assertTreeEqual(t, before, snapshotTree(t, base))
				if !rep.Truncated || rep.ReturnedRecords != 2 || len(rep.Records) != 2 ||
					rep.ReturnedBytes != int64(len(l1)+len(l2)) ||
					rep.MaxRecords != 2 || rep.Records[0].Record.Seq != 1 || rep.Records[1].Record.Seq != 2 {
					t.Fatalf("report = %+v", rep)
				}
			})
		}
	})

	t.Run("record limit exact end and empty later file not opened", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		l1, l2 := cxSeqLine(1), cxSeqLine(2)
		writeLog(t, logsDir, "pscku.log", append(append([]byte{}, l1...), l2...))
		writeLog(t, logsDir, "pscku-audit.log", nil)
		baseOps := cache.DefaultFSOps()
		ops, sink := tracedOps(baseOps)
		before := snapshotTree(t, base)
		rep := cxShowOK(t, context.Background(), logsDir, Limits{MaxShowRecords: 2, FSOps: &ops})
		assertTreeEqual(t, before, snapshotTree(t, base))
		if rep.Truncated || rep.ReturnedRecords != 2 || rep.ReturnedBytes != int64(len(l1)+len(l2)) {
			t.Fatalf("exact record boundary = %+v", rep)
		}
		for _, c := range sink.snapshot() {
			if c.Op == "openat" && c.Path == "pscku-audit.log" && c.Flags&syscall.O_NONBLOCK != 0 {
				t.Fatalf("show opened later empty file content: %+v", c)
			}
			if c.Op == "read" && c.Path == "pscku-audit.log" {
				t.Fatalf("show read later empty file: %+v", c)
			}
		}
	})

	t.Run("byte limit exact fit and non-validating lookahead", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		l1, l2 := cxSeqLine(1), cxSeqLine(2)
		writeLog(t, logsDir, "pscku.log", append(append([]byte{}, l1...), l2...))
		before := snapshotTree(t, base)
		exact := int64(len(l1) + len(l2))
		rep := cxShowOK(t, context.Background(), logsDir, Limits{MaxShowBytes: exact})
		if rep.Truncated || rep.ReturnedRecords != 2 || rep.ReturnedBytes != exact {
			t.Fatalf("exact byte fit = %+v", rep)
		}
		rep = cxShowOK(t, context.Background(), logsDir, Limits{MaxShowBytes: exact - 1})
		if !rep.Truncated || rep.ReturnedRecords != 1 || rep.ReturnedBytes != int64(len(l1)) {
			t.Fatalf("one-byte short = %+v", rep)
		}
		assertTreeEqual(t, before, snapshotTree(t, base))
	})

	t.Run("invalid lookahead within record limit not validated at byte stop", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		l1 := cxSeqLine(1)
		bad2 := []byte("garbage not json\n")
		writeLog(t, logsDir, "pscku.log", append(append([]byte{}, l1...), bad2...))
		// The second line fits MaxRecordBytes but exceeds MaxShowBytes.
		rep := cxShowOK(t, context.Background(), logsDir, Limits{
			MaxShowBytes:   int64(len(l1) + len(bad2) - 1),
			MaxRecordBytes: MaxRecordBytes,
		})
		if !rep.Truncated || rep.ReturnedRecords != 1 || rep.ReturnedBytes != int64(len(l1)) {
			t.Fatalf("byte-limit lookahead report = %+v", rep)
		}
	})

	t.Run("oversized lookahead still record_too_large", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		l1 := cxSeqLine(1)
		maxRec := int64(len(l1) + 5)
		tooBig := append(bytes.Repeat([]byte("a"), int(maxRec)), '\n')
		writeLog(t, logsDir, "pscku.log", append(append([]byte{}, l1...), tooBig...))
		rep, err := Show(context.Background(), logsDir, Limits{
			MaxRecordBytes: maxRec,
			MaxShowBytes:   int64(len(l1)),
		})
		le := cxWantLogError(t, err, codeLogsCorrupt, opShow, reasonRecordTooLarge)
		if !reflect.DeepEqual(rep, ShowReport{}) {
			t.Fatalf("oversized lookahead returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{
			"operation": opShow, "stream": "operational", "file": "pscku.log",
			"line": 2, "reason": reasonRecordTooLarge,
		})
	})

	t.Run("maxRecordBytes exact boundary", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		l1 := cxSeqLine(1)
		writeLog(t, logsDir, "pscku.log", l1)
		before := snapshotTree(t, base)
		rep := cxShowOK(t, context.Background(), logsDir, Limits{MaxRecordBytes: int64(len(l1))})
		if rep.Truncated || rep.ReturnedRecords != 1 || rep.ReturnedBytes != int64(len(l1)) {
			t.Fatalf("exact record byte limit = %+v", rep)
		}
		rep, err := Show(context.Background(), logsDir, Limits{MaxRecordBytes: int64(len(l1)) - 1})
		le := cxWantLogError(t, err, codeLogsCorrupt, opShow, reasonRecordTooLarge)
		if !reflect.DeepEqual(rep, ShowReport{}) {
			t.Fatalf("one-byte-short record limit returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{
			"operation": opShow, "stream": "operational", "file": "pscku.log",
			"line": 1, "reason": reasonRecordTooLarge,
		})
		assertTreeEqual(t, before, snapshotTree(t, base))
	})

	t.Run("bounded lookahead total read bytes", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		line := cxSeqLine(100)
		lineLen := int64(len(line))
		var body bytes.Buffer
		for i := 0; i < 12; i++ {
			body.Write(cxSeqLine(100 + i))
		}
		writeLog(t, logsDir, "pscku.log", body.Bytes())
		maxBytes := 2*lineLen + 1
		maxRec := lineLen + 20
		var totalRead int64
		baseOps := cache.DefaultFSOps()
		origRead := baseOps.Read
		baseOps.Read = func(fd int, p []byte) (int, error) {
			n, err := origRead(fd, p)
			totalRead += int64(n)
			return n, err
		}
		rep := cxShowOK(t, context.Background(), logsDir, Limits{
			FSOps: &baseOps, MaxShowBytes: maxBytes, MaxRecordBytes: maxRec,
		})
		if !rep.Truncated || rep.ReturnedRecords != 2 || rep.ReturnedBytes > maxBytes {
			t.Fatalf("bounded lookahead report = %+v", rep)
		}
		if limit := maxBytes + maxRec + 1; totalRead > limit {
			t.Fatalf("show read %d bytes, allowed <= %d", totalRead, limit)
		}
	})

	t.Run("first invalid record respects numeric repair ordering", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		// .100 is inspected before .20 (numeric descending) and audit is later.
		writeLog(t, logsDir, "pscku.log.100", append(cxSeqLine(1),
			[]byte(cxRecord("app.start", []cxKV{{"path", `"x"`}}, nil)+"\n")...))
		writeLog(t, logsDir, "pscku.log.20", []byte("not json\n"))
		writeLog(t, logsDir, "pscku-audit.log", []byte("not json\n"))
		rep, err := Show(context.Background(), logsDir, Limits{})
		le := cxWantLogError(t, err, codeLogsCorrupt, opShow, reasonUnknownField)
		if !reflect.DeepEqual(rep, ShowReport{}) {
			t.Fatalf("first invalid returned partial data: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{
			"operation": opShow, "stream": "operational", "file": "pscku.log.100",
			"line": 2, "reason": reasonUnknownField,
		})
	})

	t.Run("present empty file yields non-nil records array", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", nil)
		rep := cxShowOK(t, context.Background(), logsDir, Limits{})
		if !rep.Exists || rep.Truncated || rep.ReturnedRecords != 0 || rep.Records == nil || len(rep.Records) != 0 {
			t.Fatalf("empty show report = %+v", rep)
		}
		data, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), `"records":[]`) {
			t.Fatalf("empty records did not marshal as []: %s", data)
		}
	})

	t.Run("cancel during directory scan zero content reads", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", cxSeqLine(1))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		baseOps := cache.DefaultFSOps()
		origReadDirent := baseOps.ReadDirent
		baseOps.ReadDirent = func(fd int, buf []byte) (int, error) {
			n, err := origReadDirent(fd, buf)
			cancel()
			return n, err
		}
		ops, sink := tracedOps(baseOps)
		before := snapshotTree(t, base)
		rep, err := Show(ctx, logsDir, Limits{FSOps: &ops})
		le := cxWantLogError(t, err, codeCancelled, opShow, reasonContextCancel)
		if !reflect.DeepEqual(rep, ShowReport{}) {
			t.Fatalf("cancelled scan returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opShow, "reason": reasonContextCancel})
		if n := cxTraceOpCount(sink, "read"); n != 0 {
			t.Fatalf("cancelled scan issued %d content reads", n)
		}
		assertTreeEqual(t, before, snapshotTree(t, base))
	})

	t.Run("cancel on first file close before opening second", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log.2", cxSeqLine(2))
		writeLog(t, logsDir, "pscku.log.1", cxSeqLine(1))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		baseOps := cache.DefaultFSOps()
		origOpen := baseOps.OpenAt
		origClose := baseOps.Close
		contentFDs := map[int]bool{}
		baseOps.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
			fd, err := origOpen(dirfd, name, flags, mode)
			if err == nil && flags&syscall.O_NONBLOCK != 0 && name != "logs" {
				contentFDs[fd] = true
			}
			return fd, err
		}
		cancelled := false
		baseOps.Close = func(fd int) error {
			if contentFDs[fd] && !cancelled {
				cancelled = true
				cancel()
			}
			return origClose(fd)
		}
		ops, sink := tracedOps(baseOps)
		rep, err := Show(ctx, logsDir, Limits{FSOps: &ops})
		le := cxWantLogError(t, err, codeCancelled, opShow, reasonContextCancel)
		if !reflect.DeepEqual(rep, ShowReport{}) {
			t.Fatalf("cancel close returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opShow, "reason": reasonContextCancel})
		openedSecond := false
		for _, c := range sink.snapshot() {
			if c.Op == "openat" && c.Path == "pscku.log.1" && c.Flags&syscall.O_NONBLOCK != 0 {
				openedSecond = true
			}
		}
		if openedSecond {
			t.Fatalf("show opened second file after cancellation")
		}
	})
}

// ---------------------------------------------------------------------------
// 4. Scan 1024/1025 raw truncation across operations and synthetic dirents.
// ---------------------------------------------------------------------------

func cxMakeDirentRecord(name string, ino uint64) []byte {
	need := 19 + len(name) + 1
	reclen := (need + 7) &^ 7
	buf := make([]byte, reclen)
	binary.NativeEndian.PutUint64(buf[0:8], ino)
	binary.NativeEndian.PutUint64(buf[8:16], ino+1)
	binary.NativeEndian.PutUint16(buf[16:18], uint16(reclen))
	buf[18] = 8 // DT_REG
	copy(buf[19:], name)
	return buf
}

func cxStreamingDirents(records [][]byte, firstEINTR bool) (*cache.FSOps, *int) {
	calls := 0
	idx := 0
	base := cache.DefaultFSOps()
	base.ReadDirent = func(fd int, buf []byte) (int, error) {
		calls++
		if firstEINTR && calls == 1 {
			return 0, syscall.EINTR
		}
		if idx >= len(records) {
			return 0, io.EOF
		}
		rec := records[idx]
		if len(rec) > len(buf) {
			return 0, syscall.EINVAL
		}
		copy(buf, rec)
		idx++
		return len(rec), nil
	}
	return &base, &calls
}

func cxDirentRecords(names []string, withDots bool) [][]byte {
	out := make([][]byte, 0, len(names)+2)
	ino := uint64(100)
	if withDots {
		out = append(out, cxMakeDirentRecord(".", ino), cxMakeDirentRecord("..", ino+1))
		ino += 2
	}
	for _, n := range names {
		out = append(out, cxMakeDirentRecord(n, ino))
		ino++
	}
	return out
}

func TestContractExtraScanBoundariesAndRawTruncation(t *testing.T) {
	t.Run("streaming dirents 1024 completed and sorted", func(t *testing.T) {
		names := make([]string, 1024)
		for i := range names {
			names[i] = "n" + itoaDecimal(i)
		}
		// Supply in reverse order to prove returned ordering is sorted.
		raw := make([]string, len(names))
		for i := range names {
			raw[i] = names[len(names)-1-i]
		}
		records := cxDirentRecords(raw, true)
		ops, calls := cxStreamingDirents(records, false)
		got, truncated, lerr := readDirNamesBounded(context.Background(), &fsRunner{ops: *ops}, 0, MaxScanEntries, opStatus)
		if lerr != nil {
			t.Fatalf("readDirNamesBounded: %+v", lerr)
		}
		if truncated || len(got) != 1024 {
			t.Fatalf("len=%d truncated=%v", len(got), truncated)
		}
		wantSorted := append([]string{}, names...)
		sort.Strings(wantSorted)
		for i := range wantSorted {
			if got[i] != wantSorted[i] {
				t.Fatalf("name[%d] = %q want %q", i, got[i], wantSorted[i])
			}
		}
		if *calls != 2+1024+1 {
			t.Fatalf("ReadDirent calls = %d, want 1027 (dots + names + EOF)", *calls)
		}
	})

	t.Run("streaming dirents 1025 overflow stops without further reads", func(t *testing.T) {
		all := make([]string, 1100)
		for i := range all {
			all[i] = "n" + itoaDecimal(i)
		}
		records := cxDirentRecords(all, true)
		ops, calls := cxStreamingDirents(records, false)
		got, truncated, lerr := readDirNamesBounded(context.Background(), &fsRunner{ops: *ops}, 0, MaxScanEntries, opStatus)
		if lerr != nil {
			t.Fatalf("readDirNamesBounded: %+v", lerr)
		}
		if !truncated || len(got) != 1024 {
			t.Fatalf("len=%d truncated=%v", len(got), truncated)
		}
		wantSorted := append([]string{}, all[:1024]...)
		sort.Strings(wantSorted)
		for i := range wantSorted {
			if got[i] != wantSorted[i] {
				t.Fatalf("name[%d] = %q want %q", i, got[i], wantSorted[i])
			}
		}
		if *calls != 2+1024+1 {
			t.Fatalf("ReadDirent calls = %d, want 1027 (stopped after 1025th named entry)", *calls)
		}
	})

	t.Run("streaming dirents EINTR retry and lower limit", func(t *testing.T) {
		records := cxDirentRecords([]string{"b", "a"}, false)
		ops, calls := cxStreamingDirents(records, true)
		got, truncated, lerr := readDirNamesBounded(context.Background(), &fsRunner{ops: *ops}, 0, MaxScanEntries, opStatus)
		if lerr != nil || truncated || len(got) != 2 || got[0] != "a" || got[1] != "b" {
			t.Fatalf("EINTR result = %v trunc=%v err=%+v", got, truncated, lerr)
		}
		if *calls != 1+2+1 {
			t.Fatalf("EINTR calls = %d want 4", *calls)
		}
		// Lower limit honored in the same streaming way.
		records = cxDirentRecords([]string{"a0", "a1", "a2", "a3", "a4"}, false)
		ops, calls = cxStreamingDirents(records, false)
		got, truncated, lerr = readDirNamesBounded(context.Background(), &fsRunner{ops: *ops}, 0, 3, opStatus)
		if lerr != nil || !truncated || len(got) != 3 || got[2] != "a2" {
			t.Fatalf("lower limit result = %v trunc=%v err=%+v", got, truncated, lerr)
		}
		if *calls != 4 {
			t.Fatalf("lower limit calls = %d want 4", *calls)
		}
	})

	t.Run("malformed dirent maps to io.error", func(t *testing.T) {
		base := cache.DefaultFSOps()
		base.ReadDirent = func(fd int, buf []byte) (int, error) {
			return 10, nil
		}
		_, _, lerr := readDirNamesBounded(context.Background(), &fsRunner{ops: base}, 0, MaxScanEntries, opStatus)
		if lerr == nil || lerr.Code != codeIOError || lerr.Operation != opStatus {
			t.Fatalf("error = %+v, want io.error opStatus", lerr)
		}
		cxAssertDetails(t, lerr, map[string]any{"operation": opStatus})
	})

	t.Run("real directory 1024 boundary all operations and 1025 truncation", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		writeLock(t, logsDir, "pscku.log.lock")
		writeLock(t, logsDir, "pscku-audit.log.lock")
		for i := 0; i < 1022; i++ {
			writeFileMode(t, filepath.Join(logsDir, "u"+pad4(i)), nil, 0o600)
		}

		before := snapshotTree(t, base)
		st := cxStatusOK(t, context.Background(), logsDir, Limits{})
		if !st.Exists || st.Truncated || st.ScannedEntries != 1024 || st.ScanLimit != MaxScanEntries ||
			st.UnknownEntries != 1022 || st.Streams.Operational.ActiveExists ||
			st.Streams.Operational.RotatedFiles != 0 || !st.Streams.Operational.LockExists ||
			st.Streams.Audit.ActiveExists || !st.Streams.Audit.LockExists {
			t.Fatalf("status 1024 = %+v", st)
		}
		assertTreeEqual(t, before, snapshotTree(t, base))

		sh := cxShowOK(t, context.Background(), logsDir, Limits{})
		if !sh.Exists || sh.Truncated || sh.ScannedEntries != 1024 || sh.UnknownEntries != 1022 ||
			sh.ReturnedRecords != 0 || sh.ReturnedBytes != 0 || sh.Records == nil {
			t.Fatalf("show 1024 = %+v", sh)
		}
		assertTreeEqual(t, before, snapshotTree(t, base))

		p := cxPreviewOK(t, logsDir, Limits{})
		if !p.Exists || p.Summary != (PurgeSummary{UnknownEntriesPreserved: 1022}) {
			t.Fatalf("preview 1024 = %+v", p)
		}
		assertTreeEqual(t, before, snapshotTree(t, base))

		rep, err := Purge(context.Background(), logsDir, Limits{}, &p)
		if err != nil {
			t.Fatalf("purge 1024: %v", err)
		}
		if !rep.Exists || rep.DryRun || rep.Summary != (PurgeSummary{UnknownEntriesPreserved: 1022}) {
			t.Fatalf("purge 1024 report = %+v", rep)
		}
		assertTreeEqual(t, before, snapshotTree(t, base))

		// Add a 1025th named entry -> truncation for status/show/preview.
		writeFileMode(t, filepath.Join(logsDir, "u"+pad4(1022)), nil, 0o600)
		before = snapshotTree(t, base)
		st = cxStatusOK(t, context.Background(), logsDir, Limits{})
		if !st.Exists || !st.Truncated || st.ScannedEntries != 1024 ||
			(st.UnknownEntries != 1022 && st.UnknownEntries != 1023) {
			t.Fatalf("status 1025 = %+v", st)
		}
		assertTreeEqual(t, before, snapshotTree(t, base))

		shRep, err := Show(context.Background(), logsDir, Limits{})
		le := cxWantLogError(t, err, codeLogsCorrupt, opShow, reasonScanLimit)
		if !reflect.DeepEqual(shRep, ShowReport{}) {
			t.Fatalf("show 1025 returned data: %+v", shRep)
		}
		cxAssertDetails(t, le, map[string]any{
			"operation": opShow, "stream": nil, "file": nil, "line": 0, "reason": reasonScanLimit,
		})

		pRep, err := PreviewPurge(context.Background(), logsDir, Limits{})
		le = cxWantLogError(t, err, codeLogsCorrupt, opPurge, reasonScanLimit)
		if !reflect.DeepEqual(pRep, PurgePreview{}) {
			t.Fatalf("preview 1025 returned data: %+v", pRep)
		}
		cxAssertDetails(t, le, map[string]any{
			"operation": opPurge, "stream": nil, "file": nil, "line": 0, "reason": reasonScanLimit,
		})
		assertTreeEqual(t, before, snapshotTree(t, base))

		// Under-lock rescan overflow on a previously valid preview is plan_changed.
		prep, err := Purge(context.Background(), logsDir, Limits{}, &p)
		le = cxWantLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		if !reflect.DeepEqual(prep, PurgeReport{}) {
			t.Fatalf("under-lock scan overflow returned report: %+v", prep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		assertTreeEqual(t, before, snapshotTree(t, base))
	})
}

// ---------------------------------------------------------------------------
// Purge helpers.
// ---------------------------------------------------------------------------

func cxPurgeLayout(t *testing.T) (base, logsDir string) {
	t.Helper()
	base, _, logsDir = makeLogsLayout(t, true)
	writeLog(t, logsDir, "pscku.log.2", []byte("0123456789abcdefghij")) // 20 bytes
	writeLog(t, logsDir, "pscku.log.1", []byte("abcdefghijklmno"))      // 15 bytes
	writeLog(t, logsDir, "pscku-audit.log", []byte("auditdata01"))      // 11 bytes
	writeLock(t, logsDir, "pscku.log.lock")
	writeLock(t, logsDir, "pscku-audit.log.lock")
	writeFileMode(t, filepath.Join(logsDir, "keep.txt"), []byte("keep"), 0o600)
	return base, logsDir
}

func cxAssertRetained(t *testing.T, before, after map[string]typeTreeEntry, removed map[string]bool) {
	t.Helper()
	for rel, b := range before {
		if removed[rel] {
			if _, ok := after[rel]; ok {
				t.Fatalf("removed path %s still exists", rel)
			}
			continue
		}
		a, ok := after[rel]
		if !ok {
			t.Fatalf("retained path %s disappeared", rel)
		}
		if b.Kind != a.Kind || b.Mode != a.Mode || b.UID != a.UID || b.GID != a.GID || b.Nlink != a.Nlink {
			t.Fatalf("retained path %s metadata changed: before=%+v after=%+v", rel, b, a)
		}
		if b.Kind != "dir" {
			if b.Size != a.Size || b.Digest != a.Digest || b.Target != a.Target || b.Mtime != a.Mtime {
				t.Fatalf("retained path %s content changed: before=%+v after=%+v", rel, b, a)
			}
		}
	}
	for rel := range after {
		if _, ok := before[rel]; !ok {
			t.Fatalf("unexpected new path %s", rel)
		}
	}
}

func cxAssertTreeAllowingNew(t *testing.T, before, after map[string]typeTreeEntry, allowedNew map[string]bool) {
	t.Helper()
	for rel, b := range before {
		a, ok := after[rel]
		if !ok {
			t.Fatalf("retained path %s disappeared", rel)
		}
		if b.Kind != a.Kind || b.Mode != a.Mode || b.UID != a.UID || b.GID != a.GID || b.Nlink != a.Nlink {
			t.Fatalf("retained path %s metadata changed: before=%+v after=%+v", rel, b, a)
		}
		if b.Kind != "dir" && (b.Size != a.Size || b.Digest != a.Digest || b.Target != a.Target || b.Mtime != a.Mtime) {
			t.Fatalf("retained path %s content changed: before=%+v after=%+v", rel, b, a)
		}
	}
	for rel := range after {
		if _, ok := before[rel]; ok {
			continue
		}
		if !allowedNew[rel] {
			t.Fatalf("unexpected new path %s", rel)
		}
	}
}

func cxHoldFlock(t *testing.T, path string) func() {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open lock %s: %v", path, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		t.Fatalf("flock %s: %v", path, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
}

func cxCanFlockNow(t *testing.T, path string) bool {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open lock %s: %v", path, err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return false
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return true
}

// ---------------------------------------------------------------------------
// 5. Purge pre-first-unlink plan_changed plans issue zero unlinks.
// ---------------------------------------------------------------------------

func TestContractExtraPurgePreFirstUnlinkPlanChanged(t *testing.T) {
	t.Run("under-lock directory swap", func(t *testing.T) {
		base, psckuDir, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log.2", []byte("0123456789abcdefghij"))
		writeLog(t, logsDir, "pscku.log.1", []byte("abcdefghijklmno"))
		preview := cxPreviewOK(t, logsDir, Limits{})

		baseOps := cache.DefaultFSOps()
		origFlock := baseOps.Flock
		swapped := false
		oldDir := filepath.Join(psckuDir, "logs-old")
		baseOps.Flock = func(fd int, how int) error {
			err := origFlock(fd, how)
			if err == nil && how&syscall.LOCK_EX != 0 && !swapped {
				swapped = true
				if rerr := os.Rename(logsDir, oldDir); rerr != nil {
					t.Fatalf("rename logs dir: %v", rerr)
				}
				mkdirPrivateT(t, logsDir)
				writeFileMode(t, filepath.Join(logsDir, "sentinel.txt"), []byte("new-tree"), 0o600)
			}
			return err
		}
		ops, sink := tracedOps(baseOps)
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
		le := cxWantLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("under-lock swap returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		if !swapped {
			t.Fatalf("swap hook never ran")
		}
		if n := cxTraceOpCount(sink, "unlinkat"); n != 0 {
			t.Fatalf("under-lock swap issued %d unlinks", n)
		}
		// New directory is untouched and never locked.
		if data, err := os.ReadFile(filepath.Join(logsDir, "sentinel.txt")); err != nil || string(data) != "new-tree" {
			t.Fatalf("new dir sentinel = %q, %v", data, err)
		}
		for _, name := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
			if _, err := os.Lstat(filepath.Join(logsDir, name)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("new dir has unexpected lock %s: %v", name, err)
			}
		}
		// Original tree leaves and newly created locks persist; locks were released.
		for _, name := range []string{"pscku.log.2", "pscku.log.1"} {
			if _, err := os.Lstat(filepath.Join(oldDir, name)); err != nil {
				t.Fatalf("old dir leaf %s missing: %v", name, err)
			}
		}
		for _, name := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
			p := filepath.Join(oldDir, name)
			fi, err := os.Lstat(p)
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("old dir created lock %s = %v, %v", name, fi, err)
			}
			if !cxCanFlockNow(t, p) {
				t.Fatalf("lock %s was not released", name)
			}
		}
		_ = base
	})

	t.Run("new recognized log appears under lock", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("abcde"))
		preview := cxPreviewOK(t, logsDir, Limits{})

		baseOps := cache.DefaultFSOps()
		origFlock := baseOps.Flock
		injected := false
		baseOps.Flock = func(fd int, how int) error {
			err := origFlock(fd, how)
			if err == nil && how&syscall.LOCK_EX != 0 && !injected {
				injected = true
				p := filepath.Join(logsDir, "pscku.log.9")
				if werr := os.WriteFile(p, []byte("newleaf"), 0o600); werr != nil {
					t.Fatalf("write new leaf: %v", werr)
				}
				if cerr := os.Chmod(p, 0o600); cerr != nil {
					t.Fatal(cerr)
				}
			}
			return err
		}
		ops, sink := tracedOps(baseOps)
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
		le := cxWantLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("new recognized log returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		if !injected {
			t.Fatalf("injection hook never ran")
		}
		if n := cxTraceOpCount(sink, "unlinkat"); n != 0 {
			t.Fatalf("new recognized log drift issued %d unlinks", n)
		}
		if data, err := os.ReadFile(filepath.Join(logsDir, "pscku.log")); err != nil || string(data) != "abcde" {
			t.Fatalf("planned leaf changed: %q, %v", data, err)
		}
		if data, err := os.ReadFile(filepath.Join(logsDir, "pscku.log.9")); err != nil || string(data) != "newleaf" {
			t.Fatalf("new recognized leaf changed: %q, %v", data, err)
		}
		for _, name := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
			p := filepath.Join(logsDir, name)
			fi, err := os.Lstat(p)
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("created lock %s = %v, %v", name, fi, err)
			}
			if !cxCanFlockNow(t, p) {
				t.Fatalf("created lock %s not released", name)
			}
		}
	})

	t.Run("existing lock replaced after preview is plan_changed", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("abcde"))
		writeFileMode(t, filepath.Join(logsDir, "pscku.log.lock"), []byte("old"), 0o600)
		writeLock(t, logsDir, "pscku-audit.log.lock")
		preview := cxPreviewOK(t, logsDir, Limits{})

		lockPath := filepath.Join(logsDir, "pscku.log.lock")
		// Keep the original inode allocated so the replacement cannot reuse it.
		oldLock, err := os.Open(lockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer oldLock.Close()
		if err := os.Remove(lockPath); err != nil {
			t.Fatal(err)
		}
		writeFileMode(t, lockPath, []byte("new"), 0o600)
		before := snapshotTree(t, logsDir)
		ops, sink := tracedOps(cache.DefaultFSOps())
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
		le := cxWantLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("replaced lock returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		if n := cxTraceOpCount(sink, "unlinkat"); n != 0 {
			t.Fatalf("replaced lock issued %d unlinks", n)
		}
		assertTreeEqual(t, before, snapshotTree(t, logsDir))
	})

	t.Run("existing lock becomes unsafe after preview", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("abcde"))
		writeLock(t, logsDir, "pscku.log.lock")
		writeLock(t, logsDir, "pscku-audit.log.lock")
		preview := cxPreviewOK(t, logsDir, Limits{})

		lockPath := filepath.Join(logsDir, "pscku.log.lock")
		if err := os.Chmod(lockPath, 0o644); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, logsDir)
		ops, sink := tracedOps(cache.DefaultFSOps())
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
		le := cxWantLogError(t, err, codeEnvironmentPermission, opPurge, reasonLockUnsafe)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("unsafe lock returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonLockUnsafe})
		if n := cxTraceOpCount(sink, "unlinkat"); n != 0 {
			t.Fatalf("unsafe lock issued %d unlinks", n)
		}
		assertTreeEqual(t, before, snapshotTree(t, logsDir))
	})

	t.Run("planned leaf hardlinked after preview", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("abcde"))
		writeLock(t, logsDir, "pscku.log.lock")
		writeLock(t, logsDir, "pscku-audit.log.lock")
		preview := cxPreviewOK(t, logsDir, Limits{})

		if err := os.Link(filepath.Join(logsDir, "pscku.log"), filepath.Join(logsDir, "extra-hardlink")); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, logsDir)
		ops, sink := tracedOps(cache.DefaultFSOps())
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
		le := cxWantLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("hardlink drift returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		if n := cxTraceOpCount(sink, "unlinkat"); n != 0 {
			t.Fatalf("hardlink drift issued %d unlinks", n)
		}
		assertTreeEqual(t, before, snapshotTree(t, logsDir))
	})
}

// ---------------------------------------------------------------------------
// 6. Purge post-first-unlink faults, drift, cancellation, partial progress.
// ---------------------------------------------------------------------------

func TestContractExtraPurgePostFirstUnlinkFaultsAndProgress(t *testing.T) {
	t.Run("read failure on second leaf stops after first removal", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		ops := failRead(cache.DefaultFSOps(), syscall.EIO, 1)
		opsTraced, sink := tracedOps(ops)
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := cxWantLogError(t, err, codeIOError, opPurge, "")
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("read failure returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge})
		if n := cxTraceOpCount(sink, "unlinkat"); n != 1 {
			t.Fatalf("unlink calls = %d, want 1", n)
		}
		removed := map[string]bool{"pscku.log.2": true}
		cxAssertRetained(t, before, snapshotTree(t, logsDir), removed)
	})

	t.Run("fsync failure on second leaf stops further unlinks", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		ops := failFsyncDir(cache.DefaultFSOps(), syscall.EIO, 1)
		opsTraced, sink := tracedOps(ops)
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := cxWantLogError(t, err, codeIOError, opPurge, "")
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("fsync failure returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge})
		if u, f := cxTraceOpCount(sink, "unlinkat"), cxTraceOpCount(sink, "fsyncdir"); u != 2 || f != 2 {
			t.Fatalf("unlink/fsync = %d/%d, want 2/2", u, f)
		}
		removed := map[string]bool{"pscku.log.2": true, "pscku.log.1": true}
		cxAssertRetained(t, before, snapshotTree(t, logsDir), removed)
	})

	t.Run("open ENOENT before execution unlink counted vanished", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		opsBase := cache.DefaultFSOps()
		origOpen := opsBase.OpenAt
		opsBase.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
			if name == "pscku.log.2" && flags&syscall.O_NONBLOCK != 0 {
				_ = os.Remove(filepath.Join(logsDir, name))
			}
			return origOpen(dirfd, name, flags, mode)
		}
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsBase}, &preview)
		if err != nil {
			t.Fatalf("purge open-vanished: %v", err)
		}
		want := PurgeSummary{
			OperationalFiles: 1, OperationalBytes: 15,
			AuditFiles: 1, AuditBytes: 11,
			TotalFiles: 2, TotalBytes: 26,
			VanishedFiles: 1, VanishedBytes: 20,
			UnknownEntriesPreserved: 1,
		}
		if rep.DryRun || !rep.Exists || rep.Summary != want {
			t.Fatalf("vanished summary = %+v, want %+v", rep.Summary, want)
		}
		removed := map[string]bool{"pscku.log.2": true, "pscku.log.1": true, "pscku-audit.log": true}
		cxAssertRetained(t, before, snapshotTree(t, logsDir), removed)
	})

	t.Run("open ENOENT after first unlink counted vanished", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		opsBase := cache.DefaultFSOps()
		origOpen := opsBase.OpenAt
		opsBase.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
			if name == "pscku.log.1" && flags&syscall.O_NONBLOCK != 0 {
				_ = os.Remove(filepath.Join(logsDir, name))
			}
			return origOpen(dirfd, name, flags, mode)
		}
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsBase}, &preview)
		if err != nil {
			t.Fatalf("purge post-first vanished: %v", err)
		}
		want := PurgeSummary{
			OperationalFiles: 1, OperationalBytes: 20,
			AuditFiles: 1, AuditBytes: 11,
			TotalFiles: 2, TotalBytes: 31,
			VanishedFiles: 1, VanishedBytes: 15,
			UnknownEntriesPreserved: 1,
		}
		if rep.Summary != want {
			t.Fatalf("post-first vanished summary = %+v, want %+v", rep.Summary, want)
		}
		removed := map[string]bool{"pscku.log.2": true, "pscku.log.1": true, "pscku-audit.log": true}
		cxAssertRetained(t, before, snapshotTree(t, logsDir), removed)
	})

	t.Run("mode drift on later leaf after first unlink", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		opsBase := cache.DefaultFSOps()
		ops := afterUnlink(opsBase, "pscku.log.2", func() {
			if err := os.Chmod(filepath.Join(logsDir, "pscku.log.1"), 0o644); err != nil {
				t.Errorf("chmod later leaf: %v", err)
			}
		})
		opsTraced, sink := tracedOps(ops)
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := cxWantLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("mode drift returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		if n := cxTraceOpCount(sink, "unlinkat"); n != 1 {
			t.Fatalf("mode drift unlink calls = %d, want 1", n)
		}
		removed := map[string]bool{"pscku.log.2": true}
		after := snapshotTree(t, logsDir)
		if after["pscku.log.1"].Mode&0o777 != 0o644 {
			t.Fatalf("later leaf mode = %o, want 0644", after["pscku.log.1"].Mode&0o777)
		}
		// Remove the intentionally changed mode from the unchanged check by
		// asserting all other retained entries match.
		for rel, b := range before {
			if removed[rel] || rel == "pscku.log.1" {
				continue
			}
			a, ok := after[rel]
			if !ok {
				t.Fatalf("retained %s disappeared", rel)
			}
			if b.Kind != a.Kind || b.Mode != a.Mode || b.Digest != a.Digest && b.Kind != "dir" {
				t.Fatalf("retained %s changed: %+v -> %+v", rel, b, a)
			}
		}
	})

	t.Run("symlink swap on later leaf after first unlink", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		opsBase := cache.DefaultFSOps()
		ops := afterUnlink(opsBase, "pscku.log.2", func() {
			p := filepath.Join(logsDir, "pscku.log.1")
			_ = os.Remove(p)
			if err := os.Symlink("keep.txt", p); err != nil {
				t.Errorf("symlink swap: %v", err)
			}
		})
		opsTraced, sink := tracedOps(ops)
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := cxWantLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("symlink swap returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		if n := cxTraceOpCount(sink, "unlinkat"); n != 1 {
			t.Fatalf("symlink swap unlink calls = %d, want 1", n)
		}
		if fi, err := os.Lstat(filepath.Join(logsDir, "pscku.log.1")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("later leaf symlink not preserved: %v, %v", fi, err)
		}
		if data, err := os.ReadFile(filepath.Join(logsDir, "keep.txt")); err != nil || string(data) != "keep" {
			t.Fatalf("symlink target changed: %q, %v", data, err)
		}
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku-audit.log")); err != nil {
			t.Fatalf("audit leaf should remain: %v", err)
		}
		_ = before
	})

	t.Run("new recognized file during deletion untouched", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		opsBase := cache.DefaultFSOps()
		newPath := filepath.Join(logsDir, "pscku.log.9")
		ops := afterUnlink(opsBase, "pscku.log.2", func() {
			if err := os.WriteFile(newPath, []byte("newleaf"), 0o600); err != nil {
				t.Errorf("write new leaf: %v", err)
			}
			if err := os.Chmod(newPath, 0o600); err != nil {
				t.Errorf("chmod new leaf: %v", err)
			}
		})
		opsTraced, sink := tracedOps(ops)
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		if err != nil {
			t.Fatalf("purge with new file: %v", err)
		}
		want := PurgeSummary{
			OperationalFiles: 2, OperationalBytes: 35,
			AuditFiles: 1, AuditBytes: 11,
			TotalFiles: 3, TotalBytes: 46,
			UnknownEntriesPreserved: 1,
		}
		if rep.Summary != want {
			t.Fatalf("summary = %+v, want %+v", rep.Summary, want)
		}
		if n := cxTraceOpCount(sink, "unlinkat"); n != 3 {
			t.Fatalf("unlink calls = %d, want 3", n)
		}
		if data, err := os.ReadFile(newPath); err != nil || string(data) != "newleaf" {
			t.Fatalf("new recognized leaf was altered: %q, %v", data, err)
		}
		removed := map[string]bool{"pscku.log.2": true, "pscku.log.1": true, "pscku-audit.log": true}
		after := snapshotTree(t, logsDir)
		for rel, b := range before {
			if removed[rel] {
				continue
			}
			a, ok := after[rel]
			if !ok {
				t.Fatalf("retained %s disappeared", rel)
			}
			if b.Kind != a.Kind || b.Mode != a.Mode || b.Digest != a.Digest && b.Kind != "dir" {
				t.Fatalf("retained %s changed", rel)
			}
		}
	})

	t.Run("context cancel during second leaf read", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		opsBase := cache.DefaultFSOps()
		origRead := opsBase.Read
		reads := 0
		opsBase.Read = func(fd int, p []byte) (int, error) {
			reads++
			if reads == 2 {
				cancel()
			}
			return origRead(fd, p)
		}
		opsTraced, sink := tracedOps(opsBase)
		rep, err := Purge(ctx, logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := cxWantLogError(t, err, codeCancelled, opPurge, reasonContextCancel)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("cancel during read returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonContextCancel})
		if n := cxTraceOpCount(sink, "unlinkat"); n != 1 {
			t.Fatalf("cancel unlink calls = %d, want 1", n)
		}
		for _, name := range []string{"pscku.log.1", "pscku-audit.log", "keep.txt"} {
			if _, err := os.Lstat(filepath.Join(logsDir, name)); err != nil {
				t.Fatalf("post-cancel %s disappeared: %v", name, err)
			}
		}
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.2")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("first leaf not removed before cancel: %v", err)
		}
	})

	t.Run("unlink failure on first leaf zero removals", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		ops := failUnlinkAt(cache.DefaultFSOps(), "", syscall.EIO, 0)
		opsTraced, sink := tracedOps(ops)
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := cxWantLogError(t, err, codeIOError, opPurge, "")
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("first unlink failure returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge})
		if u, f := cxTraceOpCount(sink, "unlinkat"), cxTraceOpCount(sink, "fsyncdir"); u != 1 || f != 0 {
			t.Fatalf("unlink/fsync = %d/%d, want 1/0", u, f)
		}
		assertTreeEqual(t, before, snapshotTree(t, logsDir))
	})

	t.Run("budget exhaustion after first unlink stops further work", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		ops := cache.DefaultFSOps()
		opsTraced, sink := tracedOps(ops)
		// Limit 25: first leaf is 20 bytes and is removed; second leaf 15
		// exceeds remaining budget 5 before read/unlink.
		rep, err := Purge(context.Background(), logsDir, Limits{PurgeMaxRevalidateBytes: 25, FSOps: &opsTraced}, &preview)
		le := cxWantLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("under-lock budget exhaustion returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		if u, r := cxTraceOpCount(sink, "unlinkat"), cxTraceOpCount(sink, "read"); u != 1 || r != 1 {
			t.Fatalf("unlink/read = %d/%d, want 1/1", u, r)
		}
		removed := map[string]bool{"pscku.log.2": true}
		cxAssertRetained(t, before, snapshotTree(t, logsDir), removed)
	})

	t.Run("budget exhaustion before first unlink reads nothing or unlinks", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		ops := cache.DefaultFSOps()
		opsTraced, sink := tracedOps(ops)
		rep, err := Purge(context.Background(), logsDir, Limits{PurgeMaxRevalidateBytes: 10, FSOps: &opsTraced}, &preview)
		le := cxWantLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("pre-unlink budget exhaustion returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		if u, r := cxTraceOpCount(sink, "unlinkat"), cxTraceOpCount(sink, "read"); u != 0 || r != 0 {
			t.Fatalf("unlink/read = %d/%d, want 0/0", u, r)
		}
		assertTreeEqual(t, before, snapshotTree(t, logsDir))
	})
}

// ---------------------------------------------------------------------------
// 7. Purge locks, creation counts/order/release, busy/cancel, budgets, opacity.
// ---------------------------------------------------------------------------

func cxSparseLog(t *testing.T, logsDir, name string, size int64) {
	t.Helper()
	p := filepath.Join(logsDir, name)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("create sparse log %s: %v", p, err)
	}
	if err := f.Truncate(size); err != nil {
		_ = f.Close()
		t.Fatalf("truncate %s to %d: %v", p, size, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		t.Fatalf("chmod sparse log: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close sparse log: %v", err)
	}
}

func TestContractExtraPurgeLocksBudgetsAndOpaquePreview(t *testing.T) {
	t.Run("lock creation counts and acquire/release order", func(t *testing.T) {
		cases := []struct {
			name               string
			opExists, auExists bool
			wantCreate         int
		}{
			{"none creates two", false, false, 2},
			{"operational only creates one", true, false, 1},
			{"audit only creates one", false, true, 1},
			{"both exist creates zero", true, true, 0},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				base, _, logsDir := makeLogsLayout(t, true)
				writeLog(t, logsDir, "pscku.log", []byte("abcde"))
				writeFileMode(t, filepath.Join(logsDir, "keep.txt"), []byte("keep"), 0o600)
				opPath := filepath.Join(logsDir, "pscku.log.lock")
				auPath := filepath.Join(logsDir, "pscku-audit.log.lock")
				if tc.opExists {
					writeFileMode(t, opPath, []byte("op-lock-content"), 0o600)
				}
				if tc.auExists {
					writeFileMode(t, auPath, []byte("audit-lock-content"), 0o600)
				}
				before := snapshotTree(t, base)

				preview := cxPreviewOK(t, logsDir, Limits{})
				if !preview.Exists || preview.Summary != (PurgeSummary{
					OperationalFiles: 1, OperationalBytes: 5,
					TotalFiles: 1, TotalBytes: 5, UnknownEntriesPreserved: 1,
				}) || preview.Summary.LocksCreated != 0 {
					t.Fatalf("preview = %+v", preview)
				}
				if !tc.opExists {
					if _, err := os.Lstat(opPath); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("preview created operational lock: %v", err)
					}
				}
				if !tc.auExists {
					if _, err := os.Lstat(auPath); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("preview created audit lock: %v", err)
					}
				}

				ops, sink := tracedOps(cache.DefaultFSOps())
				rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
				if err != nil {
					t.Fatalf("Purge: %v", err)
				}
				wantSummary := PurgeSummary{
					OperationalFiles: 1, OperationalBytes: 5,
					TotalFiles: 1, TotalBytes: 5,
					UnknownEntriesPreserved: 1,
					LocksCreated:            tc.wantCreate,
				}
				if rep.DryRun || !rep.Exists || rep.Summary != wantSummary {
					t.Fatalf("purge report = %+v, want summary %+v", rep, wantSummary)
				}

				calls := sink.snapshot()
				type flockCall struct {
					path  string
					flags int
					idx   int
				}
				var flocks []flockCall
				lastUnlink, lastFsync := -1, -1
				for i, c := range calls {
					switch c.Op {
					case "flock":
						flocks = append(flocks, flockCall{c.Path, c.Flags, i})
					case "unlinkat":
						lastUnlink = i
					case "fsyncdir":
						lastFsync = i
					}
				}
				wantFlocks := []flockCall{
					{"pscku.log.lock", syscall.LOCK_EX | syscall.LOCK_NB, 0},
					{"pscku-audit.log.lock", syscall.LOCK_EX | syscall.LOCK_NB, 0},
					{"pscku-audit.log.lock", syscall.LOCK_UN, 0},
					{"pscku.log.lock", syscall.LOCK_UN, 0},
				}
				if len(flocks) != len(wantFlocks) {
					t.Fatalf("flock calls = %+v, want 4", flocks)
				}
				for i := range wantFlocks {
					if flocks[i].path != wantFlocks[i].path || flocks[i].flags != wantFlocks[i].flags {
						t.Fatalf("flock[%d] = %+v want %+v", i, flocks[i], wantFlocks[i])
					}
				}
				if lastUnlink < 0 || lastFsync < 0 || flocks[2].idx <= lastUnlink || flocks[2].idx <= lastFsync {
					t.Fatalf("locks not released after final unlink/fsync: lastUnlink=%d lastFsync=%d unlockIdx=%d",
						lastUnlink, lastFsync, flocks[2].idx)
				}

				after := snapshotTree(t, base)
				removed := map[string]bool{"state/pscku/logs/pscku.log": true}
				allowedNew := map[string]bool{
					"state/pscku/logs/pscku.log.lock":       true,
					"state/pscku/logs/pscku-audit.log.lock": true,
				}
				for rel, b := range before {
					if removed[rel] {
						if _, ok := after[rel]; ok {
							t.Fatalf("planned leaf %s still exists", rel)
						}
						continue
					}
					a, ok := after[rel]
					if !ok {
						t.Fatalf("retained %s disappeared", rel)
					}
					if b.Kind != a.Kind || b.Mode != a.Mode || b.UID != a.UID || b.GID != a.GID || b.Nlink != a.Nlink {
						t.Fatalf("retained %s metadata changed: %+v -> %+v", rel, b, a)
					}
					if b.Kind != "dir" && (b.Size != a.Size || b.Digest != a.Digest || b.Target != a.Target) {
						t.Fatalf("retained %s content changed: %+v -> %+v", rel, b, a)
					}
				}
				for rel := range after {
					if _, ok := before[rel]; ok {
						continue
					}
					if !allowedNew[rel] {
						t.Fatalf("unexpected new path %s", rel)
					}
				}
				for _, name := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
					p := filepath.Join(logsDir, name)
					fi, err := os.Lstat(p)
					if err != nil {
						t.Fatalf("lock %s missing: %v", name, err)
					}
					if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
						t.Fatalf("lock %s metadata = %v", name, fi.Mode())
					}
					if !cxCanFlockNow(t, p) {
						t.Fatalf("lock %s remained held", name)
					}
				}
				// Existing lock contents are preserved byte-for-byte.
				if tc.opExists {
					if data, err := os.ReadFile(opPath); err != nil || string(data) != "op-lock-content" {
						t.Fatalf("existing operational lock content = %q, %v", data, err)
					}
				} else if data, err := os.ReadFile(opPath); err != nil || len(data) != 0 {
					t.Fatalf("created operational lock content = %q, %v", data, err)
				}
				if tc.auExists {
					if data, err := os.ReadFile(auPath); err != nil || string(data) != "audit-lock-content" {
						t.Fatalf("existing audit lock content = %q, %v", data, err)
					}
				} else if data, err := os.ReadFile(auPath); err != nil || len(data) != 0 {
					t.Fatalf("created audit lock content = %q, %v", data, err)
				}
			})
		}
	})

	t.Run("operational busy timeout default 2000", func(t *testing.T) {
		_, restore := installFakeLockClock()
		defer restore()
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		release := cxHoldFlock(t, filepath.Join(logsDir, "pscku.log.lock"))
		defer release()
		ops, sink := tracedOps(cache.DefaultFSOps())
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
		le := cxWantLogError(t, err, codeEnvironmentLockBusy, opPurge, reasonLockBusy)
		if le.WaitMS != 2000 {
			t.Fatalf("wait_ms = %d, want 2000", le.WaitMS)
		}
		cxAssertDetails(t, le, map[string]any{
			"operation": opPurge, "reason": reasonLockBusy, "wait_ms": 2000,
		})
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("busy purge returned report: %+v", rep)
		}
		if n := cxTraceOpCount(sink, "unlinkat"); n != 0 {
			t.Fatalf("busy purge issued %d unlinks", n)
		}
		for _, c := range sink.snapshot() {
			if c.Op != "flock" {
				continue
			}
			if c.Path != "pscku.log.lock" {
				t.Fatalf("busy on operational touched other lock: %+v", c)
			}
			if c.Flags&syscall.LOCK_UN != 0 {
				t.Fatalf("busy on operational unexpectedly unlocked: %+v", c)
			}
		}
		assertTreeEqual(t, before, snapshotTree(t, logsDir))
	})

	t.Run("audit busy releases acquired operational and honors lower wait", func(t *testing.T) {
		_, restore := installFakeLockClock()
		defer restore()
		_, logsDir := cxPurgeLayout(t)
		if err := os.Remove(filepath.Join(logsDir, "pscku.log.lock")); err != nil {
			t.Fatal(err)
		}
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		release := cxHoldFlock(t, filepath.Join(logsDir, "pscku-audit.log.lock"))
		defer release()
		ops, sink := tracedOps(cache.DefaultFSOps())
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops, LockWait: 25 * time.Millisecond}, &preview)
		le := cxWantLogError(t, err, codeEnvironmentLockBusy, opPurge, reasonLockBusy)
		if le.WaitMS != 25 {
			t.Fatalf("wait_ms = %d, want 25", le.WaitMS)
		}
		cxAssertDetails(t, le, map[string]any{
			"operation": opPurge, "reason": reasonLockBusy, "wait_ms": 25,
		})
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("audit busy purge returned report: %+v", rep)
		}
		if n := cxTraceOpCount(sink, "unlinkat"); n != 0 {
			t.Fatalf("audit busy purge issued %d unlinks", n)
		}
		// Operational lock was created, acquired then released on audit timeout.
		opPath := filepath.Join(logsDir, "pscku.log.lock")
		fi, err := os.Lstat(opPath)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("created operational lock = %v, %v", fi, err)
		}
		if !cxCanFlockNow(t, opPath) {
			t.Fatalf("operational lock not released after audit busy")
		}
		var flockPaths []string
		for _, c := range sink.snapshot() {
			if c.Op == "flock" {
				flockPaths = append(flockPaths, c.Path)
				if c.Path == "pscku.log.lock" && c.Flags&syscall.LOCK_UN != 0 {
					// release observed
				}
			}
		}
		if len(flockPaths) < 4 {
			t.Fatalf("flock trace too short: %v", flockPaths)
		}
		if flockPaths[0] != "pscku.log.lock" || flockPaths[1] != "pscku-audit.log.lock" {
			t.Fatalf("first flock paths = %v", flockPaths)
		}
		if flockPaths[len(flockPaths)-1] != "pscku.log.lock" {
			t.Fatalf("operational lock release not last: %v", flockPaths)
		}
		// Created sidecar persists; all leaves remain.
		cxAssertTreeAllowingNew(t, before, snapshotTree(t, logsDir), map[string]bool{"pscku.log.lock": true})
	})

	t.Run("cancellation wins over deadline expiry", func(t *testing.T) {
		_, restore := installFakeLockClock()
		defer restore()
		_, logsDir := cxPurgeLayout(t)
		if err := os.Remove(filepath.Join(logsDir, "pscku.log.lock")); err != nil {
			t.Fatal(err)
		}
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		release := cxHoldFlock(t, filepath.Join(logsDir, "pscku-audit.log.lock"))
		defer release()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		baseOps := cache.DefaultFSOps()
		origFlock := baseOps.Flock
		exCalls := 0
		baseOps.Flock = func(fd int, how int) error {
			if how&syscall.LOCK_UN != 0 {
				return origFlock(fd, how)
			}
			exCalls++
			if exCalls == 3 {
				cancel()
				return syscall.EWOULDBLOCK
			}
			return origFlock(fd, how)
		}
		opsTraced, sink := tracedOps(baseOps)
		rep, err := Purge(ctx, logsDir, Limits{FSOps: &opsTraced, LockWait: 5 * time.Millisecond}, &preview)
		le := cxWantLogError(t, err, codeCancelled, opPurge, reasonContextCancel)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("cancel at deadline returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonContextCancel})
		if exCalls != 3 {
			t.Fatalf("exclusive flock calls = %d, want 3", exCalls)
		}
		if n := cxTraceOpCount(sink, "unlinkat"); n != 0 {
			t.Fatalf("cancelled lock wait issued %d unlinks", n)
		}
		opPath := filepath.Join(logsDir, "pscku.log.lock")
		if fi, err := os.Lstat(opPath); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("created operational lock = %v, %v", fi, err)
		}
		if !cxCanFlockNow(t, opPath) {
			t.Fatalf("operational lock not released on cancellation")
		}
		cxAssertTreeAllowingNew(t, before, snapshotTree(t, logsDir), map[string]bool{"pscku.log.lock": true})
	})

	t.Run("already cancelled purge zero fs calls", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		ops, sink := tracedOps(cache.DefaultFSOps())
		rep, err := Purge(ctx, logsDir, Limits{FSOps: &ops}, &preview)
		le := cxWantLogError(t, err, codeCancelled, opPurge, reasonContextCancel)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("pre-cancelled purge returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonContextCancel})
		if calls := sink.snapshot(); len(calls) != 0 {
			t.Fatalf("pre-cancelled purge issued FS calls: %+v", calls)
		}
		assertTreeEqual(t, before, snapshotTree(t, logsDir))
	})

	t.Run("default 64MiB+1 rejected before any read", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		cxSparseLog(t, logsDir, "pscku.log", PurgeMaxRevalidateBytes+1)
		before := snapshotTree(t, logsDir)
		ops, sink := tracedOps(cache.DefaultFSOps())
		p, err := PreviewPurge(context.Background(), logsDir, Limits{FSOps: &ops})
		le := cxWantLogError(t, err, codeLogsCorrupt, opPurge, reasonRevalidateLimit)
		if !reflect.DeepEqual(p, PurgePreview{}) {
			t.Fatalf("over-budget preview = %+v", p)
		}
		cxAssertDetails(t, le, map[string]any{
			"operation": opPurge, "stream": nil, "file": nil, "line": 0, "reason": reasonRevalidateLimit,
		})
		if n := cxTraceOpCount(sink, "read"); n != 0 {
			t.Fatalf("over-budget preview issued %d reads", n)
		}
		for _, c := range sink.snapshot() {
			switch c.Op {
			case "write", "unlinkat", "flock", "fsyncdir", "fchmod", "renameat":
				t.Fatalf("over-budget preview performed write/lock op: %+v", c)
			}
		}
		assertTreeEqual(t, before, snapshotTree(t, logsDir))
	})

	t.Run("default exact 64MiB preview plus purge reads 128MiB total", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		cxSparseLog(t, logsDir, "pscku.log", PurgeMaxRevalidateBytes)
		baseOps := cache.DefaultFSOps()
		origRead := baseOps.Read
		var totalRead int64
		baseOps.Read = func(fd int, p []byte) (int, error) {
			n, err := origRead(fd, p)
			totalRead += int64(n)
			return n, err
		}
		lim := Limits{FSOps: &baseOps}
		preview := cxPreviewOK(t, logsDir, lim)
		wantPreview := PurgeSummary{
			OperationalFiles: 1, OperationalBytes: PurgeMaxRevalidateBytes,
			TotalFiles: 1, TotalBytes: PurgeMaxRevalidateBytes,
		}
		if !preview.Exists || preview.Summary != wantPreview {
			t.Fatalf("64MiB preview summary = %+v, want %+v", preview.Summary, wantPreview)
		}
		if totalRead != PurgeMaxRevalidateBytes {
			t.Fatalf("preview read %d bytes, want %d", totalRead, PurgeMaxRevalidateBytes)
		}
		for _, name := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
			if _, err := os.Lstat(filepath.Join(logsDir, name)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("preview created lock %s: %v", name, err)
			}
		}
		rep, err := Purge(context.Background(), logsDir, lim, &preview)
		if err != nil {
			t.Fatalf("exact 64MiB purge: %v", err)
		}
		wantPurge := PurgeSummary{
			OperationalFiles: 1, OperationalBytes: PurgeMaxRevalidateBytes,
			TotalFiles: 1, TotalBytes: PurgeMaxRevalidateBytes,
			LocksCreated: 2,
		}
		if rep.DryRun || !rep.Exists || rep.Summary != wantPurge {
			t.Fatalf("64MiB purge report = %+v, want summary %+v", rep, wantPurge)
		}
		if totalRead != 2*PurgeMaxRevalidateBytes {
			t.Fatalf("invocation read %d bytes, want exactly 128MiB (%d)", totalRead, 2*PurgeMaxRevalidateBytes)
		}
		if totalRead > 128*1024*1024 {
			t.Fatalf("invocation read exceeded 128MiB: %d", totalRead)
		}
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("exact 64MiB leaf not removed: %v", err)
		}
	})

	t.Run("arithmetic saturation direct and status metadata", func(t *testing.T) {
		const cxMaxInt64 = int64(1<<63 - 1)
		addCases := []struct {
			name string
			a, b int64
			want int64
		}{
			{"zero", 0, 0, 0},
			{"small", 1, 2, 3},
			{"neg a normalized", -5, 10, 10},
			{"neg b normalized", 10, -5, 10},
			{"both neg", -5, -5, 0},
			{"exact sat", SatUint53 - 1, 1, SatUint53},
			{"over sat", SatUint53 - 1, 2, SatUint53},
			{"sat plus zero", SatUint53, 0, SatUint53},
			{"above sat", SatUint53 + 1, 0, SatUint53},
			{"zero plus above sat", 0, SatUint53 + 1, SatUint53},
			{"max plus one", cxMaxInt64, 1, SatUint53},
			{"one plus max", 1, cxMaxInt64, SatUint53},
			{"max plus max", cxMaxInt64, cxMaxInt64, SatUint53},
		}
		for _, tc := range addCases {
			if got := satAdd(tc.a, tc.b); got != tc.want {
				t.Fatalf("satAdd(%s) = %d, want %d", tc.name, got, tc.want)
			}
		}
		byteCases := []struct {
			size int64
			want int64
		}{
			{-10, 0}, {0, 0}, {1, 1},
			{SatUint53, SatUint53}, {SatUint53 + 1, SatUint53}, {cxMaxInt64, SatUint53},
		}
		for _, tc := range byteCases {
			if got := satByte(tc.size); got != tc.want {
				t.Fatalf("satByte(%d) = %d, want %d", tc.size, got, tc.want)
			}
		}

		// End-to-end status saturation through injected metadata sizes.
		base, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", nil)
		writeLog(t, logsDir, "pscku.log.1", nil)
		before := snapshotTree(t, base)
		baseOps := cache.DefaultFSOps()
		origFstat := baseOps.Fstat
		fstats := 0
		baseOps.Fstat = func(fd int, st *syscall.Stat_t) error {
			if err := origFstat(fd, st); err != nil {
				return err
			}
			fstats++
			if fstats >= 2 {
				st.Size = SatUint53 + 12345
			}
			return nil
		}
		st := cxStatusOK(t, context.Background(), logsDir, Limits{FSOps: &baseOps})
		op := st.Streams.Operational
		if !st.Exists || st.ScannedEntries != 2 || !op.ActiveExists || op.ActiveBytes != SatUint53 ||
			op.RotatedFiles != 1 || op.RotatedBytes != SatUint53 || op.TotalBytes != SatUint53 {
			t.Fatalf("saturated status = %+v", st)
		}
		assertTreeEqual(t, before, snapshotTree(t, base))
	})

	t.Run("opaque preview nil and forged fail before fs", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			preview *PurgePreview
		}{
			{"nil", nil},
			{"forged zero state", &PurgePreview{
				Exists: true,
				Summary: PurgeSummary{
					OperationalFiles: 3, OperationalBytes: 99, TotalFiles: 3, TotalBytes: 99,
				},
			}},
		} {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				base, _, logsDir := makeLogsLayout(t, true)
				writeLog(t, logsDir, "pscku.log", []byte("abcde"))
				before := snapshotTree(t, base)
				ops, sink := tracedOps(cache.DefaultFSOps())
				rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, tc.preview)
				le := cxWantLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
				if !reflect.DeepEqual(rep, PurgeReport{}) {
					t.Fatalf("invalid preview returned report: %+v", rep)
				}
				cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
				if calls := sink.snapshot(); len(calls) != 0 {
					t.Fatalf("invalid preview issued FS calls: %+v", calls)
				}
				assertTreeEqual(t, before, snapshotTree(t, base))
			})
		}
	})

	t.Run("foreign preview rejected zero writes", func(t *testing.T) {
		_, _, logsA := makeLogsLayout(t, true)
		writeLog(t, logsA, "pscku.log", []byte("A"))
		previewA := cxPreviewOK(t, logsA, Limits{})
		baseB, _, logsB := makeLogsLayout(t, true)
		writeLog(t, logsB, "pscku.log", []byte("BB"))
		beforeB := snapshotTree(t, baseB)
		ops, sink := tracedOps(cache.DefaultFSOps())
		rep, err := Purge(context.Background(), logsB, Limits{FSOps: &ops}, &previewA)
		le := cxWantLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("foreign preview returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		if calls := sink.snapshot(); len(calls) != 0 {
			t.Fatalf("foreign preview issued FS calls: %+v", calls)
		}
		assertTreeEqual(t, beforeB, snapshotTree(t, baseB))
		if _, err := os.Lstat(filepath.Join(logsA, "pscku.log")); err != nil {
			t.Fatalf("source dir leaf changed: %v", err)
		}
	})

	t.Run("exported preview mutation ignored by execution", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("abcde"))
		writeFileMode(t, filepath.Join(logsDir, "keep.txt"), []byte("keep"), 0o600)
		before := snapshotTree(t, base)
		preview := cxPreviewOK(t, logsDir, Limits{})
		origSummary := preview.Summary
		mut := preview
		mut.Exists = false
		mut.Summary = PurgeSummary{
			OperationalFiles: 99, OperationalBytes: 999, AuditFiles: 88, AuditBytes: 888,
			TotalFiles: 187, TotalBytes: 1887, UnknownEntriesPreserved: 77, LocksCreated: 9,
		}
		rep, err := Purge(context.Background(), logsDir, Limits{}, &mut)
		if err != nil {
			t.Fatalf("purge mutated copy: %v", err)
		}
		want := PurgeSummary{
			OperationalFiles: 1, OperationalBytes: 5,
			TotalFiles: 1, TotalBytes: 5,
			UnknownEntriesPreserved: 1,
			LocksCreated:            2,
		}
		if rep.DryRun || !rep.Exists || rep.Summary != want {
			t.Fatalf("purge mutated copy report = %+v, want summary %+v", rep, want)
		}
		if preview.Exists != true || preview.Summary != origSummary {
			t.Fatalf("original preview exported fields changed: %+v", preview)
		}
		removed := map[string]bool{"state/pscku/logs/pscku.log": true}
		after := snapshotTree(t, base)
		for rel, b := range before {
			if removed[rel] {
				if _, ok := after[rel]; ok {
					t.Fatalf("planned leaf still exists")
				}
				continue
			}
			a, ok := after[rel]
			if !ok {
				t.Fatalf("retained %s disappeared", rel)
			}
			if b.Kind != a.Kind || b.Mode != a.Mode || b.Digest != a.Digest && b.Kind != "dir" {
				t.Fatalf("retained %s changed", rel)
			}
		}
		for _, name := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
			fi, err := os.Lstat(filepath.Join(logsDir, name))
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("created lock %s = %v, %v", name, fi, err)
			}
		}
	})

	t.Run("absent preview directory now present is plan_changed zero unlink", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, false)
		preview := cxPreviewOK(t, logsDir, Limits{})
		if preview.Exists || preview.state == nil || preview.state.exists {
			t.Fatalf("absent preview = %+v", preview)
		}
		mkdirPrivateT(t, logsDir)
		writeLog(t, logsDir, "pscku.log", []byte("new"))
		before := snapshotTree(t, logsDir)
		ops, sink := tracedOps(cache.DefaultFSOps())
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
		le := cxWantLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("absent preview now present returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		if u, o := cxTraceOpCount(sink, "unlinkat"), cxTraceOpCount(sink, "openat"); u != 0 || o != 0 {
			t.Fatalf("absent preview now present unlink/openat = %d/%d, want 0/0", u, o)
		}
		assertTreeEqual(t, before, snapshotTree(t, logsDir))
	})

	t.Run("absent preview still absent succeeds zero writes", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, false)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, base)
		ops, sink := tracedOps(cache.DefaultFSOps())
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
		if err != nil {
			t.Fatalf("absent purge: %v", err)
		}
		if rep.DryRun || rep.Exists || rep.Summary != (PurgeSummary{}) {
			t.Fatalf("absent purge = %+v", rep)
		}
		for _, c := range sink.snapshot() {
			if c.Op != "lstat" {
				t.Fatalf("absent purge issued non-lstat op: %+v", c)
			}
		}
		assertTreeEqual(t, before, snapshotTree(t, base))
		if _, err := os.Stat(logsDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("absent purge created logs dir: %v", err)
		}
	})
}

// ---------------------------------------------------------------------------
// 8. Status metadata-only/no-open, absent variants, unsafe layouts.
// ---------------------------------------------------------------------------

func TestContractExtraStatusMetadataOnlyAbsentAndUnsafe(t *testing.T) {
	t.Run("present corrupt and empty streams metadata only no content open", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte{0xff, 0x00, 'x', 'y', 'z'}) // 5 bytes corrupt
		writeLog(t, logsDir, "pscku.log.1", []byte("0123456789"))            // 10
		writeLog(t, logsDir, "pscku.log.2", nil)                             // 0 rotation
		writeLog(t, logsDir, "pscku.log.10", []byte("abc"))                  // 3
		writeLog(t, logsDir, "pscku.log.999", []byte("1234567"))             // 7
		writeLog(t, logsDir, "pscku-audit.log", nil)                         // 0 active still exists
		writeLog(t, logsDir, "pscku-audit.log.1", []byte("abcd"))            // 4
		writeLock(t, logsDir, "pscku.log.lock")
		writeFileMode(t, filepath.Join(logsDir, "pscku-audit.log.lock"), []byte("lock-content"), 0o600)

		unknownCount := 0
		writeFileMode(t, filepath.Join(logsDir, "notes.txt"), []byte("unknown"), 0o600)
		unknownCount++
		if err := os.Mkdir(filepath.Join(logsDir, "subdir"), 0o700); err != nil {
			t.Fatal(err)
		}
		unknownCount++
		if err := os.Symlink("notes.txt", filepath.Join(logsDir, "unknownlink")); err != nil {
			t.Fatal(err)
		}
		unknownCount++
		makeFifo(t, filepath.Join(logsDir, "fifo"))
		unknownCount++
		for _, name := range []string{
			"pscku.log.0", "pscku.log.01", "pscku.log.0001",
			"pscku.log.1000000000000000000", "pscku.log.1.tmp",
			"pscku-audit.log.0", "pscku.log.lock.extra",
		} {
			writeLog(t, logsDir, name, []byte("u"))
			unknownCount++
		}
		recognized := map[string]bool{
			"pscku.log": true, "pscku.log.1": true, "pscku.log.2": true,
			"pscku.log.10": true, "pscku.log.999": true,
			"pscku-audit.log": true, "pscku-audit.log.1": true,
			"pscku.log.lock": true, "pscku-audit.log.lock": true,
		}
		unknownNames := map[string]bool{
			"notes.txt": true, "subdir": true, "unknownlink": true, "fifo": true,
			"pscku.log.0": true, "pscku.log.01": true, "pscku.log.0001": true,
			"pscku.log.1000000000000000000": true, "pscku.log.1.tmp": true,
			"pscku-audit.log.0": true, "pscku.log.lock.extra": true,
		}

		baseOps := cache.DefaultFSOps()
		ops, sink := tracedOps(baseOps)
		before := snapshotTree(t, base)
		rep := cxStatusOK(t, context.Background(), logsDir, Limits{FSOps: &ops})
		assertTreeEqual(t, before, snapshotTree(t, base))

		if !rep.Exists || rep.Truncated || rep.ScannedEntries != len(recognized)+unknownCount ||
			rep.ScanLimit != MaxScanEntries || rep.UnknownEntries != unknownCount {
			t.Fatalf("status envelope = %+v", rep)
		}
		op := rep.Streams.Operational
		if !op.ActiveExists || op.ActiveBytes != 5 || op.RotatedFiles != 4 ||
			op.RotatedBytes != 10+0+3+7 || op.TotalBytes != 5+10+0+3+7 || !op.LockExists {
			t.Fatalf("operational status = %+v", op)
		}
		au := rep.Streams.Audit
		if !au.ActiveExists || au.ActiveBytes != 0 || au.RotatedFiles != 1 ||
			au.RotatedBytes != 4 || au.TotalBytes != 4 || !au.LockExists {
			t.Fatalf("audit status = %+v", au)
		}

		calls := sink.snapshot()
		assertNoAbsoluteTraceLabels(t, calls)
		sawDirOpen := false
		for _, c := range calls {
			switch c.Op {
			case "write", "unlinkat", "flock", "fsyncdir", "fchmod", "renameat", "read":
				t.Fatalf("status performed forbidden op: %+v", c)
			case "openat":
				if c.Flags&syscall.O_NONBLOCK != 0 {
					t.Fatalf("status issued content-open flags: %+v", c)
				}
				if c.Path == "logs" {
					sawDirOpen = true
					if c.Flags&syscall.O_DIRECTORY == 0 || c.Flags&syscall.O_NOFOLLOW == 0 ||
						c.Flags&syscall.O_CLOEXEC == 0 || c.Flags&(syscall.O_WRONLY|syscall.O_RDWR) != 0 {
						t.Fatalf("status dir open flags unexpected: %+v", c)
					}
					continue
				}
				if unknownNames[c.Path] {
					t.Fatalf("status opened unknown entry: %+v", c)
				}
				if !recognized[c.Path] {
					t.Fatalf("status opened unexpected path label: %+v", c)
				}
				if c.Flags&oPathFlag == 0 || c.Flags&syscall.O_NOFOLLOW == 0 ||
					c.Flags&syscall.O_CLOEXEC == 0 {
					t.Fatalf("status entry open not O_PATH|O_NOFOLLOW|O_CLOEXEC: %+v", c)
				}
				if c.Flags&(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_TRUNC|syscall.O_APPEND) != 0 {
					t.Fatalf("status entry open requested write/truncate: %+v", c)
				}
			case "lstat":
				if c.Dir != "ancestor" {
					t.Fatalf("unexpected lstat trace: %+v", c)
				}
			}
		}
		if !sawDirOpen {
			t.Fatalf("status did not open logs dir")
		}
	})

	t.Run("absent variants succeed zero writes and zero open", func(t *testing.T) {
		t.Run("logs missing under existing pscku", func(t *testing.T) {
			base, _, logsDir := makeLogsLayout(t, false)
			ops, sink := tracedOps(cache.DefaultFSOps())
			before := snapshotTree(t, base)
			rep := cxStatusOK(t, context.Background(), logsDir, Limits{FSOps: &ops})
			if rep.Exists || rep.Truncated || rep.ScannedEntries != 0 || rep.ScanLimit != MaxScanEntries ||
				rep.UnknownEntries != 0 || rep.Streams != (StreamsStatus{}) {
				t.Fatalf("absent status = %+v", rep)
			}
			if _, err := os.Stat(logsDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("absent logs dir was created: %v", err)
			}
			assertTreeEqual(t, before, snapshotTree(t, base))
			for _, c := range sink.snapshot() {
				if c.Op != "lstat" {
					t.Fatalf("absent status issued non-lstat op: %+v", c)
				}
			}
		})
		t.Run("pscku intermediate missing", func(t *testing.T) {
			base := t.TempDir()
			state := filepath.Join(base, "state")
			mkdirPrivateT(t, state)
			pscku := filepath.Join(state, "pscku")
			logsDir := filepath.Join(pscku, "logs")
			ops, sink := tracedOps(cache.DefaultFSOps())
			before := snapshotTree(t, base)
			rep := cxStatusOK(t, context.Background(), logsDir, Limits{FSOps: &ops})
			if rep.Exists || rep.Truncated || rep.ScannedEntries != 0 || rep.UnknownEntries != 0 {
				t.Fatalf("intermediate absent status = %+v", rep)
			}
			if _, err := os.Lstat(pscku); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("missing pscku was created: %v", err)
			}
			assertTreeEqual(t, before, snapshotTree(t, base))
			for _, c := range sink.snapshot() {
				if c.Op != "lstat" {
					t.Fatalf("intermediate absent status issued non-lstat op: %+v", c)
				}
			}
		})
		t.Run("state missing", func(t *testing.T) {
			base := t.TempDir()
			logsDir := filepath.Join(base, "state", "pscku", "logs")
			ops, sink := tracedOps(cache.DefaultFSOps())
			before := snapshotTree(t, base)
			rep := cxStatusOK(t, context.Background(), logsDir, Limits{FSOps: &ops})
			if rep.Exists || rep.Truncated || rep.ScannedEntries != 0 || rep.UnknownEntries != 0 {
				t.Fatalf("state absent status = %+v", rep)
			}
			if _, err := os.Lstat(filepath.Join(base, "state")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("missing state was created: %v", err)
			}
			assertTreeEqual(t, before, snapshotTree(t, base))
			for _, c := range sink.snapshot() {
				if c.Op != "lstat" {
					t.Fatalf("state absent status issued non-lstat op: %+v", c)
				}
			}
		})
	})

	t.Run("unsafe directory ancestor and entry attacks", func(t *testing.T) {
		type attackCase struct {
			name    string
			reason  string
			prepare func(t *testing.T, base, pscku, logsDir string)
		}
		cases := []attackCase{
			{"logs symlink", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				real := filepath.Join(base, "reallogs")
				mkdirPrivateT(t, real)
				writeFileMode(t, filepath.Join(real, "sentinel"), []byte("s"), 0o600)
				if err := os.Remove(logsDir); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(real, logsDir); err != nil {
					t.Fatal(err)
				}
			}},
			{"logs non-directory", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				if err := os.Remove(logsDir); err != nil {
					t.Fatal(err)
				}
				writeFileMode(t, logsDir, []byte("file"), 0o600)
			}},
			{"logs mode 0755", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				if err := os.Chmod(logsDir, 0o755); err != nil {
					t.Fatal(err)
				}
			}},
			{"logs mode 0701", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				if err := os.Chmod(logsDir, 0o701); err != nil {
					t.Fatal(err)
				}
			}},
			{"logs mode 0770", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				if err := os.Chmod(logsDir, 0o770); err != nil {
					t.Fatal(err)
				}
			}},
			{"logs mode sticky", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				if err := os.Chmod(logsDir, 0o700|os.ModeSticky); err != nil {
					t.Skipf("cannot set sticky: %v", err)
				}
			}},
			{"logs mode setgid", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				if err := os.Chmod(logsDir, 0o700|os.ModeSetgid); err != nil {
					t.Skipf("cannot set setgid: %v", err)
				}
			}},
			{"pscku mode 0750", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				if err := os.Chmod(pscku, 0o750); err != nil {
					t.Fatal(err)
				}
			}},
			{"pscku mode setgid", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				if err := os.Chmod(pscku, 0o700|os.ModeSetgid); err != nil {
					t.Skipf("cannot set setgid: %v", err)
				}
			}},
			{"state group writable nonsticky", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				if err := os.Chmod(filepath.Join(base, "state"), 0o770); err != nil {
					t.Fatal(err)
				}
			}},
			{"state world writable nonsticky", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				if err := os.Chmod(filepath.Join(base, "state"), 0o702); err != nil {
					t.Fatal(err)
				}
			}},
			{"state symlink ancestor", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				real := filepath.Join(base, "realstate")
				mkdirPrivateT(t, filepath.Join(real, "pscku", "logs"))
				writeFileMode(t, filepath.Join(real, "pscku", "logs", "sentinel"), []byte("s"), 0o600)
				state := filepath.Join(base, "state")
				if err := os.RemoveAll(state); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(real, state); err != nil {
					t.Fatal(err)
				}
			}},
			{"pscku non-directory ancestor", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				if err := os.RemoveAll(pscku); err != nil {
					t.Fatal(err)
				}
				writeFileMode(t, pscku, []byte("file"), 0o600)
			}},
			{"active symlink", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				target := filepath.Join(base, "target")
				writeFileMode(t, target, []byte("secret"), 0o600)
				if err := os.Symlink(target, filepath.Join(logsDir, "pscku.log")); err != nil {
					t.Fatal(err)
				}
			}},
			{"rotation hardlink", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				target := filepath.Join(base, "target")
				writeFileMode(t, target, []byte("secret"), 0o600)
				if err := os.Link(target, filepath.Join(logsDir, "pscku.log.1")); err != nil {
					t.Fatal(err)
				}
			}},
			{"audit FIFO", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				makeFifo(t, filepath.Join(logsDir, "pscku-audit.log"))
			}},
			{"rotation directory", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				if err := os.Mkdir(filepath.Join(logsDir, "pscku.log.2"), 0o700); err != nil {
					t.Fatal(err)
				}
			}},
			{"active mode 0644", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				writeFileMode(t, filepath.Join(logsDir, "pscku.log"), []byte("x"), 0o644)
			}},
			{"active mode 0666", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				writeFileMode(t, filepath.Join(logsDir, "pscku.log"), []byte("x"), 0o666)
			}},
			{"active mode 0400", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				writeFileMode(t, filepath.Join(logsDir, "pscku.log"), []byte("x"), 0o400)
			}},
			{"active mode 0000", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				writeFileMode(t, filepath.Join(logsDir, "pscku.log"), []byte("x"), 0o000)
			}},
			{"active setuid", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				p := filepath.Join(logsDir, "pscku.log")
				writeFileMode(t, p, []byte("x"), 0o600)
				if err := os.Chmod(p, 0o600|os.ModeSetuid); err != nil {
					t.Skipf("cannot set setuid: %v", err)
				}
			}},
			{"rotation setgid", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				p := filepath.Join(logsDir, "pscku.log.1")
				writeFileMode(t, p, []byte("x"), 0o600)
				if err := os.Chmod(p, 0o600|os.ModeSetgid); err != nil {
					t.Skipf("cannot set setgid: %v", err)
				}
			}},
			{"lock symlink", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				target := filepath.Join(base, "target")
				writeFileMode(t, target, []byte("secret"), 0o600)
				if err := os.Symlink(target, filepath.Join(logsDir, "pscku.log.lock")); err != nil {
					t.Fatal(err)
				}
			}},
			{"lock hardlink", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				target := filepath.Join(base, "target")
				writeFileMode(t, target, nil, 0o600)
				if err := os.Link(target, filepath.Join(logsDir, "pscku-audit.log.lock")); err != nil {
					t.Fatal(err)
				}
			}},
			{"lock FIFO", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				makeFifo(t, filepath.Join(logsDir, "pscku.log.lock"))
			}},
			{"lock directory", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				if err := os.Mkdir(filepath.Join(logsDir, "pscku-audit.log.lock"), 0o700); err != nil {
					t.Fatal(err)
				}
			}},
			{"lock mode 0644", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
				writeFileMode(t, filepath.Join(logsDir, "pscku.log.lock"), nil, 0o644)
			}},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				base, pscku, logsDir := makeLogsLayout(t, true)
				tc.prepare(t, base, pscku, logsDir)
				ops, sink := tracedOps(cache.DefaultFSOps())
				before := snapshotTree(t, base)
				_, err := Status(context.Background(), logsDir, Limits{FSOps: &ops})
				le := cxWantLogError(t, err, codeEnvironmentPermission, opStatus, tc.reason)
				cxAssertDetails(t, le, map[string]any{"operation": opStatus, "reason": tc.reason})
				assertTreeEqual(t, before, snapshotTree(t, base))
				for _, c := range sink.snapshot() {
					switch c.Op {
					case "write", "unlinkat", "flock", "fsyncdir", "fchmod", "renameat", "read":
						t.Fatalf("unsafe status issued forbidden op: %+v", c)
					case "openat":
						if c.Path != "logs" && c.Flags&oPathFlag == 0 {
							t.Fatalf("unsafe status opened entry for content: %+v", c)
						}
						if c.Flags&syscall.O_NONBLOCK != 0 {
							t.Fatalf("unsafe status used content-open flags: %+v", c)
						}
					}
				}
			})
		}
	})

	t.Run("foreign owner through fstat seam", func(t *testing.T) {
		foreign := func(t *testing.T, baseOps cache.FSOps, fromCall int) cache.FSOps {
			t.Helper()
			origFstat := baseOps.Fstat
			calls := 0
			baseOps.Fstat = func(fd int, st *syscall.Stat_t) error {
				if err := origFstat(fd, st); err != nil {
					return err
				}
				calls++
				if calls >= fromCall {
					st.Uid = uint32(currentUID() + 1)
				}
				return nil
			}
			return baseOps
		}

		t.Run("logs dir fstat owner mismatch", func(t *testing.T) {
			base, _, logsDir := makeLogsLayout(t, true)
			writeLog(t, logsDir, "pscku.log", []byte("abc"))
			before := snapshotTree(t, base)
			opsBase := foreign(t, cache.DefaultFSOps(), 1)
			statusRep, err := Status(context.Background(), logsDir, Limits{FSOps: &opsBase})
			le := cxWantLogError(t, err, codeEnvironmentPermission, opStatus, reasonLogsDirUnsafe)
			if !reflect.DeepEqual(statusRep, StatusReport{}) {
				t.Fatalf("foreign dir returned report: %+v", statusRep)
			}
			cxAssertDetails(t, le, map[string]any{"operation": opStatus, "reason": reasonLogsDirUnsafe})
			assertTreeEqual(t, before, snapshotTree(t, base))
		})

		t.Run("recognized log fstat foreign owner entry_unsafe", func(t *testing.T) {
			base, _, logsDir := makeLogsLayout(t, true)
			writeLog(t, logsDir, "pscku.log", []byte("abc"))
			before := snapshotTree(t, base)
			opsBase := foreign(t, cache.DefaultFSOps(), 2)
			statusRep, err := Status(context.Background(), logsDir, Limits{FSOps: &opsBase})
			le := cxWantLogError(t, err, codeEnvironmentPermission, opStatus, reasonEntryUnsafe)
			if !reflect.DeepEqual(statusRep, StatusReport{}) {
				t.Fatalf("foreign entry returned report: %+v", statusRep)
			}
			cxAssertDetails(t, le, map[string]any{"operation": opStatus, "reason": reasonEntryUnsafe})
			assertTreeEqual(t, before, snapshotTree(t, base))
		})

		t.Run("recognized lock fstat foreign owner lock_unsafe", func(t *testing.T) {
			base, _, logsDir := makeLogsLayout(t, true)
			writeLog(t, logsDir, "pscku.log.lock", nil)
			before := snapshotTree(t, base)
			opsBase := foreign(t, cache.DefaultFSOps(), 2)
			statusRep, err := Status(context.Background(), logsDir, Limits{FSOps: &opsBase})
			le := cxWantLogError(t, err, codeEnvironmentPermission, opStatus, reasonLockUnsafe)
			if !reflect.DeepEqual(statusRep, StatusReport{}) {
				t.Fatalf("foreign lock returned report: %+v", statusRep)
			}
			cxAssertDetails(t, le, map[string]any{"operation": opStatus, "reason": reasonLockUnsafe})
			assertTreeEqual(t, before, snapshotTree(t, base))
		})
	})

	t.Run("sticky ancestor allowed for all operations", func(t *testing.T) {
		base := t.TempDir()
		sticky := filepath.Join(base, "sticky")
		if err := os.Mkdir(sticky, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
			t.Skipf("cannot set sticky ancestor: %v", err)
		}
		pscku := filepath.Join(sticky, "pscku")
		logsDir := filepath.Join(pscku, "logs")
		mkdirPrivateT(t, logsDir)
		if err := os.Chmod(pscku, 0o700); err != nil {
			t.Fatal(err)
		}
		line := cxSeqLine(1)
		writeLog(t, logsDir, "pscku.log", line)
		writeFileMode(t, filepath.Join(logsDir, "keep.txt"), []byte("keep"), 0o600)
		before := snapshotTree(t, base)

		st := cxStatusOK(t, context.Background(), logsDir, Limits{})
		if !st.Exists || st.Streams.Operational.ActiveBytes != int64(len(line)) {
			t.Fatalf("sticky ancestor status = %+v", st)
		}
		sh := cxShowOK(t, context.Background(), logsDir, Limits{})
		if !sh.Exists || len(sh.Records) != 1 {
			t.Fatalf("sticky ancestor show = %+v", sh)
		}
		p := cxPreviewOK(t, logsDir, Limits{})
		if !p.Exists || p.Summary.OperationalFiles != 1 || p.Summary.OperationalBytes != int64(len(line)) {
			t.Fatalf("sticky ancestor preview = %+v", p)
		}
		rep, err := Purge(context.Background(), logsDir, Limits{}, &p)
		if err != nil {
			t.Fatalf("sticky ancestor purge: %v", err)
		}
		if !rep.Exists || rep.Summary.OperationalFiles != 1 || rep.Summary.LocksCreated != 2 ||
			rep.Summary.UnknownEntriesPreserved != 1 {
			t.Fatalf("sticky ancestor purge report = %+v", rep)
		}
		if fi, err := os.Lstat(logsDir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("logs dir mode after purge = %v, %v", fi, err)
		}
		if fi, err := os.Lstat(sticky); err != nil || fi.Mode()&os.ModeSticky == 0 {
			t.Fatalf("sticky ancestor mode changed: %v, %v", fi, err)
		}
		removed := map[string]bool{"sticky/pscku/logs/pscku.log": true}
		allowedNew := map[string]bool{
			"sticky/pscku/logs/pscku.log.lock":       true,
			"sticky/pscku/logs/pscku-audit.log.lock": true,
		}
		after := snapshotTree(t, base)
		for rel, b := range before {
			if removed[rel] {
				if _, ok := after[rel]; ok {
					t.Fatalf("planned leaf still exists")
				}
				continue
			}
			a, ok := after[rel]
			if !ok {
				t.Fatalf("retained %s disappeared", rel)
			}
			if b.Kind != a.Kind || b.Mode != a.Mode || b.Digest != a.Digest && b.Kind != "dir" {
				t.Fatalf("retained %s changed", rel)
			}
		}
		for rel := range after {
			if _, ok := before[rel]; !ok && !allowedNew[rel] {
				t.Fatalf("unexpected new path %s", rel)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// 9. Ancestor/path swap attacks and dirfd confinement.
// ---------------------------------------------------------------------------

func TestContractExtraAncestorAndDirfdAttacks(t *testing.T) {
	t.Run("purge path ancestor attacks after preview", func(t *testing.T) {
		t.Run("logs dir replaced by symlink", func(t *testing.T) {
			base, _, logsDir := makeLogsLayout(t, true)
			writeLog(t, logsDir, "pscku.log", []byte("abcde"))
			preview := cxPreviewOK(t, logsDir, Limits{})
			target := filepath.Join(base, "symlink-target")
			mkdirPrivateT(t, target)
			writeFileMode(t, filepath.Join(target, "sentinel"), []byte("safe"), 0o600)
			if err := os.RemoveAll(logsDir); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, logsDir); err != nil {
				t.Fatal(err)
			}
			before := snapshotTree(t, base)
			ops, sink := tracedOps(cache.DefaultFSOps())
			rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
			le := cxWantLogError(t, err, codeEnvironmentPermission, opPurge, reasonLogsDirUnsafe)
			if !reflect.DeepEqual(rep, PurgeReport{}) {
				t.Fatalf("symlink ancestor purge returned report: %+v", rep)
			}
			cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonLogsDirUnsafe})
			for _, c := range sink.snapshot() {
				switch c.Op {
				case "openat", "write", "unlinkat", "flock", "fsyncdir", "fchmod", "renameat":
					t.Fatalf("symlink ancestor purge performed non-lstat op: %+v", c)
				}
			}
			assertTreeEqual(t, before, snapshotTree(t, base))
			if data, err := os.ReadFile(filepath.Join(target, "sentinel")); err != nil || string(data) != "safe" {
				t.Fatalf("symlink target modified: %q, %v", data, err)
			}
		})

		t.Run("pscku parent replaced by symlink", func(t *testing.T) {
			base, pscku, logsDir := makeLogsLayout(t, true)
			writeLog(t, logsDir, "pscku.log", []byte("abcde"))
			preview := cxPreviewOK(t, logsDir, Limits{})
			renamed := filepath.Join(filepath.Dir(pscku), "pscku-real")
			if err := os.Rename(pscku, renamed); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(renamed, pscku); err != nil {
				t.Fatal(err)
			}
			before := snapshotTree(t, base)
			ops, sink := tracedOps(cache.DefaultFSOps())
			rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
			le := cxWantLogError(t, err, codeEnvironmentPermission, opPurge, reasonLogsDirUnsafe)
			if !reflect.DeepEqual(rep, PurgeReport{}) {
				t.Fatalf("symlink parent purge returned report: %+v", rep)
			}
			cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonLogsDirUnsafe})
			if n := cxTraceOpCount(sink, "unlinkat"); n != 0 {
				t.Fatalf("symlink parent purge issued %d unlinks", n)
			}
			assertTreeEqual(t, before, snapshotTree(t, base))
			if data, err := os.ReadFile(filepath.Join(renamed, "logs", "pscku.log")); err != nil || string(data) != "abcde" {
				t.Fatalf("real tree leaf changed: %q, %v", data, err)
			}
		})

		t.Run("logs dir replaced by regular file", func(t *testing.T) {
			base, _, logsDir := makeLogsLayout(t, true)
			writeLog(t, logsDir, "pscku.log", []byte("abcde"))
			preview := cxPreviewOK(t, logsDir, Limits{})
			if err := os.RemoveAll(logsDir); err != nil {
				t.Fatal(err)
			}
			writeFileMode(t, logsDir, []byte("not-a-dir"), 0o600)
			before := snapshotTree(t, base)
			ops, sink := tracedOps(cache.DefaultFSOps())
			rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
			le := cxWantLogError(t, err, codeEnvironmentPermission, opPurge, reasonLogsDirUnsafe)
			if !reflect.DeepEqual(rep, PurgeReport{}) {
				t.Fatalf("non-dir logs purge returned report: %+v", rep)
			}
			cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonLogsDirUnsafe})
			if u, o := cxTraceOpCount(sink, "unlinkat"), cxTraceOpCount(sink, "openat"); u != 0 || o != 0 {
				t.Fatalf("non-dir logs purge unlink/openat = %d/%d, want 0/0", u, o)
			}
			assertTreeEqual(t, before, snapshotTree(t, base))
		})
	})

	t.Run("mid-path ancestor lstat errors all read ops", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("abc"))
		before := snapshotTree(t, base)
		for _, tc := range []struct {
			name string
			op   string
			run  func(lim Limits) (any, error)
		}{
			{"status", opStatus, func(lim Limits) (any, error) {
				rep, err := Status(context.Background(), logsDir, lim)
				return rep, err
			}},
			{"show", opShow, func(lim Limits) (any, error) {
				rep, err := Show(context.Background(), logsDir, lim)
				return rep, err
			}},
			{"preview", opPurge, func(lim Limits) (any, error) {
				rep, err := PreviewPurge(context.Background(), logsDir, lim)
				return rep, err
			}},
		} {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				baseOps := failLstat(cache.DefaultFSOps(), syscall.EACCES, 2)
				ops, sink := tracedOps(baseOps)
				got, err := tc.run(Limits{FSOps: &ops})
				le := cxWantLogError(t, err, codeEnvironmentPermission, tc.op, reasonLogsDirUnsafe)
				cxAssertDetails(t, le, map[string]any{"operation": tc.op, "reason": reasonLogsDirUnsafe})
				switch tc.op {
				case opStatus:
					if !reflect.DeepEqual(got, StatusReport{}) {
						t.Fatalf("status lstat error returned data: %+v", got)
					}
				case opShow:
					if !reflect.DeepEqual(got, ShowReport{}) {
						t.Fatalf("show lstat error returned data: %+v", got)
					}
				case opPurge:
					if !reflect.DeepEqual(got, PurgePreview{}) {
						t.Fatalf("preview lstat error returned data: %+v", got)
					}
				}
				if n := cxTraceOpCount(sink, "openat"); n != 0 {
					t.Fatalf("ancestor lstat error issued %d openat calls", n)
				}
				assertTreeEqual(t, before, snapshotTree(t, base))
			})
		}
	})

	t.Run("dirfd acquisition invalid and unsafe descriptors", func(t *testing.T) {
		t.Run("negative dirfd", func(t *testing.T) {
			sl, le := AcquireStreamLocks(context.Background(), -1, Options{})
			if le == nil || le.Code != codeIOError || le.Operation != opPurge || le.Reason != "" {
				t.Fatalf("negative dirfd error = %+v, locks=%+v", le, sl)
			}
			cxAssertDetails(t, le, map[string]any{"operation": opPurge})
			if strings.Contains(le.Error(), "invalid dirfd") {
				t.Fatalf("invalid dirfd cause leaked: %q", le.Error())
			}
		})

		t.Run("closed dirfd", func(t *testing.T) {
			base, _, logsDir := makeLogsLayout(t, true)
			before := snapshotTree(t, base)
			dirfd := openDirFD(t, logsDir)
			if err := syscall.Close(dirfd); err != nil {
				t.Fatal(err)
			}
			sl, le := AcquireStreamLocks(context.Background(), dirfd, Options{Euid: currentUID})
			if sl != nil || le == nil || le.Code != codeIOError || le.Operation != opPurge || le.Reason != "" {
				t.Fatalf("closed dirfd error = %+v, locks=%+v", le, sl)
			}
			cxAssertDetails(t, le, map[string]any{"operation": opPurge})
			assertTreeEqual(t, before, snapshotTree(t, base))
		})

		t.Run("regular file fd is lock_unsafe without modifying file", func(t *testing.T) {
			base := t.TempDir()
			file := filepath.Join(base, "not-a-dir")
			writeFileMode(t, file, []byte("data"), 0o600)
			f, err := os.Open(file)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			before := snapshotTree(t, base)
			sl, le := AcquireStreamLocks(context.Background(), int(f.Fd()), Options{Euid: currentUID})
			if sl != nil || le == nil || le.Code != codeEnvironmentPermission ||
				le.Operation != opPurge || le.Reason != reasonLockUnsafe {
				t.Fatalf("regular file fd error = %+v, locks=%+v", le, sl)
			}
			cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonLockUnsafe})
			assertTreeEqual(t, before, snapshotTree(t, base))
		})

		t.Run("foreign owner seam rejects existing lock", func(t *testing.T) {
			base, _, logsDir := makeLogsLayout(t, true)
			writeLock(t, logsDir, "pscku.log.lock")
			before := snapshotTree(t, base)
			dirfd := openDirFD(t, logsDir)
			defer syscall.Close(dirfd)
			sl, le := AcquireStreamLocks(context.Background(), dirfd,
				Options{Euid: func() int { return currentUID() + 1 }})
			if sl != nil || le == nil || le.Code != codeEnvironmentPermission ||
				le.Operation != opPurge || le.Reason != reasonLockUnsafe {
				t.Fatalf("foreign lock owner error = %+v, locks=%+v", le, sl)
			}
			cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonLockUnsafe})
			assertTreeEqual(t, before, snapshotTree(t, base))
		})

		t.Run("cancelled context creates no locks", func(t *testing.T) {
			base, _, logsDir := makeLogsLayout(t, true)
			before := snapshotTree(t, base)
			dirfd := openDirFD(t, logsDir)
			defer syscall.Close(dirfd)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			sl, le := AcquireStreamLocks(ctx, dirfd, Options{Euid: currentUID})
			if sl != nil || le == nil || le.Code != codeCancelled ||
				le.Operation != opPurge || le.Reason != reasonContextCancel {
				t.Fatalf("cancelled acquire error = %+v, locks=%+v", le, sl)
			}
			cxAssertDetails(t, le, map[string]any{"operation": opPurge, "reason": reasonContextCancel})
			assertTreeEqual(t, before, snapshotTree(t, base))
		})
	})

	t.Run("purge and preview operations are dirfd relative basenames", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log.2", []byte("0123456789abcdefghij"))
		writeLog(t, logsDir, "pscku.log.1", []byte("abcdefghijklmno"))
		writeLog(t, logsDir, "pscku-audit.log", []byte("auditdata01"))
		writeLock(t, logsDir, "pscku.log.lock")
		writeLock(t, logsDir, "pscku-audit.log.lock")
		writeFileMode(t, filepath.Join(logsDir, "keep.txt"), []byte("keep"), 0o600)
		before := snapshotTree(t, base)

		ops := cache.DefaultFSOps()
		origOpen := ops.OpenAt
		origUnlink := ops.UnlinkAt
		origRead := ops.Read
		origClose := ops.Close
		activeDirs := map[int]bool{}
		contentFDs := map[int]bool{}
		sawDirOpen, sawContentOpen, sawRead, sawUnlink := false, false, false, false
		badName := func(name string) bool {
			return name == "" || name == "." || name == ".." ||
				strings.ContainsAny(name, "/\\") || filepath.Base(name) != name
		}
		ops.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
			fd, err := origOpen(dirfd, name, flags, mode)
			if err != nil {
				return fd, err
			}
			if flags&syscall.O_DIRECTORY != 0 {
				if dirfd != atFDCWD || name != logsDir {
					t.Errorf("directory open not absolute logsDir via atFDCWD: dirfd=%d name=%q flags=%#x", dirfd, name, flags)
				}
				activeDirs[fd] = true
				sawDirOpen = true
			} else {
				if !activeDirs[dirfd] {
					t.Errorf("entry open relative to non-active dirfd %d name=%q", dirfd, name)
				}
				if badName(name) {
					t.Errorf("entry open name is not a basename: %q", name)
				}
				if flags&syscall.O_NONBLOCK != 0 {
					contentFDs[fd] = true
					sawContentOpen = true
				}
			}
			return fd, err
		}
		ops.UnlinkAt = func(dirfd int, name string, flags int) error {
			if !activeDirs[dirfd] {
				t.Errorf("unlink relative to non-active dirfd %d name=%q", dirfd, name)
			}
			if badName(name) {
				t.Errorf("unlink name is not a basename: %q", name)
			}
			if flags != 0 {
				t.Errorf("unlink flags = %#x, want 0", flags)
			}
			sawUnlink = true
			return origUnlink(dirfd, name, flags)
		}
		ops.Read = func(fd int, p []byte) (int, error) {
			if !contentFDs[fd] {
				t.Errorf("read on non-content fd %d", fd)
			}
			sawRead = true
			return origRead(fd, p)
		}
		ops.Close = func(fd int) error {
			err := origClose(fd)
			delete(activeDirs, fd)
			delete(contentFDs, fd)
			return err
		}

		lim := Limits{FSOps: &ops}
		preview := cxPreviewOK(t, logsDir, lim)
		if !preview.Exists || preview.Summary.TotalFiles != 3 || preview.Summary.TotalBytes != 46 {
			t.Fatalf("dirfd preview summary = %+v", preview.Summary)
		}
		rep, err := Purge(context.Background(), logsDir, lim, &preview)
		if err != nil {
			t.Fatalf("dirfd purge: %v", err)
		}
		want := PurgeSummary{
			OperationalFiles: 2, OperationalBytes: 35,
			AuditFiles: 1, AuditBytes: 11,
			TotalFiles: 3, TotalBytes: 46,
			UnknownEntriesPreserved: 1,
		}
		if rep.Summary != want {
			t.Fatalf("dirfd purge summary = %+v, want %+v", rep.Summary, want)
		}
		if !sawDirOpen || !sawContentOpen || !sawRead || !sawUnlink {
			t.Fatalf("expected trace coverage dir=%v content=%v read=%v unlink=%v",
				sawDirOpen, sawContentOpen, sawRead, sawUnlink)
		}
		removed := map[string]bool{
			"state/pscku/logs/pscku.log.2":     true,
			"state/pscku/logs/pscku.log.1":     true,
			"state/pscku/logs/pscku-audit.log": true,
		}
		cxAssertRetained(t, before, snapshotTree(t, base), removed)
	})

	t.Run("malicious unknown dirent names never opened", func(t *testing.T) {
		base, pscku, logsDir := makeLogsLayout(t, true)
		// Plants that traversal-style synthetic names would reach if concatenated.
		writeFileMode(t, filepath.Join(pscku, "victim"), []byte("v1"), 0o600)
		if err := os.Mkdir(filepath.Join(logsDir, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFileMode(t, filepath.Join(logsDir, "sub", "file"), []byte("v2"), 0o600)
		writeFileMode(t, filepath.Join(filepath.Dir(pscku), "victim2"), []byte("v3"), 0o600)
		writeFileMode(t, filepath.Join(base, "victim3"), []byte("v4"), 0o600)
		writeFileMode(t, filepath.Join(logsDir, "victim4"), []byte("v5"), 0o600)
		malicious := []string{
			"../victim",
			"sub/file",
			"pscku.log/../../victim2",
			"../..\\victim3",
			"/etc/passwd",
		}
		malSet := map[string]bool{}
		for _, n := range malicious {
			malSet[n] = true
		}
		before := snapshotTree(t, base)

		newOps := func() (Limits, *traceSink) {
			raw, _ := cxStreamingDirents(cxDirentRecords(malicious, false), false)
			ops, sink := tracedOps(*raw)
			return Limits{FSOps: &ops}, sink
		}
		checkCalls := func(t *testing.T, sink *traceSink) {
			t.Helper()
			for _, c := range sink.snapshot() {
				if malSet[c.Path] || strings.Contains(c.Path, "victim") || strings.Contains(c.Path, "passwd") {
					t.Fatalf("malicious dirent name touched: %+v", c)
				}
				switch c.Op {
				case "read", "write", "unlinkat", "flock", "fsyncdir", "fchmod", "renameat":
					t.Fatalf("read-only operation performed forbidden op: %+v", c)
				case "openat":
					if c.Path != "logs" {
						t.Fatalf("unknown synthetic dirent was opened: %+v", c)
					}
				}
			}
		}

		t.Run("status", func(t *testing.T) {
			lim, sink := newOps()
			st := cxStatusOK(t, context.Background(), logsDir, lim)
			if !st.Exists || st.ScannedEntries != len(malicious) || st.UnknownEntries != len(malicious) ||
				st.Streams != (StreamsStatus{}) {
				t.Fatalf("synthetic status = %+v", st)
			}
			checkCalls(t, sink)
			assertTreeEqual(t, before, snapshotTree(t, base))
		})
		t.Run("show", func(t *testing.T) {
			lim, sink := newOps()
			sh := cxShowOK(t, context.Background(), logsDir, lim)
			if !sh.Exists || sh.ScannedEntries != len(malicious) || sh.UnknownEntries != len(malicious) ||
				len(sh.Records) != 0 || sh.Records == nil || sh.Truncated {
				t.Fatalf("synthetic show = %+v", sh)
			}
			checkCalls(t, sink)
			assertTreeEqual(t, before, snapshotTree(t, base))
		})
		t.Run("preview", func(t *testing.T) {
			lim, sink := newOps()
			p := cxPreviewOK(t, logsDir, lim)
			if !p.Exists || p.Summary != (PurgeSummary{UnknownEntriesPreserved: int64(len(malicious))}) {
				t.Fatalf("synthetic preview = %+v", p)
			}
			checkCalls(t, sink)
			assertTreeEqual(t, before, snapshotTree(t, base))
		})
	})
}

// ---------------------------------------------------------------------------
// 6b. Focused read/unlink fault timing boundaries.
// ---------------------------------------------------------------------------

func TestContractExtraPurgeReadAndUnlinkFailureTiming(t *testing.T) {
	t.Run("read failure on first leaf issues zero unlink", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		ops := failRead(cache.DefaultFSOps(), syscall.EIO, 0)
		opsTraced, sink := tracedOps(ops)
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := cxWantLogError(t, err, codeIOError, opPurge, "")
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("read failure returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge})
		if u, f, r := cxTraceOpCount(sink, "unlinkat"), cxTraceOpCount(sink, "fsyncdir"), cxTraceOpCount(sink, "read"); u != 0 || f != 0 || r != 1 {
			t.Fatalf("unlink/fsync/read = %d/%d/%d, want 0/0/1", u, f, r)
		}
		assertTreeEqual(t, before, snapshotTree(t, logsDir))
	})

	t.Run("unlink failure on second leaf stops after first removal", func(t *testing.T) {
		_, logsDir := cxPurgeLayout(t)
		preview := cxPreviewOK(t, logsDir, Limits{})
		before := snapshotTree(t, logsDir)
		ops := failUnlinkAt(cache.DefaultFSOps(), "", syscall.EIO, 1)
		opsTraced, sink := tracedOps(ops)
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := cxWantLogError(t, err, codeIOError, opPurge, "")
		if !reflect.DeepEqual(rep, PurgeReport{}) {
			t.Fatalf("second unlink failure returned report: %+v", rep)
		}
		cxAssertDetails(t, le, map[string]any{"operation": opPurge})
		if u, f := cxTraceOpCount(sink, "unlinkat"), cxTraceOpCount(sink, "fsyncdir"); u != 2 || f != 1 {
			t.Fatalf("unlink/fsync = %d/%d, want 2/1", u, f)
		}
		removed := map[string]bool{"pscku.log.2": true}
		cxAssertRetained(t, before, snapshotTree(t, logsDir), removed)
	})
}
