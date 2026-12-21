package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

// extraEnvelopeKeys are the fixed record keys present on every emitted line.
var extraEnvelopeKeys = []string{
	"schema_version", "ts", "level", "event", "app_version",
	"component", "invocation_id", "seq", "redaction_version",
}

// extraEventFields is an independent table of the allowlisted event/field
// contract. It intentionally does not read eventSpecs so allowlist drift is
// detected as a test failure.
func extraEventFields() map[Event][]string {
	return map[Event][]string{
		EventAppStart:                   {"mode", "profile", "result", "exit_code", "duration_ms"},
		EventAppExit:                    {"mode", "profile", "result", "exit_code", "duration_ms"},
		EventCommandStart:               {"operation", "result", "error_code", "duration_ms", "target_count"},
		EventCommandFinish:              {"operation", "result", "error_code", "duration_ms", "target_count"},
		EventConfigLoad:                 {"source_class", "result", "error_code"},
		EventRepoRefresh:                {"source_kind", "result", "error_code", "duration_ms", "url_origin", "source_id"},
		EventSourceVerify:               {"source_kind", "result", "error_code", "duration_ms", "url_origin", "source_id"},
		EventPackageResolve:             {"requested", "resolved", "skipped", "source_kind", "result", "error_code"},
		EventPackagePlan:                {"requested", "resolved", "skipped", "source_kind", "result", "error_code"},
		EventTransactionStart:           {"operation", "backend", "result", "error_code", "exit_code", "target_count", "duration_ms", "target_names"},
		EventTransactionFinish:          {"operation", "backend", "result", "error_code", "exit_code", "target_count", "duration_ms", "target_names"},
		EventBuildStart:                 {"sandbox", "result", "error_code", "exit_code", "duration_ms", "artifact_count", "log_retained", "package_base", "commit"},
		EventBuildFinish:                {"sandbox", "result", "error_code", "exit_code", "duration_ms", "artifact_count", "log_retained", "package_base", "commit"},
		EventSecurityVerificationFailed: {"error_code", "source_kind", "operation", "artifact_sha256", "target_names"},
		EventSecurityOverrideUsed:       {"error_code", "source_kind", "operation", "override_kind", "target_names"},
		EventApprovalChanged:            {"action", "approval_kind", "approval_id", "package_base", "commit"},
		EventConsentChanged:             {"purpose", "action", "policy_version"},
		EventDiagnosticsExport:          {"scope", "destination_class", "result", "byte_count"},
		EventTelemetryQueue:             {"category", "record_count", "result", "error_code"},
		EventTelemetryFlush:             {"category", "record_count", "result", "error_code"},
		EventLoggingError:               {"error_code", "dropped_count"},
	}
}

func extraEventOrder() []Event {
	return []Event{
		EventAppStart, EventAppExit, EventCommandStart, EventCommandFinish,
		EventConfigLoad, EventRepoRefresh, EventSourceVerify, EventPackageResolve,
		EventPackagePlan, EventTransactionStart, EventTransactionFinish,
		EventBuildStart, EventBuildFinish, EventSecurityVerificationFailed,
		EventSecurityOverrideUsed, EventApprovalChanged, EventConsentChanged,
		EventDiagnosticsExport, EventTelemetryQueue, EventTelemetryFlush,
		EventLoggingError,
	}
}

func extraDecodeRecord(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		t.Fatalf("record is not newline terminated: %q", raw)
	}
	if _, err := validateStrictRecord(raw); err != nil {
		t.Fatalf("record failed strict validation: %v: %s", err, raw)
	}
	var obj map[string]any
	if err := json.Unmarshal(bytes.TrimSuffix(raw, []byte("\n")), &obj); err != nil {
		t.Fatalf("unmarshal record: %v: %s", err, raw)
	}
	return obj
}

func extraAssertExactKeys(t *testing.T, obj map[string]any, want []string) {
	t.Helper()
	wantSet := make(map[string]struct{}, len(want))
	for _, k := range want {
		wantSet[k] = struct{}{}
	}
	if len(obj) != len(wantSet) {
		var got []string
		for k := range obj {
			got = append(got, k)
		}
		t.Fatalf("record key count = %d (%v), want %d (%v)", len(obj), got, len(wantSet), want)
	}
	for k := range obj {
		if _, ok := wantSet[k]; !ok {
			t.Fatalf("unexpected record key %q in %v", k, obj)
		}
	}
	for k := range wantSet {
		if _, ok := obj[k]; !ok {
			t.Fatalf("missing record key %q in %v", k, obj)
		}
	}
}

func TestContractExtraAllEventsStrictEmit(t *testing.T) {
	expected := extraEventFields()
	order := extraEventOrder()
	if len(order) != 21 || len(expected) != 21 || len(eventSpecs) != 21 {
		t.Fatalf("event catalog size order=%d expected=%d specs=%d, want 21", len(order), len(expected), len(eventSpecs))
	}
	for _, event := range order {
		if _, ok := expected[event]; !ok {
			t.Fatalf("missing expected fields for %q", event)
		}
		if _, ok := eventSpecs[event]; !ok {
			t.Fatalf("event %q missing from eventSpecs", event)
		}
	}
	for event := range eventSpecs {
		if _, ok := expected[event]; !ok {
			t.Fatalf("extra event %q not in independent contract table", event)
		}
	}

	var buf bytes.Buffer
	l, err := New(Config{
		Writer:       &buf,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		AppVersion:   "1.2.3",
		Component:    ComponentAUR,
		InvocationID: "contract-extra-21-events",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var seq uint64
	for _, event := range order {
		event := event
		t.Run(string(event), func(t *testing.T) {
			// Minimal record: only the envelope may be emitted.
			buf.Reset()
			if err := l.Info(event, Fields{}); err != nil {
				t.Fatalf("minimal Info(%s): %v", event, err)
			}
			raw := append([]byte(nil), buf.Bytes()...)
			seq++
			obj := extraDecodeRecord(t, raw)
			extraAssertExactKeys(t, obj, extraEnvelopeKeys)
			if obj["event"] != string(event) || obj["component"] != "aur" ||
				obj["app_version"] != "1.2.3" || obj["invocation_id"] != "contract-extra-21-events" ||
				obj["schema_version"] != "1" || obj["redaction_version"] != "1" ||
				obj["level"] != "INFO" || obj["ts"] != "2023-11-14T22:13:20.000Z" {
				t.Fatalf("unexpected envelope: %s", raw)
			}
			if obj["seq"] != float64(seq) {
				t.Fatalf("seq = %v, want %d", obj["seq"], seq)
			}

			// Full record: exactly the independent allowlisted fields, all valid.
			buf.Reset()
			if err := l.Warn(event, masterTestFields()); err != nil {
				t.Fatalf("full Warn(%s): %v", event, err)
			}
			raw = append([]byte(nil), buf.Bytes()...)
			seq++
			obj = extraDecodeRecord(t, raw)
			wantKeys := append(append([]string(nil), extraEnvelopeKeys...), expected[event]...)
			extraAssertExactKeys(t, obj, wantKeys)
			if obj["level"] != "WARN" {
				t.Fatalf("level = %v, want WARN", obj["level"])
			}
			if obj["seq"] != float64(seq) {
				t.Fatalf("seq = %v, want %d", obj["seq"], seq)
			}
			if _, ok := obj["path"]; ok {
				t.Fatalf("reserved path field was emitted: %s", raw)
			}
			_, hasErrorCode := obj["error_code"]
			errorCodeAllowed := false
			for _, k := range expected[event] {
				if k == "error_code" {
					errorCodeAllowed = true
				}
			}
			if hasErrorCode != errorCodeAllowed {
				t.Fatalf("error_code present=%v want=%v: %s", hasErrorCode, errorCodeAllowed, raw)
			}
		})
	}

	// Additive error_code support on transaction.* and build.* events.
	additive := []Event{EventTransactionStart, EventTransactionFinish, EventBuildStart, EventBuildFinish}
	for _, event := range additive {
		if !eventSpecs[event].has(fieldErrorCode) {
			t.Fatalf("%s lost error_code allowlist", event)
		}
		buf.Reset()
		if err := l.Error(event, Fields{
			Operation: "install",
			Backend:   "pacman",
			Sandbox:   "bwrap",
			Result:    "failure",
			ErrorCode: "runtime.error",
		}); err != nil {
			t.Fatalf("emit %s with error_code: %v", event, err)
		}
		obj := extraDecodeRecord(t, buf.Bytes())
		if obj["error_code"] != "runtime.error" {
			t.Fatalf("%s error_code = %v", event, obj["error_code"])
		}
		buf.Reset()
		if err := l.Error(event, Fields{Result: "failure", ErrorCode: "Bad.Code!"}); err != nil {
			t.Fatalf("emit %s with invalid error_code: %v", event, err)
		}
		obj = extraDecodeRecord(t, buf.Bytes())
		if _, ok := obj["error_code"]; ok {
			t.Fatalf("%s emitted invalid error_code: %s", event, buf.Bytes())
		}
	}

	// error_code is dropped for events that do not allow it.
	buf.Reset()
	if err := l.Info(EventAppStart, Fields{Mode: "online", ErrorCode: "runtime.error"}); err != nil {
		t.Fatalf("app.start with disallowed error_code: %v", err)
	}
	obj := extraDecodeRecord(t, buf.Bytes())
	if _, ok := obj["error_code"]; ok {
		t.Fatalf("app.start emitted disallowed error_code: %s", buf.Bytes())
	}

	// Invalid level and unknown event are rejected without emitting bytes.
	buf.Reset()
	if err := l.Log(Level("TRACE"), EventAppStart, Fields{}); err == nil {
		t.Fatal("invalid level accepted")
	}
	if err := l.Log(LevelInfo, Event("unknown.event"), Fields{}); err == nil {
		t.Fatal("unknown event accepted")
	}
	if buf.Len() != 0 {
		t.Fatalf("rejected logs emitted output: %q", buf.Bytes())
	}
}

func TestContractExtraTrailingRecordRejections(t *testing.T) {
	valid := string(makeValidLine(t))
	validNoNL := strings.TrimSuffix(valid, "\n")
	seqMax := strings.Replace(validNoNL, `"seq":1`, `"seq":`+fmt.Sprint(uint64(^uint64(0))), 1) + "\n"

	cases := map[string][]byte{
		"missing newline":     []byte(validNoNL),
		"crlf terminator":     []byte(validNoNL + "\r\n"),
		"blank line":          []byte("\n"),
		"whitespace only":     []byte(" \t \n"),
		"blank after valid":   []byte(valid + "\n"),
		"duplicate key":       []byte(strings.Replace(validNoNL, `"component":"cli"`, `"component":"cli","component":"cli"`, 1) + "\n"),
		"unknown field":       []byte(strings.Replace(validNoNL, `"redaction_version":"1"`, `"unknown_field":"x","redaction_version":"1"`, 1) + "\n"),
		"oversized tail":      []byte(strings.Repeat("x", MaxRecordBytes+4) + "\n"),
		"sequence max uint64": []byte(seqMax),
	}

	for name, content := range cases {
		content := content
		t.Run(name, func(t *testing.T) {
			dir := testDir(t)
			l := newFSLogger(t, dir, nil)
			active := filepath.Join(dir, FileName)
			writeMode(t, active, content, 0o600)

			if err := l.Info(EventAppExit, Fields{Mode: "online"}); err == nil {
				t.Fatalf("malformed trailing record accepted: %q", content)
			}
			after, err := os.ReadFile(active)
			if err != nil {
				t.Fatalf("read active: %v", err)
			}
			if !bytes.Equal(after, content) {
				t.Fatalf("active log modified on rejection: got %q want %q", after, content)
			}
			if _, err := os.Lstat(filepath.Join(dir, FileName+".1")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("rotation created after trailing rejection: %v", err)
			}
			lockInfo, err := os.Lstat(filepath.Join(dir, FileName+".lock"))
			if err != nil {
				t.Fatalf("lock sidecar missing after rejected write: %v", err)
			}
			if !lockInfo.Mode().IsRegular() || lockInfo.Mode().Perm() != 0o600 {
				t.Fatalf("lock sidecar mode = %v, want regular 0600", lockInfo.Mode())
			}
		})
	}
}

func TestContractExtraRotationCapsCanonicalNamesAndPreflight(t *testing.T) {
	t.Run("normalize rotation caps", func(t *testing.T) {
		opCap := Rotation{MaxBytes: MaxOperationalBytes, MaxFiles: MaxOperationalFiles, MaxAge: MaxOperationalAge}
		auditCap := Rotation{MaxBytes: MaxAuditBytes, MaxFiles: MaxAuditFiles, MaxAge: MaxAuditAge}
		cases := []struct {
			name    string
			in      Rotation
			cap     Rotation
			want    Rotation
			wantErr bool
		}{
			{"operational zero defaults", Rotation{}, opCap, opCap, false},
			{"operational minimums preserved", Rotation{MaxBytes: 1, MaxFiles: 1, MaxAge: time.Nanosecond}, opCap, Rotation{MaxBytes: 1, MaxFiles: 1, MaxAge: time.Nanosecond}, false},
			{"operational exact cap preserved", opCap, opCap, opCap, false},
			{"operational over cap clamped", Rotation{MaxBytes: opCap.MaxBytes + 1, MaxFiles: opCap.MaxFiles + 1, MaxAge: opCap.MaxAge + time.Second}, opCap, opCap, false},
			{"operational partial defaults", Rotation{MaxBytes: 123}, opCap, Rotation{MaxBytes: 123, MaxFiles: opCap.MaxFiles, MaxAge: opCap.MaxAge}, false},
			{"audit zero defaults", Rotation{}, auditCap, auditCap, false},
			{"audit exact cap preserved", auditCap, auditCap, auditCap, false},
			{"audit over cap clamped", Rotation{MaxBytes: auditCap.MaxBytes + 1, MaxFiles: auditCap.MaxFiles + 1, MaxAge: auditCap.MaxAge + time.Second}, auditCap, auditCap, false},
			{"negative bytes", Rotation{MaxBytes: -1}, opCap, Rotation{}, true},
			{"negative files", Rotation{MaxFiles: -1}, opCap, Rotation{}, true},
			{"negative age", Rotation{MaxAge: -time.Nanosecond}, opCap, Rotation{}, true},
			{"negative audit bytes", Rotation{MaxBytes: -1}, auditCap, Rotation{}, true},
		}
		for _, tc := range cases {
			got, err := normalizeRotation(tc.in, tc.cap)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("%s: expected error, got %+v", tc.name, got)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if got != tc.want {
				t.Fatalf("%s: got %+v, want %+v", tc.name, got, tc.want)
			}
		}

		// New stores normalized rotation for injected writers too.
		var buf, auditBuf bytes.Buffer
		l, err := New(Config{
			Writer:       &buf,
			AuditWriter:  &auditBuf,
			Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
			Component:    ComponentCLI,
			InvocationID: "rotation-new",
			Operational:  Rotation{MaxBytes: MaxOperationalBytes * 3, MaxFiles: MaxOperationalFiles + 7, MaxAge: MaxOperationalAge * 2},
			Audit:        Rotation{MaxBytes: MaxAuditBytes * 3, MaxFiles: MaxAuditFiles + 7, MaxAge: MaxAuditAge * 2},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if l.op.rotation != opCap || l.audit.rotation != auditCap {
			t.Fatalf("New did not store clamped rotations: op=%+v audit=%+v", l.op.rotation, l.audit.rotation)
		}
	})

	t.Run("canonical suffix grammar", func(t *testing.T) {
		cases := []struct {
			suffix string
			want   bool
		}{
			{"1", true},
			{"9", true},
			{"10", true},
			{"99", true},
			{strings.Repeat("9", 18), true},
			{"0", false},
			{"00", false},
			{"01", false},
			{"0001", false},
			{"", false},
			{"-1", false},
			{"+1", false},
			{" 1", false},
			{"1 ", false},
			{"1.0", false},
			{"1a", false},
			{"1-2", false},
			{"1/2", false},
			{"١", false},
			{"1e2", false},
			{strings.Repeat("9", 19), false},
			{"18446744073709551615", false},
		}
		for _, tc := range cases {
			if got := canonicalRotationRe.MatchString(tc.suffix); got != tc.want {
				t.Errorf("canonicalRotationRe(%q) = %v, want %v", tc.suffix, got, tc.want)
			}
		}
	})

	t.Run("retention and rotation preserve noncanonical entries", func(t *testing.T) {
		dir := testDir(t)
		now := time.Now().UTC().Truncate(time.Second)
		valid := makeValidLine(t)
		second := bytes.ReplaceAll(valid, []byte(`"seq":1`), []byte(`"seq":2`))
		activeData := append(append([]byte(nil), valid...), second...)
		// Leave room for the active file but not for the next record.
		maxBytes := int64(len(activeData)) + int64(len(valid))/2
		l, err := New(Config{
			Dir:          dir,
			Now:          fixedClock(now),
			AppVersion:   "1.0.0",
			Component:    ComponentCLI,
			InvocationID: "rotation-extra",
			Operational:  Rotation{MaxBytes: maxBytes, MaxFiles: 3, MaxAge: time.Hour},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		active := filepath.Join(dir, FileName)
		writeMode(t, active, activeData, 0o600)

		// Canonical rotations: .1 kept and shifted to .2, .2 becomes oldest and
		// is discarded, .3 and .10 are excess and must be removed.
		writeMode(t, filepath.Join(dir, FileName+".1"), []byte("ROT1"), 0o600)
		writeMode(t, filepath.Join(dir, FileName+".2"), []byte("ROT2"), 0o600)
		writeMode(t, filepath.Join(dir, FileName+".3"), []byte("ROT3"), 0o600)
		writeMode(t, filepath.Join(dir, FileName+".10"), []byte("ROT10"), 0o600)

		noncanonical := map[string]struct {
			data []byte
			mode os.FileMode
		}{
			FileName + ".0":                   {[]byte("NC0"), 0o600},
			FileName + ".00":                  {[]byte("NC00"), 0o600},
			FileName + ".01":                  {[]byte("NC01"), 0o644},
			FileName + ".1.tmp":               {[]byte("NCTMP"), 0o600},
			FileName + ".1a":                  {[]byte("NC1A"), 0o600},
			FileName + "..1":                  {[]byte("NCDOT"), 0o600},
			FileName + ".1234567890123456789": {[]byte("NC19"), 0o600},
		}
		for name, tc := range noncanonical {
			writeMode(t, filepath.Join(dir, name), tc.data, tc.mode)
		}

		if err := l.Info(EventAppExit, Fields{Mode: "online"}); err != nil {
			t.Fatalf("rotation write: %v", err)
		}

		// Active now holds the new single record at seq 1.
		newLines := readLines(t, active)
		if len(newLines) != 1 {
			t.Fatalf("new active lines = %d, want 1", len(newLines))
		}
		newObj := extraDecodeRecord(t, []byte(newLines[0]+"\n"))
		if newObj["event"] != "app.exit" || newObj["seq"] != float64(1) {
			t.Fatalf("new active record = %#v", newObj)
		}

		// The old active shifted to .1, old .1 shifted to .2.
		got1, err := os.ReadFile(filepath.Join(dir, FileName+".1"))
		if err != nil || !bytes.Equal(got1, activeData) {
			t.Fatalf(".1 = %q, %v; want old active", got1, err)
		}
		got2, err := os.ReadFile(filepath.Join(dir, FileName+".2"))
		if err != nil || string(got2) != "ROT1" {
			t.Fatalf(".2 = %q, %v; want ROT1", got2, err)
		}
		for _, gone := range []string{FileName + ".3", FileName + ".10"} {
			if _, err := os.Lstat(filepath.Join(dir, gone)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("excess canonical %s not removed: %v", gone, err)
			}
		}
		rotLines := readLines(t, filepath.Join(dir, FileName+".1"))
		if len(rotLines) != 2 {
			t.Fatalf(".1 lines = %d, want 2", len(rotLines))
		}
		for i, line := range rotLines {
			obj := extraDecodeRecord(t, []byte(line+"\n"))
			if obj["seq"] != float64(i+1) {
				t.Fatalf(".1 line %d seq = %v", i, obj["seq"])
			}
		}

		for name, tc := range noncanonical {
			path := filepath.Join(dir, name)
			data, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(data, tc.data) {
				t.Fatalf("noncanonical %s changed: %q %v", name, data, err)
			}
			info, err := os.Lstat(path)
			if err != nil || info.Mode().Perm() != tc.mode {
				t.Fatalf("noncanonical %s metadata changed: %v %v", name, info, err)
			}
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		canonical := 0
		for _, ent := range entries {
			name := ent.Name()
			path := filepath.Join(dir, name)
			switch {
			case name == FileName:
				canonical++
			case name == FileName+".lock":
				info, err := os.Lstat(path)
				if err != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("lock sidecar metadata: %v %v", info, err)
				}
				continue
			case strings.HasPrefix(name, FileName+".") && canonicalRotationRe.MatchString(strings.TrimPrefix(name, FileName+".")):
				canonical++
			default:
				continue
			}
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 || info.Size() > maxBytes {
				t.Fatalf("canonical entry %s mode=%04o size=%d max=%d", name, info.Mode().Perm(), info.Size(), maxBytes)
			}
		}
		if canonical != 3 {
			t.Fatalf("canonical file count = %d, want 3", canonical)
		}
	})

	t.Run("preflight rejects unsafe rotation and ignores noncanonical special bits", func(t *testing.T) {
		dir := testDir(t)
		l := newFSLogger(t, dir, func(c *Config) {
			c.Operational = Rotation{MaxBytes: 4096, MaxFiles: 4, MaxAge: time.Hour}
		})
		active := filepath.Join(dir, FileName)
		valid := makeValidLine(t)
		writeMode(t, active, valid, 0o600)
		unsafeRot := filepath.Join(dir, FileName+".2")
		writeMode(t, unsafeRot, []byte("UNSAFE-ROT"), 0o600)
		if err := syscall.Chmod(unsafeRot, 0o4600); err != nil {
			t.Fatalf("chmod rotation: %v", err)
		}
		if st, err := lstatRaw(unsafeRot); err != nil || st.Mode&0o7000 == 0 {
			t.Skipf("special mode bit not applied: %v %v", st.Mode&0o7000, err)
		}
		if err := l.Info(EventAppExit, Fields{Mode: "online"}); err == nil {
			t.Fatal("special-bit rotation file accepted")
		}
		after, err := os.ReadFile(active)
		if err != nil || !bytes.Equal(after, valid) {
			t.Fatalf("active modified on unsafe rotation: %q %v", after, err)
		}
		rotData, err := os.ReadFile(unsafeRot)
		if err != nil || string(rotData) != "UNSAFE-ROT" {
			t.Fatalf("unsafe rotation modified: %q %v", rotData, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName+".1")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf(".1 created despite unsafe rotation: %v", err)
		}

		// A noncanonical name with special bits is ignored, not validated.
		dir2 := testDir(t)
		l2 := newFSLogger(t, dir2, nil)
		nc := filepath.Join(dir2, FileName+".01")
		writeMode(t, nc, []byte("NONCANON"), 0o600)
		if err := syscall.Chmod(nc, 0o4600); err != nil {
			t.Fatalf("chmod noncanonical: %v", err)
		}
		if err := l2.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
			t.Fatalf("noncanonical special-bit entry broke write: %v", err)
		}
		data, err := os.ReadFile(nc)
		if err != nil || string(data) != "NONCANON" {
			t.Fatalf("noncanonical file changed: %q %v", data, err)
		}
	})
}

func TestContractExtraRetentionScanAndLockWait(t *testing.T) {
	t.Run("scan bound exact boundary", func(t *testing.T) {
		// With lock+active present the directory reaches exactly MaxScanEntries,
		// so repeated writes must succeed at the limit.
		dir := testDir(t)
		l := newFSLogger(t, dir, nil)
		for i := 0; i < MaxScanEntries-2; i++ {
			writeMode(t, filepath.Join(dir, fmt.Sprintf("u%04d", i)), []byte("x"), 0o600)
		}
		for i := 0; i < 2; i++ {
			if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
				t.Fatalf("write %d at exact scan boundary: %v", i, err)
			}
		}
		if lines := readLines(t, filepath.Join(dir, FileName)); len(lines) != 2 {
			t.Fatalf("active lines = %d, want 2", len(lines))
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != MaxScanEntries {
			t.Fatalf("dir entries = %d, want %d", len(entries), MaxScanEntries)
		}
	})

	t.Run("scan bound rejects after active creation pushes over", func(t *testing.T) {
		dir := testDir(t)
		l := newFSLogger(t, dir, nil)
		for i := 0; i < MaxScanEntries-1; i++ {
			writeMode(t, filepath.Join(dir, fmt.Sprintf("v%04d", i)), []byte("x"), 0o600)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
			t.Fatalf("first write at lock boundary: %v", err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != MaxScanEntries+1 {
			t.Fatalf("dir entries = %d, want %d", len(entries), MaxScanEntries+1)
		}
		before, err := os.ReadFile(filepath.Join(dir, FileName))
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppExit, Fields{Mode: "online"}); err == nil {
			t.Fatal("over-limit directory accepted")
		}
		after, err := os.ReadFile(filepath.Join(dir, FileName))
		if err != nil || !bytes.Equal(after, before) {
			t.Fatalf("active changed on scan-limit rejection: %q %v", after, err)
		}
		info, err := os.Lstat(filepath.Join(dir, FileName+".lock"))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("lock sidecar metadata: %v %v", info, err)
		}
	})

	t.Run("lock wait config bounds and timeout", func(t *testing.T) {
		var buf bytes.Buffer
		for _, cfg := range []Config{
			{LockWait: -time.Nanosecond},
			{LockWait: mathMinDurationForTest()},
		} {
			cfg.Writer = &buf
			cfg.Component = ComponentCLI
			cfg.InvocationID = "lock-config-invalid"
			if _, err := New(cfg); err == nil {
				t.Fatalf("invalid LockWait accepted: %v", cfg.LockWait)
			}
		}
		checkWait := func(t *testing.T, cfgWait, want time.Duration) {
			t.Helper()
			var b bytes.Buffer
			l, err := New(Config{
				Writer:       &b,
				Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
				Component:    ComponentCLI,
				InvocationID: "lock-config-valid",
				LockWait:     cfgWait,
			})
			if err != nil {
				t.Fatalf("New LockWait %v: %v", cfgWait, err)
			}
			if l.op.lockWait != want || l.audit.lockWait != want {
				t.Fatalf("lockWait = %v/%v, want %v", l.op.lockWait, l.audit.lockWait, want)
			}
		}
		checkWait(t, 0, MaxLockWait)
		checkWait(t, MaxLockWait/4, MaxLockWait/4)
		checkWait(t, MaxLockWait, MaxLockWait)
		checkWait(t, MaxLockWait*10, MaxLockWait)

		dir := testDir(t)
		_ = newFSLogger(t, dir, nil)
		lockPath := filepath.Join(dir, FileName+".lock")
		writeMode(t, lockPath, nil, 0o600)
		holder, err := os.OpenFile(lockPath, os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open lock holder: %v", err)
		}
		released := false
		release := func() {
			if released {
				return
			}
			released = true
			_ = syscall.Flock(int(holder.Fd()), syscall.LOCK_UN)
			_ = holder.Close()
		}
		defer release()
		if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatalf("hold flock: %v", err)
		}

		wait := 60 * time.Millisecond
		l, err := New(Config{
			Dir:          dir,
			Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
			Component:    ComponentCLI,
			InvocationID: "lock-timeout-extra",
			LockWait:     wait,
		})
		if err != nil {
			t.Fatalf("New locked dir: %v", err)
		}
		start := time.Now()
		err = l.Info(EventAppStart, Fields{Mode: "online"})
		elapsed := time.Since(start)
		if err == nil || !errors.Is(err, errLockWait) {
			t.Fatalf("contended lock error = %v, want errLockWait", err)
		}
		if elapsed < wait/2 {
			t.Fatalf("lock timeout returned too early: %v", elapsed)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("lock timeout not bounded: %v", elapsed)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("active log created despite lock timeout: %v", err)
		}
		info, err := os.Lstat(lockPath)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("lock sidecar metadata after timeout: %v %v", info, err)
		}

		release()
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
			t.Fatalf("write after lock release: %v", err)
		}
		lines := readLines(t, filepath.Join(dir, FileName))
		if len(lines) != 1 {
			t.Fatalf("lines after lock release = %d, want 1", len(lines))
		}
		extraDecodeRecord(t, []byte(lines[0]+"\n"))
	})
}

// mathMinDurationForTest returns a large negative duration without importing math.
func mathMinDurationForTest() time.Duration {
	return -time.Duration(1<<62 + 1)
}

func TestContractExtraFilesystemAttacksAndResources(t *testing.T) {
	t.Run("special bits on logs directory", func(t *testing.T) {
		for _, mode := range []uint32{0o1700, 0o2700, 0o4700} {
			mode := mode
			t.Run(fmt.Sprintf("%04o", mode), func(t *testing.T) {
				dir := testDir(t)
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				defer syscall.Chmod(dir, 0o700)
				if err := syscall.Chmod(dir, mode); err != nil {
					t.Fatalf("chmod dir %04o: %v", mode, err)
				}
				st, err := lstatRaw(dir)
				if err != nil {
					t.Fatal(err)
				}
				if st.Mode&0o7000 == 0 {
					t.Skipf("special bits not applied for %04o", mode)
				}
				if _, err := New(Config{Dir: dir, Component: ComponentCLI, InvocationID: "special-dir"}); err == nil {
					t.Fatalf("directory with special bits %04o accepted", st.Mode&0o7000)
				}
			})
		}
	})

	t.Run("special bits on active log file", func(t *testing.T) {
		for _, mode := range []uint32{0o1600, 0o2600, 0o4600} {
			mode := mode
			t.Run(fmt.Sprintf("%04o", mode), func(t *testing.T) {
				dir := testDir(t)
				l := newFSLogger(t, dir, nil)
				active := filepath.Join(dir, FileName)
				valid := makeValidLine(t)
				writeMode(t, active, valid, 0o600)
				if err := syscall.Chmod(active, mode); err != nil {
					t.Fatalf("chmod active %04o: %v", mode, err)
				}
				st, err := lstatRaw(active)
				if err != nil || st.Mode&0o7000 == 0 {
					t.Skipf("special bits not applied: %v %v", st.Mode&0o7000, err)
				}
				if err := l.Info(EventAppExit, Fields{Mode: "online"}); err == nil {
					t.Fatalf("active file with special bits %04o accepted", st.Mode&0o7000)
				}
				after, err := os.ReadFile(active)
				if err != nil || !bytes.Equal(after, valid) {
					t.Fatalf("active modified on special-bit rejection: %q %v", after, err)
				}
				if _, err := os.Lstat(filepath.Join(dir, FileName+".1")); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("rotation created after special-bit rejection: %v", err)
				}
			})
		}
	})

	t.Run("ancestor permissions and symlinks", func(t *testing.T) {
		t.Run("group or world writable non-sticky ancestor rejected", func(t *testing.T) {
			for _, mode := range []uint32{0o777, 0o775, 0o757} {
				base := t.TempDir()
				shared := filepath.Join(base, "shared")
				if err := os.Mkdir(shared, 0o700); err != nil {
					t.Fatal(err)
				}
				defer syscall.Chmod(shared, 0o700)
				if err := syscall.Chmod(shared, mode); err != nil {
					t.Fatalf("chmod shared %04o: %v", mode, err)
				}
				logs := filepath.Join(shared, "pscku", "logs")
				if _, err := New(Config{Dir: logs, Component: ComponentCLI, InvocationID: "unsafe-ancestor"}); err == nil {
					t.Fatalf("unknown writable ancestor mode %04o accepted", mode)
				}
				if _, err := os.Lstat(filepath.Join(shared, "pscku")); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("pscku created below unsafe ancestor: %v", err)
				}
			}
		})

		t.Run("sticky ancestor and ordinary read-only ancestor accepted", func(t *testing.T) {
			t.Run("sticky", func(t *testing.T) {
				base := t.TempDir()
				sticky := filepath.Join(base, "sticky")
				if err := os.Mkdir(sticky, 0o700); err != nil {
					t.Fatal(err)
				}
				defer syscall.Chmod(sticky, 0o700)
				if err := syscall.Chmod(sticky, 0o1777); err != nil {
					t.Fatalf("chmod sticky: %v", err)
				}
				logs := filepath.Join(sticky, "pscku", "logs")
				l, err := New(Config{
					Dir:          logs,
					Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
					Component:    ComponentCLI,
					InvocationID: "sticky-ancestor",
				})
				if err != nil {
					t.Fatalf("sticky ancestor rejected: %v", err)
				}
				if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
					t.Fatalf("write below sticky ancestor: %v", err)
				}
				for _, path := range []string{filepath.Join(sticky, "pscku"), logs} {
					info, err := os.Lstat(path)
					if err != nil || info.Mode().Perm() != 0o700 {
						t.Fatalf("%s mode = %v %v, want 0700", path, info, err)
					}
				}
				info, err := os.Lstat(filepath.Join(logs, FileName))
				if err != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("log file metadata: %v %v", info, err)
				}
				st, err := lstatRaw(sticky)
				if err != nil || st.Mode&syscall.S_ISVTX == 0 {
					t.Fatalf("sticky ancestor bit changed: %v %v", st.Mode, err)
				}
			})

			t.Run("read-only world-readable ancestor", func(t *testing.T) {
				base := t.TempDir()
				shared := filepath.Join(base, "shared")
				if err := os.Mkdir(shared, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := syscall.Chmod(shared, 0o755); err != nil {
					t.Fatal(err)
				}
				logs := filepath.Join(shared, "pscku", "logs")
				if _, err := New(Config{
					Dir:          logs,
					Component:    ComponentCLI,
					InvocationID: "readonly-ancestor",
				}); err != nil {
					t.Fatalf("non-writable 0755 ancestor rejected: %v", err)
				}
			})
		})

		t.Run("pscku parent special bits rejected", func(t *testing.T) {
			base := t.TempDir()
			parent := filepath.Join(base, "pscku")
			if err := os.Mkdir(parent, 0o700); err != nil {
				t.Fatal(err)
			}
			defer syscall.Chmod(parent, 0o700)
			if err := syscall.Chmod(parent, 0o2700); err != nil {
				t.Fatalf("chmod parent: %v", err)
			}
			st, err := lstatRaw(parent)
			if err != nil || st.Mode&0o7000 == 0 {
				t.Skipf("special bits not applied to parent: %v %v", st.Mode&0o7000, err)
			}
			if _, err := New(Config{
				Dir:          filepath.Join(parent, "logs"),
				Component:    ComponentCLI,
				InvocationID: "special-parent",
			}); err == nil {
				t.Fatal("special-bit pscku parent accepted")
			}
		})

		t.Run("symlink ancestor rejected", func(t *testing.T) {
			base := t.TempDir()
			real := filepath.Join(base, "real")
			if err := os.Mkdir(real, 0o700); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(base, "link")
			if err := os.Symlink(real, link); err != nil {
				t.Fatal(err)
			}
			if _, err := New(Config{
				Dir:          filepath.Join(link, "pscku", "logs"),
				Component:    ComponentCLI,
				InvocationID: "symlink-ancestor",
			}); err == nil {
				t.Fatal("symlink ancestor accepted")
			}
			entries, err := os.ReadDir(real)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("symlink ancestor target modified: %v", entries)
			}
		})
	})

	t.Run("log directory replaced with symlink after New", func(t *testing.T) {
		dir := testDir(t)
		l := newFSLogger(t, dir, nil)
		target := filepath.Join(t.TempDir(), "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		backup := dir + "-old"
		if err := os.Rename(dir, backup); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, dir); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
			t.Fatal("symlink directory replacement accepted")
		}
		entries, err := os.ReadDir(target)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("replacement target modified: %v", entries)
		}
		if _, err := os.Lstat(filepath.Join(backup, FileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("backup directory was written: %v", err)
		}
	})

	t.Run("active log replaced with symlink after first write", func(t *testing.T) {
		dir := testDir(t)
		l := newFSLogger(t, dir, nil)
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
			t.Fatalf("initial write: %v", err)
		}
		active := filepath.Join(dir, FileName)
		snapshot, err := os.ReadFile(active)
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "victim")
		writeMode(t, target, []byte("VICTIM-CONTENT"), 0o600)
		if err := os.Remove(active); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, active); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppExit, Fields{Mode: "online"}); err == nil {
			t.Fatal("symlinked active log accepted")
		}
		data, err := os.ReadFile(target)
		if err != nil || string(data) != "VICTIM-CONTENT" {
			t.Fatalf("symlink target modified: %q %v", data, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName+".1")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("rotation created after symlink active: %v", err)
		}
		if len(snapshot) == 0 {
			t.Fatal("unexpected empty snapshot")
		}
	})

	t.Run("fifo lock sidecar does not hang", func(t *testing.T) {
		dir := testDir(t)
		l := newFSLogger(t, dir, nil)
		fifo := filepath.Join(dir, FileName+".lock")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- l.Info(EventAppStart, Fields{Mode: "online"})
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("fifo lock sidecar accepted")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("logger blocked on fifo lock sidecar")
		}
		info, err := os.Lstat(fifo)
		if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
			t.Fatalf("fifo lock sidecar mutated: %v %v", info, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("active log created despite fifo lock: %v", err)
		}
	})

	t.Run("repeated failures do not leak descriptors", func(t *testing.T) {
		dir := testDir(t)
		l := newFSLogger(t, dir, nil)
		active := filepath.Join(dir, FileName)
		corrupt := []byte("not-json\n")
		writeMode(t, active, corrupt, 0o600)
		// Warm up so runtime-created descriptors are already accounted for.
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
			t.Fatal("warm-up corrupt tail accepted")
		}
		countFDs := func() int {
			entries, err := os.ReadDir("/proc/self/fd")
			if err != nil {
				t.Skipf("cannot inspect /proc/self/fd: %v", err)
			}
			return len(entries)
		}
		before := countFDs()
		for i := 0; i < 40; i++ {
			if err := l.Info(EventAppExit, Fields{Mode: "online"}); err == nil {
				t.Fatalf("iteration %d corrupt tail accepted", i)
			}
		}
		after := countFDs()
		if after > before+2 {
			t.Fatalf("descriptor count grew from %d to %d after repeated failures", before, after)
		}
		data, err := os.ReadFile(active)
		if err != nil || !bytes.Equal(data, corrupt) {
			t.Fatalf("corrupt active modified: %q %v", data, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName+".1")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("rotation created after failures: %v", err)
		}
	})

	t.Run("sync write and dirfd failure mapping", func(t *testing.T) {
		if err := fsyncRaw(-1); !errors.Is(err, errSyncFailed) {
			t.Fatalf("fsync wrong fd error = %v, want errSyncFailed", err)
		}
		if err := writeAllRaw(-1, []byte("x")); !errors.Is(err, errWriteFailed) {
			t.Fatalf("write wrong fd error = %v, want errWriteFailed", err)
		}
		if err := preadFullRaw(-1, make([]byte, 1), 0); !errors.Is(err, errEntryUnsafe) {
			t.Fatalf("pread wrong fd error = %v, want errEntryUnsafe", err)
		}
		if err := fchmodRaw(-1, 0o600); err == nil {
			t.Fatal("fchmod wrong fd succeeded")
		}
		if err := revalidateLock(nil, os.Geteuid()); !errors.Is(err, errLockFailed) {
			t.Fatalf("nil lock revalidation error = %v", err)
		}
		if err := revalidateLock(&lockHandle{fd: -1}, os.Geteuid()); !errors.Is(err, errLockFailed) {
			t.Fatalf("closed lock revalidation error = %v", err)
		}
		if _, exists, err := statAt(-1, "missing"); err == nil || exists {
			t.Fatalf("statAt wrong dirfd = exists:%v err:%v, want error", exists, err)
		}
		tmp, err := os.CreateTemp(t.TempDir(), "sync-check")
		if err != nil {
			t.Fatal(err)
		}
		defer tmp.Close()
		if err := tmp.Chmod(0o600); err != nil {
			t.Fatal(err)
		}
		if err := writeAllRaw(int(tmp.Fd()), []byte("durable")); err != nil {
			t.Fatalf("writeAllRaw regular file: %v", err)
		}
		if err := fsyncRaw(int(tmp.Fd())); err != nil {
			t.Fatalf("fsync regular file: %v", err)
		}
		buf := make([]byte, len("durable"))
		if err := preadFullRaw(int(tmp.Fd()), buf, 0); err != nil || string(buf) != "durable" {
			t.Fatalf("pread after fsync = %q, %v", buf, err)
		}
	})
}

func TestContractExtraSanitizerBoundsUnicodeURLAndPaths(t *testing.T) {
	const canary = "CANARY_EXTRA_SANITIZE_271828"
	if got := Sanitize("héllo 世界"); got != "héllo 世界" {
		t.Fatalf("safe Unicode changed: %q", got)
	}
	if got := Sanitize("A\r\n\tB"); got != "A   B" {
		t.Fatalf("whitespace mapping = %q, want A   B", got)
	}
	if got := Sanitize("A\x00\x01\x1f\x7f" + string(rune(0x80)) + string(rune(0x9f)) + "B"); got != "AB" {
		t.Fatalf("C0/C1 stripping = %q, want AB", got)
	}
	if got := Sanitize("A\u2028\u2029B"); got != "AB" {
		t.Fatalf("line separator stripping = %q, want AB", got)
	}

	// Every Cf (format) rune in representative blocks is removed.
	cfRunes := []rune{
		0x00AD, 0x061C, 0x070F, 0x180E,
		0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
		0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
		0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
		0x2066, 0x2067, 0x2068, 0x2069, 0x206A, 0x206B, 0x206C, 0x206D, 0x206E, 0x206F,
		0xFEFF, 0xFFF9, 0xFFFA, 0xFFFB,
		0x1BCA0, 0x1BCA1, 0x1BCA2, 0x1BCA3,
		0x1D173, 0x1D17A,
		0xE0001, 0xE0020, 0xE007F,
	}
	for _, r := range cfRunes {
		if !unicode.Is(unicode.Cf, r) {
			t.Fatalf("test rune U+%04X is not category Cf", r)
		}
		if got := Sanitize("A" + string(r) + "B"); got != "AB" {
			t.Fatalf("Cf U+%04X survived sanitization: %q", r, got)
		}
	}

	// Raw input bounds, invalid UTF-8, truncation and boundary secrets.
	boundsCases := []struct {
		name          string
		in            string
		mustNotLeak   string
		wantTruncated bool
	}{
		{
			name:          "huge ascii bounded",
			in:            strings.Repeat("a", MaxInputBytes+1),
			wantTruncated: true,
		},
		{
			name:          "truncation splits rune",
			in:            strings.Repeat("a", MaxInputBytes-1) + "é" + canary,
			mustNotLeak:   canary,
			wantTruncated: true,
		},
		{
			name:          "invalid utf8 repaired",
			in:            "bad\xff\xfe",
			wantTruncated: false,
		},
		{
			name:          "secret after invalid bytes redacted",
			in:            "password=" + canary + "\xff\xfe",
			mustNotLeak:   canary,
			wantTruncated: false,
		},
		{
			name:          "secret near bound redacted",
			in:            "password=" + canary + " " + strings.Repeat("b", MaxInputBytes*2),
			mustNotLeak:   canary,
			wantTruncated: true,
		},
		{
			name:          "secret beyond bound absent",
			in:            strings.Repeat("a", MaxInputBytes) + " password=" + canary,
			mustNotLeak:   canary,
			wantTruncated: true,
		},
		{
			name:        "bidi obfuscated secret",
			in:          "pass\u202eword\u2066=" + canary + "\u2069",
			mustNotLeak: canary,
		},
		{
			name:        "bidi bearer token",
			in:          "\u202eBearer " + canary + "\u202c",
			mustNotLeak: canary,
		},
	}
	for _, tc := range boundsCases {
		t.Run(tc.name, func(t *testing.T) {
			out := Sanitize(tc.in)
			if !utf8.ValidString(out) {
				t.Fatalf("invalid UTF-8 in sanitized output: %q", out)
			}
			if len(out) > MaxFieldBytes {
				t.Fatalf("sanitized length = %d > %d", len(out), MaxFieldBytes)
			}
			if tc.mustNotLeak != "" && strings.Contains(out, tc.mustNotLeak) {
				t.Fatalf("canary leaked from %q: %q", tc.name, out)
			}
			if tc.wantTruncated && !strings.HasSuffix(out, MarkerTruncated) {
				t.Fatalf("expected truncation marker suffix, got %q", out[max(0, len(out)-28):])
			}
			if !tc.wantTruncated && strings.HasSuffix(out, MarkerTruncated) {
				t.Fatalf("unexpected truncation marker: %q", out)
			}
			for _, r := range out {
				if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) {
					t.Fatalf("forbidden control U+%04X survived in %q", r, out)
				}
			}
			if again := Sanitize(out); again != out {
				t.Fatalf("Sanitize not idempotent: %q -> %q", out, again)
			}
		})
	}
	if out := Sanitize("bad\xff\xfe"); out == "" || !utf8.ValidString(out) {
		t.Fatalf("invalid UTF-8 not repaired: %q", out)
	}
	if out := Sanitize("password=" + canary + " " + strings.Repeat("b", MaxInputBytes*2)); !strings.Contains(out, MarkerSecret) {
		t.Fatalf("expected secret marker for bounded secret: %q", out)
	}

	// Text URL sanitization strips credentials, paths, queries and fragments.
	text := "visit https://alice:" + canary + "@mirror.example/repo?token=" + canary + " and password=" + canary
	out := Sanitize(text)
	if strings.Contains(out, canary) {
		t.Fatalf("text URL leaked canary: %q", out)
	}
	if !strings.Contains(out, "https://mirror.example") || strings.Contains(out, "?token") || strings.Contains(out, "alice") {
		t.Fatalf("text URL sanitization mismatch: %q", out)
	}
	if got := Sanitize("https://[2001:db8::1]:8443/x?token=" + canary); strings.Contains(got, canary) || !utf8.ValidString(got) {
		t.Fatalf("IPv6 URL sanitization leaked/invalid: %q", got)
	}

	originCases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"plain", "https://mirror.example", "https://mirror.example"},
		{"uppercase scheme path and query", "HTTPS://Mirror.Example:8443/repo?token=abc#frag", "https://Mirror.Example:8443"},
		{"userinfo stripped", "https://alice:secret@mirror.example/path?x=1#f", "https://mirror.example"},
		{"bare userinfo stripped", "https://user@mirror.example", "https://mirror.example"},
		{"ipv6 host", "https://[2001:db8::1]:8080/x", "https://[2001:db8::1]:8080"},
		{"trailing dot host", "http://mirror.example.", "http://mirror.example"},
		{"ftp scheme", "ftp://mirror.example", "ftp://mirror.example"},
		{"spaces trimmed", " https://mirror.example ", "https://mirror.example"},
		{"marker canonical", MarkerURL, MarkerURL},
		{"custom marker", "<custom-source>", MarkerURL},
		{"missing scheme", "mirror.example", MarkerURL},
		{"javascript scheme", "javascript:alert(1)", MarkerURL},
		{"empty host", "https://", MarkerURL},
		{"embedded space", "https://mirror.example/a b", MarkerURL},
		{"embedded tab", "https://mirror.example\tx", MarkerURL},
		{"embedded newline rejected", "https://mirror.example/x\ny", MarkerURL},
		{"nul rejected", "https://mirror.example\x00", MarkerURL},
		{"control host rejected", "https://mirror.example\x01", MarkerURL},
		{"over input bound", "https://mirror.example/" + strings.Repeat("p", MaxInputBytes), MarkerURL},
		{"over field bound", "https://" + strings.Repeat("p", MaxFieldBytes+1), MarkerURL},
	}
	for _, tc := range originCases {
		t.Run("origin "+tc.name, func(t *testing.T) {
			if got := sanitizeOrigin(tc.in); got != tc.want {
				t.Fatalf("sanitizeOrigin(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	// Origin through a real record is strict-valid and redacted.
	var buf bytes.Buffer
	l, err := New(Config{
		Writer:       &buf,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		Component:    ComponentCLI,
		InvocationID: "origin-record",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Info(EventSourceVerify, Fields{
		SourceKind: "external",
		Result:     "failed",
		URLOrigin:  "https://alice:" + canary + "@mirror.example:8443/repo?token=" + canary,
		Path:       "/home/alice/private",
	}); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	obj := extraDecodeRecord(t, raw)
	if obj["url_origin"] != "https://mirror.example:8443" {
		t.Fatalf("record url_origin = %v", obj["url_origin"])
	}
	if bytes.Contains(raw, []byte(canary)) {
		t.Fatalf("record leaked URL canary: %s", raw)
	}
	if _, ok := obj["path"]; ok {
		t.Fatalf("record emitted path: %s", raw)
	}

	pathCases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"<STATE>", "<STATE>"},
		{"<STATE>/cache/file", "<STATE>/cache/file"},
		{"<CACHE>/v1/pkg-1_2.3", "<CACHE>/v1/pkg-1_2.3"},
		{"<STATE>/a/b/c", "<STATE>/a/b/c"},
		{MarkerPath, MarkerPath},
		{" /etc/pacman.conf ", "/etc/pacman.conf"},
		{"/etc/pacman.d/mirrorlist", "/etc/pacman.d/mirrorlist"},
		{"<state>/x", MarkerPath},
		{"<STATE>/", MarkerPath},
		{"<STATE>/a b", MarkerPath},
		{"<STATE>/bad\x01", MarkerPath},
		{"/etc/passwd", MarkerPath},
		{"/etc/pacman.conf/extra", MarkerPath},
		{"relative/path", MarkerPath},
		{"   ", MarkerPath},
		{"<STATE>/" + strings.Repeat("a", MaxFieldBytes), MarkerPath},
		{strings.Repeat("a", MaxInputBytes+1), MarkerPath},
	}
	for _, tc := range pathCases {
		if got := sanitizePathField(tc.in); got != tc.want {
			t.Errorf("sanitizePathField(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestContractExtraTargetNamesBoundsAndRedaction(t *testing.T) {
	emit := func(t *testing.T, event Event, names []string) (string, map[string]any) {
		t.Helper()
		var buf bytes.Buffer
		l, err := New(Config{
			Writer:       &buf,
			Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
			Component:    ComponentCLI,
			InvocationID: "target-names-extra",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Info(event, Fields{
			Operation:   "install",
			Backend:     "pacman",
			TargetNames: names,
		}); err != nil {
			t.Fatalf("emit %s: %v", event, err)
		}
		raw := append([]byte(nil), buf.Bytes()...)
		obj := extraDecodeRecord(t, raw)
		return string(raw), obj
	}

	names16 := make([]string, 16)
	for i := range names16 {
		names16[i] = "pkg-" + fmt.Sprintf("%02d", i) + "@._+/-"
	}
	raw, obj := emit(t, EventTransactionStart, names16)
	arr, ok := obj["target_names"].([]any)
	if !ok || len(arr) != 16 {
		t.Fatalf("16 target_names not emitted: %s", raw)
	}
	for i, v := range arr {
		if v != names16[i] {
			t.Fatalf("target_names[%d] = %v, want %q", i, v, names16[i])
		}
	}

	// Maximum-length item accepted; one byte over length is dropped.
	maxName := strings.Repeat("p", 128)
	overName := strings.Repeat("p", 129)
	raw, obj = emit(t, EventTransactionFinish, []string{maxName})
	arr, ok = obj["target_names"].([]any)
	if !ok || len(arr) != 1 || arr[0] != maxName {
		t.Fatalf("128-byte name not emitted: %s", raw)
	}
	raw, obj = emit(t, EventTransactionFinish, []string{overName})
	if _, exists := obj["target_names"]; exists {
		t.Fatalf("129-byte name emitted: %s", raw)
	}

	// 17 valid names reject the entire array (no truncation to 16).
	names17 := append(append([]string(nil), names16...), "seventeen")
	raw, obj = emit(t, EventTransactionStart, names17)
	if _, exists := obj["target_names"]; exists {
		t.Fatalf("17 target_names emitted: %s", raw)
	}

	// Invalid items are dropped individually and never leak canaries.
	const canary = "CANARY_TARGET_NAME_1618"
	mixed := []string{
		"valid-one",
		"has space " + canary,
		"token=" + canary,
		"col:on",
		"é" + canary,
		strings.Repeat("z", MaxInputBytes+1),
		strings.Repeat("q", 129),
		"",
		"valid_two-2@x.y/z",
	}
	raw, obj = emit(t, EventTransactionStart, mixed)
	if strings.Contains(raw, canary) {
		t.Fatalf("target_names leaked canary: %s", raw)
	}
	arr, ok = obj["target_names"].([]any)
	if !ok || len(arr) != 2 || arr[0] != "valid-one" || arr[1] != "valid_two-2@x.y/z" {
		t.Fatalf("filtered target_names = %#v from %s", obj["target_names"], raw)
	}
	raw, obj = emit(t, EventTransactionStart, []string{"bad name", "token=" + canary})
	if _, exists := obj["target_names"]; exists {
		t.Fatalf("all-invalid target_names emitted: %s", raw)
	}

	// Empty/nil omitted; events without target_names drop the field.
	for _, names := range [][]string{nil, []string{}} {
		raw, obj = emit(t, EventTransactionStart, names)
		if _, ok := obj["target_names"]; ok {
			t.Fatalf("empty target_names emitted: %s", raw)
		}
	}
	raw, obj = emit(t, EventAppStart, []string{"valid-one"})
	if _, ok := obj["target_names"]; ok {
		t.Fatalf("app.start emitted target_names: %s", raw)
	}
}

func TestContractExtraDiagnosticAndSecretCanaries(t *testing.T) {
	const canary = "CANARY_EXTRA_DIAG_314159"
	secret := Secret(canary)
	for _, formatted := range []string{
		secret.String(),
		secret.GoString(),
		fmt.Sprintf("%v", secret),
		fmt.Sprintf("%#v", secret),
		fmt.Sprintf("%s", secret),
	} {
		if strings.Contains(formatted, canary) || formatted != MarkerSecret {
			t.Fatalf("Secret formatting leaked or wrong: %q", formatted)
		}
	}
	encodedJSON, err := json.Marshal(secret)
	if err != nil || strings.Contains(string(encodedJSON), canary) || string(encodedJSON) != `"`+MarkerSecret+`"` {
		t.Fatalf("Secret JSON = %s, %v", encodedJSON, err)
	}
	encodedText, err := secret.MarshalText()
	if err != nil || strings.Contains(string(encodedText), canary) || string(encodedText) != MarkerSecret {
		t.Fatalf("Secret text = %s, %v", encodedText, err)
	}
	if val := secret.LogValue(); strings.Contains(val.String(), canary) || strings.Contains(fmt.Sprint(val.Any()), canary) {
		t.Fatalf("Secret LogValue leaked: %v", val)
	}

	secretDetails := map[string]any{
		"password":         canary,
		"passwd":           canary,
		"api_key":          canary,
		"x_api_key":        canary,
		"access_token":     canary,
		"refresh_token":    canary,
		"auth_token":       canary,
		"private_key":      canary,
		"client_secret":    canary,
		"session_id":       canary,
		"authorization":    canary,
		"cookie":           canary,
		"askpass":          canary,
		"sudo_pass":        canary,
		"env":              canary,
		"environment":      canary,
		"config":           canary,
		"body":             canary,
		"raw":              canary,
		"password_complex": make(chan int),
	}
	diag := Diagnostic{
		Severity:  "error",
		Code:      "security.verification_failed",
		Stage:     "verify",
		Message:   "password=" + canary + " \r\n\x00\x1b[31m",
		Subject:   "Authorization: Bearer " + canary,
		Hint:      "https://alice:" + canary + "@mirror.example/?token=" + canary,
		Retryable: "bounded_idempotent",
		Details:   secretDetails,
	}
	rendered, err := RenderDiagnostic(diag)
	if err != nil {
		t.Fatalf("RenderDiagnostic secret details: %v", err)
	}
	if bytes.Contains(rendered, []byte(canary)) {
		t.Fatalf("diagnostic leaked canary: %s", rendered)
	}
	if bytes.ContainsAny(rendered, "\r\n\x00\x1b") {
		t.Fatalf("diagnostic kept raw controls: %q", rendered)
	}
	if bytes.HasSuffix(rendered, []byte("\n")) {
		t.Fatalf("diagnostic unexpectedly ends with newline: %q", rendered)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rendered, &decoded); err != nil {
		t.Fatalf("diagnostic JSON: %v", err)
	}
	details, ok := decoded["details"].(map[string]any)
	if !ok {
		t.Fatalf("diagnostic details missing: %s", rendered)
	}
	for key := range secretDetails {
		if details[key] != MarkerSecret {
			t.Fatalf("secret detail %q = %#v, want %q", key, details[key], MarkerSecret)
		}
	}
	for key := range decoded {
		for _, r := range key {
			if r >= 'A' && r <= 'Z' {
				t.Fatalf("diagnostic emitted uppercase key %q", key)
			}
		}
	}

	// Nested sanitization and deterministic rendering.
	nested := Diagnostic{
		Severity: "warning",
		Code:     "planner.dependency.ignored",
		Stage:    "resolve",
		Message:  "message password=" + canary,
		Subject:  "Bearer " + canary,
		Hint:     "cookie=" + canary,
		Details: map[string]any{
			"note":   "password=" + canary + " cookie=" + canary,
			"items":  []string{"password=" + canary, "safe"},
			"nested": map[string]any{"inner": "https://u:" + canary + "@mirror.example/p?q=" + canary},
			"list": []any{
				"password=" + canary,
				map[string]any{"secret_value": canary},
				float64(1.5), int(3), int64(4), true, nil,
			},
		},
	}
	first, err := RenderDiagnostic(nested)
	if err != nil {
		t.Fatalf("nested diagnostic: %v", err)
	}
	second, err := RenderDiagnostic(nested)
	if err != nil {
		t.Fatalf("nested diagnostic second: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("diagnostic rendering not deterministic: %s vs %s", first, second)
	}
	if bytes.Contains(first, []byte(canary)) {
		t.Fatalf("nested diagnostic leaked canary: %s", first)
	}
	for _, bad := range []string{`"secret_value":"` + canary, `"inner":"https://u:`} {
		if bytes.Contains(first, []byte(bad)) {
			t.Fatalf("nested diagnostic kept %q: %s", bad, first)
		}
	}

	t.Run("depth bound", func(t *testing.T) {
		nest := func(levels int) any {
			var v any = "leaf"
			for i := 0; i < levels; i++ {
				v = map[string]any{"k": v}
			}
			return v
		}
		if _, err := RenderDiagnostic(Diagnostic{
			Severity: "error", Code: "a.b", Stage: "all", Message: "x",
			Details: map[string]any{"deep": nest(4)},
		}); err != nil {
			t.Fatalf("depth 4 rejected: %v", err)
		}
		if _, err := RenderDiagnostic(Diagnostic{
			Severity: "error", Code: "a.b", Stage: "all", Message: "x",
			Details: map[string]any{"deep": nest(5)},
		}); err == nil {
			t.Fatal("depth 5 accepted")
		}
	})

	t.Run("keys items nodes bytes bounds", func(t *testing.T) {
		base := func(details map[string]any) Diagnostic {
			return Diagnostic{Severity: "error", Code: "a.b", Stage: "all", Message: "x", Details: details}
		}
		makeKeys := func(n int) map[string]any {
			m := make(map[string]any, n)
			for i := 0; i < n; i++ {
				m[fmt.Sprintf("k%d", i)] = "v"
			}
			return m
		}
		if _, err := RenderDiagnostic(base(makeKeys(maxDetailKeys))); err != nil {
			t.Fatalf("max keys rejected: %v", err)
		}
		if _, err := RenderDiagnostic(base(makeKeys(maxDetailKeys + 1))); err == nil {
			t.Fatal("too many keys accepted")
		}

		makeItems := func(n int) []any {
			v := make([]any, n)
			for i := range v {
				v[i] = "a"
			}
			return v
		}
		makeStrings := func(n int) []string {
			v := make([]string, n)
			for i := range v {
				v[i] = "a"
			}
			return v
		}
		if _, err := RenderDiagnostic(base(map[string]any{"i": makeItems(maxDetailItems)})); err != nil {
			t.Fatalf("max []any items rejected: %v", err)
		}
		if _, err := RenderDiagnostic(base(map[string]any{"i": makeItems(maxDetailItems + 1)})); err == nil {
			t.Fatal("too many []any items accepted")
		}
		if _, err := RenderDiagnostic(base(map[string]any{"s": makeStrings(maxDetailItems)})); err != nil {
			t.Fatalf("max []string items rejected: %v", err)
		}
		if _, err := RenderDiagnostic(base(map[string]any{"s": makeStrings(maxDetailItems + 1)})); err == nil {
			t.Fatal("too many []string items accepted")
		}

		outer := make([]any, 32)
		for i := range outer {
			outer[i] = makeItems(16)
		}
		if _, err := RenderDiagnostic(base(map[string]any{"nodes": outer})); err == nil {
			t.Fatal("node limit not enforced")
		}

		makeLargeValues := func(n int) map[string]any {
			m := make(map[string]any, n)
			for i := 0; i < n; i++ {
				m[fmt.Sprintf("key%d", i)] = strings.Repeat("a", MaxFieldBytes)
			}
			return m
		}
		if _, err := RenderDiagnostic(base(makeLargeValues(7))); err != nil {
			t.Fatalf("7 large detail values rejected: %v", err)
		}
		if _, err := RenderDiagnostic(base(makeLargeValues(8))); err == nil {
			t.Fatal("oversized detail bytes accepted")
		}

		invalidKeys := []string{"Upper", "1key", "a-b", strings.Repeat("a", 65), strings.Repeat("a", MaxInputBytes+1)}
		for _, key := range invalidKeys {
			if _, err := RenderDiagnostic(base(map[string]any{key: "v"})); err == nil {
				t.Fatalf("invalid detail key %q accepted", key)
			}
		}
		invalidValues := []any{
			-1, int64(-1), math.NaN(), math.Inf(1), math.Inf(-1),
			struct{}{}, complex128(1 + 2i), func() {}, make(chan int), map[int]any{1: "x"},
		}
		for _, val := range invalidValues {
			if _, err := RenderDiagnostic(base(map[string]any{"v": val})); err == nil {
				t.Fatalf("invalid detail value %#v accepted", val)
			}
		}
	})

	t.Run("field validation and safe error messages", func(t *testing.T) {
		validStages := []string{"resolve", "fetch", "verify", "build", "elevate_install", "record_state", "all"}
		for _, stage := range validStages {
			if _, err := RenderDiagnostic(Diagnostic{Severity: "warning", Code: "a.b", Stage: stage, Message: "x"}); err != nil {
				t.Fatalf("valid stage %q rejected: %v", stage, err)
			}
		}
		validRetry := []string{"none", "bounded_idempotent", "after_replan"}
		for _, retry := range validRetry {
			if _, err := RenderDiagnostic(Diagnostic{Severity: "error", Code: "a.b", Stage: "all", Message: "x", Retryable: retry}); err != nil {
				t.Fatalf("valid retryable %q rejected: %v", retry, err)
			}
		}

		badFieldCases := []struct {
			name string
			diag Diagnostic
		}{
			{"severity uppercase", Diagnostic{Severity: "WARN", Code: "a.b", Stage: "all", Message: "x"}},
			{"severity unknown", Diagnostic{Severity: "info", Code: "a.b", Stage: "all", Message: "x"}},
			{"code uppercase", Diagnostic{Severity: "error", Code: "A.b", Stage: "all", Message: "x"}},
			{"code no dot", Diagnostic{Severity: "error", Code: "abc", Stage: "all", Message: "x"}},
			{"code trailing dot", Diagnostic{Severity: "error", Code: "a.", Stage: "all", Message: "x"}},
			{"code leading dot", Diagnostic{Severity: "error", Code: ".a.b", Stage: "all", Message: "x"}},
			{"code over input bound", Diagnostic{Severity: "error", Code: strings.Repeat("a", MaxInputBytes+1) + ".b", Stage: "all", Message: "x"}},
			{"stage uppercase", Diagnostic{Severity: "error", Code: "a.b", Stage: "All", Message: "x"}},
			{"stage unknown", Diagnostic{Severity: "error", Code: "a.b", Stage: "other", Message: "x"}},
			{"retryable unknown", Diagnostic{Severity: "error", Code: "a.b", Stage: "all", Message: "x", Retryable: "maybe"}},
			{"empty message", Diagnostic{Severity: "error", Code: "a.b", Stage: "all", Message: ""}},
			{"control only message", Diagnostic{Severity: "error", Code: "a.b", Stage: "all", Message: " \r\n\x00\t "}},
			{"invalid detail value", Diagnostic{Severity: "error", Code: "a.b", Stage: "all", Message: "x", Details: map[string]any{"v": struct{ X string }{canary}}}},
		}
		for _, tc := range badFieldCases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := RenderDiagnostic(tc.diag); err == nil {
					t.Fatal("invalid diagnostic accepted")
				} else if strings.Contains(err.Error(), canary) {
					t.Fatalf("error leaked canary: %v", err)
				}
			})
		}
		for _, bad := range []Diagnostic{
			{Severity: "error", Code: "Bad." + canary, Stage: "all", Message: "x"},
			{Severity: "error", Code: "a.b", Stage: "Bad" + canary, Message: "x"},
			{Severity: "error", Code: "a.b", Stage: "all", Message: "x", Retryable: canary},
			{Severity: "error", Code: "a.b", Stage: "all", Message: "x", Details: map[string]any{"Upper" + canary: "v"}},
		} {
			if _, err := RenderDiagnostic(bad); err == nil {
				t.Fatal("canary-bearing invalid diagnostic accepted")
			} else if strings.Contains(err.Error(), canary) {
				t.Fatalf("diagnostic error leaked canary: %v", err)
			}
		}

		longDiag := Diagnostic{
			Severity: "error",
			Code:     "a.b",
			Stage:    "all",
			Message:  strings.Repeat("m", MaxInputBytes+50),
			Subject:  strings.Repeat("s", MaxFieldBytes*2),
			Hint:     strings.Repeat("h", MaxFieldBytes*2),
		}
		raw, err := RenderDiagnostic(longDiag)
		if err != nil {
			t.Fatalf("long diagnostic: %v", err)
		}
		if len(raw) > MaxRecordBytes {
			t.Fatalf("long diagnostic size %d > %d", len(raw), MaxRecordBytes)
		}
		var dec map[string]any
		if err := json.Unmarshal(raw, &dec); err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"message", "subject", "hint"} {
			s, _ := dec[field].(string)
			if len(s) > MaxFieldBytes || !strings.HasSuffix(s, MarkerTruncated) {
				t.Fatalf("long diagnostic %s len=%d suffix=%q", field, len(s), s[max(0, len(s)-20):])
			}
		}
		// Detail sanity success path: all supported scalar/container shapes.
		var nilAny any
		good, err := RenderDiagnostic(Diagnostic{
			Severity: "warning", Code: "a.b", Stage: "all", Message: "ok",
			Details: map[string]any{
				"str": "v", "bool": true, "int": int(1), "int64": int64(2),
				"float": float64(1.25), "nil": nilAny, "strings": []string{"a"},
				"anys": []any{"b", int(2), nil},
			},
		})
		if err != nil {
			t.Fatalf("supported detail shapes rejected: %v", err)
		}
		var goodDec map[string]any
		if err := json.Unmarshal(good, &goodDec); err != nil {
			t.Fatal(err)
		}
	})
}

func TestContractExtraInjectedWriterCompatibilityAndSeq(t *testing.T) {
	t.Run("shared writer serializes mixed operational and audit events", func(t *testing.T) {
		rec := &extraRecordingWriter{}
		l, err := New(Config{
			Writer:       rec,
			Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
			AppVersion:   "2.0.0",
			Component:    ComponentDiagnostics,
			InvocationID: "writer-shared-seq",
		})
		if err != nil {
			t.Fatal(err)
		}
		events := []Event{
			EventAppStart, EventSecurityVerificationFailed, EventCommandStart,
			EventApprovalChanged, EventAppExit,
		}
		for i, event := range events {
			fields := Fields{}
			if event == EventAppStart || event == EventAppExit {
				fields.Mode = "online"
			}
			if err := l.Info(event, fields); err != nil {
				t.Fatalf("emit %d %s: %v", i, event, err)
			}
		}
		calls := rec.snapshot()
		if len(calls) != len(events) {
			t.Fatalf("writer calls = %d, want %d", len(calls), len(events))
		}
		for i, call := range calls {
			if bytes.Count(call, []byte("\n")) != 1 || !bytes.HasSuffix(call, []byte("\n")) {
				t.Fatalf("call %d is not one complete line: %q", i, call)
			}
			obj := extraDecodeRecord(t, call)
			if obj["event"] != string(events[i]) {
				t.Fatalf("call %d event = %v, want %s", i, obj["event"], events[i])
			}
			if obj["seq"] != float64(i+1) {
				t.Fatalf("call %d seq = %v, want %d", i, obj["seq"], i+1)
			}
		}
	})

	t.Run("separate audit writer has independent sequence", func(t *testing.T) {
		var opBuf, auditBuf bytes.Buffer
		l, err := New(Config{
			Writer:       &opBuf,
			AuditWriter:  &auditBuf,
			Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
			Component:    ComponentCLI,
			InvocationID: "writer-separate-audit",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
			t.Fatal(err)
		}
		if err := l.Warn(EventSecurityVerificationFailed, Fields{ErrorCode: "verify.failed"}); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventCommandStart, Fields{Operation: "install"}); err != nil {
			t.Fatal(err)
		}
		if err := l.Warn(EventApprovalChanged, Fields{Action: "approve"}); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppExit, Fields{Mode: "online"}); err != nil {
			t.Fatal(err)
		}
		opLines := strings.Split(strings.TrimSuffix(opBuf.String(), "\n"), "\n")
		auditLines := strings.Split(strings.TrimSuffix(auditBuf.String(), "\n"), "\n")
		if len(opLines) != 3 || len(auditLines) != 2 {
			t.Fatalf("op lines=%d audit lines=%d, want 3/2", len(opLines), len(auditLines))
		}
		wantOp := []Event{EventAppStart, EventCommandStart, EventAppExit}
		for i, line := range opLines {
			obj := extraDecodeRecord(t, []byte(line+"\n"))
			if obj["event"] != string(wantOp[i]) || obj["seq"] != float64(i+1) {
				t.Fatalf("op line %d = %#v", i, obj)
			}
		}
		wantAudit := []Event{EventSecurityVerificationFailed, EventApprovalChanged}
		for i, line := range auditLines {
			obj := extraDecodeRecord(t, []byte(line+"\n"))
			if obj["event"] != string(wantAudit[i]) || obj["seq"] != float64(i+1) {
				t.Fatalf("audit line %d = %#v", i, obj)
			}
		}
	})

	t.Run("writer failures are fail-safe and leak nothing", func(t *testing.T) {
		const canary = "WRITER_FAIL_CANARY_112358"
		writers := []struct {
			name string
			w    io.Writer
		}{
			{"short write", extraShortWriter{}},
			{"error with canary", extraFailWriter{err: errors.New("disk full " + canary)}},
			{"partial with error", extraPartialErrWriter{n: 3, err: errors.New("broken " + canary)}},
			{"error after full write", extraPartialErrWriter{full: true, err: errors.New("flush " + canary)}},
		}
		for _, tc := range writers {
			t.Run(tc.name, func(t *testing.T) {
				l, err := New(Config{
					Writer:       tc.w,
					Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
					Component:    ComponentCLI,
					InvocationID: "writer-fail",
				})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				err = l.Info(EventAppStart, Fields{Mode: "online"})
				if err == nil {
					t.Fatal("writer failure accepted")
				}
				if strings.Contains(err.Error(), canary) || !strings.HasPrefix(err.Error(), "logging: ") {
					t.Fatalf("writer error leaked or not fixed: %v", err)
				}
			})
		}
	})

	t.Run("disabled and zero-value loggers are safe", func(t *testing.T) {
		rec := &extraRecordingWriter{}
		l, err := New(Config{Disabled: true, Writer: rec, LockWait: -1})
		if err != nil || l == nil {
			t.Fatalf("disabled New: %v %v", l, err)
		}
		if err := l.Error(EventAppStart, Fields{Mode: "online"}); err != nil {
			t.Fatalf("disabled log: %v", err)
		}
		if len(rec.snapshot()) != 0 {
			t.Fatal("disabled logger wrote records")
		}
		var nilLogger *Logger
		if err := nilLogger.Info(EventAppStart, Fields{}); err != nil {
			t.Fatalf("nil logger returned error: %v", err)
		}
	})

	t.Run("config validation and deterministic defaults", func(t *testing.T) {
		var buf bytes.Buffer
		invalid := []Config{
			{Writer: &buf, Level: "TRACE", Component: ComponentCLI, InvocationID: "cfg"},
			{Writer: &buf, AppVersion: "-bad", Component: ComponentCLI, InvocationID: "cfg"},
			{Writer: &buf, AppVersion: "v 1", Component: ComponentCLI, InvocationID: "cfg"},
			{Writer: &buf, Component: "unknown", InvocationID: "cfg"},
			{Writer: &buf, Component: ComponentCLI, InvocationID: "bad id!"},
			{Writer: &buf, Component: ComponentCLI, InvocationID: strings.Repeat("a", 65)},
		}
		for i, cfg := range invalid {
			if _, err := New(cfg); err == nil {
				t.Fatalf("invalid config %d accepted: %+v", i, cfg)
			}
		}
		if buf.Len() != 0 {
			t.Fatalf("invalid config emitted output: %q", buf.Bytes())
		}
		l, err := New(Config{Writer: &buf, Now: fixedClock(time.Unix(1700000000, 0).UTC())})
		if err != nil {
			t.Fatalf("default config: %v", err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
			t.Fatal(err)
		}
		obj := extraDecodeRecord(t, buf.Bytes())
		if obj["app_version"] != "0.0.0" || obj["component"] != "cli" || obj["level"] != "INFO" {
			t.Fatalf("defaults not applied: %s", buf.Bytes())
		}
		inv, _ := obj["invocation_id"].(string)
		if len(inv) != 32 || !invocationRe.MatchString(inv) {
			t.Fatalf("generated invocation_id invalid: %q", inv)
		}
	})
}

type extraRecordingWriter struct {
	mu    sync.Mutex
	calls [][]byte
}

func (w *extraRecordingWriter) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	w.mu.Lock()
	w.calls = append(w.calls, cp)
	w.mu.Unlock()
	return len(p), nil
}

func (w *extraRecordingWriter) snapshot() [][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([][]byte, len(w.calls))
	copy(out, w.calls)
	return out
}

type extraShortWriter struct{}

func (extraShortWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return len(p) - 1, nil
}

type extraFailWriter struct{ err error }

func (w extraFailWriter) Write(p []byte) (int, error) { return 0, w.err }

type extraPartialErrWriter struct {
	n    int
	full bool
	err  error
}

func (w extraPartialErrWriter) Write(p []byte) (int, error) {
	if w.full {
		return len(p), w.err
	}
	return w.n, w.err
}

func TestContractExtraConcurrencyAndRace(t *testing.T) {
	t.Run("shared logger writer mixed concurrency", func(t *testing.T) {
		var buf bytes.Buffer
		l, err := New(Config{
			Writer:       &buf,
			Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
			AppVersion:   "1.0.0",
			Component:    ComponentCLI,
			InvocationID: "concurrent-extra-writer",
		})
		if err != nil {
			t.Fatal(err)
		}
		const goroutines = 8
		const perGoroutine = 20
		var wg sync.WaitGroup
		errCh := make(chan error, goroutines*perGoroutine)
		for g := 0; g < goroutines; g++ {
			g := g
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < perGoroutine; i++ {
					var event Event
					switch (g + i) % 5 {
					case 0:
						event = EventAppStart
					case 1:
						event = EventSecurityVerificationFailed
					case 2:
						event = EventCommandFinish
					case 3:
						event = EventApprovalChanged
					default:
						event = EventAppExit
					}
					errCh <- l.Info(event, Fields{
						Mode:        "online",
						Operation:   "install",
						ErrorCode:   "runtime.error",
						TargetCount: intPtr(i),
					})
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatalf("concurrent writer log: %v", err)
			}
		}
		lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
		want := goroutines * perGoroutine
		if len(lines) != want {
			t.Fatalf("lines = %d, want %d", len(lines), want)
		}
		seen := make(map[uint64]bool, want)
		for i, line := range lines {
			obj := decodeLine(t, line)
			seq := uint64(obj["seq"].(float64))
			if seq == 0 || seen[seq] {
				t.Fatalf("line %d invalid or duplicate seq %d", i, seq)
			}
			seen[seq] = true
			if seq != uint64(i+1) {
				t.Fatalf("line %d seq = %d, want %d", i, seq, i+1)
			}
			if _, err := validateStrictRecord([]byte(line + "\n")); err != nil {
				t.Fatalf("line %d invalid: %v", i, err)
			}
		}
	})

	t.Run("separate op and audit writers concurrent", func(t *testing.T) {
		opRec := &extraRecordingWriter{}
		auditRec := &extraRecordingWriter{}
		l, err := New(Config{
			Writer:       opRec,
			AuditWriter:  auditRec,
			Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
			AppVersion:   "1.0.0",
			Component:    ComponentCLI,
			InvocationID: "concurrent-extra-split",
		})
		if err != nil {
			t.Fatal(err)
		}
		const perStream = 30
		var wg sync.WaitGroup
		errCh := make(chan error, perStream*3)
		wg.Add(3)
		go func() {
			defer wg.Done()
			for i := 0; i < perStream; i++ {
				errCh <- l.Info(EventCommandStart, Fields{Operation: "install"})
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < perStream; i++ {
				errCh <- l.Warn(EventSecurityOverrideUsed, Fields{ErrorCode: "security.override"})
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < perStream; i++ {
				errCh <- l.Warn(EventConsentChanged, Fields{Purpose: "diagnostics", Action: "grant"})
			}
		}()
		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatalf("split writer log: %v", err)
			}
		}
		checkStream := func(name string, calls [][]byte, want int) {
			t.Helper()
			if len(calls) != want {
				t.Fatalf("%s calls = %d, want %d", name, len(calls), want)
			}
			seen := make(map[uint64]bool, want)
			for i, call := range calls {
				if bytes.Count(call, []byte("\n")) != 1 {
					t.Fatalf("%s call %d torn: %q", name, i, call)
				}
				obj := extraDecodeRecord(t, call)
				seq := uint64(obj["seq"].(float64))
				if seq == 0 || seen[seq] {
					t.Fatalf("%s duplicate/invalid seq %d", name, seq)
				}
				seen[seq] = true
			}
			for i := uint64(1); i <= uint64(want); i++ {
				if !seen[i] {
					t.Fatalf("%s missing seq %d", name, i)
				}
			}
		}
		checkStream("operational", opRec.snapshot(), perStream)
		checkStream("audit", auditRec.snapshot(), perStream*2)
	})

	t.Run("concurrent filesystem writers with rotation", func(t *testing.T) {
		dir := testDir(t)
		const loggers = 3
		const perLogger = 8
		now := fixedClock(time.Unix(1700000000, 0).UTC())
		logs := make([]*Logger, loggers)
		for i := range logs {
			l, err := New(Config{
				Dir:          dir,
				Now:          now,
				AppVersion:   "1.0.0",
				Component:    ComponentCLI,
				InvocationID: fmt.Sprintf("concurrent-fs-%d", i),
				Operational:  Rotation{MaxBytes: 700, MaxFiles: 3, MaxAge: time.Hour},
			})
			if err != nil {
				t.Fatalf("New %d: %v", i, err)
			}
			logs[i] = l
		}
		var wg sync.WaitGroup
		errCh := make(chan error, loggers*perLogger)
		for i, l := range logs {
			i, l := i, l
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < perLogger; j++ {
					errCh <- l.Info(EventCommandFinish, Fields{
						Operation:   "install",
						Result:      "ok",
						DurationMS:  int64Ptr(int64(i*100 + j)),
						TargetCount: intPtr(j),
					})
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatalf("concurrent filesystem log: %v", err)
			}
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		allowed := map[string]bool{
			FileName: true, FileName + ".1": true, FileName + ".2": true, FileName + ".lock": true,
		}
		canonical := 0
		for _, ent := range entries {
			name := ent.Name()
			if !allowed[name] {
				t.Fatalf("unexpected entry %q after concurrent rotation", name)
			}
			info, err := os.Lstat(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode = %04o, want 0600", name, info.Mode().Perm())
			}
			if name == FileName+".lock" {
				continue
			}
			canonical++
			if info.Size() > 700 {
				t.Fatalf("%s size = %d > 700", name, info.Size())
			}
			lines := readLines(t, filepath.Join(dir, name))
			if len(lines) == 0 {
				t.Fatalf("%s is empty", name)
			}
			for i, line := range lines {
				obj := extraDecodeRecord(t, []byte(line+"\n"))
				if obj["seq"] != float64(i+1) {
					t.Fatalf("%s line %d seq = %v, want %d", name, i, obj["seq"], i+1)
				}
				if obj["event"] != string(EventCommandFinish) {
					t.Fatalf("%s line %d event = %v", name, i, obj["event"])
				}
			}
		}
		if canonical < 2 || canonical > 3 {
			t.Fatalf("canonical files = %d, want 2..3", canonical)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName+".1")); err != nil {
			t.Fatalf("expected rotation .1 after concurrent writes: %v", err)
		}
	})
}
