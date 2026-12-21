package e2e

// Built-binary end-to-end tests for v0.4 structured logging integration:
// eligible unprivileged mutations write operational JSONL records with fixed
// bounds and private modes, logs show reads them, sink failures remain
// non-fatal without leaking or repairing unsafe paths, and help/read-only/
// refused paths create no logs. Built source enable/disable has no audit
// event mapped, so no audit file is expected here; audit approval.changed
// rendering is covered by the app/logmanage tests and by the audit fixture
// read in logs_test.go.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const (
	loggingE2ERegistry = `{"schema":"pscku.sources.v1","sources":[{"id":"example","kind":"manifest","location":"https://logs-source.test/manifest.json","fingerprints":["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],"allowed_origins":[],"enabled":true,"limits":{"manifest_bytes":1048576,"signature_bytes":65536,"max_packages":4096,"max_package_bytes":2147483648,"staleness_seconds":86400}}]}`
	loggingE2ESentinel = "logs-e2e-sink-sentinel-771122"
)

var loggingE2EInvocationIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func loggingE2EWriteRegistry(t *testing.T, b *cacheBinaryEnv) {
	t.Helper()
	configDir := filepath.Join(b.root, "config", "pscku")
	cacheMkdirPrivate(t, configDir)
	cacheWriteFile(t, filepath.Join(configDir, "sources.json"), []byte(loggingE2ERegistry), 0o600)
}

func loggingE2EDecodeObject(t *testing.T, label, raw string) map[string]any {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		t.Fatalf("%s is not a single JSON object: %v; raw=%q", label, err, raw)
	}
	return obj
}

func loggingE2EAssertNoRegularLogFiles(t *testing.T, root string) {
	t.Helper()
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		base := filepath.Base(path)
		if (base == "pscku.log" || base == "pscku-audit.log") && info.Mode().IsRegular() {
			t.Fatalf("unexpected regular log file created at %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
}

func loggingE2EAssertNoAuditFiles(t *testing.T, logsDir string) {
	t.Helper()
	entries, err := os.ReadDir(logsDir)
	if err != nil {
		t.Fatalf("read logs dir %s: %v", logsDir, err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "pscku-audit.log") {
			t.Fatalf("unexpected audit log artifact %s", entry.Name())
		}
	}
}

func TestV04LoggingBinaryE4StructuredLoggingFlow(t *testing.T) {
	t.Run("source disable enable write operational JSONL and logs show reads it", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		loggingE2EWriteRegistry(t, b)
		b.setEnv("PSCKU_E2E_LOGS_CANARY", logsE2ECanary)
		b.setEnv("PSCKU_E2E_LOGS_SIBLING", logsE2ESiblingNote)
		before := logsE2ESnapshotMap(t, b.root)

		// Eligible mutation 1: JSON source disable.
		code, outDisable, errDisable := b.run("--json", "source", "disable", "example")
		env, data := requireSuccessEnvelope(t, code, outDisable, errDisable, "source.disable")
		if errDisable != "" {
			t.Fatalf("source disable JSON stderr = %q", errDisable)
		}
		logsE2EAssertSuccessWarningsEmpty(t, env)
		src, ok := data["source"].(map[string]any)
		if !ok || src["id"] != "example" || src["enabled"] != false {
			t.Fatalf("source disable data = %v", data)
		}
		logsE2EAssertNoSecrets(t, "source disable", outDisable, errDisable)

		// Eligible mutation 2: human source enable.
		code, outEnable, errEnable := b.run("source", "enable", "example")
		if code != 0 || outEnable != "Source example is enabled\n" || errEnable != "" {
			t.Fatalf("source enable human exit=%d out=%q stderr=%q", code, outEnable, errEnable)
		}
		logsE2EAssertNoSecrets(t, "source enable", outEnable, errEnable)

		// Changed path hygiene: only registry mutation/lock state and the
		// logs directory/lock may change under the temp root.
		after := logsE2ESnapshotMap(t, b.root)
		delta := logsE2ESnapshotDelta(before, after)
		allowed := map[string]bool{
			"config/pscku":                             true,
			"config/pscku/sources.json":                true,
			"config/pscku/sources.json.lock":           true,
			"state":                                    true,
			"state/pscku":                              true,
			"state/pscku/logs":                         true,
			"state/pscku/logs/pscku.log":               true,
			"state/pscku/logs/pscku.log.lock":          true,
			"state/pscku/v1":                           true,
			"state/pscku/v1/locks":                     true,
			"state/pscku/v1/locks/source-example.lock": true,
		}
		for rel, kind := range delta {
			if !allowed[rel] {
				t.Fatalf("unexpected filesystem delta %s (%s); delta=%v", rel, kind, delta)
			}
		}
		for _, required := range []string{
			"config/pscku/sources.json",
			"state/pscku/logs/pscku.log",
			"state/pscku/logs/pscku.log.lock",
		} {
			if _, ok := delta[required]; !ok {
				t.Fatalf("missing expected delta %s; delta=%v", required, delta)
			}
		}
		// Final registry state is enabled again.
		regBytes, err := os.ReadFile(filepath.Join(b.root, "config", "pscku", "sources.json"))
		if err != nil {
			t.Fatalf("read registry: %v", err)
		}
		regObj := loggingE2EDecodeObject(t, "registry", string(regBytes))
		regSources, ok := regObj["sources"].([]any)
		if !ok || len(regSources) != 1 {
			t.Fatalf("registry sources = %v", regObj["sources"])
		}
		firstSource, ok := regSources[0].(map[string]any)
		if !ok || firstSource["id"] != "example" || firstSource["enabled"] != true {
			t.Fatalf("registry not re-enabled: %v", firstSource)
		}

		logsDir := logsE2EStateLogsDir(b)
		dirInfo, err := os.Lstat(logsDir)
		if err != nil || !dirInfo.IsDir() || dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("logs dir stat = %v, %v; want private 0700 directory", dirInfo, err)
		}
		entries, err := os.ReadDir(logsDir)
		if err != nil {
			t.Fatalf("read logs dir: %v", err)
		}
		if len(entries) != 2 || entries[0].Name() != "pscku.log" || entries[1].Name() != "pscku.log.lock" {
			t.Fatalf("logs dir entries = %v, want only pscku.log and pscku.log.lock", entries)
		}
		logPath := filepath.Join(logsDir, "pscku.log")
		lockPath := filepath.Join(logsDir, "pscku.log.lock")
		logInfo, err := os.Lstat(logPath)
		if err != nil || !logInfo.Mode().IsRegular() || logInfo.Mode().Perm() != 0o600 {
			t.Fatalf("pscku.log stat = %v, %v; want regular 0600", logInfo, err)
		}
		lockInfo, err := os.Lstat(lockPath)
		if err != nil || !lockInfo.Mode().IsRegular() || lockInfo.Mode().Perm() != 0o600 {
			t.Fatalf("pscku.log.lock stat = %v, %v; want regular 0600", lockInfo, err)
		}
		loggingE2EAssertNoAuditFiles(t, logsDir)

		logBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read generated log: %v", err)
		}
		if len(logBytes) == 0 || len(logBytes) > 1048576 {
			t.Fatalf("generated log size = %d, want 1..1048576", len(logBytes))
		}
		if !strings.HasSuffix(string(logBytes), "\n") {
			t.Fatalf("generated log must end with newline: %q", logBytes)
		}
		// Canary scan covers only the newly generated log file.
		cacheAssertNoSecrets(t, string(logBytes), "", logsE2ECanary, logsE2ESiblingNote, b.root)
		for _, forbidden := range []string{loggingE2ESentinel, "PSCKU_E2E_LOGS_CANARY"} {
			if strings.Contains(string(logBytes), forbidden) {
				t.Fatalf("generated log contains forbidden canary %q: %q", forbidden, logBytes)
			}
		}

		lines := strings.Split(strings.TrimSuffix(string(logBytes), "\n"), "\n")
		if len(lines) != 4 {
			t.Fatalf("generated log has %d lines, want 4: %q", len(lines), logBytes)
		}
		startKeys := []string{
			"app_version", "component", "event", "invocation_id", "level", "operation",
			"redaction_version", "schema_version", "seq", "target_count", "ts",
		}
		finishKeys := []string{
			"app_version", "component", "duration_ms", "event", "invocation_id", "level",
			"operation", "redaction_version", "result", "schema_version", "seq", "target_count", "ts",
		}
		wantEvents := []string{"command.start", "command.finish", "command.start", "command.finish"}
		wantOps := []string{"source.disable", "source.disable", "source.enable", "source.enable"}
		records := make([]map[string]any, 0, len(lines))
		seenRaw := map[string]bool{}
		invocationIDs := make([]string, 0, len(lines))
		for i, line := range lines {
			if line == "" {
				t.Fatalf("generated log line %d is blank", i+1)
			}
			if len(line)+1 > 16384 {
				t.Fatalf("generated log line %d is %d bytes incl newline, exceeds MaxRecordBytes 16384", i+1, len(line)+1)
			}
			if seenRaw[line] {
				t.Fatalf("generated log contains duplicate record: %q", line)
			}
			seenRaw[line] = true
			rec := loggingE2EDecodeObject(t, fmt.Sprintf("log line %d", i+1), line)
			wantKeys := finishKeys
			if wantEvents[i] == "command.start" {
				wantKeys = startKeys
			}
			logsE2EAssertKeys(t, fmt.Sprintf("log line %d", i+1), rec, wantKeys...)
			if rec["schema_version"] != "1" || rec["redaction_version"] != "1" ||
				rec["event"] != wantEvents[i] || rec["level"] != "INFO" ||
				rec["app_version"] != "0.4.0" || rec["component"] != "cli" ||
				rec["operation"] != wantOps[i] || rec["seq"] != float64(i+1) ||
				rec["target_count"] != float64(1) {
				t.Fatalf("generated log record %d = %v", i+1, rec)
			}
			invID, ok := rec["invocation_id"].(string)
			if !ok || !loggingE2EInvocationIDRe.MatchString(invID) {
				t.Fatalf("generated log record %d invocation_id = %v", i+1, rec["invocation_id"])
			}
			invocationIDs = append(invocationIDs, invID)
			ts, ok := rec["ts"].(string)
			if !ok {
				t.Fatalf("generated log record %d ts = %v", i+1, rec["ts"])
			}
			logsE2EParseRecordTime(t, ts)
			if wantEvents[i] == "command.finish" {
				if rec["result"] != "success" {
					t.Fatalf("generated finish record %d result = %v, want success", i+1, rec["result"])
				}
				dur, ok := rec["duration_ms"].(float64)
				if !ok || dur < 0 || dur != float64(int64(dur)) {
					t.Fatalf("generated finish record %d duration_ms = %v", i+1, rec["duration_ms"])
				}
			}
			records = append(records, rec)
		}
		if invocationIDs[0] == "" || invocationIDs[0] != invocationIDs[1] {
			t.Fatalf("first invocation IDs = %q,%q, want nonempty and matching", invocationIDs[0], invocationIDs[1])
		}
		if invocationIDs[2] == "" || invocationIDs[2] != invocationIDs[3] {
			t.Fatalf("second invocation IDs = %q,%q, want nonempty and matching", invocationIDs[2], invocationIDs[3])
		}
		if invocationIDs[0] == invocationIDs[2] {
			t.Fatalf("two invocations shared invocation_id %q, want fresh distinct IDs", invocationIDs[0])
		}

		// logs status/show reflect the generated log and remain zero-write.
		readBefore := snapshotTree(t, b.root)
		code, outStatus, errStatus := b.run("--json", "logs", "status")
		env, data = requireSuccessEnvelope(t, code, outStatus, errStatus, "logs.status")
		if errStatus != "" {
			t.Fatalf("logs status stderr = %q", errStatus)
		}
		logsE2EAssertSuccessWarningsEmpty(t, env)
		logLen := int64(len(logBytes))
		logsE2EAssertKeys(t, "status data", data,
			"exists", "scan_limit", "scanned_entries", "streams", "truncated", "unknown_entries")
		if data["exists"] != true || data["truncated"] != false ||
			data["scanned_entries"] != float64(2) || data["scan_limit"] != float64(1024) ||
			data["unknown_entries"] != float64(0) {
			t.Fatalf("status data = %v", data)
		}
		streams := data["streams"].(map[string]any)
		logsE2EAssertStream(t, "operational", streams["operational"], true, logLen, 0, 0, logLen, true)
		logsE2EAssertStream(t, "audit", streams["audit"], false, 0, 0, 0, 0, false)
		code, outStatusHuman, errStatusHuman := b.run("logs", "status")
		wantStatusHuman := logsE2EStatusPresentHuman(false, 2,
			true, logLen, 0, 0, logLen, true,
			false, 0, 0, 0, 0, false, 0)
		if code != 0 || outStatusHuman != wantStatusHuman || errStatusHuman != "" {
			t.Fatalf("human logs status exit=%d out=%q want=%q stderr=%q", code, outStatusHuman, wantStatusHuman, errStatusHuman)
		}

		code, outShow, errShow := b.run("--json", "logs", "show")
		env, data = requireSuccessEnvelope(t, code, outShow, errShow, "logs.show")
		if errShow != "" {
			t.Fatalf("logs show stderr = %q", errShow)
		}
		logsE2EAssertSuccessWarningsEmpty(t, env)
		logsE2EAssertKeys(t, "show data", data,
			"exists", "max_bytes", "max_records", "records", "returned_bytes", "returned_records",
			"scan_limit", "scanned_entries", "truncated", "unknown_entries")
		if data["exists"] != true || data["truncated"] != false ||
			data["scanned_entries"] != float64(2) || data["scan_limit"] != float64(1024) ||
			data["max_records"] != float64(512) || data["max_bytes"] != float64(8388608) ||
			data["returned_records"] != float64(4) || data["returned_bytes"] != float64(logLen) ||
			data["unknown_entries"] != float64(0) {
			t.Fatalf("show data = %v", data)
		}
		shown := data["records"].([]any)
		if len(shown) != 4 {
			t.Fatalf("logs show records = %d, want 4", len(shown))
		}
		for i, raw := range shown {
			recObj, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("logs show record %d not object: %v", i, raw)
			}
			logsE2EAssertKeys(t, fmt.Sprintf("shown record %d", i), recObj, "file", "line", "record", "stream")
			if recObj["stream"] != "operational" || recObj["file"] != "pscku.log" ||
				recObj["line"] != float64(i+1) {
				t.Fatalf("shown record %d header = %v", i, recObj)
			}
			if !reflect.DeepEqual(recObj["record"], records[i]) {
				t.Fatalf("shown record %d = %v, want %v", i, recObj["record"], records[i])
			}
		}
		code, outShowHuman, errShowHuman := b.run("logs", "show")
		if code != 0 || errShowHuman != "" {
			t.Fatalf("human logs show exit=%d stderr=%q", code, errShowHuman)
		}
		humanLines := strings.Split(strings.TrimSuffix(outShowHuman, "\n"), "\n")
		if len(humanLines) != 4 {
			t.Fatalf("human logs show lines = %d: %q", len(humanLines), outShowHuman)
		}
		for i, line := range humanLines {
			prefix := fmt.Sprintf("operational pscku.log:%d ", i+1)
			if !strings.HasPrefix(line, prefix) || !strings.Contains(line, wantEvents[i]) ||
				!strings.Contains(line, fmt.Sprintf("operation=%q", wantOps[i])) {
				t.Fatalf("human logs show line %d = %q", i+1, line)
			}
			if wantEvents[i] == "command.finish" && !strings.Contains(line, `result="success"`) {
				t.Fatalf("human logs show finish line %d = %q", i+1, line)
			}
		}
		for _, output := range []string{outStatus, outStatusHuman, outShow, outShowHuman} {
			cacheAssertNoSecrets(t, output, "", logsE2ECanary, logsE2ESiblingNote, b.root)
			if strings.Contains(output, "PSCKU_E2E_LOGS_CANARY") {
				t.Fatalf("logs read output leaked env canary: %q", output)
			}
		}
		if afterRead := snapshotTree(t, b.root); !equalStrings(readBefore, afterRead) {
			t.Fatalf("logs status/show modified filesystem:\nbefore=%v\nafter=%v", readBefore, afterRead)
		}
		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
	})

	t.Run("help read-only and refused paths create no logs", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		before := snapshotTree(t, b.root)
		cases := []struct {
			argv     []string
			wantExit int
		}{
			{[]string{"logs", "--help"}, 0},
			{[]string{"--json", "--version"}, 0},
			{[]string{"--json", "logs", "status"}, 0},
			{[]string{"--json", "logs", "show"}, 0},
			{[]string{"--json", "logs", "purge", "--dry-run"}, 0},
			{[]string{"--json", "logs", "status", "--offline"}, 2},
			{[]string{"--json", "logs", "status", "extra"}, 2},
			{[]string{"--json", "logs", "purge"}, 5},
			{[]string{"logs", "purge"}, 5},
		}
		for _, tc := range cases {
			code, out, errOut := b.run(tc.argv...)
			if code != tc.wantExit {
				t.Fatalf("%v exit=%d, want %d; stdout=%q stderr=%q", tc.argv, code, tc.wantExit, out, errOut)
			}
			logsE2EAssertNoSecrets(t, fmt.Sprint(tc.argv), out, errOut)
		}
		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("help/read-only/refused paths modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		for _, path := range []string{
			filepath.Join(b.root, "state"), filepath.Join(b.root, "cache"),
			filepath.Join(b.root, "config"), logsE2EStateLogsDir(b),
		} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("help/read-only/refused path created %s: %v", path, err)
			}
		}

		// Read-only and refused source commands on a valid registry create no logs.
		b2 := newCacheBinaryEnv(t, "success")
		loggingE2EWriteRegistry(t, b2)
		beforeRead := logsE2ESnapshotMap(t, b2.root)
		code, out, errOut := b2.run("--json", "source", "list")
		env, data := requireSuccessEnvelope(t, code, out, errOut, "source.list")
		if errOut != "" {
			t.Fatalf("source list stderr = %q", errOut)
		}
		logsE2EAssertSuccessWarningsEmpty(t, env)
		if sources, ok := data["sources"].([]any); !ok || len(sources) != 1 {
			t.Fatalf("source list data = %v", data)
		}
		logsE2EAssertNoSecrets(t, "source list", out, errOut)
		afterRead := logsE2ESnapshotMap(t, b2.root)
		if delta := logsE2ESnapshotDelta(beforeRead, afterRead); len(delta) != 0 {
			t.Fatalf("source list modified filesystem: %v", delta)
		}
		if _, err := os.Lstat(logsE2EStateLogsDir(b2)); !os.IsNotExist(err) {
			t.Fatalf("source list created logs dir: %v", err)
		}

		beforeMissing := logsE2ESnapshotMap(t, b2.root)
		code, out, errOut = b2.run("--json", "source", "disable", "missing")
		env, details := requireErrorEnvelope(t, code, out, errOut, 4, "source.not_found", "source.disable")
		if env["data"] != nil || len(details) != 0 {
			t.Fatalf("source disable missing env=%v details=%v", env, details)
		}
		logsE2EAssertNoSecrets(t, "source disable missing", out, errOut)
		afterMissing := logsE2ESnapshotMap(t, b2.root)
		delta := logsE2ESnapshotDelta(beforeMissing, afterMissing)
		allowedMissing := map[string]bool{
			"state":                true,
			"state/pscku":          true,
			"state/pscku/v1":       true,
			"state/pscku/v1/locks": true,
			"state/pscku/v1/locks/source-missing.lock": true,
		}
		for rel, kind := range delta {
			if !allowedMissing[rel] {
				t.Fatalf("refused source disable unexpected delta %s (%s); delta=%v", rel, kind, delta)
			}
		}
		if _, err := os.Lstat(logsE2EStateLogsDir(b2)); !os.IsNotExist(err) {
			t.Fatalf("refused source disable created logs dir: %v", err)
		}
		loggingE2EAssertNoRegularLogFiles(t, b2.root)
		b2.assertNoShimCalls()
		b2.assertNoNetworkAttempts()
	})
}

func TestV04LoggingBinaryE5SinkFailureNonFatal(t *testing.T) {
	type sinkCase struct {
		name         string
		human        bool
		setup        func(t *testing.T, b *cacheBinaryEnv) []string
		extraAllowed []string
		verify       func(t *testing.T, b *cacheBinaryEnv)
	}
	cases := []sinkCase{
		{
			name: "symlink logs directory",
			setup: func(t *testing.T, b *cacheBinaryEnv) []string {
				stateRoot := filepath.Join(b.root, "state", "pscku")
				cacheMkdirPrivate(t, stateRoot)
				target := filepath.Join(b.root, "target")
				cacheMkdirPrivate(t, target)
				cacheWriteFile(t, filepath.Join(target, "sentinel"), []byte(loggingE2ESentinel), 0o600)
				if err := os.Symlink(target, filepath.Join(stateRoot, "logs")); err != nil {
					t.Fatalf("symlink logs dir: %v", err)
				}
				return []string{"state/pscku/logs", "target", "target/sentinel"}
			},
			verify: func(t *testing.T, b *cacheBinaryEnv) {
				logsPath := logsE2EStateLogsDir(b)
				info, err := os.Lstat(logsPath)
				if err != nil || info.Mode()&os.ModeSymlink == 0 {
					t.Fatalf("symlink logs dir was modified/repaired: %v, %v", info, err)
				}
			},
		},
		{
			name:  "logs directory mode 0755",
			human: true,
			setup: func(t *testing.T, b *cacheBinaryEnv) []string {
				logsDir := logsE2EStateLogsDir(b)
				cacheMkdirPrivate(t, filepath.Dir(logsDir))
				if err := os.Mkdir(logsDir, 0o755); err != nil {
					t.Fatalf("mkdir 0755 logs dir: %v", err)
				}
				if err := os.Chmod(logsDir, 0o755); err != nil {
					t.Fatalf("chmod 0755 logs dir: %v", err)
				}
				return []string{"state/pscku/logs"}
			},
			verify: func(t *testing.T, b *cacheBinaryEnv) {
				info, err := os.Lstat(logsE2EStateLogsDir(b))
				if err != nil || !info.IsDir() || info.Mode().Perm() != 0o755 {
					t.Fatalf("0755 logs dir was repaired/changed: %v, %v", info, err)
				}
			},
		},
		{
			name: "regular file blocker at logs path",
			setup: func(t *testing.T, b *cacheBinaryEnv) []string {
				stateRoot := filepath.Join(b.root, "state", "pscku")
				cacheMkdirPrivate(t, stateRoot)
				cacheWriteFile(t, filepath.Join(stateRoot, "logs"), []byte(loggingE2ESentinel), 0o600)
				return []string{"state/pscku/logs"}
			},
			verify: func(t *testing.T, b *cacheBinaryEnv) {
				logsPath := logsE2EStateLogsDir(b)
				info, err := os.Lstat(logsPath)
				if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
					t.Fatalf("logs blocker was repaired/changed: %v, %v", info, err)
				}
				data, err := os.ReadFile(logsPath)
				if err != nil || string(data) != loggingE2ESentinel {
					t.Fatalf("logs blocker content = %q, %v", data, err)
				}
			},
		},
		{
			name: "symlink log file inside private logs directory",
			setup: func(t *testing.T, b *cacheBinaryEnv) []string {
				logsDir := logsE2EStateLogsDir(b)
				cacheMkdirPrivate(t, logsDir)
				target := filepath.Join(b.root, "target")
				cacheMkdirPrivate(t, target)
				cacheWriteFile(t, filepath.Join(target, "sentinel"), []byte(loggingE2ESentinel), 0o600)
				if err := os.Symlink(filepath.Join(target, "sentinel"), filepath.Join(logsDir, "pscku.log")); err != nil {
					t.Fatalf("symlink log file: %v", err)
				}
				return []string{"state/pscku/logs/pscku.log", "target", "target/sentinel"}
			},
			extraAllowed: []string{"state/pscku/logs", "state/pscku/logs/pscku.log.lock"},
			verify: func(t *testing.T, b *cacheBinaryEnv) {
				logsDir := logsE2EStateLogsDir(b)
				linkPath := filepath.Join(logsDir, "pscku.log")
				info, err := os.Lstat(linkPath)
				if err != nil || info.Mode()&os.ModeSymlink == 0 {
					t.Fatalf("pscku.log symlink was modified/repaired: %v, %v", info, err)
				}
				target, err := os.Readlink(linkPath)
				if err != nil || target != filepath.Join(b.root, "target", "sentinel") {
					t.Fatalf("pscku.log symlink target = %q, %v", target, err)
				}
				sentinel, err := os.ReadFile(filepath.Join(b.root, "target", "sentinel"))
				if err != nil || string(sentinel) != loggingE2ESentinel {
					t.Fatalf("symlink target sentinel = %q, %v", sentinel, err)
				}
				lockPath := filepath.Join(logsDir, "pscku.log.lock")
				lockInfo, err := os.Lstat(lockPath)
				if err != nil || !lockInfo.Mode().IsRegular() || lockInfo.Mode().Perm() != 0o600 {
					t.Fatalf("expected private 0600 lock sidecar, stat = %v, %v", lockInfo, err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newCacheBinaryEnv(t, "success")
			loggingE2EWriteRegistry(t, b)
			b.setEnv("PSCKU_E2E_LOGS_CANARY", logsE2ECanary)
			protected := tc.setup(t, b)
			before := logsE2ESnapshotMap(t, b.root)

			var code int
			var out, errOut string
			if tc.human {
				code, out, errOut = b.run("source", "disable", "example")
				if code != 0 || out != "Source example is disabled\n" || errOut != "" {
					t.Fatalf("human source disable exit=%d out=%q stderr=%q", code, out, errOut)
				}
			} else {
				code, out, errOut = b.run("--json", "source", "disable", "example")
				env, data := requireSuccessEnvelope(t, code, out, errOut, "source.disable")
				if errOut != "" {
					t.Fatalf("JSON source disable stderr = %q", errOut)
				}
				logsE2EAssertSuccessWarningsEmpty(t, env)
				src, ok := data["source"].(map[string]any)
				if !ok || src["id"] != "example" || src["enabled"] != false {
					t.Fatalf("source disable data = %v", data)
				}
			}
			// The eligible mutation succeeds, but no logging content or failure
			// detail may fall back into stdout/stderr.
			cacheAssertNoSecrets(t, out, errOut, logsE2ECanary, logsE2ESiblingNote, loggingE2ESentinel, b.root)
			if strings.Contains(out+errOut, "PSCKU_E2E_LOGS_CANARY") ||
				strings.Contains(out+errOut, `"schema_version"`) ||
				strings.Contains(out+errOut, `"event":"command`) {
				t.Fatalf("sink failure leaked logging fallback into output: stdout=%q stderr=%q", out, errOut)
			}

			after := logsE2ESnapshotMap(t, b.root)
			delta := logsE2ESnapshotDelta(before, after)
			allowed := map[string]bool{
				"config/pscku":                             true,
				"config/pscku/sources.json":                true,
				"config/pscku/sources.json.lock":           true,
				"state/pscku":                              true,
				"state/pscku/v1":                           true,
				"state/pscku/v1/locks":                     true,
				"state/pscku/v1/locks/source-example.lock": true,
			}
			for _, rel := range tc.extraAllowed {
				allowed[rel] = true
			}
			for rel, kind := range delta {
				if !allowed[rel] {
					t.Fatalf("sink failure unexpected filesystem delta %s (%s); delta=%v", rel, kind, delta)
				}
			}
			for _, rel := range protected {
				if before[rel] != after[rel] {
					t.Fatalf("sink failure modified protected path %s: before=%q after=%q", rel, before[rel], after[rel])
				}
			}
			loggingE2EAssertNoRegularLogFiles(t, b.root)
			if tc.verify != nil {
				tc.verify(t, b)
			}
			b.assertNoShimCalls()
			b.assertNoNetworkAttempts()
		})
	}
}
