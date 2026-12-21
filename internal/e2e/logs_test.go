package e2e

// Built-binary end-to-end tests for the v0.4 logs command group: help/version
// and grammar without config, read-only status/show and purge --dry-run
// lifecycle fixtures, real purge non-TTY consent gates, and hygiene/canary
// checks. Every test uses the isolated binary built in TestMain, temporary
// XDG/HOME/TMPDIR roots, fakebin tool shims, and the loopback-only network
// sentinel; no host tool, live network, real TTY, or root execution is
// required.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	logsE2EInvocationID = "0123456789abcdef0123456789abcdef"
	logsE2ECanary       = "logs-e2e-secret-canary-918273"
	logsE2ESiblingNote  = "logs-e2e-sibling-canary-445566"
)

func logsE2EStartRecord(seq int, operation string) string {
	return fmt.Sprintf(`{"schema_version":"1","ts":"2026-12-20T10:00:00.000Z","level":"INFO","event":"command.start","app_version":"0.4.0","component":"cli","invocation_id":%q,"seq":%d,"operation":%q,"target_count":1,"redaction_version":"1"}`,
		logsE2EInvocationID, seq, operation)
}

func logsE2EBuildFinishRecord(seq int) string {
	return fmt.Sprintf(`{"schema_version":"1","ts":"2026-12-20T10:00:01.123Z","level":"INFO","event":"build.finish","app_version":"0.4.0","component":"builder","seq":%d,"result":"success","duration_ms":1234,"exit_code":0,"sandbox":"bwrap","artifact_count":2,"log_retained":false,"commit":"0123456789abcdef0123456789abcdef01234567","package_base":"example","redaction_version":"1"}`, seq)
}

func logsE2EApprovalRecord(seq int) string {
	return fmt.Sprintf(`{"schema_version":"1","ts":"2026-12-20T10:00:02.000Z","level":"INFO","event":"approval.changed","app_version":"0.4.0","component":"cli","seq":%d,"action":"approve","approval_kind":"aur_review","approval_id":%q,"package_base":"example","commit":"0123456789abcdef0123456789abcdef01234567","redaction_version":"1"}`,
		seq, strings.Repeat("a", 64))
}

func logsE2EStateLogsDir(b *cacheBinaryEnv) string {
	return filepath.Join(b.root, "state", "pscku", "logs")
}

func logsE2EWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	cacheMkdirPrivate(t, filepath.Dir(path))
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func logsE2ESnapshotMap(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, entry := range snapshotTree(t, root) {
		rel, desc, ok := strings.Cut(entry, "|")
		if !ok {
			t.Fatalf("malformed snapshot entry %q", entry)
		}
		out[rel] = desc
	}
	return out
}

func logsE2ESnapshotDelta(before, after map[string]string) map[string]string {
	delta := map[string]string{}
	for rel, desc := range before {
		got, ok := after[rel]
		switch {
		case !ok:
			delta[rel] = "removed"
		case got != desc:
			delta[rel] = "changed"
		}
	}
	for rel := range after {
		if _, ok := before[rel]; !ok {
			delta[rel] = "added"
		}
	}
	return delta
}

func logsE2EAssertKeys(t *testing.T, label string, obj map[string]any, want ...string) {
	t.Helper()
	if len(obj) != len(want) {
		t.Fatalf("%s keys = %v, want exactly %v", label, obj, want)
	}
	for _, key := range want {
		if _, ok := obj[key]; !ok {
			t.Fatalf("%s missing key %q: %v", label, key, obj)
		}
	}
}

func logsE2EAssertNoSecrets(t *testing.T, label, stdout, stderr string) {
	t.Helper()
	cacheAssertNoSecrets(t, stdout, stderr, logsE2ECanary, logsE2ESiblingNote)
	if strings.Contains(stdout+stderr, logsE2ECanary) || strings.Contains(stdout+stderr, logsE2ESiblingNote) {
		t.Fatalf("%s leaked logs fixture canary: stdout=%q stderr=%q", label, stdout, stderr)
	}
}

func logsE2EAssertSuccessWarningsEmpty(t *testing.T, env map[string]any) {
	t.Helper()
	warnings, ok := env["warnings"].([]any)
	if !ok || len(warnings) != 0 {
		t.Fatalf("success warnings = %v, want []", env["warnings"])
	}
}

func logsE2EAssertStream(t *testing.T, label string, raw any, active bool, activeBytes, rotatedFiles, rotatedBytes, totalBytes int64, lock bool) {
	t.Helper()
	stream, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("%s stream is not object: %v", label, raw)
	}
	logsE2EAssertKeys(t, label+" stream", stream,
		"active_bytes", "active_exists", "lock_exists", "rotated_bytes", "rotated_files", "total_bytes")
	if stream["active_exists"] != active || stream["active_bytes"] != float64(activeBytes) ||
		stream["rotated_files"] != float64(rotatedFiles) || stream["rotated_bytes"] != float64(rotatedBytes) ||
		stream["total_bytes"] != float64(totalBytes) || stream["lock_exists"] != lock {
		t.Fatalf("%s stream = %v, want active=%t active_bytes=%d rotations=%d rotated_bytes=%d total_bytes=%d lock=%t",
			label, stream, active, activeBytes, rotatedFiles, rotatedBytes, totalBytes, lock)
	}
}

func logsE2EAssertStatusAbsent(t *testing.T, data map[string]any) {
	t.Helper()
	logsE2EAssertKeys(t, "absent status data", data,
		"exists", "scan_limit", "scanned_entries", "streams", "truncated", "unknown_entries")
	if data["exists"] != false || data["truncated"] != false ||
		data["scanned_entries"] != float64(0) || data["scan_limit"] != float64(1024) ||
		data["unknown_entries"] != float64(0) {
		t.Fatalf("absent status data = %v", data)
	}
	streams, ok := data["streams"].(map[string]any)
	if !ok {
		t.Fatalf("absent status streams = %v", data["streams"])
	}
	logsE2EAssertKeys(t, "absent status streams", streams, "audit", "operational")
	logsE2EAssertStream(t, "absent operational", streams["operational"], false, 0, 0, 0, 0, false)
	logsE2EAssertStream(t, "absent audit", streams["audit"], false, 0, 0, 0, 0, false)
}

func logsE2EAssertShowAbsent(t *testing.T, data map[string]any) {
	t.Helper()
	logsE2EAssertKeys(t, "absent show data", data,
		"exists", "max_bytes", "max_records", "records", "returned_bytes", "returned_records",
		"scan_limit", "scanned_entries", "truncated", "unknown_entries")
	if data["exists"] != false || data["truncated"] != false ||
		data["scanned_entries"] != float64(0) || data["scan_limit"] != float64(1024) ||
		data["max_records"] != float64(512) || data["max_bytes"] != float64(8388608) ||
		data["returned_records"] != float64(0) || data["returned_bytes"] != float64(0) ||
		data["unknown_entries"] != float64(0) {
		t.Fatalf("absent show data = %v", data)
	}
	records, ok := data["records"].([]any)
	if !ok || len(records) != 0 {
		t.Fatalf("absent show records = %v, want []", data["records"])
	}
}

func logsE2EPurgeSummaryKeys() []string {
	return []string{
		"audit_bytes", "audit_files", "locks_created", "operational_bytes", "operational_files",
		"total_bytes", "total_files", "unknown_entries_preserved", "vanished_bytes", "vanished_files",
	}
}

func logsE2EAssertPurgeAbsent(t *testing.T, data map[string]any) {
	t.Helper()
	logsE2EAssertKeys(t, "absent purge dry-run data", data, "dry_run", "exists", "summary")
	if data["dry_run"] != true || data["exists"] != false {
		t.Fatalf("absent purge dry-run data = %v", data)
	}
	summary, ok := data["summary"].(map[string]any)
	if !ok {
		t.Fatalf("absent purge summary = %v", data["summary"])
	}
	logsE2EAssertKeys(t, "absent purge summary", summary, logsE2EPurgeSummaryKeys()...)
	for _, key := range logsE2EPurgeSummaryKeys() {
		if summary[key] != float64(0) {
			t.Fatalf("absent purge summary[%s] = %v, want 0", key, summary[key])
		}
	}
}

func logsE2EPurgeAbsentHuman() string {
	return "Logs purge (dry_run=true, exists=false)\n" +
		"operational_files: 0\noperational_bytes: 0\naudit_files: 0\naudit_bytes: 0\n" +
		"total_files: 0\ntotal_bytes: 0\nvanished_files: 0\nvanished_bytes: 0\n" +
		"unknown_entries_preserved: 0\nlocks_created: 0\n"
}

func logsE2EStatusPresentHuman(truncated bool, scanned int, opActive bool, opActiveBytes, opRotations, opRotatedBytes, opTotal int64, opLock bool, auditActive bool, auditActiveBytes, auditRotations, auditRotatedBytes, auditTotal int64, auditLock bool, unknown int) string {
	return fmt.Sprintf("Logs: present (truncated=%t, scanned_entries=%d, scan_limit=1024)\n"+
		"Operational: active=%t active_bytes=%d rotations=%d rotated_bytes=%d total_bytes=%d lock=%t\n"+
		"Audit: active=%t active_bytes=%d rotations=%d rotated_bytes=%d total_bytes=%d lock=%t\n"+
		"Unknown entries: %d\n",
		truncated, scanned, opActive, opActiveBytes, opRotations, opRotatedBytes, opTotal, opLock,
		auditActive, auditActiveBytes, auditRotations, auditRotatedBytes, auditTotal, auditLock, unknown)
}

func logsE2EPurgeHuman(dryRun, exists bool, s map[string]any) string {
	return fmt.Sprintf("Logs purge (dry_run=%t, exists=%t)\n"+
		"operational_files: %v\noperational_bytes: %v\naudit_files: %v\naudit_bytes: %v\n"+
		"total_files: %v\ntotal_bytes: %v\nvanished_files: %v\nvanished_bytes: %v\n"+
		"unknown_entries_preserved: %v\nlocks_created: %v\n",
		dryRun, exists,
		s["operational_files"], s["operational_bytes"], s["audit_files"], s["audit_bytes"],
		s["total_files"], s["total_bytes"], s["vanished_files"], s["vanished_bytes"],
		s["unknown_entries_preserved"], s["locks_created"])
}

// --- E1: help, version, grammar without config ------------------------------

func TestV04LogsBinaryE1HelpVersionGrammar(t *testing.T) {
	t.Run("help version and logs help topics ignore malformed config and env", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		configDir := filepath.Join(b.root, "config", "pscku")
		logsE2EWriteFile(t, filepath.Join(configDir, "config.json"),
			[]byte(`{"schema":"pscku.config.v1","secret":"`+logsE2ECanary+`",`), 0o600)
		logsE2EWriteFile(t, filepath.Join(configDir, "sources.json"),
			[]byte(`{"schema":"pscku.sources.v1","secret":"`+logsE2ESiblingNote+`",`), 0o600)
		b.setEnv("PSCKU_CONFIG", filepath.Join(b.root, "missing-config.json"))
		b.setEnv("PSCKU_PROFILE", "missing-profile")
		b.setEnv("PSCKU_OFFLINE", "not-a-bool")
		before := snapshotTree(t, b.root)

		checkJSONHelp := func(args []string, wantTopic string) string {
			t.Helper()
			full := append([]string{"--json"}, args...)
			code, out, errOut := b.run(full...)
			env, data := requireSuccessEnvelope(t, code, out, errOut, "help")
			if errOut != "" {
				t.Fatalf("%v stderr = %q, want empty", full, errOut)
			}
			logsE2EAssertSuccessWarningsEmpty(t, env)
			logsE2EAssertKeys(t, "help data", data, "text", "topic")
			if data["topic"] != wantTopic {
				t.Fatalf("%v topic = %v, want %q", full, data["topic"], wantTopic)
			}
			text, ok := data["text"].(string)
			if !ok || text == "" {
				t.Fatalf("%v help text = %v", full, data["text"])
			}
			if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
				t.Fatalf("%v help JSON must be one line: %q", full, out)
			}
			logsE2EAssertNoSecrets(t, fmt.Sprint(full), out, errOut)
			if strings.Contains(out+errOut, b.root) {
				t.Fatalf("%v help leaked host path: %q %q", full, out, errOut)
			}
			return text
		}
		checkHumanHelp := func(args []string, wantText string) {
			t.Helper()
			code, out, errOut := b.run(args...)
			if code != 0 || out != wantText || errOut != "" {
				t.Fatalf("human help %v exit=%d stderr=%q out=%q want=%q", args, code, errOut, out, wantText)
			}
			logsE2EAssertNoSecrets(t, fmt.Sprint(args), out, errOut)
		}

		rootText := checkJSONHelp([]string{"help"}, "pscku")
		if !strings.Contains(rootText, "Usage:") || !strings.Contains(rootText, "\n  logs ") ||
			!strings.Contains(rootText, "Inspect or purge pscku user logs") {
			t.Fatalf("root help missing logs group: %q", rootText)
		}
		checkHumanHelp([]string{"help"}, rootText)

		groupText := checkJSONHelp([]string{"help", "logs"}, "logs")
		for _, args := range [][]string{
			{"logs", "--help"}, {"logs", "-h"}, {"--json", "logs", "--help"},
		} {
			trimmed := args
			if trimmed[0] == "--json" {
				trimmed = trimmed[1:]
			}
			if got := checkJSONHelp(trimmed, "logs"); got != groupText {
				t.Fatalf("%v help text differs from help logs", args)
			}
		}
		checkHumanHelp([]string{"logs", "--help"}, groupText)
		checkHumanHelp([]string{"logs", "-h"}, groupText)
		if code, out, errOut := b.runAt(b.hostile, "help", "logs"); code != 0 || out != groupText || errOut != "" {
			t.Fatalf("hostile cwd help logs exit=%d stderr=%q out=%q", code, errOut, out)
		}
		for _, want := range []string{
			"  pscku logs <status|show|purge> [options] [--] [operands...]\n",
			"status", "show", "purge", "--json", "--color", "--no-color", "--quiet", "--verbose", "--no-input",
		} {
			if !strings.Contains(groupText, want) {
				t.Fatalf("logs group help missing %q:\n%s", want, groupText)
			}
		}
		for _, bad := range []string{"--dry-run", "--yes", "--offline", "--config", "--profile", "--root"} {
			if strings.Contains(groupText, bad) {
				t.Fatalf("logs group help must not advertise %q:\n%s", bad, groupText)
			}
		}

		statusText := checkJSONHelp([]string{"help", "logs", "status"}, "logs.status")
		if got := checkJSONHelp([]string{"help", "logs.status"}, "logs.status"); got != statusText {
			t.Fatal("help logs.status text differs from help logs status")
		}
		for _, variant := range [][]string{
			{"logs", "status", "--help"}, {"logs", "status", "-h"}, {"help", "logs", "status"},
		} {
			if got := checkJSONHelp(variant, "logs.status"); got != statusText {
				t.Fatalf("%v help text differs from logs.status", variant)
			}
		}
		checkHumanHelp([]string{"logs", "status", "--help"}, statusText)
		for _, want := range []string{"  pscku logs status [options]\n", "Read-only command."} {
			if !strings.Contains(statusText, want) {
				t.Fatalf("logs.status help missing %q:\n%s", want, statusText)
			}
		}
		for _, bad := range []string{"--dry-run", "--yes", "--offline", "--config", "--profile", "--root"} {
			if strings.Contains(statusText, bad) {
				t.Fatalf("logs.status help must not advertise %q:\n%s", bad, statusText)
			}
		}

		showText := checkJSONHelp([]string{"help", "logs", "show"}, "logs.show")
		if got := checkJSONHelp([]string{"help", "logs.show"}, "logs.show"); got != showText {
			t.Fatal("help logs.show text differs from help logs show")
		}
		for _, variant := range [][]string{
			{"logs", "show", "--help"}, {"logs", "show", "-h"}, {"help", "logs", "show"},
		} {
			if got := checkJSONHelp(variant, "logs.show"); got != showText {
				t.Fatalf("%v help text differs from logs.show", variant)
			}
		}
		checkHumanHelp([]string{"logs", "show", "--help"}, showText)
		for _, want := range []string{"  pscku logs show [options]\n", "Read-only command."} {
			if !strings.Contains(showText, want) {
				t.Fatalf("logs.show help missing %q:\n%s", want, showText)
			}
		}
		for _, bad := range []string{"--dry-run", "--yes", "--offline", "--config", "--profile", "--root"} {
			if strings.Contains(showText, bad) {
				t.Fatalf("logs.show help must not advertise %q:\n%s", bad, showText)
			}
		}

		purgeText := checkJSONHelp([]string{"help", "logs", "purge"}, "logs.purge")
		if got := checkJSONHelp([]string{"help", "logs.purge"}, "logs.purge"); got != purgeText {
			t.Fatal("help logs.purge text differs from help logs purge")
		}
		for _, variant := range [][]string{
			{"logs", "purge", "--help"}, {"logs", "purge", "-h"},
			{"logs", "purge", "--help", "--bogus"}, {"help", "logs", "purge"},
		} {
			if got := checkJSONHelp(variant, "logs.purge"); got != purgeText {
				t.Fatalf("%v help text differs from logs.purge", variant)
			}
		}
		checkHumanHelp([]string{"logs", "purge", "--help"}, purgeText)
		for _, want := range []string{
			"  pscku logs purge [--dry-run] [options]\n",
			"--dry-run",
			"defaults to No",
			"there is no unattended purge mode",
		} {
			if !strings.Contains(purgeText, want) {
				t.Fatalf("logs.purge help missing %q:\n%s", want, purgeText)
			}
		}
		for _, bad := range []string{"--yes", "--offline", "--config", "--profile", "--root"} {
			if strings.Contains(purgeText, bad) {
				t.Fatalf("logs.purge help must not advertise %q:\n%s", bad, purgeText)
			}
		}

		// Version output at the compiled default.
		for _, args := range [][]string{
			{"--json", "version"},
			{"--json", "--version"},
			{"--json", "--config", filepath.Join(b.root, "missing-config.json"), "version"},
			{"--json", "logs", "status", "--version"},
		} {
			code, out, errOut := b.run(args...)
			env, data := requireSuccessEnvelope(t, code, out, errOut, "version")
			if errOut != "" {
				t.Fatalf("%v stderr = %q", args, errOut)
			}
			logsE2EAssertSuccessWarningsEmpty(t, env)
			logsE2EAssertKeys(t, "version data", data, "name", "version")
			if data["name"] != "pscku" || data["version"] != "0.5.0" {
				t.Fatalf("%v version data = %v, want pscku/0.5.0", args, data)
			}
			logsE2EAssertNoSecrets(t, fmt.Sprint(args), out, errOut)
		}
		for _, args := range [][]string{
			{"version"},
			{"--version"},
			{"--config", filepath.Join(b.root, "missing-config.json"), "version"},
		} {
			code, out, errOut := b.run(args...)
			if code != 0 || out != "pscku 0.5.0\n" || errOut != "" {
				t.Fatalf("human %v exit=%d out=%q stderr=%q", args, code, out, errOut)
			}
			logsE2EAssertNoSecrets(t, fmt.Sprint(args), out, errOut)
		}

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("help/version modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		for _, path := range []string{
			filepath.Join(b.root, "state"), filepath.Join(b.root, "cache"), logsE2EStateLogsDir(b),
		} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("help/version created %s: %v", path, err)
			}
		}
	})

	t.Run("logs grammar errors and unsupported flags ignore malformed config", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		configDir := filepath.Join(b.root, "config", "pscku")
		logsE2EWriteFile(t, filepath.Join(configDir, "config.json"),
			[]byte(`{"schema":"pscku.config.v1","secret":"`+logsE2ECanary+`",`), 0o600)
		logsE2EWriteFile(t, filepath.Join(configDir, "sources.json"),
			[]byte(`{"schema":"pscku.sources.v1","secret":"`+logsE2ESiblingNote+`",`), 0o600)
		b.setEnv("PSCKU_CONFIG", filepath.Join(b.root, "missing-config.json"))
		b.setEnv("PSCKU_PROFILE", "missing-profile")
		b.setEnv("PSCKU_OFFLINE", "not-a-bool")
		before := snapshotTree(t, b.root)

		grammarCases := []struct {
			argv     []string
			wantCode string
			wantCmd  any
		}{
			{[]string{"logs"}, "usage.missing_argument", "logs"},
			{[]string{"logs", "bogus"}, "usage.unknown_command", nil},
			{[]string{"logs", "prune"}, "usage.unknown_command", nil},
			{[]string{"logs", "prune", "--help"}, "usage.unknown_command", nil},
			{[]string{"logs.status"}, "usage.unknown_command", nil},
			{[]string{"logs", "status", "extra"}, "usage.invalid_argument", "logs.status"},
			{[]string{"logs", "show", "--", "extra"}, "usage.invalid_argument", "logs.show"},
			{[]string{"logs", "purge", "foo"}, "usage.invalid_argument", "logs.purge"},
			{[]string{"logs", "status", "--bogus"}, "usage.unknown_flag", "logs.status"},
			{[]string{"logs", "status", "--json=true"}, "usage.invalid_argument", "logs.status"},
			{[]string{"logs", "status", "--quiet", "--verbose"}, "usage.conflict", "logs.status"},
			{[]string{"logs", "status", "--no-color", "--color", "always"}, "usage.conflict", "logs.status"},
			{[]string{"logs", "purge", "--dry-run", "--dry-run"}, "usage.conflict", "logs.purge"},
			{[]string{"--version", "--bogus"}, "usage.unknown_flag", nil},
			{[]string{"version", "--bogus"}, "usage.unknown_flag", "version"},
			{[]string{"help", "logs.show", "--bogus"}, "usage.unknown_flag", "help"},
			{[]string{"logs", "bogus", "--help"}, "usage.unknown_command", nil},
		}
		for _, tc := range grammarCases {
			code, out, errOut := b.run(append([]string{"--json"}, tc.argv...)...)
			env, details := requireErrorEnvelope(t, code, out, errOut, 2, tc.wantCode, tc.wantCmd)
			if env["data"] != nil {
				t.Fatalf("%v failure data = %v, want null", tc.argv, env["data"])
			}
			if len(details) == 0 {
				t.Fatalf("%v error details empty: %v", tc.argv, env)
			}
			logsE2EAssertNoSecrets(t, fmt.Sprint(tc.argv), out, errOut)
			if strings.Contains(out+errOut, b.root) {
				t.Fatalf("%v leaked host path: %q %q", tc.argv, out, errOut)
			}
		}
		for _, tc := range []struct {
			argv []string
			code string
		}{
			{[]string{"logs"}, "usage.missing_argument"},
			{[]string{"logs", "bogus"}, "usage.unknown_command"},
			{[]string{"logs", "status", "--offline"}, "usage.unsupported_flag"},
			{[]string{"logs", "purge", "--yes"}, "usage.unsupported_flag"},
		} {
			code, out, errOut := b.run(tc.argv...)
			requireHumanError(t, code, out, errOut, 2, tc.code)
			logsE2EAssertNoSecrets(t, fmt.Sprint(tc.argv), out, errOut)
		}

		unsupported := []struct {
			argv   []string
			cmd    string
			option string
		}{
			{[]string{"logs", "status", "--offline"}, "logs.status", "--offline"},
			{[]string{"logs", "show", "--dry-run"}, "logs.show", "--dry-run"},
			{[]string{"logs", "status", "--dry-run"}, "logs.status", "--dry-run"},
			{[]string{"logs", "purge", "--yes"}, "logs.purge", "--yes"},
			{[]string{"logs", "purge", "--dry-run", "--yes"}, "logs.purge", "--yes"},
			{[]string{"logs", "status", "--kind", "pacman-repo"}, "logs.status", "--kind"},
			{[]string{"logs", "status", "--source", "aur"}, "logs.status", "--source"},
			{[]string{"logs", "status", "--config", "/nonexistent"}, "logs.status", "--config"},
			{[]string{"logs", "show", "--no-config"}, "logs.show", "--no-config"},
			{[]string{"logs", "purge", "--profile", "work"}, "logs.purge", "--profile"},
			{[]string{"logs", "status", "--root", "/tmp"}, "logs.status", "--root"},
			{[]string{"logs", "purge", "--plan-digest", "sha256:" + strings.Repeat("0", 64)}, "logs.purge", "--plan-digest"},
		}
		for _, tc := range unsupported {
			code, out, errOut := b.run(append([]string{"--json"}, tc.argv...)...)
			env, details := requireErrorEnvelope(t, code, out, errOut, 2, "usage.unsupported_flag", tc.cmd)
			if env["data"] != nil || len(details) != 3 ||
				details["command"] != tc.cmd || details["option"] != tc.option || details["argument_index"] == nil {
				t.Fatalf("%v unsupported details = %v", tc.argv, details)
			}
			logsE2EAssertNoSecrets(t, fmt.Sprint(tc.argv), out, errOut)
			if strings.Contains(out+errOut, "config.") || strings.Contains(out+errOut, "secret") {
				t.Fatalf("%v appeared to read config: %q %q", tc.argv, out, errOut)
			}
		}

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("grammar errors modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		for _, path := range []string{
			filepath.Join(b.root, "state"), filepath.Join(b.root, "cache"), logsE2EStateLogsDir(b),
		} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("grammar errors created %s: %v", path, err)
			}
		}
	})
}

// --- E2: logs status/show/purge dry-run lifecycle ---------------------------

type logsE2EValidFixture struct {
	logsDir       string
	startLine     string
	buildLine     string
	approvalLine  string
	opActiveBytes int64
	opRotated     int64
	opRotatedByte int64
	auditBytes    int64
	unknown       int64
	scanned       int64
}

func logsE2ESeedPresentValid(t *testing.T, b *cacheBinaryEnv) logsE2EValidFixture {
	t.Helper()
	logsDir := logsE2EStateLogsDir(b)
	cacheMkdirPrivate(t, logsDir)
	start := logsE2EStartRecord(1, "install") + "\n"
	build := logsE2EBuildFinishRecord(2) + "\n"
	approval := logsE2EApprovalRecord(1) + "\n"
	for _, name := range []string{"pscku.log.999", "pscku.log.10", "pscku.log.2", "pscku.log.1"} {
		cacheWriteFile(t, filepath.Join(logsDir, name), []byte(start), 0o600)
	}
	cacheWriteFile(t, filepath.Join(logsDir, "pscku.log"), []byte(build), 0o600)
	cacheWriteFile(t, filepath.Join(logsDir, "pscku-audit.log"), []byte(approval), 0o600)
	cacheWriteFile(t, filepath.Join(logsDir, "pscku.log.lock"), nil, 0o600)
	cacheWriteFile(t, filepath.Join(logsDir, "pscku-audit.log.lock"), nil, 0o600)

	// Unknown/noncanonical lookalikes, regular file, directory, symlink, FIFO.
	for _, name := range []string{
		"pscku.log.0", "pscku.log.01", "pscku.log.0001",
		"pscku.log.1234567890123456789", "notes.txt",
	} {
		cacheWriteFile(t, filepath.Join(logsDir, name), []byte("PRESENT-UNKNOWN-CANARY-"+name), 0o600)
	}
	cacheMkdirPrivate(t, filepath.Join(logsDir, "subdir"))
	cacheWriteFile(t, filepath.Join(logsDir, "subdir", "nested"), []byte("PRESENT-UNKNOWN-CANARY-nested"), 0o600)
	outside := filepath.Join(b.root, "outside-target")
	cacheWriteFile(t, outside, []byte("PRESENT-UNKNOWN-CANARY-outside"), 0o600)
	if err := os.Symlink(outside, filepath.Join(logsDir, "unknown-link")); err != nil {
		t.Fatalf("symlink unknown entry: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(logsDir, "unknown-fifo"), 0o600); err != nil {
		t.Fatalf("mkfifo unknown entry: %v", err)
	}
	if err := os.Chmod(filepath.Join(logsDir, "unknown-fifo"), 0o600); err != nil {
		t.Fatalf("chmod fifo: %v", err)
	}

	// Full sibling state v1 tree plus malformed config/cache siblings that no
	// logs command may read or modify.
	v1 := filepath.Join(b.root, "state", "pscku", "v1")
	for _, rel := range []string{
		"sources/example.json", "approvals/a.json", "consents/c.json", "pins/p.json",
		"keyrings/example/pubring.kbx", "ops/op.json", "locks/op.lock",
	} {
		cacheWriteFile(t, filepath.Join(v1, filepath.FromSlash(rel)),
			[]byte("SIBLING-CANARY-"+rel+"-"+logsE2ESiblingNote), 0o600)
	}
	cacheWriteFile(t, filepath.Join(b.root, "config", "pscku", "config.json"),
		[]byte(`{"schema":"pscku.config.v1","secret":"`+logsE2ECanary+`",`), 0o600)
	cacheWriteFile(t, filepath.Join(b.root, "config", "pscku", "sources.json"),
		[]byte(`{"schema":"pscku.sources.v1","secret":"`+logsE2ESiblingNote+`",`), 0o600)
	cacheWriteFile(t, filepath.Join(b.root, "cache", "pscku", "v1", "blobs", "blob"),
		[]byte("CACHE-SIBLING-CANARY-"+logsE2ESiblingNote), 0o600)

	return logsE2EValidFixture{
		logsDir:       logsDir,
		startLine:     start,
		buildLine:     build,
		approvalLine:  approval,
		opActiveBytes: int64(len(build)),
		opRotated:     4,
		opRotatedByte: int64(4 * len(start)),
		auditBytes:    int64(len(approval)),
		unknown:       8,
		scanned:       16,
	}
}

func logsE2EStartHuman(file string) string {
	return fmt.Sprintf("operational %s:1 2026-12-20T10:00:00.000Z INFO command.start operation=\"install\" target_count=1", file)
}

func logsE2EBuildHuman() string {
	return `operational pscku.log:1 2026-12-20T10:00:01.123Z INFO build.finish result="success" duration_ms=1234 exit_code=0 sandbox="bwrap" artifact_count=2 log_retained=false commit="0123456789abcdef0123456789abcdef01234567" package_base="example"`
}

func logsE2EApprovalHuman() string {
	return fmt.Sprintf(`audit pscku-audit.log:1 2026-12-20T10:00:02.000Z INFO approval.changed action="approve" approval_kind="aur_review" approval_id="%s" commit="0123456789abcdef0123456789abcdef01234567" package_base="example"`, strings.Repeat("a", 64))
}

func logsE2EAssertNoFixtureCanaries(t *testing.T, label, stdout, stderr string) {
	t.Helper()
	for _, canary := range []string{
		"PRESENT-UNKNOWN-CANARY", "SIBLING-CANARY", "CACHE-SIBLING-CANARY", "RAW-CORRUPT-CANARY",
		logsE2ECanary, logsE2ESiblingNote,
	} {
		if strings.Contains(stdout+stderr, canary) {
			t.Fatalf("%s leaked fixture canary %q: stdout=%q stderr=%q", label, canary, stdout, stderr)
		}
	}
}

func TestV04LogsBinaryE2Lifecycle(t *testing.T) {
	t.Run("absent status show purge dry-run exact JSON human zero-write", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		before := snapshotTree(t, b.root)

		// status JSON with pipe input leftover preserved.
		r := b.runWithStdin(b.root, "y\n", "--json", "--no-input", "logs", "status")
		env, data := requireSuccessEnvelope(t, r.code, r.stdout, r.stderr, "logs.status")
		if r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("absent status JSON stderr=%q leftover=%q", r.stderr, r.stdinLeftover)
		}
		logsE2EAssertSuccessWarningsEmpty(t, env)
		logsE2EAssertStatusAbsent(t, data)
		logsE2EAssertNoSecrets(t, "absent status", r.stdout, r.stderr)

		r = b.runWithStdin(b.root, "y\n", "--json", "--no-input", "logs", "show")
		env, data = requireSuccessEnvelope(t, r.code, r.stdout, r.stderr, "logs.show")
		if r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("absent show JSON stderr=%q leftover=%q", r.stderr, r.stdinLeftover)
		}
		logsE2EAssertSuccessWarningsEmpty(t, env)
		logsE2EAssertShowAbsent(t, data)
		logsE2EAssertNoSecrets(t, "absent show", r.stdout, r.stderr)

		r = b.runWithStdin(b.root, "y\n", "--json", "--no-input", "logs", "purge", "--dry-run")
		env, data = requireSuccessEnvelope(t, r.code, r.stdout, r.stderr, "logs.purge")
		if r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("absent purge dry-run JSON stderr=%q leftover=%q", r.stderr, r.stdinLeftover)
		}
		logsE2EAssertSuccessWarningsEmpty(t, env)
		logsE2EAssertPurgeAbsent(t, data)
		logsE2EAssertNoSecrets(t, "absent purge dry-run", r.stdout, r.stderr)

		for _, tc := range []struct {
			args []string
			want string
		}{
			{[]string{"logs", "status"}, "No pscku logs found.\n"},
			{[]string{"logs", "show"}, "No pscku logs found.\n"},
			{[]string{"logs", "purge", "--dry-run"}, logsE2EPurgeAbsentHuman()},
		} {
			r := b.runWithStdin(b.root, "y\n", tc.args...)
			if r.code != 0 || r.stdout != tc.want || r.stderr != "" || r.stdinLeftover != "y\n" {
				t.Fatalf("human absent %v exit=%d out=%q want=%q stderr=%q leftover=%q",
					tc.args, r.code, r.stdout, tc.want, r.stderr, r.stdinLeftover)
			}
			logsE2EAssertNoSecrets(t, fmt.Sprint(tc.args), r.stdout, r.stderr)
		}

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("absent logs commands modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		for _, path := range []string{
			filepath.Join(b.root, "state"), filepath.Join(b.root, "cache"), logsE2EStateLogsDir(b),
		} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("absent logs commands created %s: %v", path, err)
			}
		}
	})

	t.Run("present valid fixture exact status show purge dry-run zero-write", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		fx := logsE2ESeedPresentValid(t, b)
		b.setEnv("PSCKU_CONFIG", filepath.Join(b.root, "missing-config.json"))
		b.setEnv("PSCKU_PROFILE", "missing-profile")
		b.setEnv("PSCKU_OFFLINE", "not-a-bool")
		before := snapshotTree(t, b.root)

		// status JSON.
		r := b.runWithStdin(b.root, "y\n", "--json", "logs", "status")
		env, data := requireSuccessEnvelope(t, r.code, r.stdout, r.stderr, "logs.status")
		if r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("present status JSON stderr=%q leftover=%q", r.stderr, r.stdinLeftover)
		}
		logsE2EAssertSuccessWarningsEmpty(t, env)
		logsE2EAssertKeys(t, "present status data", data,
			"exists", "scan_limit", "scanned_entries", "streams", "truncated", "unknown_entries")
		opTotal := fx.opActiveBytes + fx.opRotatedByte
		if data["exists"] != true || data["truncated"] != false ||
			data["scanned_entries"] != float64(fx.scanned) || data["scan_limit"] != float64(1024) ||
			data["unknown_entries"] != float64(fx.unknown) {
			t.Fatalf("present status data = %v", data)
		}
		streams := data["streams"].(map[string]any)
		logsE2EAssertKeys(t, "present status streams", streams, "audit", "operational")
		logsE2EAssertStream(t, "present operational", streams["operational"], true,
			fx.opActiveBytes, fx.opRotated, fx.opRotatedByte, opTotal, true)
		logsE2EAssertStream(t, "present audit", streams["audit"], true,
			fx.auditBytes, 0, 0, fx.auditBytes, true)
		logsE2EAssertNoFixtureCanaries(t, "present status", r.stdout, r.stderr)
		logsE2EAssertNoSecrets(t, "present status", r.stdout, r.stderr)

		// status human exact.
		r = b.runWithStdin(b.root, "y\n", "logs", "status")
		wantStatusHuman := logsE2EStatusPresentHuman(false, int(fx.scanned),
			true, fx.opActiveBytes, fx.opRotated, fx.opRotatedByte, opTotal, true,
			true, fx.auditBytes, 0, 0, fx.auditBytes, true, int(fx.unknown))
		if r.code != 0 || r.stdout != wantStatusHuman || r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("human present status exit=%d out=%q want=%q stderr=%q leftover=%q",
				r.code, r.stdout, wantStatusHuman, r.stderr, r.stdinLeftover)
		}

		// show JSON exact order and record equality.
		r = b.runWithStdin(b.root, "y\n", "--json", "logs", "show")
		env, data = requireSuccessEnvelope(t, r.code, r.stdout, r.stderr, "logs.show")
		if r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("present show JSON stderr=%q leftover=%q", r.stderr, r.stdinLeftover)
		}
		logsE2EAssertSuccessWarningsEmpty(t, env)
		logsE2EAssertKeys(t, "present show data", data,
			"exists", "max_bytes", "max_records", "records", "returned_bytes", "returned_records",
			"scan_limit", "scanned_entries", "truncated", "unknown_entries")
		wantBytes := int64(4*len(fx.startLine) + len(fx.buildLine) + len(fx.approvalLine))
		if data["exists"] != true || data["truncated"] != false ||
			data["scanned_entries"] != float64(fx.scanned) || data["scan_limit"] != float64(1024) ||
			data["max_records"] != float64(512) || data["max_bytes"] != float64(8388608) ||
			data["returned_records"] != float64(6) || data["returned_bytes"] != float64(wantBytes) ||
			data["unknown_entries"] != float64(fx.unknown) {
			t.Fatalf("present show data = %v", data)
		}
		records := data["records"].([]any)
		if len(records) != 6 {
			t.Fatalf("present show records len = %d", len(records))
		}
		type wantRec struct {
			stream  string
			file    string
			line    float64
			rawLine string
		}
		wantRecs := []wantRec{
			{"operational", "pscku.log.999", 1, fx.startLine},
			{"operational", "pscku.log.10", 1, fx.startLine},
			{"operational", "pscku.log.2", 1, fx.startLine},
			{"operational", "pscku.log.1", 1, fx.startLine},
			{"operational", "pscku.log", 1, fx.buildLine},
			{"audit", "pscku-audit.log", 1, fx.approvalLine},
		}
		for i, raw := range records {
			rec, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("show record %d not object: %v", i, raw)
			}
			logsE2EAssertKeys(t, fmt.Sprintf("show record %d", i), rec, "file", "line", "record", "stream")
			want := wantRecs[i]
			if rec["stream"] != want.stream || rec["file"] != want.file || rec["line"] != want.line {
				t.Fatalf("show record %d header = %v, want %+v", i, rec, want)
			}
			var decoded map[string]any
			if err := json.Unmarshal([]byte(strings.TrimSuffix(want.rawLine, "\n")), &decoded); err != nil {
				t.Fatalf("decode fixture line %d: %v", i, err)
			}
			if !reflect.DeepEqual(rec["record"], decoded) {
				t.Fatalf("show record %d = %v, want %v", i, rec["record"], decoded)
			}
		}
		logsE2EAssertNoFixtureCanaries(t, "present show", r.stdout, r.stderr)
		logsE2EAssertNoSecrets(t, "present show", r.stdout, r.stderr)

		// show human exact.
		r = b.runWithStdin(b.root, "y\n", "logs", "show")
		wantShowHuman := strings.Join([]string{
			logsE2EStartHuman("pscku.log.999"),
			logsE2EStartHuman("pscku.log.10"),
			logsE2EStartHuman("pscku.log.2"),
			logsE2EStartHuman("pscku.log.1"),
			logsE2EBuildHuman(),
			logsE2EApprovalHuman(),
		}, "\n") + "\n"
		if r.code != 0 || r.stdout != wantShowHuman || r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("human present show exit=%d out=%q want=%q stderr=%q leftover=%q",
				r.code, r.stdout, wantShowHuman, r.stderr, r.stdinLeftover)
		}

		// purge --dry-run JSON/human.
		r = b.runWithStdin(b.root, "y\n", "--json", "logs", "purge", "--dry-run")
		env, data = requireSuccessEnvelope(t, r.code, r.stdout, r.stderr, "logs.purge")
		if r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("present purge dry-run JSON stderr=%q leftover=%q", r.stderr, r.stdinLeftover)
		}
		logsE2EAssertSuccessWarningsEmpty(t, env)
		logsE2EAssertKeys(t, "present purge dry-run data", data, "dry_run", "exists", "summary")
		if data["dry_run"] != true || data["exists"] != true {
			t.Fatalf("present purge dry-run data = %v", data)
		}
		summary := data["summary"].(map[string]any)
		logsE2EAssertKeys(t, "present purge summary", summary, logsE2EPurgeSummaryKeys()...)
		wantSummary := map[string]any{
			"operational_files":         float64(5),
			"operational_bytes":         float64(opTotal),
			"audit_files":               float64(1),
			"audit_bytes":               float64(fx.auditBytes),
			"total_files":               float64(6),
			"total_bytes":               float64(opTotal + fx.auditBytes),
			"vanished_files":            float64(0),
			"vanished_bytes":            float64(0),
			"unknown_entries_preserved": float64(fx.unknown),
			"locks_created":             float64(0),
		}
		for k, want := range wantSummary {
			if summary[k] != want {
				t.Fatalf("present purge summary[%s] = %v, want %v; summary=%v", k, summary[k], want, summary)
			}
		}
		logsE2EAssertNoFixtureCanaries(t, "present purge dry-run", r.stdout, r.stderr)
		logsE2EAssertNoSecrets(t, "present purge dry-run", r.stdout, r.stderr)

		r = b.runWithStdin(b.root, "y\n", "logs", "purge", "--dry-run")
		wantPurgeHuman := logsE2EPurgeHuman(true, true, wantSummary)
		if r.code != 0 || r.stdout != wantPurgeHuman || r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("human present purge dry-run exit=%d out=%q want=%q stderr=%q leftover=%q",
				r.code, r.stdout, wantPurgeHuman, r.stderr, r.stdinLeftover)
		}

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("present read-only logs commands modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
	})

	t.Run("corrupt content status succeeds show fails closed purge plans", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		logsDir := logsE2EStateLogsDir(b)
		cacheMkdirPrivate(t, logsDir)
		opStart := logsE2EStartRecord(1, "install") + "\n"
		corruptTail := "RAW-CORRUPT-CANARY\n"
		opActive := opStart + `{"unterminated":`
		opRot2 := logsE2EStartRecord(2, "install") + "\n"
		opRot1 := logsE2EStartRecord(3, "install") + "\n" + corruptTail
		audit := "audit-CANARY-not-json\n"
		cacheWriteFile(t, filepath.Join(logsDir, "pscku.log.2"), []byte(opRot2), 0o600)
		cacheWriteFile(t, filepath.Join(logsDir, "pscku.log.1"), []byte(opRot1), 0o600)
		cacheWriteFile(t, filepath.Join(logsDir, "pscku.log"), []byte(opActive), 0o600)
		cacheWriteFile(t, filepath.Join(logsDir, "pscku-audit.log"), []byte(audit), 0o600)
		cacheWriteFile(t, filepath.Join(logsDir, "pscku.log.lock"), nil, 0o600)
		cacheWriteFile(t, filepath.Join(logsDir, "pscku.log.0"), []byte("unknown"), 0o600)
		cacheWriteFile(t, filepath.Join(logsDir, "notes.txt"), []byte("unknown2"), 0o600)
		before := snapshotTree(t, b.root)

		opBytes := int64(len(opRot2) + len(opRot1) + len(opActive))
		auditBytes := int64(len(audit))
		// status succeeds metadata-only with corrupt content and unknown entries.
		r := b.runWithStdin(b.root, "y\n", "--json", "logs", "status")
		_, data := requireSuccessEnvelope(t, r.code, r.stdout, r.stderr, "logs.status")
		if r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("corrupt status stderr=%q leftover=%q", r.stderr, r.stdinLeftover)
		}
		logsE2EAssertKeys(t, "corrupt status data", data,
			"exists", "scan_limit", "scanned_entries", "streams", "truncated", "unknown_entries")
		if data["exists"] != true || data["truncated"] != false ||
			data["scanned_entries"] != float64(7) || data["scan_limit"] != float64(1024) ||
			data["unknown_entries"] != float64(2) {
			t.Fatalf("corrupt status data = %v", data)
		}
		streams := data["streams"].(map[string]any)
		logsE2EAssertStream(t, "corrupt operational", streams["operational"], true, int64(len(opActive)), 2, int64(len(opRot2)+len(opRot1)), opBytes, true)
		logsE2EAssertStream(t, "corrupt audit", streams["audit"], true, auditBytes, 0, 0, auditBytes, false)
		logsE2EAssertNoFixtureCanaries(t, "corrupt status", r.stdout, r.stderr)

		r = b.runWithStdin(b.root, "y\n", "logs", "status")
		wantStatusHuman := logsE2EStatusPresentHuman(false, 7,
			true, int64(len(opActive)), 2, int64(len(opRot2)+len(opRot1)), opBytes, true,
			true, auditBytes, 0, 0, auditBytes, false, 2)
		if r.code != 0 || r.stdout != wantStatusHuman || r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("human corrupt status exit=%d out=%q want=%q stderr=%q",
				r.code, r.stdout, wantStatusHuman, r.stderr)
		}

		// show fails closed on the first bad record in deterministic order.
		r = b.runWithStdin(b.root, "y\n", "--json", "logs", "show")
		env, details := requireErrorEnvelope(t, r.code, r.stdout, r.stderr, 1, "logs.corrupt", "logs.show")
		if r.stdinLeftover != "y\n" {
			t.Fatalf("corrupt show consumed stdin leftover=%q", r.stdinLeftover)
		}
		if env["data"] != nil || len(details) != 5 ||
			details["operation"] != "logs.show" || details["stream"] != "operational" ||
			details["file"] != "pscku.log.1" || details["line"] != float64(2) ||
			details["reason"] != "invalid_json" {
			t.Fatalf("corrupt show details = %v env=%v", details, env)
		}
		logsE2EAssertNoFixtureCanaries(t, "corrupt show", r.stdout, r.stderr)
		if strings.Contains(r.stdout+r.stderr, b.root) {
			t.Fatalf("corrupt show leaked host path: %q %q", r.stdout, r.stderr)
		}
		r = b.runWithStdin(b.root, "y\n", "logs", "show")
		requireHumanError(t, r.code, r.stdout, r.stderr, 1, "logs.corrupt")
		if r.stdinLeftover != "y\n" {
			t.Fatalf("human corrupt show consumed stdin leftover=%q", r.stdinLeftover)
		}
		logsE2EAssertNoFixtureCanaries(t, "human corrupt show", r.stdout, r.stderr)

		// purge --dry-run plans canonical leaves without parsing JSONL content.
		r = b.runWithStdin(b.root, "y\n", "--json", "logs", "purge", "--dry-run")
		_, data = requireSuccessEnvelope(t, r.code, r.stdout, r.stderr, "logs.purge")
		if r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("corrupt purge dry-run stderr=%q leftover=%q", r.stderr, r.stdinLeftover)
		}
		logsE2EAssertKeys(t, "corrupt purge data", data, "dry_run", "exists", "summary")
		if data["dry_run"] != true || data["exists"] != true {
			t.Fatalf("corrupt purge data = %v", data)
		}
		summary := data["summary"].(map[string]any)
		wantSummary := map[string]any{
			"operational_files":         float64(3),
			"operational_bytes":         float64(opBytes),
			"audit_files":               float64(1),
			"audit_bytes":               float64(auditBytes),
			"total_files":               float64(4),
			"total_bytes":               float64(opBytes + auditBytes),
			"vanished_files":            float64(0),
			"vanished_bytes":            float64(0),
			"unknown_entries_preserved": float64(2),
			"locks_created":             float64(0),
		}
		for k, want := range wantSummary {
			if summary[k] != want {
				t.Fatalf("corrupt purge summary[%s] = %v, want %v", k, summary[k], want)
			}
		}
		logsE2EAssertNoFixtureCanaries(t, "corrupt purge dry-run", r.stdout, r.stderr)

		r = b.runWithStdin(b.root, "y\n", "logs", "purge", "--dry-run")
		wantPurgeHuman := logsE2EPurgeHuman(true, true, wantSummary)
		if r.code != 0 || r.stdout != wantPurgeHuman || r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("human corrupt purge dry-run exit=%d out=%q want=%q stderr=%q",
				r.code, r.stdout, wantPurgeHuman, r.stderr)
		}

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("corrupt read-only logs commands modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
	})

	t.Run("unsafe layout refused without changes", func(t *testing.T) {
		cases := []struct {
			name       string
			wantReason string
			setup      func(t *testing.T, b *cacheBinaryEnv)
		}{
			{
				name:       "entry mode 0644",
				wantReason: "entry_unsafe",
				setup: func(t *testing.T, b *cacheBinaryEnv) {
					logsDir := logsE2EStateLogsDir(b)
					cacheMkdirPrivate(t, logsDir)
					logsE2EWriteFile(t, filepath.Join(logsDir, "pscku.log"), []byte("RAW-UNSAFE-CANARY\n"), 0o644)
				},
			},
			{
				name:       "lock sidecar mode 0644",
				wantReason: "lock_unsafe",
				setup: func(t *testing.T, b *cacheBinaryEnv) {
					logsDir := logsE2EStateLogsDir(b)
					cacheMkdirPrivate(t, logsDir)
					logsE2EWriteFile(t, filepath.Join(logsDir, "pscku.log.lock"), nil, 0o644)
				},
			},
			{
				name:       "symlink log file",
				wantReason: "entry_unsafe",
				setup: func(t *testing.T, b *cacheBinaryEnv) {
					logsDir := logsE2EStateLogsDir(b)
					cacheMkdirPrivate(t, logsDir)
					target := filepath.Join(b.root, "outside-target")
					cacheWriteFile(t, target, []byte("RAW-OUTSIDE-CANARY\n"), 0o600)
					if err := os.Symlink(target, filepath.Join(logsDir, "pscku.log")); err != nil {
						t.Fatalf("symlink log file: %v", err)
					}
				},
			},
			{
				name:       "logs dir mode 0755",
				wantReason: "logs_dir_unsafe",
				setup: func(t *testing.T, b *cacheBinaryEnv) {
					logsDir := logsE2EStateLogsDir(b)
					cacheMkdirPrivate(t, filepath.Dir(logsDir))
					if err := os.Mkdir(logsDir, 0o755); err != nil {
						t.Fatalf("mkdir 0755 logs dir: %v", err)
					}
					if err := os.Chmod(logsDir, 0o755); err != nil {
						t.Fatalf("chmod 0755 logs dir: %v", err)
					}
				},
			},
			{
				name:       "symlink logs dir",
				wantReason: "logs_dir_unsafe",
				setup: func(t *testing.T, b *cacheBinaryEnv) {
					stateRoot := filepath.Join(b.root, "state", "pscku")
					cacheMkdirPrivate(t, stateRoot)
					target := filepath.Join(b.root, "outside-logs")
					cacheMkdirPrivate(t, target)
					cacheWriteFile(t, filepath.Join(target, "sentinel"), []byte("RAW-OUTSIDE-CANARY\n"), 0o600)
					if err := os.Symlink(target, filepath.Join(stateRoot, "logs")); err != nil {
						t.Fatalf("symlink logs dir: %v", err)
					}
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				b := newCacheBinaryEnv(t, "success")
				tc.setup(t, b)
				before := snapshotTree(t, b.root)
				for _, cmd := range []struct {
					command string
					argv    []string
				}{
					{"logs.status", []string{"--json", "logs", "status"}},
					{"logs.show", []string{"--json", "logs", "show"}},
					{"logs.purge", []string{"--json", "logs", "purge", "--dry-run"}},
				} {
					code, out, errOut := b.run(cmd.argv...)
					env, details := requireErrorEnvelope(t, code, out, errOut, 3, "environment.permission", cmd.command)
					if env["data"] != nil || len(details) != 2 ||
						details["operation"] != cmd.command || details["reason"] != tc.wantReason {
						t.Fatalf("%s unsafe details = %v env=%v", tc.name, details, env)
					}
					if strings.Contains(out+errOut, "RAW-UNSAFE-CANARY") ||
						strings.Contains(out+errOut, "RAW-OUTSIDE-CANARY") ||
						strings.Contains(out+errOut, b.root) {
						t.Fatalf("%s unsafe output leaked content/path: %q %q", tc.name, out, errOut)
					}
					logsE2EAssertNoSecrets(t, tc.name, out, errOut)
				}
				code, out, errOut := b.run("logs", "status")
				requireHumanError(t, code, out, errOut, 3, "environment.permission")
				if strings.Contains(out+errOut, "RAW-UNSAFE-CANARY") ||
					strings.Contains(out+errOut, "RAW-OUTSIDE-CANARY") {
					t.Fatalf("%s human unsafe leaked content: %q %q", tc.name, out, errOut)
				}
				b.assertNoShimCalls()
				b.assertNoNetworkAttempts()
				if after := snapshotTree(t, b.root); !equalStrings(before, after) {
					t.Fatalf("%s unsafe commands modified filesystem:\nbefore=%v\nafter=%v", tc.name, before, after)
				}
			})
		}
	})

	t.Run("scan truncation status truncates show purge fail scan_limit", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		logsDir := logsE2EStateLogsDir(b)
		cacheMkdirPrivate(t, logsDir)
		for i := 1; i <= 1025; i++ {
			path := filepath.Join(logsDir, fmt.Sprintf("unknown-%04d", i))
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatalf("write unknown %d: %v", i, err)
			}
			if err := os.Chmod(path, 0o600); err != nil {
				t.Fatalf("chmod unknown %d: %v", i, err)
			}
		}
		before := snapshotTree(t, b.root)

		r := b.runWithStdin(b.root, "y\n", "--json", "logs", "status")
		env, data := requireSuccessEnvelope(t, r.code, r.stdout, r.stderr, "logs.status")
		if r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("truncated status JSON stderr=%q leftover=%q", r.stderr, r.stdinLeftover)
		}
		logsE2EAssertSuccessWarningsEmpty(t, env)
		logsE2EAssertKeys(t, "truncated status data", data,
			"exists", "scan_limit", "scanned_entries", "streams", "truncated", "unknown_entries")
		if data["exists"] != true || data["truncated"] != true ||
			data["scanned_entries"] != float64(1024) || data["scan_limit"] != float64(1024) ||
			data["unknown_entries"] != float64(1024) {
			t.Fatalf("truncated status data = %v", data)
		}
		streams := data["streams"].(map[string]any)
		logsE2EAssertStream(t, "truncated operational", streams["operational"], false, 0, 0, 0, 0, false)
		logsE2EAssertStream(t, "truncated audit", streams["audit"], false, 0, 0, 0, 0, false)

		r = b.runWithStdin(b.root, "y\n", "logs", "status")
		wantStatusHuman := logsE2EStatusPresentHuman(true, 1024,
			false, 0, 0, 0, 0, false,
			false, 0, 0, 0, 0, false, 1024)
		if r.code != 0 || r.stdout != wantStatusHuman || r.stderr != "" || r.stdinLeftover != "y\n" {
			t.Fatalf("human truncated status exit=%d out=%q want=%q stderr=%q",
				r.code, r.stdout, wantStatusHuman, r.stderr)
		}

		for _, tc := range []struct {
			command string
			argv    []string
		}{
			{"logs.show", []string{"--json", "logs", "show"}},
			{"logs.purge", []string{"--json", "logs", "purge", "--dry-run"}},
		} {
			r := b.runWithStdin(b.root, "y\n", tc.argv...)
			env, details := requireErrorEnvelope(t, r.code, r.stdout, r.stderr, 1, "logs.corrupt", tc.command)
			if r.stdinLeftover != "y\n" {
				t.Fatalf("%s truncated consumed stdin leftover=%q", tc.command, r.stdinLeftover)
			}
			if env["data"] != nil || len(details) != 5 ||
				details["operation"] != tc.command || details["stream"] != nil ||
				details["file"] != nil || details["line"] != float64(0) ||
				details["reason"] != "scan_limit" {
				t.Fatalf("%s scan_limit details = %v env=%v", tc.command, details, env)
			}
		}
		for _, argv := range [][]string{{"logs", "show"}, {"logs", "purge", "--dry-run"}} {
			r := b.runWithStdin(b.root, "y\n", argv...)
			requireHumanError(t, r.code, r.stdout, r.stderr, 1, "logs.corrupt")
			if r.stdinLeftover != "y\n" {
				t.Fatalf("human %v truncated consumed stdin leftover=%q", argv, r.stdinLeftover)
			}
		}

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("truncated read-only logs commands modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
	})
}

// --- E3: real purge refusal gates -------------------------------------------

func TestV04LogsBinaryE3PurgeConsentGates(t *testing.T) {
	assertNoPreviewPrompt := func(t *testing.T, stdout, stderr string) {
		t.Helper()
		for _, forbidden := range []string{
			"pscku logs purge plan", "Purge pscku logs", "operational_files", "[y/N]", "audit_files",
		} {
			if strings.Contains(stdout+stderr, forbidden) {
				t.Fatalf("refused purge emitted preview/prompt %q: stdout=%q stderr=%q", forbidden, stdout, stderr)
			}
		}
	}

	t.Run("absent non-tty gate refuses without creating state", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		before := snapshotTree(t, b.root)

		for _, args := range [][]string{
			{"--json", "logs", "purge"},
			{"--json", "logs", "purge", "--no-input"},
			{"logs", "purge"},
			{"logs", "purge", "--no-input"},
		} {
			code, out, errOut := b.run(args...)
			jsonMode := len(args) > 0 && args[0] == "--json"
			// b.run passes stdin nil (/dev/null), equivalent to non-TTY stdin.
			if jsonMode {
				env, details := requireErrorEnvelope(t, code, out, errOut, 5, "consent.required", "logs.purge")
				if env["data"] != nil || len(details) != 2 ||
					details["operation"] != "logs.purge" || details["reason"] != "stdin_not_tty" {
					t.Fatalf("%v consent details = %v env=%v", args, details, env)
				}
			} else {
				requireHumanError(t, code, out, errOut, 5, "consent.required")
			}
			assertNoPreviewPrompt(t, out, errOut)
			logsE2EAssertNoSecrets(t, fmt.Sprint(args), out, errOut)
		}

		// Piped confirmation input must be left untouched.
		for _, args := range [][]string{
			{"--json", "logs", "purge"},
			{"--json", "logs", "purge", "--no-input"},
			{"logs", "purge"},
		} {
			r := b.runWithStdin(b.root, "y\n", args...)
			jsonMode := args[0] == "--json"
			if jsonMode {
				env, details := requireErrorEnvelope(t, r.code, r.stdout, r.stderr, 5, "consent.required", "logs.purge")
				if env["data"] != nil || len(details) != 2 ||
					details["operation"] != "logs.purge" || details["reason"] != "stdin_not_tty" {
					t.Fatalf("piped %v consent details = %v env=%v", args, details, env)
				}
			} else {
				requireHumanError(t, r.code, r.stdout, r.stderr, 5, "consent.required")
			}
			if r.stdinLeftover != "y\n" {
				t.Fatalf("piped %v consumed stdin leftover=%q, want y\\n", args, r.stdinLeftover)
			}
			assertNoPreviewPrompt(t, r.stdout, r.stderr)
			logsE2EAssertNoSecrets(t, fmt.Sprint(args), r.stdout, r.stderr)
		}

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("refused purge modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		for _, path := range []string{
			filepath.Join(b.root, "state"), filepath.Join(b.root, "cache"), logsE2EStateLogsDir(b),
		} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("refused purge created %s: %v", path, err)
			}
		}
	})

	t.Run("present fixture refusal leaves tree byte-identical", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		logsDir := logsE2EStateLogsDir(b)
		cacheMkdirPrivate(t, logsDir)
		cacheWriteFile(t, filepath.Join(logsDir, "pscku.log"), []byte(logsE2EStartRecord(1, "install")+"\n"), 0o600)
		cacheWriteFile(t, filepath.Join(logsDir, "pscku.log.1"), []byte(logsE2EStartRecord(2, "install")+"\n"), 0o600)
		cacheWriteFile(t, filepath.Join(logsDir, "keep.txt"), []byte("keep"), 0o600)
		before := snapshotTree(t, b.root)

		for _, args := range [][]string{
			{"--json", "logs", "purge"},
			{"--json", "logs", "purge", "--no-input"},
			{"--json", "logs", "purge", "--no-input", "--quiet"},
			{"logs", "purge"},
		} {
			r := b.runWithStdin(b.root, "y\n", args...)
			if args[0] == "--json" {
				env, details := requireErrorEnvelope(t, r.code, r.stdout, r.stderr, 5, "consent.required", "logs.purge")
				if env["data"] != nil || len(details) != 2 ||
					details["operation"] != "logs.purge" || details["reason"] != "stdin_not_tty" {
					t.Fatalf("present refusal %v details = %v env=%v", args, details, env)
				}
			} else {
				requireHumanError(t, r.code, r.stdout, r.stderr, 5, "consent.required")
			}
			if r.stdinLeftover != "y\n" {
				t.Fatalf("present refusal %v consumed stdin leftover=%q", args, r.stdinLeftover)
			}
			assertNoPreviewPrompt(t, r.stdout, r.stderr)
			logsE2EAssertNoSecrets(t, fmt.Sprint(args), r.stdout, r.stderr)
		}

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("present refused purge modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		for _, gone := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
			if _, err := os.Lstat(filepath.Join(logsDir, gone)); !os.IsNotExist(err) {
				t.Fatalf("refused purge created lock sidecar %s: %v", gone, err)
			}
		}
	})

	t.Run("euid0 refusal only exercised when process runs as root", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("skipping built-binary euid 0 refusal: test process is not running as root")
		}
		b := newCacheBinaryEnv(t, "success")
		before := snapshotTree(t, b.root)

		for _, tc := range []struct {
			argv []string
			cmd  string
		}{
			{[]string{"--json", "logs", "status"}, "logs.status"},
			{[]string{"--json", "logs", "show"}, "logs.show"},
			{[]string{"--json", "logs", "purge", "--dry-run"}, "logs.purge"},
			{[]string{"--json", "logs", "purge"}, "logs.purge"},
			{[]string{"--json", "logs", "status", "extra"}, "logs.status"},
		} {
			code, out, errOut := b.run(tc.argv...)
			env, details := requireErrorEnvelope(t, code, out, errOut, 5, "policy.root_execution_denied", tc.cmd)
			logsE2EAssertKeys(t, "euid0 details", details, "command")
			if env["data"] != nil || details["command"] != tc.cmd {
				t.Fatalf("euid0 %v details = %v env=%v", tc.argv, details, env)
			}
		}
		// Usage/applicability precede the root gate.
		code, out, errOut := b.run("--json", "logs", "status", "--offline")
		_, details := requireErrorEnvelope(t, code, out, errOut, 2, "usage.unsupported_flag", "logs.status")
		if details["option"] != "--offline" {
			t.Fatalf("euid0 unsupported details = %v", details)
		}
		code, out, errOut = b.run("--json", "logs")
		requireErrorEnvelope(t, code, out, errOut, 2, "usage.missing_argument", "logs")

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("euid0 refusals modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
	})
}

// --- E6: secret hygiene, hostile cwd, single-line envelopes -----------------

func TestV04LogsBinaryE6HygieneAndCwd(t *testing.T) {
	b := newCacheBinaryEnv(t, "success")
	b.setEnv("PSCKU_TEST_SECRET", secretEnvValue)
	b.setEnv("PSCKU_CONFIG", filepath.Join(b.root, "missing-config.json"))
	b.setEnv("PSCKU_PROFILE", "missing-profile")
	b.setEnv("PSCKU_OFFLINE", "not-a-bool")
	before := snapshotTree(t, b.root)

	for _, tc := range []struct {
		argv     []string
		wantExit int
		wantCode string
		wantCmd  any
	}{
		{[]string{"--json", "logs", "status"}, 0, "", "logs.status"},
		{[]string{"--json", "logs", "show"}, 0, "", "logs.show"},
		{[]string{"--json", "logs", "purge", "--dry-run"}, 0, "", "logs.purge"},
		{[]string{"--json", "logs", "status", "--offline"}, 2, "usage.unsupported_flag", "logs.status"},
		{[]string{"--json", "logs", "status", "extra"}, 2, "usage.invalid_argument", "logs.status"},
		{[]string{"--json", "logs"}, 2, "usage.missing_argument", "logs"},
		{[]string{"--json", "logs", "purge"}, 5, "consent.required", "logs.purge"},
		{[]string{"--json", "logs", "prune"}, 2, "usage.unknown_command", nil},
	} {
		code, out, errOut := b.runAt(b.hostile, tc.argv...)
		if tc.wantExit == 0 {
			env, _ := requireSuccessEnvelope(t, code, out, errOut, tc.wantCmd.(string))
			logsE2EAssertSuccessWarningsEmpty(t, env)
			if errOut != "" {
				t.Fatalf("%v success stderr = %q", tc.argv, errOut)
			}
		} else {
			if errOut == "" {
				t.Fatalf("%v expected human error diagnostic on stderr", tc.argv)
			}
			requireErrorEnvelope(t, code, out, errOut, tc.wantExit, tc.wantCode, tc.wantCmd)
		}
		if strings.Count(out, "\n") > 1 {
			t.Fatalf("%v stdout is not single-line JSON envelope: %q", tc.argv, out)
		}
		logsE2EAssertNoSecrets(t, fmt.Sprint(tc.argv), out, errOut)
		if strings.Contains(out+errOut, b.root) || strings.Contains(out+errOut, b.hostile) {
			t.Fatalf("%v leaked host path: %q %q", tc.argv, out, errOut)
		}
	}

	// Help/version from hostile cwd as well.
	for _, args := range [][]string{
		{"--json", "help", "logs"},
		{"--json", "--version"},
		{"logs", "show", "--help"},
	} {
		code, out, errOut := b.runAt(b.hostile, args...)
		if code != 0 || errOut != "" {
			t.Fatalf("hostile cwd %v exit=%d stderr=%q", args, code, errOut)
		}
		logsE2EAssertNoSecrets(t, fmt.Sprint(args), out, errOut)
		if strings.Contains(out, b.hostile) {
			t.Fatalf("hostile cwd %v leaked cwd: %q", args, out)
		}
	}

	// Rejected source add with URL credentials must not leak secrets or write logs.
	rejectArgs := []string{
		"--json", "source", "add", "evil",
		"https://alice:" + cacheURLPassword + "@" + cacheURLSentinelHost + "/manifest.json?token=" + cacheURLToken,
		"--fingerprint", strings.Repeat("A", 40),
	}
	code, out, errOut := b.runAt(b.hostile, rejectArgs...)
	_, details := requireErrorEnvelope(t, code, out, errOut, 2, "usage.invalid_argument", "source.add")
	if len(details) != 0 {
		t.Fatalf("rejected source add details = %v", details)
	}
	logsE2EAssertNoSecrets(t, "rejected source add", out, errOut)

	b.assertNoShimCalls()
	b.assertNoNetworkAttempts()
	if after := snapshotTree(t, b.root); !equalStrings(before, after) {
		t.Fatalf("hygiene commands modified filesystem:\nbefore=%v\nafter=%v", before, after)
	}
	if entries, err := os.ReadDir(b.hostile); err != nil || len(entries) != 0 {
		t.Fatalf("hostile cwd contains %v, err=%v", entries, err)
	}
	for _, path := range []string{
		filepath.Join(b.root, "state"), filepath.Join(b.root, "cache"), logsE2EStateLogsDir(b),
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("hygiene commands created %s: %v", path, err)
		}
	}
}

// logsE2EParseRecordTime validates the exact millisecond UTC timestamp form
// used by generated JSONL records.
func logsE2EParseRecordTime(t *testing.T, ts string) time.Time {
	t.Helper()
	parsed, err := time.Parse("2006-01-02T15:04:05.000Z", ts)
	if err != nil || parsed.UTC().Format("2006-01-02T15:04:05.000Z") != ts {
		t.Fatalf("record ts %q is not exact millisecond UTC: %v", ts, err)
	}
	return parsed
}
