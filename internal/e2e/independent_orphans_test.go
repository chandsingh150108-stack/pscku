package e2e

// Independent limited built-binary E2E tests for the v0.5 remove --orphans
// CLI surface.
//
// Derived from docs/design/orphans-test-v0.5.md section 8 and
// docs/design/cli-contract.md sections 2, 2.1, and 3.4. Only help/version,
// pure grammar/policy errors, and pre-config refusals are exercised. No test
// here reaches config loading, the orphan runner, strict host pacman config,
// pacman databases, elevation, helper, logging state, or any orphan
// success/dry-run/no-op/snapshot/config-dependent journey.

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func indepOrphanAssertRootHelpText(t *testing.T, text string) {
	t.Helper()
	wantUsage := "Usage:\n" +
		"  pscku [options] <command> [command-arguments and options] [--] [operands...]\n" +
		"  pscku help [command...]\n"
	if !strings.Contains(text, wantUsage) {
		t.Fatalf("root help missing root usage lines:\n%s", text)
	}
	if !strings.Contains(text, "Commands and groups:\n") {
		t.Fatalf("root help missing command group heading:\n%s", text)
	}
	if !strings.Contains(text, "Help and version responses never load configuration.\n") {
		t.Fatalf("root help missing no-config statement:\n%s", text)
	}

	// Root command order is unchanged from the CLI contract.
	lines := strings.Split(text, "\n")
	start := -1
	for i, line := range lines {
		if line == "Commands and groups:" {
			start = i + 1
			break
		}
	}
	if start < 0 {
		t.Fatalf("root help command section not found:\n%s", text)
	}
	var gotOrder []string
	for _, line := range lines[start:] {
		if line == "" {
			break
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		gotOrder = append(gotOrder, fields[0])
	}
	wantOrder := []string{
		"search", "info", "install", "remove", "upgrade", "upgradeable", "list",
		"source", "aur", "cache", "logs", "repair", "doctor", "version", "help",
	}
	if !reflect.DeepEqual(gotOrder, wantOrder) {
		t.Fatalf("root help command order = %v, want %v\n%s", gotOrder, wantOrder, text)
	}

	removeLines := 0
	for _, line := range lines {
		if strings.HasPrefix(line, "  remove ") {
			removeLines++
		}
	}
	if removeLines != 1 {
		t.Fatalf("root help remove command lines = %d, want 1:\n%s", removeLines, text)
	}

	for _, forbidden := range []string{
		"--orphans", "--include-foreign", "--include-optional", "--keep",
		"--recursive", "--no-save", "--noconfirm", "--nosave", "--nodeps",
		"--dbonly", "--noscriptlet", "-Rns", "-Rss", "-Rc", "-Rdd",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("root help unexpectedly advertises %q:\n%s", forbidden, text)
		}
	}
}

func indepOrphanAssertRemoveHelpText(t *testing.T, text string) {
	t.Helper()
	wantUsage := "Usage:\n" +
		"  pscku remove <pkg>... [options]\n" +
		"  pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options]\n"
	if !strings.Contains(text, wantUsage) {
		t.Fatalf("remove help missing both exact usage lines:\n%s", text)
	}
	for _, want := range []string{
		"protected-root orphan cleanup mode",
		"takes zero operands",
		"rejects --root",
		"orphan-only opt-in",
		"repeatable orphan-only",
		"requires --orphans",
		"read-only preview",
		"--orphans",
		"--include-foreign",
		"--include-optional",
		"--keep <pkg> (repeatable)",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("remove help missing %q:\n%s", want, text)
		}
	}
	for _, forbidden := range []string{
		"--recursive", "--no-save", "--noconfirm", "--nosave", "--nodeps",
		"--dbonly", "--noscriptlet", "-Rns", "-Rss", "-Rc", "-Rdd",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("remove help advertises forbidden option %q:\n%s", forbidden, text)
		}
	}
}

func indepOrphanAssertGroupHelpText(t *testing.T, group, text string) {
	t.Helper()
	if !strings.Contains(text, "pscku "+group+" - ") {
		t.Fatalf("%s group help missing heading:\n%s", group, text)
	}
	if !strings.Contains(text, "Usage:\n  pscku "+group+" <") {
		t.Fatalf("%s group help missing usage:\n%s", group, text)
	}
	for _, option := range []string{"--orphans", "--include-foreign", "--include-optional", "--keep"} {
		if strings.Contains(text, option) {
			t.Fatalf("%s group help unexpectedly advertises %q:\n%s", group, option, text)
		}
	}
}

func indepOrphanRunHelpVersionJourneys(t *testing.T, b *indepOrphanEnv) {
	t.Helper()

	t.Run("root help forms", func(t *testing.T) {
		rootHuman := indepOrphanRequireHelpHuman(t, b, "help")
		indepOrphanAssertRootHelpText(t, rootHuman)
		for _, args := range [][]string{
			{"--help"},
			{"-h"},
			{"--orphans", "--help"},
			{"--orphans", "--include-foreign", "--include-optional", "--keep", "foo", "--help"},
			{"--config", b.missingConfig, "help"},
			{"--config", b.hostileConfig, "help"},
		} {
			text := indepOrphanRequireHelpHuman(t, b, args...)
			indepOrphanAssertRootHelpText(t, text)
			if text != rootHuman {
				t.Fatalf("root help form %v differs from canonical root help", args)
			}
		}
		for _, args := range [][]string{
			{"--json", "help"},
			{"help", "--json"},
			{"--json", "--help"},
			{"--orphans", "--help", "--json"},
			{"--json", "--config", b.missingConfig, "help"},
			{"help", "--config", b.hostileConfig, "--json"},
		} {
			text := indepOrphanRequireHelpJSON(t, b, "pscku", args...)
			indepOrphanAssertRootHelpText(t, text)
			if text != rootHuman {
				t.Fatalf("root JSON help form %v differs from human root help", args)
			}
		}
	})

	t.Run("remove help forms", func(t *testing.T) {
		removeHuman := indepOrphanRequireHelpHuman(t, b, "help", "remove")
		indepOrphanAssertRemoveHelpText(t, removeHuman)
		for _, args := range [][]string{
			{"remove", "--help"},
			{"remove", "-h"},
			{"remove", "--orphans", "--help"},
			{"--help", "remove"},
			{"remove", "--help", "--bogus"},
			{"remove", "--orphans", "--orphans", "--help", "--bogus"},
			{"remove", "--orphans", "--include-foreign", "--include-optional", "--keep", "foo", "--help"},
			{"help", "remove", "--orphans", "--include-foreign", "--include-optional", "--keep", "foo"},
			{"help", "--orphans", "remove"},
			{"--source", "external", "remove", "--orphans", "--help"},
			{"--config", b.missingConfig, "help", "remove"},
			{"--config", b.missingConfig, "remove", "--orphans", "--help"},
			{"--config", b.hostileConfig, "remove", "--help"},
		} {
			text := indepOrphanRequireHelpHuman(t, b, args...)
			indepOrphanAssertRemoveHelpText(t, text)
			if text != removeHuman {
				t.Fatalf("remove help form %v differs from canonical remove help", args)
			}
		}
		for _, args := range [][]string{
			{"--json", "help", "remove"},
			{"remove", "--help", "--json"},
			{"help", "remove", "--json"},
			{"remove", "--orphans", "--help", "--json"},
			{"--json", "--config", b.missingConfig, "help", "remove"},
			{"--json", "--config", b.missingConfig, "remove", "--orphans", "--help"},
			{"--config", b.hostileConfig, "help", "remove", "--json"},
			{"--source", "external", "remove", "--orphans", "--help", "--json"},
		} {
			text := indepOrphanRequireHelpJSON(t, b, "remove", args...)
			indepOrphanAssertRemoveHelpText(t, text)
			if text != removeHuman {
				t.Fatalf("remove JSON help form %v differs from human remove help", args)
			}
		}
	})

	t.Run("dotted and group help forms", func(t *testing.T) {
		cacheDotted := indepOrphanRequireHelpHuman(t, b, "help", "cache.verify")
		cacheSpace := indepOrphanRequireHelpHuman(t, b, "help", "cache", "verify")
		cacheFlag := indepOrphanRequireHelpHuman(t, b, "cache", "verify", "--help")
		if cacheDotted != cacheSpace || cacheDotted != cacheFlag {
			t.Fatalf("cache verify help forms differ: dotted=%q space=%q flag=%q", cacheDotted, cacheSpace, cacheFlag)
		}
		if !strings.Contains(cacheDotted, "pscku cache verify - ") {
			t.Fatalf("cache verify help missing heading:\n%s", cacheDotted)
		}
		cacheJSON := indepOrphanRequireHelpJSON(t, b, "cache.verify", "--json", "help", "cache.verify")
		if cacheJSON != cacheDotted {
			t.Fatalf("cache verify JSON help differs from human help")
		}
		cacheJSONFlag := indepOrphanRequireHelpJSON(t, b, "cache.verify", "cache", "verify", "--help", "--json")
		if cacheJSONFlag != cacheDotted {
			t.Fatalf("cache verify flag JSON help differs from human help")
		}

		logsDotted := indepOrphanRequireHelpHuman(t, b, "help", "logs.show")
		logsFlag := indepOrphanRequireHelpHuman(t, b, "logs", "show", "--help")
		if logsDotted != logsFlag {
			t.Fatalf("logs show help forms differ:\n%s\n---\n%s", logsDotted, logsFlag)
		}
		if !strings.Contains(logsDotted, "pscku logs show - ") {
			t.Fatalf("logs show help missing heading:\n%s", logsDotted)
		}
		logsJSON := indepOrphanRequireHelpJSON(t, b, "logs.show", "logs", "show", "--help", "--json")
		if logsJSON != logsDotted {
			t.Fatalf("logs show JSON help differs from human help")
		}

		sourceDotted := indepOrphanRequireHelpHuman(t, b, "help", "source.add")
		sourceSpace := indepOrphanRequireHelpHuman(t, b, "help", "source", "add")
		if sourceDotted != sourceSpace || !strings.Contains(sourceDotted, "pscku source add - ") {
			t.Fatalf("source add help forms differ or missing heading")
		}

		for _, group := range []string{"source", "aur", "cache", "logs"} {
			viaHelp := indepOrphanRequireHelpHuman(t, b, "help", group)
			viaFlag := indepOrphanRequireHelpHuman(t, b, group, "--help")
			if viaHelp != viaFlag {
				t.Fatalf("%s group help forms differ", group)
			}
			indepOrphanAssertGroupHelpText(t, group, viaHelp)
			viaJSON := indepOrphanRequireHelpJSON(t, b, group, group, "--help", "--json")
			if viaJSON != viaHelp {
				t.Fatalf("%s group JSON help differs from human help", group)
			}
			indepOrphanAssertGroupHelpText(t, group, viaJSON)
		}
	})

	t.Run("version forms exact 0.5.0", func(t *testing.T) {
		for _, args := range [][]string{
			{"--version"},
			{"version"},
			{"--orphans", "--version"},
			{"version", "--orphans", "--include-foreign", "--include-optional", "--keep", "foo"},
			{"--orphans", "--include-foreign", "--include-optional", "--keep", "foo", "--version"},
			{"--config", b.missingConfig, "version"},
			{"--config", b.missingConfig, "--version"},
			{"--config", b.hostileConfig, "version"},
			{"--config", b.hostileConfig, "--version"},
		} {
			indepOrphanRequireVersionHuman(t, b, args...)
		}
		for _, args := range [][]string{
			{"--json", "version"},
			{"version", "--json"},
			{"--json", "--version"},
			{"--version", "--json"},
			{"--json", "--config", b.missingConfig, "version"},
			{"--config", b.missingConfig, "--version", "--json"},
			{"--json", "--config", b.hostileConfig, "--version"},
			{"--json", "--orphans", "--include-foreign", "--include-optional", "--keep", "foo", "--version"},
			{"version", "--orphans", "--include-foreign", "--include-optional", "--keep", "foo", "--json"},
		} {
			indepOrphanRequireVersionJSON(t, b, args...)
		}
	})
}

type indepOrphanErrorCase struct {
	name    string
	argv    []string
	exit    int
	code    string
	command any
	details map[string]any
}

func indepOrphanGrammarRefusalCases(b *indepOrphanEnv) []indepOrphanErrorCase {
	alt := b.altRoot

	opt := func(index int, option string) map[string]any {
		return indepOrphanDetailsIndex(index, map[string]any{"option": option})
	}
	cmdOpt := func(index int, command, option string) map[string]any {
		return indepOrphanDetailsIndex(index, map[string]any{"command": command, "option": option})
	}
	missingOrphans := func(index int, option string) map[string]any {
		return indepOrphanDetailsIndex(index, map[string]any{
			"command": "remove",
			"missing": "--orphans",
			"option":  option,
		})
	}
	rootUnsupported := func(index int) map[string]any {
		return indepOrphanDetailsIndex(index, map[string]any{
			"command": "remove",
			"option":  "--root",
		})
	}
	sourceDetails := func(source string) map[string]any {
		return map[string]any{"command": "remove", "option": "--source", "source": source}
	}
	kindDetails := map[string]any{"command": "remove", "kind": "pacman-repo", "option": "--kind"}
	offlineDetails := map[string]any{"offline": true, "option": "--offline"}
	unattendedDetails := map[string]any{"reason": "stdin is not a terminal; stderr is not a terminal"}
	unattendedNoInputDetails := map[string]any{"reason": "stdin is not a terminal; stderr is not a terminal; --no-input disables prompts"}

	return []indepOrphanErrorCase{
		// Unknown commands/flags and help/version syntax errors.
		{name: "unknown command", argv: []string{"bogus"}, exit: 2, code: "usage.unknown_command", command: nil,
			details: indepOrphanDetailsIndex(1, map[string]any{"command": "bogus"})},
		{name: "unknown root flag", argv: []string{"--definitely-unknown"}, exit: 2, code: "usage.unknown_flag", command: nil,
			details: opt(1, "--definitely-unknown")},
		{name: "unknown root flag value not echoed", argv: []string{"--definitely-unknown=" + rawSecretToken}, exit: 2, code: "usage.unknown_flag", command: nil,
			details: opt(1, "--definitely-unknown")},
		{name: "unknown flag before valid remove command", argv: []string{"--bogus", "remove", "--orphans"}, exit: 2, code: "usage.unknown_flag", command: "remove",
			details: opt(1, "--bogus")},
		{name: "command scoped unknown flag value not echoed", argv: []string{"remove", "--quest=" + rawSecretToken}, exit: 2, code: "usage.unknown_flag", command: "remove",
			details: opt(2, "--quest")},
		{name: "unknown command beats help flag", argv: []string{"bogus", "--help"}, exit: 2, code: "usage.unknown_command", command: nil,
			details: indepOrphanDetailsIndex(1, map[string]any{"command": "bogus"})},
		{name: "version command rejects unknown flag", argv: []string{"version", "--bogus"}, exit: 2, code: "usage.unknown_flag", command: "version",
			details: opt(2, "--bogus")},
		{name: "version flag rejects unknown flag", argv: []string{"--version", "--bogus"}, exit: 2, code: "usage.unknown_flag", command: nil,
			details: opt(2, "--bogus")},
		{name: "help command rejects unknown flag", argv: []string{"help", "cache.verify", "--bogus"}, exit: 2, code: "usage.unknown_flag", command: "help",
			details: opt(3, "--bogus")},
		{name: "help unknown topic", argv: []string{"help", "bogus"}, exit: 2, code: "usage.unknown_command", command: "help",
			details: indepOrphanDetailsIndex(1, map[string]any{"topic": "bogus"})},
		{name: "help unknown group topic", argv: []string{"help", "cache", "bogus"}, exit: 2, code: "usage.unknown_command", command: "help",
			details: indepOrphanDetailsIndex(2, map[string]any{"topic": "cache.bogus"})},
		{name: "help extra topic token", argv: []string{"help", "remove", "extra"}, exit: 2, code: "usage.invalid_argument", command: "help",
			details: indepOrphanDetailsIndex(2, nil)},
		{name: "dotted top level command unknown", argv: []string{"cache.status"}, exit: 2, code: "usage.unknown_command", command: nil,
			details: indepOrphanDetailsIndex(1, map[string]any{"command": "cache.status"})},

		// Recursive and no-save remain unknown everywhere.
		{name: "recursive ordinary remove", argv: []string{"remove", "--recursive"}, exit: 2, code: "usage.unknown_flag", command: "remove",
			details: opt(2, "--recursive")},
		{name: "recursive with orphans", argv: []string{"remove", "--orphans", "--recursive"}, exit: 2, code: "usage.unknown_flag", command: "remove",
			details: opt(3, "--recursive")},
		{name: "recursive with orphans value not echoed", argv: []string{"remove", "--orphans", "--recursive=" + rawSecretToken}, exit: 2, code: "usage.unknown_flag", command: "remove",
			details: opt(3, "--recursive")},
		{name: "recursive before command", argv: []string{"--recursive", "remove", "--orphans"}, exit: 2, code: "usage.unknown_flag", command: "remove",
			details: opt(1, "--recursive")},
		{name: "no-save ordinary remove", argv: []string{"remove", "--no-save"}, exit: 2, code: "usage.unknown_flag", command: "remove",
			details: opt(2, "--no-save")},
		{name: "no-save with orphans", argv: []string{"remove", "--orphans", "--no-save"}, exit: 2, code: "usage.unknown_flag", command: "remove",
			details: opt(3, "--no-save")},
		{name: "no-save with orphans value not echoed", argv: []string{"remove", "--orphans", "--no-save=" + rawSecretToken}, exit: 2, code: "usage.unknown_flag", command: "remove",
			details: opt(3, "--no-save")},

		// Boolean options reject =value at step 1.
		{name: "orphans boolean true rejected", argv: []string{"remove", "--orphans=true"}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(2, "--orphans")},
		{name: "orphans boolean false rejected", argv: []string{"remove", "--orphans=false"}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(2, "--orphans")},
		{name: "include-foreign boolean rejected", argv: []string{"remove", "--orphans", "--include-foreign=true"}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(3, "--include-foreign")},
		{name: "include-optional boolean rejected", argv: []string{"remove", "--orphans", "--include-optional=1"}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(3, "--include-optional")},
		{name: "orphans boolean at root rejected", argv: []string{"--orphans=true"}, exit: 2, code: "usage.invalid_argument", command: nil,
			details: opt(1, "--orphans")},
		{name: "dry-run boolean rejected before command", argv: []string{"--dry-run=true", "remove", "--orphans"}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(1, "--dry-run")},
		{name: "boolean syntax beats duplicate orphans", argv: []string{"remove", "--orphans=true", "--orphans"}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(2, "--orphans")},
		{name: "boolean syntax beats duplicate conflict", argv: []string{"remove", "--orphans", "--orphans", "--include-foreign=false"}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(4, "--include-foreign")},

		// Missing values and parser-owned keep value syntax.
		{name: "missing keep at end", argv: []string{"remove", "--orphans", "--keep"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: opt(3, "--keep")},
		{name: "missing keep before option", argv: []string{"remove", "--orphans", "--keep", "--dry-run"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: opt(3, "--keep")},
		{name: "separate keep leading dash", argv: []string{"remove", "--orphans", "--keep", "-x"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: opt(3, "--keep")},
		{name: "missing keep before command", argv: []string{"--keep", "--orphans", "remove"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: opt(1, "--keep")},
		{name: "missing keep without orphans syntax first", argv: []string{"remove", "--keep", "-x"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: opt(2, "--keep")},
		{name: "missing source value", argv: []string{"--source"}, exit: 2, code: "usage.missing_argument", command: nil,
			details: opt(1, "--source")},
		{name: "missing config value with orphans", argv: []string{"remove", "--orphans", "--config"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: opt(3, "--config")},
		{name: "missing root value with orphans", argv: []string{"remove", "--orphans", "--root"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: opt(3, "--root")},
		{name: "missing root value before option", argv: []string{"remove", "--orphans", "--root", "--dry-run"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: opt(3, "--root")},
		{name: "relative root value invalid", argv: []string{"remove", "--orphans", "--root", "relative"}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(3, "--root")},
		{name: "attached leading dash root invalid", argv: []string{"remove", "--orphans", "--root=-x"}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(3, "--root")},
		{name: "empty attached keep invalid", argv: []string{"remove", "--orphans", "--keep="}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(3, "--keep")},
		{name: "empty separate keep invalid", argv: []string{"remove", "--orphans", "--keep", ""}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(3, "--keep")},
		{name: "control tab keep invalid", argv: []string{"remove", "--orphans", "--keep", "foo\tbar"}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(3, "--keep")},
		{name: "control secret keep invalid and not echoed", argv: []string{"remove", "--orphans", "--keep", indepOrphanSecretCanary + "\n"}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(3, "--keep")},
		{name: "empty keep at root invalid", argv: []string{"--keep="}, exit: 2, code: "usage.invalid_argument", command: nil,
			details: opt(1, "--keep")},

		// Repeated single-occurrence flags conflict at step 2.
		{name: "repeated orphans", argv: []string{"remove", "--orphans", "--orphans"}, exit: 2, code: "usage.conflict", command: "remove",
			details: opt(3, "--orphans")},
		{name: "repeated orphans around command", argv: []string{"--orphans", "remove", "--orphans"}, exit: 2, code: "usage.conflict", command: "remove",
			details: opt(3, "--orphans")},
		{name: "repeated include-foreign", argv: []string{"remove", "--orphans", "--include-foreign", "--include-foreign"}, exit: 2, code: "usage.conflict", command: "remove",
			details: opt(4, "--include-foreign")},
		{name: "repeated include-optional", argv: []string{"remove", "--orphans", "--include-optional", "--include-optional"}, exit: 2, code: "usage.conflict", command: "remove",
			details: opt(4, "--include-optional")},
		{name: "repeated root before applicability", argv: []string{"remove", "--orphans", "--root", alt, "--root", alt}, exit: 2, code: "usage.conflict", command: "remove",
			details: opt(5, "--root")},
		{name: "repeated dry-run with orphans", argv: []string{"remove", "--orphans", "--dry-run", "--dry-run"}, exit: 2, code: "usage.conflict", command: "remove",
			details: opt(4, "--dry-run")},
		{name: "repeated include conflicts before dependency", argv: []string{"remove", "--include-foreign", "--include-foreign"}, exit: 2, code: "usage.conflict", command: "remove",
			details: opt(3, "--include-foreign")},
		{name: "conflict beats root applicability", argv: []string{"remove", "--orphans", "--root", alt, "--orphans"}, exit: 2, code: "usage.conflict", command: "remove",
			details: opt(5, "--orphans")},
		{name: "conflict beats source policy", argv: []string{"--source", "external", "remove", "--orphans", "--orphans"}, exit: 2, code: "usage.conflict", command: "remove",
			details: opt(5, "--orphans")},
		{name: "conflict beats offline gate", argv: []string{"--offline", "remove", "--orphans", "--orphans"}, exit: 2, code: "usage.conflict", command: "remove",
			details: opt(4, "--orphans")},

		// Pre-config source/kind policy (step 3) and syntax/applicability.
		{name: "source external policy with orphans", argv: []string{"--source", "external", "remove", "--orphans"}, exit: 5, code: "policy.source_unsupported", command: "remove",
			details: sourceDetails("external")},
		{name: "source aur policy with orphans", argv: []string{"--source", "aur", "remove", "--orphans"}, exit: 5, code: "policy.source_unsupported", command: "remove",
			details: sourceDetails("aur")},
		{name: "source external trailing policy", argv: []string{"remove", "--orphans", "--source", "external"}, exit: 5, code: "policy.source_unsupported", command: "remove",
			details: sourceDetails("external")},
		{name: "source external policy without orphans", argv: []string{"--source", "external", "remove"}, exit: 5, code: "policy.source_unsupported", command: "remove",
			details: sourceDetails("external")},
		{name: "source external dry-run policy", argv: []string{"--source", "external", "remove", "--orphans", "--dry-run"}, exit: 5, code: "policy.source_unsupported", command: "remove",
			details: sourceDetails("external")},
		{name: "kind pacman-repo policy with orphans", argv: []string{"--kind", "pacman-repo", "remove", "--orphans"}, exit: 5, code: "policy.source_unsupported", command: "remove",
			details: kindDetails},
		{name: "kind pacman-repo trailing policy", argv: []string{"remove", "--orphans", "--kind", "pacman-repo"}, exit: 5, code: "policy.source_unsupported", command: "remove",
			details: kindDetails},
		{name: "kind pacman-repo policy without orphans", argv: []string{"--kind", "pacman-repo", "remove"}, exit: 5, code: "policy.source_unsupported", command: "remove",
			details: kindDetails},
		{name: "kind pacman-repo dry-run policy", argv: []string{"--kind", "pacman-repo", "remove", "--orphans", "--dry-run"}, exit: 5, code: "policy.source_unsupported", command: "remove",
			details: kindDetails},
		{name: "source official unsupported on remove", argv: []string{"--source", "official", "remove", "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: indepOrphanCmdOptDetails(1, "remove", "--source")},
		{name: "source auto unsupported on remove", argv: []string{"--source", "auto", "remove", "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: indepOrphanCmdOptDetails(1, "remove", "--source")},
		{name: "kind manifest unsupported on remove", argv: []string{"--kind", "manifest", "remove", "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: indepOrphanCmdOptDetails(1, "remove", "--kind")},
		{name: "source unknown value invalid", argv: []string{"--source", "bogus", "remove", "--orphans"}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(1, "--source")},
		{name: "kind unknown value invalid", argv: []string{"--kind", "bogus", "remove", "--orphans"}, exit: 2, code: "usage.invalid_argument", command: "remove",
			details: opt(1, "--kind")},
		{name: "source policy beats root applicability", argv: []string{"--source", "external", "remove", "--orphans", "--root", alt}, exit: 5, code: "policy.source_unsupported", command: "remove",
			details: sourceDetails("external")},
		{name: "source policy beats dependency", argv: []string{"--source", "external", "remove", "--include-foreign"}, exit: 5, code: "policy.source_unsupported", command: "remove",
			details: sourceDetails("external")},
		{name: "kind policy beats root applicability", argv: []string{"--kind", "pacman-repo", "remove", "--orphans", "--root", alt}, exit: 5, code: "policy.source_unsupported", command: "remove",
			details: kindDetails},
		{name: "kind policy beats dependency", argv: []string{"--kind", "pacman-repo", "remove", "--include-foreign"}, exit: 5, code: "policy.source_unsupported", command: "remove",
			details: kindDetails},
		{name: "unknown flag beats source policy", argv: []string{"--source", "external", "remove", "--orphans", "--recursive"}, exit: 2, code: "usage.unknown_flag", command: "remove",
			details: opt(5, "--recursive")},

		// --root combined with --orphans is pure step-4 applicability failure.
		{name: "root with orphans real", argv: []string{"remove", "--orphans", "--root", alt}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: rootUnsupported(3)},
		{name: "root with orphans dry-run", argv: []string{"remove", "--orphans", "--root", alt, "--dry-run"}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: rootUnsupported(3)},
		{name: "dry-run before root with orphans", argv: []string{"--dry-run", "remove", "--orphans", "--root", alt}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: rootUnsupported(4)},
		{name: "root before command with orphans", argv: []string{"--root", alt, "remove", "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: rootUnsupported(1)},
		{name: "root before orphans after command", argv: []string{"--orphans", "remove", "--root", alt}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: rootUnsupported(3)},
		{name: "root after remove before orphans", argv: []string{"remove", "--root", alt, "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: rootUnsupported(2)},
		{name: "attached root with orphans", argv: []string{"remove", "--orphans", "--root=" + alt}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: rootUnsupported(3)},
		{name: "root with orphans after include flag", argv: []string{"remove", "--orphans", "--include-foreign", "--root", alt}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: rootUnsupported(4)},
		{name: "root with orphans before include flag", argv: []string{"remove", "--orphans", "--root", alt, "--include-foreign"}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: rootUnsupported(3)},
		{name: "root before orphans and include flag", argv: []string{"remove", "--root", alt, "--orphans", "--include-foreign"}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: rootUnsupported(2)},
		{name: "unknown flag beats root applicability", argv: []string{"remove", "--orphans", "--root", alt, "--bogus"}, exit: 2, code: "usage.unknown_flag", command: "remove",
			details: opt(5, "--bogus")},
		{name: "root applicability beats offline gate", argv: []string{"remove", "--orphans", "--root", alt, "--offline"}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: rootUnsupported(3)},
		{name: "root applicability beats offline before command", argv: []string{"--offline", "--root", alt, "remove", "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: rootUnsupported(2)},
		{name: "dry-run root before command with orphans", argv: []string{"--root", alt, "remove", "--orphans", "--dry-run"}, exit: 2, code: "usage.unsupported_flag", command: "remove",
			details: rootUnsupported(1)},

		// Orphan-only options require --orphans on remove at step 5.
		{name: "include-foreign without orphans", argv: []string{"remove", "--include-foreign"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(2, "--include-foreign")},
		{name: "include-optional without orphans", argv: []string{"remove", "--include-optional"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(2, "--include-optional")},
		{name: "keep without orphans", argv: []string{"remove", "--keep", "x"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(2, "--keep")},
		{name: "earliest include-foreign without orphans", argv: []string{"remove", "--include-foreign", "--include-optional", "--keep", "x"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(2, "--include-foreign")},
		{name: "earliest include-optional without orphans", argv: []string{"remove", "--include-optional", "--include-foreign"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(2, "--include-optional")},
		{name: "earliest keep without orphans", argv: []string{"remove", "--keep", "x", "--include-foreign"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(2, "--keep")},
		{name: "include-foreign before remove", argv: []string{"--include-foreign", "remove"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(1, "--include-foreign")},
		{name: "keep before remove", argv: []string{"--keep", "x", "remove"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(1, "--keep")},
		{name: "earliest include-optional before command", argv: []string{"--include-optional", "--keep", "x", "remove"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(1, "--include-optional")},
		{name: "earliest keep before command", argv: []string{"--keep", "x", "--include-optional", "remove"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(1, "--keep")},
		{name: "include-foreign with operand still dependency", argv: []string{"remove", "foo", "--include-foreign"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(3, "--include-foreign")},
		{name: "duplicate keep without orphans not conflict", argv: []string{"remove", "--keep", "x", "--keep", "x"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(2, "--keep")},
		{name: "include-foreign dry-run still dependency", argv: []string{"remove", "--include-foreign", "--dry-run"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(2, "--include-foreign")},
		{name: "dependency beats offline gate", argv: []string{"--offline", "remove", "--include-foreign"}, exit: 2, code: "usage.missing_argument", command: "remove",
			details: missingOrphans(3, "--include-foreign")},

		// Orphan-only options are recognized but inapplicable on non-remove commands.
		{name: "orphans unsupported on search", argv: []string{"search", "foo", "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "search",
			details: cmdOpt(3, "search", "--orphans")},
		{name: "include-foreign unsupported on info", argv: []string{"info", "foo", "--include-foreign"}, exit: 2, code: "usage.unsupported_flag", command: "info",
			details: cmdOpt(3, "info", "--include-foreign")},
		{name: "include-optional unsupported on install", argv: []string{"install", "foo", "--include-optional"}, exit: 2, code: "usage.unsupported_flag", command: "install",
			details: cmdOpt(3, "install", "--include-optional")},
		{name: "keep unsupported on install", argv: []string{"install", "foo", "--keep", "x"}, exit: 2, code: "usage.unsupported_flag", command: "install",
			details: cmdOpt(3, "install", "--keep")},
		{name: "keep unsupported on upgrade", argv: []string{"upgrade", "--keep", "x"}, exit: 2, code: "usage.unsupported_flag", command: "upgrade",
			details: cmdOpt(2, "upgrade", "--keep")},
		{name: "orphans unsupported on upgrade", argv: []string{"upgrade", "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "upgrade",
			details: cmdOpt(2, "upgrade", "--orphans")},
		{name: "orphans unsupported on upgradeable", argv: []string{"upgradeable", "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "upgradeable",
			details: cmdOpt(2, "upgradeable", "--orphans")},
		{name: "include-foreign unsupported on list", argv: []string{"list", "--include-foreign"}, exit: 2, code: "usage.unsupported_flag", command: "list",
			details: cmdOpt(2, "list", "--include-foreign")},
		{name: "orphans unsupported on source remove", argv: []string{"source", "remove", "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "source.remove",
			details: cmdOpt(3, "source.remove", "--orphans")},
		{name: "keep unsupported on source list", argv: []string{"source", "list", "--keep", "x"}, exit: 2, code: "usage.unsupported_flag", command: "source.list",
			details: cmdOpt(3, "source.list", "--keep")},
		{name: "include-foreign unsupported on aur search", argv: []string{"aur", "search", "term", "--include-foreign"}, exit: 2, code: "usage.unsupported_flag", command: "aur.search",
			details: cmdOpt(4, "aur.search", "--include-foreign")},
		{name: "orphans unsupported on aur install", argv: []string{"aur", "install", "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "aur.install",
			details: cmdOpt(3, "aur.install", "--orphans")},
		{name: "include-foreign unsupported on cache status", argv: []string{"cache", "status", "--include-foreign"}, exit: 2, code: "usage.unsupported_flag", command: "cache.status",
			details: cmdOpt(3, "cache.status", "--include-foreign")},
		{name: "orphans unsupported on cache prune", argv: []string{"cache", "prune", "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "cache.prune",
			details: cmdOpt(3, "cache.prune", "--orphans")},
		{name: "include-optional unsupported on logs status", argv: []string{"logs", "status", "--include-optional"}, exit: 2, code: "usage.unsupported_flag", command: "logs.status",
			details: cmdOpt(3, "logs.status", "--include-optional")},
		{name: "keep unsupported on logs purge", argv: []string{"logs", "purge", "--keep", "x"}, exit: 2, code: "usage.unsupported_flag", command: "logs.purge",
			details: cmdOpt(3, "logs.purge", "--keep")},
		{name: "orphans unsupported on repair", argv: []string{"repair", "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "repair",
			details: cmdOpt(2, "repair", "--orphans")},
		{name: "orphans unsupported on doctor", argv: []string{"doctor", "--orphans"}, exit: 2, code: "usage.unsupported_flag", command: "doctor",
			details: cmdOpt(2, "doctor", "--orphans")},
		{name: "keep unsupported on search", argv: []string{"search", "--keep", "foo"}, exit: 2, code: "usage.unsupported_flag", command: "search",
			details: cmdOpt(2, "search", "--keep")},
		{name: "orphans before search command", argv: []string{"--orphans", "search", "foo"}, exit: 2, code: "usage.unsupported_flag", command: "search",
			details: cmdOpt(1, "search", "--orphans")},
		{name: "include-foreign before cache status", argv: []string{"--include-foreign", "cache", "status"}, exit: 2, code: "usage.unsupported_flag", command: "cache.status",
			details: cmdOpt(1, "cache.status", "--include-foreign")},

		// Real pre-config gates: CLI offline before unattended, then unattended.
		{name: "real offline with orphans", argv: []string{"--offline", "remove", "--orphans"}, exit: 3, code: "offline.refused", command: "remove",
			details: offlineDetails},
		{name: "real trailing offline with orphans", argv: []string{"remove", "--orphans", "--offline"}, exit: 3, code: "offline.refused", command: "remove",
			details: offlineDetails},
		{name: "real offline yes with orphans", argv: []string{"--offline", "--yes", "remove", "--orphans"}, exit: 3, code: "offline.refused", command: "remove",
			details: offlineDetails},
		{name: "real offline no-input with orphans", argv: []string{"--offline", "--no-input", "remove", "--orphans"}, exit: 3, code: "offline.refused", command: "remove",
			details: offlineDetails},
		{name: "real offline beats unattended ordering", argv: []string{"--no-input", "--offline", "remove", "--orphans"}, exit: 3, code: "offline.refused", command: "remove",
			details: offlineDetails},
		{name: "real offline before orphan operand validation", argv: []string{"--offline", "remove", "--orphans", "extra"}, exit: 3, code: "offline.refused", command: "remove",
			details: offlineDetails},
		{name: "real offline before keep validation", argv: []string{"--offline", "remove", "--orphans", "--keep=-x"}, exit: 3, code: "offline.refused", command: "remove",
			details: offlineDetails},
		{name: "real offline before config load", argv: []string{"--offline", "--config", b.missingConfig, "remove", "--orphans"}, exit: 3, code: "offline.refused", command: "remove",
			details: offlineDetails},
		{name: "real trailing offline before config load", argv: []string{"remove", "--orphans", "--offline", "--yes", "--no-input"}, exit: 3, code: "offline.refused", command: "remove",
			details: offlineDetails},
		{name: "real non-TTY with orphans", argv: []string{"remove", "--orphans"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedDetails},
		{name: "real non-TTY yes before command", argv: []string{"--yes", "remove", "--orphans"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedDetails},
		{name: "real non-TTY trailing yes", argv: []string{"remove", "--orphans", "--yes"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedDetails},
		{name: "real non-TTY before config load", argv: []string{"remove", "--orphans", "--yes", "--config", b.missingConfig}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedDetails},
		{name: "real non-TTY before orphan operand validation", argv: []string{"remove", "--orphans", "extra"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedDetails},
		{name: "real non-TTY yes before orphan operand validation", argv: []string{"--yes", "remove", "--orphans", "extra"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedDetails},
		{name: "real non-TTY before keep validation", argv: []string{"remove", "--orphans", "--keep=-x"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedDetails},
		{name: "duplicate keep allowed reaches unattended gate", argv: []string{"remove", "--orphans", "--keep", "x", "--keep", "x"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedDetails},
		{name: "valid orphan options reach unattended gate", argv: []string{"remove", "--orphans", "--include-foreign", "--include-optional", "--keep", "foo"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedDetails},
		{name: "real non-TTY before explicit missing config", argv: []string{"--config", b.missingConfig, "remove", "--orphans"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedDetails},
		{name: "real no-input with orphans", argv: []string{"--no-input", "remove", "--orphans"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedNoInputDetails},
		{name: "real yes no-input with orphans", argv: []string{"--yes", "--no-input", "remove", "--orphans"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedNoInputDetails},
		{name: "real trailing no-input with orphans", argv: []string{"remove", "--orphans", "--no-input"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedNoInputDetails},
		{name: "real trailing yes no-input with orphans", argv: []string{"remove", "--orphans", "--yes", "--no-input"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedNoInputDetails},
		{name: "real no-input before orphan operand validation", argv: []string{"remove", "--orphans", "--no-input", "extra"}, exit: 5, code: "policy.unattended_unsupported", command: "remove",
			details: unattendedNoInputDetails},
	}
}

func indepOrphanCmdOptDetails(index int, command, option string) map[string]any {
	return indepOrphanDetailsIndex(index, map[string]any{"command": command, "option": option})
}

func indepOrphanRunGrammarRefusalJourneys(t *testing.T, b *indepOrphanEnv) {
	t.Helper()
	cases := indepOrphanGrammarRefusalCases(b)
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name+"/json", func(t *testing.T) {
			// Append --json so argument_index values equal the human argv
			// positions; the parser's pre-scan still recognizes it before --.
			args := append(append([]string{}, tc.argv...), "--json")
			res := b.run(t, args...)
			indepOrphanRequireErrorJSON(t, res, tc.exit, tc.code, tc.command, tc.details)
		})
		t.Run(tc.name+"/human", func(t *testing.T) {
			res := b.run(t, tc.argv...)
			indepOrphanRequireHumanError(t, res, tc.exit, tc.code)
		})
	}
}

func indepOrphanRunSpecialSyntaxJourneys(t *testing.T, b *indepOrphanEnv) {
	t.Helper()

	t.Run("bare non-TTY invocation has no command", func(t *testing.T) {
		res := b.run(t)
		indepOrphanRequireHumanError(t, res, 2, "usage.no_command")
	})

	t.Run("json flag value is not JSON mode", func(t *testing.T) {
		res := b.run(t, "--json=true")
		indepOrphanRequireHumanError(t, res, 2, "usage.invalid_argument")
	})
	t.Run("json flag value with explicit JSON mode", func(t *testing.T) {
		res := b.run(t, "--json", "--json=true")
		indepOrphanRequireErrorJSON(t, res, 2, "usage.invalid_argument", nil,
			indepOrphanDetailsIndex(2, map[string]any{"option": "--json"}))
	})

	t.Run("explicit JSON placement before command", func(t *testing.T) {
		res := b.run(t, "--json", "remove", "--orphans=true")
		indepOrphanRequireErrorJSON(t, res, 2, "usage.invalid_argument", "remove",
			indepOrphanDetailsIndex(3, map[string]any{"option": "--orphans"}))
	})

	t.Run("json after terminator is an operand not JSON mode", func(t *testing.T) {
		res := b.run(t, "remove", "--orphans", "--", "--json")
		indepOrphanRequireHumanError(t, res, 5, "policy.unattended_unsupported")
	})
	t.Run("help after terminator is an operand not help", func(t *testing.T) {
		res := b.run(t, "remove", "--orphans", "--", "--help")
		indepOrphanRequireHumanError(t, res, 5, "policy.unattended_unsupported")
	})
	t.Run("help topic after terminator is an extra token", func(t *testing.T) {
		res := b.run(t, "help", "remove", "--", "--json")
		indepOrphanRequireHumanError(t, res, 2, "usage.invalid_argument")
	})
}

func indepOrphanRunBareJourneySubset(t *testing.T, b *indepOrphanEnv) {
	t.Helper()
	indepOrphanRunHelpVersionJourneys(t, b)
	indepOrphanRunGrammarRefusalJourneys(t, b)
	indepOrphanRunSpecialSyntaxJourneys(t, b)
}

func TestIndependentOrphansBinaryHelpVersionGrammar(t *testing.T) {
	b := newIndepOrphanEnv(t)
	indepOrphanRunBareJourneySubset(t, b)
	indepOrphanRequireMissingConfigAbsent(t, b)
}

func TestIndependentOrphansBinaryHygieneAndNoHostConfig(t *testing.T) {
	b := newIndepOrphanEnv(t)
	baseline := snapshotTree(t, b.root)

	// All journeys run under the same hostile cwd/TMPDIR/HOME, loopback
	// sentinel, secret canaries, and forbidden tool shims. Every invocation
	// also asserts no tool calls, no network attempts, no tree writes, and no
	// secret/path leaks.
	indepOrphanRunBareJourneySubset(t, b)

	after := snapshotTree(t, b.root)
	if !equalStrings(baseline, after) {
		t.Fatalf("isolated temp root changed after limited journeys\nbefore=%v\nafter=%v", baseline, after)
	}
	b.assertNoShimCalls(t)
	b.assertNoNetworkAttempts(t)
	indepOrphanRequireMissingConfigAbsent(t, b)
	if _, err := os.Lstat(b.logPath); !os.IsNotExist(err) {
		t.Fatalf("shim invocation log exists after zero-call assertion: err=%v", err)
	}
	if err := filepath.Walk(b.root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Name() == "db.lck" {
			t.Fatalf("unexpected pacman db.lck created at %s", path)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk isolated temp root: %v", err)
	}
}
