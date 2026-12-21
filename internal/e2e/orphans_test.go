package e2e

// Limited built-binary E2E tests for the v0.5 remove --orphans CLI surface.
//
// Scope is intentionally restricted to help/version, pure grammar/policy
// errors, and pre-config refusals that require no host configuration, pacman
// database, helper, elevation, logger, or network access. Orphan success,
// dry-run success, no-op, strict-config, acquisition, output, and logging
// journeys are covered in-process by internal/app tests. No test here attempts
// euid-0 refusal (host root is forbidden) or any config-dependent path.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func orphanAssertRootHelpText(t *testing.T, text string) {
	t.Helper()
	wantUsage := "Usage:\n  pscku [options] <command> [command-arguments and options] [--] [operands...]\n  pscku help [command...]\n"
	if !strings.Contains(text, wantUsage) {
		t.Fatalf("root help missing root usage lines:\n%s", text)
	}
	for _, want := range []string{
		"Commands and groups:",
		"  remove         Plan or remove exact installed package names\n",
		"Help and version responses never load configuration.",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("root help missing %q:\n%s", want, text)
		}
	}
	removeLines := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "  remove ") {
			removeLines++
		}
	}
	if removeLines != 1 {
		t.Fatalf("root help has %d remove command lines, want 1:\n%s", removeLines, text)
	}
	for _, forbidden := range []string{
		"--orphans", "--include-foreign", "--include-optional", "--keep",
		"--recursive", "--no-save", "--noconfirm", "--nosave", "--nodeps", "-Rns",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("root help unexpectedly advertises %q:\n%s", forbidden, text)
		}
	}
}

func orphanAssertRemoveHelpText(t *testing.T, text string) {
	t.Helper()
	wantUsage := "Usage:\n" +
		"  pscku remove <pkg>... [options]\n" +
		"  pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options]\n"
	if !strings.Contains(text, wantUsage) {
		t.Fatalf("remove help missing both usage lines:\n%s", text)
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
	for _, denied := range []string{
		"--recursive", "--no-save", "--noconfirm", "--nosave", "--nodeps",
		"--dbonly", "--noscriptlet", "-Rns", "-Rss", "-Rc", "-Rdd",
	} {
		if strings.Contains(text, denied) {
			t.Fatalf("remove help advertises forbidden option %q:\n%s", denied, text)
		}
	}
}

func orphanAssertMissingConfigAbsent(t *testing.T, b *orphanBinaryEnv) {
	t.Helper()
	if _, err := os.Stat(b.missingConfig); err == nil || !os.IsNotExist(err) {
		t.Fatalf("missing config path was created or inaccessible: %v", err)
	}
}

func orphanRunHelpVersionSuccessJourneys(t *testing.T, b *orphanBinaryEnv) {
	t.Helper()

	rootHuman := orphanRequireHelpHuman(t, b, "help")
	orphanAssertRootHelpText(t, rootHuman)
	rootFlag := orphanRequireHelpHuman(t, b, "--help")
	if rootFlag != rootHuman {
		t.Fatalf("root --help differs from root help")
	}
	rootJSON := orphanRequireHelpJSON(t, b, "pscku", "--json", "help")
	orphanAssertRootHelpText(t, rootJSON)
	if rootJSON != rootHuman {
		t.Fatalf("root JSON help text differs from human root help")
	}

	var removeHuman string
	for _, args := range [][]string{
		{"help", "remove"},
		{"remove", "--help"},
		{"remove", "-h"},
		{"remove", "--orphans", "--help"},
		{"--help", "remove"},
	} {
		text := orphanRequireHelpHuman(t, b, args...)
		orphanAssertRemoveHelpText(t, text)
		if removeHuman == "" {
			removeHuman = text
		} else if text != removeHuman {
			t.Fatalf("remove help for %v differs from canonical remove help", args)
		}
	}
	for _, args := range [][]string{
		{"--json", "help", "remove"},
		{"--json", "remove", "--help"},
		{"--json", "remove", "--orphans", "--help"},
	} {
		text := orphanRequireHelpJSON(t, b, "remove", args...)
		orphanAssertRemoveHelpText(t, text)
		if text != removeHuman {
			t.Fatalf("JSON remove help for %v differs from human remove help", args)
		}
	}

	orphanRequireVersionHuman(t, b, "--version")
	orphanRequireVersionHuman(t, b, "version")
	orphanRequireVersionJSON(t, b, "--json", "version")
	orphanRequireVersionJSON(t, b, "--json", "--version")
	// New orphan options are ignored on version/help.
	orphanRequireVersionJSON(t, b, "--json", "--orphans", "--include-foreign", "--include-optional", "--keep", "foo", "--version")
}

func orphanRunMissingConfigHelpVersionJourneys(t *testing.T, b *orphanBinaryEnv) {
	t.Helper()

	orphanRequireVersionHuman(t, b, "--config", b.missingConfig, "version")
	orphanRequireVersionHuman(t, b, "--config", b.missingConfig, "--version")
	orphanRequireVersionJSON(t, b, "--json", "--config", b.missingConfig, "version")
	orphanRequireVersionJSON(t, b, "--json", "--config", b.missingConfig, "--version")

	rootText := orphanRequireHelpHuman(t, b, "--config", b.missingConfig, "help")
	orphanAssertRootHelpText(t, rootText)
	rootJSON := orphanRequireHelpJSON(t, b, "pscku", "--json", "--config", b.missingConfig, "help")
	orphanAssertRootHelpText(t, rootJSON)
	if rootJSON != rootText {
		t.Fatalf("JSON root help with missing config differs from human root help")
	}

	removeText := orphanRequireHelpHuman(t, b, "--config", b.missingConfig, "help", "remove")
	orphanAssertRemoveHelpText(t, removeText)
	removeAlt := orphanRequireHelpHuman(t, b, "--config", b.missingConfig, "remove", "--orphans", "--help")
	if removeAlt != removeText {
		t.Fatalf("remove --orphans --help with missing config differs from help remove")
	}
	removeJSON := orphanRequireHelpJSON(t, b, "remove", "--json", "--config", b.missingConfig, "help", "remove")
	orphanAssertRemoveHelpText(t, removeJSON)
	if removeJSON != removeText {
		t.Fatalf("JSON remove help with missing config differs from human remove help")
	}
	removeJSONAlt := orphanRequireHelpJSON(t, b, "remove", "--json", "--config", b.missingConfig, "remove", "--orphans", "--help")
	if removeJSONAlt != removeText {
		t.Fatalf("JSON remove --orphans --help with missing config differs from human help remove")
	}
	orphanAssertMissingConfigAbsent(t, b)
}

func orphanRunGrammarErrorJourneys(t *testing.T, b *orphanBinaryEnv) {
	t.Helper()
	cases := orphanGrammarErrorCases(b)
	for _, tc := range cases {
		t.Run(tc.name+"/json", func(t *testing.T) {
			args := append([]string{"--json"}, tc.argv...)
			res := b.run(t, args...)
			orphanRequireErrorEnvelope(t, res, tc.exit, tc.code, tc.command, tc.details)
		})
		t.Run(tc.name+"/human", func(t *testing.T) {
			res := b.run(t, tc.argv...)
			orphanRequireHumanError(t, res, tc.exit, tc.code)
		})
	}
}

func TestV05OrphansBinaryHelpVersionGrammar(t *testing.T) {
	b := newOrphanBinaryEnv(t)

	t.Run("help and version", func(t *testing.T) {
		orphanRunHelpVersionSuccessJourneys(t, b)
	})
	t.Run("help and version ignore missing config", func(t *testing.T) {
		orphanRunMissingConfigHelpVersionJourneys(t, b)
	})
	t.Run("pure grammar policy and pre-config refusals", func(t *testing.T) {
		orphanRunGrammarErrorJourneys(t, b)
	})
	orphanAssertMissingConfigAbsent(t, b)
}

func TestV05OrphansBinaryHygieneAndNoHostConfig(t *testing.T) {
	b := newOrphanBinaryEnv(t)
	baseline := snapshotTree(t, b.root)

	t.Run("success journeys in hostile environment", func(t *testing.T) {
		orphanRunHelpVersionSuccessJourneys(t, b)
		orphanRunMissingConfigHelpVersionJourneys(t, b)
	})
	t.Run("refusal journeys in hostile environment", func(t *testing.T) {
		orphanRunGrammarErrorJourneys(t, b)
	})

	after := snapshotTree(t, b.root)
	if !equalStrings(baseline, after) {
		t.Fatalf("hostile temp root changed\nbefore=%v\nafter=%v", baseline, after)
	}
	b.assertNoToolCalls(t)
	b.assertNoNetworkAttempts(t)
	orphanAssertMissingConfigAbsent(t, b)
	if _, err := os.Lstat(b.logPath); !os.IsNotExist(err) {
		t.Fatalf("shim log exists after zero-call assertions: err=%v", err)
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
		t.Fatalf("walk hostile temp root: %v", err)
	}
}
