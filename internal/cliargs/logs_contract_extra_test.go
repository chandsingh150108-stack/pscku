package cliargs

import (
	"os"
	"strings"
	"testing"
)

var extraLogsSubcommands = []string{"status", "show", "purge"}

func extraLogsCommonOptionNames() []string {
	return []string{
		"--help", "--version", "--json", "--color", "--no-color",
		"--quiet", "--verbose", "--no-input",
	}
}

func extraLogsAllowedOptionNames(sub string) []string {
	names := extraLogsCommonOptionNames()
	if sub == "purge" {
		names = append(names, "--dry-run")
	}
	return names
}

func extraLogsOptionNames(specs []OptionSpec) []string {
	names := make([]string, 0, len(specs))
	for _, spec := range specs {
		names = append(names, spec.Name)
	}
	return names
}

func extraLogsJoin(parts ...[]string) []string {
	var out []string
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

func extraLogsOptionTokens(t *testing.T, spec OptionSpec) []string {
	t.Helper()
	if spec.Arity == OptionFlag {
		return []string{spec.Name}
	}
	switch spec.Name {
	case "--color":
		return []string{"--color", "always"}
	case "--config":
		return []string{"--config", "/tmp/pscku-config.json"}
	case "--profile":
		return []string{"--profile", "work"}
	case "--root":
		return []string{"--root", "/mnt/pscku-root"}
	case "--plan-digest":
		return []string{"--plan-digest", planDigest}
	case "--source":
		// Valid value that would be a policy error on install/remove/upgrade;
		// on logs it must instead be rejected by applicability.
		return []string{"--source", "aur"}
	case "--kind":
		// Valid value that is recognized but unsupported in v1; logs parity
		// with cache requires usage.unsupported_flag, not a policy error.
		return []string{"--kind", "pacman-repo"}
	case "--fingerprint":
		return []string{"--fingerprint", fp40}
	case "--allowed-origin":
		return []string{"--allowed-origin", "https://example.invalid"}
	case "--key-file":
		return []string{"--key-file", "/tmp/key.asc"}
	case "--commit":
		return []string{"--commit", sha40}
	case "--acknowledge-operation":
		return []string{"--acknowledge-operation", "op-1"}
	case "--resolution":
		return []string{"--resolution", "no-change-verified"}
	case "--keep":
		return []string{"--keep", "foo"}
	}
	t.Fatalf("logs contract tests missing valid value token for option %q", spec.Name)
	return nil
}

func extraLogsRequireIntDetail(t *testing.T, err *Error, key string, want int) {
	t.Helper()
	got, ok := err.Details[key].(int)
	if !ok || got != want {
		t.Fatalf("details[%q] = %#v, want int %d (details=%#v)", key, err.Details[key], want, err.Details)
	}
}

func extraLogsFindLineWithFirstField(text, first string) (string, int, bool) {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == first {
			return line, i, true
		}
	}
	return "", -1, false
}

func extraLogsOptionLabel(spec OptionSpec) string {
	label := spec.Name
	if spec.Arity == OptionValue {
		label += " " + spec.ValueName
	}
	if spec.Short != "" {
		label = spec.Short + ", " + label
	}
	return label
}

func TestLogsExtraMetadataOrderAndRootHelp(t *testing.T) {
	t.Run("command metadata exact", func(t *testing.T) {
		want := []struct {
			dotted   string
			path     []string
			summary  string
			usage    string
			mutating bool
		}{
			{
				"logs.status", []string{"logs", "status"},
				"Show log layout, entry counts, and sizes read-only",
				"pscku logs status [options]", false,
			},
			{
				"logs.show", []string{"logs", "show"},
				"Validate and display bounded log records read-only",
				"pscku logs show [options]", false,
			},
			{
				"logs.purge", []string{"logs", "purge"},
				"Preview or confirm removal of canonical pscku log files",
				"pscku logs purge [--dry-run] [options]", true,
			},
		}
		for _, tc := range want {
			spec, ok := LookupCommandDotted(tc.dotted)
			if !ok {
				t.Fatalf("LookupCommandDotted(%q) not found", tc.dotted)
			}
			if spec.Dotted != tc.dotted || spec.Name != tc.path[len(tc.path)-1] ||
				spec.Group != "logs" || !equalStrings(spec.Path, tc.path) {
				t.Fatalf("command %q identity metadata = %+v", tc.dotted, spec)
			}
			if spec.Summary != tc.summary || spec.Usage != tc.usage {
				t.Fatalf("command %q summary/usage = %+v, want summary=%q usage=%q", tc.dotted, spec, tc.summary, tc.usage)
			}
			if spec.Mutating != tc.mutating {
				t.Fatalf("command %q Mutating = %v, want %v", tc.dotted, spec.Mutating, tc.mutating)
			}
			if spec.Operands != "" {
				t.Fatalf("command %q Operands = %q, want empty", tc.dotted, spec.Operands)
			}
			space, ok := LookupCommand(tc.path)
			if !ok || space.Dotted != tc.dotted {
				t.Fatalf("LookupCommand(%q) = %+v ok=%v", tc.path, space, ok)
			}
		}
	})

	t.Run("group metadata and contiguous command order", func(t *testing.T) {
		group, ok := LookupGroup("logs")
		if !ok {
			t.Fatal("LookupGroup(logs) not found")
		}
		if group.Name != "logs" ||
			group.Summary != "Inspect or purge pscku user logs (status, show, purge)" ||
			!equalStrings(group.Subcommands, []string{"logs.status", "logs.show", "logs.purge"}) {
			t.Fatalf("logs group metadata = %+v", group)
		}

		groups := AllGroups()
		if len(groups) != 4 {
			t.Fatalf("AllGroups() = %+v, want 4 groups", groups)
		}
		wantGroups := []string{"source", "aur", "cache", "logs"}
		for i, name := range wantGroups {
			if groups[i].Name != name {
				t.Fatalf("groups[%d].Name = %q, want %q (%+v)", i, groups[i].Name, name, groups)
			}
		}

		commands := AllCommands()
		dotted := make([]string, len(commands))
		index := make(map[string]int, len(commands))
		for i, cmd := range commands {
			dotted[i] = cmd.Dotted
			index[cmd.Dotted] = i
		}
		cacheIdx, ok := index["cache.prune"]
		if !ok {
			t.Fatal("cache.prune missing from AllCommands()")
		}
		logsIdx, ok := index["logs.status"]
		if !ok {
			t.Fatal("logs.status missing from AllCommands()")
		}
		repairIdx, ok := index["repair"]
		if !ok {
			t.Fatal("repair missing from AllCommands()")
		}
		if cacheIdx+1 != logsIdx {
			t.Fatalf("logs.status placement = %d, cache.prune = %d (%v)", logsIdx, cacheIdx, dotted)
		}
		if logsIdx+3 != repairIdx {
			t.Fatalf("repair placement = %d, logs.status = %d (%v)", repairIdx, logsIdx, dotted)
		}
		if dotted[logsIdx] != "logs.status" || dotted[logsIdx+1] != "logs.show" || dotted[logsIdx+2] != "logs.purge" {
			t.Fatalf("logs command order = %v", dotted[logsIdx:logsIdx+3])
		}
	})

	t.Run("root help order and logs advertisement", func(t *testing.T) {
		res := parseMustOK(t, []string{"--help"})
		if res.Outcome != OutcomeHelp || res.Help == nil || res.Help.Kind != HelpRoot || res.Help.Topic != "pscku" {
			t.Fatalf("root help result = %+v help=%+v", res, res.Help)
		}
		text := res.Help.Text
		for _, header := range []string{
			"pscku - Arch Linux package workflow CLI\n\n",
			"pscku [options] <command> [command-arguments and options] [--] [operands...]\n",
			"pscku help [command...]\n",
			"Help and version responses never load configuration.\n",
		} {
			if !strings.Contains(text, header) {
				t.Fatalf("root help missing exact text %q:\n%s", header, text)
			}
		}

		order := map[string]int{}
		for i, line := range strings.Split(text, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			switch fields[0] {
			case "source", "aur", "cache", "logs", "repair", "doctor", "version", "help":
				if _, ok := order[fields[0]]; !ok {
					order[fields[0]] = i
				}
			}
		}
		rootOrder := []string{"source", "aur", "cache", "logs", "repair", "doctor", "version", "help"}
		for i := 0; i+1 < len(rootOrder); i++ {
			prev, prevOK := order[rootOrder[i]]
			next, nextOK := order[rootOrder[i+1]]
			if !prevOK || !nextOK {
				t.Fatalf("root help missing entry %q or %q: %v\n%s", rootOrder[i], rootOrder[i+1], order, text)
			}
			if prev >= next {
				t.Fatalf("root help order wrong for %s before %s: %v\n%s", rootOrder[i], rootOrder[i+1], order, text)
			}
		}
		logsLine, _, ok := extraLogsFindLineWithFirstField(text, "logs")
		if !ok {
			t.Fatalf("root help missing logs group line:\n%s", text)
		}
		wantSummary := "Inspect or purge pscku user logs (status, show, purge)"
		if !strings.Contains(logsLine, wantSummary) {
			t.Fatalf("root help logs line = %q, want summary %q", logsLine, wantSummary)
		}
		for _, token := range []string{"status", "show", "purge"} {
			if !strings.Contains(logsLine, token) {
				t.Fatalf("root help logs line %q missing %q", logsLine, token)
			}
		}

		rootCommon := extraLogsOptionNames(rootCommonOptions())
		wantRootCommon := []string{
			"--help", "--version", "--json", "--color", "--no-color",
			"--quiet", "--verbose", "--no-input", "--config", "--no-config",
			"--profile", "--offline", "--root",
		}
		if !equalStrings(rootCommon, wantRootCommon) {
			t.Fatalf("root common options = %v, want %v", rootCommon, wantRootCommon)
		}
		for _, spec := range rootCommonOptions() {
			label := extraLogsOptionLabel(spec)
			if !strings.Contains(text, "  "+label+" ") {
				t.Fatalf("root help missing common option line for %q:\n%s", label, text)
			}
		}
		for _, denied := range []string{
			"--dry-run", "--yes", "--plan-digest", "--source", "--kind",
			"--fingerprint", "--allowed-origin", "--key-file", "--commit",
			"--allow-network", "--checkpoint", "--quarantine", "--release-pins",
			"--cache-maintenance", "--acknowledge-operation", "--resolution",
		} {
			if strings.Contains(text, denied) {
				t.Fatalf("root help should not advertise %q:\n%s", denied, text)
			}
		}
	})
}

func TestLogsExtraHelpFormsAndExactRequirements(t *testing.T) {
	t.Run("group help exact text and forms", func(t *testing.T) {
		forms := [][]string{
			{"logs", "--help"},
			{"logs", "-h"},
			{"help", "logs"},
			{"--help", "logs"},
		}
		var first string
		for _, argv := range forms {
			res := parseMustOK(t, argv)
			if res.Outcome != OutcomeHelp || res.Help == nil {
				t.Fatalf("Parse(%q) = %+v help=%+v", argv, res, res.Help)
			}
			if res.Help.Topic != "logs" || res.Help.Kind != HelpGroup || !equalStrings(res.Help.Path, []string{"logs"}) {
				t.Fatalf("Parse(%q) help topic = %+v", argv, res.Help)
			}
			text := res.Help.Text
			if first == "" {
				first = text
			} else if text != first {
				t.Fatalf("logs group help differs for form %q", argv)
			}

			exact := []string{
				"pscku logs - Inspect or purge pscku user logs (status, show, purge)\n\n",
				"Usage:\n  pscku logs <status|show|purge> [options] [--] [operands...]\n\n",
			}
			for _, want := range exact {
				if !strings.Contains(text, want) {
					t.Fatalf("group help missing exact text %q:\n%s", want, text)
				}
			}

			wantSummaries := map[string]string{
				"status": "Show log layout, entry counts, and sizes read-only",
				"show":   "Validate and display bounded log records read-only",
				"purge":  "Preview or confirm removal of canonical pscku log files",
			}
			positions := map[string]int{}
			for _, sub := range extraLogsSubcommands {
				line, pos, ok := extraLogsFindLineWithFirstField(text, sub)
				if !ok {
					t.Fatalf("group help missing %q subcommand line:\n%s", sub, text)
				}
				if !strings.Contains(line, wantSummaries[sub]) {
					t.Fatalf("group help %q line = %q, want summary %q", sub, line, wantSummaries[sub])
				}
				positions[sub] = pos
			}
			if !(positions["status"] < positions["show"] && positions["show"] < positions["purge"]) {
				t.Fatalf("group help subcommand order = %v", positions)
			}

			group, ok := LookupGroup("logs")
			if !ok {
				t.Fatal("LookupGroup(logs) not found")
			}
			common := groupCommonOptions(group.Name)
			wantCommonNames := extraLogsCommonOptionNames()
			if got := extraLogsOptionNames(common); !equalStrings(got, wantCommonNames) {
				t.Fatalf("logs group common options = %v, want %v", got, wantCommonNames)
			}
			for _, spec := range common {
				label := extraLogsOptionLabel(spec)
				if !strings.Contains(text, "  "+label+" ") {
					t.Fatalf("group help missing common option %q:\n%s", label, text)
				}
			}
			for _, denied := range []string{
				"--dry-run", "--yes", "--force", "--all", "--config", "--no-config",
				"--profile", "--offline", "--root", "--source", "--plan-digest",
				"--kind", "--fingerprint", "--allowed-origin", "--key-file",
				"--commit", "--allow-network", "--checkpoint", "--quarantine",
				"--release-pins", "--cache-maintenance", "--acknowledge-operation",
				"--resolution",
			} {
				if strings.Contains(text, denied) {
					t.Fatalf("group help should not advertise %q:\n%s", denied, text)
				}
			}
		}

		// Dotted and space-separated ResolveHelp forms agree for the group.
		space, err := ResolveHelp([]string{"logs"})
		if err != nil {
			t.Fatalf("ResolveHelp(logs) error: %v", err)
		}
		if space.Topic != "logs" || space.Kind != HelpGroup || !equalStrings(space.Path, []string{"logs"}) {
			t.Fatalf("ResolveHelp(logs) = %+v", space)
		}
	})

	t.Run("command help exact text and forms", func(t *testing.T) {
		cases := []struct {
			sub     string
			dotted  string
			usage   string
			summary string
		}{
			{"status", "logs.status", "pscku logs status [options]", "Show log layout, entry counts, and sizes read-only"},
			{"show", "logs.show", "pscku logs show [options]", "Validate and display bounded log records read-only"},
			{"purge", "logs.purge", "pscku logs purge [--dry-run] [options]", "Preview or confirm removal of canonical pscku log files"},
		}
		for _, tc := range cases {
			t.Run(tc.dotted, func(t *testing.T) {
				forms := [][]string{
					{"help", "logs", tc.sub},
					{"help", tc.dotted},
					{"logs", tc.sub, "--help"},
					{"logs", tc.sub, "-h"},
					{"--help", "logs", tc.sub},
				}
				var first string
				for _, argv := range forms {
					res := parseMustOK(t, argv)
					if res.Outcome != OutcomeHelp || res.Help == nil {
						t.Fatalf("Parse(%q) = %+v help=%+v", argv, res, res.Help)
					}
					if res.Help.Topic != tc.dotted || res.Help.Kind != HelpCommand ||
						!equalStrings(res.Help.Path, []string{"logs", tc.sub}) {
						t.Fatalf("Parse(%q) help topic = %+v", argv, res.Help)
					}
					text := res.Help.Text
					if first == "" {
						first = text
					} else if text != first {
						t.Fatalf("help text for %q differs for form %q", tc.dotted, argv)
					}

					exact := []string{
						"pscku logs " + tc.sub + " - " + tc.summary + "\n\n",
						"Usage:\n  " + tc.usage + "\n\n",
						"\nOptions:\n",
					}
					for _, want := range exact {
						if !strings.Contains(text, want) {
							t.Fatalf("help for %q missing exact text %q:\n%s", tc.dotted, want, text)
						}
					}

					opts := OptionsForCommand(tc.dotted)
					if !equalStrings(extraLogsOptionNames(opts), extraLogsAllowedOptionNames(tc.sub)) {
						t.Fatalf("OptionsForCommand(%q) = %v", tc.dotted, extraLogsOptionNames(opts))
					}
					for _, spec := range opts {
						label := extraLogsOptionLabel(spec)
						if !strings.Contains(text, "  "+label+" ") {
							t.Fatalf("help for %q missing option line %q:\n%s", tc.dotted, label, text)
						}
					}

					if strings.Contains(text, "--yes") || strings.Contains(text, "--force") ||
						strings.Contains(text, "--all") || strings.Contains(text, "--follow") ||
						strings.Contains(text, "--tail") || strings.Contains(text, "--lines") {
						t.Fatalf("help for %q advertises an unsupported purge-style flag:\n%s", tc.dotted, text)
					}

					if tc.sub == "purge" {
						wantMutation := "Mutation:\n" +
							"  This command is mutating and can unlink canonical pscku log files; --dry-run is supported for a read-only zero-write preview.\n" +
							"  Interactive confirmation defaults to No; there is no unattended purge mode.\n"
						if !strings.Contains(text, wantMutation) {
							t.Fatalf("purge help missing exact mutation/default-No warning:\n%s", text)
						}
						if !strings.Contains(text, "\n  --dry-run") {
							t.Fatalf("purge help does not advertise --dry-run option:\n%s", text)
						}
						if !strings.Contains(text, "Produce a read-only preview without confirmation, elevation, or durable mutation.") {
							t.Fatalf("purge help missing --dry-run read-only description:\n%s", text)
						}
					} else {
						if !strings.Contains(text, "Mutation:\n  Read-only command.\n") {
							t.Fatalf("%s help missing exact read-only mutation line:\n%s", tc.dotted, text)
						}
						if strings.Contains(text, "mutating") || strings.Contains(text, "--dry-run") {
							t.Fatalf("%s help should be read-only and not advertise --dry-run:\n%s", tc.dotted, text)
						}
					}
					for _, denied := range []string{
						"--config", "--no-config", "--profile", "--offline", "--root",
						"--source", "--plan-digest", "--kind", "--fingerprint",
						"--allowed-origin", "--key-file", "--commit", "--allow-network",
						"--checkpoint", "--quarantine", "--release-pins",
						"--cache-maintenance", "--acknowledge-operation", "--resolution",
					} {
						if strings.Contains(text, denied) {
							t.Fatalf("help for %q should not advertise %q:\n%s", tc.dotted, denied, text)
						}
					}
				}

				// Dotted and space-separated ResolveHelp forms agree.
				space, err := ResolveHelp([]string{"logs", tc.sub})
				if err != nil {
					t.Fatalf("ResolveHelp(logs %s) error: %v", tc.sub, err)
				}
				dotted, err := ResolveHelp([]string{tc.dotted})
				if err != nil {
					t.Fatalf("ResolveHelp(%s) error: %v", tc.dotted, err)
				}
				if space.Topic != tc.dotted || dotted.Topic != tc.dotted ||
					space.Kind != HelpCommand || dotted.Kind != HelpCommand ||
					!equalStrings(space.Path, []string{"logs", tc.sub}) ||
					!equalStrings(dotted.Path, []string{"logs", tc.sub}) ||
					space.Text != dotted.Text {
					t.Fatalf("ResolveHelp logs %s = %+v, dotted = %+v", tc.sub, space, dotted)
				}
			})
		}
	})
}

func TestLogsExtraHelpTopicValidation(t *testing.T) {
	t.Run("valid topic forms", func(t *testing.T) {
		cases := []struct {
			args []string
			want HelpTopic
		}{
			{[]string{"logs"}, HelpTopic{Topic: "logs", Path: []string{"logs"}, Kind: HelpGroup}},
			{[]string{"logs", "status"}, HelpTopic{Topic: "logs.status", Path: []string{"logs", "status"}, Kind: HelpCommand}},
			{[]string{"logs.show"}, HelpTopic{Topic: "logs.show", Path: []string{"logs", "show"}, Kind: HelpCommand}},
			{[]string{"logs.purge"}, HelpTopic{Topic: "logs.purge", Path: []string{"logs", "purge"}, Kind: HelpCommand}},
		}
		for _, tc := range cases {
			got, err := ResolveHelp(tc.args)
			if err != nil {
				t.Fatalf("ResolveHelp(%q) error: %+v", tc.args, err)
			}
			if got.Topic != tc.want.Topic || got.Kind != tc.want.Kind || !equalStrings(got.Path, tc.want.Path) {
				t.Fatalf("ResolveHelp(%q) = %+v, want topic=%q path=%q kind=%q", tc.args, got, tc.want.Topic, tc.want.Path, tc.want.Kind)
			}
			if got.Text == "" {
				t.Fatalf("ResolveHelp(%q) returned empty text", tc.args)
			}
		}

		// Bare `help` resolves root help.
		res := parseMustOK(t, []string{"help"})
		if res.Outcome != OutcomeHelp || res.Help == nil || res.Help.Topic != "pscku" || res.Help.Kind != HelpRoot {
			t.Fatalf("Parse(help) = %+v help=%+v", res, res.Help)
		}
	})

	t.Run("invalid and unknown topics", func(t *testing.T) {
		invalid := []struct {
			name    string
			argv    []string
			wantIdx int
		}{
			{"empty token", []string{"help", ""}, 1},
			{"trailing dot", []string{"help", "logs."}, 1},
			{"leading dot", []string{"help", ".logs"}, 1},
			{"empty dotted segment", []string{"help", "logs..status"}, 1},
			{"too many dotted segments", []string{"help", "logs.status.extra"}, 3},
			{"too many space segments", []string{"help", "logs", "status", "extra"}, 3},
			{"mixed dotted and extra", []string{"help", "logs.status", "extra"}, 1},
			{"dotted later token", []string{"help", "logs", "status.extra"}, 2},
			{"too many dotted segments unknown tail", []string{"help", "logs.status.extra.more"}, 3},
		}
		for _, tc := range invalid {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, CodeInvalidArgument, ExitUsage)
				extraLogsRequireIntDetail(t, err, "argument_index", tc.wantIdx)
			})
		}

		unknown := []struct {
			name      string
			argv      []string
			wantTopic string
			wantIdx   int
		}{
			{"space subcommand", []string{"help", "logs", "bogus"}, "logs.bogus", 2},
			{"dotted subcommand", []string{"help", "logs.bogus"}, "logs.bogus", 2},
			{"case-sensitive subcommand", []string{"help", "logs", "Status"}, "logs.Status", 2},
			{"unknown top-level topic", []string{"help", "bogus"}, "bogus", 1},
		}
		for _, tc := range unknown {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, CodeUnknownCommand, ExitUsage)
				if err.Details["topic"] != tc.wantTopic {
					t.Fatalf("details topic = %#v, want %q", err.Details["topic"], tc.wantTopic)
				}
				extraLogsRequireIntDetail(t, err, "argument_index", tc.wantIdx)
				if err.Hint == "" {
					t.Fatal("unknown help topic hint is empty")
				}
			})
		}
	})

	t.Run("dotted top-level tokens are not commands", func(t *testing.T) {
		for _, token := range []string{"logs.status", "logs.show", "logs.purge", "logs.bogus"} {
			cases := []struct {
				argv    []string
				wantIdx int
			}{
				{[]string{token}, 1},
				{[]string{token, "--help"}, 1},
				{[]string{"--json", token}, 2},
			}
			for _, tc := range cases {
				res, err := parseMustErr(t, tc.argv, CodeUnknownCommand, ExitUsage)
				if res.Command != "" {
					t.Fatalf("Parse(%q) resolved command %q, want empty", tc.argv, res.Command)
				}
				if err.Details["command"] != token {
					t.Fatalf("Parse(%q) details command = %#v, want %q", tc.argv, err.Details["command"], token)
				}
				extraLogsRequireIntDetail(t, err, "argument_index", tc.wantIdx)
				if err.Hint == "" {
					t.Fatalf("Parse(%q) empty hint", tc.argv)
				}
			}
		}
	})

	t.Run("help command rejects unknown options and earlier syntax errors", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			wantCode string
			wantOpt  string
			wantIdx  int
		}{
			{"unknown flag after topic", []string{"help", "logs.status", "--bogus"}, CodeUnknownFlag, "--bogus", 3},
			{"unknown flag before topic", []string{"help", "--bogus", "logs.status"}, CodeUnknownFlag, "--bogus", 2},
			{"bool value on help", []string{"help", "logs.show", "--json=true"}, CodeInvalidArgument, "--json", 3},
			{"missing value on help", []string{"help", "logs.show", "--config"}, CodeMissingArgument, "--config", 3},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, tc.wantCode, ExitUsage)
				if err.Details["option"] != tc.wantOpt {
					t.Fatalf("details option = %#v, want %q", err.Details["option"], tc.wantOpt)
				}
				extraLogsRequireIntDetail(t, err, "argument_index", tc.wantIdx)
			})
		}
	})
}

func TestLogsExtraAcceptedFlagMatrix(t *testing.T) {
	for _, sub := range extraLogsSubcommands {
		sub := sub
		t.Run("logs."+sub, func(t *testing.T) {
			allowed := make(map[string]bool)
			for _, name := range extraLogsAllowedOptionNames(sub) {
				allowed[name] = true
			}

			for _, spec := range AllOptions() {
				spec := spec
				t.Run(strings.TrimPrefix(spec.Name, "--"), func(t *testing.T) {
					tokens := extraLogsOptionTokens(t, spec)
					placements := []struct {
						name   string
						argv   []string
						argIdx int
					}{
						{"after", extraLogsJoin([]string{"logs", sub}, tokens), 3},
						{"between", extraLogsJoin([]string{"logs"}, tokens, []string{sub}), 2},
						{"before", extraLogsJoin(tokens, []string{"logs", sub}), 1},
					}

					if allowed[spec.Name] {
						for _, pl := range placements {
							res, err := Parse(pl.argv)
							if err != nil {
								t.Fatalf("Parse(%q) unexpected error for allowed %s: code=%s msg=%s", pl.argv, spec.Name, err.Code, err.Message)
							}
							if res == nil || res.Command != "logs."+sub || res.IsGroup {
								t.Fatalf("Parse(%q) result = %+v, want command logs.%s", pl.argv, res, sub)
							}
							switch spec.Name {
							case "--help":
								if res.Outcome != OutcomeHelp || res.Help == nil || res.Help.Topic != "logs."+sub || res.Help.Kind != HelpCommand {
									t.Fatalf("Parse(%q) = %+v help=%+v, want logs.%s help", pl.argv, res, res.Help, sub)
								}
								if !res.Options.Help {
									t.Fatalf("Parse(%q) Options.Help = false", pl.argv)
								}
							case "--version":
								if res.Outcome != OutcomeVersion || !res.Options.Version {
									t.Fatalf("Parse(%q) = %+v, want version outcome with Options.Version=true", pl.argv, res)
								}
							default:
								if res.Outcome != OutcomeExecute {
									t.Fatalf("Parse(%q) outcome = %q, want execute", pl.argv, res.Outcome)
								}
								switch spec.Name {
								case "--json":
									if !res.Options.JSON || !res.JSONRequested() {
										t.Fatalf("Parse(%q) JSON not set: %+v", pl.argv, res.Options)
									}
								case "--color":
									if !res.Options.ColorSet || res.Options.Color != "always" || res.Options.EffectiveColor() != "always" {
										t.Fatalf("Parse(%q) color = %+v", pl.argv, res.Options)
									}
								case "--no-color":
									if !res.Options.NoColor || res.Options.EffectiveColor() != "never" {
										t.Fatalf("Parse(%q) no-color = %+v", pl.argv, res.Options)
									}
								case "--quiet":
									if !res.Options.Quiet {
										t.Fatalf("Parse(%q) Quiet = false", pl.argv)
									}
								case "--verbose":
									if !res.Options.Verbose {
										t.Fatalf("Parse(%q) Verbose = false", pl.argv)
									}
								case "--no-input":
									if !res.Options.NoInput {
										t.Fatalf("Parse(%q) NoInput = false", pl.argv)
									}
								case "--dry-run":
									if !res.Options.DryRun {
										t.Fatalf("Parse(%q) DryRun = false", pl.argv)
									}
								default:
									t.Fatalf("unhandled allowed option %q", spec.Name)
								}
							}
						}
						return
					}

					for _, pl := range placements {
						res, err := parseMustErr(t, pl.argv, CodeUnsupportedFlag, ExitUsage)
						if res.Command != "logs."+sub {
							t.Fatalf("Parse(%q) command = %q, want logs.%s", pl.argv, res.Command, sub)
						}
						if err.Details["command"] != "logs."+sub {
							t.Fatalf("Parse(%q) details command = %#v", pl.argv, err.Details["command"])
						}
						if err.Details["option"] != spec.Name {
							t.Fatalf("Parse(%q) details option = %#v, want %q", pl.argv, err.Details["option"], spec.Name)
						}
						extraLogsRequireIntDetail(t, err, "argument_index", pl.argIdx)
						if len(err.Details) != 3 {
							t.Fatalf("Parse(%q) details should be bounded {command,option,argument_index}: %#v", pl.argv, err.Details)
						}
						if err.Hint == "" {
							t.Fatalf("Parse(%q) empty hint", pl.argv)
						}
						if strings.Contains(err.Hint, "cache") {
							t.Fatalf("Parse(%q) logs hint mentions cache: %q", pl.argv, err.Hint)
						}
					}
				})
			}
		})
	}
}

func TestLogsExtraAcceptedOptionValuesAndConflicts(t *testing.T) {
	t.Run("presentation values", func(t *testing.T) {
		for _, sub := range extraLogsSubcommands {
			t.Run("logs."+sub, func(t *testing.T) {
				res := parseMustOK(t, []string{"logs", sub, "--json", "--color=never", "--quiet", "--no-input"})
				if res.Outcome != OutcomeExecute || res.Command != "logs."+sub {
					t.Fatalf("result = %+v", res)
				}
				if !res.Options.JSON || !res.Options.Quiet || !res.Options.NoInput ||
					!res.Options.ColorSet || res.Options.Color != "never" ||
					res.Options.EffectiveColor() != "never" {
					t.Fatalf("parsed options = %+v", res.Options)
				}

				res = parseMustOK(t, []string{"--verbose", "--no-color", "--color=auto", "logs", sub})
				if res.Outcome != OutcomeExecute || res.Command != "logs."+sub {
					t.Fatalf("result = %+v", res)
				}
				if !res.Options.Verbose || !res.Options.NoColor || !res.Options.ColorSet ||
					res.Options.Color != "auto" || res.Options.EffectiveColor() != "never" {
					t.Fatalf("parsed options = %+v", res.Options)
				}

				res = parseMustOK(t, []string{"logs", sub, "--color", "always"})
				if res.Outcome != OutcomeExecute || !res.Options.ColorSet ||
					res.Options.Color != "always" || res.Options.EffectiveColor() != "always" {
					t.Fatalf("color always result = %+v", res)
				}

				res = parseMustOK(t, []string{"logs", sub, "--color", "never", "--no-color"})
				if res.Outcome != OutcomeExecute || !res.Options.NoColor ||
					!res.Options.ColorSet || res.Options.Color != "never" ||
					res.Options.EffectiveColor() != "never" {
					t.Fatalf("no-color with color never result = %+v", res)
				}

				res = parseMustOK(t, []string{"logs", "--json", sub, "--no-input", "--verbose"})
				if res.Outcome != OutcomeExecute || res.Command != "logs."+sub ||
					!res.Options.JSON || !res.Options.NoInput || !res.Options.Verbose {
					t.Fatalf("between group/sub result = %+v", res)
				}
			})
		}

		res := parseMustOK(t, []string{"logs", "purge", "--dry-run", "--json", "--color=always"})
		if res.Outcome != OutcomeExecute || res.Command != "logs.purge" ||
			!res.Options.DryRun || !res.Options.JSON ||
			!res.Options.ColorSet || res.Options.Color != "always" {
			t.Fatalf("logs purge dry-run result = %+v", res)
		}
	})

	t.Run("repeated options are conflicts", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			wantOpt string
			wantIdx int
		}{
			{"json repeat", []string{"logs", "status", "--json", "--json"}, "--json", 4},
			{"color repeat same value", []string{"logs", "show", "--color", "always", "--color", "always"}, "--color", 5},
			{"no-color repeat", []string{"logs", "status", "--no-color", "--no-color"}, "--no-color", 4},
			{"quiet repeat", []string{"logs", "status", "--quiet", "--quiet"}, "--quiet", 4},
			{"verbose repeat", []string{"logs", "status", "--verbose", "--verbose"}, "--verbose", 4},
			{"no-input repeat", []string{"logs", "show", "--no-input", "--no-input"}, "--no-input", 4},
			{"dry-run repeat on purge", []string{"logs", "purge", "--dry-run", "--dry-run"}, "--dry-run", 4},
			{"dry-run repeat on status precedes applicability", []string{"logs", "status", "--dry-run", "--dry-run"}, "--dry-run", 4},
			{"offline repeat precedes applicability", []string{"logs", "status", "--offline", "--offline"}, "--offline", 4},
			{"yes repeat precedes applicability", []string{"logs", "purge", "--yes", "--yes"}, "--yes", 4},
			{"kind repeat precedes policy", []string{"logs", "status", "--kind", "pacman-repo", "--kind", "manifest"}, "--kind", 5},
			{"source repeat precedes policy", []string{"logs", "status", "--source", "aur", "--source", "external"}, "--source", 5},
			{"duplicate precedes pair conflict", []string{"logs", "status", "--quiet", "--quiet", "--verbose"}, "--quiet", 4},
			{"first duplicate wins", []string{"logs", "purge", "--yes", "--yes", "--dry-run", "--dry-run"}, "--yes", 4},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := parseMustErr(t, tc.argv, CodeConflict, ExitUsage)
				if res.Command == "" {
					t.Fatalf("Parse(%q) result command empty", tc.argv)
				}
				if err.Details["option"] != tc.wantOpt {
					t.Fatalf("details option = %#v, want %q", err.Details["option"], tc.wantOpt)
				}
				extraLogsRequireIntDetail(t, err, "argument_index", tc.wantIdx)
				if err.Hint == "" {
					t.Fatalf("Parse(%q) empty hint", tc.argv)
				}
			})
		}
	})

	t.Run("pair conflicts and generic details", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			wantOpts []string
		}{
			{"quiet verbose", []string{"logs", "status", "--quiet", "--verbose"}, []string{"--quiet", "--verbose"}},
			{"quiet verbose with unsupported", []string{"logs", "purge", "--quiet", "--verbose", "--offline"}, []string{"--quiet", "--verbose"}},
			{"no-color color always", []string{"logs", "status", "--no-color", "--color=always"}, []string{"--no-color", "--color=always"}},
			{"color always no-color reversed", []string{"logs", "show", "--color=always", "--no-color"}, []string{"--no-color", "--color=always"}},
			{"config no-config", []string{"logs", "status", "--config", "a.json", "--no-config"}, []string{"--config", "--no-config"}},
			{"profile no-config", []string{"logs", "show", "--profile", "work", "--no-config"}, []string{"--profile", "--no-config"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, CodeConflict, ExitUsage)
				opts, ok := err.Details["options"].([]string)
				if !ok || !equalStrings(opts, tc.wantOpts) {
					t.Fatalf("details options = %#v, want %q", err.Details["options"], tc.wantOpts)
				}
				if len(err.Details) != 1 {
					t.Fatalf("pair conflict details should be bounded {options}: %#v", err.Details)
				}
				if err.Hint == "" {
					t.Fatalf("Parse(%q) empty hint", tc.argv)
				}
			})
		}
	})
}

func TestLogsExtraRejectedFlagPrecedenceAndValues(t *testing.T) {
	t.Run("invalid values precede applicability", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			wantOpt string
			wantIdx int
		}{
			{"empty config", []string{"logs", "status", "--config="}, "--config", 3},
			{"invalid profile", []string{"logs", "status", "--profile", "BAD"}, "--profile", 3},
			{"relative root", []string{"logs", "status", "--root", "relative"}, "--root", 3},
			{"bad plan digest", []string{"logs", "status", "--plan-digest", "bad"}, "--plan-digest", 3},
			{"bad source", []string{"logs", "status", "--source", "bogus"}, "--source", 3},
			{"bad kind", []string{"logs", "status", "--kind", "bogus"}, "--kind", 3},
			{"bad fingerprint", []string{"logs", "status", "--fingerprint", "xyz"}, "--fingerprint", 3},
			{"non-https origin", []string{"logs", "status", "--allowed-origin", "http://example.invalid"}, "--allowed-origin", 3},
			{"empty key file", []string{"logs", "status", "--key-file="}, "--key-file", 3},
			{"bad commit", []string{"logs", "status", "--commit", "ABC"}, "--commit", 3},
			{"empty operation", []string{"logs", "status", "--acknowledge-operation="}, "--acknowledge-operation", 3},
			{"bad resolution", []string{"logs", "status", "--resolution", "nope"}, "--resolution", 3},
			{"invalid color", []string{"logs", "status", "--color", "bogus"}, "--color", 3},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, CodeInvalidArgument, ExitUsage)
				if err.Details["option"] != tc.wantOpt {
					t.Fatalf("details option = %#v, want %q", err.Details["option"], tc.wantOpt)
				}
				extraLogsRequireIntDetail(t, err, "argument_index", tc.wantIdx)
				if err.Code == CodeUnsupportedFlag || err.Code == CodePolicySourceUnsupported {
					t.Fatalf("Parse(%q) should fail in syntax validation, got %s", tc.argv, err.Code)
				}
			})
		}
	})

	t.Run("missing values precede applicability", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			wantOpt string
			wantIdx int
		}{
			{"missing color", []string{"logs", "status", "--color"}, "--color", 3},
			{"missing config", []string{"logs", "status", "--config"}, "--config", 3},
			{"missing root", []string{"logs", "status", "--root"}, "--root", 3},
			{"missing kind", []string{"logs", "status", "--kind"}, "--kind", 3},
			{"missing plan-digest", []string{"logs", "status", "--plan-digest"}, "--plan-digest", 3},
			{"missing color before flag", []string{"logs", "status", "--color", "--json"}, "--color", 3},
			{"missing config before flag", []string{"logs", "show", "--config", "--offline"}, "--config", 3},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, CodeMissingArgument, ExitUsage)
				if err.Details["option"] != tc.wantOpt {
					t.Fatalf("details option = %#v, want %q", err.Details["option"], tc.wantOpt)
				}
				extraLogsRequireIntDetail(t, err, "argument_index", tc.wantIdx)
			})
		}

		// The subcommand token is consumed as --color's value because it does
		// not start with '-', so syntax validation fails before the missing
		// subcommand is reported.
		res, err := parseMustErr(t, []string{"logs", "--color", "status"}, CodeInvalidArgument, ExitUsage)
		if res.Command != "logs" || !res.IsGroup {
			t.Fatalf("result = %+v, want group logs", res)
		}
		if err.Details["option"] != "--color" {
			t.Fatalf("details option = %#v", err.Details["option"])
		}
		extraLogsRequireIntDetail(t, err, "argument_index", 2)
	})

	t.Run("boolean =-values are invalid", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			wantOpt string
		}{
			{"help short", []string{"logs", "status", "-h=true"}, "--help"},
			{"help long", []string{"logs", "status", "--help=true"}, "--help"},
			{"version", []string{"logs", "status", "--version=true"}, "--version"},
			{"json", []string{"logs", "status", "--json=true"}, "--json"},
			{"no-color", []string{"logs", "status", "--no-color=never"}, "--no-color"},
			{"quiet", []string{"logs", "status", "--quiet=yes"}, "--quiet"},
			{"verbose", []string{"logs", "show", "--verbose=false"}, "--verbose"},
			{"no-input", []string{"logs", "show", "--no-input=1"}, "--no-input"},
			{"dry-run", []string{"logs", "purge", "--dry-run=1"}, "--dry-run"},
			{"dry-run true", []string{"logs", "purge", "--dry-run=true"}, "--dry-run"},
			{"bool empty value", []string{"logs", "status", "--json="}, "--json"},
			{"dry-run empty value", []string{"logs", "purge", "--dry-run="}, "--dry-run"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, CodeInvalidArgument, ExitUsage)
				if err.Details["option"] != tc.wantOpt {
					t.Fatalf("details option = %#v, want %q", err.Details["option"], tc.wantOpt)
				}
				extraLogsRequireIntDetail(t, err, "argument_index", 3)
			})
		}
	})

	t.Run("unknown flags never echo values", func(t *testing.T) {
		for _, sub := range extraLogsSubcommands {
			for _, opt := range []string{"--bogus", "--force", "--all", "--follow", "--tail", "--lines", "--prune", "--no-aur", "--recursive", "--allow-stale"} {
				argv := []string{"logs", sub, opt}
				_, err := parseMustErr(t, argv, CodeUnknownFlag, ExitUsage)
				if err.Details["option"] != opt {
					t.Fatalf("Parse(%q) details option = %#v, want %q", argv, err.Details["option"], opt)
				}
				extraLogsRequireIntDetail(t, err, "argument_index", 3)
				if err.Hint == "" {
					t.Fatalf("Parse(%q) empty hint", argv)
				}
			}
		}

		_, err := parseMustErr(t, []string{"logs", "show", "--bogus=supersecret"}, CodeUnknownFlag, ExitUsage)
		if err.Details["option"] != "--bogus" {
			t.Fatalf("details option = %#v", err.Details["option"])
		}
		if strings.Contains(err.Message, "supersecret") || strings.Contains(err.Hint, "supersecret") ||
			strings.Contains(err.Error(), "supersecret") {
			t.Fatalf("unknown flag error echoed =value: msg=%q hint=%q", err.Message, err.Hint)
		}
		extraLogsRequireIntDetail(t, err, "argument_index", 3)

		_, err = parseMustErr(t, []string{"logs", "show", "--tail=10"}, CodeUnknownFlag, ExitUsage)
		if strings.Contains(err.Message, "10") || strings.Contains(err.Hint, "10") {
			t.Fatalf("unknown flag error echoed =value: msg=%q hint=%q", err.Message, err.Hint)
		}

		_, err = parseMustErr(t, []string{"logs", "status", "-x"}, CodeUnknownFlag, ExitUsage)
		if err.Details["option"] != "-x" || !strings.Contains(err.Hint, "-h") {
			t.Fatalf("unknown short flag = %+v", err)
		}
	})

	t.Run("syntax errors precede applicability regardless of position", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			wantCode string
			wantOpt  string
			wantIdx  int
		}{
			{"unknown flag after unsupported", []string{"logs", "status", "--offline", "--bogus"}, CodeUnknownFlag, "--bogus", 4},
			{"invalid bool after unsupported", []string{"logs", "status", "--offline", "--json=true"}, CodeInvalidArgument, "--json", 4},
			{"missing value after unsupported", []string{"logs", "status", "--offline", "--color"}, CodeMissingArgument, "--color", 4},
			{"invalid value after unsupported", []string{"logs", "status", "--offline", "--color", "bogus"}, CodeInvalidArgument, "--color", 4},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, tc.wantCode, ExitUsage)
				if err.Details["option"] != tc.wantOpt {
					t.Fatalf("details option = %#v, want %q", err.Details["option"], tc.wantOpt)
				}
				extraLogsRequireIntDetail(t, err, "argument_index", tc.wantIdx)
			})
		}
	})
}

func TestLogsExtraKindPacmanRepoParity(t *testing.T) {
	t.Run("logs and cache report unsupported_flag not policy", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			wantCmd string
		}{
			{"logs status", []string{"logs", "status", "--kind", "pacman-repo"}, "logs.status"},
			{"logs show equals", []string{"logs", "show", "--kind=pacman-repo"}, "logs.show"},
			{"logs purge dry-run", []string{"logs", "purge", "--dry-run", "--kind", "pacman-repo"}, "logs.purge"},
			{"logs kind before command", []string{"--kind", "pacman-repo", "logs", "purge"}, "logs.purge"},
			{"cache status", []string{"cache", "status", "--kind", "pacman-repo"}, "cache.status"},
			{"cache verify", []string{"cache", "verify", "--kind=pacman-repo"}, "cache.verify"},
			{"cache prune dry-run", []string{"cache", "prune", "--dry-run", "--kind", "pacman-repo"}, "cache.prune"},
			{"cache kind before command", []string{"--kind", "pacman-repo", "cache", "prune"}, "cache.prune"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := parseMustErr(t, tc.argv, CodeUnsupportedFlag, ExitUsage)
				if res.Command != tc.wantCmd {
					t.Fatalf("command = %q, want %q", res.Command, tc.wantCmd)
				}
				if err.Code == CodePolicySourceUnsupported || err.ExitCode != ExitUsage {
					t.Fatalf("unexpected policy classification: %+v", err)
				}
				if err.Details["command"] != tc.wantCmd || err.Details["option"] != "--kind" {
					t.Fatalf("details = %#v", err.Details)
				}
				if err.Hint == "" {
					t.Fatal("empty hint")
				}
			})
		}

		// Even the supported manifest value is inapplicable to logs/cache.
		for _, argv := range [][]string{
			{"logs", "status", "--kind", "manifest"},
			{"cache", "status", "--kind", "manifest"},
		} {
			_, err := parseMustErr(t, argv, CodeUnsupportedFlag, ExitUsage)
			if err.Code == CodePolicySourceUnsupported {
				t.Fatalf("Parse(%q) unexpectedly policy error", argv)
			}
		}

		// Non-cache, non-logs commands retain the pre-config policy refusal.
		parseMustErr(t, []string{"search", "--kind", "pacman-repo", "foo"}, CodePolicySourceUnsupported, ExitPolicy)
		parseMustErr(t, []string{"--kind", "pacman-repo", "search", "foo"}, CodePolicySourceUnsupported, ExitPolicy)
	})

	t.Run("source external and aur are unsupported_flag for logs", func(t *testing.T) {
		for _, sub := range extraLogsSubcommands {
			for _, source := range []string{"external", "aur"} {
				for _, argv := range [][]string{
					{"logs", sub, "--source", source},
					{"--source=" + source, "logs", sub},
					{"logs", "--source", source, sub},
				} {
					_, err := parseMustErr(t, argv, CodeUnsupportedFlag, ExitUsage)
					if err.Details["option"] != "--source" {
						t.Fatalf("Parse(%q) details option = %#v", argv, err.Details["option"])
					}
					if err.Code == CodePolicySourceUnsupported {
						t.Fatalf("Parse(%q) unexpectedly policy error", argv)
					}
				}
			}
		}
	})
}

func TestLogsExtraOperandPreservation(t *testing.T) {
	cases := []struct {
		name         string
		argv         []string
		wantSub      string
		wantOperands []string
		wantTerm     bool
		wantJSON     bool
		wantHelp     bool
		wantVersion  bool
		wantDryRun   bool
	}{
		{
			name: "status extra", argv: []string{"logs", "status", "extra"},
			wantSub: "status", wantOperands: []string{"extra"},
		},
		{
			name:    "show after terminator preserves flag-like tokens",
			argv:    []string{"logs", "show", "--", "--help", "--dry-run", "-x"},
			wantSub: "show", wantOperands: []string{"--help", "--dry-run", "-x"}, wantTerm: true,
		},
		{
			name: "purge dry-run operands", argv: []string{"logs", "purge", "--dry-run", "foo", "bar"},
			wantSub: "purge", wantOperands: []string{"foo", "bar"}, wantDryRun: true,
		},
		{
			name:    "purge terminator before dry-run operand",
			argv:    []string{"logs", "purge", "--", "--dry-run"},
			wantSub: "purge", wantOperands: []string{"--dry-run"}, wantTerm: true,
		},
		{
			name:    "terminator itself preserved as operand after first terminator",
			argv:    []string{"logs", "status", "--", "a", "--", "b"},
			wantSub: "status", wantOperands: []string{"a", "--", "b"}, wantTerm: true,
		},
		{
			name:    "whitespace preserved verbatim",
			argv:    []string{"logs", "show", " spaced "},
			wantSub: "show", wantOperands: []string{" spaced "},
		},
		{
			name:    "json flag alongside operands",
			argv:    []string{"logs", "status", "--json", "a", "b"},
			wantSub: "status", wantOperands: []string{"a", "b"}, wantJSON: true,
		},
		{
			name:    "kind tokens after terminator are operands",
			argv:    []string{"logs", "status", "--", "--kind", "pacman-repo"},
			wantSub: "status", wantOperands: []string{"--kind", "pacman-repo"}, wantTerm: true,
		},
		{
			name:    "version token after terminator is operand",
			argv:    []string{"logs", "show", "--", "--version"},
			wantSub: "show", wantOperands: []string{"--version"}, wantTerm: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := parseMustOK(t, tc.argv)
			if res.Outcome != OutcomeExecute || res.Command != "logs."+tc.wantSub || res.IsGroup {
				t.Fatalf("Parse(%q) = %+v", tc.argv, res)
			}
			if !equalStrings(res.Operands, tc.wantOperands) {
				t.Fatalf("Parse(%q) operands = %q, want %q", tc.argv, res.Operands, tc.wantOperands)
			}
			if !equalStrings(res.CommandPath, []string{"logs", tc.wantSub}) {
				t.Fatalf("Parse(%q) command path = %q", tc.argv, res.CommandPath)
			}
			if res.Terminated != tc.wantTerm {
				t.Fatalf("Parse(%q) terminated = %v, want %v", tc.argv, res.Terminated, tc.wantTerm)
			}
			if res.Options.JSON != tc.wantJSON || res.Options.Help != tc.wantHelp ||
				res.Options.Version != tc.wantVersion || res.Options.DryRun != tc.wantDryRun {
				t.Fatalf("Parse(%q) options = %+v", tc.argv, res.Options)
			}
		})
	}

	t.Run("json pre-scan does not cross terminator", func(t *testing.T) {
		res := parseMustOK(t, []string{"logs", "status", "--", "--json", "--offline"})
		if res.Outcome != OutcomeExecute || res.Options.JSON || res.JSONRequested() {
			t.Fatalf("result = %+v", res)
		}
		if !equalStrings(res.Operands, []string{"--json", "--offline"}) {
			t.Fatalf("operands = %q", res.Operands)
		}
	})
}

func TestLogsExtraPathErrorsGenericDetails(t *testing.T) {
	t.Run("missing subcommand details", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			wantIdx  int
			wantJSON bool
		}{
			{"bare logs", []string{"logs"}, 2, false},
			{"logs after terminator", []string{"logs", "--"}, 2, false},
			{"logs after json", []string{"--json", "logs"}, 3, true},
			{"logs after json and quiet", []string{"--json", "--quiet", "logs"}, 4, true},
			{"logs after terminator and flags", []string{"--", "logs"}, 3, false},
			{"logs with dry-run", []string{"logs", "--dry-run"}, 2, false},
			{"logs with json after group", []string{"logs", "--json"}, 2, true},
			{"logs with json at end and terminator", []string{"--json", "logs", "--"}, 3, true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := parseMustErr(t, tc.argv, CodeMissingArgument, ExitUsage)
				if res.Command != "logs" || !res.IsGroup || !equalStrings(res.CommandPath, []string{"logs"}) {
					t.Fatalf("Parse(%q) result = %+v", tc.argv, res)
				}
				if len(err.Details) != 2 {
					t.Fatalf("details should be generic {command,argument_index}: %#v", err.Details)
				}
				if err.Details["command"] != "logs" {
					t.Fatalf("details command = %#v, want logs", err.Details["command"])
				}
				extraLogsRequireIntDetail(t, err, "argument_index", tc.wantIdx)
				if err.Hint == "" {
					t.Fatalf("Parse(%q) empty hint", tc.argv)
				}
				if err.JSON != tc.wantJSON || res.JSONRequested() != tc.wantJSON {
					t.Fatalf("Parse(%q) JSON = err:%v result:%v, want %v", tc.argv, err.JSON, res.JSONRequested(), tc.wantJSON)
				}
			})
		}

		// Unsupported options do not replace the missing-subcommand error.
		for _, argv := range [][]string{
			{"logs", "--offline"},
			{"logs", "--config", "a.json"},
			{"logs", "--yes"},
			{"logs", "--source", "aur"},
			{"logs", "--kind", "pacman-repo"},
			{"logs", "--offline", "--offline"},
		} {
			res, err := parseMustErr(t, argv, CodeMissingArgument, ExitUsage)
			if res.Command != "logs" || err.Details["command"] != "logs" {
				t.Fatalf("Parse(%q) result=%+v err=%+v", argv, res, err)
			}
			if len(err.Details) != 2 {
				t.Fatalf("Parse(%q) details = %#v", argv, err.Details)
			}
		}
	})

	t.Run("unknown subcommand details", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			wantCmd  string
			wantIdx  int
			wantJSON bool
		}{
			{"bogus", []string{"logs", "bogus"}, "logs.bogus", 2, false},
			{"prune alias rejected", []string{"logs", "prune"}, "logs.prune", 2, false},
			{"tail rejected", []string{"logs", "tail"}, "logs.tail", 2, false},
			{"follow rejected", []string{"logs", "follow"}, "logs.follow", 2, false},
			{"after json option", []string{"--json", "logs", "bogus"}, "logs.bogus", 3, true},
			{"json between group and sub", []string{"logs", "--json", "bogus"}, "logs.bogus", 3, true},
			{"subcommand after terminator still occupies position", []string{"logs", "--", "bogus"}, "logs.bogus", 3, false},
			{"sorting-like typo", []string{"logs", "statuz"}, "logs.statuz", 2, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := parseMustErr(t, tc.argv, CodeUnknownCommand, ExitUsage)
				if res.Command != "" || res.IsGroup {
					t.Fatalf("Parse(%q) result = %+v, want no resolved command", tc.argv, res)
				}
				if len(err.Details) != 2 {
					t.Fatalf("details should be generic {command,argument_index}: %#v", err.Details)
				}
				if err.Details["command"] != tc.wantCmd {
					t.Fatalf("details command = %#v, want %q", err.Details["command"], tc.wantCmd)
				}
				extraLogsRequireIntDetail(t, err, "argument_index", tc.wantIdx)
				if err.Hint == "" {
					t.Fatalf("Parse(%q) empty hint", tc.argv)
				}
				if err.JSON != tc.wantJSON || res.JSONRequested() != tc.wantJSON {
					t.Fatalf("Parse(%q) JSON = err:%v result:%v, want %v", tc.argv, err.JSON, res.JSONRequested(), tc.wantJSON)
				}
			})
		}
	})

	t.Run("syntax errors and command-path errors are ordered by earliest index", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			wantCode string
			wantKey  string
			wantVal  any
			wantIdx  int
		}{
			{
				name: "subcommand error before unknown flag", argv: []string{"logs", "bogus", "--bogus"},
				wantCode: CodeUnknownCommand, wantKey: "command", wantVal: "logs.bogus", wantIdx: 2,
			},
			{
				name: "unknown flag before subcommand error", argv: []string{"--bogus", "logs", "bogus"},
				wantCode: CodeUnknownFlag, wantKey: "option", wantVal: "--bogus", wantIdx: 1,
			},
			{
				name: "unknown flag between group and subcommand", argv: []string{"logs", "--bogus", "bogus"},
				wantCode: CodeUnknownFlag, wantKey: "option", wantVal: "--bogus", wantIdx: 2,
			},
			{
				name: "unknown flag after unsupported option", argv: []string{"logs", "status", "--bogus", "--offline"},
				wantCode: CodeUnknownFlag, wantKey: "option", wantVal: "--bogus", wantIdx: 3,
			},
			{
				name: "syntax error before missing subcommand", argv: []string{"logs", "--color", "bogus"},
				wantCode: CodeInvalidArgument, wantKey: "option", wantVal: "--color", wantIdx: 2,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, tc.wantCode, ExitUsage)
				if err.Details[tc.wantKey] != tc.wantVal {
					t.Fatalf("details[%q] = %#v, want %#v", tc.wantKey, err.Details[tc.wantKey], tc.wantVal)
				}
				extraLogsRequireIntDetail(t, err, "argument_index", tc.wantIdx)
			})
		}
	})
}

func TestLogsExtraHelpAndVersionShortCircuitPrecedence(t *testing.T) {
	t.Run("help wins over other errors on a valid path", func(t *testing.T) {
		cases := []struct {
			name  string
			argv  []string
			topic string
			kind  HelpKind
			path  []string
		}{
			{"group unknown flag", []string{"logs", "--help", "--bogus"}, "logs", HelpGroup, []string{"logs"}},
			{"group invalid bool", []string{"logs", "--help", "--json=true"}, "logs", HelpGroup, []string{"logs"}},
			{"group missing value", []string{"logs", "--help", "--color"}, "logs", HelpGroup, []string{"logs"}},
			{"group unsupported", []string{"logs", "--help", "--dry-run"}, "logs", HelpGroup, []string{"logs"}},
			{"group unsupported yes", []string{"logs", "--help", "--yes"}, "logs", HelpGroup, []string{"logs"}},
			{"group conflict", []string{"logs", "--help", "--quiet", "--verbose"}, "logs", HelpGroup, []string{"logs"}},
			{"group duplicate", []string{"logs", "--help", "--json", "--json"}, "logs", HelpGroup, []string{"logs"}},
			{"group preconfig kind", []string{"logs", "--help", "--kind", "pacman-repo"}, "logs", HelpGroup, []string{"logs"}},
			{"group preconfig source", []string{"logs", "--help", "--source", "aur"}, "logs", HelpGroup, []string{"logs"}},
			{"group unknown flag before help", []string{"logs", "--bogus", "--help"}, "logs", HelpGroup, []string{"logs"}},
			{"group version and help", []string{"logs", "--version", "--help"}, "logs", HelpGroup, []string{"logs"}},
			{"status unknown flag", []string{"logs", "status", "--help", "--bogus"}, "logs.status", HelpCommand, []string{"logs", "status"}},
			{"status unknown flag before help", []string{"logs", "status", "--bogus", "--help"}, "logs.status", HelpCommand, []string{"logs", "status"}},
			{"status invalid bool before help", []string{"logs", "status", "--json=true", "--help"}, "logs.status", HelpCommand, []string{"logs", "status"}},
			{"status missing value", []string{"logs", "show", "--help", "--config"}, "logs.show", HelpCommand, []string{"logs", "show"}},
			{"status unsupported dry-run", []string{"logs", "status", "--help", "--dry-run"}, "logs.status", HelpCommand, []string{"logs", "status"}},
			{"purge unsupported yes", []string{"logs", "purge", "--help", "--yes"}, "logs.purge", HelpCommand, []string{"logs", "purge"}},
			{"purge conflict", []string{"logs", "purge", "--help", "--quiet", "--verbose"}, "logs.purge", HelpCommand, []string{"logs", "purge"}},
			{"purge duplicate", []string{"logs", "purge", "--help", "--dry-run", "--dry-run"}, "logs.purge", HelpCommand, []string{"logs", "purge"}},
			{"purge preconfig", []string{"logs", "purge", "--help", "--kind", "pacman-repo"}, "logs.purge", HelpCommand, []string{"logs", "purge"}},
			{"purge help vs version", []string{"logs", "purge", "--version", "--help", "--bogus"}, "logs.purge", HelpCommand, []string{"logs", "purge"}},
			{"root help before command path", []string{"--help", "logs", "purge", "--bogus"}, "logs.purge", HelpCommand, []string{"logs", "purge"}},
			{"unknown flag before root help", []string{"--bogus", "--help", "logs", "status"}, "logs.status", HelpCommand, []string{"logs", "status"}},
			{"short help", []string{"logs", "status", "-h", "--bogus"}, "logs.status", HelpCommand, []string{"logs", "status"}},
			{"help flag after operand-looking extra", []string{"logs", "purge", "--help", "extra"}, "logs.purge", HelpCommand, []string{"logs", "purge"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := parseMustOK(t, tc.argv)
				if res.Outcome != OutcomeHelp || res.Help == nil {
					t.Fatalf("Parse(%q) = %+v help=%+v", tc.argv, res, res.Help)
				}
				if res.Help.Topic != tc.topic || res.Help.Kind != tc.kind || !equalStrings(res.Help.Path, tc.path) {
					t.Fatalf("Parse(%q) help = topic:%q kind:%q path:%q, want topic:%q kind:%q path:%q",
						tc.argv, res.Help.Topic, res.Help.Kind, res.Help.Path, tc.topic, tc.kind, tc.path)
				}
				if res.Help.Text == "" {
					t.Fatalf("Parse(%q) returned empty help text", tc.argv)
				}
			})
		}
	})

	t.Run("help loses to unknown command paths", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			wantCode string
			wantVal  string
			wantIdx  int
		}{
			{"unknown subcommand", []string{"logs", "bogus", "--help"}, CodeUnknownCommand, "logs.bogus", 2},
			{"prune alias", []string{"logs", "prune", "--help"}, CodeUnknownCommand, "logs.prune", 2},
			{"dotted top-level", []string{"logs.status", "--help"}, CodeUnknownCommand, "logs.status", 1},
			{"unknown top-level", []string{"bogus", "--help"}, CodeUnknownCommand, "bogus", 1},
			{"help flag before unknown top-level", []string{"--help", "bogus"}, CodeUnknownCommand, "bogus", 2},
			{"unknown subcommand before extra flag", []string{"logs", "bogus", "--help", "--bogus"}, CodeUnknownCommand, "logs.bogus", 2},
			{"earlier unknown flag wins over later command error", []string{"--bogus", "logs", "bogus", "--help"}, CodeUnknownFlag, "--bogus", 1},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, tc.wantCode, ExitUsage)
				detailKey := "command"
				if tc.wantCode == CodeUnknownFlag {
					detailKey = "option"
				}
				if err.Details[detailKey] != tc.wantVal {
					t.Fatalf("details[%q] = %#v, want %q", detailKey, err.Details[detailKey], tc.wantVal)
				}
				extraLogsRequireIntDetail(t, err, "argument_index", tc.wantIdx)
			})
		}
	})

	t.Run("version wins over applicability, conflicts, and missing subcommand", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			wantCmd string
		}{
			{"status rejects dry-run", []string{"logs", "status", "--version", "--dry-run"}, "logs.status"},
			{"show rejects offline duplicate", []string{"logs", "show", "--version", "--offline", "--offline"}, "logs.show"},
			{"purge yes", []string{"logs", "purge", "--version", "--yes"}, "logs.purge"},
			{"purge conflict", []string{"logs", "purge", "--version", "--quiet", "--verbose"}, "logs.purge"},
			{"purge kind", []string{"logs", "purge", "--version", "--kind", "pacman-repo"}, "logs.purge"},
			{"group version missing subcommand", []string{"logs", "--version"}, "logs"},
			{"group version offline", []string{"logs", "--version", "--offline"}, "logs"},
			{"group version dry-run duplicate", []string{"logs", "--version", "--dry-run", "--dry-run"}, "logs"},
			{"root version before logs", []string{"--version", "logs", "purge"}, "logs.purge"},
			{"version after verbose", []string{"--verbose", "--version", "logs", "purge"}, "logs.purge"},
			{"version with operands", []string{"logs", "status", "--version", "extra"}, "logs.status"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := parseMustOK(t, tc.argv)
				if res.Outcome != OutcomeVersion {
					t.Fatalf("Parse(%q) outcome = %q, want version (%+v)", tc.argv, res.Outcome, res)
				}
				if res.Command != tc.wantCmd {
					t.Fatalf("Parse(%q) command = %q, want %q", tc.argv, res.Command, tc.wantCmd)
				}
				if !res.Options.Version {
					t.Fatalf("Parse(%q) Options.Version = false", tc.argv)
				}
			})
		}

		// The version command ignores operational flags; there is no --version
		// occurrence in Options, only the version Outcome.
		res := parseMustOK(t, []string{"version", "--offline"})
		if res.Outcome != OutcomeVersion || res.Command != "version" || res.Options.Version {
			t.Fatalf("Parse(version --offline) = %+v", res)
		}
	})

	t.Run("version still fails on syntax errors and unknown paths", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			wantCode string
			wantKey  string
			wantVal  any
			wantIdx  int
		}{
			{"unknown flag", []string{"logs", "status", "--version", "--bogus"}, CodeUnknownFlag, "option", "--bogus", 4},
			{"invalid bool", []string{"logs", "status", "--version", "--json=true"}, CodeInvalidArgument, "option", "--json", 4},
			{"missing value", []string{"logs", "status", "--version", "--config"}, CodeMissingArgument, "option", "--config", 4},
			{"unknown subcommand", []string{"logs", "bogus", "--version"}, CodeUnknownCommand, "command", "logs.bogus", 2},
			{"dotted top-level", []string{"logs.status", "--version"}, CodeUnknownCommand, "command", "logs.status", 1},
			{"version command unknown flag", []string{"version", "--bogus"}, CodeUnknownFlag, "option", "--bogus", 2},
			{"version command invalid bool", []string{"version", "--json=true"}, CodeInvalidArgument, "option", "--json", 2},
			{"unknown flag before version", []string{"--bogus", "--version", "logs", "status"}, CodeUnknownFlag, "option", "--bogus", 1},
			{"help command unknown flag", []string{"help", "logs.show", "--bogus"}, CodeUnknownFlag, "option", "--bogus", 3},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, tc.wantCode, ExitUsage)
				if err.Details[tc.wantKey] != tc.wantVal {
					t.Fatalf("details[%q] = %#v, want %#v", tc.wantKey, err.Details[tc.wantKey], tc.wantVal)
				}
				extraLogsRequireIntDetail(t, err, "argument_index", tc.wantIdx)
			})
		}
	})
}

func TestLogsExtraOptionsForCommandAndApplicability(t *testing.T) {
	t.Run("OptionsForCommand exact ordered list", func(t *testing.T) {
		for _, sub := range extraLogsSubcommands {
			command := "logs." + sub
			opts := OptionsForCommand(command)
			got := extraLogsOptionNames(opts)
			want := extraLogsAllowedOptionNames(sub)
			if !equalStrings(got, want) {
				t.Fatalf("OptionsForCommand(%q) = %v, want %v", command, got, want)
			}
			for _, spec := range opts {
				if spec.Description == "" || spec.Name == "" {
					t.Fatalf("OptionsForCommand(%q) returned incomplete spec %+v", command, spec)
				}
			}
		}
		if got := OptionsForCommand("logs"); got != nil {
			t.Fatalf("OptionsForCommand(logs) = %+v, want nil", got)
		}
		if got := OptionsForCommand("logs.bogus"); got != nil {
			t.Fatalf("OptionsForCommand(logs.bogus) = %+v, want nil", got)
		}
		if got := OptionsForCommand(""); got != nil {
			t.Fatalf("OptionsForCommand(empty) = %+v, want nil", got)
		}
	})

	t.Run("ApplicabilityOf matrix for logs", func(t *testing.T) {
		for _, sub := range extraLogsSubcommands {
			allowed := map[string]bool{}
			for _, name := range extraLogsAllowedOptionNames(sub) {
				allowed[name] = true
			}
			command := "logs." + sub
			for _, spec := range AllOptions() {
				got, known := ApplicabilityOf(spec.Name, command)
				if !known {
					t.Fatalf("ApplicabilityOf(%q, %q) known=false", spec.Name, command)
				}
				want := ApplicabilityUnsupported
				if allowed[spec.Name] {
					want = ApplicabilityAllowed
				}
				if got != want {
					t.Fatalf("ApplicabilityOf(%q, %q) = %v, want %v", spec.Name, command, got, want)
				}
			}
			if a, known := ApplicabilityOf("--bogus", command); known || a != ApplicabilityUnknown {
				t.Fatalf("ApplicabilityOf(--bogus, %q) = %v known=%v", command, a, known)
			}
			if a, known := ApplicabilityOf("--dry-run", "logs"); known || a != ApplicabilityUnknown {
				t.Fatalf("ApplicabilityOf(--dry-run, logs) = %v known=%v", a, known)
			}
		}
		for _, name := range []string{"--dry-run", "--yes", "--config", "--no-config", "--profile", "--offline", "--root", "--source", "--plan-digest", "--kind", "--fingerprint", "--allowed-origin", "--key-file", "--commit", "--allow-network", "--checkpoint", "--quarantine", "--release-pins", "--cache-maintenance", "--acknowledge-operation", "--resolution"} {
			if a, known := ApplicabilityOf(name, "logs.bogus"); known || a != ApplicabilityUnknown {
				t.Fatalf("ApplicabilityOf(%q, logs.bogus) = %v known=%v", name, a, known)
			}
		}
	})

	t.Run("group and root common option constraints", func(t *testing.T) {
		group, ok := LookupGroup("logs")
		if !ok {
			t.Fatal("LookupGroup(logs) not found")
		}
		groupCommon := groupCommonOptions(group.Name)
		if got, want := extraLogsOptionNames(groupCommon), extraLogsCommonOptionNames(); !equalStrings(got, want) {
			t.Fatalf("groupCommonOptions(logs) = %v, want %v", got, want)
		}
		for _, spec := range groupCommon {
			if spec.Name == "--dry-run" {
				t.Fatal("logs group common options must not include --dry-run")
			}
			for _, sub := range extraLogsSubcommands {
				a, known := ApplicabilityOf(spec.Name, "logs."+sub)
				if !known || a != ApplicabilityAllowed {
					t.Fatalf("group common option %s on logs.%s = %v known=%v", spec.Name, sub, a, known)
				}
			}
		}
		for _, name := range []string{"--config", "--no-config", "--profile", "--offline", "--root", "--source", "--dry-run", "--yes", "--plan-digest", "--kind", "--fingerprint", "--allowed-origin", "--key-file", "--commit", "--allow-network", "--checkpoint", "--quarantine", "--release-pins", "--cache-maintenance", "--acknowledge-operation", "--resolution"} {
			if containsOptionNamed(groupCommon, name) {
				t.Fatalf("logs group common options unexpectedly include %s", name)
			}
		}

		rootCommon := rootCommonOptions()
		if got, want := extraLogsOptionNames(rootCommon), []string{
			"--help", "--version", "--json", "--color", "--no-color",
			"--quiet", "--verbose", "--no-input", "--config", "--no-config",
			"--profile", "--offline", "--root",
		}; !equalStrings(got, want) {
			t.Fatalf("rootCommonOptions() = %v, want %v", got, want)
		}
		for _, name := range []string{"--dry-run", "--yes", "--plan-digest", "--source", "--kind", "--fingerprint", "--allowed-origin", "--key-file", "--commit", "--allow-network", "--checkpoint", "--quarantine", "--release-pins", "--cache-maintenance", "--acknowledge-operation", "--resolution"} {
			if containsOptionNamed(rootCommon, name) {
				t.Fatalf("root common options unexpectedly include %s", name)
			}
		}
	})

	t.Run("option metadata sanity for logs options", func(t *testing.T) {
		dryRun, ok := LookupOption("--dry-run")
		if !ok {
			t.Fatal("LookupOption(--dry-run) not found")
		}
		if dryRun.Arity != OptionFlag || dryRun.Repeatable {
			t.Fatalf("--dry-run metadata = %+v, want non-repeatable flag", dryRun)
		}
		help, ok := LookupOption("-h")
		if !ok || help.Name != "--help" || help.Arity != OptionFlag {
			t.Fatalf("LookupOption(-h) = %+v ok=%v", help, ok)
		}
		for _, name := range []string{"--json", "--color", "--no-color", "--quiet", "--verbose", "--no-input", "--dry-run"} {
			spec, ok := LookupOption(name)
			if !ok {
				t.Fatalf("LookupOption(%q) not found", name)
			}
			if spec.Repeatable {
				t.Fatalf("logs option %q must be single-occurrence", name)
			}
		}
	})
}

func TestLogsExtraParserEuidAgnostic(t *testing.T) {
	// cliargs is a pure argv parser. The euid-0 refusal is an application
	// policy gate (policy.root_execution_denied) applied after usage parsing,
	// so parser outcomes must be identical for euid 0 and non-root callers.
	euid := os.Geteuid()
	t.Logf("running logs parser euid checks with euid=%d", euid)

	accepted := []struct {
		argv []string
		want string
	}{
		{[]string{"logs", "status"}, "logs.status"},
		{[]string{"logs", "show"}, "logs.show"},
		{[]string{"logs", "purge"}, "logs.purge"},
		{[]string{"logs", "purge", "--dry-run"}, "logs.purge"},
		{[]string{"logs", "status", "--json"}, "logs.status"},
		{[]string{"logs", "show", "--no-input"}, "logs.show"},
	}
	for _, tc := range accepted {
		res, err := Parse(tc.argv)
		if err != nil {
			t.Fatalf("euid=%d Parse(%q) unexpected error: %s: %s", euid, tc.argv, err.Code, err.Message)
		}
		if res.Command != tc.want || res.Outcome != OutcomeExecute {
			t.Fatalf("euid=%d Parse(%q) = %+v, want execute %s (no parser-level euid gate)", euid, tc.argv, res, tc.want)
		}
	}

	// Parser-level usage classification is independent of euid, including the
	// operand case that the application later rejects (after the euid gate).
	usageCases := []struct {
		argv     []string
		wantCode string
		wantExit int
	}{
		{[]string{"logs"}, CodeMissingArgument, ExitUsage},
		{[]string{"logs", "bogus"}, CodeUnknownCommand, ExitUsage},
		{[]string{"logs", "status", "--offline"}, CodeUnsupportedFlag, ExitUsage},
		{[]string{"logs", "status", "--kind", "pacman-repo"}, CodeUnsupportedFlag, ExitUsage},
		{[]string{"logs", "purge", "--yes"}, CodeUnsupportedFlag, ExitUsage},
	}
	for _, tc := range usageCases {
		_, err := parseMustErr(t, tc.argv, tc.wantCode, tc.wantExit)
		if err.ExitCode == ExitPolicy {
			t.Fatalf("euid=%d Parse(%q) returned policy error %s; parser must be euid-agnostic", euid, tc.argv, err.Code)
		}
	}

	// Operands are preserved rather than rejected at the parser layer for any
	// euid; rejection happens after the application euid gate.
	res := parseMustOK(t, []string{"logs", "status", "extra", "--", "--dry-run"})
	if res.Command != "logs.status" || res.Outcome != OutcomeExecute ||
		!equalStrings(res.Operands, []string{"extra", "--dry-run"}) || !res.Terminated {
		t.Fatalf("euid=%d operand parse result = %+v", euid, res)
	}
	if res.Options.DryRun {
		t.Fatalf("euid=%d --dry-run after terminator was parsed as an option: %+v", euid, res.Options)
	}

	// --root is rejected as an inapplicable flag, never as an euid/privilege
	// policy error, regardless of the caller's effective uid.
	_, err := parseMustErr(t, []string{"logs", "status", "--root", "/mnt"}, CodeUnsupportedFlag, ExitUsage)
	if err.ExitCode == ExitPolicy || err.Code == CodePolicySourceUnsupported {
		t.Fatalf("euid=%d Parse(logs status --root /mnt) unexpectedly returned policy error: %+v", euid, err)
	}
}
