package cliargs

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const (
	indepPlanDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func indepParseOK(t *testing.T, argv []string) *Result {
	t.Helper()
	res, err := Parse(argv)
	if err != nil {
		t.Fatalf("Parse(%q) unexpected error: code=%s exit=%d message=%q hint=%q details=%#v", argv, err.Code, err.ExitCode, err.Message, err.Hint, err.Details)
	}
	if res == nil {
		t.Fatalf("Parse(%q) returned nil result", argv)
	}
	return res
}

func indepParseErr(t *testing.T, argv []string, wantCode string, wantExit int) (*Result, *Error) {
	t.Helper()
	res, err := Parse(argv)
	if err == nil {
		t.Fatalf("Parse(%q) expected error %s (exit %d), got success outcome=%q command=%q", argv, wantCode, wantExit, res.Outcome, res.Command)
	}
	if res == nil {
		t.Fatalf("Parse(%q) returned nil result on error", argv)
	}
	if err.Code != wantCode {
		t.Fatalf("Parse(%q) code = %q, want %q (message=%q hint=%q details=%#v)", argv, err.Code, wantCode, err.Message, err.Hint, err.Details)
	}
	if err.ExitCode != wantExit {
		t.Fatalf("Parse(%q) exit = %d, want %d (code=%q)", argv, err.ExitCode, wantExit, err.Code)
	}
	if err.Message == "" {
		t.Fatalf("Parse(%q) error message is empty", argv)
	}
	if err.Details == nil {
		t.Fatalf("Parse(%q) error details is nil", argv)
	}
	return res, err
}

func indepIntDetail(t *testing.T, err *Error, key string, want int) {
	t.Helper()
	got, ok := err.Details[key].(int)
	if !ok || got != want {
		t.Fatalf("details[%q] = %#v, want int %d (details=%#v)", key, err.Details[key], want, err.Details)
	}
}

func indepDetailsEqual(t *testing.T, err *Error, want map[string]any) {
	t.Helper()
	if !reflect.DeepEqual(err.Details, want) {
		t.Fatalf("details = %#v, want %#v", err.Details, want)
	}
}

func indepStringsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func indepOptionNames(specs []OptionSpec) []string {
	out := make([]string, 0, len(specs))
	for _, spec := range specs {
		out = append(out, spec.Name)
	}
	return out
}

func indepOrphanOptionNames() []string {
	return []string{"--orphans", "--include-foreign", "--include-optional", "--keep"}
}

func TestIndependentOrphansOptionMetadataAndApplicability(t *testing.T) {
	t.Run("exact metadata arity repeatability and no aliases", func(t *testing.T) {
		options := AllOptions()
		if len(options) != 33 {
			t.Fatalf("AllOptions() length = %d, want 33 (29 baseline + 4 v0.5 options)", len(options))
		}

		want := []struct {
			name          string
			arity         OptionArity
			repeatable    bool
			valueName     string
			rejectDash    bool
			descFragments []string
		}{
			{"--orphans", OptionFlag, false, "", false, []string{"protected-root", "orphan", "zero operands"}},
			{"--include-foreign", OptionFlag, false, "", false, []string{"foreign", "orphan-only opt-in", "requires --orphans"}},
			{"--include-optional", OptionFlag, false, "", false, []string{"optional", "orphan-only opt-in", "requires --orphans"}},
			{"--keep", OptionValue, true, "<pkg>", true, []string{"installed", "repeatable", "orphan-only", "requires --orphans"}},
		}

		seen := map[string]int{}
		for _, spec := range options {
			seen[spec.Name]++
		}
		for _, w := range want {
			if seen[w.name] != 1 {
				t.Fatalf("AllOptions() contains %s %d times, want exactly once", w.name, seen[w.name])
			}
			spec, ok := LookupOption(w.name)
			if !ok {
				t.Fatalf("LookupOption(%q) not found", w.name)
			}
			if spec.Name != w.name || spec.Short != "" {
				t.Fatalf("option %q name=%q short=%q, want long name with no alias", w.name, spec.Name, spec.Short)
			}
			if spec.Arity != w.arity {
				t.Fatalf("option %q arity = %v, want %v", w.name, spec.Arity, w.arity)
			}
			if spec.Repeatable != w.repeatable {
				t.Fatalf("option %q repeatable = %v, want %v", w.name, spec.Repeatable, w.repeatable)
			}
			if spec.ValueName != w.valueName {
				t.Fatalf("option %q ValueName = %q, want %q", w.name, spec.ValueName, w.valueName)
			}
			if spec.RejectLeadingDash != w.rejectDash {
				t.Fatalf("option %q RejectLeadingDash = %v, want %v", w.name, spec.RejectLeadingDash, w.rejectDash)
			}
			for _, frag := range w.descFragments {
				if !strings.Contains(spec.Description, frag) {
					t.Fatalf("option %q description %q missing %q", w.name, spec.Description, frag)
				}
			}
			if _, ok := LookupOption(strings.ToUpper(w.name)); ok {
				t.Fatalf("LookupOption(%q) unexpectedly found uppercase alias", strings.ToUpper(w.name))
			}
		}
	})

	t.Run("applicability matrix across every command including help and version", func(t *testing.T) {
		commands := AllCommands()
		if len(commands) != 27 {
			t.Fatalf("AllCommands() length = %d, want 27 (no new v0.5 command)", len(commands))
		}
		sawHelp, sawVersion, sawRemove := false, false, false
		for _, cmd := range commands {
			switch cmd.Dotted {
			case "help":
				sawHelp = true
			case "version":
				sawVersion = true
			case "remove":
				sawRemove = true
			}
			for _, opt := range indepOrphanOptionNames() {
				got, known := ApplicabilityOf(opt, cmd.Dotted)
				if !known {
					t.Fatalf("ApplicabilityOf(%q, %q) known = false", opt, cmd.Dotted)
				}
				want := ApplicabilityUnsupported
				switch cmd.Dotted {
				case "remove":
					want = ApplicabilityAllowed
				case "help", "version":
					want = ApplicabilityIgnored
				}
				if got != want {
					t.Fatalf("ApplicabilityOf(%q, %q) = %s, want %s", opt, cmd.Dotted, got, want)
				}
			}
		}
		if !sawHelp || !sawVersion || !sawRemove {
			t.Fatalf("AllCommands() missing required commands help=%v version=%v remove=%v", sawHelp, sawVersion, sawRemove)
		}
		if _, ok := LookupCommand([]string{"orphans"}); ok {
			t.Fatal("LookupCommand([orphans]) unexpectedly found a top-level orphan command")
		}
		if _, ok := LookupCommand([]string{"remove", "orphans"}); ok {
			t.Fatal("LookupCommand([remove orphans]) unexpectedly found an orphan subcommand")
		}
		if _, ok := LookupGroup("orphans"); ok {
			t.Fatal("LookupGroup(orphans) unexpectedly found an orphan group")
		}
		if _, known := ApplicabilityOf("--orphans", "not.a.command"); known {
			t.Fatal("ApplicabilityOf with unknown command should report known=false")
		}
	})

	t.Run("OptionsForCommand includes orphan options only on remove", func(t *testing.T) {
		removeNames := indepOptionNames(OptionsForCommand("remove"))
		wantRemove := []string{
			"--help", "--version", "--json", "--color", "--no-color",
			"--quiet", "--verbose", "--no-input", "--config", "--no-config", "--profile",
			"--offline", "--root", "--dry-run", "--yes", "--plan-digest",
			"--orphans", "--include-foreign", "--include-optional", "--keep", "--source",
		}
		if !indepStringsEqual(removeNames, wantRemove) {
			t.Fatalf("OptionsForCommand(remove) = %q, want %q", removeNames, wantRemove)
		}
		for _, cmd := range AllCommands() {
			if cmd.Dotted == "remove" {
				continue
			}
			names := indepOptionNames(OptionsForCommand(cmd.Dotted))
			for _, opt := range indepOrphanOptionNames() {
				for _, got := range names {
					if got == opt {
						t.Fatalf("OptionsForCommand(%q) unexpectedly includes %s", cmd.Dotted, opt)
					}
				}
			}
		}
	})

	t.Run("parse behavior for all four options on every command", func(t *testing.T) {
		newOptions := []struct {
			name     string
			tokens   []string
			orphans  bool
			foreign  bool
			optional bool
			keep     []string
		}{
			{"--orphans", []string{"--orphans"}, true, false, false, nil},
			{"--include-foreign", []string{"--include-foreign"}, true, true, false, nil},
			{"--include-optional", []string{"--include-optional"}, true, false, true, nil},
			{"--keep", []string{"--keep", "pkg"}, true, false, false, []string{"pkg"}},
		}
		for _, cmd := range AllCommands() {
			base := append([]string(nil), cmd.Path...)
			for _, opt := range newOptions {
				for _, before := range []bool{true, false} {
					placement := "after"
					if before {
						placement = "before"
					}
					t.Run(cmd.Dotted+"/"+opt.name+"/"+placement, func(t *testing.T) {
						var argv []string
						if before {
							argv = append(argv, opt.tokens...)
							argv = append(argv, base...)
						} else {
							argv = append(argv, base...)
							argv = append(argv, opt.tokens...)
						}

						switch cmd.Dotted {
						case "remove":
							if opt.name != "--orphans" {
								// The opt-in/keep options require --orphans.
								if before {
									argv = append([]string{"--orphans"}, argv...)
								} else {
									argv = append(argv, "--orphans")
								}
							}
							res := indepParseOK(t, argv)
							if res.Outcome != OutcomeExecute || res.Command != "remove" {
								t.Fatalf("Parse(%q) = outcome=%q command=%q, want execute remove", argv, res.Outcome, res.Command)
							}
							if res.Options.Orphans != opt.orphans ||
								res.Options.IncludeForeign != opt.foreign ||
								res.Options.IncludeOptional != opt.optional ||
								!indepStringsEqual(res.Options.Keep, opt.keep) {
								t.Fatalf("Parse(%q) options = %+v, want orphans=%v foreign=%v optional=%v keep=%q",
									argv, res.Options, opt.orphans, opt.foreign, opt.optional, opt.keep)
							}
						case "help":
							res := indepParseOK(t, argv)
							if res.Outcome != OutcomeHelp || res.Help == nil || res.Help.Topic != "pscku" {
								t.Fatalf("Parse(%q) = outcome=%q help=%+v, want root help (ignored option)", argv, res.Outcome, res.Help)
							}
							if res.Command != "help" {
								t.Fatalf("Parse(%q) command = %q, want help", argv, res.Command)
							}
						case "version":
							res := indepParseOK(t, argv)
							if res.Outcome != OutcomeVersion {
								t.Fatalf("Parse(%q) outcome = %q, want version (ignored option)", argv, res.Outcome)
							}
							if res.Command != "version" {
								t.Fatalf("Parse(%q) command = %q, want version", argv, res.Command)
							}
						default:
							wantArgIndex := len(base) + 1
							if before {
								wantArgIndex = 1
							}
							res, err := indepParseErr(t, argv, CodeUnsupportedFlag, ExitUsage)
							if res.Command != cmd.Dotted {
								t.Fatalf("Parse(%q) command = %q, want %q", argv, res.Command, cmd.Dotted)
							}
							indepDetailsEqual(t, err, map[string]any{
								"command":        cmd.Dotted,
								"option":         opt.name,
								"argument_index": wantArgIndex,
							})
						}
					})
				}
			}
		}
	})
}

func TestIndependentOrphansHelpContract(t *testing.T) {
	const (
		usageOrdinary = "pscku remove <pkg>... [options]"
		usageOrphans  = "pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options]"
	)

	t.Run("remove help via every documented form", func(t *testing.T) {
		forms := [][]string{
			{"help", "remove"},
			{"remove", "--help"},
			{"remove", "-h"},
			{"--orphans", "remove", "--help"},
			{"remove", "--orphans", "--keep", "foo", "--help"},
			{"--help", "remove"},
			{"remove", "--orphans", "--root", "/mnt/target", "--help"},
			{"help", "remove", "--orphans", "--include-foreign"},
		}
		var canonical string
		for _, argv := range forms {
			res := indepParseOK(t, argv)
			if res.Outcome != OutcomeHelp || res.Help == nil {
				t.Fatalf("Parse(%q) = outcome=%q help=%+v, want help", argv, res.Outcome, res.Help)
			}
			if res.Help.Topic != "remove" || res.Help.Kind != HelpCommand || !indepStringsEqual(res.Help.Path, []string{"remove"}) {
				t.Fatalf("Parse(%q) help = topic:%q kind:%q path:%q, want remove command", argv, res.Help.Topic, res.Help.Kind, res.Help.Path)
			}
			text := res.Help.Text
			if canonical == "" {
				canonical = text
			} else if text != canonical {
				t.Fatalf("Parse(%q) help text differs from canonical remove help", argv)
			}
			if !strings.Contains(text, "Usage:\n  "+usageOrdinary+"\n  "+usageOrphans+"\n") {
				t.Fatalf("Parse(%q) remove help missing both exact usage lines:\n%s", argv, text)
			}
			for _, fragment := range []string{
				"protected-root orphan cleanup mode",
				"zero operands",
				"orphan-only opt-in",
				"repeatable orphan-only",
				"requires --orphans",
				"read-only preview",
				"--orphans",
				"--include-foreign",
				"--include-optional",
				"--keep <pkg> (repeatable)",
			} {
				if !strings.Contains(text, fragment) {
					t.Fatalf("Parse(%q) remove help missing %q:\n%s", argv, fragment, text)
				}
			}
			for _, forbidden := range []string{
				"--recursive", "--no-save", "--noconfirm", "--nosave", "--nodeps",
				"--dbonly", "--noscriptlet", "-Rns",
			} {
				if strings.Contains(text, forbidden) {
					t.Fatalf("Parse(%q) remove help advertises forbidden flag %q:\n%s", argv, forbidden, text)
				}
			}
		}
		topic, err := ResolveHelp([]string{"remove"})
		if err != nil {
			t.Fatalf("ResolveHelp(remove) unexpected error: %v", err)
		}
		if topic.Topic != "remove" || topic.Kind != HelpCommand || topic.Text != canonical {
			t.Fatalf("ResolveHelp(remove) = topic:%q kind:%q textMatches=%v", topic.Topic, topic.Kind, topic.Text == canonical)
		}
	})

	t.Run("help json request flag preserved", func(t *testing.T) {
		for _, argv := range [][]string{
			{"--json", "remove", "--help"},
			{"remove", "--orphans", "--help", "--json"},
			{"help", "--json", "remove"},
		} {
			res := indepParseOK(t, argv)
			if res.Outcome != OutcomeHelp || res.Help == nil || res.Help.Topic != "remove" {
				t.Fatalf("Parse(%q) = outcome=%q help=%+v, want remove help", argv, res.Outcome, res.Help)
			}
			if !res.Options.JSON || !res.JSONRequested() {
				t.Fatalf("Parse(%q) JSON flags = %v/%v, want true", argv, res.Options.JSON, res.JSONRequested())
			}
		}
	})

	t.Run("root help order and no new top-level surface", func(t *testing.T) {
		wantOrder := []string{
			"search", "info", "install", "remove", "upgrade", "upgradeable", "list",
			"source", "aur", "cache", "logs", "repair", "doctor", "version", "help",
		}
		res := indepParseOK(t, []string{"--help"})
		if res.Outcome != OutcomeHelp || res.Help == nil || res.Help.Kind != HelpRoot || res.Help.Topic != "pscku" {
			t.Fatalf("Parse(--help) = outcome=%q help=%+v, want root help", res.Outcome, res.Help)
		}
		text := res.Help.Text
		var order []string
		removeLines := 0
		for _, raw := range strings.Split(text, "\n") {
			line := strings.TrimSpace(raw)
			if strings.HasPrefix(line, "remove ") {
				removeLines++
			}
			for _, name := range wantOrder {
				if strings.HasPrefix(line, name+" ") {
					order = append(order, name)
					break
				}
			}
		}
		if !indepStringsEqual(order, wantOrder) {
			t.Fatalf("root help command order = %q, want %q\n%s", order, wantOrder, text)
		}
		if removeLines != 1 {
			t.Fatalf("root help remove lines = %d, want exactly 1\n%s", removeLines, text)
		}
		if strings.Contains(text, "orphans") {
			t.Fatalf("root help advertises an orphans command/option:\n%s", text)
		}
		for _, opt := range indepOrphanOptionNames() {
			if strings.Contains(text, opt) {
				t.Fatalf("root help unexpectedly advertises %s:\n%s", opt, text)
			}
		}
		if topic, err := ResolveHelp(nil); err != nil || topic.Kind != HelpRoot || topic.Text != text {
			t.Fatalf("ResolveHelp(nil) = %+v err=%v, want matching root help", topic, err)
		}
	})

	t.Run("group help does not advertise orphan options", func(t *testing.T) {
		for _, group := range []string{"source", "aur", "cache", "logs"} {
			topic, err := ResolveHelp([]string{group})
			if err != nil {
				t.Fatalf("ResolveHelp(%q) error: %v", group, err)
			}
			if topic.Kind != HelpGroup || topic.Topic != group {
				t.Fatalf("ResolveHelp(%q) = kind:%q topic:%q", group, topic.Kind, topic.Topic)
			}
			for _, opt := range indepOrphanOptionNames() {
				if strings.Contains(topic.Text, opt) {
					t.Fatalf("group %s help advertises %s:\n%s", group, opt, topic.Text)
				}
			}
		}
	})
}

func TestIndependentOrphansPlacementTerminatorAndValueErrors(t *testing.T) {
	t.Run("placement and terminator success cases", func(t *testing.T) {
		cases := []struct {
			name       string
			argv       []string
			orphans    bool
			foreign    bool
			optional   bool
			keep       []string
			operands   []string
			opIndexes  []int
			terminated bool
		}{
			{"minimal", []string{"remove", "--orphans"}, true, false, false, nil, nil, nil, false},
			{"all flags before command", []string{"--include-foreign", "--include-optional", "--orphans", "remove"}, true, true, true, nil, nil, nil, false},
			{"interleaved around command", []string{"--keep=pre", "remove", "--include-foreign", "--orphans", "--keep", "post", "--include-optional"}, true, true, true, []string{"pre", "post"}, nil, nil, false},
			{"terminator after orphans", []string{"remove", "--orphans", "--"}, true, false, false, nil, nil, nil, true},
			{"terminator hides options", []string{"remove", "--orphans", "--", "--keep", "foo", "--include-foreign"}, true, false, false, nil, []string{"--keep", "foo", "--include-foreign"}, []int{4, 5, 6}, true},
			{"terminator hides duplicate orphans", []string{"remove", "--orphans", "--", "--orphans"}, true, false, false, nil, []string{"--orphans"}, []int{4}, true},
			{"terminator makes orphans operand", []string{"remove", "--", "--orphans"}, false, false, false, nil, []string{"--orphans"}, []int{3}, true},
			{"terminator makes all tokens operands", []string{"remove", "--", "--orphans", "--include-foreign", "--keep", "foo"}, false, false, false, nil, []string{"--orphans", "--include-foreign", "--keep", "foo"}, []int{3, 4, 5, 6}, true},
			{"terminator before command", []string{"--", "remove", "--orphans"}, false, false, false, nil, []string{"--orphans"}, []int{3}, true},
			{"operand allowed at parse layer", []string{"remove", "--orphans", "pkgA", "pkgB"}, true, false, false, nil, []string{"pkgA", "pkgB"}, []int{3, 4}, false},
			{"options between operands", []string{"--dry-run", "remove", "first", "--orphans", "second"}, true, false, false, nil, []string{"first", "second"}, []int{3, 5}, false},
			{"duplicate keep values retained raw", []string{"remove", "--orphans", "--keep", "dup", "--keep=dup"}, true, false, false, []string{"dup", "dup"}, nil, nil, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := indepParseOK(t, tc.argv)
				if res.Outcome != OutcomeExecute || res.Command != "remove" || res.CommandPath == nil || res.CommandPath[0] != "remove" {
					t.Fatalf("Parse(%q) = outcome=%q command=%q path=%q", tc.argv, res.Outcome, res.Command, res.CommandPath)
				}
				o := res.Options
				if o.Orphans != tc.orphans || o.IncludeForeign != tc.foreign || o.IncludeOptional != tc.optional {
					t.Fatalf("Parse(%q) options = %+v, want orphans=%v foreign=%v optional=%v", tc.argv, o, tc.orphans, tc.foreign, tc.optional)
				}
				if !indepStringsEqual(o.Keep, tc.keep) {
					t.Fatalf("Parse(%q) Keep = %q, want %q", tc.argv, o.Keep, tc.keep)
				}
				if len(o.KeepArguments) != len(tc.keep) {
					t.Fatalf("Parse(%q) KeepArguments = %+v, want %d entries", tc.argv, o.KeepArguments, len(tc.keep))
				}
				if !indepStringsEqual(res.Operands, tc.operands) {
					t.Fatalf("Parse(%q) Operands = %q, want %q", tc.argv, res.Operands, tc.operands)
				}
				if !reflect.DeepEqual(res.OperandIndexes, tc.opIndexes) {
					t.Fatalf("Parse(%q) OperandIndexes = %v, want %v", tc.argv, res.OperandIndexes, tc.opIndexes)
				}
				if res.Terminated != tc.terminated {
					t.Fatalf("Parse(%q) Terminated = %v, want %v", tc.argv, res.Terminated, tc.terminated)
				}
			})
		}
	})

	t.Run("missing and invalid value syntax errors", func(t *testing.T) {
		cases := []struct {
			name       string
			argv       []string
			code       string
			option     string
			argIndex   int
			rawSecret  string
			checkNoRaw bool
		}{
			{"keep separate leading dash", []string{"remove", "--orphans", "--keep", "-x"}, CodeMissingArgument, "--keep", 3, "", false},
			{"keep separate lone dash", []string{"remove", "--orphans", "--keep", "-"}, CodeMissingArgument, "--keep", 3, "", false},
			{"keep missing at end", []string{"remove", "--orphans", "--keep"}, CodeMissingArgument, "--keep", 3, "", false},
			{"keep followed by option", []string{"remove", "--orphans", "--keep", "--dry-run"}, CodeMissingArgument, "--keep", 3, "", false},
			{"keep followed by terminator", []string{"remove", "--orphans", "--keep", "--"}, CodeMissingArgument, "--keep", 3, "", false},
			{"keep attached empty", []string{"remove", "--orphans", "--keep="}, CodeInvalidArgument, "--keep", 3, "", false},
			{"keep separate empty", []string{"remove", "--orphans", "--keep", ""}, CodeInvalidArgument, "--keep", 3, "", false},
			{"keep separate tab", []string{"remove", "--orphans", "--keep", "secret\tvalue"}, CodeInvalidArgument, "--keep", 3, "secret\tvalue", true},
			{"keep attached newline", []string{"remove", "--orphans", "--keep=secret\nvalue"}, CodeInvalidArgument, "--keep", 3, "secret\nvalue", true},
			{"keep separate NUL", []string{"remove", "--orphans", "--keep", "secret\x00value"}, CodeInvalidArgument, "--keep", 3, "secret\x00value", true},
			{"keep attached ESC", []string{"remove", "--orphans", "--keep=secret\x1bvalue"}, CodeInvalidArgument, "--keep", 3, "secret\x1bvalue", true},
			{"keep attached DEL", []string{"remove", "--orphans", "--keep=secret\x7fvalue"}, CodeInvalidArgument, "--keep", 3, "secret\x7fvalue", true},
			{"keep separate C0", []string{"remove", "--orphans", "--keep", "secret\x01value"}, CodeInvalidArgument, "--keep", 3, "secret\x01value", true},
			{"orphans boolean value", []string{"remove", "--orphans=true"}, CodeInvalidArgument, "--orphans", 2, "", false},
			{"orphans boolean empty", []string{"remove", "--orphans="}, CodeInvalidArgument, "--orphans", 2, "", false},
			{"include-foreign boolean value", []string{"remove", "--orphans", "--include-foreign=1"}, CodeInvalidArgument, "--include-foreign", 3, "", false},
			{"include-optional boolean value", []string{"remove", "--orphans", "--include-optional=false"}, CodeInvalidArgument, "--include-optional", 3, "", false},
			{"include-foreign boolean empty", []string{"remove", "--orphans", "--include-foreign="}, CodeInvalidArgument, "--include-foreign", 3, "", false},
			{"include-foreign boolean before command", []string{"--include-foreign=true", "remove", "--orphans"}, CodeInvalidArgument, "--include-foreign", 1, "", false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := indepParseErr(t, tc.argv, tc.code, ExitUsage)
				if err.Details["option"] != tc.option {
					t.Fatalf("details option = %#v, want %q", err.Details["option"], tc.option)
				}
				indepIntDetail(t, err, "argument_index", tc.argIndex)
				if len(err.Details) != 2 {
					t.Fatalf("details = %#v, want bounded option/argument_index only", err.Details)
				}
				if tc.checkNoRaw {
					for _, s := range []string{err.Message, err.Hint, fmt.Sprint(err.Details)} {
						if strings.Contains(s, tc.rawSecret) || strings.Contains(s, "secret") {
							t.Fatalf("error leaked raw keep value %q in %q", tc.rawSecret, s)
						}
					}
				}
			})
		}
	})
}

func TestIndependentOrphansKeepRawPreservationAndCaps(t *testing.T) {
	t.Run("raw values malformed names duplicates and indexes preserved", func(t *testing.T) {
		value255 := strings.Repeat("a", 255)
		value256 := strings.Repeat("b", 256)
		argv := []string{
			"--keep=early",      // 1
			"remove",            // 2
			"--orphans",         // 3
			"--include-foreign", // 4
			"--keep",            // 5
			"late",              // 6
			"--keep=dup",        // 7
			"--keep=early",      // 8
			"--keep=-x",         // 9
			"--keep=.hidden",    // 10
			"--keep",            // 11
			"repo/pkg:1",        // 12
			"--keep",            // 13
			value255,            // 14
			"--keep",            // 15
			value256,            // 16
			"--keep=a=b",        // 17
		}
		res := indepParseOK(t, argv)
		if res.Outcome != OutcomeExecute || res.Command != "remove" {
			t.Fatalf("result = outcome:%q command:%q", res.Outcome, res.Command)
		}
		if !res.Options.Orphans || !res.Options.IncludeForeign || res.Options.IncludeOptional {
			t.Fatalf("options = %+v, want orphans+include-foreign only", res.Options)
		}
		wantKeep := []string{"early", "late", "dup", "early", "-x", ".hidden", "repo/pkg:1", value255, value256, "a=b"}
		if !indepStringsEqual(res.Options.Keep, wantKeep) {
			t.Fatalf("Keep = %q, want %q", res.Options.Keep, wantKeep)
		}
		wantArgs := []KeepArgument{
			{Value: "early", ValueIndex: 1, ArgumentIndex: 1, ValueArgumentIndex: 0},
			{Value: "late", ValueIndex: 2, ArgumentIndex: 5, ValueArgumentIndex: 6},
			{Value: "dup", ValueIndex: 3, ArgumentIndex: 7, ValueArgumentIndex: 0},
			{Value: "early", ValueIndex: 4, ArgumentIndex: 8, ValueArgumentIndex: 0},
			{Value: "-x", ValueIndex: 5, ArgumentIndex: 9, ValueArgumentIndex: 0},
			{Value: ".hidden", ValueIndex: 6, ArgumentIndex: 10, ValueArgumentIndex: 0},
			{Value: "repo/pkg:1", ValueIndex: 7, ArgumentIndex: 11, ValueArgumentIndex: 12},
			{Value: value255, ValueIndex: 8, ArgumentIndex: 13, ValueArgumentIndex: 14},
			{Value: value256, ValueIndex: 9, ArgumentIndex: 15, ValueArgumentIndex: 16},
			{Value: "a=b", ValueIndex: 10, ArgumentIndex: 17, ValueArgumentIndex: 0},
		}
		if len(res.Options.KeepArguments) != len(wantArgs) {
			t.Fatalf("KeepArguments length = %d, want %d", len(res.Options.KeepArguments), len(wantArgs))
		}
		for i := range wantArgs {
			if res.Options.KeepArguments[i] != wantArgs[i] {
				t.Fatalf("KeepArguments[%d] = %+v, want %+v", i, res.Options.KeepArguments[i], wantArgs[i])
			}
		}
		// The same metadata must be visible through Occurrences.
		keepOccurrence := 0
		for _, occ := range res.Options.Occurrences {
			if occ.Name != "--keep" {
				continue
			}
			want := wantArgs[keepOccurrence]
			if occ.Value != want.Value || occ.ArgumentIndex != want.ArgumentIndex ||
				occ.ValueIndex != want.ValueIndex || occ.ValueArgumentIndex != want.ValueArgumentIndex {
				t.Fatalf("--keep occurrence %d = %+v, want from %+v", keepOccurrence+1, occ, want)
			}
			keepOccurrence++
		}
		if keepOccurrence != len(wantArgs) {
			t.Fatalf("--keep occurrences = %d, want %d", keepOccurrence, len(wantArgs))
		}
	})

	t.Run("malformed attached values are left for step 9 validation", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			val  string
		}{
			{"leading dash", "-x"},
			{"leading dot", ".hidden"},
			{"bare dash pair", "--"},
			{"slash repo", "repo/pkg"},
			{"version constraint", "pkg=1.0"},
			{"group qualifier", "group/pkg"},
			{"oversize 256", strings.Repeat("z", 256)},
			{"separate equals", "a=b"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				res := indepParseOK(t, []string{"remove", "--orphans", "--keep=" + tc.val})
				if !indepStringsEqual(res.Options.Keep, []string{tc.val}) {
					t.Fatalf("Keep = %q, want raw %q preserved", res.Options.Keep, tc.val)
				}
				if len(res.Options.KeepArguments) != 1 || res.Options.KeepArguments[0].Value != tc.val ||
					res.Options.KeepArguments[0].ValueIndex != 1 || res.Options.KeepArguments[0].ArgumentIndex != 3 ||
					res.Options.KeepArguments[0].ValueArgumentIndex != 0 {
					t.Fatalf("KeepArguments = %+v, want raw occurrence metadata", res.Options.KeepArguments)
				}
			})
		}
	})

	t.Run("raw occurrence cap above 1024 not rejected by parser", func(t *testing.T) {
		argv := []string{"remove", "--orphans"}
		want := make([]string, 0, 1025)
		for i := 0; i < 1025; i++ {
			v := fmt.Sprintf("k%d", i%2)
			want = append(want, v)
			argv = append(argv, "--keep", v)
		}
		res := indepParseOK(t, argv)
		if len(res.Options.Keep) != 1025 || !indepStringsEqual(res.Options.Keep, want) {
			t.Fatalf("Keep count = %d, want 1025 raw occurrences preserved", len(res.Options.Keep))
		}
		if len(res.Options.KeepArguments) != 1025 {
			t.Fatalf("KeepArguments count = %d, want 1025", len(res.Options.KeepArguments))
		}
		first := res.Options.KeepArguments[0]
		if first.ValueIndex != 1 || first.ArgumentIndex != 3 || first.ValueArgumentIndex != 4 {
			t.Fatalf("first KeepArgument = %+v, want value_index=1 argument_index=3 value_argument_index=4", first)
		}
		last := res.Options.KeepArguments[1024]
		if last.ValueIndex != 1025 || last.ArgumentIndex != 2051 || last.ValueArgumentIndex != 2052 || last.Value != "k0" {
			t.Fatalf("last KeepArgument = %+v, want value_index=1025 argument_index=2051 value_argument_index=2052 value=k0", last)
		}
	})

	t.Run("raw byte cap above 65536 with one distinct value not rejected by parser", func(t *testing.T) {
		value := strings.Repeat("c", 255)
		argv := []string{"remove", "--orphans"}
		for i := 0; i < 258; i++ {
			argv = append(argv, "--keep="+value)
		}
		res := indepParseOK(t, argv)
		if len(res.Options.Keep) != 258 {
			t.Fatalf("Keep count = %d, want 258", len(res.Options.Keep))
		}
		total := 0
		for _, v := range res.Options.Keep {
			if v != value {
				t.Fatalf("Keep value changed from raw 255-byte value")
			}
			total += len(v)
		}
		if total != 65790 || total <= 65536 {
			t.Fatalf("raw keep byte sum = %d, want 65790 (> 65536 cap) preserved for step 9", total)
		}
		last := res.Options.KeepArguments[257]
		if last.ValueIndex != 258 || last.ArgumentIndex != 260 || last.ValueArgumentIndex != 0 {
			t.Fatalf("last KeepArgument = %+v, want value_index=258 argument_index=260 value_argument_index=0", last)
		}
	})

	t.Run("distinct keep cap above 256 not rejected by parser", func(t *testing.T) {
		argv := []string{"remove", "--orphans"}
		want := make([]string, 0, 257)
		for i := 0; i < 257; i++ {
			v := fmt.Sprintf("pkg%03d", i)
			want = append(want, v)
			argv = append(argv, "--keep="+v)
		}
		res := indepParseOK(t, argv)
		if len(res.Options.Keep) != 257 || !indepStringsEqual(res.Options.Keep, want) {
			t.Fatalf("Keep count = %d, want 257 distinct raw values preserved", len(res.Options.Keep))
		}
		if res.Options.KeepArguments[256].ValueIndex != 257 {
			t.Fatalf("last keep value_index = %d, want 257", res.Options.KeepArguments[256].ValueIndex)
		}
	})
}

func TestIndependentOrphansRootCombinationPrecedence(t *testing.T) {
	t.Run("root plus orphans rejected at applicability with exact details", func(t *testing.T) {
		cases := []struct {
			name   string
			argv   []string
			argIdx int
		}{
			{"after orphans", []string{"remove", "--orphans", "--root", "/mnt/target"}, 3},
			{"before orphans", []string{"remove", "--root", "/mnt/target", "--orphans"}, 2},
			{"before command", []string{"--root", "/mnt/target", "remove", "--orphans"}, 1},
			{"attached before command", []string{"--orphans", "--root=/mnt/target", "remove"}, 2},
			{"with dry-run", []string{"remove", "--dry-run", "--orphans", "--root", "/mnt/target"}, 4},
			{"with all mode flags", []string{"remove", "--orphans", "--include-foreign", "--include-optional", "--keep", "app", "--dry-run", "--yes", "--root", "/mnt/target"}, 9},
			{"host root slash valid value", []string{"remove", "--orphans", "--root", "/"}, 3},
			{"space path valid value", []string{"remove", "--orphans", "--root", "/mnt/alt root"}, 3},
			{"root before orphans before command", []string{"--root", "/mnt/target", "--orphans", "remove"}, 1},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := indepParseErr(t, tc.argv, CodeUnsupportedFlag, ExitUsage)
				if res.Command != "remove" {
					t.Fatalf("Parse(%q) result command = %q, want remove", tc.argv, res.Command)
				}
				indepDetailsEqual(t, err, map[string]any{
					"command":        "remove",
					"option":         "--root",
					"argument_index": tc.argIdx,
				})
			})
		}
	})

	t.Run("parser syntax missing and duplicate errors precede root applicability", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			code     string
			option   string
			argIndex int
		}{
			{"root missing value", []string{"remove", "--orphans", "--root"}, CodeMissingArgument, "--root", 3},
			{"root relative", []string{"remove", "--orphans", "--root", "relative"}, CodeInvalidArgument, "--root", 3},
			{"root attached relative", []string{"remove", "--orphans", "--root=relative"}, CodeInvalidArgument, "--root", 3},
			{"root control character", []string{"remove", "--orphans", "--root", "/mnt/\x00target"}, CodeInvalidArgument, "--root", 3},
			{"unknown flag after root", []string{"remove", "--orphans", "--root", "/mnt/target", "--bogus"}, CodeUnknownFlag, "--bogus", 5},
			{"unknown flag before root", []string{"--bogus", "remove", "--orphans", "--root", "/mnt/target"}, CodeUnknownFlag, "--bogus", 1},
			{"boolean value with root", []string{"remove", "--orphans", "--root", "/mnt/target", "--include-foreign=true"}, CodeInvalidArgument, "--include-foreign", 5},
			{"missing keep value with root", []string{"remove", "--orphans", "--root", "/mnt/target", "--keep", "-x"}, CodeMissingArgument, "--keep", 5},
			{"missing keep before root", []string{"remove", "--orphans", "--keep", "-x", "--root", "/mnt/target"}, CodeMissingArgument, "--keep", 3},
			{"duplicate root", []string{"remove", "--orphans", "--root", "/a", "--root", "/b"}, CodeConflict, "--root", 5},
			{"duplicate orphans with root", []string{"remove", "--orphans", "--root", "/a", "--orphans"}, CodeConflict, "--orphans", 5},
			{"duplicate include with root", []string{"remove", "--orphans", "--root", "/a", "--include-foreign", "--include-foreign"}, CodeConflict, "--include-foreign", 6},
			{"duplicate orphans before root", []string{"remove", "--orphans", "--orphans", "--root", "/a"}, CodeConflict, "--orphans", 3},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := indepParseErr(t, tc.argv, tc.code, ExitUsage)
				if err.Details["option"] != tc.option {
					t.Fatalf("details option = %#v, want %q", err.Details["option"], tc.option)
				}
				indepIntDetail(t, err, "argument_index", tc.argIndex)
			})
		}
	})

	t.Run("pre-config source and kind policy precedes root applicability", func(t *testing.T) {
		cases := []struct {
			name   string
			argv   []string
			option string
			key    string
			value  string
		}{
			{"source external before command", []string{"--source", "external", "remove", "--orphans", "--root", "/mnt/target"}, "--source", "source", "external"},
			{"source aur after root", []string{"remove", "--orphans", "--root", "/mnt/target", "--source", "aur"}, "--source", "source", "aur"},
			{"kind pacman-repo after root", []string{"remove", "--orphans", "--root", "/mnt/target", "--kind", "pacman-repo"}, "--kind", "kind", "pacman-repo"},
			{"kind pacman-repo attached", []string{"--kind=pacman-repo", "remove", "--orphans", "--root", "/mnt/target"}, "--kind", "kind", "pacman-repo"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := indepParseErr(t, tc.argv, CodePolicySourceUnsupported, ExitPolicy)
				if res.Command != "remove" {
					t.Fatalf("result command = %q, want remove", res.Command)
				}
				if err.Details["command"] != "remove" || err.Details["option"] != tc.option || err.Details[tc.key] != tc.value {
					t.Fatalf("details = %#v, want command=remove option=%s %s=%s", err.Details, tc.option, tc.key, tc.value)
				}
			})
		}
	})

	t.Run("conflict and unknown flag precedence over source policy", func(t *testing.T) {
		_, err := indepParseErr(t, []string{"--source", "external", "remove", "--orphans", "--orphans"}, CodeConflict, ExitUsage)
		if err.Details["option"] != "--orphans" {
			t.Fatalf("details option = %#v, want --orphans", err.Details["option"])
		}
		indepIntDetail(t, err, "argument_index", 5)

		_, err = indepParseErr(t, []string{"--source", "external", "remove", "--orphans", "--bogus"}, CodeUnknownFlag, ExitUsage)
		if err.Details["option"] != "--bogus" {
			t.Fatalf("details option = %#v, want --bogus", err.Details["option"])
		}
		indepIntDetail(t, err, "argument_index", 5)
	})

	t.Run("help and version ignore the root plus orphans combination", func(t *testing.T) {
		for _, tc := range []struct {
			argv []string
			want Outcome
		}{
			{[]string{"remove", "--orphans", "--root", "/mnt/target", "--help"}, OutcomeHelp},
			{[]string{"remove", "--orphans", "--root", "/mnt/target", "-h"}, OutcomeHelp},
			{[]string{"remove", "-h", "--orphans", "--root", "/mnt/target"}, OutcomeHelp},
			{[]string{"--orphans", "--root", "/mnt/target", "--version"}, OutcomeVersion},
			{[]string{"version", "--orphans", "--root", "/mnt/target"}, OutcomeVersion},
			{[]string{"--version", "remove", "--orphans", "--root", "/mnt/target"}, OutcomeVersion},
		} {
			res := indepParseOK(t, tc.argv)
			if res.Outcome != tc.want {
				t.Fatalf("Parse(%q) outcome = %q, want %q", tc.argv, res.Outcome, tc.want)
			}
			if tc.want == OutcomeHelp && (res.Help == nil || res.Help.Topic != "remove") {
				t.Fatalf("Parse(%q) help = %+v, want remove", tc.argv, res.Help)
			}
		}
	})

	t.Run("terminator keeps root and orphans from combining", func(t *testing.T) {
		res := indepParseOK(t, []string{"remove", "--orphans", "--", "--root", "/mnt/target"})
		if !res.Options.Orphans || res.Options.RootSet || res.Options.Root != "" {
			t.Fatalf("options = %+v, want orphans without root", res.Options)
		}
		if !indepStringsEqual(res.Operands, []string{"--root", "/mnt/target"}) || !reflect.DeepEqual(res.OperandIndexes, []int{4, 5}) {
			t.Fatalf("operands = %q indexes=%v", res.Operands, res.OperandIndexes)
		}

		res = indepParseOK(t, []string{"remove", "--root", "/mnt/target", "--", "--orphans"})
		if res.Options.Orphans || !res.Options.RootSet || res.Options.Root != "/mnt/target" {
			t.Fatalf("options = %+v, want ordinary remove with root", res.Options)
		}
		if !indepStringsEqual(res.Operands, []string{"--orphans"}) || !reflect.DeepEqual(res.OperandIndexes, []int{5}) {
			t.Fatalf("operands = %q indexes=%v", res.Operands, res.OperandIndexes)
		}
	})

	t.Run("non-remove rejects orphans not root combination", func(t *testing.T) {
		_, err := indepParseErr(t, []string{"search", "--root", "/mnt/target", "--orphans"}, CodeUnsupportedFlag, ExitUsage)
		indepDetailsEqual(t, err, map[string]any{
			"command":        "search",
			"option":         "--orphans",
			"argument_index": 4,
		})
		_, err = indepParseErr(t, []string{"--orphans", "search", "--root", "/mnt/target"}, CodeUnsupportedFlag, ExitUsage)
		indepDetailsEqual(t, err, map[string]any{
			"command":        "search",
			"option":         "--orphans",
			"argument_index": 1,
		})
	})

	t.Run("ordinary remove retains root", func(t *testing.T) {
		for _, tc := range []struct {
			argv      []string
			wantRoot  string
			operands  []string
			opIndexes []int
		}{
			{[]string{"remove", "pkg", "--root", "/mnt/target"}, "/mnt/target", []string{"pkg"}, []int{2}},
			{[]string{"remove", "--dry-run", "--root", "/mnt/target", "pkg"}, "/mnt/target", []string{"pkg"}, []int{5}},
			{[]string{"--root=/mnt/target", "remove", "--dry-run", "pkg"}, "/mnt/target", []string{"pkg"}, []int{4}},
		} {
			res := indepParseOK(t, tc.argv)
			if res.Outcome != OutcomeExecute || res.Command != "remove" {
				t.Fatalf("Parse(%q) = outcome=%q command=%q", tc.argv, res.Outcome, res.Command)
			}
			if !res.Options.RootSet || res.Options.Root != tc.wantRoot {
				t.Fatalf("Parse(%q) root = %q set=%v, want %q", tc.argv, res.Options.Root, res.Options.RootSet, tc.wantRoot)
			}
			if res.Options.Orphans {
				t.Fatalf("Parse(%q) unexpectedly enabled orphans", tc.argv)
			}
			if !indepStringsEqual(res.Operands, tc.operands) || !reflect.DeepEqual(res.OperandIndexes, tc.opIndexes) {
				t.Fatalf("Parse(%q) operands=%q indexes=%v, want %q %v", tc.argv, res.Operands, res.OperandIndexes, tc.operands, tc.opIndexes)
			}
		}

		_, err := indepParseErr(t, []string{"remove", "--root", "/mnt/target", "--include-foreign"}, CodeMissingArgument, ExitUsage)
		indepDetailsEqual(t, err, map[string]any{
			"command":        "remove",
			"option":         "--include-foreign",
			"missing":        "--orphans",
			"argument_index": 4,
		})
	})
}

func TestIndependentOrphansDependenciesConflictsAndUnknownFlags(t *testing.T) {
	t.Run("orphan-only options require orphans on ordinary remove", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			option   string
			argIndex int
		}{
			{"include-foreign", []string{"remove", "--include-foreign"}, "--include-foreign", 2},
			{"include-optional", []string{"remove", "--include-optional"}, "--include-optional", 2},
			{"keep separate", []string{"remove", "--keep", "foo"}, "--keep", 2},
			{"keep attached", []string{"remove", "--keep=foo"}, "--keep", 2},
			{"include-foreign before command", []string{"--include-foreign", "remove"}, "--include-foreign", 1},
			{"include-optional before command", []string{"--include-optional", "remove"}, "--include-optional", 1},
			{"keep before command", []string{"--include-optional", "--keep", "foo", "--include-foreign", "remove"}, "--include-optional", 1},
			{"earliest option after command", []string{"remove", "--include-optional", "--keep", "foo", "--include-foreign"}, "--include-optional", 2},
			{"keep earliest after command", []string{"remove", "--keep", "a", "--include-optional", "--include-foreign"}, "--keep", 2},
			{"include-foreign earliest after command", []string{"remove", "--include-foreign", "--keep", "a", "--include-optional"}, "--include-foreign", 2},
			{"keep token one index", []string{"--keep", "a", "--include-optional", "remove", "--include-foreign"}, "--keep", 1},
			{"keep after operand", []string{"remove", "pkg", "--keep", "bar"}, "--keep", 3},
			{"terminator hides orphans", []string{"remove", "--include-foreign", "--", "--orphans"}, "--include-foreign", 2},
			{"terminator hides orphans after keep", []string{"remove", "--keep", "x", "--", "--orphans"}, "--keep", 2},
			{"duplicate keep still missing orphans", []string{"remove", "--keep", "a", "--keep", "a"}, "--keep", 2},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := indepParseErr(t, tc.argv, CodeMissingArgument, ExitUsage)
				if res.Command != "remove" {
					t.Fatalf("result command = %q, want remove", res.Command)
				}
				indepDetailsEqual(t, err, map[string]any{
					"command":        "remove",
					"option":         tc.option,
					"missing":        "--orphans",
					"argument_index": tc.argIndex,
				})
			})
		}
	})

	t.Run("all dependent options succeed when orphans is present", func(t *testing.T) {
		res := indepParseOK(t, []string{"remove", "--orphans", "--include-foreign", "--include-optional", "--keep", "foo", "--keep", "foo"})
		if !res.Options.Orphans || !res.Options.IncludeForeign || !res.Options.IncludeOptional {
			t.Fatalf("options = %+v", res.Options)
		}
		if !indepStringsEqual(res.Options.Keep, []string{"foo", "foo"}) {
			t.Fatalf("Keep = %q, want raw duplicates", res.Options.Keep)
		}
	})

	t.Run("repeated single-occurrence options conflict with exact index", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			option   string
			argIndex int
		}{
			{"orphans after command", []string{"remove", "--orphans", "--orphans"}, "--orphans", 3},
			{"orphans before command", []string{"--orphans", "--orphans", "remove"}, "--orphans", 2},
			{"orphans spanning command", []string{"--orphans", "remove", "--orphans"}, "--orphans", 3},
			{"include-foreign", []string{"remove", "--orphans", "--include-foreign", "--include-foreign"}, "--include-foreign", 4},
			{"include-foreign spanning command", []string{"--include-foreign", "remove", "--orphans", "--include-foreign"}, "--include-foreign", 4},
			{"include-optional", []string{"remove", "--orphans", "--include-optional", "--include-optional"}, "--include-optional", 4},
			{"dry-run", []string{"remove", "--orphans", "--dry-run", "--dry-run"}, "--dry-run", 4},
			{"dry-run before command", []string{"--dry-run", "remove", "--orphans", "--dry-run"}, "--dry-run", 4},
			{"yes", []string{"remove", "--orphans", "--yes", "--yes"}, "--yes", 4},
			{"plan-digest", []string{"remove", "--orphans", "--plan-digest", indepPlanDigest, "--plan-digest", indepPlanDigest}, "--plan-digest", 5},
			{"root", []string{"remove", "--orphans", "--root", "/a", "--root", "/b"}, "--root", 5},
			{"offline", []string{"remove", "--orphans", "--offline", "--offline"}, "--offline", 4},
			{"no-input", []string{"remove", "--orphans", "--no-input", "--no-input"}, "--no-input", 4},
			{"config", []string{"remove", "--orphans", "--config", "a", "--config", "b"}, "--config", 5},
			{"profile", []string{"remove", "--orphans", "--profile", "a", "--profile", "b"}, "--profile", 5},
			{"json", []string{"remove", "--orphans", "--json", "--json"}, "--json", 4},
			{"color", []string{"remove", "--orphans", "--color=auto", "--color=never"}, "--color", 4},
			{"verbose", []string{"remove", "--orphans", "--verbose", "--verbose"}, "--verbose", 4},
			{"quiet before command", []string{"--quiet", "remove", "--orphans", "--quiet"}, "--quiet", 4},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := indepParseErr(t, tc.argv, CodeConflict, ExitUsage)
				indepDetailsEqual(t, err, map[string]any{
					"option":         tc.option,
					"argument_index": tc.argIndex,
				})
			})
		}
	})

	t.Run("existing conflict pairs remain conflicts with orphans", func(t *testing.T) {
		cases := []struct {
			name string
			argv []string
			a, b string
		}{
			{"config and no-config", []string{"remove", "--orphans", "--config", "a", "--no-config"}, "--config", "--no-config"},
			{"profile and no-config", []string{"remove", "--orphans", "--profile", "p", "--no-config"}, "--profile", "--no-config"},
			{"quiet and verbose", []string{"remove", "--orphans", "--quiet", "--verbose"}, "--quiet", "--verbose"},
			{"no-color and color always", []string{"remove", "--orphans", "--no-color", "--color=always"}, "--no-color", "--color=always"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := indepParseErr(t, tc.argv, CodeConflict, ExitUsage)
				if len(err.Details) != 1 {
					t.Fatalf("details = %#v, want only options pair", err.Details)
				}
				options, ok := err.Details["options"].([]string)
				if !ok || len(options) != 2 {
					t.Fatalf("details options = %#v, want []string length 2", err.Details["options"])
				}
				if !((options[0] == tc.a && options[1] == tc.b) || (options[0] == tc.b && options[1] == tc.a)) {
					t.Fatalf("conflict options = %q, want {%q, %q}", options, tc.a, tc.b)
				}
			})
		}
	})

	t.Run("validation order between parser phases", func(t *testing.T) {
		// Step 1 syntax beats step 2 conflict.
		_, err := indepParseErr(t, []string{"remove", "--orphans=true", "--orphans"}, CodeInvalidArgument, ExitUsage)
		if err.Details["option"] != "--orphans" {
			t.Fatalf("details option = %#v, want --orphans", err.Details["option"])
		}
		indepIntDetail(t, err, "argument_index", 2)

		// Step 2 conflict beats step 5 dependency.
		_, err = indepParseErr(t, []string{"remove", "--include-foreign", "--include-foreign"}, CodeConflict, ExitUsage)
		if err.Details["option"] != "--include-foreign" {
			t.Fatalf("details option = %#v, want --include-foreign", err.Details["option"])
		}
		indepIntDetail(t, err, "argument_index", 3)

		// Step 2 conflict beats step 3 source policy.
		_, err = indepParseErr(t, []string{"remove", "--orphans", "--orphans", "--source", "external"}, CodeConflict, ExitUsage)
		if err.Details["option"] != "--orphans" {
			t.Fatalf("details option = %#v, want --orphans", err.Details["option"])
		}
		indepIntDetail(t, err, "argument_index", 3)

		// Step 3 policy beats step 5 dependency.
		res, err := indepParseErr(t, []string{"remove", "--include-foreign", "--source", "external"}, CodePolicySourceUnsupported, ExitPolicy)
		if res.Command != "remove" {
			t.Fatalf("result command = %q, want remove", res.Command)
		}
		if err.Details["command"] != "remove" || err.Details["option"] != "--source" || err.Details["source"] != "external" {
			t.Fatalf("details = %#v, want remove/--source/external", err.Details)
		}

		// Step 4 applicability beats step 5 dependency.
		_, err = indepParseErr(t, []string{"search", "--keep", "foo"}, CodeUnsupportedFlag, ExitUsage)
		indepDetailsEqual(t, err, map[string]any{
			"command":        "search",
			"option":         "--keep",
			"argument_index": 2,
		})
		_, err = indepParseErr(t, []string{"install", "--include-foreign"}, CodeUnsupportedFlag, ExitUsage)
		indepDetailsEqual(t, err, map[string]any{
			"command":        "install",
			"option":         "--include-foreign",
			"argument_index": 2,
		})
	})

	t.Run("recursive and no-save stay unknown flags with and without orphans", func(t *testing.T) {
		cases := []struct {
			argv     []string
			option   string
			argIndex int
			secret   string
		}{
			{[]string{"remove", "--orphans", "--recursive"}, "--recursive", 3, ""},
			{[]string{"remove", "--orphans", "--no-save"}, "--no-save", 3, ""},
			{[]string{"remove", "--recursive"}, "--recursive", 2, ""},
			{[]string{"remove", "--no-save"}, "--no-save", 2, ""},
			{[]string{"--recursive", "remove", "--orphans"}, "--recursive", 1, ""},
			{[]string{"remove", "--orphans", "--recursive=topsecret"}, "--recursive", 3, "topsecret"},
			{[]string{"remove", "--orphans", "--no-save=topsecret"}, "--no-save", 3, "topsecret"},
			{[]string{"--no-save=topsecret", "remove"}, "--no-save", 1, "topsecret"},
		}
		for _, tc := range cases {
			t.Run(strings.Join(tc.argv, "_"), func(t *testing.T) {
				_, err := indepParseErr(t, tc.argv, CodeUnknownFlag, ExitUsage)
				if err.Details["option"] != tc.option {
					t.Fatalf("details option = %#v, want %q", err.Details["option"], tc.option)
				}
				indepIntDetail(t, err, "argument_index", tc.argIndex)
				if len(err.Details) != 2 {
					t.Fatalf("details = %#v, want bounded option/argument_index only", err.Details)
				}
				if tc.secret != "" {
					for _, s := range []string{err.Message, err.Hint, fmt.Sprint(err.Details)} {
						if strings.Contains(s, tc.secret) {
							t.Fatalf("unknown flag error echoed =value secret %q in %q", tc.secret, s)
						}
					}
				}
			})
		}
	})
}

func TestIndependentOrphansOccurrenceMetadataAndOperandIndexes(t *testing.T) {
	t.Run("complete occurrence metadata with mixed placement and forms", func(t *testing.T) {
		argv := []string{
			"--dry-run",          // 1
			"--keep=early",       // 2
			"--include-foreign",  // 3
			"remove",             // 4
			"--orphans",          // 5
			"--keep",             // 6
			"late",               // 7
			"--include-optional", // 8
			"--keep=third",       // 9
			"--yes",              // 10
			"--plan-digest",      // 11
			indepPlanDigest,      // 12
			"--config",           // 13
			"cfg.json",           // 14
		}
		res := indepParseOK(t, argv)
		if res.Outcome != OutcomeExecute || res.Command != "remove" {
			t.Fatalf("result = outcome:%q command:%q", res.Outcome, res.Command)
		}
		want := []OptionOccurrence{
			{Name: "--dry-run", Value: "", ArgumentIndex: 1, ValueIndex: 1, ValueArgumentIndex: 0},
			{Name: "--keep", Value: "early", ArgumentIndex: 2, ValueIndex: 1, ValueArgumentIndex: 0},
			{Name: "--include-foreign", Value: "", ArgumentIndex: 3, ValueIndex: 1, ValueArgumentIndex: 0},
			{Name: "--orphans", Value: "", ArgumentIndex: 5, ValueIndex: 1, ValueArgumentIndex: 0},
			{Name: "--keep", Value: "late", ArgumentIndex: 6, ValueIndex: 2, ValueArgumentIndex: 7},
			{Name: "--include-optional", Value: "", ArgumentIndex: 8, ValueIndex: 1, ValueArgumentIndex: 0},
			{Name: "--keep", Value: "third", ArgumentIndex: 9, ValueIndex: 3, ValueArgumentIndex: 0},
			{Name: "--yes", Value: "", ArgumentIndex: 10, ValueIndex: 1, ValueArgumentIndex: 0},
			{Name: "--plan-digest", Value: indepPlanDigest, ArgumentIndex: 11, ValueIndex: 1, ValueArgumentIndex: 12},
			{Name: "--config", Value: "cfg.json", ArgumentIndex: 13, ValueIndex: 1, ValueArgumentIndex: 14},
		}
		if !reflect.DeepEqual(res.Options.Occurrences, want) {
			t.Fatalf("Occurrences =\n%#v\nwant\n%#v", res.Options.Occurrences, want)
		}
		wantKeep := []KeepArgument{
			{Value: "early", ValueIndex: 1, ArgumentIndex: 2, ValueArgumentIndex: 0},
			{Value: "late", ValueIndex: 2, ArgumentIndex: 6, ValueArgumentIndex: 7},
			{Value: "third", ValueIndex: 3, ArgumentIndex: 9, ValueArgumentIndex: 0},
		}
		if !reflect.DeepEqual(res.Options.KeepArguments, wantKeep) {
			t.Fatalf("KeepArguments = %#v, want %#v", res.Options.KeepArguments, wantKeep)
		}
		if !res.Options.DryRun || !res.Options.Orphans || !res.Options.IncludeForeign || !res.Options.IncludeOptional ||
			!res.Options.Yes || !res.Options.DigestSet || !res.Options.ConfigSet {
			t.Fatalf("options = %+v", res.Options)
		}
	})

	t.Run("duplicate flag still exposes full occurrence metadata on conflict", func(t *testing.T) {
		argv := []string{
			"--orphans",         // 1
			"remove",            // 2
			"--include-foreign", // 3
			"--keep",            // 4
			"x",                 // 5
			"--keep",            // 6
			"y",                 // 7
			"--include-foreign", // 8
			"--dry-run",         // 9
		}
		res, err := indepParseErr(t, argv, CodeConflict, ExitUsage)
		indepDetailsEqual(t, err, map[string]any{
			"option":         "--include-foreign",
			"argument_index": 8,
		})
		want := []OptionOccurrence{
			{Name: "--orphans", Value: "", ArgumentIndex: 1, ValueIndex: 1, ValueArgumentIndex: 0},
			{Name: "--include-foreign", Value: "", ArgumentIndex: 3, ValueIndex: 1, ValueArgumentIndex: 0},
			{Name: "--keep", Value: "x", ArgumentIndex: 4, ValueIndex: 1, ValueArgumentIndex: 5},
			{Name: "--keep", Value: "y", ArgumentIndex: 6, ValueIndex: 2, ValueArgumentIndex: 7},
			{Name: "--include-foreign", Value: "", ArgumentIndex: 8, ValueIndex: 2, ValueArgumentIndex: 0},
			{Name: "--dry-run", Value: "", ArgumentIndex: 9, ValueIndex: 1, ValueArgumentIndex: 0},
		}
		if !reflect.DeepEqual(res.Options.Occurrences, want) {
			t.Fatalf("Occurrences =\n%#v\nwant\n%#v", res.Options.Occurrences, want)
		}
		wantKeep := []KeepArgument{
			{Value: "x", ValueIndex: 1, ArgumentIndex: 4, ValueArgumentIndex: 5},
			{Value: "y", ValueIndex: 2, ArgumentIndex: 6, ValueArgumentIndex: 7},
		}
		if !reflect.DeepEqual(res.Options.KeepArguments, wantKeep) {
			t.Fatalf("KeepArguments = %#v, want %#v", res.Options.KeepArguments, wantKeep)
		}
		if !res.Options.Orphans || !res.Options.IncludeForeign || !res.Options.DryRun || !indepStringsEqual(res.Options.Keep, []string{"x", "y"}) {
			t.Fatalf("options = %+v", res.Options)
		}
	})

	t.Run("operand indexes with flags before after and terminator", func(t *testing.T) {
		cases := []struct {
			argv      []string
			operands  []string
			opIndexes []int
			orphans   bool
		}{
			{[]string{"remove", "--orphans", "a", "b"}, []string{"a", "b"}, []int{3, 4}, true},
			{[]string{"remove", "--orphans", "--", "--keep", "x"}, []string{"--keep", "x"}, []int{4, 5}, true},
			{[]string{"--dry-run", "remove", "first", "--orphans", "second"}, []string{"first", "second"}, []int{3, 5}, true},
			{[]string{"remove", "foo", "--dry-run", "bar"}, []string{"foo", "bar"}, []int{2, 4}, false},
			{[]string{"remove", "foo", "--", "--orphans", "bar"}, []string{"foo", "--orphans", "bar"}, []int{2, 4, 5}, false},
			{[]string{"--keep", "foo", "remove", "--orphans"}, nil, nil, true},
		}
		for _, tc := range cases {
			res := indepParseOK(t, tc.argv)
			if res.Options.Orphans != tc.orphans {
				t.Fatalf("Parse(%q) Orphans = %v, want %v", tc.argv, res.Options.Orphans, tc.orphans)
			}
			if !indepStringsEqual(res.Operands, tc.operands) {
				t.Fatalf("Parse(%q) Operands = %q, want %q", tc.argv, res.Operands, tc.operands)
			}
			if !reflect.DeepEqual(res.OperandIndexes, tc.opIndexes) {
				t.Fatalf("Parse(%q) OperandIndexes = %v, want %v", tc.argv, res.OperandIndexes, tc.opIndexes)
			}
		}
	})
}

func TestIndependentOrphansHelpVersionAndPolicyPrecedence(t *testing.T) {
	t.Run("help wins on a valid path", func(t *testing.T) {
		cases := []struct {
			name  string
			argv  []string
			topic string
			kind  HelpKind
			path  []string
		}{
			{"help flag after bogus", []string{"remove", "--orphans", "--help", "--bogus"}, "remove", HelpCommand, []string{"remove"}},
			{"help flag after duplicate orphans", []string{"remove", "--orphans", "--help", "--orphans"}, "remove", HelpCommand, []string{"remove"}},
			{"help flag with root combo", []string{"remove", "--orphans", "--root", "/mnt/target", "--help"}, "remove", HelpCommand, []string{"remove"}},
			{"help flag with invalid bool", []string{"remove", "--orphans", "--include-foreign=true", "--help"}, "remove", HelpCommand, []string{"remove"}},
			{"help flag with invalid root value", []string{"remove", "--orphans", "--root", "relative", "--help"}, "remove", HelpCommand, []string{"remove"}},
			{"help command with new options", []string{"help", "remove", "--orphans", "--include-foreign", "--include-optional", "--keep", "foo"}, "remove", HelpCommand, []string{"remove"}},
			{"help command options before topic", []string{"help", "--orphans", "--keep", "foo", "remove"}, "remove", HelpCommand, []string{"remove"}},
			{"root help before command", []string{"--help", "--orphans", "remove"}, "remove", HelpCommand, []string{"remove"}},
			{"non-remove command help ignores new options", []string{"search", "--orphans", "--include-foreign", "--keep", "foo", "--help"}, "search", HelpCommand, []string{"search"}},
			{"non-remove command short help", []string{"--orphans", "search", "-h"}, "search", HelpCommand, []string{"search"}},
			{"source policy ignored by help", []string{"--source", "external", "remove", "--orphans", "--help"}, "remove", HelpCommand, []string{"remove"}},
			{"kind policy ignored by help", []string{"--kind", "pacman-repo", "remove", "--orphans", "--help"}, "remove", HelpCommand, []string{"remove"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := indepParseOK(t, tc.argv)
				if res.Outcome != OutcomeHelp || res.Help == nil {
					t.Fatalf("Parse(%q) = outcome=%q help=%+v, want help", tc.argv, res.Outcome, res.Help)
				}
				if res.Help.Topic != tc.topic || res.Help.Kind != tc.kind || !indepStringsEqual(res.Help.Path, tc.path) {
					t.Fatalf("Parse(%q) help = topic:%q kind:%q path:%q, want %q %q %q",
						tc.argv, res.Help.Topic, res.Help.Kind, res.Help.Path, tc.topic, tc.kind, tc.path)
				}
				if res.Help.Text == "" {
					t.Fatalf("Parse(%q) empty help text", tc.argv)
				}
			})
		}
	})

	t.Run("help loses to unknown commands and syntax errors on help/version commands", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			code     string
			key      string
			value    string
			argIndex int
		}{
			{"unknown command with orphan help", []string{"bogus", "--orphans", "--help"}, CodeUnknownCommand, "command", "bogus", 1},
			{"orphans is not a command", []string{"orphans", "--help"}, CodeUnknownCommand, "command", "orphans", 1},
			{"unknown command after orphan flag", []string{"--orphans", "bogus", "--help"}, CodeUnknownCommand, "command", "bogus", 2},
			{"version command unknown flag", []string{"version", "--orphans", "--bogus"}, CodeUnknownFlag, "option", "--bogus", 3},
			{"version flag unknown flag", []string{"--version", "--orphans", "--bogus"}, CodeUnknownFlag, "option", "--bogus", 3},
			{"help command unknown flag", []string{"help", "--orphans", "--bogus"}, CodeUnknownFlag, "option", "--bogus", 3},
			{"help command topic unknown flag", []string{"help", "remove", "--orphans", "--bogus"}, CodeUnknownFlag, "option", "--bogus", 4},
			{"version command invalid bool", []string{"version", "--orphans=true"}, CodeInvalidArgument, "option", "--orphans", 2},
			{"version command empty keep", []string{"version", "--keep="}, CodeInvalidArgument, "option", "--keep", 2},
			{"version flag missing keep value", []string{"--version", "--keep", "-x"}, CodeMissingArgument, "option", "--keep", 2},
			{"help command missing keep value", []string{"help", "remove", "--keep", "-x"}, CodeMissingArgument, "option", "--keep", 3},
			{"help command invalid root", []string{"help", "remove", "--orphans", "--root", "relative"}, CodeInvalidArgument, "option", "--root", 4},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := indepParseErr(t, tc.argv, tc.code, ExitUsage)
				if err.Details[tc.key] != tc.value {
					t.Fatalf("details[%q] = %#v, want %q", tc.key, err.Details[tc.key], tc.value)
				}
				indepIntDetail(t, err, "argument_index", tc.argIndex)
			})
		}
	})

	t.Run("version short-circuits valid new options but not syntax errors", func(t *testing.T) {
		valid := []struct {
			argv    []string
			command string
		}{
			{[]string{"--version", "--orphans"}, ""},
			{[]string{"--version", "--orphans", "--root", "/mnt/target"}, ""},
			{[]string{"--version", "--include-foreign", "--include-optional", "--keep", "foo"}, ""},
			{[]string{"--version", "--orphans", "--orphans"}, ""},
			{[]string{"version", "--orphans", "--include-foreign", "--include-optional", "--keep", "foo"}, "version"},
			{[]string{"version", "--orphans", "--root", "/mnt/target"}, "version"},
			{[]string{"version", "--orphans", "--orphans"}, "version"},
			{[]string{"search", "--version", "--orphans"}, "search"},
			{[]string{"remove", "--orphans", "--version", "--include-foreign", "--include-foreign"}, "remove"},
		}
		for _, tc := range valid {
			res := indepParseOK(t, tc.argv)
			if res.Outcome != OutcomeVersion {
				t.Fatalf("Parse(%q) outcome = %q, want version", tc.argv, res.Outcome)
			}
			if res.Command != tc.command {
				t.Fatalf("Parse(%q) command = %q, want %q", tc.argv, res.Command, tc.command)
			}
		}

		// Invalid syntax still fails before the version short-circuit.
		for _, tc := range []struct {
			argv []string
			code string
		}{
			{[]string{"--version", "--orphans=true"}, CodeInvalidArgument},
			{[]string{"--version", "--keep", "-x"}, CodeMissingArgument},
			{[]string{"--version", "--keep="}, CodeInvalidArgument},
			{[]string{"version", "--orphans=true"}, CodeInvalidArgument},
			{[]string{"version", "--keep", "-x"}, CodeMissingArgument},
		} {
			indepParseErr(t, tc.argv, tc.code, ExitUsage)
		}
	})

	t.Run("source and kind pre-config exceptions precede orphan applicability and dependencies", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			option  string
			key     string
			value   string
			wantCmd string
		}{
			{"external source with orphan include", []string{"--source", "external", "remove", "--orphans", "--include-foreign"}, "--source", "source", "external", "remove"},
			{"aur source with orphan", []string{"remove", "--orphans", "--source", "aur"}, "--source", "source", "aur", "remove"},
			{"external source with dependency", []string{"remove", "--include-foreign", "--source", "external"}, "--source", "source", "external", "remove"},
			{"external source on install with orphan", []string{"--source", "external", "install", "--orphans"}, "--source", "source", "external", "install"},
			{"kind pacman-repo with orphan", []string{"remove", "--orphans", "--kind", "pacman-repo"}, "--kind", "kind", "pacman-repo", "remove"},
			{"kind pacman-repo with keep dependency", []string{"--kind", "pacman-repo", "remove", "--keep", "foo"}, "--kind", "kind", "pacman-repo", "remove"},
			{"kind pacman-repo on install with orphan", []string{"--kind", "pacman-repo", "install", "--orphans"}, "--kind", "kind", "pacman-repo", "install"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := indepParseErr(t, tc.argv, CodePolicySourceUnsupported, ExitPolicy)
				if err.Details["command"] != tc.wantCmd || err.Details["option"] != tc.option || err.Details[tc.key] != tc.value {
					t.Fatalf("details = %#v, want command=%s option=%s %s=%s", err.Details, tc.wantCmd, tc.option, tc.key, tc.value)
				}
			})
		}

		// Non-external/aur source values follow applicability rules.
		_, err := indepParseErr(t, []string{"--source", "official", "remove", "--orphans"}, CodeUnsupportedFlag, ExitUsage)
		indepDetailsEqual(t, err, map[string]any{
			"command":        "remove",
			"option":         "--source",
			"argument_index": 1,
		})
		_, err = indepParseErr(t, []string{"--source", "auto", "remove", "pkg"}, CodeUnsupportedFlag, ExitUsage)
		indepDetailsEqual(t, err, map[string]any{
			"command":        "remove",
			"option":         "--source",
			"argument_index": 1,
		})
		_, err = indepParseErr(t, []string{"--source", "bogus", "remove", "--orphans"}, CodeInvalidArgument, ExitUsage)
		if err.Details["option"] != "--source" {
			t.Fatalf("details option = %#v, want --source", err.Details["option"])
		}
		indepIntDetail(t, err, "argument_index", 1)
	})
}

func TestIndependentOrphansOrdinaryRemoveUnchanged(t *testing.T) {
	t.Run("minimal ordinary remove parse shape", func(t *testing.T) {
		res := indepParseOK(t, []string{"remove", "pkg"})
		if res.Outcome != OutcomeExecute || res.Command != "remove" || res.IsGroup {
			t.Fatalf("result = outcome:%q command:%q isGroup:%v", res.Outcome, res.Command, res.IsGroup)
		}
		if !indepStringsEqual(res.CommandPath, []string{"remove"}) {
			t.Fatalf("CommandPath = %q, want [remove]", res.CommandPath)
		}
		if !indepStringsEqual(res.Operands, []string{"pkg"}) || !reflect.DeepEqual(res.OperandIndexes, []int{2}) {
			t.Fatalf("operands = %q indexes=%v", res.Operands, res.OperandIndexes)
		}
		if res.Terminated {
			t.Fatal("Terminated = true, want false")
		}
		o := res.Options
		if o.Orphans || o.IncludeForeign || o.IncludeOptional || len(o.Keep) != 0 || len(o.KeepArguments) != 0 || len(o.Occurrences) != 0 {
			t.Fatalf("ordinary remove unexpectedly set v0.5 options: %+v", o)
		}
	})

	t.Run("ordinary remove baseline options still work together", func(t *testing.T) {
		argv := []string{
			"remove", "foo", "bar",
			"--dry-run", "--yes", "--plan-digest", indepPlanDigest,
			"--root", "/mnt/target", "--offline",
			"--config", "cfg.json", "--profile", "work",
			"--no-input", "--quiet", "--json",
		}
		res := indepParseOK(t, argv)
		if res.Outcome != OutcomeExecute || res.Command != "remove" {
			t.Fatalf("result = outcome:%q command:%q", res.Outcome, res.Command)
		}
		o := res.Options
		if !o.DryRun || !o.Yes || !o.DigestSet || o.PlanDigest != indepPlanDigest ||
			!o.RootSet || o.Root != "/mnt/target" || !o.Offline ||
			!o.ConfigSet || o.Config != "cfg.json" || !o.ProfileSet || o.Profile != "work" ||
			!o.NoInput || !o.Quiet || !o.JSON {
			t.Fatalf("options = %+v", o)
		}
		if o.Orphans || o.IncludeForeign || o.IncludeOptional || len(o.Keep) != 0 || len(o.KeepArguments) != 0 {
			t.Fatalf("ordinary remove mutated orphan fields: %+v", o)
		}
		if !indepStringsEqual(res.Operands, []string{"foo", "bar"}) || !reflect.DeepEqual(res.OperandIndexes, []int{2, 3}) {
			t.Fatalf("operands = %q indexes=%v", res.Operands, res.OperandIndexes)
		}
	})

	t.Run("ordinary remove retains source policy and baseline rejections", func(t *testing.T) {
		_, err := indepParseErr(t, []string{"remove", "pkg", "--source", "external"}, CodePolicySourceUnsupported, ExitPolicy)
		if err.Details["command"] != "remove" || err.Details["option"] != "--source" || err.Details["source"] != "external" {
			t.Fatalf("details = %#v", err.Details)
		}
		_, err = indepParseErr(t, []string{"remove", "pkg", "--source", "official"}, CodeUnsupportedFlag, ExitUsage)
		indepDetailsEqual(t, err, map[string]any{
			"command":        "remove",
			"option":         "--source",
			"argument_index": 3,
		})
		_, err = indepParseErr(t, []string{"remove", "pkg", "--source", "bogus"}, CodeInvalidArgument, ExitUsage)
		if err.Details["option"] != "--source" {
			t.Fatalf("details option = %#v, want --source", err.Details["option"])
		}
		indepIntDetail(t, err, "argument_index", 3)

		_, err = indepParseErr(t, []string{"remove", "pkg", "--recursive"}, CodeUnknownFlag, ExitUsage)
		indepDetailsEqual(t, err, map[string]any{
			"option":         "--recursive",
			"argument_index": 3,
		})
		_, err = indepParseErr(t, []string{"remove", "pkg", "--no-save"}, CodeUnknownFlag, ExitUsage)
		indepDetailsEqual(t, err, map[string]any{
			"option":         "--no-save",
			"argument_index": 3,
		})
		_, err = indepParseErr(t, []string{"remove", "pkg", "--dry-run", "--dry-run"}, CodeConflict, ExitUsage)
		indepDetailsEqual(t, err, map[string]any{
			"option":         "--dry-run",
			"argument_index": 4,
		})
		_, err = indepParseErr(t, []string{"remove", "pkg", "--config", "a", "--no-config"}, CodeConflict, ExitUsage)
		options, ok := err.Details["options"].([]string)
		if !ok || len(options) != 2 || !strings.Contains(strings.Join(options, ","), "--config") || !strings.Contains(strings.Join(options, ","), "--no-config") {
			t.Fatalf("conflict details = %#v", err.Details)
		}
	})

	t.Run("ordinary remove operands after terminator including --orphans", func(t *testing.T) {
		res := indepParseOK(t, []string{"remove", "--root", "/mnt/target", "foo", "--", "--orphans"})
		if res.Options.Orphans || !res.Options.RootSet || res.Options.Root != "/mnt/target" {
			t.Fatalf("options = %+v, want ordinary remove with root only", res.Options)
		}
		if !indepStringsEqual(res.Operands, []string{"foo", "--orphans"}) || !reflect.DeepEqual(res.OperandIndexes, []int{4, 6}) {
			t.Fatalf("operands = %q indexes=%v, want foo/--orphans at [4 6]", res.Operands, res.OperandIndexes)
		}
		if !res.Terminated {
			t.Fatal("Terminated = false, want true")
		}
	})
}
