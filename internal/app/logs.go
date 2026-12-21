package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"pscku/internal/cliargs"
	"pscku/internal/errs"
	"pscku/internal/jsonout"
	"pscku/internal/logmanage"
	"pscku/internal/paths"
	"pscku/internal/tty"
)

// logLimits returns the logmanage limit/fault configuration for logs commands.
// The zero value resolves to the fixed contract limits; tests may inject lower
// limits or fault seams through Deps.LogLimits only.
func (a *App) logLimits() logmanage.Limits {
	if a == nil {
		return logmanage.Limits{}
	}
	lim := a.deps.LogLimits
	if lim.Euid == nil && a.deps.Euid != nil {
		lim.Euid = a.deps.Euid
	}
	return lim
}

// logsParseInvocation reports whether a parse failure belongs to the logs
// command group so its failure can be emitted without environment lookup.
// It mirrors cliargs token handling enough to skip known option values and
// --option=value forms before identifying the command positional, including
// tokens after an explicit "--" terminator.
func logsParseInvocation(res *cliargs.Result, argv []string) bool {
	if res != nil {
		if res.Command == "logs" || strings.HasPrefix(res.Command, "logs.") {
			return true
		}
	}
	terminated := false
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		if terminated {
			return isLogsCommandToken(tok)
		}
		if tok == "--" {
			terminated = true
			continue
		}
		if strings.HasPrefix(tok, "--") {
			name, _, hasValue := strings.Cut(tok, "=")
			if !hasValue {
				if spec, ok := cliargs.LookupOption(name); ok && spec.Arity == cliargs.OptionValue {
					// cliargs consumes the next token only when it exists and
					// does not begin with '-' (otherwise the option is missing
					// its value and no token is consumed).
					if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
						i++
					}
				}
			}
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		return isLogsCommandToken(tok)
	}
	return false
}

func isLogsCommandToken(tok string) bool {
	return tok == "logs" || strings.HasPrefix(tok, "logs.")
}

func (a *App) runLogs(ctx context.Context, command string, opts cliargs.Options, operands []string) int {
	// Euid-0 refusal precedes operand rejection, environment/path resolution,
	// scanning, locking, prompting, and stdin reads. Help/version already
	// short-circuited in the parser.
	if a.deps.Euid() == 0 {
		return a.emitNoEnv(command, opts, nil, outcome{fail: logsRootDeniedFailure(command)})
	}
	if fail := requireNoOperands(command, operands); fail != nil {
		return a.emitNoEnv(command, opts, nil, outcome{fail: fail})
	}
	// Real purge requires interactive stdin+stderr TTY, no --no-input, and a
	// prompt-capable environment before path resolution or any I/O.
	if command == "logs.purge" && !opts.DryRun {
		env := a.ttyEnv(opts)
		if reason := logsPurgeTTYGateReason(env, opts.NoInput); reason != "" {
			return a.emitNoEnv(command, opts, nil, outcome{fail: logsPurgeConsentFailure(reason)})
		}
	}
	// Pure environment lookup path resolution only; no config/state load.
	p, _ := paths.Resolve(a.deps.LookupEnv)
	inv := &invocation{app: a, opts: opts, p: p}
	var out outcome
	switch command {
	case "logs.status":
		out = a.cmdLogsStatus(ctx, inv, operands)
	case "logs.show":
		out = a.cmdLogsShow(ctx, inv, operands)
	case "logs.purge":
		out = a.cmdLogsPurge(ctx, inv, operands)
	default:
		out = outcome{fail: newFailure(errs.CodeUsageUnknownCommand, "unknown command", "run 'pscku --help'", map[string]any{"command": command}, errs.ExitUsage)}
	}
	return a.emit(command, opts, nil, out)
}

func logsRootDeniedFailure(command string) *appFailure {
	return newFailure(
		errs.CodePolicyRootExecutionDenied,
		"refusing to run pscku logs operations as root",
		"run pscku as an unprivileged user; root never reads or purges user logs",
		map[string]any{"command": command},
		errs.ExitPolicy,
	)
}

func logsUnavailableFailure(operation string) *appFailure {
	return newFailure(
		errs.CodeEnvironmentStateUnavailable,
		"pscku logs directory is unavailable",
		"ensure HOME or XDG_STATE_HOME is set to a private absolute path",
		map[string]any{"operation": operation, "reason": "logs_unavailable"},
		errs.ExitConfig,
	)
}

func logsPurgeConsentFailure(reason string) *appFailure {
	return newFailure(
		errs.CodeConsentRequired,
		"interactive confirmation on a TTY is required for logs purge",
		"run pscku logs purge on an interactive stdin+stderr TTY without --no-input, or use --dry-run for a read-only preview",
		map[string]any{"operation": "logs.purge", "reason": reason},
		errs.ExitPolicy,
	)
}

func logsPurgeCancelledFailure(reason string) *appFailure {
	hint := "rerun pscku logs purge and confirm explicitly with y or yes"
	if reason == "context_cancelled" || reason == "plan_changed" {
		hint = "rerun pscku logs purge after the cancel or logs change"
	}
	return newFailure(
		errs.CodeCancelled,
		"logs purge was cancelled",
		hint,
		map[string]any{"operation": "logs.purge", "reason": reason},
		errs.ExitPolicy,
	)
}

func logsCancelledFailure(operation, reason string) *appFailure {
	return newFailure(
		errs.CodeCancelled,
		"pscku logs operation was cancelled",
		"",
		map[string]any{"operation": operation, "reason": reason},
		errs.ExitPolicy,
	)
}

func logsIOErrorFailure(operation string) *appFailure {
	return newFailure(
		errs.CodeIOError,
		"pscku logs operation failed",
		"check logs filesystem availability and retry",
		map[string]any{"operation": operation},
		errs.ExitRuntime,
	)
}

func logsPurgeTTYGateReason(env *tty.Environment, noInput bool) string {
	if env == nil || !env.StdinIsTTY() {
		return "stdin_not_tty"
	}
	if !env.StderrIsTTY() {
		return "stderr_not_tty"
	}
	if noInput || env.NoInput {
		return "no_input"
	}
	if !env.CanPrompt() {
		return "prompt_unavailable"
	}
	return ""
}

// mapLogsError maps typed logmanage lifecycle failures to exact bounded app
// failures. It never renders raw causes, paths, content, or secrets.
func mapLogsError(err error) *appFailure {
	if err == nil {
		return nil
	}
	var le *logmanage.Error
	if !errors.As(err, &le) || le == nil {
		return nil
	}
	code := le.Code
	if !errs.IsCanonicalCode(code) {
		code = errs.CodeRuntimeError
	}
	details := le.Details()
	message, hint := logsErrorMessage(code)
	return newFailure(code, message, hint, details, errs.ExitForCode(code))
}

// mapLogsFailure maps an error returned by a logs operation to a bounded app
// failure. mapLogsError handles typed logmanage errors; any non-logmanage
// error falls back through mapError and finally to a logs io.error failure so
// a nil failure can never be returned for a non-nil error.
func mapLogsFailure(err error, operation string) *appFailure {
	if err == nil {
		return nil
	}
	if fail := mapLogsError(err); fail != nil {
		return fail
	}
	if fail := mapError(err); fail != nil {
		return fail
	}
	return logsIOErrorFailure(operation)
}

func logsErrorMessage(code string) (string, string) {
	switch code {
	case errs.CodeLogsCorrupt:
		return "pscku log records are corrupt or logs exceed a fixed limit",
			"inspect pscku logs; corrupt records are never rewritten and can be removed with pscku logs purge"
	case errs.CodeEnvironmentStateUnavailable:
		return "pscku logs directory is unavailable",
			"ensure HOME or XDG_STATE_HOME is set to a private absolute path"
	case errs.CodeEnvironmentPermission:
		return "pscku logs path is unsafe or inaccessible",
			"ensure the logs directory and ancestors are private directories owned by your user and not symlinks"
	case errs.CodeEnvironmentLockBusy:
		return "pscku logs lock is busy",
			"wait for the concurrent pscku log operation to finish and retry"
	case errs.CodeIOError:
		return "pscku logs operation failed",
			"check logs filesystem availability and retry"
	case errs.CodeCancelled:
		return "pscku logs operation was cancelled",
			"rerun pscku logs purge or pscku logs show after the cancel or logs change"
	default:
		return "pscku logs operation failed", ""
	}
}

// --- logs status ------------------------------------------------------------

func (a *App) cmdLogsStatus(ctx context.Context, inv *invocation, operands []string) outcome {
	if fail := requireNoOperands("logs.status", operands); fail != nil {
		return outcome{fail: fail}
	}
	if !inv.p.StateAvailable || inv.p.LogsDir == "" {
		return outcome{fail: logsUnavailableFailure("logs.status")}
	}
	report, err := logmanage.Status(ctx, inv.p.LogsDir, a.logLimits())
	if err != nil {
		return outcome{fail: mapLogsFailure(err, "logs.status")}
	}
	return outcome{
		data: report,
		human: func(w *jsonout.Writer) error {
			return w.WriteData(formatLogsStatusHuman(report))
		},
		verbose: func(w *jsonout.Writer) error {
			return w.Verbose(fmt.Sprintf("logs.status: exists=%s truncated=%s scanned_entries=%d scan_limit=%d",
				strconv.FormatBool(report.Exists), strconv.FormatBool(report.Truncated), report.ScannedEntries, report.ScanLimit))
		},
	}
}

func formatLogsStatusHuman(r logmanage.StatusReport) string {
	if !r.Exists {
		return "No pscku logs found.\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Logs: present (truncated=%s, scanned_entries=%d, scan_limit=%d)\n",
		strconv.FormatBool(r.Truncated), r.ScannedEntries, r.ScanLimit)
	writeLogsStreamStatus(&b, "Operational", r.Streams.Operational)
	writeLogsStreamStatus(&b, "Audit", r.Streams.Audit)
	fmt.Fprintf(&b, "Unknown entries: %d\n", r.UnknownEntries)
	return b.String()
}

func writeLogsStreamStatus(b *strings.Builder, label string, s logmanage.StreamStatus) {
	fmt.Fprintf(b, "%s: active=%s active_bytes=%d rotations=%d rotated_bytes=%d total_bytes=%d lock=%s\n",
		label, strconv.FormatBool(s.ActiveExists), s.ActiveBytes,
		s.RotatedFiles, s.RotatedBytes, s.TotalBytes, strconv.FormatBool(s.LockExists))
}

// --- logs show --------------------------------------------------------------

func (a *App) cmdLogsShow(ctx context.Context, inv *invocation, operands []string) outcome {
	if fail := requireNoOperands("logs.show", operands); fail != nil {
		return outcome{fail: fail}
	}
	if !inv.p.StateAvailable || inv.p.LogsDir == "" {
		return outcome{fail: logsUnavailableFailure("logs.show")}
	}
	report, err := logmanage.Show(ctx, inv.p.LogsDir, a.logLimits())
	if err != nil {
		return outcome{fail: mapLogsFailure(err, "logs.show")}
	}
	return outcome{
		data: report,
		human: func(w *jsonout.Writer) error {
			text := formatLogsShowHuman(report)
			if report.Truncated {
				text += formatLogsShowTruncationLine(report)
			}
			return w.WriteData(text)
		},
		verbose: func(w *jsonout.Writer) error {
			return w.Verbose(fmt.Sprintf("logs.show: exists=%s truncated=%s returned_records=%d returned_bytes=%d",
				strconv.FormatBool(report.Exists), strconv.FormatBool(report.Truncated), report.ReturnedRecords, report.ReturnedBytes))
		},
	}
}

func formatLogsShowHuman(r logmanage.ShowReport) string {
	if !r.Exists {
		return "No pscku logs found.\n"
	}
	if len(r.Records) == 0 {
		return "No log records.\n"
	}
	var b strings.Builder
	for _, rec := range r.Records {
		b.WriteString(formatLogsRecordLine(rec))
		b.WriteByte('\n')
	}
	return b.String()
}

func formatLogsShowTruncationLine(r logmanage.ShowReport) string {
	return fmt.Sprintf("Logs truncated: returned_records=%d returned_bytes=%d max_records=%d max_bytes=%d.\n",
		r.ReturnedRecords, r.ReturnedBytes, r.MaxRecords, r.MaxBytes)
}

func formatLogsRecordLine(rec logmanage.Record) string {
	p := rec.Record
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s:%d %s %s %s", rec.Stream, rec.File, rec.Line, p.TS, p.Level, p.Event)
	appendLogField := func(name string, v any) {
		b.WriteByte(' ')
		b.WriteString(name)
		b.WriteByte('=')
		b.WriteString(encodeLogHumanValue(v))
	}
	if p.Mode != "" {
		appendLogField("mode", p.Mode)
	}
	if p.Profile != "" {
		appendLogField("profile", p.Profile)
	}
	if p.Operation != "" {
		appendLogField("operation", p.Operation)
	}
	if p.Result != "" {
		appendLogField("result", p.Result)
	}
	if p.ErrorCode != "" {
		appendLogField("error_code", p.ErrorCode)
	}
	if p.DurationMS != nil {
		appendLogField("duration_ms", *p.DurationMS)
	}
	if p.ExitCode != nil {
		appendLogField("exit_code", *p.ExitCode)
	}
	if p.TargetCount != nil {
		appendLogField("target_count", *p.TargetCount)
	}
	if p.Requested != nil {
		appendLogField("requested", *p.Requested)
	}
	if p.Resolved != nil {
		appendLogField("resolved", *p.Resolved)
	}
	if p.Skipped != nil {
		appendLogField("skipped", *p.Skipped)
	}
	if p.SourceKind != "" {
		appendLogField("source_kind", p.SourceKind)
	}
	if p.SourceClass != "" {
		appendLogField("source_class", p.SourceClass)
	}
	if p.SourceID != "" {
		appendLogField("source_id", p.SourceID)
	}
	if p.Sandbox != "" {
		appendLogField("sandbox", p.Sandbox)
	}
	if p.Backend != "" {
		appendLogField("backend", p.Backend)
	}
	if p.ArtifactCount != nil {
		appendLogField("artifact_count", *p.ArtifactCount)
	}
	if p.LogRetained != nil {
		appendLogField("log_retained", *p.LogRetained)
	}
	if p.URLOrigin != "" {
		appendLogField("url_origin", p.URLOrigin)
	}
	if p.Action != "" {
		appendLogField("action", p.Action)
	}
	if p.ApprovalKind != "" {
		appendLogField("approval_kind", p.ApprovalKind)
	}
	if p.ApprovalID != "" {
		appendLogField("approval_id", p.ApprovalID)
	}
	if p.Purpose != "" {
		appendLogField("purpose", p.Purpose)
	}
	if p.PolicyVersion != "" {
		appendLogField("policy_version", p.PolicyVersion)
	}
	if p.Scope != "" {
		appendLogField("scope", p.Scope)
	}
	if p.DestinationClass != "" {
		appendLogField("destination_class", p.DestinationClass)
	}
	if p.ByteCount != nil {
		appendLogField("byte_count", *p.ByteCount)
	}
	if p.Category != "" {
		appendLogField("category", p.Category)
	}
	if p.RecordCount != nil {
		appendLogField("record_count", *p.RecordCount)
	}
	if p.Commit != "" {
		appendLogField("commit", p.Commit)
	}
	if p.PackageBase != "" {
		appendLogField("package_base", p.PackageBase)
	}
	if p.ArtifactSHA256 != "" {
		appendLogField("artifact_sha256", p.ArtifactSHA256)
	}
	if p.OverrideKind != "" {
		appendLogField("override_kind", p.OverrideKind)
	}
	if p.DroppedCount != nil {
		appendLogField("dropped_count", *p.DroppedCount)
	}
	if len(p.TargetNames) > 0 {
		appendLogField("target_names", p.TargetNames)
	}
	return b.String()
}

// encodeLogHumanValue renders one validated field value as compact JSON with
// HTML escaping disabled, plus explicit escaping of C0/C1 controls, DEL,
// U+2028/U+2029, and Unicode bidi/format controls. No semantic redaction is
// applied to schema-valid values.
func encodeLogHumanValue(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return `""`
	}
	raw := strings.TrimSuffix(buf.String(), "\n")
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRuneInString(raw[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, "\\u%04x", raw[i])
			i++
			continue
		}
		if logHumanUnsafeRune(r) {
			writeUnicodeEscape(&b, r)
			i += size
			continue
		}
		b.WriteRune(r)
		i += size
	}
	return b.String()
}

func logHumanUnsafeRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	if r == 0x2028 || r == 0x2029 {
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

func writeUnicodeEscape(b *strings.Builder, r rune) {
	if r <= 0xffff {
		fmt.Fprintf(b, "\\u%04x", r)
		return
	}
	r -= 0x10000
	hi := 0xd800 + (r >> 10)
	lo := 0xdc00 + (r & 0x3ff)
	fmt.Fprintf(b, "\\u%04x\\u%04x", hi, lo)
}

// --- logs purge -------------------------------------------------------------

func (a *App) cmdLogsPurge(ctx context.Context, inv *invocation, operands []string) outcome {
	if fail := requireNoOperands("logs.purge", operands); fail != nil {
		return outcome{fail: fail}
	}
	if inv.opts.DryRun {
		return a.cmdLogsPurgeDryRun(ctx, inv)
	}
	return a.cmdLogsPurgeReal(ctx, inv)
}

func (a *App) cmdLogsPurgeDryRun(ctx context.Context, inv *invocation) outcome {
	if !inv.p.StateAvailable || inv.p.LogsDir == "" {
		return outcome{fail: logsUnavailableFailure("logs.purge")}
	}
	preview, err := logmanage.PreviewPurge(ctx, inv.p.LogsDir, a.logLimits())
	if err != nil {
		return outcome{fail: mapLogsFailure(err, "logs.purge")}
	}
	report := logmanage.PurgeReport{
		DryRun:  true,
		Exists:  preview.Exists,
		Summary: preview.Summary,
	}
	return logsPurgeOutcome(report)
}

func logsPurgeOutcome(report logmanage.PurgeReport) outcome {
	return outcome{
		data: report,
		human: func(w *jsonout.Writer) error {
			return w.WriteData(formatLogsPurgeHuman(report))
		},
		verbose: func(w *jsonout.Writer) error {
			return w.Verbose(fmt.Sprintf("logs.purge: dry_run=%s exists=%s total_files=%d total_bytes=%d",
				strconv.FormatBool(report.DryRun), strconv.FormatBool(report.Exists),
				report.Summary.TotalFiles, report.Summary.TotalBytes))
		},
	}
}

func (a *App) cmdLogsPurgeReal(ctx context.Context, inv *invocation) outcome {
	env := a.ttyEnv(inv.opts)
	if reason := logsPurgeTTYGateReason(env, inv.opts.NoInput); reason != "" {
		return outcome{fail: logsPurgeConsentFailure(reason)}
	}
	if !inv.p.StateAvailable || inv.p.LogsDir == "" {
		return outcome{fail: logsUnavailableFailure("logs.purge")}
	}
	if ctx != nil && ctx.Err() != nil {
		return outcome{fail: logsPurgeCancelledFailure("context_cancelled")}
	}
	preview, err := logmanage.PreviewPurge(ctx, inv.p.LogsDir, a.logLimits())
	if err != nil {
		return outcome{fail: mapLogsFailure(err, "logs.purge")}
	}
	if ctx != nil && ctx.Err() != nil {
		return outcome{fail: logsPurgeCancelledFailure("context_cancelled")}
	}

	// Preview and prompt are stderr-only in both human and JSON modes. No locks
	// are held across preview/write/prompt.
	if _, werr := io.WriteString(a.writerErr(), formatLogsPurgePreview(preview.Exists, preview.Summary)); werr != nil {
		return outcome{fail: logsIOErrorFailure("logs.purge")}
	}

	env = a.ttyEnv(inv.opts)
	capture := &logsPromptCapture{reader: env.Stdin}
	env.Stdin = capture
	confirmed, perr := env.Confirm(formatLogsPurgePrompt(preview.Summary))
	if perr != nil {
		if errors.Is(perr, tty.ErrConsentRequired) {
			return outcome{fail: logsPurgeConsentFailure("prompt_unavailable")}
		}
		if errors.Is(perr, tty.ErrCancelled) {
			return a.logsPurgePromptOutcome(perr, capture)
		}
		// Prompt write failure or other non-typed I/O failure.
		return outcome{fail: logsIOErrorFailure("logs.purge")}
	}
	if ctx != nil && ctx.Err() != nil {
		return outcome{fail: logsPurgeCancelledFailure("context_cancelled")}
	}
	if !confirmed {
		return outcome{fail: logsPurgeCancelledFailure("declined")}
	}
	if !logsASCIIYes(capture.line()) {
		return outcome{fail: logsPurgeCancelledFailure("invalid_input")}
	}

	report, err := logmanage.Purge(ctx, inv.p.LogsDir, a.logLimits(), &preview)
	if err != nil {
		return outcome{fail: mapLogsFailure(err, "logs.purge")}
	}
	return logsPurgeOutcome(report)
}

func (a *App) logsPurgePromptOutcome(perr error, capture *logsPromptCapture) outcome {
	var te *tty.Error
	if errors.As(perr, &te) {
		switch te.Reason {
		case "input ended before a response was entered":
			return outcome{fail: logsPurgeCancelledFailure("eof")}
		case "input line exceeds limit":
			return outcome{fail: logsPurgeCancelledFailure("overlong_input")}
		case "input could not be read":
			return outcome{fail: logsIOErrorFailure("logs.purge")}
		case "confirmation requires y or yes":
			line := ""
			if capture != nil {
				line = capture.line()
			}
			switch {
			case strings.TrimSpace(line) == "":
				return outcome{fail: logsPurgeCancelledFailure("empty_input")}
			case strings.EqualFold(line, "n"), strings.EqualFold(line, "no"):
				return outcome{fail: logsPurgeCancelledFailure("declined")}
			default:
				return outcome{fail: logsPurgeCancelledFailure("invalid_input")}
			}
		}
	}
	if errors.Is(perr, io.EOF) {
		return outcome{fail: logsPurgeCancelledFailure("eof")}
	}
	return outcome{fail: logsIOErrorFailure("logs.purge")}
}

func logsASCIIYes(line string) bool {
	if len(line) == 1 {
		return line[0] == 'y' || line[0] == 'Y'
	}
	if len(line) == 3 {
		asciiLower := func(c byte) byte {
			if c >= 'A' && c <= 'Z' {
				return c + ('a' - 'A')
			}
			return c
		}
		return asciiLower(line[0]) == 'y' && asciiLower(line[1]) == 'e' && asciiLower(line[2]) == 's'
	}
	return false
}

// logsPromptCapture records the bounded bytes consumed by tty.Environment.Confirm
// so cancellation reasons can distinguish an empty line, an explicit decline,
// and other invalid input without echoing input.
type logsPromptCapture struct {
	reader io.Reader
	buf    []byte
}

func (c *logsPromptCapture) Read(p []byte) (int, error) {
	if c == nil || c.reader == nil {
		return 0, io.EOF
	}
	n, err := c.reader.Read(p)
	if n > 0 && len(c.buf) < 8192 {
		remaining := 8192 - len(c.buf)
		if n > remaining {
			c.buf = append(c.buf, p[:remaining]...)
		} else {
			c.buf = append(c.buf, p[:n]...)
		}
	}
	return n, err
}

func (c *logsPromptCapture) line() string {
	if c == nil {
		return ""
	}
	raw := c.buf
	if idx := bytes.IndexByte(raw, '\n'); idx >= 0 {
		raw = raw[:idx]
	}
	return strings.TrimSuffix(string(raw), "\r")
}

func formatLogsPurgePreview(exists bool, s logmanage.PurgeSummary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "pscku logs purge plan (exists=%s):\n", strconv.FormatBool(exists))
	fmt.Fprintf(&b, "operational_files: %d\n", s.OperationalFiles)
	fmt.Fprintf(&b, "operational_bytes: %d\n", s.OperationalBytes)
	fmt.Fprintf(&b, "audit_files: %d\n", s.AuditFiles)
	fmt.Fprintf(&b, "audit_bytes: %d\n", s.AuditBytes)
	fmt.Fprintf(&b, "total_files: %d\n", s.TotalFiles)
	fmt.Fprintf(&b, "total_bytes: %d\n", s.TotalBytes)
	fmt.Fprintf(&b, "unknown_entries_preserved: %d\n", s.UnknownEntriesPreserved)
	return b.String()
}

func formatLogsPurgePrompt(s logmanage.PurgeSummary) string {
	return fmt.Sprintf(
		"Purge pscku logs (operational_files=%d, operational_bytes=%d, audit_files=%d, audit_bytes=%d)?",
		s.OperationalFiles, s.OperationalBytes, s.AuditFiles, s.AuditBytes)
}

func formatLogsPurgeHuman(r logmanage.PurgeReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Logs purge (dry_run=%s, exists=%s)\n",
		strconv.FormatBool(r.DryRun), strconv.FormatBool(r.Exists))
	fmt.Fprintf(&b, "operational_files: %d\n", r.Summary.OperationalFiles)
	fmt.Fprintf(&b, "operational_bytes: %d\n", r.Summary.OperationalBytes)
	fmt.Fprintf(&b, "audit_files: %d\n", r.Summary.AuditFiles)
	fmt.Fprintf(&b, "audit_bytes: %d\n", r.Summary.AuditBytes)
	fmt.Fprintf(&b, "total_files: %d\n", r.Summary.TotalFiles)
	fmt.Fprintf(&b, "total_bytes: %d\n", r.Summary.TotalBytes)
	fmt.Fprintf(&b, "vanished_files: %d\n", r.Summary.VanishedFiles)
	fmt.Fprintf(&b, "vanished_bytes: %d\n", r.Summary.VanishedBytes)
	fmt.Fprintf(&b, "unknown_entries_preserved: %d\n", r.Summary.UnknownEntriesPreserved)
	fmt.Fprintf(&b, "locks_created: %d\n", r.Summary.LocksCreated)
	return b.String()
}
