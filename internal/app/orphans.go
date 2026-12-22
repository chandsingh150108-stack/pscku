package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"pscku/internal/errs"
	"pscku/internal/jsonout"
	"pscku/internal/orphan"
	"pscku/internal/orphanacq"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
	"pscku/internal/plannerbridge"
)

const (
	orphanWarningStale           = "metadata.stale"
	orphanWarningIncludeForeign  = "remove.include_foreign"
	orphanWarningIncludeOptional = "remove.include_optional"
	orphanWarningHoldExcluded    = "remove.hold_excluded"
	orphanWarningBackupFiles     = "remove.backup_files"

	orphanStaleMessage           = "using existing sync databases; orphan classification may be stale; refresh is never automatic"
	orphanIncludeForeignMessage  = "--include-foreign allows removal of foreign packages"
	orphanIncludeOptionalMessage = "--include-optional allows removal of optional dependencies"
	orphanHoldExcludedMessage    = "one or more dependency packages matching HoldPkg were protected"
	orphanBackupFilesMessage     = "modified backup files may be saved as .pacsave during removal"
)

type orphanExecutionState struct {
	selection *orphan.Selection
	fresh     []dataFreshness
}

// orphanConfigLoader returns the only strict host orphan configuration seam:
// Deps.LoadOrphanConfig when injected, otherwise the fixed production
// pacmanconf.LoadStrict("/etc/pacman.conf"). No config path override exists.
func (a *App) orphanConfigLoader() orphanacq.LoadConfigFunc {
	if a.deps.LoadOrphanConfig != nil {
		return a.deps.LoadOrphanConfig
	}
	return func() (*pacmanconf.Config, error) {
		return pacmanconf.LoadStrict("/etc/pacman.conf")
	}
}

// resolveOrphanConfig performs strict orphan configuration resolution and
// adaptation for step 8. It never fabricates defaults on failure.
func (a *App) resolveOrphanConfig() (plannerbridge.ResolvedConfig, *appFailure) {
	cfg, err := orphanacq.ResolveConfig(a.orphanConfigLoader())
	if err != nil {
		return plannerbridge.ResolvedConfig{}, mapOrphanAcqError(err)
	}
	return cfg, nil
}

// orphanRunner selects the single runner used for both orphan queries:
// injected OrphanRunner, then a test generic Runner, then the bounded
// production LimitedExecRunner.
func (a *App) orphanRunner() pacman.Runner {
	if a.deps.OrphanRunner != nil {
		return a.deps.OrphanRunner
	}
	if a.deps.Runner != nil {
		return a.deps.Runner
	}
	return pacman.LimitedExecRunner{}
}

// validateOrphanOperandsAndKeep performs step-9 validation after strict
// configuration resolution. Any operand is rejected first; then every raw
// --keep occurrence is validated in order before deduplication and raw caps.
func validateOrphanOperandsAndKeep(inv *invocation, operands []string) (plannerbridge.SelectionSpec, *appFailure) {
	if len(operands) > 0 {
		argIndex := 1
		if inv != nil && len(inv.operandIndexes) > 0 && inv.operandIndexes[0] > 0 {
			argIndex = inv.operandIndexes[0]
		}
		return plannerbridge.SelectionSpec{}, newFailure(
			errs.CodeUsageInvalidArgument,
			"remove --orphans does not accept package operands",
			"run remove --orphans without package operands",
			map[string]any{
				"command":        "remove",
				"option":         "--orphans",
				"argument_index": argIndex,
			},
			errs.ExitUsage,
		)
	}
	if inv == nil {
		return plannerbridge.SelectionSpec{}, newFailure(errs.CodeRuntimeError, "missing invocation state", "", nil, errs.ExitRuntime)
	}
	opts := inv.opts
	values := opts.Keep
	type keepOccurrence struct {
		value      string
		valueIndex int
	}
	occurrences := make([]keepOccurrence, 0, len(values))
	if len(opts.KeepArguments) == len(values) {
		for i, arg := range opts.KeepArguments {
			valueIndex := arg.ValueIndex
			if valueIndex <= 0 {
				valueIndex = i + 1
			}
			occurrences = append(occurrences, keepOccurrence{value: arg.Value, valueIndex: valueIndex})
		}
	} else {
		for i, value := range values {
			occurrences = append(occurrences, keepOccurrence{value: value, valueIndex: i + 1})
		}
	}

	// Validate every raw occurrence first: empty, control/format-containing,
	// or invalid UTF-8 values are invalid arguments; remaining package-name
	// grammar failures are invalid targets. Duplicates are not deduplicated
	// until each occurrence has validated.
	for _, occ := range occurrences {
		if occ.value == "" || keepValueHasControlOrFormat(occ.value) {
			return plannerbridge.SelectionSpec{}, newFailure(
				errs.CodeUsageInvalidArgument,
				"invalid orphan keep selection",
				"supply valid exact package names within --keep limits",
				map[string]any{
					"option":      "--keep",
					"value_index": occ.valueIndex,
				},
				errs.ExitUsage,
			)
		}
		if !validOrphanKeepName(occ.value) {
			return plannerbridge.SelectionSpec{}, newFailure(
				errs.CodeUsageInvalidTarget,
				"invalid orphan keep package name",
				"supply valid exact package names within --keep limits",
				map[string]any{
					"option":      "--keep",
					"value_index": occ.valueIndex,
				},
				errs.ExitUsage,
			)
		}
	}
	if len(occurrences) > orphan.MaxKeepOccurrences {
		return plannerbridge.SelectionSpec{}, invalidOrphanKeepLimitFailure("too_many_values")
	}
	totalRawBytes := 0
	for _, occ := range occurrences {
		totalRawBytes += len(occ.value)
		if totalRawBytes > orphan.MaxKeepRawBytes {
			return plannerbridge.SelectionSpec{}, invalidOrphanKeepLimitFailure("value_bytes_exceeded")
		}
	}
	spec, err := plannerbridge.ParseOrphanSelection(opts.IncludeForeign, opts.IncludeOptional, values)
	if err != nil {
		return plannerbridge.SelectionSpec{}, mapOrphanRequestError(err)
	}
	// Defensive occurrence-count check: ParseOrphanSelection also validates
	// distinct-name caps and canonicalizes keep.
	if len(spec.Orphans.Keep) > orphan.MaxKeepEntries {
		return plannerbridge.SelectionSpec{}, invalidOrphanKeepLimitFailure("too_many_values")
	}
	return spec, nil
}

func invalidOrphanKeepLimitFailure(reason string) *appFailure {
	return newFailure(
		errs.CodeUsageInvalidArgument,
		"invalid orphan keep selection",
		"supply valid exact package names within --keep limits",
		map[string]any{"option": "--keep", "reason": reason},
		errs.ExitUsage,
	)
}

// keepValueHasControlOrFormat reports whether value is invalid UTF-8 or
// contains a Unicode control (Cc) or format (Cf) rune, matching the pure
// orphan policy's classification of control-containing keep values.
func keepValueHasControlOrFormat(value string) bool {
	if !utf8.ValidString(value) {
		return true
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

// validOrphanKeepName checks the exact installed package-name grammar
// ^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$ over 1..255 ASCII bytes.
func validOrphanKeepName(name string) bool {
	if len(name) < 1 || len(name) > 255 {
		return false
	}
	first := name[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') ||
		(first >= '0' && first <= '9') || first == '@' || first == '_' || first == '+') {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '@' || c == '.' || c == '_' || c == '+' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// buildOrphanPlan acquires snapshot/selection and resolves the orphan plan.
// For snapshot #1 the step-8 pre-resolved configuration is reused; a nil
// pre-resolved configuration (snapshot #2) resolves strict configuration
// freshly.
func (a *App) buildOrphanPlan(ctx context.Context, inv *invocation, req plannerbridge.Request, command string, preResolved *plannerbridge.ResolvedConfig) planResult {
	if req.Selection == nil {
		return planResult{failure: newFailure(errs.CodeRuntimeError, "orphan planning request is missing selection", "", nil, errs.ExitRuntime)}
	}
	var cfg plannerbridge.ResolvedConfig
	if preResolved != nil {
		cfg = *preResolved
	} else {
		resolved, fail := a.resolveOrphanConfig()
		if fail != nil {
			return planResult{failure: fail}
		}
		cfg = resolved
	}
	policy, err := orphan.NormalizePolicy(orphan.Policy{
		IncludeForeign:  req.Selection.Orphans.IncludeForeign,
		IncludeOptional: req.Selection.Orphans.IncludeOptional,
		Keep:            append([]string(nil), req.Selection.Orphans.Keep...),
	})
	if err != nil {
		return planResult{failure: mapOrphanPolicyError(err)}
	}
	runner := a.orphanRunner()
	acq, err := orphanacq.New(runner, cfg, policy)
	if err != nil {
		return planResult{failure: mapOrphanAcqError(err)}
	}
	acquired, err := acq.Acquire(ctx)
	if err != nil {
		return planResult{failure: mapOrphanAcqError(err)}
	}
	unresolved, unresFail := a.readUnresolvedOperations(inv)
	if unresFail != nil {
		return planResult{failure: unresFail}
	}
	catalog := plannerbridge.BuildOrphanCatalog(cfg, acquired.Installed.SnapshotID, inv.effectiveOffline())
	input := plannerbridge.Input{
		Config:               cfg,
		Catalog:              catalog,
		Installed:            acquired.Installed,
		UnresolvedOperations: unresolved,
		Orphan: &plannerbridge.OrphanContext{
			Snapshot: acquired.Snapshot,
			Policy:   policy,
		},
	}
	resolution, rerr := plannerbridge.ResolveOrphan(req, input)
	if rerr != nil {
		return planResult{plan: resolution.Plan, failure: mapOrphanResolveFailure(command, resolution.Plan, rerr)}
	}
	if resolution.Plan == nil {
		return planResult{failure: newFailure(errs.CodeRuntimeError, "orphan planner returned no plan", "", nil, errs.ExitRuntime)}
	}
	if resolution.Plan.Status == plannerbridge.PlanBlocked {
		return planResult{plan: resolution.Plan, failure: mapOrphanResolveFailure(command, resolution.Plan, nil)}
	}
	if resolution.Selection == nil {
		return planResult{plan: resolution.Plan, failure: newFailure(errs.CodeRuntimeError, "orphan planner returned no selection", "", nil, errs.ExitRuntime)}
	}
	fresh := orphanFreshnessFromObservations(acquired.SyncObservations, inv.effectiveOffline(), a.now())
	return planResult{
		plan:      resolution.Plan,
		fresh:     fresh,
		selection: resolution.Selection,
	}
}

// orphanFreshnessFromObservations maps sync-DB mtime observations in
// configured repository order to dry-run freshness entries outside digests.
func orphanFreshnessFromObservations(observations []orphanacq.SyncDBObservation, offline bool, now time.Time) []dataFreshness {
	out := make([]dataFreshness, 0, len(observations))
	nowUTC := now.UTC()
	for _, obs := range observations {
		f := dataFreshness{
			Source:   sourceRef{Kind: "official", ID: obs.Repo},
			Offline:  offline,
			Stale:    offline,
			Revision: nil,
		}
		if obs.Valid && !obs.FetchedAt.IsZero() && obs.FetchedAt.Unix() > 0 {
			fetched := obs.FetchedAt.UTC()
			formatted := fetched.Format(time.RFC3339)
			f.FetchedAt = &formatted
			if nowUTC.Before(fetched) {
				// Clock rollback or unsynchronized clock: unknown age, stale.
				f.Stale = true
			} else {
				elapsed := nowUTC.Sub(fetched)
				age := int64(elapsed / time.Second)
				f.AgeSeconds = &age
				if elapsed > 24*time.Hour {
					f.Stale = true
				}
			}
		} else {
			f.Stale = true
		}
		if offline {
			f.Stale = true
		}
		out = append(out, f)
	}
	return out
}

// orphanRemoveTargets extracts exact sorted ActionRemove names from the final
// revalidated plan for the fixed helper ActionRemove request.
func orphanRemoveTargets(plan *plannerbridge.Plan) []string {
	names := make([]string, 0)
	if plan != nil {
		for _, node := range plan.Nodes {
			if node.Action == plannerbridge.ActionRemove {
				names = append(names, node.Name)
			}
		}
	}
	sort.Strings(names)
	return names
}

func buildOrphanDryRunData(plan *plannerbridge.Plan, command string, fresh []dataFreshness, selection *orphan.Selection) dryRunData {
	data := buildDryRunData(plan, command, fresh)
	if selection != nil {
		out := selection.Output()
		data.Orphans = &out
		data.RequiresConfirmation = !selection.NoOp
	}
	return data
}

func buildOrphanCompletedData(plan *plannerbridge.Plan, command string, selection *orphan.Selection) completedData {
	data := buildCompletedData(plan, command)
	if selection != nil {
		out := selection.Output()
		data.Orphans = &out
	}
	return data
}

// orphanOutcomeWarnings builds user-facing warnings on successful orphan
// outcomes: existing non-orphan plan warnings (for example unresolved
// operation warnings), then the fixed orphan warning order. Internal
// planner.orphan.* diagnostics are never user-facing.
func orphanOutcomeWarnings(plan *plannerbridge.Plan, selection *orphan.Selection, fresh []dataFreshness) []jsonout.Warning {
	out := make([]jsonout.Warning, 0, 5)
	seen := map[string]struct{}{}
	appendWarning := func(code, message string) {
		if code == "" {
			return
		}
		if _, dup := seen[code]; dup {
			return
		}
		seen[code] = struct{}{}
		out = append(out, jsonout.Warning{Code: code, Message: message})
	}
	fixed := func(code string) bool {
		switch code {
		case orphanWarningStale, orphanWarningIncludeForeign, orphanWarningIncludeOptional,
			orphanWarningHoldExcluded, orphanWarningBackupFiles:
			return true
		}
		return false
	}
	if plan != nil {
		for _, d := range plan.Diagnostics {
			if d.Severity != plannerbridge.SeverityWarning {
				continue
			}
			if strings.HasPrefix(d.Code, "planner.orphan.") || fixed(d.Code) {
				continue
			}
			appendWarning(d.Code, d.Message)
		}
	}
	stale := false
	for _, f := range fresh {
		if f.Stale {
			stale = true
			break
		}
	}
	if stale {
		appendWarning(orphanWarningStale, orphanStaleMessage)
	}
	if selection == nil {
		return out
	}
	if selection.IncludeForeign {
		appendWarning(orphanWarningIncludeForeign, orphanIncludeForeignMessage)
	}
	if selection.IncludeOptional {
		appendWarning(orphanWarningIncludeOptional, orphanIncludeOptionalMessage)
	}
	if len(selection.HoldExclusions) > 0 {
		appendWarning(orphanWarningHoldExcluded, orphanHoldExcludedMessage)
	}
	if !selection.NoOp {
		appendWarning(orphanWarningBackupFiles, orphanBackupFilesMessage)
	}
	return out
}

// orphanPreviewText renders the deterministic human preview, including the
// exact two-line no-op text.
func orphanPreviewText(plan *plannerbridge.Plan, selection *orphan.Selection) string {
	digest := ""
	if plan != nil {
		digest = plan.PlanDigest
	}
	if selection == nil || selection.NoOp {
		return fmt.Sprintf("remove --orphans plan %s\nno orphan candidates; nothing to remove\n", digest)
	}
	out := selection.Output()
	var b strings.Builder
	fmt.Fprintf(&b, "remove --orphans plan %s\n", digest)
	fmt.Fprintf(&b, "include_foreign=%t include_optional=%t keep=%s\n",
		out.IncludeForeign, out.IncludeOptional, commaOrNone(out.Keep, "none"))
	fmt.Fprintf(&b, "will remove (%d):\n", len(out.Candidates))
	for _, c := range out.Candidates {
		fmt.Fprintf(&b, "  %s %s classification=%s reason=dependency foreign=%t optional=%t optional_of=%s required_by=%s\n",
			c.Name, c.Version, c.Classification, c.Foreign, c.Optional,
			commaOrDash(c.OptionalOf), commaOrDash(c.RequiredBy))
	}
	fmt.Fprintf(&b, "protected (%d):\n", len(out.Protected))
	for _, p := range out.Protected {
		fmt.Fprintf(&b, "  %s %s reasons=%s required_by=%s optional_of=%s\n",
			p.Name, p.Version, commaOrDash(p.Reasons), commaOrDash(p.RequiredBy), commaOrDash(p.OptionalOf))
	}
	fmt.Fprintf(&b, "hold exclusions: %s\n", commaOrNone(selection.HoldExclusions, "none"))
	if out.IncludeForeign {
		b.WriteString("opt-in: --include-foreign permits removal of foreign packages\n")
	}
	if out.IncludeOptional {
		b.WriteString("opt-in: --include-optional permits removal of optional dependencies\n")
	}
	b.WriteString("backup: modified backup files may be saved as .pacsave during removal\n")
	return b.String()
}

func commaOrNone(values []string, empty string) string {
	if len(values) == 0 {
		return empty
	}
	return strings.Join(values, ",")
}

func commaOrDash(values []string) string {
	if len(values) == 0 {
		return "-"
	}
	return strings.Join(values, ",")
}

func orphanRevalidationFailedFailure(command, expected string, failure *appFailure) *appFailure {
	details := map[string]any{
		"operation":            command,
		"expected_plan_digest": expected,
		"reason":               "revalidation_failed",
	}
	if failure != nil && failure.err.Details != nil {
		if diags, ok := failure.err.Details["diagnostics"]; ok {
			details["diagnostics"] = diags
		}
	}
	return newFailure(
		errs.CodePlanStale,
		"plan could not be revalidated before elevation",
		"re-run the command and preview the current plan",
		details,
		errs.ExitPolicy,
	)
}

// mapOrphanAcqError maps typed orphan acquisition/config/preflight errors to
// existing canonical CLI failures with bounded details and no raw content.
func mapOrphanAcqError(err error) *appFailure {
	if err == nil {
		return nil
	}
	var ae *orphanacq.Error
	if !errors.As(err, &ae) || ae == nil {
		return mapError(err)
	}
	code := ae.Code
	if !errs.IsCanonicalCode(code) {
		code = errs.CodeRuntimeError
	}
	details := map[string]any{}
	if ae.Details != nil {
		for _, key := range []string{"operation", "reason", "option", "value_index", "targets"} {
			if v, ok := ae.Details[key]; ok {
				details[key] = v
			}
		}
	}
	if _, ok := details["operation"]; !ok {
		details["operation"] = "remove"
	}
	if code == errs.CodeConfigSyntax {
		if field := closedOrphanTokenValue(ae.Field); field != "" {
			details["field"] = field
		}
	}
	message := "orphan acquisition failed"
	hint := ""
	switch code {
	case errs.CodeConfigUnreadable:
		message = "host pacman configuration could not be read"
		hint = "verify the host pacman configuration"
	case errs.CodeConfigSyntax:
		message = "host pacman configuration is invalid"
		hint = "fix the host pacman configuration"
	case errs.CodePolicyRootOverrideDenied:
		message = "alternate root is not supported for orphan removal"
		hint = "run orphan removal against the host root /"
	case errs.CodeEnvironmentMissingTool:
		message = "required orphan acquisition tool is unavailable"
		hint = "install pacman or inject an orphan runner"
	case errs.CodeEnvironmentPermission:
		message = "orphan acquisition paths are not readable"
		hint = "ensure the host pacman database paths are readable"
	case errs.CodeSourceUnavailable:
		message = "orphan metadata source is unavailable"
		hint = "verify the host pacman configuration and local/sync databases"
	case errs.CodePolicyRefused:
		message = "orphan metadata was refused"
		hint = "repair installed package metadata and retry"
	case errs.CodeCancelled:
		message = "orphan acquisition was cancelled"
	case errs.CodeUsageInvalidTarget, errs.CodeUsageInvalidArgument:
		message = "invalid orphan keep selection"
		hint = "supply valid exact package names within --keep limits"
	case errs.CodePackageNotFound:
		message = "one or more --keep packages are not installed"
		hint = "supply installed package names with --keep"
	default:
		code = errs.CodeRuntimeError
	}
	return newFailure(code, message, hint, details, errs.ExitForCode(code))
}

func mapOrphanPolicyError(err error) *appFailure {
	var oe *orphan.Error
	if errors.As(err, &oe) && oe != nil {
		code := oe.Code
		if !errs.IsCanonicalCode(code) {
			code = errs.CodeRuntimeError
		}
		details := map[string]any{}
		if oe.Details != nil {
			for _, key := range []string{"option", "reason", "value_index"} {
				if v, ok := oe.Details[key]; ok {
					details[key] = v
				}
			}
		}
		if code == errs.CodeUsageInvalidTarget || code == errs.CodeUsageInvalidArgument {
			if len(details) == 0 {
				details["option"] = "--keep"
			}
			return newFailure(code, "invalid orphan keep selection", "supply valid exact package names within --keep limits", details, errs.ExitUsage)
		}
	}
	return mapError(err)
}

// mapOrphanRequestError maps plannerbridge ParseRequest/ParseOrphanSelection
// validation failures with exact usage details (no diagnostics wrapper).
func mapOrphanRequestError(err error) *appFailure {
	if err == nil {
		return nil
	}
	var typed *plannerbridge.TypedError
	if errors.As(err, &typed) && typed != nil {
		if fail := mapOrphanTypedUsageFailure(typed); fail != nil {
			return fail
		}
	}
	return mapError(err)
}

func mapOrphanTypedUsageFailure(typed *plannerbridge.TypedError) *appFailure {
	if typed == nil {
		return nil
	}
	code := typed.CLICode()
	if code != errs.CodeUsageInvalidTarget && code != errs.CodeUsageInvalidArgument {
		return nil
	}
	details := map[string]any{}
	if typed.Diagnostic.Details != nil {
		for _, key := range []string{"option", "reason", "value_index"} {
			if v, ok := typed.Diagnostic.Details[key]; ok {
				details[key] = v
			}
		}
	}
	if len(details) == 0 {
		details["option"] = "--keep"
	}
	exit := typed.Hint.ExitCode
	if exit == 0 {
		exit = errs.ExitForCode(code)
	}
	return newFailure(code, "invalid orphan keep selection", typed.Diagnostic.Hint, details, exit)
}

// mapOrphanResolveFailure maps plannerbridge orphan resolution/selection
// failures. Workspace known orphan codes return exact closed details; other
// blocked-plan failures fall back to the existing planBlockedFailure shape.
func mapOrphanResolveFailure(command string, plan *plannerbridge.Plan, err error) *appFailure {
	var typed *plannerbridge.TypedError
	if err != nil {
		errors.As(err, &typed)
	}
	if typed == nil && plan != nil {
		for _, d := range plan.Diagnostics {
			if d.Severity == plannerbridge.SeverityError {
				typed = &plannerbridge.TypedError{Diagnostic: d, Hint: plannerbridge.HintForDiagnostic(d)}
				break
			}
		}
	}
	if typed != nil {
		if fail := mapOrphanTypedFailure(typed); fail != nil {
			return fail
		}
	}
	if plan != nil {
		return planBlockedFailure(command, plan, err)
	}
	if err != nil {
		return mapError(err)
	}
	return newFailure(errs.CodeRuntimeError, "orphan plan resolution failed", "", nil, errs.ExitRuntime)
}

func mapOrphanTypedFailure(typed *plannerbridge.TypedError) *appFailure {
	if typed == nil {
		return nil
	}
	code := typed.CLICode()
	if code == "" {
		return nil
	}
	exit := typed.Hint.ExitCode
	if exit == 0 {
		exit = errs.ExitForCode(code)
	}
	diag := typed.Diagnostic
	switch code {
	case errs.CodeUsageInvalidTarget, errs.CodeUsageInvalidArgument:
		return mapOrphanTypedUsageFailure(typed)
	case errs.CodePackageNotFound:
		details := map[string]any{
			"operation": "remove",
			"targets":   sortedStringTargets(diag.Details["targets"]),
		}
		return newFailure(
			errs.CodePackageNotFound,
			"one or more --keep packages are not installed",
			"supply installed package names with --keep",
			details,
			errs.ExitNotFound,
		)
	case errs.CodePolicyRefused:
		reason := closedOrphanToken(diag.Details, "reason")
		if reason == "" {
			reason = "installed_metadata_invalid"
		}
		return newFailure(
			errs.CodePolicyRefused,
			"orphan selection was refused",
			"repair installed package metadata or adjust the orphan selection policy and retry",
			map[string]any{"operation": "remove", "reason": reason},
			errs.ExitPolicy,
		)
	case errs.CodePolicyHoldPkg:
		reason := closedOrphanToken(diag.Details, "reason")
		if reason == "" {
			reason = "hold_candidate"
		}
		return newFailure(
			errs.CodePolicyHoldPkg,
			"orphan target matches HoldPkg",
			"adjust HoldPkg or keep the package explicitly",
			map[string]any{"operation": "remove", "reason": reason},
			errs.ExitPolicy,
		)
	case errs.CodePolicyRootOverrideDenied:
		return newFailure(
			errs.CodePolicyRootOverrideDenied,
			"alternate root is not supported for orphan removal",
			"run orphan removal against the host root /",
			map[string]any{"operation": "remove", "reason": "alternate_root_unsupported"},
			errs.ExitPolicy,
		)
	case errs.CodeConfigSyntax:
		reason := closedOrphanToken(diag.Details, "reason")
		if reason == "" {
			reason = "pacman_config_syntax"
		}
		details := map[string]any{"operation": "remove", "reason": reason}
		if field := closedOrphanToken(diag.Details, "field"); field != "" {
			details["field"] = field
		}
		return newFailure(
			errs.CodeConfigSyntax,
			"orphan configuration is invalid",
			"fix the host pacman configuration",
			details,
			errs.ExitConfig,
		)
	case errs.CodeCancelled:
		return newFailure(errs.CodeCancelled, "operation was cancelled", "", nil, errs.ExitPolicy)
	}
	return nil
}

func sortedStringTargets(raw any) []string {
	var targets []string
	switch value := raw.(type) {
	case []string:
		targets = append(targets, value...)
	case []any:
		for _, item := range value {
			if s, ok := item.(string); ok {
				targets = append(targets, s)
			}
		}
	}
	if len(targets) == 0 {
		return []string{}
	}
	sort.Strings(targets)
	out := targets[:0]
	for _, name := range targets {
		if len(out) > 0 && out[len(out)-1] == name {
			continue
		}
		out = append(out, name)
	}
	return out
}

func closedOrphanToken(details map[string]any, key string) string {
	if details == nil {
		return ""
	}
	value, ok := details[key].(string)
	if !ok {
		return ""
	}
	return closedOrphanTokenValue(value)
}

func closedOrphanTokenValue(value string) string {
	if value == "" || len(value) > 64 {
		return ""
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return ""
	}
	return value
}

// orphanPromptWriter records completion of the prompt write so context
// cancellation can return without racing later stderr emission.
type orphanPromptWriter struct {
	w       io.Writer
	once    sync.Once
	written chan struct{}
}

func newOrphanPromptWriter(w io.Writer) *orphanPromptWriter {
	return &orphanPromptWriter{w: w, written: make(chan struct{})}
}

func (p *orphanPromptWriter) Write(b []byte) (int, error) {
	if p == nil {
		return 0, io.ErrClosedPipe
	}
	if p.w == nil {
		p.markWritten()
		return 0, io.ErrClosedPipe
	}
	n, err := p.w.Write(b)
	p.markWritten()
	return n, err
}

func (p *orphanPromptWriter) markWritten() {
	p.once.Do(func() {
		if p.written != nil {
			close(p.written)
		}
	})
}
