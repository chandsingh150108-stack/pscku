package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strings"

	"pscku/internal/cliargs"
	"pscku/internal/elevation"
	"pscku/internal/errs"
	"pscku/internal/jsonout"
	"pscku/internal/officialsearch"
	"pscku/internal/orphan"
	"pscku/internal/pacmanconf"
	"pscku/internal/plannerbridge"
)

func init() {
	mapPlannerError = mapPlannerBridgeError
}

func mapPlannerBridgeError(err error) *appFailure {
	var typed *plannerbridge.TypedError
	if !errors.As(err, &typed) || typed == nil {
		return nil
	}
	code := typed.CLICode()
	if code == "" {
		code = errs.CodeRuntimeError
	}
	details := map[string]any{}
	if typed.Diagnostic.Details != nil {
		for k, v := range typed.Diagnostic.Details {
			details[k] = v
		}
	}
	details["diagnostics"] = canonicalDiagnostics([]plannerbridge.Diagnostic{typed.Diagnostic})
	exit := typed.Hint.ExitCode
	if exit == 0 {
		exit = errs.ExitForCode(code)
	}
	return &appFailure{
		err: jsonout.Error{
			Code:    code,
			Message: typed.Diagnostic.Message,
			Details: details,
			Hint:    typed.Diagnostic.Hint,
		},
		exit: exit,
	}
}

func canonicalDiagnostics(in []plannerbridge.Diagnostic) []errs.Diagnostic {
	out := make([]errs.Diagnostic, 0, len(in))
	for _, d := range in {
		stage := strings.ToLower(d.Stage)
		nd := errs.NewDiagnostic(d.Severity, d.Code, stage, d.Message)
		if d.Subject != "" {
			nd = nd.WithSubject(d.Subject)
		}
		if d.Details != nil {
			nd = nd.WithDetails(d.Details)
		}
		if d.Hint != "" {
			nd = nd.WithHint(d.Hint)
		}
		if d.Retryable != "" {
			nd = nd.WithRetryable(d.Retryable)
		}
		out = append(out, *nd)
	}
	return out
}

type planResult struct {
	plan      *plannerbridge.Plan
	fresh     []dataFreshness
	selection *orphan.Selection
	failure   *appFailure
}

type packageChange struct {
	Name    string     `json:"name"`
	Version string     `json:"version"`
	Source  *sourceRef `json:"source"`
	Action  string     `json:"action"`
}

type upgradeChange struct {
	Name        string    `json:"name"`
	FromVersion string    `json:"from_version"`
	ToVersion   string    `json:"to_version"`
	Source      sourceRef `json:"source"`
}

type dryRunChanges struct {
	Install []packageChange `json:"install"`
	Upgrade []upgradeChange `json:"upgrade"`
	Remove  []packageChange `json:"remove"`
}

type dryRunData struct {
	DryRun               bool            `json:"dry_run"`
	Operation            string          `json:"operation"`
	PlanDigest           string          `json:"plan_digest"`
	RequiresConfirmation bool            `json:"requires_confirmation"`
	RequiresReview       bool            `json:"requires_review"`
	Changes              dryRunChanges   `json:"changes"`
	ManualEffectFlags    []string        `json:"manual_effect_flags"`
	Freshness            []dataFreshness `json:"freshness"`
	Orphans              *orphan.Output  `json:"orphans,omitempty"`
}

type completedPackage struct {
	Name    string     `json:"name"`
	Version string     `json:"version"`
	Source  *sourceRef `json:"source"`
}

type completedUpgrade struct {
	Name        string     `json:"name"`
	FromVersion string     `json:"from_version"`
	ToVersion   string     `json:"to_version"`
	Source      *sourceRef `json:"source"`
}

type completedChanges struct {
	Installed []completedPackage `json:"installed"`
	Upgraded  []completedUpgrade `json:"upgraded"`
	Removed   []completedPackage `json:"removed"`
}

type completedData struct {
	DryRun            bool             `json:"dry_run"`
	Operation         string           `json:"operation"`
	Completed         bool             `json:"completed"`
	Changes           completedChanges `json:"changes"`
	ManualEffectFlags []string         `json:"manual_effect_flags"`
	Orphans           *orphan.Output   `json:"orphans,omitempty"`
}

func manualEffectFlags() []string {
	return []string{"hooks", "scriptlets", ".pacnew", "reboot"}
}

func sourceForNode(node plannerbridge.ResolvedNode) *sourceRef {
	if strings.EqualFold(node.SourceKind, "OFFICIAL") && node.SourceID != "" {
		return &sourceRef{Kind: "official", ID: node.SourceID}
	}
	return nil
}

func buildDryRunData(plan *plannerbridge.Plan, command string, fresh []dataFreshness) dryRunData {
	changes := dryRunChanges{
		Install: []packageChange{},
		Upgrade: []upgradeChange{},
		Remove:  []packageChange{},
	}
	if plan != nil {
		for _, node := range plan.Nodes {
			switch node.Action {
			case plannerbridge.ActionInstall:
				changes.Install = append(changes.Install, packageChange{
					Name:    node.Name,
					Version: node.Version,
					Source:  sourceForNode(node),
					Action:  "install",
				})
			case plannerbridge.ActionUpgrade:
				src := sourceRef{}
				if s := sourceForNode(node); s != nil {
					src = *s
				}
				changes.Upgrade = append(changes.Upgrade, upgradeChange{
					Name:        node.Name,
					FromVersion: node.InstalledVersion,
					ToVersion:   node.Version,
					Source:      src,
				})
			case plannerbridge.ActionRemove:
				changes.Remove = append(changes.Remove, packageChange{
					Name:    node.Name,
					Version: node.Version,
					Source:  sourceForNode(node),
					Action:  "remove",
				})
			}
		}
	}
	nonEmpty := len(changes.Install) > 0 || len(changes.Upgrade) > 0 || len(changes.Remove) > 0
	if fresh == nil {
		fresh = []dataFreshness{}
	}
	digest := ""
	if plan != nil {
		digest = plan.PlanDigest
	}
	return dryRunData{
		DryRun:               true,
		Operation:            command,
		PlanDigest:           digest,
		RequiresConfirmation: nonEmpty,
		RequiresReview:       false,
		Changes:              changes,
		ManualEffectFlags:    manualEffectFlags(),
		Freshness:            fresh,
	}
}

func buildCompletedData(plan *plannerbridge.Plan, command string) completedData {
	changes := completedChanges{
		Installed: []completedPackage{},
		Upgraded:  []completedUpgrade{},
		Removed:   []completedPackage{},
	}
	if plan != nil {
		for _, node := range plan.Nodes {
			switch node.Action {
			case plannerbridge.ActionInstall:
				changes.Installed = append(changes.Installed, completedPackage{
					Name:    node.Name,
					Version: node.Version,
					Source:  sourceForNode(node),
				})
			case plannerbridge.ActionUpgrade:
				changes.Upgraded = append(changes.Upgraded, completedUpgrade{
					Name:        node.Name,
					FromVersion: node.InstalledVersion,
					ToVersion:   node.Version,
					Source:      sourceForNode(node),
				})
			case plannerbridge.ActionRemove:
				changes.Removed = append(changes.Removed, completedPackage{
					Name:    node.Name,
					Version: node.Version,
					Source:  sourceForNode(node),
				})
			}
		}
	}
	return completedData{
		DryRun:            false,
		Operation:         command,
		Completed:         true,
		Changes:           changes,
		ManualEffectFlags: manualEffectFlags(),
	}
}

func planWarningList(plan *plannerbridge.Plan) []jsonout.Warning {
	if plan == nil {
		return nil
	}
	out := make([]jsonout.Warning, 0)
	for _, d := range plan.Diagnostics {
		if d.Severity == plannerbridge.SeverityWarning {
			out = append(out, jsonout.Warning{Code: d.Code, Message: d.Message})
		}
	}
	return out
}

func planSummaryLines(command string, plan *plannerbridge.Plan) []string {
	lines := []string{fmt.Sprintf("%s plan %s", command, plan.PlanDigest)}
	for _, node := range plan.Nodes {
		switch node.Action {
		case plannerbridge.ActionInstall:
			lines = append(lines, fmt.Sprintf("  install %s %s", node.Name, node.Version))
		case plannerbridge.ActionUpgrade:
			lines = append(lines, fmt.Sprintf("  upgrade %s %s -> %s", node.Name, node.InstalledVersion, node.Version))
		case plannerbridge.ActionRemove:
			lines = append(lines, fmt.Sprintf("  remove %s %s", node.Name, node.Version))
		}
	}
	return lines
}

func planSummaryText(command string, plan *plannerbridge.Plan) string {
	return strings.Join(planSummaryLines(command, plan), "\n") + "\n"
}

func planBlockedFailure(opToken string, plan *plannerbridge.Plan, err error) *appFailure {
	var typed *plannerbridge.TypedError
	if err == nil && plan != nil {
		for _, d := range plan.Diagnostics {
			if d.Severity == plannerbridge.SeverityError {
				typed = &plannerbridge.TypedError{Diagnostic: d, Hint: plannerbridge.HintForDiagnostic(d)}
				break
			}
		}
		if typed != nil {
			err = typed
		} else {
			err = errors.New("plan blocked")
		}
	}
	fail := mapError(err)
	if fail == nil {
		fail = newFailure(errs.CodePolicyRefused, "transaction plan is blocked", "resolve the reported diagnostics and retry", nil, errs.ExitPolicy)
	}
	details := cloneDetails(fail.err.Details)
	details["operation"] = opToken
	if plan != nil {
		details["plan_status"] = string(plan.Status)
		details["diagnostics"] = canonicalDiagnostics(plan.Diagnostics)
		details["plan_digest"] = plan.PlanDigest
	}
	return &appFailure{
		err: jsonout.Error{
			Code:    fail.err.Code,
			Message: fail.err.Message,
			Details: details,
			Hint:    fail.err.Hint,
		},
		exit: fail.exit,
	}
}

func targetRawList(req plannerbridge.Request) []string {
	out := make([]string, 0, len(req.Targets))
	for _, t := range req.Targets {
		if t.Raw != "" {
			out = append(out, t.Raw)
		} else {
			out = append(out, t.Name)
		}
	}
	return out
}

func digestJSON(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		data = []byte("[]")
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func appendUniqueString(list []string, value string) []string {
	for _, v := range list {
		if v == value {
			return list
		}
	}
	return append(list, value)
}

func installedFromList(data officialsearch.ListData) []plannerbridge.InstalledPackage {
	out := make([]plannerbridge.InstalledPackage, 0, len(data.Items))
	for _, it := range data.Items {
		out = append(out, plannerbridge.InstalledPackage{
			Name:    it.Name,
			Version: it.Version,
			Reason:  it.Reason,
		})
	}
	return out
}

func plannerConfigFromObserved(observedRepos []string, observedArch string) *pacmanconf.Config {
	_ = observedArch
	repos := make([]pacmanconf.Repository, 0, len(observedRepos))
	for _, name := range observedRepos {
		repos = append(repos, pacmanconf.Repository{Name: name})
	}
	return &pacmanconf.Config{
		Options: pacmanconf.Options{
			Architecture: []string{hostArchitecture()},
			RootDir:      "/",
			DBPath:       "/var/lib/pacman",
			CacheDir:     "/var/cache/pacman/pkg",
			GPGDir:       "/etc/pacman.d/gnupg",
		},
		Repositories: repos,
	}
}

// resolvePacmanArchitectures applies pacman's "Architecture = auto" rule using
// the host architecture, never candidate package metadata, instead of
// forwarding the literal token to the planner, which expects concrete names.
func resolvePacmanArchitectures(configured []string) []string {
	out := make([]string, 0, len(configured))
	for _, arch := range configured {
		trimmed := strings.TrimSpace(arch)
		if trimmed == "" {
			continue
		}
		if strings.EqualFold(trimmed, "auto") {
			trimmed = hostArchitecture()
		}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		out = append(out, hostArchitecture())
	}
	return out
}

func hostArchitecture() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	case "386":
		return "i686"
	case "arm":
		return "armv7h"
	default:
		return runtime.GOARCH
	}
}

func (a *App) buildPlan(ctx context.Context, inv *invocation, req plannerbridge.Request, command string, preResolved ...*plannerbridge.ResolvedConfig) planResult {
	if req.Operation == plannerbridge.OperationRemove && req.Selection != nil {
		var cfg *plannerbridge.ResolvedConfig
		if len(preResolved) > 0 {
			cfg = preResolved[0]
		}
		return a.buildOrphanPlan(ctx, inv, req, command, cfg)
	}
	root, rootFail := a.resolveReadOnlyRoot(inv.opts)
	if rootFail != nil {
		return planResult{failure: rootFail}
	}
	svc, svcFail := a.officialService(inv, root)
	if svcFail != nil {
		return planResult{failure: svcFail}
	}
	installedPkgs := make([]plannerbridge.InstalledPackage, 0)
	candidates := make([]plannerbridge.Candidate, 0)
	fresh := make([]dataFreshness, 0)
	observedRepos := make([]string, 0)
	observedArch := ""

	addInfo := func(data officialsearch.InfoData) {
		for _, it := range data.Items {
			candidates = append(candidates, plannerbridge.Candidate{
				Repo:           it.Source.ID,
				Name:           it.Name,
				Version:        it.Version,
				Arch:           it.Arch,
				MetadataStatus: "COMPLETE",
			})
			observedRepos = appendUniqueString(observedRepos, it.Source.ID)
			if observedArch == "" {
				observedArch = it.Arch
			}
		}
		for _, f := range data.Freshness {
			fresh = append(fresh, freshnessFromOfficial(f))
		}
	}

	switch req.Operation {
	case plannerbridge.OperationInstall:
		info, err := svc.Info(ctx, targetRawList(req))
		if err != nil {
			return planResult{failure: mapError(err)}
		}
		list, err := svc.List(ctx)
		if err != nil {
			return planResult{failure: mapError(err)}
		}
		installedPkgs = installedFromList(list)
		addInfo(info)
	case plannerbridge.OperationRemove:
		list, err := svc.List(ctx)
		if err != nil {
			return planResult{failure: mapError(err)}
		}
		installedPkgs = installedFromList(list)
	case plannerbridge.OperationFullUpgrade:
		list, err := svc.List(ctx)
		if err != nil {
			return planResult{failure: mapError(err)}
		}
		installedPkgs = installedFromList(list)
		up, err := svc.Upgradeable(ctx)
		if err != nil {
			return planResult{failure: mapError(err)}
		}
		for _, f := range up.Freshness {
			fresh = append(fresh, freshnessFromOfficial(f))
		}
		names := make([]string, 0, len(up.Items))
		for _, it := range up.Items {
			names = appendUniqueString(names, it.Name)
		}
		if len(names) > 0 {
			info, err := svc.Info(ctx, names)
			if err != nil {
				return planResult{failure: mapError(err)}
			}
			addInfo(info)
		}
	}

	pcfg, err := a.loadPacmanConfig()
	if err != nil {
		if a.pacmanInjected {
			return planResult{failure: newFailure(errs.CodeConfigUnreadable, "pacman configuration could not be loaded for planning", "verify /etc/pacman.conf", nil, errs.ExitConfig)}
		}
		pcfg = plannerConfigFromObserved(observedRepos, observedArch)
	}
	planCfg := *pcfg
	if len(pcfg.Options.Architecture) > 0 {
		planCfg.Options.Architecture = resolvePacmanArchitectures(pcfg.Options.Architecture)
	}
	cfg, perr := plannerbridge.AdaptPacmanConfig(&planCfg)
	if perr != nil {
		return planResult{failure: mapError(perr)}
	}
	if root != "" {
		cfg.Root = plannerbridge.RootIdentity{
			Kind:               "ALTERNATE_ROOT",
			RootPath:           root,
			DBPath:             filepath.Join(root, "var/lib/pacman"),
			CacheDir:           filepath.Join(root, "var/cache/pacman/pkg"),
			DBLockPath:         filepath.Join(root, "var/lib/pacman/db.lck"),
			AllowsHostMutation: false,
		}
		cfg.Root.RootFingerprint = cfg.Root.Fingerprint()
	}

	installed := plannerbridge.InstalledState{
		SnapshotID: digestJSON(installedPkgs),
		Packages:   installedPkgs,
	}
	sources := make([]plannerbridge.SourceSnapshot, 0, len(cfg.OfficialRepos))
	for _, repo := range cfg.OfficialRepos {
		sources = append(sources, plannerbridge.SourceSnapshot{
			ID:                 repo.Name,
			State:              plannerbridge.SourceValid,
			Revision:           "1",
			VerificationStatus: "signed-verified",
		})
	}
	acq := "ONLINE"
	if inv.effectiveOffline() {
		acq = "OFFLINE"
	}
	catalog := plannerbridge.Catalog{
		SnapshotID:      digestJSON(candidates),
		AcquisitionMode: acq,
		Sources:         sources,
		Packages:        candidates,
		Offline:         inv.effectiveOffline(),
	}

	unresolved, unresFail := a.readUnresolvedOperations(inv)
	if unresFail != nil {
		return planResult{failure: unresFail}
	}
	input := plannerbridge.Input{
		Config:               cfg,
		Catalog:              catalog,
		Installed:            installed,
		UnresolvedOperations: unresolved,
	}
	plan, resolveErr := plannerbridge.Resolve(req, input)
	if resolveErr != nil {
		if plan != nil {
			return planResult{plan: plan, fresh: fresh, failure: planBlockedFailure(command, plan, resolveErr)}
		}
		return planResult{fresh: fresh, failure: mapError(resolveErr)}
	}
	if plan == nil {
		return planResult{fresh: fresh, failure: newFailure(errs.CodeRuntimeError, "transaction planner returned no plan", "", nil, errs.ExitRuntime)}
	}
	if plan.Status == plannerbridge.PlanBlocked {
		return planResult{plan: plan, fresh: fresh, failure: planBlockedFailure(command, plan, nil)}
	}
	return planResult{plan: plan, fresh: fresh}
}

func stalePlanFailure(command, expected, actual, reason string) *appFailure {
	details := map[string]any{
		"operation":            command,
		"expected_plan_digest": expected,
	}
	if actual != "" {
		details["actual_plan_digest"] = actual
	}
	if reason != "" {
		details["reason"] = reason
	}
	return newFailure(
		errs.CodePlanStale,
		"resolved plan no longer matches the expected digest",
		"re-run the command to preview the current plan and pass its plan_digest",
		details, errs.ExitPolicy)
}

func nonInteractiveMutation(inv *invocation) bool {
	return !inv.app.deps.TTY.Stdin || !inv.app.deps.TTY.Stderr || inv.opts.NoInput
}

func (a *App) cmdPackageMutation(ctx context.Context, inv *invocation, command string, operands []string) outcome {
	if command == "remove" && inv.opts.Orphans {
		return a.cmdOrphanRemove(ctx, inv, command, operands)
	}
	var op plannerbridge.Operation
	switch command {
	case "install":
		op = plannerbridge.OperationInstall
	case "remove":
		op = plannerbridge.OperationRemove
	case "upgrade":
		op = plannerbridge.OperationFullUpgrade
	default:
		return outcome{fail: newFailure(errs.CodeUsageUnknownCommand, "unknown mutation command", "", nil, errs.ExitUsage)}
	}
	req, perr := plannerbridge.ParseRequest(op, operands, plannerbridge.ParseOptions{
		DryRun:           inv.opts.DryRun,
		Offline:          inv.effectiveOffline(),
		NonInteractive:   nonInteractiveMutation(inv),
		ConsentConfirmed: inv.opts.Yes,
	})
	if perr != nil {
		return outcome{fail: mapError(perr)}
	}
	first := a.buildPlan(ctx, inv, req, command)
	if first.failure != nil {
		return outcome{fail: first.failure}
	}
	plan := first.plan

	if inv.opts.DigestSet && plan.PlanDigest != inv.opts.PlanDigest {
		return outcome{fail: stalePlanFailure(command, inv.opts.PlanDigest, plan.PlanDigest, "plan_digest_mismatch")}
	}

	if inv.opts.DryRun {
		data := buildDryRunData(plan, command, first.fresh)
		return outcome{
			data:     data,
			warnings: planWarningList(plan),
			human: func(w *jsonout.Writer) error {
				return w.WriteData(planSummaryText(command, plan))
			},
		}
	}

	// Real mutation: print resolved plan on stderr (never stdout), confirm
	// unless --yes, revalidate immediately before elevation, then invoke the
	// fixed helper boundary.
	if a.deps.Stderr != nil {
		_, _ = io.WriteString(a.deps.Stderr, planSummaryText(command, plan))
	}
	if !inv.opts.Yes {
		env := a.ttyEnv(inv.opts)
		ok, err := env.Confirm(fmt.Sprintf("Apply %s plan %s?", command, plan.PlanDigest))
		if err != nil {
			return outcome{fail: mapError(err)}
		}
		if !ok {
			return outcome{fail: newFailure(errs.CodeCancelled, "operation was cancelled", "", nil, errs.ExitPolicy)}
		}
	}

	second := a.buildPlan(ctx, inv, req, command)
	if second.failure != nil {
		details := map[string]any{
			"operation":            command,
			"expected_plan_digest": plan.PlanDigest,
			"reason":               "revalidation_failed",
		}
		if diags, ok := second.failure.err.Details["diagnostics"]; ok {
			details["diagnostics"] = diags
		}
		return outcome{fail: newFailure(errs.CodePlanStale, "plan could not be revalidated before elevation", "re-run the command and preview the current plan", details, errs.ExitPolicy)}
	}
	if second.plan == nil || second.plan.PlanDigest != plan.PlanDigest {
		actual := ""
		if second.plan != nil {
			actual = second.plan.PlanDigest
		}
		return outcome{fail: stalePlanFailure(command, plan.PlanDigest, actual, "plan_context_drift")}
	}
	if inv.opts.DigestSet && second.plan.PlanDigest != inv.opts.PlanDigest {
		return outcome{fail: stalePlanFailure(command, inv.opts.PlanDigest, second.plan.PlanDigest, "plan_digest_mismatch")}
	}
	finalPlan := second.plan
	return a.executeOfficialMutation(ctx, inv, command, req, finalPlan)
}

// cmdOrphanRemove implements the deterministic remove --orphans flow after
// pure parsing and the real pre-config gates. Strict orphan configuration is
// resolved at step 8 before operand/keep validation, acquisition/planning at
// step 10, supplied-digest checking at step 11, and dry-run/no-op or
// preview/confirmation/second-plan revalidation at step 12.
func (a *App) cmdOrphanRemove(ctx context.Context, inv *invocation, command string, operands []string) outcome {
	preConfig, fail := a.resolveOrphanConfig()
	if fail != nil {
		return outcome{fail: fail}
	}
	spec, fail := validateOrphanOperandsAndKeep(inv, operands)
	if fail != nil {
		return outcome{fail: fail}
	}
	req, perr := plannerbridge.ParseRequest(plannerbridge.OperationRemove, nil, plannerbridge.ParseOptions{
		DryRun:           inv.opts.DryRun,
		Offline:          inv.effectiveOffline(),
		NonInteractive:   nonInteractiveMutation(inv),
		ConsentConfirmed: inv.opts.Yes,
		Selection:        &spec,
	})
	if perr != nil {
		return outcome{fail: mapOrphanRequestError(perr)}
	}
	first := a.buildPlan(ctx, inv, req, command, &preConfig)
	if first.failure != nil {
		if ctx.Err() != nil && first.failure.err.Code != errs.CodeCancelled {
			return outcome{fail: mapError(ctx.Err())}
		}
		return outcome{fail: first.failure}
	}
	if err := ctx.Err(); err != nil {
		return outcome{fail: mapError(err)}
	}
	if first.plan == nil || first.selection == nil {
		return outcome{fail: newFailure(errs.CodeRuntimeError, "orphan planner returned no plan", "re-run the command", nil, errs.ExitRuntime)}
	}
	plan := first.plan
	if inv.opts.DigestSet && plan.PlanDigest != inv.opts.PlanDigest {
		return outcome{fail: stalePlanFailure(command, inv.opts.PlanDigest, plan.PlanDigest, "plan_digest_mismatch")}
	}
	if inv.opts.DryRun {
		return outcome{
			data:     buildOrphanDryRunData(plan, command, first.fresh, first.selection),
			warnings: orphanOutcomeWarnings(plan, first.selection, first.fresh),
			human: func(w *jsonout.Writer) error {
				return w.WriteData(orphanPreviewText(plan, first.selection))
			},
		}
	}
	if first.selection.NoOp {
		return outcome{
			data:     buildOrphanCompletedData(plan, command, first.selection),
			warnings: orphanOutcomeWarnings(plan, first.selection, first.fresh),
			human: func(w *jsonout.Writer) error {
				return w.WriteData(orphanPreviewText(plan, first.selection))
			},
		}
	}
	if err := ctx.Err(); err != nil {
		return outcome{fail: mapError(err)}
	}
	if _, err := io.WriteString(a.writerErr(), orphanPreviewText(plan, first.selection)); err != nil {
		// Stream write failures do not authorize execution; fall through to the
		// prompt/confirmation path so no mutation occurs without confirmation.
		_ = err
	}
	if !inv.opts.Yes {
		ok, err := a.confirmOrphan(ctx, inv.opts, fmt.Sprintf("Apply %s plan %s?", command, plan.PlanDigest))
		if err != nil {
			return outcome{fail: mapOrphanConfirmError(ctx, err)}
		}
		if !ok {
			return outcome{fail: newFailure(errs.CodeCancelled, "operation was cancelled", "", nil, errs.ExitPolicy)}
		}
	}
	if err := ctx.Err(); err != nil {
		return outcome{fail: mapError(err)}
	}
	second := a.buildPlan(ctx, inv, req, command)
	if second.failure != nil {
		if second.failure.err.Code == errs.CodeCancelled || ctx.Err() != nil {
			if second.failure.err.Code == errs.CodeCancelled {
				return outcome{fail: second.failure}
			}
			return outcome{fail: mapError(ctx.Err())}
		}
		return outcome{fail: orphanRevalidationFailedFailure(command, plan.PlanDigest, second.failure)}
	}
	if err := ctx.Err(); err != nil {
		return outcome{fail: mapError(err)}
	}
	if second.plan == nil || second.selection == nil {
		return outcome{fail: orphanRevalidationFailedFailure(command, plan.PlanDigest, nil)}
	}
	if second.plan.PlanDigest != plan.PlanDigest {
		return outcome{fail: stalePlanFailure(command, plan.PlanDigest, second.plan.PlanDigest, "plan_context_drift")}
	}
	return a.executeOfficialMutation(ctx, inv, command, req, second.plan, &orphanExecutionState{
		selection: second.selection,
		fresh:     second.fresh,
	})
}

// confirmOrphan prompts on the interactive TTY with default No while
// respecting context cancellation before and during the prompt.
func (a *App) confirmOrphan(ctx context.Context, opts cliargs.Options, prompt string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	env := a.ttyEnv(opts)
	var promptWriter *orphanPromptWriter
	if env.Stderr != nil {
		promptWriter = newOrphanPromptWriter(env.Stderr)
		env.Stderr = promptWriter
	}
	type promptResult struct {
		ok  bool
		err error
	}
	done := make(chan promptResult, 1)
	go func() {
		ok, err := env.Confirm(prompt)
		done <- promptResult{ok: ok, err: err}
	}()
	select {
	case result := <-done:
		if ctxErr := ctx.Err(); ctxErr != nil {
			return false, ctxErr
		}
		return result.ok, result.err
	case <-ctx.Done():
		// Wait for any in-flight prompt write to finish so cancellation never
		// races with later stderr error emission. A blocked stdin read remains
		// isolated in the prompt goroutine and performs no further writes.
		if promptWriter != nil {
			select {
			case <-promptWriter.written:
			case <-done:
			}
		}
		return false, ctx.Err()
	}
}

func mapOrphanConfirmError(ctx context.Context, err error) *appFailure {
	if ctx != nil && ctx.Err() != nil {
		return mapError(ctx.Err())
	}
	fail := mapError(err)
	if fail == nil {
		return newFailure(errs.CodeCancelled, "operation was cancelled", "", nil, errs.ExitPolicy)
	}
	return fail
}

// executeOfficialMutation performs the actual helper boundary for a validated
// real package mutation. It runs only after all gates, confirmation,
// revalidation, digest checks, request validation, and the elevation gate.
func (a *App) executeOfficialMutation(ctx context.Context, inv *invocation, command string, req plannerbridge.Request, finalPlan *plannerbridge.Plan, orphanFinal ...*orphanExecutionState) outcome {
	var action elevation.Action
	var elevOperands []string
	orphanRequest := req.Operation == plannerbridge.OperationRemove && req.Selection != nil
	var orphanState *orphanExecutionState
	if len(orphanFinal) > 0 {
		orphanState = orphanFinal[0]
	}
	switch req.Operation {
	case plannerbridge.OperationInstall:
		action = elevation.ActionInstall
		elevOperands = targetRawList(req)
	case plannerbridge.OperationRemove:
		action = elevation.ActionRemove
		if orphanRequest {
			elevOperands = orphanRemoveTargets(finalPlan)
		} else {
			elevOperands = targetRawList(req)
		}
	case plannerbridge.OperationFullUpgrade:
		action = elevation.ActionFullUpgrade
	}
	elevReq, rerr := elevation.NewRequest(action, elevOperands...)
	if rerr != nil {
		return outcome{fail: mapError(rerr)}
	}
	if a.deps.Elevation == nil {
		return outcome{fail: newFailure(errs.CodeElevationUnavailable, "fixed helper elevation boundary is not configured", "real package mutations require the fixed pscku helper elevation client", nil, errs.ExitConfig)}
	}
	streams := elevation.Streams{Stdin: a.deps.StdinFile, Stderr: a.deps.StderrFile}

	// Actual-operation boundary: all gates, confirmation, revalidation,
	// digest checks, request validation, and the elevation gate have passed.
	// Start records are written before capturing the operation start clock so
	// their write time is excluded from duration_ms. Logging is non-fatal.
	targetCount := planTargetCount(finalPlan)
	if orphanRequest {
		targetCount = len(elevOperands)
	}
	sess := inv.logSession()
	sess.commandStart(command, targetCount)
	sess.transactionStart(command, targetCount)
	started := a.now()
	elevRes, runErr := a.deps.Elevation.Run(ctx, elevReq, streams)

	var fail *appFailure
	result := "success"
	errorCode := ""
	if runErr != nil {
		fail = mapError(runErr)
		result, errorCode = classifyFinishResult(runErr)
	} else if elevRes.ExitCode != 0 {
		fail = newFailure(errs.CodeTransactionFailed, "package transaction failed", "inspect the package manager state before retrying", map[string]any{"helper_exit_code": elevRes.ExitCode}, errs.ExitRuntime)
		result = "failure"
		errorCode = errs.CodeTransactionFailed
	}
	ended := a.now()
	durationMS := elapsedMS(started, ended)
	exitCode := includeExitCode(elevRes.ExitCode, runErr)
	sess.transactionFinish(command, targetCount, result, errorCode, durationMS, exitCode)
	sess.commandFinish(command, targetCount, result, errorCode, durationMS)

	if fail != nil {
		return outcome{fail: fail}
	}
	if orphanState != nil {
		return outcome{
			data:     buildOrphanCompletedData(finalPlan, command, orphanState.selection),
			warnings: orphanOutcomeWarnings(finalPlan, orphanState.selection, orphanState.fresh),
		}
	}
	return outcome{
		data:     buildCompletedData(finalPlan, command),
		warnings: planWarningList(finalPlan),
	}
}

// planTargetCount returns the number of resolved plan nodes whose action is
// install, upgrade, or remove. It is nil-safe.
func planTargetCount(plan *plannerbridge.Plan) int {
	if plan == nil {
		return 0
	}
	count := 0
	for _, node := range plan.Nodes {
		switch node.Action {
		case plannerbridge.ActionInstall, plannerbridge.ActionUpgrade, plannerbridge.ActionRemove:
			count++
		}
	}
	return count
}
