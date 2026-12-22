package plannerbridge

import (
	"errors"
	"sort"
	"strings"

	"pscku/internal/orphan"
	"pscku/internal/planner"
)

const (
	// SelectionModeOrphans selects pure orphan-based remove planning.
	SelectionModeOrphans SelectionMode = "ORPHANS"

	selectionOrphan      = "ORPHAN_SELECTION"
	orphanRequestDomain  = "pscku.orphan.request.v1"
	orphanContextDomain  = "pscku.orphan.context.v1"
	orphanLogicalName    = "remove"
	orphanPlanHintPolicy = "adjust --keep or opt-in policy, or repair installed metadata and replan"
)

// SelectionMode identifies how a transaction request selected its targets.
type SelectionMode string

// OrphanOptions holds the canonical orphan-selection opt-ins and keep names.
type OrphanOptions struct {
	IncludeForeign  bool     `json:"include_foreign"`
	IncludeOptional bool     `json:"include_optional"`
	Keep            []string `json:"keep"`
}

// SelectionSpec is the validated request selection descriptor.
type SelectionSpec struct {
	Mode    SelectionMode `json:"mode"`
	Orphans OrphanOptions `json:"orphans"`
}

type canonicalOrphanSelectionSpec struct {
	Mode    SelectionMode `json:"mode"`
	Orphans OrphanOptions `json:"orphans"`
}

// OrphanContext carries the validated snapshot and policy supplied by orphan
// acquisition for pure orphan remove planning.
type OrphanContext struct {
	Snapshot orphan.Snapshot `json:"snapshot"`
	Policy   orphan.Policy   `json:"policy"`
}

// OrphanResolution exposes the plan plus the exact validated orphan selection
// used to build it. Selection is nil for ordinary non-orphan resolutions.
type OrphanResolution struct {
	Plan      *Plan
	Selection *orphan.Selection
}

type canonicalOrphanContextDoc struct {
	Domain            string `json:"domain"`
	SnapshotDigest    string `json:"snapshot_digest"`
	PolicyFingerprint string `json:"policy_fingerprint"`
}

func canonicalOrphanContext(s orphan.Snapshot, p orphan.Policy) (canonicalOrphanContextDoc, error) {
	snapshotDigest, err := orphan.SnapshotDigest(s, p)
	if err != nil {
		return canonicalOrphanContextDoc{}, err
	}
	policyFingerprint, err := orphan.PolicyFingerprint(p)
	if err != nil {
		return canonicalOrphanContextDoc{}, err
	}
	return canonicalOrphanContextDoc{
		Domain:            orphanContextDomain,
		SnapshotDigest:    snapshotDigest,
		PolicyFingerprint: policyFingerprint,
	}, nil
}

// ParseOrphanSelection validates and canonicalizes orphan keep/opt-in input.
// Each keep is a valid exact package name; duplicates are permitted and
// deduplicated after validation; raw occurrence/byte and distinct-name caps
// are enforced; the returned keep slice is sorted bytewise and non-nil.
func ParseOrphanSelection(includeForeign, includeOptional bool, keep []string) (SelectionSpec, error) {
	normalized, err := orphan.NormalizePolicy(orphan.Policy{
		IncludeForeign:  includeForeign,
		IncludeOptional: includeOptional,
		Keep:            keep,
	})
	if err != nil {
		var oe *orphan.Error
		if errors.As(err, &oe) {
			details := map[string]any{}
			if oe.Details != nil {
				for k, v := range oe.Details {
					switch k {
					case "option", "reason", "value_index":
						details[k] = v
					}
				}
			}
			if len(details) == 0 {
				details["option"] = "--keep"
			}
			subject := ""
			if oe.Subject != "" {
				subject = oe.Subject
			}
			msg := "invalid orphan keep selection"
			if oe.Code == "usage.invalid_target" {
				msg = "invalid orphan keep package name"
			} else if oe.Reason == "too_many_values" || oe.Reason == "value_bytes_exceeded" {
				msg = "orphan keep value limit exceeded"
			}
			return SelectionSpec{}, newTypedError(oe.Code, stageResolve, msg, subject, details, "supply valid exact package names within --keep limits")
		}
		return SelectionSpec{}, newTypedError("internal.invariant", stageResolve, "orphan keep selection normalization failed", "", map[string]any{"option": "--keep"}, "supply valid exact package names")
	}
	spec := SelectionSpec{
		Mode: SelectionModeOrphans,
		Orphans: OrphanOptions{
			IncludeForeign:  normalized.IncludeForeign,
			IncludeOptional: normalized.IncludeOptional,
			Keep:            append([]string{}, normalized.Keep...),
		},
	}
	return spec, nil
}

func validateOrphanSelectionSpec(spec SelectionSpec) error {
	if spec.Mode != SelectionModeOrphans {
		return newTypedError("usage.invalid_argument", stageResolve, "unsupported orphan selection mode", string(spec.Mode), map[string]any{"operation": orphanLogicalName, "field": "mode"}, "use ORPHANS selection mode")
	}
	canonical, err := ParseOrphanSelection(spec.Orphans.IncludeForeign, spec.Orphans.IncludeOptional, spec.Orphans.Keep)
	if err != nil {
		return err
	}
	if spec.Orphans.Keep != nil && !equalStringSlices(spec.Orphans.Keep, canonical.Orphans.Keep) {
		return newTypedError("usage.invalid_argument", stageResolve, "orphan keep names must be sorted and unique", "", map[string]any{"operation": orphanLogicalName, "option": "--keep"}, "provide canonical sorted unique keep names")
	}
	return nil
}

func equalStringSlices(a, b []string) bool {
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

// ResolveOrphan is the additive app-facing orphan resolve entry point. It uses
// the same resolve path as Resolve and preserves ordinary Resolve behavior
// when req.Selection == nil.
func ResolveOrphan(req Request, input Input) (OrphanResolution, error) {
	plan, selection, err := resolveWithSelection(req, input)
	return OrphanResolution{Plan: plan, Selection: selection}, err
}

// BuildOrphanInstalledState converts a validated orphan snapshot and policy
// into the plannerbridge installed fixture bound to the snapshot digest.
func BuildOrphanInstalledState(snapshot orphan.Snapshot, policy orphan.Policy) (InstalledState, error) {
	digest, err := orphan.SnapshotDigest(snapshot, policy)
	if err != nil {
		return InstalledState{}, err
	}
	packages := make([]InstalledPackage, 0, len(snapshot.Packages))
	for _, pkg := range snapshot.Packages {
		provides := make([]string, 0, len(pkg.Provides))
		for _, prov := range pkg.Provides {
			if prov.Version != "" {
				provides = append(provides, prov.Name+"="+prov.Version)
			} else {
				provides = append(provides, prov.Name)
			}
		}
		depends := make([]planner.Dependency, 0, len(pkg.Depends))
		for _, dep := range pkg.Depends {
			depends = append(depends, planner.Dependency{Name: dep.Name, Constraint: dep.Constraint})
		}
		packages = append(packages, InstalledPackage{
			Name:        pkg.Name,
			Version:     pkg.Version,
			Arch:        pkg.Arch,
			Reason:      string(pkg.Reason),
			Provides:    provides,
			Depends:     depends,
			Conflicts:   nil,
			Replaces:    nil,
			SourceClass: "LOCAL",
			SourceID:    "",
		})
	}
	return InstalledState{
		SnapshotID: digest,
		Packages:   packages,
	}, nil
}

// BuildOrphanCatalog builds the minimal deterministic catalog used for orphan
// planning from resolved config, the snapshot digest, and effective offline.
func BuildOrphanCatalog(cfg ResolvedConfig, snapshotDigest string, offline bool) Catalog {
	sources := make([]SourceSnapshot, 0, len(cfg.OfficialRepos))
	for _, repo := range cfg.OfficialRepos {
		sources = append(sources, SourceSnapshot{ID: repo.Name, State: SourceValid})
	}
	mode := "ONLINE"
	if offline {
		mode = "OFFLINE"
	}
	return Catalog{
		SnapshotID:      snapshotDigest,
		AcquisitionMode: mode,
		Sources:         sources,
		Offline:         offline,
		Packages:        []Candidate{},
	}
}

// validateOrphanConfig validates strict orphan host configuration without
// applying ordinary path.Match HoldPkg checks.
func validateOrphanConfig(cfg ResolvedConfig) error {
	if cfg.Root.Kind != "HOST" || cfg.Root.RootPath != "/" || !cfg.Root.AllowsHostMutation {
		return newTypedError(
			"policy.root_override_denied", stageResolve,
			"alternate root is not supported for orphan removal",
			"", map[string]any{"operation": orphanLogicalName, "reason": "alternate_root_unsupported"},
			"run orphan removal against the host root /",
		)
	}
	if cfg.Root.DBPath == "" || !strings.HasPrefix(cfg.Root.DBPath, "/") || cleanPath(cfg.Root.DBPath) != cfg.Root.DBPath {
		return newTypedError("config.syntax", stageResolve, "orphan DBPath must be absolute and clean", "", map[string]any{"operation": orphanLogicalName, "field": "db_path"}, "configure an absolute clean DBPath")
	}
	seen := make(map[string]struct{}, len(cfg.OfficialRepos))
	for _, repo := range cfg.OfficialRepos {
		if err := validateRepoSegment(repo.Name); err != nil {
			return newTypedError("config.syntax", stageResolve, "invalid repository name: "+err.Error(), repo.Name, map[string]any{"operation": orphanLogicalName, "field": "repositories"}, "fix the repository configuration")
		}
		if _, dup := seen[repo.Name]; dup {
			return newTypedError("config.syntax", stageResolve, "duplicate repository name "+repo.Name, repo.Name, map[string]any{"operation": orphanLogicalName, "field": "repositories"}, "remove the duplicate repository")
		}
		seen[repo.Name] = struct{}{}
	}
	if strings.TrimSpace(cfg.Architecture) == "" {
		return newTypedError("config.syntax", stageResolve, "orphan configuration has no architecture", "", map[string]any{"operation": orphanLogicalName, "field": "architecture"}, "configure Architecture in pacman.conf")
	}
	return nil
}

func orphanInvariantDiagnostic(message string) Diagnostic {
	if message == "" {
		message = "inconsistent orphan planning input"
	}
	return newDiagnostic(
		severityError, "internal.invariant", stageResolve, message, "",
		map[string]any{"operation": orphanLogicalName},
		"supply consistent planner input", "none",
	)
}

func orphanInvariantError(message string) *TypedError {
	return typedErrorFromDiagnostic(orphanInvariantDiagnostic(message))
}

// diagnosticFromOrphanError maps a pure orphan error to the canonical
// diagnostic and CLI hint contract without exposing raw input text.
func diagnosticFromOrphanError(oe *orphan.Error) Diagnostic {
	if oe == nil {
		return orphanInvariantDiagnostic("missing orphan error")
	}
	code := oe.Code
	reason := oe.Reason
	switch code {
	case "policy.refused", "config.syntax", "planner.package.not_found",
		"planner.hold.refused", "policy.root_override_denied",
		"usage.invalid_argument", "usage.invalid_target", "internal.invariant":
	default:
		code = "internal.invariant"
	}
	details := map[string]any{}
	subject := safeOrphanToken(oe.Subject)
	message := "orphan selection refused"
	hint := orphanPlanHintPolicy
	switch code {
	case "policy.refused":
		details["operation"] = orphanLogicalName
		if reason != "" {
			details["reason"] = reason
		}
	case "config.syntax":
		details["operation"] = orphanLogicalName
		if reason != "" {
			details["reason"] = reason
		}
		if field := safeOrphanToken(oe.Field); field != "" {
			details["field"] = field
		}
		message = "invalid orphan configuration"
		hint = "fix pacman.conf configuration and replan"
	case "planner.package.not_found":
		targets := extractSortedStringTargets(oe.Details["targets"])
		details["operation"] = orphanLogicalName
		details["targets"] = targets
		subject = ""
		message = "keep package is not installed"
		hint = "supply installed package names with --keep or check package names"
	case "planner.hold.refused":
		details["operation"] = orphanLogicalName
		if reason == "" {
			reason = "hold_candidate"
		}
		details["reason"] = reason
		message = "orphan target matches HoldPkg"
		hint = "adjust HoldPkg or keep the package explicitly"
	case "policy.root_override_denied":
		details["operation"] = orphanLogicalName
		details["reason"] = "alternate_root_unsupported"
		message = "alternate root is not supported for orphan removal"
		hint = "run orphan removal against the host root /"
	case "usage.invalid_argument", "usage.invalid_target":
		if oe.Details != nil {
			for k, v := range oe.Details {
				switch k {
				case "option", "reason", "value_index":
					details[k] = v
				}
			}
		}
		message = "invalid orphan removal selection"
		hint = "supply valid exact package names within --keep limits"
	case "internal.invariant":
		details["operation"] = orphanLogicalName
		if reason != "" {
			details["reason"] = reason
		}
		message = "inconsistent orphan planning input"
		hint = "supply consistent planner input"
	}
	return newDiagnostic(severityError, code, stageResolve, message, subject, details, hint, "none")
}

func extractSortedStringTargets(raw any) []string {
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
	return sortedUnique(targets)
}

func safeOrphanToken(s string) string {
	if len(s) == 0 || len(s) > 255 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-', c == '+', c == '@':
		default:
			return ""
		}
	}
	return s
}

// validateOrphanInstalled verifies that every selected orphan candidate
// exists in the adapted installed state with matching version and dependency
// reason. It is a defense against caller-crafted inconsistent inputs.
func validateOrphanInstalled(sel orphan.Selection, installed InstalledAdapter) error {
	for _, cand := range sel.Candidates {
		inst, ok := installed.Packages[cand.Name]
		if !ok {
			return orphanInvariantError("orphan selection candidate is absent from installed state")
		}
		if inst.Name != cand.Name || inst.Version != cand.Version {
			return orphanInvariantError("orphan selection candidate does not match installed package")
		}
		if inst.Reason != string(orphan.ReasonDependency) {
			return orphanInvariantError("orphan selection candidate reason is not dependency")
		}
		if strings.TrimSpace(inst.Arch) == "" {
			return orphanInvariantError("orphan selection candidate architecture is missing")
		}
	}
	return nil
}

// resolveRemoveOrphans implements the orphan remove branch. The exact
// selection is returned via resolveRemoveOrphansResult.
func resolveRemoveOrphans(req Request, input Input, reqDigest, ctxDigest string, diagnostics []Diagnostic) (*Plan, error) {
	plan, _, err := resolveRemoveOrphansResult(req, input, reqDigest, ctxDigest, diagnostics)
	return plan, err
}

func resolveRemoveOrphansResult(req Request, input Input, reqDigest, ctxDigest string, diagnostics []Diagnostic) (*Plan, *orphan.Selection, error) {
	baseDiags := append([]Diagnostic(nil), diagnostics...)
	block := func(diag Diagnostic) (*Plan, *orphan.Selection, error) {
		diags := append(baseDiags, diag)
		plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, diags)
		return plan, nil, typedErrorFromDiagnostic(diag)
	}
	blockTyped := func(typed *TypedError) (*Plan, *orphan.Selection, error) {
		diags := append(baseDiags, typed.Diagnostic)
		plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, diags)
		return plan, nil, typed
	}

	if req.Selection == nil {
		return block(orphanInvariantDiagnostic("missing orphan selection"))
	}
	if input.Orphan == nil {
		return block(orphanInvariantDiagnostic("missing orphan planning context"))
	}

	if err := validateOrphanConfig(input.Config); err != nil {
		var typed *TypedError
		if errors.As(err, &typed) {
			return blockTyped(typed)
		}
		return block(orphanInvariantDiagnostic("orphan configuration validation failed"))
	}

	derivedPolicy, err := orphan.NormalizePolicy(orphan.Policy{
		IncludeForeign:  req.Selection.Orphans.IncludeForeign,
		IncludeOptional: req.Selection.Orphans.IncludeOptional,
		Keep:            append([]string(nil), req.Selection.Orphans.Keep...),
	})
	if err != nil {
		var oe *orphan.Error
		if errors.As(err, &oe) {
			return block(diagnosticFromOrphanError(oe))
		}
		return block(orphanInvariantDiagnostic("orphan request policy is invalid"))
	}
	inputPolicy, err := orphan.NormalizePolicy(input.Orphan.Policy)
	if err != nil {
		return block(orphanInvariantDiagnostic("orphan context policy is invalid"))
	}
	if inputPolicy.IncludeForeign != derivedPolicy.IncludeForeign ||
		inputPolicy.IncludeOptional != derivedPolicy.IncludeOptional ||
		!equalStringSlices(inputPolicy.Keep, derivedPolicy.Keep) {
		return block(orphanInvariantDiagnostic("orphan context policy does not match request selection"))
	}

	snapshotDigest, err := orphan.SnapshotDigest(input.Orphan.Snapshot, inputPolicy)
	if err != nil {
		var oe *orphan.Error
		if errors.As(err, &oe) {
			return block(diagnosticFromOrphanError(oe))
		}
		return block(orphanInvariantDiagnostic("orphan snapshot digest failed"))
	}
	policyFingerprint, err := orphan.PolicyFingerprint(inputPolicy)
	if err != nil {
		var oe *orphan.Error
		if errors.As(err, &oe) {
			return block(diagnosticFromOrphanError(oe))
		}
		return block(orphanInvariantDiagnostic("orphan policy fingerprint failed"))
	}
	if input.Installed.SnapshotID != snapshotDigest {
		return block(orphanInvariantDiagnostic("installed snapshot identity does not match orphan snapshot digest"))
	}
	if input.Catalog.SnapshotID != snapshotDigest {
		return block(orphanInvariantDiagnostic("catalog snapshot identity does not match orphan snapshot digest"))
	}

	selection, err := orphan.Select(input.Orphan.Snapshot, inputPolicy)
	if err != nil {
		var oe *orphan.Error
		if errors.As(err, &oe) {
			return block(diagnosticFromOrphanError(oe))
		}
		return block(orphanInvariantDiagnostic("orphan selection failed"))
	}
	if selection.SnapshotDigest != snapshotDigest || selection.PolicyFingerprint != policyFingerprint {
		return block(orphanInvariantDiagnostic("orphan selection digest does not match context digests"))
	}
	if selection.IncludeForeign != derivedPolicy.IncludeForeign ||
		selection.IncludeOptional != derivedPolicy.IncludeOptional ||
		!equalStringSlices(selection.Keep, derivedPolicy.Keep) {
		return block(orphanInvariantDiagnostic("orphan selection policy does not match request selection"))
	}

	installed, err := AdaptInstalled(input.Installed)
	if err != nil {
		var typed *TypedError
		if errors.As(err, &typed) {
			return blockTyped(typed)
		}
		return block(orphanInvariantDiagnostic("installed state adaptation failed"))
	}
	if err := validateOrphanInstalled(selection, installed); err != nil {
		var typed *TypedError
		if errors.As(err, &typed) {
			return blockTyped(typed)
		}
		return block(orphanInvariantDiagnostic("orphan installed-state validation failed"))
	}

	// Defensively verify candidate metadata matches both snapshot and installed.
	snapshotByName := make(map[string]orphan.Package, len(input.Orphan.Snapshot.Packages))
	for _, pkg := range input.Orphan.Snapshot.Packages {
		snapshotByName[pkg.Name] = pkg
	}
	for _, cand := range selection.Candidates {
		snapPkg, ok := snapshotByName[cand.Name]
		if !ok {
			return block(orphanInvariantDiagnostic("orphan candidate is absent from snapshot"))
		}
		inst := installed.Packages[cand.Name]
		if snapPkg.Name != cand.Name || snapPkg.Version != cand.Version || snapPkg.Arch != inst.Arch || snapPkg.Reason != orphan.ReasonDependency {
			return block(orphanInvariantDiagnostic("orphan candidate metadata does not match snapshot or installed state"))
		}
	}

	targetNames := selection.TargetNames()
	totalTargetBytes := 0
	for _, name := range targetNames {
		totalTargetBytes += len(name)
	}
	if len(targetNames) > orphan.MaxSelectionTargets || totalTargetBytes > orphan.MaxSelectionTargetBytes {
		return block(newDiagnostic(
			severityError, "policy.refused", stageResolve,
			"orphan selection exceeds removal target limits",
			"", map[string]any{"operation": orphanLogicalName, "reason": "target_limit_exceeded"},
			"narrow the orphan selection with --keep or opt-ins", "none",
		))
	}

	patterns, err := orphan.CompileHoldPatterns(input.Orphan.Snapshot.HoldPkg)
	if err != nil {
		var oe *orphan.Error
		if errors.As(err, &oe) {
			return block(diagnosticFromOrphanError(oe))
		}
		return block(orphanInvariantDiagnostic("orphan HoldPkg compilation failed"))
	}
	for _, cand := range selection.Candidates {
		for _, pattern := range patterns {
			if pattern.Match(cand.Name) {
				return block(newDiagnostic(
					severityError, "planner.hold.refused", stageResolve,
					"orphan target matches HoldPkg", safeOrphanToken(cand.Name),
					map[string]any{"operation": orphanLogicalName, "reason": "hold_candidate"},
					"adjust HoldPkg or keep the package explicitly", "none",
				))
			}
		}
	}

	candidates := append([]orphan.Candidate(nil), selection.Candidates...)
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].Name < candidates[j].Name })
	nodes := make([]ResolvedNode, 0, len(candidates))
	actions := make([]PlannedAction, 0, len(candidates))
	for _, cand := range candidates {
		inst := installed.Packages[cand.Name]
		node := ResolvedNode{
			PackageRef: PackageRef{
				SourceRank: -1,
				SourceID:   inst.SourceID,
				Name:       cand.Name,
				Version:    cand.Version,
				Arch:       inst.Arch,
			},
			Name:            cand.Name,
			Version:         cand.Version,
			Arch:            inst.Arch,
			Action:          ActionRemove,
			Reason:          reasonDependency,
			SourceKind:      "LOCAL",
			SourceID:        inst.SourceID,
			SourceRank:      -1,
			Via:             viaNotApplicable,
			SelectionReason: selectionOrphan,
			OrphanCategory:  string(cand.Classification),
		}
		node.NodeID = makeNodeID(node.Name, node.Action, node.SourceID, node.Version, node.Arch)
		nodes = append(nodes, node)
		actions = append(actions, PlannedAction{
			Action:            ActionRemove,
			NodeIDs:           []string{node.NodeID},
			Phase:             phaseRemove,
			RequiresElevation: true,
			TTYRequired:       true,
			HoldPkg:           false,
		})
	}

	status := PlanResolved
	plan := finalizePlan(req, input, reqDigest, ctxDigest, canonicalRoot(input.Config.Root), status, nodes, actions, nil, nil, stagesFor(status, req, len(nodes) > 0), baseDiags, nil, false)
	selCopy := selection
	return plan, &selCopy, nil
}
