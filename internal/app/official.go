package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"pscku/internal/aurcache"
	"pscku/internal/aurmeta"
	"pscku/internal/cliargs"
	"pscku/internal/errs"
	"pscku/internal/jsonout"
	"pscku/internal/manifestcatalog"
	"pscku/internal/officialsearch"
	"pscku/internal/paths"
)

type sourceRef struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

type searchItem struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Arch        string    `json:"arch"`
	Description *string   `json:"description"`
	Source      sourceRef `json:"source"`
}

type infoItem struct {
	Name             string    `json:"name"`
	Version          string    `json:"version"`
	Arch             string    `json:"arch"`
	Description      *string   `json:"description"`
	Source           sourceRef `json:"source"`
	Installed        bool      `json:"installed"`
	InstalledVersion *string   `json:"installed_version"`
}

type dataFreshness struct {
	Source     sourceRef `json:"source"`
	Offline    bool      `json:"offline"`
	Stale      bool      `json:"stale"`
	FetchedAt  *string   `json:"fetched_at"`
	Revision   any       `json:"revision"`
	AgeSeconds *int64    `json:"age_seconds"`
}

type searchData struct {
	Items     []searchItem    `json:"items"`
	Freshness []dataFreshness `json:"freshness"`
}

type infoData struct {
	Items     []infoItem      `json:"items"`
	Freshness []dataFreshness `json:"freshness"`
}

func mapSourceRef(kind, id string) sourceRef {
	return sourceRef{Kind: kind, ID: id}
}

func freshnessFromOfficial(in officialsearch.DataFreshness) dataFreshness {
	return dataFreshness{
		Source:     sourceRef{Kind: in.Source.Kind, ID: in.Source.ID},
		Offline:    in.Offline,
		Stale:      in.Stale,
		FetchedAt:  in.FetchedAt,
		Revision:   in.Revision,
		AgeSeconds: in.AgeSeconds,
	}
}

func freshnessFromAUR(in aurmeta.DataFreshness) dataFreshness {
	return dataFreshness{
		Source:     sourceRef{Kind: in.Source.Kind, ID: in.Source.ID},
		Offline:    in.Offline,
		Stale:      in.Stale,
		FetchedAt:  in.FetchedAt,
		Revision:   in.Revision,
		AgeSeconds: in.AgeSeconds,
	}
}

func resolveSourceClasses(inv *invocation) ([]string, string, *appFailure) {
	sel := inv.opts.EffectiveSource()
	switch sel {
	case "external":
		if inv.opts.NoConfig {
			return nil, sel, noConfigExternalFailure()
		}
		return []string{"external"}, sel, nil
	case "official":
		return []string{"official"}, sel, nil
	case "aur":
		return []string{"aur"}, sel, nil
	}
	order := []string{"official", "external", "aur"}
	if inv.eff != nil && len(inv.eff.Sources.Order) > 0 {
		order = append([]string(nil), inv.eff.Sources.Order...)
	}
	if inv.opts.NoConfig {
		filtered := make([]string, 0, len(order))
		for _, class := range order {
			if class != "external" {
				filtered = append(filtered, class)
			}
		}
		order = filtered
	}
	return order, "auto", nil
}

func containsClass(classes []string, want string) bool {
	for _, c := range classes {
		if c == want {
			return true
		}
	}
	return false
}

type rootedRunner struct {
	inner officialsearch.Runner
	root  string
}

func (r rootedRunner) Run(ctx context.Context, name string, args ...string) (officialsearch.Result, error) {
	if r.inner == nil {
		return officialsearch.Result{}, officialsearch.ErrRunnerRequired
	}
	if name != "pacman" {
		return officialsearch.Result{}, fmt.Errorf("officialsearch: unsupported executable")
	}
	full := make([]string, 0, len(args)+2)
	full = append(full, "--root", r.root)
	full = append(full, args...)
	return r.inner.Run(ctx, name, full...)
}

func (a *App) resolveReadOnlyRoot(opts cliargs.Options) (string, *appFailure) {
	if !opts.RootSet {
		return "", nil
	}
	if err := paths.ValidateRootPath(opts.Root); err != nil {
		return "", newFailure(errs.CodeUsageInvalidArgument, "invalid --root path", "provide an existing absolute directory path", map[string]any{"field": "root"}, errs.ExitUsage)
	}
	clean := filepath.Clean(opts.Root)
	info, err := os.Stat(clean)
	if err != nil || !info.IsDir() {
		return "", newFailure(errs.CodeUsageInvalidArgument, "--root must name an existing directory", "provide an existing absolute directory path", map[string]any{"field": "root"}, errs.ExitUsage)
	}
	if resolved, evalErr := filepath.EvalSymlinks(clean); evalErr == nil {
		clean = resolved
	}
	return clean, nil
}

func (a *App) officialService(inv *invocation, root string) (*officialsearch.Service, *appFailure) {
	if a.deps.Runner == nil {
		return nil, newFailure(
			errs.CodeEnvironmentMissingTool,
			"official package query runner is not configured",
			"use RunMain or inject a pacman runner",
			nil, errs.ExitConfig)
	}
	cfg, _ := a.loadPacmanConfig()
	var order []string
	if cfg != nil {
		for _, repo := range cfg.Repositories {
			if repo.Name != "" {
				order = append(order, repo.Name)
			}
		}
	}
	var runner officialsearch.Runner = a.deps.Runner
	if root != "" {
		runner = rootedRunner{inner: a.deps.Runner, root: root}
	}
	svc, err := officialsearch.New(runner, officialsearch.Options{
		RepositoryOrder: order,
		SyncDatabases:   cloneSyncDB(a.deps.SyncDatabases),
		Offline:         inv.effectiveOffline(),
		Now:             a.now,
	})
	if err != nil {
		return nil, mapError(err)
	}
	return svc, nil
}

func warningFromError(err error) jsonout.Warning {
	fail := mapError(err)
	if fail == nil {
		return jsonout.Warning{Code: "source.unavailable", Message: "metadata source failed and contributed no results"}
	}
	return jsonout.Warning{Code: fail.err.Code, Message: fail.err.Message}
}

func searchOutcome(items []searchItem, freshness []dataFreshness, warnings []jsonout.Warning) outcome {
	if items == nil {
		items = make([]searchItem, 0)
	}
	if freshness == nil {
		freshness = make([]dataFreshness, 0)
	}
	data := searchData{Items: items, Freshness: freshness}
	return outcome{
		data:     data,
		warnings: warnings,
		human: func(w *jsonout.Writer) error {
			if len(items) == 0 {
				if err := w.WriteData("No results."); err != nil {
					return err
				}
			} else {
				rows := make([][]string, 0, len(items))
				for _, it := range items {
					desc := ""
					if it.Description != nil {
						desc = *it.Description
					}
					rows = append(rows, []string{it.Source.ID, it.Name, it.Version, it.Arch, desc})
				}
				if err := w.Table([]string{"SOURCE", "NAME", "VERSION", "ARCH", "DESCRIPTION"}, rows); err != nil {
					return err
				}
			}
			return writeAURFreshnessNote(w, freshness)
		},
	}
}

func isOfflineMetadataUnavailable(err error) bool {
	var am *aurmeta.Error
	if errors.As(err, &am) && am != nil {
		return am.ErrorCode == errs.CodeOfflineMetadataUnavailable
	}
	var ac *aurcache.Error
	if errors.As(err, &ac) && ac != nil {
		return ac.Code == errs.CodeOfflineMetadataUnavailable
	}
	return false
}

// isAutoAURFatal reports whether an AUR class error in auto mode must fail the
// whole command instead of becoming a warning: cancellation, cache commit or
// touch failures, unsafe cache layout, and cache limit/accounting errors.
func isAutoAURFatal(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ac *aurcache.Error
	if errors.As(err, &ac) && ac != nil {
		return true
	}
	var am *aurmeta.Error
	if errors.As(err, &am) && am != nil && am.ErrorCode == errs.CodeCancelled {
		return true
	}
	return false
}

func (a *App) cmdSearch(ctx context.Context, inv *invocation, terms []string) outcome {
	if len(terms) == 0 {
		return outcome{fail: newFailure(errs.CodeUsageMissingArgument, "search requires at least one search term", "supply one to sixteen literal search terms", map[string]any{"field": "term"}, errs.ExitUsage)}
	}
	classes, explicit, fail := resolveSourceClasses(inv)
	if fail != nil {
		return outcome{fail: fail}
	}
	hasOfficial := containsClass(classes, "official")
	hasExternal := containsClass(classes, "external")
	hasAUR := containsClass(classes, "aur")
	// Validate all selected grammars before any registry, network, or host I/O.
	if hasOfficial {
		if _, err := officialsearch.BuildSearchArgs(terms); err != nil {
			return outcome{fail: mapError(err)}
		}
	}
	if hasExternal {
		if err := manifestcatalog.ValidateSearchTerms(terms); err != nil {
			return outcome{fail: mapError(err)}
		}
	}
	if hasAUR {
		if err := aurmeta.ValidateSearchQueries(terms); err != nil {
			return outcome{fail: mapError(err)}
		}
	}
	root, rootFail := a.resolveReadOnlyRoot(inv.opts)
	if rootFail != nil {
		return outcome{fail: rootFail}
	}

	if explicit == "external" {
		warnings := make([]jsonout.Warning, 0)
		items, freshness, extFail := a.externalSearchContribution(ctx, inv, terms, explicit, &warnings)
		if extFail != nil {
			return outcome{fail: extFail}
		}
		return searchOutcome(items, freshness, warnings)
	}

	items := make([]searchItem, 0)
	freshness := make([]dataFreshness, 0)
	warnings := make([]jsonout.Warning, 0)
	succeeded := false
	var firstErr error
	for _, class := range classes {
		switch class {
		case "official":
			svc, svcFail := a.officialService(inv, root)
			if svcFail != nil {
				return outcome{fail: svcFail}
			}
			data, err := svc.Search(ctx, terms)
			if err != nil {
				return outcome{fail: mapError(err)}
			}
			succeeded = true
			for _, it := range data.Items {
				items = append(items, searchItem{
					Name:        it.Name,
					Version:     it.Version,
					Arch:        it.Arch,
					Description: it.Description,
					Source:      mapSourceRef(it.Source.Kind, it.Source.ID),
				})
			}
			for _, f := range data.Freshness {
				freshness = append(freshness, freshnessFromOfficial(f))
			}
		case "external":
			extItems, extFresh, extFail := a.externalSearchContribution(ctx, inv, terms, explicit, &warnings)
			if extFail != nil {
				return outcome{fail: extFail}
			}
			items = append(items, extItems...)
			freshness = append(freshness, extFresh...)
			succeeded = true
		case "aur":
			svc, svcFail := a.aurMetadataService(inv)
			if svcFail != nil {
				return outcome{fail: svcFail}
			}
			result, err := svc.Search(ctx, terms)
			if err != nil {
				if explicit == "aur" {
					return outcome{fail: mapError(err)}
				}
				if inv.effectiveOffline() {
					if isOfflineMetadataUnavailable(err) {
						warnings = append(warnings, jsonout.Warning{Code: errs.CodeSourceUnavailable, Message: "AUR metadata cache is unavailable offline; skipped"})
						continue
					}
					return outcome{fail: mapError(err)}
				}
				if isAutoAURFatal(err) {
					return outcome{fail: mapError(err)}
				}
				warnings = append(warnings, warningFromError(err))
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			succeeded = true
			for _, it := range result.Items {
				items = append(items, searchItem{
					Name:        it.Name,
					Version:     it.Version,
					Arch:        it.Arch,
					Description: it.Description,
					Source:      mapSourceRef(it.Source.Kind, it.Source.ID),
				})
			}
			for _, f := range result.Freshness {
				freshness = append(freshness, freshnessFromAUR(f))
			}
		}
	}
	if !succeeded && firstErr != nil {
		return outcome{fail: mapError(firstErr)}
	}
	return searchOutcome(items, freshness, warnings)
}

func targetResolvedByOfficial(target string, items []officialsearch.InfoItem) bool {
	if strings.Contains(target, "/") {
		for _, it := range items {
			if it.Source.ID+"/"+it.Name == target {
				return true
			}
		}
		return false
	}
	for _, it := range items {
		if it.Name == target {
			return true
		}
	}
	return false
}

func infoOutcome(items []infoItem, freshness []dataFreshness, warnings []jsonout.Warning) outcome {
	if items == nil {
		items = make([]infoItem, 0)
	}
	if freshness == nil {
		freshness = make([]dataFreshness, 0)
	}
	data := infoData{Items: items, Freshness: freshness}
	return outcome{
		data:     data,
		warnings: warnings,
		human: func(w *jsonout.Writer) error {
			if len(items) == 0 {
				if err := w.WriteData("No results."); err != nil {
					return err
				}
			} else {
				rows := make([][]string, 0, len(items))
				for _, it := range items {
					desc := ""
					if it.Description != nil {
						desc = *it.Description
					}
					installed := ""
					if it.Installed && it.InstalledVersion != nil {
						installed = *it.InstalledVersion
					}
					rows = append(rows, []string{it.Source.ID, it.Name, it.Version, it.Arch, installed, desc})
				}
				if err := w.Table([]string{"SOURCE", "NAME", "VERSION", "ARCH", "INSTALLED", "DESCRIPTION"}, rows); err != nil {
					return err
				}
			}
			return writeAURFreshnessNote(w, freshness)
		},
	}
}

func (a *App) cmdInfo(ctx context.Context, inv *invocation, targets []string) outcome {
	if len(targets) == 0 {
		return outcome{fail: newFailure(errs.CodeUsageMissingArgument, "info requires at least one package target", "supply one or more package names or repo/name targets", map[string]any{"field": "target"}, errs.ExitUsage)}
	}
	if len(targets) > 256 {
		return outcome{fail: newFailure(errs.CodeUsageInvalidArgument, "too many package targets", "supply at most 256 targets", map[string]any{"field": "target", "limit": 256}, errs.ExitUsage)}
	}
	classes, explicit, fail := resolveSourceClasses(inv)
	if fail != nil {
		return outcome{fail: fail}
	}
	hasOfficial := containsClass(classes, "official")
	hasAUR := containsClass(classes, "aur")
	// Validate targets before any root/registry/network/host I/O.
	if explicit == "external" {
		if err := manifestcatalog.ValidateInfoTargets(targets); err != nil {
			return outcome{fail: mapError(err)}
		}
	} else {
		for _, target := range targets {
			qualified := strings.Contains(target, "/")
			if hasOfficial {
				if err := officialsearch.ValidateTarget(target); err != nil {
					return outcome{fail: mapError(err)}
				}
			}
			if hasAUR {
				if qualified && !hasOfficial {
					if err := aurmeta.ValidatePackageName(target); err != nil {
						return outcome{fail: mapError(err)}
					}
				} else if !qualified {
					if err := aurmeta.ValidatePackageName(target); err != nil {
						return outcome{fail: mapError(err)}
					}
				}
			}
		}
	}
	root, rootFail := a.resolveReadOnlyRoot(inv.opts)
	if rootFail != nil {
		return outcome{fail: rootFail}
	}

	switch explicit {
	case "external":
		return a.infoExternal(ctx, inv, targets, root)
	case "official":
		svc, svcFail := a.officialService(inv, root)
		if svcFail != nil {
			return outcome{fail: svcFail}
		}
		data, err := svc.Info(ctx, targets)
		if err != nil {
			return outcome{fail: mapError(err)}
		}
		itemsByClass := map[string][]infoItem{}
		freshByClass := map[string][]dataFreshness{}
		appendOfficialInfo(itemsByClass, freshByClass, data)
		items := append([]infoItem(nil), itemsByClass["official"]...)
		freshness := append([]dataFreshness(nil), freshByClass["official"]...)
		if len(items) == 0 {
			return outcome{fail: newFailure(errs.CodePackageNotFound, "requested package metadata was not found", "verify package names and repositories", nil, errs.ExitNotFound)}
		}
		return infoOutcome(items, freshness, nil)
	case "aur":
		svc, svcFail := a.aurMetadataService(inv)
		if svcFail != nil {
			return outcome{fail: svcFail}
		}
		result, err := svc.Info(ctx, targets)
		if err != nil {
			return outcome{fail: mapError(err)}
		}
		items := make([]infoItem, 0, len(result.Items))
		for _, it := range result.Items {
			items = append(items, infoItem{
				Name:             it.Name,
				Version:          it.Version,
				Arch:             it.Arch,
				Description:      it.Description,
				Source:           mapSourceRef(it.Source.Kind, it.Source.ID),
				Installed:        it.Installed,
				InstalledVersion: it.InstalledVersion,
			})
		}
		freshness := make([]dataFreshness, 0, len(result.Freshness))
		for _, f := range result.Freshness {
			freshness = append(freshness, freshnessFromAUR(f))
		}
		if len(items) == 0 {
			return outcome{fail: newFailure(errs.CodePackageNotFound, "requested package metadata was not found", "verify package names and repositories", nil, errs.ExitNotFound)}
		}
		return infoOutcome(items, freshness, nil)
	default:
		return a.infoAuto(ctx, inv, targets, classes, root)
	}
}

func bareUnresolvedTargets(unresolved []string) []string {
	out := make([]string, 0, len(unresolved))
	for _, target := range unresolved {
		if !strings.Contains(target, "/") {
			out = append(out, target)
		}
	}
	return out
}

func removeResolvedTargets(unresolved, resolved []string) []string {
	if len(resolved) == 0 {
		return unresolved
	}
	done := make(map[string]struct{}, len(resolved))
	for _, target := range resolved {
		done[target] = struct{}{}
	}
	out := make([]string, 0, len(unresolved))
	for _, target := range unresolved {
		if _, ok := done[target]; !ok {
			out = append(out, target)
		}
	}
	return out
}

func filterUnresolvedByOfficial(unresolved []string, items []officialsearch.InfoItem) []string {
	out := make([]string, 0, len(unresolved))
	for _, target := range unresolved {
		if !targetResolvedByOfficial(target, items) {
			out = append(out, target)
		}
	}
	return out
}

func (a *App) infoAuto(ctx context.Context, inv *invocation, targets, classes []string, root string) outcome {
	unresolved := append([]string(nil), targets...)
	itemsByClass := map[string][]infoItem{}
	freshByClass := map[string][]dataFreshness{}
	warnings := make([]jsonout.Warning, 0)
	var autoFailure *appFailure
	installedCache := &installedLookup{}

	for _, class := range classes {
		if len(unresolved) == 0 {
			break
		}
		switch class {
		case "official":
			svc, svcFail := a.officialService(inv, root)
			if svcFail != nil {
				return outcome{fail: svcFail, warnings: warnings}
			}
			data, err := svc.Info(ctx, unresolved)
			if err != nil {
				var notFound *officialsearch.PackageNotFoundError
				if !errors.As(err, &notFound) || notFound == nil {
					return outcome{fail: mapError(err), warnings: warnings}
				}
				missing := make(map[string]struct{}, len(notFound.Targets))
				for _, m := range notFound.Targets {
					if strings.Contains(m, "/") {
						return outcome{fail: mapError(err), warnings: warnings}
					}
					missing[m] = struct{}{}
				}
				resolvedTargets := make([]string, 0, len(unresolved))
				for _, target := range unresolved {
					if _, miss := missing[target]; !miss {
						resolvedTargets = append(resolvedTargets, target)
					}
				}
				if len(resolvedTargets) > 0 {
					second, secondErr := svc.Info(ctx, resolvedTargets)
					if secondErr != nil {
						return outcome{fail: mapError(secondErr), warnings: warnings}
					}
					appendOfficialInfo(itemsByClass, freshByClass, second)
					unresolved = removeResolvedTargets(unresolved, resolvedTargets)
				}
				continue
			}
			appendOfficialInfo(itemsByClass, freshByClass, data)
			unresolved = filterUnresolvedByOfficial(unresolved, data.Items)
		case "external":
			bare := bareUnresolvedTargets(unresolved)
			if len(bare) == 0 {
				continue
			}
			result, loadFail := a.loadExternalCatalog(ctx, inv)
			if loadFail != nil {
				return outcome{fail: loadFail, warnings: warnings}
			}
			diags := result.catalog.Diagnostics()
			if len(diags) > 0 {
				warnings = append(warnings, externalWarningsFromDiagnostics(diags)...)
				if autoFailure == nil {
					autoFailure = externalFailureFromDiagnostics(diags)
				}
			}
			freshByClass["external"] = append(freshByClass["external"], freshnessSliceFromCatalog(result.catalog.Freshness())...)
			resolvable := make([]string, 0, len(bare))
			for _, target := range bare {
				if len(result.catalog.Lookup(target)) > 0 {
					resolvable = append(resolvable, target)
				}
			}
			if len(resolvable) > 0 {
				installed, instFail := a.installedPackages(ctx, inv, root, installedCache)
				if instFail != nil {
					return outcome{fail: instFail, warnings: warnings}
				}
				res, err := result.catalog.Info(resolvable, installed)
				if err != nil {
					return outcome{fail: mapError(err), warnings: warnings}
				}
				itemsByClass["external"] = append(itemsByClass["external"], infoItemsFromCatalog(res.Items)...)
				unresolved = removeResolvedTargets(unresolved, resolvable)
			}
		case "aur":
			bare := bareUnresolvedTargets(unresolved)
			if len(bare) == 0 {
				continue
			}
			svc, svcFail := a.aurMetadataService(inv)
			if svcFail != nil {
				return outcome{fail: svcFail, warnings: warnings}
			}
			result, err := svc.Info(ctx, bare)
			if err != nil {
				if inv.effectiveOffline() {
					if isOfflineMetadataUnavailable(err) {
						return outcome{fail: newFailure(errs.CodeOfflineMetadataUnavailable, "AUR metadata cache is unavailable offline for unresolved targets", "run without --offline or select --source official", map[string]any{"operation": "info", "offline": true}, errs.ExitConfig), warnings: warnings}
					}
					return outcome{fail: mapError(err), warnings: warnings}
				}
				if isAutoAURFatal(err) {
					return outcome{fail: mapError(err), warnings: warnings}
				}
				if autoFailure == nil {
					autoFailure = mapError(err)
				}
				continue
			}
			for _, it := range result.Items {
				itemsByClass["aur"] = append(itemsByClass["aur"], infoItem{
					Name:             it.Name,
					Version:          it.Version,
					Arch:             it.Arch,
					Description:      it.Description,
					Source:           mapSourceRef(it.Source.Kind, it.Source.ID),
					Installed:        it.Installed,
					InstalledVersion: it.InstalledVersion,
				})
			}
			for _, f := range result.Freshness {
				freshByClass["aur"] = append(freshByClass["aur"], freshnessFromAUR(f))
			}
			unresolved = removeResolvedTargets(unresolved, bare)
		}
	}

	items := make([]infoItem, 0)
	freshness := make([]dataFreshness, 0)
	for _, class := range classes {
		items = append(items, itemsByClass[class]...)
		freshness = append(freshness, freshByClass[class]...)
	}
	if len(unresolved) > 0 {
		if autoFailure != nil {
			return outcome{fail: autoFailure, warnings: warnings}
		}
		return outcome{
			fail:     newFailure(errs.CodePackageNotFound, "one or more requested package targets were not found", "verify package names and repositories", map[string]any{"targets": append([]string(nil), unresolved...)}, errs.ExitNotFound),
			warnings: warnings,
		}
	}
	return infoOutcome(items, freshness, warnings)
}

func appendOfficialInfo(itemsByClass map[string][]infoItem, freshByClass map[string][]dataFreshness, data officialsearch.InfoData) {
	for _, it := range data.Items {
		itemsByClass["official"] = append(itemsByClass["official"], infoItem{
			Name:             it.Name,
			Version:          it.Version,
			Arch:             it.Arch,
			Description:      it.Description,
			Source:           mapSourceRef(it.Source.Kind, it.Source.ID),
			Installed:        it.Installed,
			InstalledVersion: it.InstalledVersion,
		})
	}
	for _, f := range data.Freshness {
		freshByClass["official"] = append(freshByClass["official"], freshnessFromOfficial(f))
	}
}

func requireNoOperands(command string, operands []string) *appFailure {
	if len(operands) != 0 {
		return newFailure(errs.CodeUsageInvalidArgument, command+" does not accept operands", "remove extra arguments", map[string]any{"command": command}, errs.ExitUsage)
	}
	return nil
}

func (a *App) cmdList(ctx context.Context, inv *invocation, operands []string) outcome {
	if fail := requireNoOperands("list", operands); fail != nil {
		return outcome{fail: fail}
	}
	root, rootFail := a.resolveReadOnlyRoot(inv.opts)
	if rootFail != nil {
		return outcome{fail: rootFail}
	}
	svc, svcFail := a.officialService(inv, root)
	if svcFail != nil {
		return outcome{fail: svcFail}
	}
	data, err := svc.List(ctx)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	return outcome{
		data: data,
		human: func(w *jsonout.Writer) error {
			if len(data.Items) == 0 {
				return w.WriteData("No installed packages.")
			}
			rows := make([][]string, 0, len(data.Items))
			for _, it := range data.Items {
				rows = append(rows, []string{it.Name, it.Version, it.Reason})
			}
			return w.Table([]string{"NAME", "VERSION", "REASON"}, rows)
		},
	}
}

func (a *App) cmdUpgradeable(ctx context.Context, inv *invocation, operands []string) outcome {
	if fail := requireNoOperands("upgradeable", operands); fail != nil {
		return outcome{fail: fail}
	}
	root, rootFail := a.resolveReadOnlyRoot(inv.opts)
	if rootFail != nil {
		return outcome{fail: rootFail}
	}
	svc, svcFail := a.officialService(inv, root)
	if svcFail != nil {
		return outcome{fail: svcFail}
	}
	data, err := svc.Upgradeable(ctx)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	return outcome{
		data: data,
		human: func(w *jsonout.Writer) error {
			if len(data.Items) == 0 {
				return w.WriteData("No available official upgrades from existing sync databases.")
			}
			rows := make([][]string, 0, len(data.Items))
			for _, it := range data.Items {
				ignored := "false"
				if it.Ignored {
					ignored = "true"
				}
				rows = append(rows, []string{it.Name, it.CurrentVersion, it.CandidateVersion, it.Source.ID, ignored})
			}
			return w.Table([]string{"NAME", "CURRENT", "CANDIDATE", "SOURCE", "IGNORED"}, rows)
		},
	}
}
