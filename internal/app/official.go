package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"pscku/internal/aurmeta"
	"pscku/internal/cliargs"
	"pscku/internal/errs"
	"pscku/internal/jsonout"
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
		return nil, sel, newFailure(
			errs.CodeSourceUnavailable,
			"external source metadata lookup is unavailable in v0.1",
			"use --source official or --source aur for read-only metadata queries",
			map[string]any{
				"source": "external",
				"diagnostics": []errs.Diagnostic{
					*errs.NewErrorDiagnostic(errs.CodeSourceUnavailable, errs.StageResolve, "external metadata adapter is not implemented in v0.1"),
				},
			}, -1)
	case "official":
		return []string{"official"}, sel, nil
	case "aur":
		return []string{"aur"}, sel, nil
	}
	order := []string{"official", "external", "aur"}
	if inv.eff != nil && len(inv.eff.Sources.Order) > 0 {
		order = append([]string(nil), inv.eff.Sources.Order...)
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

func (a *App) cmdSearch(ctx context.Context, inv *invocation, terms []string) outcome {
	if len(terms) == 0 {
		return outcome{fail: newFailure(errs.CodeUsageMissingArgument, "search requires at least one search term", "supply one to sixteen literal search terms", map[string]any{"field": "term"}, errs.ExitUsage)}
	}
	classes, explicit, fail := resolveSourceClasses(inv)
	if fail != nil {
		return outcome{fail: fail}
	}
	root, rootFail := a.resolveReadOnlyRoot(inv.opts)
	if rootFail != nil {
		return outcome{fail: rootFail}
	}
	hasOfficial := containsClass(classes, "official")
	hasAUR := containsClass(classes, "aur")
	// Validate all selected grammars before any host query.
	if hasOfficial {
		if _, err := officialsearch.BuildSearchArgs(terms); err != nil {
			return outcome{fail: mapError(err)}
		}
	}
	if hasAUR {
		if err := aurmeta.ValidateSearchQueries(terms); err != nil {
			return outcome{fail: mapError(err)}
		}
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
			warnings = append(warnings, jsonout.Warning{
				Code:    errs.CodeSourceUnavailable,
				Message: "external source metadata search is unavailable in v0.1; skipped",
			})
		case "aur":
			if inv.effectiveOffline() {
				if explicit == "aur" {
					return outcome{fail: newFailure(errs.CodeOfflineMetadataUnavailable, "AUR metadata cache is unavailable in offline mode", "run without --offline to query AUR metadata", map[string]any{"operation": "aur.search", "offline": true}, errs.ExitConfig)}
				}
				warnings = append(warnings, jsonout.Warning{Code: errs.CodeSourceUnavailable, Message: "AUR metadata cache is unavailable offline; skipped"})
				continue
			}
			svc := &aurmeta.Service{Client: a.deps.AURClient, Now: a.now}
			result, err := svc.Search(ctx, terms)
			if err != nil {
				if explicit == "aur" {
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
	data := searchData{Items: items, Freshness: freshness}
	return outcome{
		data:     data,
		warnings: warnings,
		human: func(w *jsonout.Writer) error {
			if len(items) == 0 {
				return w.WriteData("No results.")
			}
			rows := make([][]string, 0, len(items))
			for _, it := range items {
				desc := ""
				if it.Description != nil {
					desc = *it.Description
				}
				rows = append(rows, []string{it.Source.ID, it.Name, it.Version, it.Arch, desc})
			}
			return w.Table([]string{"SOURCE", "NAME", "VERSION", "ARCH", "DESCRIPTION"}, rows)
		},
	}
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
	root, rootFail := a.resolveReadOnlyRoot(inv.opts)
	if rootFail != nil {
		return outcome{fail: rootFail}
	}
	hasOfficial := containsClass(classes, "official")
	hasAUR := containsClass(classes, "aur")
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

	itemsByClass := map[string][]infoItem{}
	freshByClass := map[string][]dataFreshness{}
	var aurOrder []string

	if explicit == "aur" {
		if inv.effectiveOffline() {
			return outcome{fail: newFailure(errs.CodeOfflineMetadataUnavailable, "AUR metadata cache is unavailable in offline mode", "run without --offline to query AUR metadata", map[string]any{"operation": "aur.info", "offline": true}, errs.ExitConfig)}
		}
		svc := &aurmeta.Service{Client: a.deps.AURClient, Now: a.now}
		result, err := svc.Info(ctx, targets)
		if err != nil {
			return outcome{fail: mapError(err)}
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
		aurOrder = append(aurOrder, "aur")
	} else if explicit == "official" {
		svc, svcFail := a.officialService(inv, root)
		if svcFail != nil {
			return outcome{fail: svcFail}
		}
		data, err := svc.Info(ctx, targets)
		if err != nil {
			return outcome{fail: mapError(err)}
		}
		appendOfficialInfo(itemsByClass, freshByClass, data)
	} else {
		// Automatic source order (default official, external, aur).
		var official *officialsearch.InfoData
		if hasOfficial {
			svc, svcFail := a.officialService(inv, root)
			if svcFail != nil {
				return outcome{fail: svcFail}
			}
			data, err := svc.Info(ctx, targets)
			if err != nil {
				var notFound *officialsearch.PackageNotFoundError
				if errors.As(err, &notFound) && hasAUR {
					missing := make(map[string]struct{}, len(notFound.Targets))
					for _, m := range notFound.Targets {
						if strings.Contains(m, "/") {
							return outcome{fail: mapError(err)}
						}
						missing[m] = struct{}{}
					}
					remaining := make([]string, 0, len(targets))
					for _, t := range targets {
						if _, miss := missing[t]; !miss {
							remaining = append(remaining, t)
						}
					}
					if len(remaining) > 0 {
						second, secondErr := svc.Info(ctx, remaining)
						if secondErr != nil {
							return outcome{fail: mapError(secondErr)}
						}
						official = &second
					}
				} else {
					return outcome{fail: mapError(err)}
				}
			} else {
				official = &data
			}
		}
		if official != nil {
			appendOfficialInfo(itemsByClass, freshByClass, *official)
		}
		var unresolved []string
		if official == nil {
			unresolved = append(unresolved, targets...)
		} else {
			for _, target := range targets {
				if !targetResolvedByOfficial(target, official.Items) {
					unresolved = append(unresolved, target)
				}
			}
		}
		if hasAUR && len(unresolved) > 0 {
			if inv.effectiveOffline() {
				return outcome{fail: newFailure(errs.CodeOfflineMetadataUnavailable, "AUR metadata cache is unavailable offline for unresolved targets", "run without --offline or select --source official", map[string]any{"operation": "info", "offline": true}, errs.ExitConfig)}
			}
			// AUR lookups accept bare package names only; slash targets that
			// fell through were already rejected above.
			aurSvc := &aurmeta.Service{Client: a.deps.AURClient, Now: a.now}
			result, err := aurSvc.Info(ctx, unresolved)
			if err != nil {
				return outcome{fail: mapError(err)}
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
			aurOrder = append(aurOrder, "aur")
		}
		_ = aurOrder
	}

	items := make([]infoItem, 0)
	freshness := make([]dataFreshness, 0)
	warnings := make([]jsonout.Warning, 0)
	sawExternal := false
	for _, class := range classes {
		switch class {
		case "official":
			items = append(items, itemsByClass["official"]...)
			freshness = append(freshness, freshByClass["official"]...)
		case "external":
			if !sawExternal {
				sawExternal = true
				if explicit == "auto" {
					warnings = append(warnings, jsonout.Warning{Code: errs.CodeSourceUnavailable, Message: "external source metadata lookup is unavailable in v0.1; skipped"})
				}
			}
		case "aur":
			items = append(items, itemsByClass["aur"]...)
			freshness = append(freshness, freshByClass["aur"]...)
		}
	}
	if len(items) == 0 && explicit != "auto" {
		return outcome{fail: newFailure(errs.CodePackageNotFound, "requested package metadata was not found", "verify package names and repositories", nil, errs.ExitNotFound)}
	}
	data := infoData{Items: items, Freshness: freshness}
	return outcome{
		data:     data,
		warnings: warnings,
		human: func(w *jsonout.Writer) error {
			if len(items) == 0 {
				return w.WriteData("No results.")
			}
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
			return w.Table([]string{"SOURCE", "NAME", "VERSION", "ARCH", "INSTALLED", "DESCRIPTION"}, rows)
		},
	}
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
