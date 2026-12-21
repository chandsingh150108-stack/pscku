package app

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"pscku/internal/aurcache"
	"pscku/internal/aurmeta"
	"pscku/internal/errs"
	"pscku/internal/jsonout"
	"pscku/internal/locks"
)

// aurMetadataService constructs the cache-backed AUR metadata service for one
// invocation. Constructors perform no filesystem, lock, or network I/O.
func (a *App) aurMetadataService(inv *invocation) (*aurcache.Service, *appFailure) {
	if inv == nil {
		return nil, newFailure(errs.CodeEnvironmentStateUnavailable, "AUR metadata cache directory is unavailable", "ensure HOME or the XDG base directories are set to private absolute paths", nil, errs.ExitConfig)
	}
	if err := inv.p.RequireCache(); err != nil {
		return nil, mapError(err)
	}
	stateRoot := inv.p.CacheDir
	if inv.p.StateAvailable && inv.p.StateV1Dir != "" {
		stateRoot = inv.p.StateV1Dir
	}
	lk, err := locks.NewRoots(inv.p.CacheDir, stateRoot)
	if err != nil {
		return nil, newFailure(errs.CodeEnvironmentStateUnavailable, "AUR metadata cache lock root is unavailable", "ensure HOME or the XDG base directories are set to private absolute paths", nil, errs.ExitConfig)
	}
	store, err := aurcache.NewStore(inv.p.CacheDir, lk, a.now, nil)
	if err != nil {
		return nil, newFailure(errs.CodeEnvironmentStateUnavailable, "AUR metadata cache root is unavailable", "ensure HOME or the XDG base directories are set to private absolute paths", nil, errs.ExitConfig)
	}
	return aurcache.NewService(store, a.deps.AURClient, a.now, aurcache.ServiceOptions{
		Offline:     inv.effectiveOffline(),
		CacheWrites: a.deps.Euid() != 0,
	}), nil
}

func freshnessDataFromAUR(in []aurmeta.DataFreshness) []dataFreshness {
	out := make([]dataFreshness, 0, len(in))
	for _, f := range in {
		out = append(out, freshnessFromAUR(f))
	}
	return out
}

func formatAURFreshnessNote(f dataFreshness) string {
	fetched := "unknown"
	if f.FetchedAt != nil && *f.FetchedAt != "" {
		fetched = *f.FetchedAt
	}
	age := "unknown"
	if f.AgeSeconds != nil {
		age = strconv.FormatInt(*f.AgeSeconds, 10)
	}
	return fmt.Sprintf("AUR freshness: offline=%t stale=%t fetched_at=%s revision=null age_seconds=%s", f.Offline, f.Stale, fetched, age)
}

// writeAURFreshnessNote appends exactly one human freshness line after the
// data table/empty message when the AUR freshness entry is offline or stale.
func writeAURFreshnessNote(w *jsonout.Writer, freshness []dataFreshness) error {
	for _, f := range freshness {
		if f.Source.Kind != "aur" {
			continue
		}
		if f.Offline || f.Stale {
			return w.WriteData(formatAURFreshnessNote(f))
		}
		return nil
	}
	return nil
}

func (a *App) cmdAURSearch(ctx context.Context, inv *invocation, terms []string) outcome {
	if err := aurmeta.ValidateSearchQueries(terms); err != nil {
		return outcome{fail: mapError(err)}
	}
	svc, fail := a.aurMetadataService(inv)
	if fail != nil {
		return outcome{fail: fail}
	}
	result, err := svc.Search(ctx, terms)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	freshness := freshnessDataFromAUR(result.Freshness)
	return outcome{
		data: result,
		human: func(w *jsonout.Writer) error {
			if len(result.Items) == 0 {
				if err := w.WriteData("No AUR metadata results."); err != nil {
					return err
				}
			} else {
				rows := make([][]string, 0, len(result.Items))
				for _, it := range result.Items {
					desc := ""
					if it.Description != nil {
						desc = *it.Description
					}
					rows = append(rows, []string{it.Name, it.Version, it.Arch, desc})
				}
				if err := w.Table([]string{"NAME", "VERSION", "ARCH", "DESCRIPTION"}, rows); err != nil {
					return err
				}
			}
			return writeAURFreshnessNote(w, freshness)
		},
	}
}

func (a *App) cmdAURInfo(ctx context.Context, inv *invocation, targets []string) outcome {
	if err := aurmeta.ValidateInfoTargets(targets); err != nil {
		return outcome{fail: mapError(err)}
	}
	svc, fail := a.aurMetadataService(inv)
	if fail != nil {
		return outcome{fail: fail}
	}
	result, err := svc.Info(ctx, targets)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	freshness := freshnessDataFromAUR(result.Freshness)
	return outcome{
		data: result,
		human: func(w *jsonout.Writer) error {
			if len(result.Items) == 0 {
				if err := w.WriteData("No AUR metadata results."); err != nil {
					return err
				}
			} else {
				rows := make([][]string, 0, len(result.Items))
				for _, it := range result.Items {
					desc := ""
					if it.Description != nil {
						desc = *it.Description
					}
					rows = append(rows, []string{it.Name, it.Version, it.Arch, desc})
				}
				if err := w.Table([]string{"NAME", "VERSION", "ARCH", "DESCRIPTION"}, rows); err != nil {
					return err
				}
			}
			return writeAURFreshnessNote(w, freshness)
		},
	}
}

func requireSingleAURPkgbase(operation string, operands []string) (string, *appFailure) {
	if len(operands) == 0 {
		return "", newFailure(errs.CodeUsageMissingArgument, operation+" requires exactly one AUR package base", "supply a single <pkgbase> operand", map[string]any{"command": operation}, errs.ExitUsage)
	}
	if len(operands) > 1 {
		return "", newFailure(errs.CodeUsageInvalidArgument, operation+" accepts exactly one AUR package base", "supply a single <pkgbase> operand", map[string]any{"command": operation}, errs.ExitUsage)
	}
	pkgbase := operands[0]
	if err := aurmeta.ValidatePackageName(pkgbase); err != nil {
		return "", mapError(err)
	}
	return pkgbase, nil
}

func (a *App) cmdAURInstall(ctx context.Context, inv *invocation, operands []string) outcome {
	pkgbase, fail := requireSingleAURPkgbase("aur.install", operands)
	if fail != nil {
		return outcome{fail: fail}
	}
	if err := aurmeta.CheckInstallEligibility(strings.TrimSpace(pkgbase)); err != nil {
		return outcome{fail: mapError(err)}
	}
	return outcome{fail: newFailure(
		errs.CodePolicyVerifiedStagingUnavailable,
		"verified root-side staging for AUR/external artifacts is unavailable in v1",
		"build success never authorizes installation and no local package path is passed to root",
		map[string]any{
			"operation":   "aur.install",
			"pkgbase":     pkgbase,
			"implemented": false,
			"reason":      "verified_staging_unavailable",
		},
		errs.ExitPolicy)}
}
