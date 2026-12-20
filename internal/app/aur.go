package app

import (
	"context"
	"strings"

	"pscku/internal/aurmeta"
	"pscku/internal/errs"
	"pscku/internal/jsonout"
)

func (a *App) cmdAURSearch(ctx context.Context, inv *invocation, terms []string) outcome {
	if err := aurmeta.ValidateSearchQueries(terms); err != nil {
		return outcome{fail: mapError(err)}
	}
	if inv.effectiveOffline() {
		return outcome{fail: newFailure(errs.CodeOfflineMetadataUnavailable, "AUR metadata cache is unavailable in offline mode", "run without --offline to query AUR metadata", map[string]any{"operation": "aur.search", "offline": true}, errs.ExitConfig)}
	}
	svc := &aurmeta.Service{Client: a.deps.AURClient, Now: a.now}
	result, err := svc.Search(ctx, terms)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	data := result
	return outcome{
		data: data,
		human: func(w *jsonout.Writer) error {
			if len(result.Items) == 0 {
				return w.WriteData("No AUR metadata results.")
			}
			rows := make([][]string, 0, len(result.Items))
			for _, it := range result.Items {
				desc := ""
				if it.Description != nil {
					desc = *it.Description
				}
				rows = append(rows, []string{it.Name, it.Version, it.Arch, desc})
			}
			return w.Table([]string{"NAME", "VERSION", "ARCH", "DESCRIPTION"}, rows)
		},
	}
}

func (a *App) cmdAURInfo(ctx context.Context, inv *invocation, targets []string) outcome {
	if err := aurmeta.ValidateInfoTargets(targets); err != nil {
		return outcome{fail: mapError(err)}
	}
	if inv.effectiveOffline() {
		return outcome{fail: newFailure(errs.CodeOfflineMetadataUnavailable, "AUR metadata cache is unavailable in offline mode", "run without --offline to query AUR metadata", map[string]any{"operation": "aur.info", "offline": true}, errs.ExitConfig)}
	}
	svc := &aurmeta.Service{Client: a.deps.AURClient, Now: a.now}
	result, err := svc.Info(ctx, targets)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	data := result
	return outcome{
		data: data,
		human: func(w *jsonout.Writer) error {
			if len(result.Items) == 0 {
				return w.WriteData("No AUR metadata results.")
			}
			rows := make([][]string, 0, len(result.Items))
			for _, it := range result.Items {
				desc := ""
				if it.Description != nil {
					desc = *it.Description
				}
				rows = append(rows, []string{it.Name, it.Version, it.Arch, desc})
			}
			return w.Table([]string{"NAME", "VERSION", "ARCH", "DESCRIPTION"}, rows)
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

func (a *App) cmdAURReview(ctx context.Context, inv *invocation, operands []string) outcome {
	pkgbase, fail := requireSingleAURPkgbase("aur.review", operands)
	if fail != nil {
		return outcome{fail: fail}
	}
	if inv.opts.CommitSet {
		if err := aurmeta.ValidateCommit(inv.opts.Commit); err != nil {
			return outcome{fail: mapError(err)}
		}
	}
	return outcome{fail: newFailure(
		errs.CodeReviewRequired,
		"AUR review is not implemented in v0.1; no repository was fetched and no approval was recorded",
		"interactive review of fetched AUR commits is not available in v0.1; git and PKGBUILD execution were not run",
		map[string]any{
			"operation":   "aur.review",
			"pkgbase":     pkgbase,
			"implemented": false,
			"reason":      "not_implemented_v0_1",
		},
		errs.ExitPolicy)}
}

func (a *App) cmdAURBuild(ctx context.Context, inv *invocation, operands []string) outcome {
	pkgbase, fail := requireSingleAURPkgbase("aur.build", operands)
	if fail != nil {
		return outcome{fail: fail}
	}
	if inv.opts.CommitSet {
		if err := aurmeta.ValidateCommit(inv.opts.Commit); err != nil {
			return outcome{fail: mapError(err)}
		}
	}
	return outcome{fail: newFailure(
		errs.CodePolicyRefused,
		"AUR build is not available in v0.1; no repository was fetched, no sandbox ran, and no package was built",
		"reviewed AUR build support is not implemented in v0.1; git, makepkg, and PKGBUILD execution were not run",
		map[string]any{
			"operation":   "aur.build",
			"pkgbase":     pkgbase,
			"implemented": false,
			"reason":      "not_implemented_v0_1",
		},
		errs.ExitPolicy)}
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
