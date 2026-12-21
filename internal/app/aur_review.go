package app

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"

	"pscku/internal/aurbuild"
	"pscku/internal/aurgit"
	"pscku/internal/aurmeta"
	"pscku/internal/aurreview"
	"pscku/internal/errs"
	"pscku/internal/jsonout"
)

const (
	maxAURSRCINFOBytes       = 8 << 20 // 8 MiB
	maxAURReviewContentBytes = 1 << 20 // 1 MiB per reviewed file
	reviewTempParentPattern  = "pscku-aur-review-"
	reviewWorkspaceChildName = "workspace"
)

// AURReviewData is the success payload for aur review.
type AURReviewData struct {
	Approval *aurreview.Approval `json:"approval"`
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
	if inv.effectiveOffline() {
		return outcome{fail: newFailure(
			errs.CodeSourceUnavailable,
			"AUR review is unavailable in offline mode",
			"run without --offline to fetch and review the exact AUR commit",
			map[string]any{
				"operation": "aur.review",
				"pkgbase":   pkgbase,
				"offline":   true,
			},
			errs.ExitConfig,
		)}
	}
	env := a.ttyEnv(inv.opts)
	if !env.CanPrompt() || !a.deps.TTY.Stderr {
		return outcome{fail: newFailure(
			errs.CodeReviewRequired,
			"interactive review on stdin and stderr terminals is required",
			"run pscku aur review interactively without --no-input on a stdin+stderr TTY",
			map[string]any{
				"operation": "aur.review",
				"pkgbase":   pkgbase,
				"reason":    "interactive_review_required",
			},
			errs.ExitPolicy,
		)}
	}

	svc := &aurmeta.Service{Client: a.deps.AURClient, Now: a.now}
	resolved, err := svc.ResolvePkgbase(ctx, pkgbase)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	pkgbase = resolved

	if a.deps.GitRunner == nil {
		return outcome{fail: aurMissingToolFailure("aur.review", "git runner")}
	}
	fetcher := &aurgit.Fetcher{Runner: a.deps.GitRunner}
	ws, err := fetcher.Fetch(ctx, aurgit.FetchRequest{
		Pkgbase: pkgbase,
		Commit:  inv.opts.Commit,
		Offline: false,
	})
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	defer func() { _ = ws.Close() }()
	commit := ws.Commit()

	tree, err := ws.ReadTree(ctx, commit)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	srcinfo, fail := readAURSRCINFO(ctx, ws, pkgbase, commit, "aur.review")
	if fail != nil {
		return outcome{fail: fail}
	}

	store := aurreview.NewStore(inv.p.StateApprovalsDir, a.now)
	scan, err := store.FindPrior(ctx, pkgbase)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	warnings := make([]jsonout.Warning, 0, len(scan.Warnings)+1)
	reviewWarnings := make([]aurreview.ScanWarning, 0, len(scan.Warnings)+1)
	for _, w := range scan.Warnings {
		warnings = append(warnings, jsonout.Warning{Code: w.Code, Message: w.Message})
		reviewWarnings = append(reviewWarnings, w)
	}
	addWarning := func(code, message string) {
		warnings = append(warnings, jsonout.Warning{Code: code, Message: message})
		reviewWarnings = append(reviewWarnings, aurreview.ScanWarning{Code: code, Message: message})
	}
	failWarn := func(f *appFailure) outcome {
		return outcome{fail: f, warnings: warnings}
	}

	currentFiles := tree.ApprovalFiles()
	priorCommit := ""
	var priorFiles []aurreview.File
	var priorContent map[string][]byte
	samePrior := false
	if scan.Approval != nil {
		prior := scan.Approval
		priorUnavailable := func() {
			addWarning("review.prior_unavailable",
				fmt.Sprintf("prior approved commit %s is unavailable in the review workspace; showing a complete file diff", prior.Commit))
		}
		if prior.Commit == commit {
			if approvalFilesEqual(prior.Files, currentFiles) {
				priorCommit = prior.Commit
				priorFiles = append([]aurreview.File(nil), prior.Files...)
				samePrior = true
			} else {
				addWarning("review.prior_unavailable",
					"prior approval file list does not match its commit tree; showing a complete file diff")
			}
		} else {
			found, ferr := ws.TryFetchCommit(ctx, prior.Commit)
			switch {
			case ferr != nil:
				if ctx.Err() != nil {
					return failWarn(mapError(ctx.Err()))
				}
				if aurgit.CodeOf(ferr) == aurgit.CodeCancelled {
					return failWarn(mapError(ferr))
				}
				priorUnavailable()
			case !found:
				priorUnavailable()
			default:
				priorTree, terr := ws.ReadTree(ctx, prior.Commit)
				switch {
				case terr != nil:
					if ctx.Err() != nil {
						return failWarn(mapError(ctx.Err()))
					}
					if aurgit.CodeOf(terr) == aurgit.CodeCancelled {
						return failWarn(mapError(terr))
					}
					priorUnavailable()
				case !approvalFilesEqual(prior.Files, priorTree.ApprovalFiles()):
					addWarning("review.prior_unavailable",
						"prior approval file list does not match its fetched commit tree; showing a complete file diff")
				default:
					contents, cerr := readAURFileContents(ctx, ws, prior.Commit, priorTree)
					switch {
					case cerr != nil:
						if ctx.Err() != nil {
							return failWarn(mapError(ctx.Err()))
						}
						if aurgit.CodeOf(cerr) == aurgit.CodeCancelled {
							return failWarn(mapError(cerr))
						}
						priorUnavailable()
					default:
						priorCommit = prior.Commit
						priorFiles = append([]aurreview.File(nil), prior.Files...)
						priorContent = contents
					}
				}
			}
		}
	}

	currentContents, err := readAURFileContents(ctx, ws, commit, tree)
	if err != nil {
		return failWarn(mapError(err))
	}
	if samePrior {
		priorContent = currentContents
	}

	diff, derr := aurreview.DiffFiles(priorFiles, currentFiles, priorContent, currentContents, aurreview.DefaultDiffOptions())
	if derr != nil {
		return failWarn(newFailure(
			errs.CodeRuntimeError,
			"AUR review diff could not be rendered",
			"retry with a smaller committed tree or inspect repository integrity",
			map[string]any{"operation": "aur.review", "pkgbase": pkgbase, "commit": commit},
			errs.ExitRuntime,
		))
	}
	risks := aurreview.HighlightRisks(aurreview.RiskInput{
		Files:    currentFiles,
		Contents: currentContents,
		SRCINFO:  srcinfo,
	})
	review, rerr := aurreview.NewReview(aurreview.ReviewInput{
		Pkgbase:      pkgbase,
		Commit:       commit,
		CommitOrigin: aurreview.CommitOrigin(ws.CommitOrigin()),
		Files:        currentFiles,
		PriorCommit:  priorCommit,
		PriorFiles:   priorFiles,
		Diff:         diff,
		Risks:        risks,
		SRCINFO:      srcinfo,
		Warnings:     reviewWarnings,
	})
	if rerr != nil {
		return failWarn(newFailure(
			errs.CodeRuntimeError,
			"AUR review could not be constructed",
			"retry with a validated exact commit",
			map[string]any{"operation": "aur.review", "pkgbase": pkgbase, "commit": commit},
			errs.ExitRuntime,
		))
	}

	renderWriter := a.writerOut()
	if inv.opts.JSON {
		renderWriter = a.writerErr()
	}
	if err := review.RenderText(renderWriter); err != nil {
		return failWarn(newFailure(
			errs.CodeRuntimeError,
			"AUR review presentation could not be rendered",
			"retry with a smaller committed tree",
			map[string]any{"operation": "aur.review", "pkgbase": pkgbase, "commit": commit},
			errs.ExitRuntime,
		))
	}

	approved, perr := env.ConfirmApprove(fmt.Sprintf("Approve AUR review for %s at %s", pkgbase, commit))
	if perr != nil {
		return failWarn(mapError(perr))
	}
	if !approved {
		return failWarn(newFailure(
			errs.CodeCancelled,
			"AUR review approval was not confirmed",
			"run pscku aur review and type approve to record an approval",
			map[string]any{"operation": "aur.review", "pkgbase": pkgbase, "commit": commit},
			errs.ExitPolicy,
		))
	}

	parent, err := os.MkdirTemp("", reviewTempParentPattern)
	if err != nil {
		return failWarn(newFailure(
			errs.CodeIOError,
			"failed to create private AUR review workspace directory",
			"check temporary directory availability",
			map[string]any{"operation": "aur.review", "pkgbase": pkgbase, "commit": commit},
			errs.ExitRuntime,
		))
	}
	defer func() { _ = os.RemoveAll(parent) }()
	if err := os.Chmod(parent, 0o700); err != nil {
		return failWarn(newFailure(
			errs.CodeIOError,
			"failed to secure private AUR review workspace directory",
			"check temporary directory permissions",
			map[string]any{"operation": "aur.review", "pkgbase": pkgbase, "commit": commit},
			errs.ExitRuntime,
		))
	}
	workspaceDir := filepath.Join(parent, reviewWorkspaceChildName)
	mat, err := ws.Materialize(ctx, workspaceDir, commit)
	if err != nil {
		return failWarn(mapError(err))
	}
	defer func() {
		if mat != nil {
			_ = mat.Close()
		}
	}()
	if mat == nil {
		return failWarn(invalidAURApprovalFailure(pkgbase, commit, "materialized reviewed files are unavailable"))
	}
	approval, err := aurreview.NewApproval(pkgbase, commit, mat.Files, a.now())
	if err != nil {
		return failWarn(mapError(err))
	}
	stored, saveResult, err := store.SaveWithStatus(ctx, approval)
	if err != nil {
		return failWarn(mapError(err))
	}
	if saveResult.Created && stored != nil {
		inv.logSession().approvalChanged(
			"approve",
			"aur_review",
			aurreview.ApprovalKey(stored.Pkgbase, stored.Commit),
			stored.Pkgbase,
			stored.Commit,
		)
	}
	data := AURReviewData{Approval: stored}
	return outcome{
		data:     data,
		warnings: warnings,
		human: func(w *jsonout.Writer) error {
			return w.WriteData(fmt.Sprintf("Recorded AUR review approval for %s at %s (%s)",
				pkgbase, commit, aurreview.ApprovalKey(pkgbase, commit)))
		},
	}
}

func readAURSRCINFO(ctx context.Context, ws *aurgit.Workspace, pkgbase, commit, operation string) (*aurbuild.SRCINFO, *appFailure) {
	if ctx == nil {
		ctx = context.Background()
	}
	data, err := ws.ReadFile(ctx, commit, ".SRCINFO", maxAURSRCINFOBytes)
	if err != nil {
		if ctx.Err() != nil {
			return nil, mapError(ctx.Err())
		}
		if aurgit.CodeOf(err) == aurgit.CodeCancelled {
			return nil, mapError(err)
		}
		reason := "srcinfo_unreadable"
		if aurgit.CodeOf(err) == aurgit.CodeReviewNotFound {
			reason = "srcinfo_missing"
		}
		return nil, invalidAURMetadataFailure(operation, pkgbase, commit, reason)
	}
	info, err := aurbuild.ParseSRCINFO(bytes.NewReader(data))
	if err != nil {
		return nil, invalidAURMetadataFailure(operation, pkgbase, commit, "srcinfo_parse_failed")
	}
	if info.Pkgbase != pkgbase {
		return nil, invalidAURMetadataFailure(operation, pkgbase, commit, "srcinfo_pkgbase_mismatch")
	}
	return info, nil
}

func readAURFileContents(ctx context.Context, ws *aurgit.Workspace, commit string, tree aurgit.Tree) (map[string][]byte, error) {
	contents := make(map[string][]byte, len(tree.Files))
	for _, f := range tree.Files {
		data, err := ws.ReadFile(ctx, commit, f.Path, maxAURReviewContentBytes)
		if err != nil {
			return nil, err
		}
		contents[f.Path] = data
	}
	return contents, nil
}

func approvalFilesEqual(a, b []aurreview.File) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Path != b[i].Path || a[i].Mode != b[i].Mode || a[i].SHA256 != b[i].SHA256 {
			return false
		}
	}
	return true
}
