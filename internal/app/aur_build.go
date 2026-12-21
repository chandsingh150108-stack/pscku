package app

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"pscku/internal/aurbuild"
	"pscku/internal/aurgit"
	"pscku/internal/aurmeta"
	"pscku/internal/aurreview"
	"pscku/internal/buildsandbox"
	"pscku/internal/errs"
	"pscku/internal/jsonout"
	"pscku/internal/opsjournal"
	"pscku/internal/tty"
)

const (
	aurBuildTempParentPattern = "pscku-aur-build-"
	aurBuildWorkspaceChild    = "work"
	aurBuildOutputChild       = "out"
)

// AURBuildData is the success payload for aur build.
type AURBuildData struct {
	Pkgbase   string                  `json:"pkgbase"`
	Commit    string                  `json:"commit"`
	Approval  string                  `json:"approval"`
	Artifacts []buildsandbox.Artifact `json:"artifacts"`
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

	eff := inv.eff
	if err := eff.ValidateAURBuild(); err != nil {
		return outcome{fail: mapError(err)}
	}
	if inv.effectiveOffline() {
		return outcome{fail: newFailure(
			errs.CodeSourceUnavailable,
			"AUR build is unavailable in offline mode",
			"run without --offline; AUR commits are fetched into fresh workspaces without a persistent cache",
			map[string]any{
				"operation": "aur.build",
				"pkgbase":   pkgbase,
				"offline":   true,
			},
			errs.ExitConfig,
		)}
	}

	if a.deps.GitRunner == nil {
		return outcome{fail: aurMissingToolFailure("aur.build", "git runner")}
	}
	if a.deps.BuildHost.LookPath == nil || a.deps.BuildHost.Lstat == nil ||
		a.deps.BuildHost.ReadFile == nil || a.deps.BuildHost.ReadDir == nil {
		return outcome{fail: aurSandboxUnavailableFailure(pkgbase, inv.opts.Commit, "build_host_unavailable")}
	}
	if a.deps.BuildRunner == nil {
		return outcome{fail: aurSandboxUnavailableFailure(pkgbase, inv.opts.Commit, "build_runner_unavailable")}
	}

	svc := &aurmeta.Service{Client: a.deps.AURClient, Now: a.now}
	resolved, err := svc.ResolvePkgbase(ctx, pkgbase)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	pkgbase = resolved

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

	// Approval gate: no build workspace, rootfs preflight, prompt, consent,
	// or runner invocation may occur until the exact commit and current tree
	// are authorized by a valid approval record.
	store := aurreview.NewStore(inv.p.StateApprovalsDir, a.now)
	approval, found, err := store.Load(ctx, pkgbase, commit)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	if !found {
		return outcome{fail: mapError(aurreview.RequireApproval(pkgbase, commit, tree.ApprovalFiles(), nil, false))}
	}
	if verr := aurreview.ValidateApproval(approval); verr != nil {
		return outcome{fail: mapError(aurreview.RequireApproval(pkgbase, commit, tree.ApprovalFiles(), approval, false))}
	}
	if rerr := aurreview.RequireApproval(pkgbase, commit, tree.ApprovalFiles(), approval, false); rerr != nil {
		return outcome{fail: mapError(rerr)}
	}

	srcinfo, fail := readAURSRCINFO(ctx, ws, pkgbase, commit, "aur.build")
	if fail != nil {
		return outcome{fail: fail}
	}
	arch, aerr := hostArchName()
	if aerr != nil {
		return outcome{fail: aurSandboxUnavailableFailure(pkgbase, commit, "unsupported_architecture")}
	}
	deps, derr := aurbuild.ExtractBuildDependencies(srcinfo, arch)
	if derr != nil {
		return outcome{fail: invalidAURMetadataFailure("aur.build", pkgbase, commit, "srcinfo_dependency_invalid")}
	}
	reqs := make([]buildsandbox.Requirement, 0, len(deps))
	for _, dep := range deps {
		var kind string
		switch dep.Kind {
		case aurbuild.DependencyBuild:
			kind = buildsandbox.DependencyKindBuild
		case aurbuild.DependencyCheck:
			kind = buildsandbox.DependencyKindCheck
		default:
			return outcome{fail: invalidAURMetadataFailure("aur.build", pkgbase, commit, "srcinfo_dependency_kind_invalid")}
		}
		reqs = append(reqs, buildsandbox.Requirement{
			Name:             dep.Name,
			Constraint:       dep.Constraint,
			Kind:             kind,
			DeclaringPackage: dep.DeclaringPackage,
		})
	}
	packageNames := srcinfo.PackageNames()
	if len(packageNames) == 0 {
		packageNames = []string{pkgbase}
	}

	parent, err := os.MkdirTemp("", aurBuildTempParentPattern)
	if err != nil {
		return outcome{fail: newFailure(
			errs.CodeIOError,
			"failed to create private AUR build workspace directory",
			"check temporary directory availability",
			map[string]any{"operation": "aur.build", "pkgbase": pkgbase, "commit": commit},
			errs.ExitRuntime,
		)}
	}
	defer func() { _ = os.RemoveAll(parent) }()
	if err := os.Chmod(parent, 0o700); err != nil {
		return outcome{fail: newFailure(
			errs.CodeIOError,
			"failed to secure private AUR build workspace directory",
			"check temporary directory permissions",
			map[string]any{"operation": "aur.build", "pkgbase": pkgbase, "commit": commit},
			errs.ExitRuntime,
		)}
	}
	workspaceDir := filepath.Join(parent, aurBuildWorkspaceChild)
	outputDir := filepath.Join(parent, aurBuildOutputChild)
	if err := os.Mkdir(outputDir, 0o700); err != nil {
		return outcome{fail: newFailure(
			errs.CodeIOError,
			"failed to create private AUR build output directory",
			"check temporary directory permissions",
			map[string]any{"operation": "aur.build", "pkgbase": pkgbase, "commit": commit},
			errs.ExitRuntime,
		)}
	}
	mat, err := ws.Materialize(ctx, workspaceDir, commit)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	defer func() {
		if mat != nil {
			_ = mat.Close()
		}
	}()
	if mat == nil {
		return outcome{fail: invalidAURApprovalFailure(pkgbase, commit, "materialized reviewed files are unavailable")}
	}
	cmp, cerr := aurreview.CompareApproval(approval, mat.Files)
	if cerr != nil {
		return outcome{fail: invalidAURApprovalFailure(pkgbase, commit, cerr.Error())}
	}
	if cmp.Invalidated() {
		return outcome{fail: invalidAURApprovalFailure(pkgbase, commit, "materialized reviewed files do not match the approval record")}
	}

	req := buildsandbox.Request{
		Config: buildsandbox.Config{
			Backend:           buildsandbox.Backend(eff.AUR.Build.Backend),
			Network:           eff.AUR.Build.Network,
			InstallAfterBuild: eff.AUR.Build.InstallAfterBuild,
		},
		WorkspaceDir: workspaceDir,
		OutputDir:    outputDir,
		Requirements: reqs,
		Pkgbase:      pkgbase,
		Commit:       commit,
	}
	preflight, err := buildsandbox.Preflight(a.deps.BuildHost, req)
	if err != nil {
		return outcome{fail: mapError(err)}
	}

	networkApproved := false
	if inv.opts.AllowNetwork {
		env := a.ttyEnv(inv.opts)
		if !env.CanPrompt() || !a.deps.TTY.Stderr {
			return outcome{fail: aurBuildConsentFailure(pkgbase, commit)}
		}
		prompt := fmt.Sprintf("Allow network access for sandboxed AUR build of %s at %s (default No)", pkgbase, commit)
		ok, perr := env.Confirm(prompt)
		if perr != nil {
			switch {
			case errors.Is(perr, tty.ErrConsentRequired):
				return outcome{fail: aurBuildConsentFailure(pkgbase, commit)}
			case errors.Is(perr, tty.ErrCancelled):
				return outcome{fail: aurBuildCancelledFailure(pkgbase, commit, "network build confirmation was cancelled")}
			default:
				return outcome{fail: mapError(perr)}
			}
		}
		if !ok {
			return outcome{fail: aurBuildCancelledFailure(pkgbase, commit, "network build confirmation was cancelled")}
		}
		if err := a.recordAURBuildNetworkConsent(inv, pkgbase, commit, approval); err != nil {
			return outcome{fail: aurBuildConsentPersistFailure(pkgbase, commit)}
		}
		networkApproved = true
	}

	invoc, err := buildsandbox.PrepareInvocation(preflight, req, networkApproved)
	if err != nil {
		return outcome{fail: mapError(err)}
	}

	// Structured build events begin only after every gate above has passed,
	// immediately before the sandbox invocation. The finish event is emitted
	// exactly once by the deferred finalizer on every outcome.
	sess := inv.logSession()
	sess.buildStart(pkgbase, commit)
	started := a.now()

	var (
		buildRes   buildsandbox.BuildResult
		artifacts  []buildsandbox.Artifact
		runErr     error
		collectErr error
		ended      time.Time
		hasEnded   bool
	)
	defer func() {
		end := ended
		if !hasEnded {
			end = a.now()
		}
		finalErr := runErr
		if finalErr == nil {
			finalErr = collectErr
		}
		result, errorCode := classifyFinishResult(finalErr)
		var artifactCount *int
		if finalErr == nil {
			n := len(artifacts)
			artifactCount = &n
		}
		sess.buildFinish(
			pkgbase,
			commit,
			result,
			errorCode,
			elapsedMS(started, end),
			includeExitCode(buildRes.ExitCode, runErr),
			artifactCount,
		)
	}()

	buildRes, runErr = a.deps.BuildRunner.RunInvocation(ctx, invoc)
	if runErr != nil {
		ended = a.now()
		hasEnded = true
		return outcome{fail: mapError(runErr)}
	}
	artifacts, collectErr = buildsandbox.CollectArtifacts(outputDir, buildsandbox.DefaultArtifactPolicy(packageNames))
	ended = a.now()
	hasEnded = true
	if collectErr != nil {
		return outcome{fail: mapError(collectErr)}
	}
	approvalKey := aurreview.ApprovalKey(pkgbase, commit)
	data := AURBuildData{
		Pkgbase:   pkgbase,
		Commit:    commit,
		Approval:  approvalKey,
		Artifacts: artifacts,
	}
	return outcome{
		data: data,
		human: func(w *jsonout.Writer) error {
			var b strings.Builder
			fmt.Fprintf(&b, "Built %s at %s\n", pkgbase, commit)
			fmt.Fprintf(&b, "Approval: %s\n", approvalKey)
			for _, artifact := range artifacts {
				fmt.Fprintf(&b, "Artifact: %s (%d bytes, sha256 %s)\n",
					artifact.Filename, artifact.Size, artifact.SHA256)
			}
			return w.WriteData(b.String())
		},
	}
}

func (a *App) recordAURBuildNetworkConsent(inv *invocation, pkgbase, commit string, approval *aurreview.Approval) error {
	if inv == nil || inv.p.StateRoot == "" {
		return errors.New("durable state root is unavailable")
	}
	journal, err := opsjournal.Open(opsjournal.Options{Root: inv.p.StateRoot, Now: a.now})
	if err != nil {
		return err
	}
	var buf [8]byte
	if _, err := crand.Read(buf[:]); err != nil {
		return err
	}
	digest, err := aurreview.DigestFiles(approval.Files)
	if err != nil {
		return err
	}
	consent := opsjournal.Consent{
		Schema:      opsjournal.ConsentSchema,
		ConsentRef:  "aur-build-network-" + hex.EncodeToString(buf[:]),
		CreatedAt:   a.now().UTC(),
		Actor:       fmt.Sprintf("uid:%d", a.deps.Euid()),
		ConsentKind: opsjournal.ConsentAURBuildNetwork,
		Subject: map[string]any{
			"pkgbase":      pkgbase,
			"commit":       commit,
			"operation":    "aur.build",
			"approval_key": aurreview.ApprovalKey(pkgbase, commit),
			"files_digest": digest,
		},
		TTYAttested: true,
	}
	_, err = journal.SaveConsent(consent)
	return err
}

func hostArchName() (string, error) {
	return hostArchNameFor(runtime.GOARCH)
}

func hostArchNameFor(goarch string) (string, error) {
	switch goarch {
	case "amd64":
		return "x86_64", nil
	case "arm64":
		return "aarch64", nil
	default:
		return "", fmt.Errorf("unsupported host architecture %q", goarch)
	}
}
