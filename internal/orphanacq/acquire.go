package orphanacq

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"pscku/internal/orphan"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
	"pscku/internal/pacparse"
	"pscku/internal/plannerbridge"
)

// Fixed non-configurable acquisition caps.
const (
	MaxQiiStdoutBytes  = pacparse.MaxQiiInputBytes      // 16 MiB
	MaxQiiStderrBytes  = 1 * 1024 * 1024                // 1 MiB
	MaxSyncStdoutBytes = pacparse.MaxNameListInputBytes // 4 MiB
	MaxSyncStderrBytes = 1 * 1024 * 1024                // 1 MiB
)

// Unexported deadline hooks (production fixed values). They are never exported
// and never reachable from CLI, environment, or configuration; package tests
// may shorten them deterministically.
var (
	acquisitionTimeout = 20 * time.Second
	queryTimeout       = 10 * time.Second
)

// LoadConfigFunc is the injected strict orphan pacman configuration loader.
// In production this is the app's LoadOrphanConfig (defaulting to
// pacmanconf.LoadStrict("/etc/pacman.conf")).
type LoadConfigFunc func() (*pacmanconf.Config, error)

// SyncDBObservation records one configured repository's sync DB observation
// in configured repository order for dry-run freshness (outside all digests).
type SyncDBObservation struct {
	Repo      string
	FetchedAt time.Time // UTC sync-DB file mtime
	Valid     bool      // false = mtime unknown/rollback/uncertain
}

// Result is the bounded read-only orphan acquisition result.
type Result struct {
	Config           plannerbridge.ResolvedConfig
	Snapshot         orphan.Snapshot
	Installed        plannerbridge.InstalledState
	SyncObservations []SyncDBObservation // configured repo order; outside digest
}

// ResolveConfig performs strict orphan config resolution/adaptation:
//   - calls load (must be the app injected LoadOrphanConfig or LoadStrict default);
//   - maps pacmanconf.StrictSyntaxError to config.syntax with a bounded
//     no-secret field/reason; other loader errors and nil loader/config map
//     config.unreadable (no synthetic default repos/RootDir/DBPath/HoldPkg);
//   - uses strict orphan validation and plannerbridge adaptation; maps
//     config.syntax/config.unreadable;
//   - validates HoldPkg via orphan.CompileHoldPatterns/caps (config.syntax);
//   - enforces host root identity and absolute clean DBPath
//     (policy.root_override_denied with details {"operation":"remove","reason":"alternate_root_unsupported"}).
func ResolveConfig(load LoadConfigFunc) (plannerbridge.ResolvedConfig, error) {
	if load == nil {
		return plannerbridge.ResolvedConfig{}, configUnreadableError()
	}
	cfg, err := load()
	if err != nil {
		var strictErr *pacmanconf.StrictSyntaxError
		if errors.As(err, &strictErr) && strictErr != nil {
			reason := reasonConfigSyntax
			if token := boundedErrorToken(strictErr.Reason); token != "" {
				reason = token
			}
			field := "config"
			if token := boundedErrorToken(strictErr.Field); token != "" {
				field = token
			}
			return plannerbridge.ResolvedConfig{}, configSyntaxError(reason, field)
		}
		if errors.Is(err, pacmanconf.ErrStrictSyntax) {
			return plannerbridge.ResolvedConfig{}, configSyntaxError(reasonConfigSyntax, "config")
		}
		return plannerbridge.ResolvedConfig{}, configUnreadableError()
	}
	if cfg == nil {
		return plannerbridge.ResolvedConfig{}, configUnreadableError()
	}
	if cfg.Options.DBPath != "" {
		if !filepath.IsAbs(cfg.Options.DBPath) || filepath.Clean(cfg.Options.DBPath) != cfg.Options.DBPath {
			return plannerbridge.ResolvedConfig{}, configSyntaxError(reasonConfigSyntax, "db_path")
		}
	}
	archOK := false
	for _, arch := range cfg.Options.Architecture {
		if strings.TrimSpace(arch) != "" {
			archOK = true
			break
		}
	}
	if !archOK {
		return plannerbridge.ResolvedConfig{}, configSyntaxError(reasonConfigSyntax, "architecture")
	}
	if _, err := orphan.CompileHoldPatterns(sortedHoldPatterns(collectHoldPkg(cfg))); err != nil {
		return plannerbridge.ResolvedConfig{}, errorFromOrphan(err)
	}
	if cfg.Options.RootDir != "" && cfg.Options.RootDir != "/" {
		return plannerbridge.ResolvedConfig{}, rootOverrideError()
	}

	adapted, err := plannerbridge.AdaptPacmanConfig(cfg)
	if err != nil {
		return plannerbridge.ResolvedConfig{}, mapAdaptError(err)
	}
	if adapted.Root.Kind != "HOST" || adapted.Root.RootPath != "/" || !adapted.Root.AllowsHostMutation {
		return plannerbridge.ResolvedConfig{}, rootOverrideError()
	}
	dbPath := adapted.Root.DBPath
	if dbPath == "" || !path.IsAbs(dbPath) || path.Clean(dbPath) != dbPath {
		return plannerbridge.ResolvedConfig{}, configSyntaxError(reasonConfigSyntax, "db_path")
	}
	if strings.TrimSpace(adapted.Architecture) == "" || len(adapted.AllowedArchitectures) == 0 {
		return plannerbridge.ResolvedConfig{}, configSyntaxError(reasonConfigSyntax, "architecture")
	}
	if _, err := orphan.CompileHoldPatterns(sortedHoldPatterns(adapted.HoldPkg)); err != nil {
		return plannerbridge.ResolvedConfig{}, errorFromOrphan(err)
	}
	return adapted, nil
}

func sortedHoldPatterns(patterns []string) []string {
	if len(patterns) == 0 {
		return nil
	}
	ordered := append([]string(nil), patterns...)
	sort.Strings(ordered)
	return ordered
}

func collectHoldPkg(cfg *pacmanconf.Config) []string {
	var keys []string
	for key := range cfg.Options.Extra {
		if strings.EqualFold(key, "HoldPkg") {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var patterns []string
	for _, key := range keys {
		for _, value := range cfg.Options.Extra[key] {
			patterns = append(patterns, strings.Fields(value)...)
		}
	}
	return patterns
}

func mapAdaptError(err error) error {
	var te *plannerbridge.TypedError
	if errors.As(err, &te) {
		field := "config"
		switch te.Code() {
		case "config.syntax":
			field = "repositories"
			if te.Diagnostic.Details != nil {
				if raw, ok := te.Diagnostic.Details["field"].(string); ok {
					if token := closedConfigFieldToken(raw); token != "" {
						field = token
					}
				}
			}
		case "planner.metadata.invalid":
			field = "architecture"
		}
		return configSyntaxError(reasonConfigSyntax, field)
	}
	return configSyntaxError(reasonConfigSyntax, "config")
}

func closedConfigFieldToken(s string) string {
	token := boundedErrorToken(s)
	switch token {
	case "config", "include", "repositories", "db_path", "architecture", "HoldPkg":
		return token
	default:
		return ""
	}
}

// Acquirer performs bounded read-only orphan acquisition through one Runner.
type Acquirer struct {
	Runner pacman.Runner
	Config plannerbridge.ResolvedConfig // already resolved/validated strict host config
	Policy orphan.Policy                // normalized policy bound into SnapshotID/digests
	// Test seams; nil uses os.Lstat/production no-follow open.
	Lstat func(string) (os.FileInfo, error)
	Open  func(string) (*os.File, error)
}

// New creates an Acquirer and fails closed when the runner is nil.
func New(runner pacman.Runner, config plannerbridge.ResolvedConfig, policy orphan.Policy) (*Acquirer, error) {
	if runner == nil {
		return nil, missingToolError(reasonRunnerUnavailable)
	}
	return &Acquirer{Runner: runner, Config: config, Policy: policy}, nil
}

// Acquire runs read-only preflight then the fixed query sequence:
//
//	pacman -Qii --color never
//	pacman -Slq --color never
//
// It enforces the fixed total/per-query deadlines and output caps, never runs
// the second query after a first failure or cancellation, and returns no
// partial result on failure.
func (a *Acquirer) Acquire(ctx context.Context) (*Result, error) {
	if a == nil || a.Runner == nil {
		return nil, missingToolError(reasonRunnerUnavailable)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, cancelledError()
	}

	policy, err := orphan.NormalizePolicy(a.Policy)
	if err != nil {
		return nil, errorFromOrphan(err)
	}

	lstat := a.Lstat
	if lstat == nil {
		lstat = os.Lstat
	}
	open := a.Open
	if open == nil {
		open = productionOpen
	}
	observations, err := preflight(a.Config, lstat, open)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, cancelledError()
	}

	totalCtx, cancelTotal := context.WithTimeout(ctx, acquisitionTimeout)
	defer cancelTotal()

	qiiArgs := []string{"-Qii", "--color", "never"}
	qiiStdout, err := a.runQuery(ctx, totalCtx, qiiArgs, MaxQiiStdoutBytes, MaxQiiStderrBytes, reasonLocalDBUnavailable)
	if err != nil {
		return nil, err
	}
	records, err := pacparse.ParseQii(qiiStdout)
	if err != nil {
		return nil, metadataInvalidError()
	}
	if ctx.Err() != nil {
		return nil, cancelledError()
	}

	slqArgs := []string{"-Slq", "--color", "never"}
	slqStdout, err := a.runQuery(ctx, totalCtx, slqArgs, MaxSyncStdoutBytes, MaxSyncStderrBytes, reasonSyncDBUnavailable)
	if err != nil {
		return nil, err
	}
	syncNames, err := pacparse.ParseNameList(slqStdout)
	if err != nil {
		if errors.Is(err, pacparse.ErrInvalidName) {
			return nil, queryFailureError(reasonSyncDBUnavailable)
		}
		return nil, metadataInvalidError()
	}
	if len(syncNames) == 0 {
		return nil, queryFailureError(reasonSyncDBUnavailable)
	}
	if ctx.Err() != nil {
		return nil, cancelledError()
	}

	repoNames := make([]string, 0, len(a.Config.OfficialRepos))
	for _, repo := range a.Config.OfficialRepos {
		repoNames = append(repoNames, repo.Name)
	}
	rootFingerprint := a.Config.Root.RootFingerprint
	if rootFingerprint == "" {
		rootFingerprint = a.Config.Root.Fingerprint()
	}
	snapshot, err := orphan.SnapshotFromRecords(orphan.SnapshotSource{
		Records:           records,
		SyncNames:         syncNames,
		Repositories:      repoNames,
		HoldPkg:           append([]string(nil), a.Config.HoldPkg...),
		Architecture:      snapshotArchitecture(a.Config),
		DBPath:            a.Config.Root.DBPath,
		ConfigFingerprint: a.Config.ConfigFingerprint,
		RootFingerprint:   rootFingerprint,
	})
	if err != nil {
		return nil, errorFromOrphan(err)
	}
	installed, err := plannerbridge.BuildOrphanInstalledState(snapshot, policy)
	if err != nil {
		return nil, errorFromOrphan(err)
	}
	if ctx.Err() != nil {
		return nil, cancelledError()
	}
	return &Result{
		Config:           a.Config,
		Snapshot:         snapshot,
		Installed:        installed,
		SyncObservations: observations,
	}, nil
}

func snapshotArchitecture(cfg plannerbridge.ResolvedConfig) []string {
	if len(cfg.AllowedArchitectures) > 0 {
		return append([]string(nil), cfg.AllowedArchitectures...)
	}
	if cfg.Architecture != "" {
		return []string{cfg.Architecture}
	}
	return nil
}

func (a *Acquirer) runQuery(parent, total context.Context, args []string, maxStdout, maxStderr int, failureReason string) (string, error) {
	if parent.Err() != nil {
		return "", cancelledError()
	}
	if total.Err() != nil {
		return "", queryFailureError(failureReason)
	}
	queryCtx, cancel := context.WithTimeout(total, queryTimeout)
	defer cancel()
	res, runErr := a.Runner.Run(queryCtx, "pacman", args...)
	if parent.Err() != nil {
		return "", cancelledError()
	}
	if runErr != nil {
		if errors.Is(runErr, context.Canceled) {
			return "", cancelledError()
		}
		if isMissingToolError(runErr) {
			return "", missingToolError(reasonPacmanUnavailable)
		}
		return "", queryFailureError(failureReason)
	}
	if res.ExitCode != 0 {
		return "", queryFailureError(failureReason)
	}
	if len(res.Stdout) > maxStdout || len(res.Stderr) > maxStderr {
		return "", queryFailureError(failureReason)
	}
	if res.Stderr != "" {
		return "", queryFailureError(failureReason)
	}
	return res.Stdout, nil
}

func isMissingToolError(err error) bool {
	return errors.Is(err, exec.ErrNotFound) ||
		errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ENOENT)
}

func errorFromOrphan(err error) *Error {
	var oe *orphan.Error
	if errors.As(err, &oe) {
		details := map[string]any{"operation": "remove"}
		if oe.Reason != "" {
			details["reason"] = oe.Reason
		}
		if oe.Details != nil {
			if option, ok := oe.Details["option"].(string); ok && boundedErrorToken(option) != "" {
				details["option"] = option
			}
			if valueIndex, ok := oe.Details["value_index"].(int); ok && valueIndex > 0 {
				details["value_index"] = valueIndex
			}
		}
		return &Error{
			Code:    oe.Code,
			Reason:  oe.Reason,
			Subject: oe.Subject,
			Field:   oe.Field,
			Details: details,
		}
	}
	return metadataInvalidError()
}
