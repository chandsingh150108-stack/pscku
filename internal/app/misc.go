package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"pscku/internal/doctor"
	"pscku/internal/errs"
	"pscku/internal/jsonout"
	"pscku/internal/paths"
	"pscku/internal/plannerbridge"
	"pscku/internal/repair"
	"pscku/internal/sourceregistry"
	"pscku/internal/tty"
)

type ttyConfirmer struct {
	env *tty.Environment
}

func (c ttyConfirmer) Confirm(ctx context.Context, prompt string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if c.env == nil {
		return false, repair.ErrNonInteractive
	}
	ok, err := c.env.Confirm(prompt)
	if err != nil {
		if errors.Is(err, tty.ErrConsentRequired) {
			return false, repair.ErrNonInteractive
		}
		if errors.Is(err, tty.ErrCancelled) {
			return false, repair.ErrCancelled
		}
		return false, err
	}
	if !ok {
		return false, repair.ErrCancelled
	}
	return true, nil
}

type unresolvedInfo struct {
	ID             string
	Classification string
}

func validOperationDirName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i > 0 && (c == '.' || c == '_' || c == '-') {
			ok = true
		}
		if !ok {
			return false
		}
	}
	return true
}

// scanUnresolvedState performs a read-only scan of pscku operation checkpoint
// records and returns operations still in unresolved states. It never creates
// directories or locks and rejects symlinked or corrupt entries.
func scanUnresolvedState(p paths.Paths) ([]unresolvedInfo, error) {
	if !p.StateAvailable || p.StateV1Dir == "" {
		return nil, nil
	}
	opsDir := filepath.Join(p.StateV1Dir, "ops")
	info, err := os.Lstat(opsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("ops state directory is unsafe")
	}
	if err := checkStateDirInfo(opsDir, info); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(opsDir)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var out []unresolvedInfo
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if !validOperationDirName(name) {
			return nil, fmt.Errorf("invalid operation directory entry")
		}
		opDir := filepath.Join(opsDir, name)
		dInfo, lerr := os.Lstat(opDir)
		if lerr != nil {
			return nil, lerr
		}
		if dInfo.Mode()&os.ModeSymlink != 0 || !dInfo.IsDir() {
			return nil, fmt.Errorf("operation entry is not a private directory")
		}
		if err := checkStateDirInfo(opDir, dInfo); err != nil {
			return nil, err
		}
		cpPath := filepath.Join(opDir, "checkpoint.json")
		cpInfo, lerr := os.Lstat(cpPath)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				return nil, fmt.Errorf("operation or repair state is missing checkpoint.json")
			}
			return nil, lerr
		}
		if cpInfo.Mode()&os.ModeSymlink != 0 || !cpInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("operation checkpoint is unsafe")
		}
		if err := checkStateFileInfo(cpPath, cpInfo); err != nil {
			return nil, err
		}
		if cpInfo.Size() > 1<<20 {
			return nil, fmt.Errorf("operation checkpoint exceeds size limit")
		}
		data, rerr := os.ReadFile(cpPath)
		if rerr != nil {
			return nil, rerr
		}
		var cp struct {
			Schema         string `json:"schema"`
			SchemaVersion  int    `json:"schema_version"`
			State          string `json:"state"`
			Classification string `json:"classification"`
			Unresolved     *bool  `json:"unresolved"`
		}
		if uerr := json.Unmarshal(data, &cp); uerr != nil {
			return nil, uerr
		}
		if cp.Schema != "pscku.operation.checkpoint.v1" {
			return nil, fmt.Errorf("operation checkpoint has unexpected schema %q", cp.Schema)
		}
		if cp.Unresolved != nil && cp.State != "" {
			return nil, fmt.Errorf("operation checkpoint mixes state and unresolved fields")
		}
		if cp.Unresolved != nil {
			// Repair checkpoint format: authoritative unresolved flag.
			if *cp.Unresolved {
				cls := cp.Classification
				if cls == "" {
					cls = "UNKNOWN_NEEDS_REVIEW"
				}
				out = append(out, unresolvedInfo{ID: name, Classification: cls})
			}
			continue
		}
		switch cp.State {
		case "partial", "unknown_needs_review", "intent", "submitting":
			cls := cp.Classification
			if cls == "" {
				cls = cp.State
			}
			out = append(out, unresolvedInfo{ID: name, Classification: cls})
		case "succeeded_verified", "no_change_verified", "acknowledged", "resolved":
		default:
			return nil, fmt.Errorf("operation checkpoint has missing or invalid state %q", cp.State)
		}
	}
	return out, nil
}

func checkStateDirInfo(path string, info os.FileInfo) error {
	if info.Mode().Perm() != 0o700 {
		return fmt.Errorf("state directory %q has unsafe mode %04o", path, info.Mode().Perm())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("state directory %q has unexpected owner", path)
	}
	return nil
}

func checkStateFileInfo(path string, info os.FileInfo) error {
	if info.Mode().Perm() != 0o600 {
		return fmt.Errorf("state file %q has unsafe mode %04o", path, info.Mode().Perm())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || st.Nlink != 1 {
		return fmt.Errorf("state file %q has unexpected owner or link count", path)
	}
	return nil
}

func (a *App) readUnresolvedOperations(inv *invocation) ([]plannerbridge.UnresolvedOperation, *appFailure) {
	items, err := scanUnresolvedState(inv.p)
	if err != nil {
		return nil, newFailure(errs.CodeStateCorrupt, "pscku operation state could not be read safely", "run 'pscku doctor' and inspect pscku-owned state", nil, errs.ExitRuntime)
	}
	out := make([]plannerbridge.UnresolvedOperation, 0, len(items))
	for _, it := range items {
		out = append(out, plannerbridge.UnresolvedOperation{
			OperationID:    it.ID,
			Classification: strings.ToUpper(it.Classification),
		})
	}
	return out, nil
}

func (a *App) doctorConfigSummary(inv *invocation) doctor.ConfigSummary {
	p := inv.p
	pathsSummary := doctor.Paths{
		StateRoot:    p.StateV1Dir,
		CacheRoot:    p.CacheDir,
		ConfigRoot:   p.ConfigDir,
		RegistryFile: p.SourcesRegistry,
	}
	if cfg, err := a.loadPacmanConfig(); err == nil && cfg != nil {
		rootDir := cfg.Options.RootDir
		if rootDir == "" {
			rootDir = "/"
		}
		dbPath := cfg.Options.DBPath
		if dbPath == "" {
			dbPath = "/var/lib/pacman"
		}
		cacheDir := cfg.Options.CacheDir
		if cacheDir == "" {
			cacheDir = "/var/cache/pacman/pkg"
		}
		gpgDir := cfg.Options.GPGDir
		if gpgDir == "" {
			gpgDir = "/etc/pacman.d/gnupg"
		}
		logFile := cfg.Options.LogFile
		if logFile == "" {
			logFile = "/var/log/pacman.log"
		}
		hookDir := cfg.Options.HookDir
		if hookDir == "" {
			hookDir = "/etc/pacman.d/hooks"
		}
		pathsSummary.RootDir = rootDir
		pathsSummary.DBPath = dbPath
		pathsSummary.CacheDir = cacheDir
		pathsSummary.GPGDir = gpgDir
		pathsSummary.LogFile = logFile
		pathsSummary.HookDir = hookDir
		pathsSummary.LockFile = filepath.Join(dbPath, "db.lck")
	}
	source := "default"
	offline := false
	if inv.eff != nil {
		if inv.eff.ConfigPath != "" {
			source = inv.eff.ConfigPath
		} else if inv.eff.Selection != "" {
			source = inv.eff.Selection
		}
		offline = inv.eff.Network.Offline
	}
	return doctor.ConfigSummary{Source: source, Offline: offline, Paths: pathsSummary}
}

func (a *App) doctorRegistrySummary(inv *invocation) (doctor.RegistrySummary, error) {
	if !inv.p.ConfigAvailable || inv.p.SourcesRegistry == "" {
		return doctor.RegistrySummary{}, fmt.Errorf("registry directory unavailable")
	}
	store, err := sourceregistry.Open(inv.p.SourcesRegistry)
	if err != nil {
		return doctor.RegistrySummary{}, err
	}
	sources, err := store.List()
	if err != nil {
		return doctor.RegistrySummary{}, err
	}
	enabled := 0
	for _, src := range sources {
		if src.Enabled {
			enabled++
		}
	}
	return doctor.RegistrySummary{Sources: len(sources), Enabled: enabled}, nil
}

func (a *App) doctorStateSummary(inv *invocation) (doctor.StateSummary, error) {
	sum := doctor.StateSummary{Exists: false}
	stateRoot := inv.p.StateV1Dir
	if !inv.p.StateAvailable || stateRoot == "" {
		return sum, nil
	}
	info, err := os.Lstat(stateRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return sum, nil
		}
		return doctor.StateSummary{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return doctor.StateSummary{}, fmt.Errorf("state root is unsafe")
	}
	sum.Exists = true
	unresolved, err := scanUnresolvedState(inv.p)
	if err != nil {
		return doctor.StateSummary{}, err
	}
	sum.UnresolvedOperations = len(unresolved)
	for _, item := range unresolved {
		sum.UnresolvedIDs = append(sum.UnresolvedIDs, item.ID)
	}
	return sum, nil
}

func (a *App) cmdDoctor(ctx context.Context, inv *invocation, operands []string) outcome {
	if fail := requireNoOperands("doctor", operands); fail != nil {
		return outcome{fail: fail}
	}
	d := doctor.New()
	if a.deps.Doctor != nil {
		cp := *a.deps.Doctor
		d = &cp
	}
	if d.ConfigLoader == nil {
		d.ConfigLoader = func(ctx context.Context) (doctor.ConfigSummary, error) {
			return a.doctorConfigSummary(inv), nil
		}
	}
	if d.RegistryLoader == nil {
		d.RegistryLoader = func(ctx context.Context) (doctor.RegistrySummary, error) {
			return a.doctorRegistrySummary(inv)
		}
	}
	if d.StateLoader == nil {
		d.StateLoader = func(ctx context.Context) (doctor.StateSummary, error) {
			return a.doctorStateSummary(inv)
		}
	}
	report := d.Run(ctx)
	if report.HasErrors() {
		details := map[string]any{"checks": report.Checks}
		return outcome{fail: newFailure(errs.CodeDoctorFindings, "doctor found one or more error findings", "inspect the failing checks and repair only pscku-owned state", details, errs.ExitRuntime)}
	}
	return outcome{
		data: report,
		human: func(w *jsonout.Writer) error {
			rows := make([][]string, 0, len(report.Checks))
			for _, c := range report.Checks {
				rows = append(rows, []string{c.ID, string(c.Status), c.Message})
			}
			return w.Table([]string{"CHECK", "STATUS", "MESSAGE"}, rows)
		},
	}
}

// repairRequestedCategoryCount returns how many repair action categories were
// explicitly requested (1..5). It counts flags only and never reads target or
// operation identifiers.
func repairRequestedCategoryCount(inv *invocation) int {
	if inv == nil {
		return 0
	}
	count := 0
	if inv.opts.Checkpoint {
		count++
	}
	if inv.opts.Quarantine {
		count++
	}
	if inv.opts.ReleasePins {
		count++
	}
	if inv.opts.CacheMaintenance {
		count++
	}
	if inv.opts.AcknowledgeOperation != "" {
		count++
	}
	return count
}

// repairLogHooks builds the nil-safe repair execution hooks. The start hook
// emits command.start and only then captures the execution start time so
// start-record writing is excluded from duration. The finish hook captures the
// end time before emitting command.finish and maps the final repair error
// through the canonical error mapping. Logging failures are swallowed by the
// session wrapper. No operation IDs, targets, paths, or raw errors are logged.
func (a *App) repairLogHooks(inv *invocation, targetCount int) (func(), func(error)) {
	if targetCount < 1 || targetCount > 5 {
		return func() {}, func(error) {}
	}
	var started time.Time
	var startedSet bool
	onStart := func() {
		if a == nil || inv == nil {
			return
		}
		inv.logSession().commandStart("repair", targetCount)
		started = a.now()
		startedSet = true
	}
	onFinish := func(finalErr error) {
		if a == nil || inv == nil {
			return
		}
		result, errorCode := classifyFinishResult(finalErr)
		var durationMS *int64
		if startedSet {
			durationMS = elapsedMS(started, a.now())
		}
		inv.logSession().commandFinish("repair", targetCount, result, errorCode, durationMS)
	}
	return onStart, onFinish
}

func (a *App) cmdRepair(ctx context.Context, inv *invocation, operands []string) outcome {
	if fail := requireNoOperands("repair", operands); fail != nil {
		return outcome{fail: fail}
	}
	if err := inv.p.RequireState(); err != nil {
		return outcome{fail: mapError(err)}
	}
	if inv.p.StateV1Dir == "" {
		return outcome{fail: newFailure(errs.CodeEnvironmentStateUnavailable, "pscku durable state directory is unavailable", "ensure XDG_STATE_HOME or HOME is set", nil, errs.ExitConfig)}
	}
	if inv.opts.CacheMaintenance {
		if err := inv.p.RequireCache(); err != nil || inv.p.CacheDir == "" {
			return outcome{fail: newFailure(errs.CodeEnvironmentStateUnavailable, "pscku cache directory is unavailable", "ensure XDG_CACHE_HOME or HOME is set", nil, errs.ExitConfig)}
		}
	}
	targetCount := repairRequestedCategoryCount(inv)
	onExecutionStart, onExecutionFinish := a.repairLogHooks(inv, targetCount)
	ropts := repair.Options{
		StateRoot:            inv.p.StateV1Dir,
		CacheRoot:            inv.p.CacheDir,
		Checkpoint:           inv.opts.Checkpoint,
		Quarantine:           inv.opts.Quarantine,
		ReleasePins:          inv.opts.ReleasePins,
		CacheMaintenance:     inv.opts.CacheMaintenance,
		AcknowledgeOperation: inv.opts.AcknowledgeOperation,
		Resolution:           inv.opts.Resolution,
		Confirm:              ttyConfirmer{env: a.ttyEnv(inv.opts)},
		Now:                  a.now,
		OnExecutionStart:     onExecutionStart,
		OnExecutionFinish:    onExecutionFinish,
	}
	result, err := repair.Run(ctx, ropts)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	return outcome{
		data: result,
		human: func(w *jsonout.Writer) error {
			if len(result.Repaired) == 0 {
				return w.WriteData("No pscku-owned changes were needed.")
			}
			rows := make([][]string, 0, len(result.Repaired))
			for _, r := range result.Repaired {
				rows = append(rows, []string{r.Action, r.Target, r.Result})
			}
			return w.Table([]string{"ACTION", "TARGET", "RESULT"}, rows)
		},
	}
}
