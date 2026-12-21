package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"pscku/internal/errs"
	"pscku/internal/externalsource"
	"pscku/internal/jsonout"
	"pscku/internal/keyring"
	"pscku/internal/opsjournal"
	"pscku/internal/paths"
	"pscku/internal/sourceregistry"
)

type sourceData struct {
	Source sourceregistry.Source `json:"source"`
}

type sourceListData struct {
	Sources []sourceregistry.Source `json:"sources"`
}

type sourceRemovedData struct {
	Removed struct {
		ID string `json:"id"`
	} `json:"removed"`
}

func (a *App) sourceStore(inv *invocation) (*sourceregistry.Store, *appFailure) {
	if !inv.p.ConfigAvailable || inv.p.SourcesRegistry == "" {
		return nil, newFailure(errs.CodeConfigUnreadable, "pscku user configuration directory is unavailable", "ensure HOME or XDG_CONFIG_HOME is set to a private absolute path", nil, errs.ExitConfig)
	}
	store, err := sourceregistry.Open(inv.p.SourcesRegistry)
	if err != nil {
		return nil, mapError(err)
	}
	return store, nil
}

func (a *App) ensureSourceTrust(ctx context.Context, inv *invocation, id string, fingerprints []string) error {
	if err := inv.p.RequireState(); err != nil {
		return err
	}
	if a.deps.KeyringRunner == nil {
		return &keyring.Error{Kind: keyring.ErrNoRunner, Op: "verify keyring", SourceID: id}
	}
	mgr := keyring.New(inv.p.StateRoot, a.deps.KeyringRunner)
	if len(inv.opts.KeyFiles) > 0 {
		_, err := mgr.Import(ctx, id, inv.opts.KeyFiles, fingerprints)
		return err
	}
	_, err := mgr.Verify(ctx, id, fingerprints)
	return err
}

// sourceLifecycleLock is the subset of externalsource.SourceLock used by
// source mutations. Tests inject release failures through
// acquireSourceLifecycleLock; production always uses AcquireSourceLock.
type sourceLifecycleLock interface {
	Release() error
}

// acquireSourceLifecycleLock is a test seam for deterministic release-error
// coverage. Production behavior is the real per-source lifecycle lock.
var acquireSourceLifecycleLock = func(ctx context.Context, locksDir, sourceID string, wait time.Duration) (sourceLifecycleLock, error) {
	return externalsource.AcquireSourceLock(ctx, locksDir, sourceID, wait)
}

// sourceFinishOutcome maps a final source-mutation failure to the closed
// command.finish result/error_code projection without exposing error text.
func sourceFinishOutcome(fail *appFailure) (string, string) {
	if fail == nil {
		return "success", ""
	}
	code := fail.err.Code
	if !validLogErrorCode(code) {
		code = errs.CodeRuntimeError
	}
	if code == errs.CodeCancelled {
		return "cancelled", code
	}
	return "failure", code
}

func (a *App) cmdSourceAdd(ctx context.Context, inv *invocation, operands []string) outcome {
	if len(operands) < 2 {
		return outcome{fail: newFailure(errs.CodeUsageMissingArgument, "source add requires <id> and <location>", "run 'pscku source add <id> <https-location|dir> --fingerprint <hex>'", map[string]any{"command": "source.add"}, errs.ExitUsage)}
	}
	if len(operands) > 2 {
		return outcome{fail: newFailure(errs.CodeUsageInvalidArgument, "source add accepts exactly two operands", "supply <id> and <location> only", map[string]any{"command": "source.add"}, errs.ExitUsage)}
	}
	if kind := inv.opts.EffectiveKind(); kind != sourceregistry.KindManifest {
		return outcome{fail: newFailure(errs.CodePolicySourceUnsupported, "unsupported source kind", "use --kind manifest with signed manifest sources", map[string]any{"kind": kind}, errs.ExitPolicy)}
	}
	id, location := operands[0], operands[1]
	src, err := sourceregistry.NewSource(id, location, inv.opts.Fingerprints, inv.opts.AllowedOrigins)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	store, storeFail := a.sourceStore(inv)
	if storeFail != nil {
		return outcome{fail: storeFail}
	}
	sourceExists := func() *appFailure {
		return newFailure(errs.CodeSourceExists, fmt.Sprintf("source %q already exists", id), "choose a different source id or remove the existing entry first", map[string]any{"id": id}, errs.ExitPolicy)
	}
	sources, err := store.List()
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	for _, existing := range sources {
		if existing.ID == id {
			return outcome{fail: sourceExists()}
		}
	}
	if err := inv.p.RequireState(); err != nil {
		return outcome{fail: mapError(err)}
	}
	keyDir, kdErr := inv.p.SourceKeyringDir(id)
	if kdErr != nil {
		return outcome{fail: mapError(kdErr)}
	}

	lock, lockErr := acquireSourceLifecycleLock(ctx, inv.p.StateLocksDir, id, 2*time.Second)
	if lockErr != nil {
		return outcome{fail: mapError(lockErr)}
	}

	var started bool
	var startedAt time.Time
	var added sourceregistry.Source
	fail := func() (fail *appFailure) {
		// Lock release is the final step of the inner closure so the outer
		// command.finish record observes the finalized outcome (including a
		// release error) only after the lock is no longer held.
		defer func() {
			if relErr := lock.Release(); relErr != nil && fail == nil {
				fail = mapError(relErr)
			}
		}()

		// Re-read the registry and keyring existence under the per-source
		// lifecycle lock so concurrent adds serialize and never clean up another
		// invocation's managed keyring.
		sources, err := store.List()
		if err != nil {
			return mapError(err)
		}
		for _, existing := range sources {
			if existing.ID == id {
				return sourceExists()
			}
		}
		_, keyStatErr := os.Lstat(keyDir)
		keyDirExisted := keyStatErr == nil || !os.IsNotExist(keyStatErr)
		cleanupCreatedKeyring := func() {
			if !keyDirExisted {
				_ = removeOwnedPath(keyDir)
			}
		}

		if err := a.ensureSourceTrust(ctx, inv, id, src.Fingerprints); err != nil {
			cleanupCreatedKeyring()
			return mapError(err)
		}

		// Start boundary: trust/import and all pre-checks have succeeded and
		// the per-source lock is held immediately before store.Add.
		sess := inv.logSession()
		sess.commandStart("source.add", 1)
		started = true
		startedAt = a.now()

		res, err := store.Add(src)
		if err != nil {
			cleanupCreatedKeyring()
			return mapError(err)
		}
		added = res
		return nil
	}()
	if started {
		end := a.now()
		result, errorCode := sourceFinishOutcome(fail)
		inv.logSession().commandFinish("source.add", 1, result, errorCode, elapsedMS(startedAt, end))
	}
	if fail != nil {
		return outcome{fail: fail}
	}
	data := sourceData{Source: added}
	return outcome{
		data: data,
		human: func(w *jsonout.Writer) error {
			return w.WriteData(fmt.Sprintf("Added source %s (%s) at %s", added.ID, added.Kind, added.Location))
		},
	}
}

func (a *App) cmdSourceList(ctx context.Context, inv *invocation, operands []string) outcome {
	if fail := requireNoOperands("source list", operands); fail != nil {
		return outcome{fail: fail}
	}
	store, storeFail := a.sourceStore(inv)
	if storeFail != nil {
		return outcome{fail: storeFail}
	}
	sources, err := store.List()
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	if sources == nil {
		sources = []sourceregistry.Source{}
	}
	data := sourceListData{Sources: sources}
	return outcome{
		data: data,
		human: func(w *jsonout.Writer) error {
			if len(sources) == 0 {
				return w.WriteData("No external sources configured.")
			}
			rows := make([][]string, 0, len(sources))
			for _, src := range sources {
				enabled := "false"
				if src.Enabled {
					enabled = "true"
				}
				rows = append(rows, []string{src.ID, src.Kind, src.Location, enabled, strings.Join(src.Fingerprints, ",")})
			}
			return w.Table([]string{"ID", "KIND", "LOCATION", "ENABLED", "FINGERPRINTS"}, rows)
		},
	}
}

func (a *App) cmdSourceEnableDisable(ctx context.Context, inv *invocation, operands []string, enable bool) outcome {
	name := "source disable"
	if enable {
		name = "source enable"
	}
	if len(operands) == 0 {
		return outcome{fail: newFailure(errs.CodeUsageMissingArgument, name+" requires a source id", "run 'pscku source list' to see configured source ids", map[string]any{"command": name}, errs.ExitUsage)}
	}
	if len(operands) > 1 {
		return outcome{fail: newFailure(errs.CodeUsageInvalidArgument, name+" accepts exactly one source id", "supply a single source id", map[string]any{"command": name}, errs.ExitUsage)}
	}
	id := operands[0]
	if !paths.ValidSourceID(id) {
		return outcome{fail: newFailure(errs.CodeUsageInvalidArgument, "invalid source id", "source ids match ^[a-z0-9][a-z0-9_-]{0,31}$ and are not reserved names", map[string]any{"field": "id"}, errs.ExitUsage)}
	}
	store, storeFail := a.sourceStore(inv)
	if storeFail != nil {
		return outcome{fail: storeFail}
	}
	var lock sourceLifecycleLock
	if inv.p.StateAvailable && inv.p.StateLocksDir != "" {
		acquired, lockErr := acquireSourceLifecycleLock(ctx, inv.p.StateLocksDir, id, 2*time.Second)
		if lockErr != nil {
			return outcome{fail: mapError(lockErr)}
		}
		lock = acquired
	}
	operation := "source.disable"
	if enable {
		operation = "source.enable"
	}
	notFound := func() *appFailure {
		return newFailure(errs.CodeSourceNotFound, registryMessage(errs.CodeSourceNotFound), registryHint(errs.CodeSourceNotFound), nil, errs.ExitNotFound)
	}
	var started bool
	var startedAt time.Time
	var updated sourceregistry.Source
	fail := func() (fail *appFailure) {
		if lock != nil {
			defer func() {
				if relErr := lock.Release(); relErr != nil && fail == nil {
					fail = mapError(relErr)
				}
			}()
		}
		sources, err := store.List()
		if err != nil {
			return mapError(err)
		}
		found := false
		for _, existing := range sources {
			if existing.ID == id {
				found = true
				break
			}
		}
		if !found {
			return notFound()
		}

		// Start boundary: immediately before store.Enable/store.Disable after
		// operand/existence validation and optional lifecycle lock acquisition.
		sess := inv.logSession()
		sess.commandStart(operation, 1)
		started = true
		startedAt = a.now()

		if enable {
			updated, err = store.Enable(id)
		} else {
			updated, err = store.Disable(id)
		}
		if err != nil {
			return mapError(err)
		}
		return nil
	}()
	if started {
		end := a.now()
		result, errorCode := sourceFinishOutcome(fail)
		inv.logSession().commandFinish(operation, 1, result, errorCode, elapsedMS(startedAt, end))
	}
	if fail != nil {
		return outcome{fail: fail}
	}
	data := sourceData{Source: updated}
	return outcome{
		data: data,
		human: func(w *jsonout.Writer) error {
			state := "disabled"
			if updated.Enabled {
				state = "enabled"
			}
			return w.WriteData(fmt.Sprintf("Source %s is %s", updated.ID, state))
		},
	}
}

func (a *App) cmdSourceRemove(ctx context.Context, inv *invocation, operands []string) outcome {
	if len(operands) == 0 {
		return outcome{fail: newFailure(errs.CodeUsageMissingArgument, "source remove requires a source id", "run 'pscku source list' to see configured source ids", map[string]any{"command": "source.remove"}, errs.ExitUsage)}
	}
	if len(operands) > 1 {
		return outcome{fail: newFailure(errs.CodeUsageInvalidArgument, "source remove accepts exactly one source id", "supply a single source id", map[string]any{"command": "source.remove"}, errs.ExitUsage)}
	}
	id := operands[0]
	if !paths.ValidSourceID(id) {
		return outcome{fail: newFailure(errs.CodeUsageInvalidArgument, "invalid source id", "source ids match ^[a-z0-9][a-z0-9_-]{0,31}$ and are not reserved names", map[string]any{"field": "id"}, errs.ExitUsage)}
	}
	store, storeFail := a.sourceStore(inv)
	if storeFail != nil {
		return outcome{fail: storeFail}
	}
	sources, err := store.List()
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	found := false
	for _, src := range sources {
		if src.ID == id {
			found = true
			break
		}
	}
	if !found {
		return outcome{fail: newFailure(errs.CodeSourceNotFound, fmt.Sprintf("source %q not found", id), "run 'pscku source list' to see configured source ids", map[string]any{"id": id}, errs.ExitNotFound)}
	}
	if err := inv.p.RequireState(); err != nil {
		return outcome{fail: mapError(err)}
	}
	statePath, spErr := inv.p.SourceStatePath(id)
	if spErr != nil {
		return outcome{fail: mapError(spErr)}
	}
	keyDir, kdErr := inv.p.SourceKeyringDir(id)
	if kdErr != nil {
		return outcome{fail: mapError(kdErr)}
	}
	prompt := fmt.Sprintf("Remove source %q; registry entry, rollback/replay state at %s, and managed keyring %s will be deleted and re-adding starts with fresh rollback/equivocation memory", id, statePath, keyDir)
	env := a.ttyEnv(inv.opts)
	ok, confirmErr := env.ConfirmExactID(prompt, id)
	if confirmErr != nil {
		return outcome{fail: mapError(confirmErr)}
	}
	if !ok {
		return outcome{fail: newFailure(errs.CodeCancelled, "source removal was cancelled", "", map[string]any{"id": id}, errs.ExitPolicy)}
	}
	lock, lockErr := acquireSourceLifecycleLock(ctx, inv.p.StateLocksDir, id, 2*time.Second)
	if lockErr != nil {
		return outcome{fail: mapError(lockErr)}
	}
	var started bool
	var startedAt time.Time
	fail := func() (fail *appFailure) {
		// Lock release finalizes the outcome after registry removal, owned state
		// cleanup, and consent recording, before command.finish is emitted.
		defer func() {
			if relErr := lock.Release(); relErr != nil && fail == nil {
				fail = mapError(relErr)
			}
		}()
		if err := a.recordSourceRemoveConsent(inv, id); err != nil {
			return mapError(err)
		}

		// Start boundary: immediately before store.Remove after validation,
		// confirmation, lifecycle-lock acquisition, and consent persistence.
		sess := inv.logSession()
		sess.commandStart("source.remove", 1)
		started = true
		startedAt = a.now()

		// Commit the registry removal before deleting rollback/keyring state so a
		// failed registry write never leaves the source configured without its
		// recovery memory.
		if err := store.Remove(id); err != nil {
			return mapError(err)
		}
		if err := removeOwnedPath(statePath); err != nil {
			return newFailure(errs.CodeIOError, "failed to remove pscku-owned source state", "inspect the pscku state directory before retrying", map[string]any{"id": id}, errs.ExitRuntime)
		}
		if err := removeOwnedPath(keyDir); err != nil {
			return newFailure(errs.CodeIOError, "failed to remove managed source keyring", "inspect the pscku state directory before retrying", map[string]any{"id": id}, errs.ExitRuntime)
		}
		return nil
	}()
	if started {
		end := a.now()
		result, errorCode := sourceFinishOutcome(fail)
		inv.logSession().commandFinish("source.remove", 1, result, errorCode, elapsedMS(startedAt, end))
	}
	if fail != nil {
		return outcome{fail: fail}
	}
	data := sourceRemovedData{}
	data.Removed.ID = id
	return outcome{
		data: data,
		human: func(w *jsonout.Writer) error {
			return w.WriteData(fmt.Sprintf("Removed source %s and its pscku-owned state", id))
		},
	}
}

func (a *App) recordSourceRemoveConsent(inv *invocation, id string) error {
	journal, err := opsjournal.Open(opsjournal.Options{Root: inv.p.StateRoot, Now: a.deps.Now})
	if err != nil {
		return err
	}
	var buf [8]byte
	if _, rerr := rand.Read(buf[:]); rerr != nil {
		return rerr
	}
	ref := "source-remove-" + id + "-" + hex.EncodeToString(buf[:])
	consent := opsjournal.Consent{
		Schema:      opsjournal.ConsentSchema,
		ConsentRef:  ref,
		CreatedAt:   a.now().UTC(),
		Actor:       fmt.Sprintf("uid:%d", a.deps.Euid()),
		ConsentKind: opsjournal.ConsentSourceRemove,
		Subject:     map[string]any{"source_id": id},
		TTYAttested: true,
	}
	_, err = journal.SaveConsent(consent)
	return err
}

func removeOwnedPath(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to remove symlinked pscku path")
	}
	if info.IsDir() {
		return os.RemoveAll(path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to remove unexpected pscku path type")
	}
	return os.Remove(path)
}
