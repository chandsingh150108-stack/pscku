package orphanacq

import (
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"pscku/internal/pacparse"
	"pscku/internal/plannerbridge"
)

// supportedALPMDBVersion is the pacman/libalpm local database version marker
// supported by the v0.5 orphan contract (pacman 7.1.0 / libalpm 16 baseline).
const supportedALPMDBVersion = 9

const (
	alpmDBVersionFile      = "ALPM_DB_VERSION"
	maxALPMDBVersionBytes  = 32
	maxALPMDBVersionDigits = 18
)

// CheckPreflight performs the read-only fd-based no-follow preflight checks
// using the production filesystem. It creates and changes nothing and probes
// no db.lck.
func CheckPreflight(cfg plannerbridge.ResolvedConfig) error {
	_, err := preflight(cfg, os.Lstat, productionOpen)
	return err
}

// productionOpen opens path read-only with no symlink following and close-on-
// exec. The returned *os.File is validated by fstat in the preflight helpers.
func productionOpen(name string) (*os.File, error) {
	for {
		fd, err := syscall.Open(name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: name, Err: err}
		}
		return os.NewFile(uintptr(fd), name), nil
	}
}

// preflight validates host root identity/DBPath and the read-only DB tree, and
// records one SyncDBObservation per configured repository in configured order.
// It never writes, locks, probes db.lck, or creates directories.
func preflight(cfg plannerbridge.ResolvedConfig, lstat func(string) (os.FileInfo, error), open func(string) (*os.File, error)) ([]SyncDBObservation, error) {
	if err := validateHostRootAndDBPath(cfg); err != nil {
		return nil, err
	}
	if len(cfg.OfficialRepos) == 0 {
		return nil, queryFailureError(reasonSyncRepoMissing)
	}
	dbPath := cfg.Root.DBPath

	localDir := filepath.Join(dbPath, "local")
	if err := checkRealDir(localDir, lstat, open, reasonLocalDBUnavailable, reasonLocalDBUnavailable); err != nil {
		return nil, err
	}

	syncDir := filepath.Join(dbPath, "sync")
	if err := checkRealDir(syncDir, lstat, open, reasonSyncRepoMissing, reasonSyncDBUnavailable); err != nil {
		return nil, err
	}

	markerPath := filepath.Join(localDir, alpmDBVersionFile)
	if err := checkALPMDBVersion(markerPath, lstat, open); err != nil {
		return nil, err
	}

	observations := make([]SyncDBObservation, 0, len(cfg.OfficialRepos))
	for _, repo := range cfg.OfficialRepos {
		if err := pacparse.ValidateRepositoryName(repo.Name); err != nil {
			return nil, configSyntaxError(reasonConfigSyntax, "repositories")
		}
		repoPath := filepath.Join(syncDir, repo.Name+".db")
		obs, err := checkSyncDB(repo.Name, repoPath, lstat, open)
		if err != nil {
			return nil, err
		}
		observations = append(observations, obs)
	}
	return observations, nil
}

func validateHostRootAndDBPath(cfg plannerbridge.ResolvedConfig) error {
	if cfg.Root.Kind != "HOST" || cfg.Root.RootPath != "/" || !cfg.Root.AllowsHostMutation {
		return rootOverrideError()
	}
	dbPath := cfg.Root.DBPath
	if dbPath == "" || !path.IsAbs(dbPath) || path.Clean(dbPath) != dbPath {
		return configSyntaxError(reasonConfigSyntax, "db_path")
	}
	return nil
}

func checkRealDir(dirPath string, lstat func(string) (os.FileInfo, error), open func(string) (*os.File, error), missingReason, unsafeReason string) error {
	info, err := lstat(dirPath)
	if err != nil {
		return classifyPathFailure(err, missingReason, unsafeReason)
	}
	if info == nil {
		return queryFailureError(unsafeReason)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return queryFailureError(unsafeReason)
	}
	f, err := open(dirPath)
	if err != nil {
		return classifyPathFailure(err, missingReason, unsafeReason)
	}
	if f == nil {
		return queryFailureError(unsafeReason)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return classifyPathFailure(err, unsafeReason, unsafeReason)
	}
	if !finfo.IsDir() || finfo.Mode()&os.ModeSymlink != 0 {
		return queryFailureError(unsafeReason)
	}
	return nil
}

func checkALPMDBVersion(markerPath string, lstat func(string) (os.FileInfo, error), open func(string) (*os.File, error)) error {
	info, err := lstat(markerPath)
	if err != nil {
		if isPermissionFailure(err) {
			return preflightPermissionError()
		}
		return queryFailureError(reasonLocalDBVersionInvalid)
	}
	if info == nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return queryFailureError(reasonLocalDBVersionInvalid)
	}
	f, err := open(markerPath)
	if err != nil {
		if isPermissionFailure(err) {
			return preflightPermissionError()
		}
		return queryFailureError(reasonLocalDBVersionInvalid)
	}
	if f == nil {
		return queryFailureError(reasonLocalDBVersionInvalid)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		if isPermissionFailure(err) {
			return preflightPermissionError()
		}
		return queryFailureError(reasonLocalDBVersionInvalid)
	}
	if !finfo.Mode().IsRegular() {
		return queryFailureError(reasonLocalDBVersionInvalid)
	}
	size := finfo.Size()
	if size < 1 || size > maxALPMDBVersionBytes {
		return queryFailureError(reasonLocalDBVersionInvalid)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxALPMDBVersionBytes+1))
	if err != nil {
		if isPermissionFailure(err) {
			return preflightPermissionError()
		}
		return queryFailureError(reasonLocalDBVersionInvalid)
	}
	if len(data) < 1 || len(data) > maxALPMDBVersionBytes {
		return queryFailureError(reasonLocalDBVersionInvalid)
	}
	if data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	if len(data) < 1 || len(data) > maxALPMDBVersionDigits {
		return queryFailureError(reasonLocalDBVersionInvalid)
	}
	for _, b := range data {
		if b < '0' || b > '9' {
			return queryFailureError(reasonLocalDBVersionInvalid)
		}
	}
	value, err := strconv.ParseUint(string(data), 10, 64)
	if err != nil {
		return queryFailureError(reasonLocalDBVersionInvalid)
	}
	if value != supportedALPMDBVersion {
		return queryFailureError(reasonLocalDBUnavailable)
	}
	return nil
}

func checkSyncDB(repoName, repoPath string, lstat func(string) (os.FileInfo, error), open func(string) (*os.File, error)) (SyncDBObservation, error) {
	info, err := lstat(repoPath)
	if err != nil {
		if isPermissionFailure(err) {
			return SyncDBObservation{}, preflightPermissionError()
		}
		if isNotExistFailure(err) {
			return SyncDBObservation{}, queryFailureError(reasonSyncRepoMissing)
		}
		return SyncDBObservation{}, queryFailureError(reasonSyncDBUnavailable)
	}
	if info == nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return SyncDBObservation{}, queryFailureError(reasonSyncDBUnavailable)
	}
	f, err := open(repoPath)
	if err != nil {
		if isPermissionFailure(err) {
			return SyncDBObservation{}, preflightPermissionError()
		}
		if isNotExistFailure(err) {
			return SyncDBObservation{}, queryFailureError(reasonSyncRepoMissing)
		}
		return SyncDBObservation{}, queryFailureError(reasonSyncDBUnavailable)
	}
	if f == nil {
		return SyncDBObservation{}, queryFailureError(reasonSyncDBUnavailable)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		if isPermissionFailure(err) {
			return SyncDBObservation{}, preflightPermissionError()
		}
		return SyncDBObservation{}, queryFailureError(reasonSyncDBUnavailable)
	}
	if !finfo.Mode().IsRegular() || finfo.Size() < 1 {
		return SyncDBObservation{}, queryFailureError(reasonSyncDBUnavailable)
	}
	modTime := finfo.ModTime()
	return SyncDBObservation{
		Repo:      repoName,
		FetchedAt: modTime.UTC(),
		Valid:     validSyncMtime(modTime),
	}, nil
}

func validSyncMtime(mt time.Time) bool {
	return !mt.IsZero() && mt.Unix() > 0
}

func classifyPathFailure(err error, missingReason, unsafeReason string) error {
	if isPermissionFailure(err) {
		return preflightPermissionError()
	}
	if isNotExistFailure(err) {
		return queryFailureError(missingReason)
	}
	return queryFailureError(unsafeReason)
}

func isPermissionFailure(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
}

func isNotExistFailure(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT)
}
