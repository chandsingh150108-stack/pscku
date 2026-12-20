package externalsource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"pscku/internal/cache"
	"pscku/internal/external"
	"pscku/internal/httpsfetch"
	"pscku/internal/manifestcatalog"
	"pscku/internal/sigverify"
)

const (
	sourceLockWaitDuration = 2 * time.Second
	sourceCacheMaxBlobSize = int64(16 << 20)

	// StaleReasonOffline is recorded on snapshots replayed without network
	// access or without state/cache writes.
	StaleReasonOffline = "offline"
	// StaleReasonTransportFallback is recorded when a verified cached snapshot
	// is returned online after a manifest availability failure.
	StaleReasonTransportFallback = "transport_fallback"
)

// Options configures a Service. Local defaults to the production filesystem
// reader when nil; Verifier defaults to the fixed gpg verifier; Fetcher
// defaults to the production HTTPS adapter; Now defaults to time.Now.
type Options struct {
	Fetcher   Fetcher
	Local     LocalReader
	Verifier  sigverify.GPGVerifier
	CacheRoot string
	// LocksDir optionally overrides the directory holding persistent
	// per-source lock files. When empty a "locks" directory next to the
	// configured source state file is used.
	LocksDir       string
	Now            func() time.Time
	ValidateSource func(ctx context.Context, sourceID, configSHA string) (bool, error)
}

// Service loads verified signed-manifest external sources into snapshots and
// commits durable source state plus content-addressed cache blobs.
type Service struct {
	fetcher        Fetcher
	local          LocalReader
	verifier       sigverify.GPGVerifier
	cacheRoot      string
	locksDir       string
	now            func() time.Time
	validateSource func(ctx context.Context, sourceID, configSHA string) (bool, error)
}

// New validates Options and returns a Service. CacheRoot must be a clean,
// absolute, non-root path. It is not created until an online commit or used
// read-only during offline replay. When LocksDir is non-empty it must also be
// a clean, absolute, non-root path.
func New(opts Options) (*Service, error) {
	if err := validateCleanAbsolutePath("cache root", opts.CacheRoot); err != nil {
		return nil, errf(CodeIOError, "", "invalid cache root", "", StageResolve, err)
	}
	if opts.LocksDir != "" {
		if err := validateCleanAbsolutePath("locks directory", opts.LocksDir); err != nil {
			return nil, errf(CodeIOError, "", "invalid locks directory", "", StageResolve, err)
		}
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	local := opts.Local
	if local == nil {
		local = DefaultLocalReader
	}
	verifier := opts.Verifier
	if verifier == nil {
		verifier = sigverify.NewGPGVerifier()
	}
	fetcher := opts.Fetcher
	if fetcher == nil {
		fetcher = NewHTTPSFetcher(httpsfetch.Config{})
	}
	return &Service{
		fetcher:        fetcher,
		local:          local,
		verifier:       verifier,
		cacheRoot:      opts.CacheRoot,
		locksDir:       opts.LocksDir,
		now:            now,
		validateSource: opts.ValidateSource,
	}, nil
}

type verifiedManifest struct {
	manifest        *external.Manifest
	verdict         sigverify.Verdict
	manifestDigest  string
	signatureDigest string
}

type revisionDecision int

const (
	revisionAcceptNew revisionDecision = iota
	revisionIdempotent
)

// Load validates the configured source and its binding to durable state, then
// returns a verified Snapshot. Online loads commit cache blobs before strict
// atomic state; offline loads and local offline loads perform no state, cache,
// or lock writes.
func (s *Service) Load(ctx context.Context, req Request) (*Snapshot, error) {
	if s == nil {
		return nil, errf(CodeIOError, "", "external source service is nil", "", StageResolve, nil)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, cancelledError(StageResolve, req.Source.ID, err)
	}
	src, err := NormalizeSource(req.Source)
	if err != nil {
		return nil, err
	}
	loc, err := ClassifyLocation(src.Location)
	if err != nil {
		return nil, errf(CodeSourceUnavailable, "", "invalid source location", src.ID, StageResolve, err)
	}
	if err := external.ValidateLimits(src.Limits); err != nil {
		return nil, errf(CodeSourceUnavailable, "", "invalid source limits", src.ID, StageResolve, err)
	}
	configSHA, err := ConfigFingerprint(src)
	if err != nil {
		return nil, err
	}
	if err := s.validateSourceHook(ctx, src.ID, configSHA); err != nil {
		return nil, err
	}

	if req.Offline {
		switch loc.Kind {
		case LocationRemoteHTTPS:
			return s.replayRemote(ctx, src, loc, configSHA)
		case LocationLocalDir:
			return s.loadLocal(ctx, src, loc, configSHA, true)
		default:
			return nil, errf(CodeSourceUnavailable, "", "unsupported source location kind", src.ID, StageResolve, nil)
		}
	}

	switch loc.Kind {
	case LocationRemoteHTTPS:
		return s.loadRemoteOnline(ctx, src, loc, configSHA, req)
	case LocationLocalDir:
		return s.loadLocal(ctx, src, loc, configSHA, false)
	default:
		return nil, errf(CodeSourceUnavailable, "", "unsupported source location kind", src.ID, StageResolve, nil)
	}
}

func (s *Service) nowUTC() time.Time {
	return s.now().UTC()
}

func (s *Service) validateSourceHook(ctx context.Context, sourceID, configSHA string) error {
	if s.validateSource == nil {
		return nil
	}
	ok, err := s.validateSource(ctx, sourceID, configSHA)
	if err != nil {
		if ctx.Err() != nil {
			return cancelledError(StageResolve, sourceID, ctx.Err())
		}
		return errf(CodeSourceUnavailable, "", "source validation failed", sourceID, StageResolve, err)
	}
	if !ok {
		if ctx.Err() != nil {
			return cancelledError(StageResolve, sourceID, ctx.Err())
		}
		return errf(CodeSourceUnavailable, "", "source is no longer configured or its configuration changed", sourceID, StageResolve, nil)
	}
	return nil
}

func configMismatchErr(sourceID string) *Error {
	return errf(CodeVerificationFailed, DiagnosticConfigMismatch,
		"source configuration does not match accepted source state; remove and re-add the source",
		sourceID, StageState, nil)
}

func offlineMetadataUnavailableErr(sourceID string, cause error) *Error {
	return errf(CodeOfflineMetadataUnavailable, "", "no verified cached source metadata is available offline",
		sourceID, StageState, cause)
}

func cacheIntegrityErr(sourceID, message string, cause error) *Error {
	return errf(CodeVerificationFailed, "", message, sourceID, StageVerify, cause)
}

func (s *Service) loadStateChecked(ctx context.Context, src Source, configSHA string) (*State, bool, error) {
	st, found, err := LoadStateReadOnly(ctx, src.StatePath, src.ID)
	if err != nil {
		return nil, false, err
	}
	if found && st.ConfigSHA256 != configSHA {
		return nil, false, configMismatchErr(src.ID)
	}
	return st, found, nil
}

func (s *Service) loadRemoteOnline(ctx context.Context, src Source, loc Location, configSHA string, req Request) (*Snapshot, error) {
	// Fail closed on existing mismatched/corrupt state before any network I/O.
	if _, _, err := s.loadStateChecked(ctx, src, configSHA); err != nil {
		return nil, err
	}

	manifestBytes, err := s.fetcher.Fetch(ctx, loc.ManifestRef, src.Limits.ManifestBytes)
	if err != nil {
		if fetchErrorIsAvailability(ctx, err) && req.AllowTransportFallback {
			snap, replayErr := s.replayRemote(ctx, src, loc, configSHA)
			if replayErr == nil {
				snap.Offline = false
				snap.Stale = true
				snap.StaleReason = StaleReasonTransportFallback
				return snap, nil
			}
			if ctx.Err() != nil {
				return nil, cancelledError(StageFetch, src.ID, ctx.Err())
			}
			return nil, mapFetchError(ctx, src.ID, "manifest", err)
		}
		return nil, mapFetchError(ctx, src.ID, "manifest", err)
	}
	sigBytes, err := s.fetcher.Fetch(ctx, loc.SignatureRef, src.Limits.SignatureBytes)
	if err != nil {
		// Signature fetch failures never trigger cache fallback.
		return nil, mapFetchError(ctx, src.ID, "signature", err)
	}

	now := s.nowUTC()
	verified, err := s.verifyAndParse(ctx, src, loc, manifestBytes, sigBytes, now)
	if err != nil {
		return nil, err
	}
	return s.commitOnline(ctx, src, configSHA, now, manifestBytes, sigBytes, verified)
}

func (s *Service) loadLocal(ctx context.Context, src Source, loc Location, configSHA string, offline bool) (*Snapshot, error) {
	var (
		state *State
		found bool
	)
	if offline {
		st, ok, err := s.loadStateChecked(ctx, src, configSHA)
		if err != nil {
			return nil, err
		}
		state, found = st, ok
	} else if _, _, err := s.loadStateChecked(ctx, src, configSHA); err != nil {
		return nil, err
	}

	manifestBytes, err := s.readLocalFile(ctx, src.ID, loc.Root, loc.ManifestRef, src.Limits.ManifestBytes, "manifest")
	if err != nil {
		return nil, err
	}
	sigBytes, err := s.readLocalFile(ctx, src.ID, loc.Root, loc.SignatureRef, src.Limits.SignatureBytes, "signature")
	if err != nil {
		return nil, err
	}
	now := s.nowUTC()
	verified, err := s.verifyAndParse(ctx, src, loc, manifestBytes, sigBytes, now)
	if err != nil {
		return nil, err
	}
	if offline {
		decision, err := evaluateRevision(state, found, verified.manifest.Revision, verified.manifestDigest, src.ID)
		if err != nil {
			return nil, err
		}
		fetchedAt := now.Truncate(time.Second)
		if found && state != nil && decision == revisionIdempotent {
			fetchedAt = state.FetchedAt
		}
		return &Snapshot{
			SourceID:        src.ID,
			Revision:        verified.manifest.Revision,
			GeneratedAt:     verified.manifest.GeneratedAt,
			FetchedAt:       fetchedAt,
			Packages:        clonePackages(verified.manifest.Packages),
			ManifestSHA256:  verified.manifestDigest,
			SignatureSHA256: verified.signatureDigest,
			Offline:         true,
			Stale:           true,
			StaleReason:     StaleReasonOffline,
		}, nil
	}
	return s.commitOnline(ctx, src, configSHA, now, manifestBytes, sigBytes, verified)
}

func (s *Service) readLocalFile(ctx context.Context, sourceID, root, name string, maxBytes int64, what string) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errf(CodeSourceUnavailable, "", "local source read limit must be positive", sourceID, StageResolve, nil)
	}
	data, err := s.local.ReadFile(ctx, root, name, maxBytes)
	if err != nil {
		return nil, mapLocalReadError(ctx, sourceID, what, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, errf(CodeSourceUnavailable, "", "local source "+what+" exceeds size limit", sourceID, StageFetch, nil)
	}
	return data, nil
}

func mapLocalReadError(ctx context.Context, sourceID, what string, err error) *Error {
	if ctx != nil && ctx.Err() != nil {
		return cancelledError(StageFetch, sourceID, ctx.Err())
	}
	if CodeOf(err) == CodeCancelled {
		return cancelledError(StageFetch, sourceID, err)
	}
	if CodeOf(err) == CodeIOError {
		return errf(CodeIOError, "", "cannot read local source "+what, sourceID, StageFetch, err)
	}
	return errf(CodeSourceUnavailable, "", "cannot read local source "+what, sourceID, StageFetch, err)
}

func mapFetchError(ctx context.Context, sourceID, what string, err error) *Error {
	if ctx != nil && ctx.Err() != nil {
		return cancelledError(StageFetch, sourceID, ctx.Err())
	}
	return errf(CodeSourceUnavailable, "", "cannot fetch source "+what, sourceID, StageFetch, err)
}

func mapVerifyError(ctx context.Context, sourceID string, err error) *Error {
	if ctx != nil && ctx.Err() != nil {
		return cancelledError(StageVerify, sourceID, ctx.Err())
	}
	var ee *Error
	if errors.As(err, &ee) && ee != nil {
		switch ee.Code {
		case CodeCancelled:
			return cancelledError(StageVerify, sourceID, err)
		case CodeVerificationFailed:
			if ee.SourceID == "" {
				ee.SourceID = sourceID
			}
			return ee
		}
	}
	return errf(CodeVerificationFailed, "", "manifest signature verification failed", sourceID, StageVerify, err)
}

func (s *Service) verifyAndParse(ctx context.Context, src Source, loc Location, manifestBytes, sigBytes []byte, now time.Time) (*verifiedManifest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, cancelledError(StageVerify, src.ID, err)
	}
	if err := external.ValidateLimits(src.Limits); err != nil {
		return nil, errf(CodeSourceUnavailable, "", "invalid source limits", src.ID, StageResolve, err)
	}
	if int64(len(manifestBytes)) > src.Limits.ManifestBytes {
		return nil, errf(CodeVerificationFailed, "", "manifest exceeds configured size limit", src.ID, StageVerify, sigverify.ErrLimitExceeded)
	}
	if int64(len(sigBytes)) > src.Limits.SignatureBytes {
		return nil, errf(CodeVerificationFailed, "", "signature exceeds configured size limit", src.ID, StageVerify, sigverify.ErrLimitExceeded)
	}

	iso, err := prepareIsolatedKeyring(ctx, src.ID, src.KeyringDir)
	if err != nil {
		return nil, mapVerifyError(ctx, src.ID, err)
	}
	defer iso.remove()

	verdict, err := sigverify.VerifyDetached(ctx, s.verifier, sigverify.VerifyRequest{
		SourceID:          src.ID,
		Manifest:          manifestBytes,
		Signature:         sigBytes,
		Fingerprints:      src.Fingerprints,
		KeyringRoot:       iso.Homedir,
		KeyringFile:       iso.RingFile,
		MaxManifestBytes:  int(src.Limits.ManifestBytes),
		MaxSignatureBytes: int(src.Limits.SignatureBytes),
		Now:               now,
	})
	if err != nil {
		return nil, mapVerifyError(ctx, src.ID, err)
	}
	if !verdict.Verified {
		return nil, errf(CodeVerificationFailed, "", "manifest signature was not verified", src.ID, StageVerify, nil)
	}
	manifestDigest := sha256Hex(manifestBytes)
	signatureDigest := sha256Hex(sigBytes)
	if verdict.ManifestSHA256 != manifestDigest || verdict.SignatureSHA256 != signatureDigest ||
		verdict.ManifestBytes != len(manifestBytes) || verdict.SignatureBytes != len(sigBytes) {
		return nil, errf(CodeVerificationFailed, "", "verified bytes do not match manifest or signature", src.ID, StageVerify, nil)
	}

	manifest, err := external.Parse(manifestBytes, src.Limits)
	if err != nil {
		return nil, errf(CodeVerificationFailed, "", "manifest schema validation failed", src.ID, StageVerify, err)
	}
	if err := ValidatePackageLocations(loc, manifest.Packages, src.AllowedOrigins); err != nil {
		return nil, errf(CodeVerificationFailed, "", "manifest package location validation failed", src.ID, StageVerify, err)
	}
	return &verifiedManifest{
		manifest:        manifest,
		verdict:         verdict,
		manifestDigest:  manifestDigest,
		signatureDigest: signatureDigest,
	}, nil
}

func evaluateRevision(state *State, found bool, revision int64, manifestDigest, sourceID string) (revisionDecision, error) {
	if !found || state == nil {
		return revisionAcceptNew, nil
	}
	if revision < state.Revision {
		return 0, errf(CodeVerificationFailed, DiagnosticManifestRollback,
			"source manifest revision rollback rejected", sourceID, StageVerify, sigverify.ErrRevisionRollback)
	}
	if revision == state.Revision {
		if manifestDigest != state.ManifestBlob {
			return 0, errf(CodeVerificationFailed, DiagnosticManifestEquivocation,
				"source manifest same-revision equivocation rejected", sourceID, StageVerify, sigverify.ErrRevisionEquivocation)
		}
		return revisionIdempotent, nil
	}
	return revisionAcceptNew, nil
}

func (s *Service) commitOnline(ctx context.Context, src Source, configSHA string, now time.Time, manifestBytes, sigBytes []byte, verified *verifiedManifest) (*Snapshot, error) {
	locksDir := s.locksDir
	if locksDir == "" {
		locksDir = filepath.Join(filepath.Dir(src.StatePath), "locks")
	}
	lock, err := AcquireSourceLock(ctx, locksDir, src.ID, sourceLockWaitDuration)
	if err != nil {
		return nil, err
	}
	defer func() { _ = lock.Release() }()

	state, found, err := s.loadStateChecked(ctx, src, configSHA)
	if err != nil {
		return nil, err
	}
	decision, err := evaluateRevision(state, found, verified.manifest.Revision, verified.manifestDigest, src.ID)
	if err != nil {
		return nil, err
	}
	if err := s.validateSourceHook(ctx, src.ID, configSHA); err != nil {
		return nil, err
	}

	stateNow := now.Truncate(time.Second)
	newState := &State{
		Schema:              SchemaStateV1,
		SourceID:            src.ID,
		ConfigSHA256:        configSHA,
		Revision:            verified.manifest.Revision,
		GeneratedAt:         verified.manifest.GeneratedAt.UTC(),
		FetchedAt:           stateNow,
		VerifiedAt:          stateNow,
		VerifiedFingerprint: verified.verdict.Fingerprint,
		ManifestBlob:        verified.manifestDigest,
		SignatureBlob:       verified.signatureDigest,
		ManifestSize:        int64(len(manifestBytes)),
		SignatureSize:       int64(len(sigBytes)),
	}
	if decision == revisionIdempotent && found && state != nil {
		newState.Revision = state.Revision
		newState.ManifestBlob = state.ManifestBlob
	}

	cacheLock, err := acquireCacheLock(ctx, s.cacheRoot, src.ID, cacheLockWaitDuration)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cacheLock.Release() }()

	c, err := cache.Open(s.cacheRoot, cache.Config{MaxBlobSize: sourceCacheMaxBlobSize})
	if err != nil {
		return nil, errf(CodeIOError, "", "cannot open verified source cache", src.ID, StageState, err)
	}
	defer func() { _ = c.Close() }()

	if _, err := c.PutExpect(bytes.NewReader(manifestBytes), verified.manifestDigest, int64(len(manifestBytes))); err != nil {
		return nil, errf(CodeIOError, "", "cannot commit verified manifest to cache", src.ID, StageState, err)
	}
	if _, err := c.PutExpect(bytes.NewReader(sigBytes), verified.signatureDigest, int64(len(sigBytes))); err != nil {
		return nil, errf(CodeIOError, "", "cannot commit verified signature to cache", src.ID, StageState, err)
	}
	if err := WriteStateAtomic(src.StatePath, newState); err != nil {
		return nil, err
	}

	return &Snapshot{
		SourceID:        src.ID,
		Revision:        newState.Revision,
		GeneratedAt:     newState.GeneratedAt,
		FetchedAt:       newState.FetchedAt,
		Packages:        clonePackages(verified.manifest.Packages),
		ManifestSHA256:  verified.manifestDigest,
		SignatureSHA256: verified.signatureDigest,
		Offline:         false,
		Stale:           false,
	}, nil
}

func (s *Service) replayRemote(ctx context.Context, src Source, loc Location, configSHA string) (*Snapshot, error) {
	state, found, err := s.loadStateChecked(ctx, src, configSHA)
	if err != nil {
		return nil, err
	}
	if !found || state == nil {
		return nil, offlineMetadataUnavailableErr(src.ID, nil)
	}
	manifestBytes, err := readCachedBlobReadOnly(ctx, s.cacheRoot, src.ID, state.ManifestBlob, state.ManifestSize, src.Limits.ManifestBytes)
	if err != nil {
		return nil, err
	}
	sigBytes, err := readCachedBlobReadOnly(ctx, s.cacheRoot, src.ID, state.SignatureBlob, state.SignatureSize, src.Limits.SignatureBytes)
	if err != nil {
		return nil, err
	}
	now := s.nowUTC()
	verified, err := s.verifyAndParse(ctx, src, loc, manifestBytes, sigBytes, now)
	if err != nil {
		return nil, err
	}
	if verified.manifest.Revision != state.Revision ||
		verified.manifestDigest != state.ManifestBlob ||
		verified.signatureDigest != state.SignatureBlob ||
		int64(len(manifestBytes)) != state.ManifestSize ||
		int64(len(sigBytes)) != state.SignatureSize ||
		!verified.manifest.GeneratedAt.Equal(state.GeneratedAt) {
		return nil, errf(CodeVerificationFailed, "", "cached source metadata does not match accepted source state", src.ID, StageVerify, nil)
	}
	return &Snapshot{
		SourceID:        src.ID,
		Revision:        state.Revision,
		GeneratedAt:     state.GeneratedAt,
		FetchedAt:       state.FetchedAt,
		Packages:        clonePackages(verified.manifest.Packages),
		ManifestSHA256:  state.ManifestBlob,
		SignatureSHA256: state.SignatureBlob,
		Offline:         true,
		Stale:           true,
		StaleReason:     StaleReasonOffline,
	}, nil
}

// readCachedBlobReadOnly opens and verifies one cached blob by digest using
// fd-relative no-follow opens. It never creates directories, locks, quarantine
// entries, or modifies any cache content.
func readCachedBlobReadOnly(ctx context.Context, cacheRoot, sourceID, digest string, expectedSize, maxBytes int64) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, cancelledError(StageVerify, sourceID, err)
	}
	if !lowerSHA256HexRE.MatchString(digest) {
		return nil, cacheIntegrityErr(sourceID, "cached blob digest is invalid", nil)
	}
	if expectedSize <= 0 || expectedSize > maxBytes {
		return nil, cacheIntegrityErr(sourceID, "cached blob size is invalid for the configured limit", nil)
	}
	if err := validateCleanAbsolutePath("cache root", cacheRoot); err != nil {
		return nil, offlineMetadataUnavailableErr(sourceID, err)
	}
	rootFd, err := openDirNoFollow(cacheRoot)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return nil, offlineMetadataUnavailableErr(sourceID, err)
		case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
			return nil, cacheIntegrityErr(sourceID, "source cache path is unsafe", err)
		default:
			return nil, errf(CodeIOError, "", "cannot open source cache", sourceID, StageVerify, err)
		}
	}
	defer closeFDIgnore(rootFd)
	if err := checkReadOnlyCacheDirFD(rootFd); err != nil {
		return nil, cacheIntegrityErr(sourceID, "source cache root is not private", err)
	}

	dirFd := rootFd
	ownedDir := false
	parts := []string{"blobs", "sha256", digest[:2]}
	for _, part := range parts {
		next, err := sysOpenatRetry(dirFd, part,
			syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if ownedDir {
			_ = syscall.Close(dirFd)
			ownedDir = false
		}
		if err != nil {
			switch {
			case errors.Is(err, syscall.ENOENT):
				return nil, offlineMetadataUnavailableErr(sourceID, err)
			case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
				return nil, cacheIntegrityErr(sourceID, "source cache directory path is unsafe", err)
			default:
				return nil, errf(CodeIOError, "", "cannot open source cache directory", sourceID, StageVerify, err)
			}
		}
		if err := checkReadOnlyCacheDirFD(next); err != nil {
			_ = syscall.Close(next)
			return nil, cacheIntegrityErr(sourceID, "source cache directory is not private", err)
		}
		dirFd = next
		ownedDir = true
	}
	if ownedDir {
		defer closeFDIgnore(dirFd)
	}

	rest := digest[2:]
	fileFd, err := sysOpenatRetry(dirFd, rest,
		syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return nil, offlineMetadataUnavailableErr(sourceID, err)
		case errors.Is(err, syscall.ELOOP):
			return nil, cacheIntegrityErr(sourceID, "cached blob is a symlink", err)
		case errors.Is(err, syscall.ENOTDIR):
			return nil, cacheIntegrityErr(sourceID, "cached blob path is not a directory chain", err)
		default:
			return nil, errf(CodeIOError, "", "cannot open cached source blob", sourceID, StageVerify, err)
		}
	}
	file := os.NewFile(uintptr(fileFd), digest)
	if file == nil {
		_ = syscall.Close(fileFd)
		return nil, errf(CodeIOError, "", "invalid cached source blob descriptor", sourceID, StageVerify, nil)
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
	}()
	fst, err := sysFstat(fileFd)
	if err != nil {
		return nil, errf(CodeIOError, "", "cannot inspect cached source blob", sourceID, StageVerify, err)
	}
	if fst.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, cacheIntegrityErr(sourceID, "cached source blob is not a regular file", nil)
	}
	if fst.Nlink != 1 {
		return nil, cacheIntegrityErr(sourceID, "cached source blob must have exactly one link", nil)
	}
	if int(fst.Uid) != os.Geteuid() {
		return nil, cacheIntegrityErr(sourceID, "cached source blob owner mismatch", nil)
	}
	if fst.Mode&0o077 != 0 || fst.Mode&(syscall.S_ISUID|syscall.S_ISGID|syscall.S_ISVTX) != 0 {
		return nil, cacheIntegrityErr(sourceID, "cached source blob permissions are not private", nil)
	}
	if fst.Size != expectedSize {
		return nil, cacheIntegrityErr(sourceID, "cached source blob size does not match source state", nil)
	}

	out := make([]byte, 0, int(expectedSize))
	tmp := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return nil, cancelledError(StageVerify, sourceID, err)
		}
		n, rerr := file.Read(tmp)
		if n > 0 {
			if int64(len(out))+int64(n) > expectedSize {
				return nil, cacheIntegrityErr(sourceID, "cached source blob exceeds expected size", nil)
			}
			out = append(out, tmp[:n]...)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return nil, errf(CodeIOError, "", "cannot read cached source blob", sourceID, StageVerify, rerr)
		}
		if n == 0 {
			return nil, errf(CodeIOError, "", "cannot read cached source blob", sourceID, StageVerify, io.ErrNoProgress)
		}
	}
	if err := file.Close(); err != nil {
		closed = true
		return nil, errf(CodeIOError, "", "cannot close cached source blob", sourceID, StageVerify, err)
	}
	closed = true
	if int64(len(out)) != expectedSize {
		return nil, cacheIntegrityErr(sourceID, "cached source blob is truncated or oversized", nil)
	}
	if sha256Hex(out) != digest {
		return nil, cacheIntegrityErr(sourceID, "cached source blob digest mismatch", nil)
	}
	return out, nil
}

func checkReadOnlyCacheDirFD(fd int) error {
	st, err := sysFstat(fd)
	if err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return errors.New("cache path is not a directory")
	}
	if st.Mode&0o7777 != 0o700 {
		return errors.New("cache directory is not mode 0700")
	}
	if int(st.Uid) != os.Geteuid() {
		return errors.New("cache directory owner mismatch")
	}
	return nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func clonePackages(in []external.Package) []external.Package {
	if in == nil {
		return nil
	}
	return append([]external.Package(nil), in...)
}

// ToLoadedSource converts a verified Snapshot into the manifestcatalog loader
// result shape. Packages are always returned as a non-nil slice because nil
// package metadata is invalid for the catalog; an empty verified manifest is
// represented by an empty slice. A nil snapshot returns nil.
func ToLoadedSource(snap *Snapshot) *manifestcatalog.LoadedSource {
	if snap == nil {
		return nil
	}
	pkgs := make([]manifestcatalog.Package, 0, len(snap.Packages))
	for i := range snap.Packages {
		p := &snap.Packages[i]
		pkgs = append(pkgs, manifestcatalog.Package{
			Name:     p.Name,
			Version:  p.Version,
			Arch:     p.Arch,
			Filename: p.Filename,
			URL:      p.URL,
			SHA256:   p.SHA256,
			Size:     p.Size,
		})
	}
	var fetchedAt *time.Time
	if !snap.FetchedAt.IsZero() {
		ft := snap.FetchedAt
		fetchedAt = &ft
	}
	return &manifestcatalog.LoadedSource{
		Packages:    pkgs,
		Revision:    snap.Revision,
		FetchedAt:   fetchedAt,
		Offline:     snap.Offline,
		Stale:       snap.Stale,
		StaleReason: snap.StaleReason,
	}
}

// ToLoadedSource converts this snapshot using ToLoadedSource.
func (snap *Snapshot) ToLoadedSource() *manifestcatalog.LoadedSource {
	return ToLoadedSource(snap)
}
