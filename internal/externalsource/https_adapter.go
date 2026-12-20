package externalsource

import (
	"context"
	"errors"

	"pscku/internal/httpsfetch"
)

const maxAdapterFetchBytes int64 = 16 << 20

type httpsFetcherAdapter struct {
	cfg httpsfetch.Config
}

// NewHTTPSFetcher adapts httpsfetch to the bounded Fetcher interface used by
// the external-source service. Each Fetch call constructs a fresh httpsfetch
// fetcher with Config.MaxBytes set to the per-request limit after validating
// that the limit is within 1..16 MiB. Availability-class sentinel errors are
// wrapped in ErrAvailability unless the caller context is already done; all
// other errors remain non-availability and safe (no raw URL or body text).
func NewHTTPSFetcher(cfg httpsfetch.Config) Fetcher {
	return &httpsFetcherAdapter{cfg: cfg}
}

func (a *httpsFetcherAdapter) Fetch(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	if a == nil {
		return nil, errf(CodeSourceUnavailable, "", "remote fetcher is unavailable", "", StageFetch, nil)
	}
	if maxBytes < 1 || maxBytes > maxAdapterFetchBytes {
		return nil, errf(CodeSourceUnavailable, "", "remote fetch size limit is out of range", "", StageFetch, nil)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, cancelledError(StageFetch, "", err)
	}
	cfg := a.cfg
	cfg.MaxBytes = maxBytes
	fetcher, err := httpsfetch.New(cfg)
	if err != nil {
		return nil, errf(CodeSourceUnavailable, "", "cannot initialize remote fetcher", "", StageFetch, err)
	}
	data, err := fetcher.Fetch(ctx, rawURL)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		if fetchErrorIsAvailability(ctx, err) {
			return nil, WrapAvailability(err)
		}
		return nil, err
	}
	return data, nil
}

// fetchErrorIsAvailability is the single closed classification helper for
// transport availability failures. It is true only for errors wrapping
// externalsource ErrAvailability or exactly one of the four httpsfetch
// availability sentinels (ErrTimeout, ErrResolve, ErrTransport,
// ErrResponseRead), and never when ctx is done or the error also classifies as
// a non-availability fetch failure such as HTTP status, TLS, redirect, limits,
// blocked addresses, invalid URLs, or cancellation.
func fetchErrorIsAvailability(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	if isNonAvailabilityHTTPSFetchError(err) {
		return false
	}
	if IsAvailability(err) {
		return true
	}
	return isExactHTTPSAvailabilityError(err)
}

var nonAvailabilityHTTPSFetchErrors = []error{
	httpsfetch.ErrInvalidURL,
	httpsfetch.ErrUnsupportedScheme,
	httpsfetch.ErrForbiddenURL,
	httpsfetch.ErrPathNotAllowed,
	httpsfetch.ErrRedirect,
	httpsfetch.ErrTooLarge,
	httpsfetch.ErrStatus,
	httpsfetch.ErrBlockedAddress,
	httpsfetch.ErrCanceled,
	httpsfetch.ErrTLS,
	httpsfetch.ErrWrite,
	httpsfetch.ErrConfig,
}

func isNonAvailabilityHTTPSFetchError(err error) bool {
	if err == nil {
		return false
	}
	for _, excluded := range nonAvailabilityHTTPSFetchErrors {
		if errors.Is(err, excluded) {
			return true
		}
	}
	return false
}

func isExactHTTPSAvailabilityError(err error) bool {
	if err == nil || isNonAvailabilityHTTPSFetchError(err) {
		return false
	}
	return errors.Is(err, httpsfetch.ErrTimeout) ||
		errors.Is(err, httpsfetch.ErrResolve) ||
		errors.Is(err, httpsfetch.ErrTransport) ||
		errors.Is(err, httpsfetch.ErrResponseRead)
}
