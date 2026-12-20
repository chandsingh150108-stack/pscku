package externalsource

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"pscku/internal/httpsfetch"
)

type adapterFakeResolver struct {
	addrs map[string][]net.IPAddr
	err   error
}

func (r adapterFakeResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.err != nil {
		return nil, r.err
	}
	return r.addrs[host], nil
}

type adapterRoundTripFunc func(*http.Request) (*http.Response, error)

func (f adapterRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func adapterPublicResolver() adapterFakeResolver {
	return adapterFakeResolver{addrs: map[string][]net.IPAddr{
		"example.com": {{IP: net.ParseIP("93.184.216.34")}},
	}}
}

func TestFetchErrorIsAvailabilityMatrix(t *testing.T) {
	active := context.Background()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	availability := []error{
		WrapAvailability(errors.New("cause")),
		fmt.Errorf("wrapped: %w", WrapAvailability(errors.New("cause"))),
		fmt.Errorf("wrapped: %w", httpsfetch.ErrTimeout),
		fmt.Errorf("wrapped: %w", httpsfetch.ErrResolve),
		fmt.Errorf("wrapped: %w", httpsfetch.ErrTransport),
		fmt.Errorf("wrapped: %w", httpsfetch.ErrResponseRead),
	}
	for i, err := range availability {
		if !fetchErrorIsAvailability(active, err) {
			t.Errorf("availability[%d] %v not classified as availability", i, err)
		}
		if fetchErrorIsAvailability(canceled, err) {
			t.Errorf("availability[%d] classified while context canceled", i)
		}
	}

	nonAvailability := []error{
		nil,
		errors.New("plain"),
		httpsfetch.ErrStatus,
		fmt.Errorf("status: %w", httpsfetch.ErrStatus),
		httpsfetch.ErrTLS,
		httpsfetch.ErrRedirect,
		httpsfetch.ErrTooLarge,
		httpsfetch.ErrBlockedAddress,
		httpsfetch.ErrInvalidURL,
		httpsfetch.ErrUnsupportedScheme,
		httpsfetch.ErrForbiddenURL,
		httpsfetch.ErrPathNotAllowed,
		httpsfetch.ErrCanceled,
		httpsfetch.ErrWrite,
		httpsfetch.ErrConfig,
		errors.Join(httpsfetch.ErrTimeout, httpsfetch.ErrStatus),
		errors.Join(httpsfetch.ErrResolve, httpsfetch.ErrTLS),
		WrapAvailability(httpsfetch.ErrStatus),
		WrapAvailability(httpsfetch.ErrTLS),
		errf(CodeVerificationFailed, "", "verify", "example", StageVerify, nil),
	}
	for i, err := range nonAvailability {
		if fetchErrorIsAvailability(active, err) {
			t.Errorf("nonAvailability[%d] %v classified as availability", i, err)
		}
	}
}

func TestNewHTTPSFetcherRejectsOutOfRangeLimitsAndConfigErrorsSafely(t *testing.T) {
	f := NewHTTPSFetcher(httpsfetch.Config{Timeout: -time.Second})
	fetcher, ok := f.(*httpsFetcherAdapter)
	if !ok || fetcher == nil {
		t.Fatalf("NewHTTPSFetcher returned %T", f)
	}
	secretURL := "https://user:secret@example.com/secret-manifest.json?token=bad"
	for _, max := range []int64{0, -1, maxAdapterFetchBytes + 1} {
		_, err := f.Fetch(context.Background(), secretURL, max)
		if err == nil || CodeOf(err) != CodeSourceUnavailable {
			t.Fatalf("maxBytes=%d error = %v, want source.unavailable", max, err)
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "https://") {
			t.Fatalf("limit error leaked URL: %q", err.Error())
		}
	}
	// Valid limit but invalid base config fails before any network use.
	_, err := f.Fetch(context.Background(), secretURL, 1024)
	if err == nil || CodeOf(err) != CodeSourceUnavailable {
		t.Fatalf("config error = %v, want source.unavailable", err)
	}
	if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "https://") {
		t.Fatalf("config error leaked URL: %q", err.Error())
	}
}

func TestNewHTTPSFetcherFetchAndSafeErrorsWithoutNetwork(t *testing.T) {
	body := "hello"
	makeFetcher := func(rt adapterRoundTripFunc) Fetcher {
		client := &http.Client{Transport: rt}
		return NewHTTPSFetcher(httpsfetch.Config{
			Resolver:   adapterPublicResolver(),
			HTTPClient: client,
		})
	}
	okRT := adapterRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Status:        "200 OK",
			Header:        make(http.Header),
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	})
	got, err := makeFetcher(okRT).Fetch(context.Background(), "https://example.com/manifest.json", int64(len(body)))
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(got) != body {
		t.Fatalf("body = %q, want %q", got, body)
	}

	// Size limit maps to ErrTooLarge, which is not availability and must not
	// expose the raw URL or body.
	_, err = makeFetcher(okRT).Fetch(context.Background(), "https://example.com/secret-url", 2)
	if err == nil {
		t.Fatal("oversize fetch succeeded")
	}
	if IsAvailability(err) {
		t.Fatalf("ErrTooLarge classified as availability: %v", err)
	}
	if strings.Contains(err.Error(), "secret-url") || strings.Contains(err.Error(), "https://") {
		t.Fatalf("fetch error leaked raw URL: %q", err.Error())
	}
	if strings.Contains(err.Error(), body) {
		t.Fatalf("fetch error leaked body: %q", err.Error())
	}

	// HTTP status errors are not availability and are safe.
	statusRT := adapterRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusNotFound,
			Status:        "404 Not Found",
			Header:        make(http.Header),
			Body:          io.NopCloser(strings.NewReader("secret response body")),
			ContentLength: 0,
			Request:       req,
		}, nil
	})
	_, err = makeFetcher(statusRT).Fetch(context.Background(), "https://example.com/secret-status", 1024)
	if err == nil || IsAvailability(err) || !errors.Is(err, httpsfetch.ErrStatus) {
		t.Fatalf("status error = %v, want non-availability ErrStatus", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("status error leaked secret text: %q", err.Error())
	}

	// Timeout while the caller context is active is availability.
	timeoutRT := adapterRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, context.DeadlineExceeded
	})
	_, err = makeFetcher(timeoutRT).Fetch(context.Background(), "https://example.com/timeout", 1024)
	if err == nil || !IsAvailability(err) || !errors.Is(err, httpsfetch.ErrTimeout) {
		t.Fatalf("timeout error = %v, want wrapped availability ErrTimeout", err)
	}
	if strings.Contains(err.Error(), "example.com") {
		t.Fatalf("timeout error leaked URL: %q", err.Error())
	}

	// Resolve failures are availability.
	dlFetcher := NewHTTPSFetcher(httpsfetch.Config{
		Resolver: adapterFakeResolver{err: errors.New("dns secret failure")},
	})
	_, err = dlFetcher.Fetch(context.Background(), "https://example.com/resolve", 1024)
	if err == nil || !IsAvailability(err) || !errors.Is(err, httpsfetch.ErrResolve) {
		t.Fatalf("resolve error = %v, want wrapped availability ErrResolve", err)
	}
	if strings.Contains(err.Error(), "dns secret failure") || strings.Contains(err.Error(), "example.com") {
		t.Fatalf("resolve error leaked details: %q", err.Error())
	}

	// Caller cancellation never produces an availability error.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = makeFetcher(okRT).Fetch(ctx, "https://example.com/cancel", 1024)
	if err == nil || IsAvailability(err) || CodeOf(err) != CodeCancelled {
		t.Fatalf("canceled fetch error = %v, want non-availability cancelled", err)
	}
}
