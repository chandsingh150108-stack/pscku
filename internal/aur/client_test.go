package aur

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func strPtr(s string) *string { return &s }

func TestNewDefaults(t *testing.T) {
	c := New("")
	if c.BaseURL != DefaultBaseURL {
		t.Fatalf("BaseURL = %q, want %q", c.BaseURL, DefaultBaseURL)
	}
	if c.HTTPClient == nil || c.HTTPClient.Timeout <= 0 {
		t.Fatalf("HTTPClient = %#v, want non-nil with positive timeout", c.HTTPClient)
	}
	if c.MaxRetries <= 0 {
		t.Errorf("MaxRetries = %d, want > 0", c.MaxRetries)
	}
	if c.RetryDelay <= 0 {
		t.Errorf("RetryDelay = %v, want > 0", c.RetryDelay)
	}

	c = New("  https://example.test/  ")
	if c.BaseURL != "https://example.test" {
		t.Errorf("BaseURL = %q, want trimmed URL", c.BaseURL)
	}
}

func TestSearchEncodingAndDecoding(t *testing.T) {
	type observed struct {
		method   string
		path     string
		rawQuery string
		by       string
		accept   string
	}
	requests := make(chan observed, 1)

	outOfDate := int64(1700000000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- observed{
			method:   r.Method,
			path:     r.URL.Path,
			rawQuery: r.URL.RawQuery,
			by:       r.URL.Query().Get("by"),
			accept:   r.Header.Get("Accept"),
		}
		writeJSONStatus(w, http.StatusOK, rpcEnvelope{
			Version:     5,
			Type:        "search",
			ResultCount: 2,
			Results: []Package{
				{
					ID:             1,
					Name:           "foo+bar",
					PackageBaseID:  2,
					PackageBase:    "foo+bar",
					Version:        "1.2.3-4",
					Description:    "test description",
					URL:            "https://example.test/foo",
					NumVotes:       42,
					Popularity:     1.25,
					OutOfDate:      &outOfDate,
					Maintainer:     strPtr("alice"),
					FirstSubmitted: 1600000000,
					LastModified:   1700000000,
					URLPath:        "/cgit/aur.git/snapshot/foo+bar.tar.gz",
					Depends:        []string{"glibc"},
					MakeDepends:    []string{"go"},
					OptDepends:     []string{"opt"},
					CheckDepends:   []string{"check"},
					Conflicts:      []string{"old"},
					Provides:       []string{"prov"},
					Replaces:       []string{"rep"},
					Groups:         []string{"grp"},
					License:        []string{"MIT"},
					Keywords:       []string{"kw"},
					CoMaintainers:  []string{"bob"},
				},
				{ID: 3, Name: "second"},
			},
		})
	}))
	defer srv.Close()

	c := New(srv.URL)
	pkgs, err := c.Search(context.Background(), "foo+bar")
	if err != nil {
		t.Fatalf("Search returned error: %v", err)
	}

	req := <-requests
	if req.method != http.MethodGet {
		t.Errorf("method = %q, want GET", req.method)
	}
	if req.path != "/rpc/v5/search/foo+bar" {
		t.Errorf("path = %q, want /rpc/v5/search/foo+bar", req.path)
	}
	if req.rawQuery != "by=name-desc" || req.by != "name-desc" {
		t.Errorf("query = %q (by=%q), want by=name-desc", req.rawQuery, req.by)
	}
	if req.accept != "application/json" {
		t.Errorf("Accept = %q, want application/json", req.accept)
	}

	if len(pkgs) != 2 {
		t.Fatalf("got %d packages, want 2", len(pkgs))
	}
	got := pkgs[0]
	if got.ID != 1 || got.Name != "foo+bar" || got.PackageBaseID != 2 || got.PackageBase != "foo+bar" {
		t.Errorf("unexpected identity fields: %+v", got)
	}
	if got.Version != "1.2.3-4" || got.Description != "test description" || got.URL != "https://example.test/foo" {
		t.Errorf("unexpected metadata fields: %+v", got)
	}
	if got.NumVotes != 42 || got.Popularity != 1.25 {
		t.Errorf("unexpected stats: votes=%d popularity=%v", got.NumVotes, got.Popularity)
	}
	if got.OutOfDate == nil || *got.OutOfDate != outOfDate {
		t.Errorf("OutOfDate = %v, want %d", got.OutOfDate, outOfDate)
	}
	if got.Maintainer == nil || *got.Maintainer != "alice" {
		t.Errorf("Maintainer = %v, want alice", got.Maintainer)
	}
	if got.FirstSubmitted != 1600000000 || got.LastModified != 1700000000 {
		t.Errorf("unexpected timestamps: %d %d", got.FirstSubmitted, got.LastModified)
	}
	if got.URLPath != "/cgit/aur.git/snapshot/foo+bar.tar.gz" {
		t.Errorf("URLPath = %q", got.URLPath)
	}
	if !reflect.DeepEqual(got.Depends, []string{"glibc"}) ||
		!reflect.DeepEqual(got.MakeDepends, []string{"go"}) ||
		!reflect.DeepEqual(got.OptDepends, []string{"opt"}) ||
		!reflect.DeepEqual(got.CheckDepends, []string{"check"}) ||
		!reflect.DeepEqual(got.Conflicts, []string{"old"}) ||
		!reflect.DeepEqual(got.Provides, []string{"prov"}) ||
		!reflect.DeepEqual(got.Replaces, []string{"rep"}) ||
		!reflect.DeepEqual(got.Groups, []string{"grp"}) ||
		!reflect.DeepEqual(got.License, []string{"MIT"}) ||
		!reflect.DeepEqual(got.Keywords, []string{"kw"}) ||
		!reflect.DeepEqual(got.CoMaintainers, []string{"bob"}) {
		t.Errorf("dependency/metadata arrays did not round-trip: %+v", got)
	}

	second := pkgs[1]
	if second.ID != 3 || second.Name != "second" || second.OutOfDate != nil || second.Maintainer != nil {
		t.Errorf("unexpected second package: %+v", second)
	}
}

func TestSearchEmptyResults(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSONStatus(w, http.StatusOK, map[string]any{
			"version":     5,
			"type":        "search",
			"resultcount": 0,
			"results":     []Package{},
		})
	}))
	defer srv.Close()

	c := New(srv.URL)
	pkgs, err := c.Search(context.Background(), "nothing")
	if err != nil {
		t.Fatalf("Search returned error: %v", err)
	}
	if pkgs == nil || len(pkgs) != 0 {
		t.Errorf("Search returned %#v, want non-nil empty slice", pkgs)
	}
}

func TestInfoEncoding(t *testing.T) {
	type observed struct {
		path     string
		rawQuery string
		args     []string
	}
	requests := make(chan observed, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		args := append([]string(nil), r.URL.Query()["arg[]"]...)
		requests <- observed{path: r.URL.Path, rawQuery: r.URL.RawQuery, args: args}

		results := make([]Package, len(args))
		for i, name := range args {
			results[i] = Package{ID: i + 1, Name: name}
		}
		writeJSONStatus(w, http.StatusOK, rpcEnvelope{
			Version:     5,
			Type:        "multiinfo",
			ResultCount: len(results),
			Results:     results,
		})
	}))
	defer srv.Close()

	names := []string{"foo+bar@1.0_x-y", "second"}
	c := New(srv.URL)
	pkgs, err := c.Info(context.Background(), names...)
	if err != nil {
		t.Fatalf("Info returned error: %v", err)
	}

	req := <-requests
	if req.path != "/rpc/v5/info" {
		t.Errorf("path = %q, want /rpc/v5/info", req.path)
	}
	if !reflect.DeepEqual(req.args, names) {
		t.Errorf("arg[] = %q, want %q", req.args, names)
	}
	if !strings.Contains(req.rawQuery, "arg%5B%5D=") {
		t.Errorf("raw query %q does not contain encoded arg[] parameter", req.rawQuery)
	}
	if len(pkgs) != len(names) {
		t.Fatalf("got %d packages, want %d", len(pkgs), len(names))
	}
	for i, want := range names {
		if pkgs[i].Name != want {
			t.Errorf("pkgs[%d].Name = %q, want %q", i, pkgs[i].Name, want)
		}
	}
}

func TestInfoBatching(t *testing.T) {
	const total = maxInfoBatch + 5
	names := make([]string, total)
	for i := range names {
		names[i] = fmt.Sprintf("pkg-%03d", i)
	}

	batches := make(chan []string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		args := append([]string(nil), r.URL.Query()["arg[]"]...)
		batches <- args

		results := make([]Package, len(args))
		for i, name := range args {
			results[i] = Package{Name: name}
		}
		writeJSONStatus(w, http.StatusOK, rpcEnvelope{
			Version:     5,
			Type:        "multiinfo",
			ResultCount: len(results),
			Results:     results,
		})
	}))
	defer srv.Close()

	c := New(srv.URL)
	pkgs, err := c.Info(context.Background(), names...)
	if err != nil {
		t.Fatalf("Info returned error: %v", err)
	}

	first := <-batches
	second := <-batches
	if len(first) != maxInfoBatch {
		t.Errorf("first batch has %d names, want %d", len(first), maxInfoBatch)
	}
	if len(second) != 5 {
		t.Errorf("second batch has %d names, want 5", len(second))
	}
	if got := append(append([]string(nil), first...), second...); !reflect.DeepEqual(got, names) {
		t.Errorf("batched names differ from input")
	}
	select {
	case extra := <-batches:
		t.Errorf("unexpected extra batch of %d names", len(extra))
	default:
	}

	if len(pkgs) != total {
		t.Fatalf("got %d packages, want %d", len(pkgs), total)
	}
	for i, pkg := range pkgs {
		if pkg.Name != names[i] {
			t.Fatalf("pkgs[%d].Name = %q, want %q", i, pkg.Name, names[i])
		}
	}
}

func TestValidation(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "unexpected request", http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := New(srv.URL)
	c.MaxRetries = 0
	c.RetryDelay = time.Millisecond

	invalid := []string{
		"",
		" ",
		"foo bar",
		"foo/bar",
		"foo\\bar",
		"foo\nbar",
		"foo\x00bar",
		"foo\x7fbar",
		"../foo",
		"-foo",
		".foo",
		"foo?by=x",
		"foo&bar",
		"foo%2Fbar",
		"pkg;rm",
		"pkg:tag",
		"päckage",
	}
	for _, value := range invalid {
		_, err := c.Search(context.Background(), value)
		if err == nil {
			t.Errorf("Search(%q) succeeded, want validation error", value)
		} else {
			var verr *ValidationError
			if !errors.As(err, &verr) {
				t.Errorf("Search(%q) error = %T (%v), want *ValidationError", value, err, err)
			} else if verr.Field != "query" {
				t.Errorf("Search(%q) error field = %q, want query", value, verr.Field)
			}
		}

		_, err = c.Info(context.Background(), value)
		if err == nil {
			t.Errorf("Info(%q) succeeded, want validation error", value)
		} else {
			var verr *ValidationError
			if !errors.As(err, &verr) {
				t.Errorf("Info(%q) error = %T (%v), want *ValidationError", value, err, err)
			} else if verr.Field != "name" {
				t.Errorf("Info(%q) error field = %q, want name", value, verr.Field)
			}
		}
	}

	for _, value := range []string{
		"a",
		strings.Repeat("a", maxQueryBytes+1),
	} {
		if _, err := c.Search(context.Background(), value); err == nil {
			t.Errorf("Search(%.20q) succeeded, want validation error", value)
		} else {
			var verr *ValidationError
			if !errors.As(err, &verr) || verr.Field != "query" {
				t.Errorf("Search(%.20q) error = %T (%v), want *ValidationError field query", value, err, err)
			}
		}
	}

	if _, err := c.Info(context.Background(), strings.Repeat("a", maxPackageNameBytes+1)); err == nil {
		t.Error("Info(overlong name) succeeded, want validation error")
	} else {
		var verr *ValidationError
		if !errors.As(err, &verr) || verr.Field != "name" {
			t.Errorf("Info(overlong name) error = %T (%v), want *ValidationError field name", err, err)
		}
	}

	// All names must be validated before any network request is made.
	_, err := c.Info(context.Background(), "valid-name", "bad/name")
	var verr *ValidationError
	if !errors.As(err, &verr) {
		t.Fatalf("Info with mixed names error = %T (%v), want *ValidationError", err, err)
	}
	if verr.Field != "name" || verr.Value != "bad/name" {
		t.Errorf("ValidationError = %+v, want field name and value bad/name", verr)
	}

	pkgs, err := c.Info(context.Background())
	if err != nil {
		t.Fatalf("Info() error = %v, want nil", err)
	}
	if pkgs == nil || len(pkgs) != 0 {
		t.Errorf("Info() = %#v, want non-nil empty slice", pkgs)
	}

	if got := hits.Load(); got != 0 {
		t.Errorf("server received %d requests for invalid/empty input, want 0", got)
	}
}

func TestRetryOn429And5xx(t *testing.T) {
	for _, status := range []int{
		http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusServiceUnavailable,
		http.StatusBadGateway,
	} {
		status := status
		t.Run(fmt.Sprintf("status_%d", status), func(t *testing.T) {
			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if attempts.Add(1) == 1 {
					writeJSONStatus(w, status, rpcEnvelope{
						Version: 5,
						Type:    "error",
						Error:   "retry me",
					})
					return
				}
				writeJSONStatus(w, http.StatusOK, rpcEnvelope{
					Version:     5,
					Type:        "search",
					ResultCount: 1,
					Results:     []Package{{Name: "recovered"}},
				})
			}))
			defer srv.Close()

			c := &Client{
				BaseURL:    srv.URL,
				HTTPClient: srv.Client(),
				MaxRetries: 2,
				RetryDelay: time.Millisecond,
			}
			pkgs, err := c.Search(context.Background(), "foo")
			if err != nil {
				t.Fatalf("Search returned error: %v", err)
			}
			if len(pkgs) != 1 || pkgs[0].Name != "recovered" {
				t.Fatalf("Search returned %+v, want recovered package", pkgs)
			}
			if got := attempts.Load(); got != 2 {
				t.Errorf("attempts = %d, want 2", got)
			}
		})
	}
}

func TestRetriesExhausted(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		writeJSONStatus(w, http.StatusServiceUnavailable, rpcEnvelope{
			Version: 5,
			Type:    "error",
			Error:   "upstream unavailable",
		})
	}))
	defer srv.Close()

	c := New(srv.URL)
	c.MaxRetries = 2
	c.RetryDelay = time.Millisecond

	_, err := c.Search(context.Background(), "foo")
	if err == nil {
		t.Fatal("Search succeeded, want error")
	}
	if got := attempts.Load(); got != 3 {
		t.Errorf("attempts = %d, want 3 (initial + 2 retries)", got)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %T (%v), want *APIError", err, err)
	}
	if apiErr.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("StatusCode = %d, want 503", apiErr.StatusCode)
	}
	if apiErr.Type != "error" || apiErr.Message != "upstream unavailable" {
		t.Errorf("APIError = %+v, want type error and message upstream unavailable", apiErr)
	}
}

func TestNonRetryableStatus(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "missing package\n")
	}))
	defer srv.Close()

	c := New(srv.URL)
	c.MaxRetries = 3
	c.RetryDelay = time.Millisecond

	_, err := c.Search(context.Background(), "foo")
	if err == nil {
		t.Fatal("Search succeeded, want error")
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1 (404 must not be retried)", got)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %T (%v), want *APIError", err, err)
	}
	if apiErr.StatusCode != http.StatusNotFound {
		t.Errorf("StatusCode = %d, want 404", apiErr.StatusCode)
	}
	if apiErr.Message != "missing package" {
		t.Errorf("Message = %q, want missing package", apiErr.Message)
	}
}

func TestRPCErrorResponse(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		writeJSONStatus(w, http.StatusOK, rpcEnvelope{
			Version:     5,
			Type:        "error",
			ResultCount: 0,
			Results:     []Package{},
			Error:       "Too many package results.",
		})
	}))
	defer srv.Close()

	c := New(srv.URL)
	c.MaxRetries = 3
	c.RetryDelay = time.Millisecond

	_, err := c.Search(context.Background(), "foo")
	if err == nil {
		t.Fatal("Search succeeded, want error")
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1 (RPC error must not be retried)", got)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %T (%v), want *APIError", err, err)
	}
	if apiErr.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want 200", apiErr.StatusCode)
	}
	if apiErr.Type != "error" {
		t.Errorf("Type = %q, want error", apiErr.Type)
	}
	if apiErr.Message != "Too many package results." {
		t.Errorf("Message = %q, want Too many package results.", apiErr.Message)
	}
}

func TestMalformedJSON(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "not_json", body: "not json"},
		{name: "empty", body: ""},
		{name: "truncated_object", body: `{"version":5,`},
		{name: "truncated_mid_key", body: `{`},
		{name: "null", body: "null"},
		{name: "array", body: "[]"},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if tc.body != "" {
					_, _ = io.WriteString(w, tc.body)
				}
			}))
			defer srv.Close()

			c := New(srv.URL)
			c.MaxRetries = 2
			c.RetryDelay = time.Millisecond

			_, err := c.Search(context.Background(), "foo")
			if err == nil {
				t.Fatal("Search succeeded, want error")
			}
			if got := attempts.Load(); got != 1 {
				t.Errorf("attempts = %d, want 1 (malformed JSON must not be retried)", got)
			}
			var merr *MalformedResponseError
			if !errors.As(err, &merr) {
				t.Fatalf("error = %T (%v), want *MalformedResponseError", err, err)
			}
			if merr.Err == nil {
				t.Errorf("MalformedResponseError.Err is nil, want underlying error")
			}
		})
	}
}

func TestResponseBodyLimit(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat(" ", maxResponseBodyBytes+1)))
	}))
	defer srv.Close()

	c := New(srv.URL)
	c.MaxRetries = 2
	c.RetryDelay = time.Millisecond

	_, err := c.Search(context.Background(), "foo")
	if err == nil {
		t.Fatal("Search succeeded, want response-size error")
	}
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("error = %T (%v), want ErrResponseTooLarge", err, err)
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1 (oversized response must not be retried)", got)
	}
}

func TestTimeout(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer srv.Close()

	c := New(srv.URL)
	c.HTTPClient = &http.Client{Timeout: 100 * time.Millisecond}
	c.MaxRetries = 2
	c.RetryDelay = time.Millisecond

	start := time.Now()
	_, err := c.Search(context.Background(), "foo")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Search succeeded, want timeout error")
	}
	var nerr net.Error
	if !errors.As(err, &nerr) || !nerr.Timeout() {
		t.Fatalf("error = %T (%v), want net.Error with Timeout() true", err, err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("Search took %v, want prompt timeout", elapsed)
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1 (timeout must not be retried)", got)
	}
}

func TestContextCancellation(t *testing.T) {
	t.Run("pre_canceled", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			writeJSONStatus(w, http.StatusOK, rpcEnvelope{Version: 5, Type: "search"})
		}))
		defer srv.Close()

		c := New(srv.URL)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if _, err := c.Search(ctx, "foo"); !errors.Is(err, context.Canceled) {
			t.Errorf("Search error = %v, want context.Canceled", err)
		}
		if _, err := c.Info(ctx, "foo"); !errors.Is(err, context.Canceled) {
			t.Errorf("Info error = %v, want context.Canceled", err)
		}
		if got := hits.Load(); got != 0 {
			t.Errorf("server received %d requests, want 0", got)
		}
	})

	t.Run("during_retry_delay", func(t *testing.T) {
		var attempts atomic.Int32
		started := make(chan struct{}, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			writeJSONStatus(w, http.StatusServiceUnavailable, rpcEnvelope{
				Version: 5,
				Type:    "error",
				Error:   "retry later",
			})
			select {
			case started <- struct{}{}:
			default:
			}
		}))
		defer srv.Close()

		c := New(srv.URL)
		c.MaxRetries = 5
		c.RetryDelay = 5 * time.Second

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-started:
				cancel()
			case <-time.After(2 * time.Second):
			}
		}()

		start := time.Now()
		_, err := c.Search(ctx, "foo")
		elapsed := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %T (%v), want context.Canceled", err, err)
		}
		if elapsed > time.Second {
			t.Errorf("Search took %v, want prompt cancellation during retry delay", elapsed)
		}
		if got := attempts.Load(); got != 1 {
			t.Errorf("attempts = %d, want 1", got)
		}
	})

	t.Run("deadline_during_retry_delay", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			writeJSONStatus(w, http.StatusServiceUnavailable, rpcEnvelope{
				Version: 5,
				Type:    "error",
				Error:   "retry later",
			})
		}))
		defer srv.Close()

		c := New(srv.URL)
		c.MaxRetries = 5
		c.RetryDelay = 5 * time.Second

		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := c.Search(ctx, "foo")
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error = %T (%v), want context.DeadlineExceeded", err, err)
		}
		if elapsed > time.Second {
			t.Errorf("Search took %v, want prompt deadline during retry delay", elapsed)
		}
		if got := attempts.Load(); got != 1 {
			t.Errorf("attempts = %d, want 1", got)
		}
	})

	t.Run("in_flight_request", func(t *testing.T) {
		started := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-r.Context().Done()
		}))
		defer srv.Close()

		c := New(srv.URL)
		c.HTTPClient = &http.Client{Timeout: 5 * time.Second}
		c.MaxRetries = 2
		c.RetryDelay = time.Millisecond

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-started:
				cancel()
			case <-time.After(2 * time.Second):
			}
		}()

		start := time.Now()
		_, err := c.Search(ctx, "foo")
		elapsed := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %T (%v), want context.Canceled", err, err)
		}
		if elapsed > time.Second {
			t.Errorf("Search took %v, want prompt in-flight cancellation", elapsed)
		}
	})
}

func TestInfoDeduplicatesNames(t *testing.T) {
	requests := make(chan []string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		args := append([]string(nil), r.URL.Query()["arg[]"]...)
		requests <- args
		results := make([]Package, len(args))
		for i, name := range args {
			results[i] = Package{Name: name}
		}
		writeJSONStatus(w, http.StatusOK, rpcEnvelope{
			Version:     5,
			Type:        "multiinfo",
			ResultCount: len(results),
			Results:     results,
		})
	}))
	defer srv.Close()

	c := New(srv.URL)
	pkgs, err := c.Info(context.Background(), "foo", "bar", "foo", "baz", "bar")
	if err != nil {
		t.Fatalf("Info returned error: %v", err)
	}
	if got := <-requests; !reflect.DeepEqual(got, []string{"foo", "bar", "baz"}) {
		t.Errorf("arg[] = %q, want deduplicated [foo bar baz]", got)
	}
	select {
	case extra := <-requests:
		t.Errorf("unexpected extra request: %q", extra)
	default:
	}
	if len(pkgs) != 3 {
		t.Fatalf("got %d packages, want 3", len(pkgs))
	}
	for i, want := range []string{"foo", "bar", "baz"} {
		if pkgs[i].Name != want {
			t.Errorf("pkgs[%d].Name = %q, want %q", i, pkgs[i].Name, want)
		}
	}
}

func TestInfoBatchURLBound(t *testing.T) {
	const total = 60
	names := make([]string, total)
	for i := range names {
		names[i] = fmt.Sprintf("p%02d", i) + strings.Repeat("a", 200)
	}

	type observation struct {
		args   []string
		uriLen int
	}
	requests := make(chan observation, total)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		args := append([]string(nil), r.URL.Query()["arg[]"]...)
		requests <- observation{args: args, uriLen: len(r.URL.RequestURI())}
		results := make([]Package, len(args))
		for i, name := range args {
			results[i] = Package{Name: name}
		}
		writeJSONStatus(w, http.StatusOK, rpcEnvelope{
			Version:     5,
			Type:        "multiinfo",
			ResultCount: len(results),
			Results:     results,
		})
	}))
	defer srv.Close()

	c := New(srv.URL)
	pkgs, err := c.Info(context.Background(), names...)
	if err != nil {
		t.Fatalf("Info returned error: %v", err)
	}
	if len(pkgs) != total {
		t.Fatalf("got %d packages, want %d", len(pkgs), total)
	}

	var gotNames []string
	batches := 0
	for {
		select {
		case obs := <-requests:
			batches++
			if len(obs.args) == 0 || len(obs.args) > maxInfoBatch {
				t.Errorf("batch has %d names, want 1..%d", len(obs.args), maxInfoBatch)
			}
			if obs.uriLen > maxInfoRequestURLBytes {
				t.Errorf("request URI length = %d, want <= %d", obs.uriLen, maxInfoRequestURLBytes)
			}
			gotNames = append(gotNames, obs.args...)
		default:
			if batches == 0 {
				t.Fatal("server received no requests")
			}
			if batches < 2 {
				t.Errorf("got %d batch(es), want multiple batches for long names", batches)
			}
			if !reflect.DeepEqual(gotNames, names) {
				t.Errorf("batched names differ from input")
			}
			for i, pkg := range pkgs {
				if pkg.Name != names[i] {
					t.Fatalf("pkgs[%d].Name = %q, want %q", i, pkg.Name, names[i])
				}
			}
			return
		}
	}
}

func TestPackageDecodeTolerantFields(t *testing.T) {
	body := `{"version":5,"type":"search","resultcount":2,"results":[` +
		`{"ID":1,"Name":"string-ts","Description":null,"URL":null,"URLPath":null,"OutOfDate":"1700000000","Maintainer":null,"Submitter":"bob"},` +
		`{"ID":2,"Name":"number-ts","OutOfDate":1700000001,"Submitter":null}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()

	c := New(srv.URL)
	pkgs, err := c.Search(context.Background(), "foo")
	if err != nil {
		t.Fatalf("Search returned error: %v", err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("got %d packages, want 2", len(pkgs))
	}
	first := pkgs[0]
	if first.OutOfDate == nil || *first.OutOfDate != 1700000000 {
		t.Errorf("first.OutOfDate = %v, want 1700000000", first.OutOfDate)
	}
	if first.Submitter == nil || *first.Submitter != "bob" {
		t.Errorf("first.Submitter = %v, want bob", first.Submitter)
	}
	if first.Maintainer != nil {
		t.Errorf("first.Maintainer = %v, want nil", first.Maintainer)
	}
	if first.Description != "" || first.URL != "" || first.URLPath != "" {
		t.Errorf("null string fields decoded to %q %q %q, want empty strings", first.Description, first.URL, first.URLPath)
	}
	second := pkgs[1]
	if second.OutOfDate == nil || *second.OutOfDate != 1700000001 {
		t.Errorf("second.OutOfDate = %v, want 1700000001", second.OutOfDate)
	}
	if second.Submitter != nil {
		t.Errorf("second.Submitter = %v, want nil", second.Submitter)
	}
}

func TestInvalidOutOfDateIsMalformed(t *testing.T) {
	for _, value := range []string{`{"nested":1}`, `"not-a-timestamp"`, `true`} {
		value := value
		t.Run(value, func(t *testing.T) {
			body := `{"version":5,"type":"search","resultcount":1,"results":[{"Name":"bad","OutOfDate":` + value + `}]}`
			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, body)
			}))
			defer srv.Close()

			c := New(srv.URL)
			c.MaxRetries = 2
			c.RetryDelay = time.Millisecond
			_, err := c.Search(context.Background(), "foo")
			var merr *MalformedResponseError
			if !errors.As(err, &merr) {
				t.Fatalf("error = %T (%v), want *MalformedResponseError", err, err)
			}
			if got := attempts.Load(); got != 1 {
				t.Errorf("attempts = %d, want 1", got)
			}
		})
	}
}

func TestEnvelopeValidation(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "wrong_version", body: `{"version":4,"type":"search","results":[]}`},
		{name: "missing_version", body: `{"type":"search","results":[]}`},
		{name: "wrong_type", body: `{"version":5,"type":"multiinfo","results":[]}`},
		{name: "missing_type", body: `{"version":5,"results":[]}`},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()

			c := New(srv.URL)
			c.MaxRetries = 2
			c.RetryDelay = time.Millisecond
			_, err := c.Search(context.Background(), "foo")
			var merr *MalformedResponseError
			if !errors.As(err, &merr) {
				t.Fatalf("error = %T (%v), want *MalformedResponseError", err, err)
			}
			if got := attempts.Load(); got != 1 {
				t.Errorf("attempts = %d, want 1", got)
			}
		})
	}

	t.Run("info_wrong_type", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"version":5,"type":"search","results":[]}`)
		}))
		defer srv.Close()

		c := New(srv.URL)
		_, err := c.Info(context.Background(), "foo")
		var merr *MalformedResponseError
		if !errors.As(err, &merr) {
			t.Fatalf("error = %T (%v), want *MalformedResponseError", err, err)
		}
	})
}

func TestSearchResultLimit(t *testing.T) {
	t.Run("result_entries_over_limit", func(t *testing.T) {
		results := make([]Package, maxSearchResults+1)
		for i := range results {
			results[i] = Package{ID: i, Name: fmt.Sprintf("p%d", i)}
		}
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			writeJSONStatus(w, http.StatusOK, rpcEnvelope{
				Version:     5,
				Type:        "search",
				ResultCount: len(results),
				Results:     results,
			})
		}))
		defer srv.Close()

		c := New(srv.URL)
		c.MaxRetries = 2
		c.RetryDelay = time.Millisecond
		_, err := c.Search(context.Background(), "foo")
		var lerr *ResultLimitError
		if !errors.As(err, &lerr) {
			t.Fatalf("error = %T (%v), want *ResultLimitError", err, err)
		}
		if lerr.Limit != maxSearchResults || lerr.Count != maxSearchResults+1 {
			t.Errorf("ResultLimitError = %+v, want limit %d count %d", lerr, maxSearchResults, maxSearchResults+1)
		}
		if got := attempts.Load(); got != 1 {
			t.Errorf("attempts = %d, want 1", got)
		}
	})

	t.Run("reported_count_over_limit", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSONStatus(w, http.StatusOK, rpcEnvelope{
				Version:     5,
				Type:        "search",
				ResultCount: maxSearchResults + 1,
				Results:     []Package{},
			})
		}))
		defer srv.Close()

		c := New(srv.URL)
		_, err := c.Search(context.Background(), "foo")
		var lerr *ResultLimitError
		if !errors.As(err, &lerr) {
			t.Fatalf("error = %T (%v), want *ResultLimitError", err, err)
		}
		if lerr.Count != maxSearchResults+1 {
			t.Errorf("Count = %d, want %d", lerr.Count, maxSearchResults+1)
		}
	})

	t.Run("at_limit_succeeds", func(t *testing.T) {
		results := make([]Package, maxSearchResults)
		for i := range results {
			results[i] = Package{ID: i, Name: fmt.Sprintf("p%d", i)}
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSONStatus(w, http.StatusOK, rpcEnvelope{
				Version:     5,
				Type:        "search",
				ResultCount: len(results),
				Results:     results,
			})
		}))
		defer srv.Close()

		c := New(srv.URL)
		pkgs, err := c.Search(context.Background(), "foo")
		if err != nil {
			t.Fatalf("Search returned error: %v", err)
		}
		if len(pkgs) != maxSearchResults {
			t.Errorf("got %d packages, want %d", len(pkgs), maxSearchResults)
		}
	})
}

func TestPackageNameBoundaryGrammar(t *testing.T) {
	valid := []string{
		"a",
		"A",
		"@scope",
		"_under",
		"+plus",
		"Mixed-Case.123_+@",
		strings.Repeat("a", maxPackageNameBytes),
	}
	for _, name := range valid {
		if err := validatePackageName(name); err != nil {
			t.Errorf("validatePackageName(%q) = %v, want nil", name, err)
		}
	}
	invalid := []string{
		".dot",
		"-dash",
		"a/b",
		"a b",
		"a\x00b",
		strings.Repeat("a", maxPackageNameBytes+1),
	}
	for _, name := range invalid {
		if err := validatePackageName(name); err == nil {
			t.Errorf("validatePackageName(%q) = nil, want error", name)
		}
	}

	validQueries := []string{
		"ab",
		"AB",
		"@x",
		"_x",
		"+x",
		strings.Repeat("a", maxQueryBytes),
	}
	for _, q := range validQueries {
		if err := validateQuery(q); err != nil {
			t.Errorf("validateQuery(%q) = %v, want nil", q, err)
		}
	}
	invalidQueries := []string{
		"",
		"a",
		".ab",
		"-ab",
		"ab/cd",
		"ab\ncd",
		strings.Repeat("a", maxQueryBytes+1),
	}
	for _, q := range invalidQueries {
		if err := validateQuery(q); err == nil {
			t.Errorf("validateQuery(%q) = nil, want error", q)
		}
	}
}
