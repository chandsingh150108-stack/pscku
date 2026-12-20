package httpsfetch_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pscku/internal/externalsource"
	hf "pscku/internal/httpsfetch"
)

// v02ContractResolver is an offline Resolver with optional blocking and error behavior.
type v02ContractResolver struct {
	mu    sync.Mutex
	addrs map[string][]net.IPAddr
	err   error
	wait  bool
	calls int
}

func (r *v02ContractResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	r.calls++
	err := r.err
	wait := r.wait
	addrs := append([]net.IPAddr(nil), r.addrs[strings.ToLower(host)]...)
	r.mu.Unlock()
	if wait {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return addrs, nil
}

func (r *v02ContractResolver) Calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func v02ContractPublicResolver() *v02ContractResolver {
	return &v02ContractResolver{addrs: map[string][]net.IPAddr{
		"example.com":   {{IP: net.ParseIP("93.184.216.34")}},
		"other.example": {{IP: net.ParseIP("93.184.216.34")}},
		"wrong.example": {{IP: net.ParseIP("93.184.216.34")}},
	}}
}

// v02ContractDialer records pinned dial targets and maps them to a local test listener.
type v02ContractDialer struct {
	mu        sync.Mutex
	localAddr string
	err       error
	targets   []string
}

func (d *v02ContractDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.targets = append(d.targets, addr)
	err := d.err
	local := d.localAddr
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, local)
}

func (d *v02ContractDialer) Targets() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.targets...)
}

// v02ContractRoundTripFunc adapts a function to http.RoundTripper.
type v02ContractRoundTripFunc func(*http.Request) (*http.Response, error)

func (f v02ContractRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func v02ContractNewFetcher(t *testing.T, cfg hf.Config) *hf.Fetcher {
	t.Helper()
	f, err := hf.New(cfg)
	if err != nil {
		t.Fatalf("hf.New: %v", err)
	}
	return f
}

func v02ContractFetcherForServer(t *testing.T, srv *httptest.Server, mutate func(*hf.Config)) (*hf.Fetcher, *v02ContractDialer) {
	t.Helper()
	dial := &v02ContractDialer{localAddr: srv.Listener.Addr().String()}
	cfg := hf.Config{
		Resolver:    v02ContractPublicResolver(),
		DialContext: dial.DialContext,
		HTTPClient:  srv.Client(),
		Timeout:     5 * time.Second,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	return v02ContractNewFetcher(t, cfg), dial
}

func v02ContractOKResponse(req *http.Request, body string) *http.Response {
	return &http.Response{
		StatusCode:    http.StatusOK,
		Status:        "200 OK",
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

type v02ContractTrackingBody struct {
	reader     io.Reader
	readCalls  atomic.Int64
	closeCalls atomic.Int32
}

func (b *v02ContractTrackingBody) Read(p []byte) (int, error) {
	b.readCalls.Add(1)
	if b.reader == nil {
		return 0, io.EOF
	}
	return b.reader.Read(p)
}

func (b *v02ContractTrackingBody) Close() error {
	b.closeCalls.Add(1)
	return nil
}

type v02ContractChunkReader struct {
	chunks [][]byte
	idx    int
	off    int
}

func (r *v02ContractChunkReader) Read(p []byte) (int, error) {
	for r.idx < len(r.chunks) && len(r.chunks[r.idx]) == 0 {
		r.idx++
	}
	if r.idx >= len(r.chunks) {
		return 0, io.EOF
	}
	n := copy(p, r.chunks[r.idx][r.off:])
	r.off += n
	if r.off == len(r.chunks[r.idx]) {
		r.idx++
		r.off = 0
	}
	return n, nil
}

type v02ContractErrReader struct {
	err error
}

func (r v02ContractErrReader) Read([]byte) (int, error) { return 0, r.err }

type v02ContractEmptyReader struct{}

func (v02ContractEmptyReader) Read([]byte) (int, error) { return 0, nil }

type v02ContractErrWriter struct {
	err error
}

func (w v02ContractErrWriter) Write([]byte) (int, error) { return 0, w.err }

type v02ContractShortWriter struct {
	limit int
	wrote int
	err   error
}

func (w *v02ContractShortWriter) Write(p []byte) (int, error) {
	remaining := w.limit - w.wrote
	if remaining <= 0 {
		return 0, w.err
	}
	n := len(p)
	if n > remaining {
		n = remaining
	}
	w.wrote += n
	if n < len(p) {
		return n, w.err
	}
	return n, nil
}

type v02ContractNetError struct {
	timeout bool
}

func (e v02ContractNetError) Error() string   { return "secret transport net error detail" }
func (e v02ContractNetError) Timeout() bool   { return e.timeout }
func (e v02ContractNetError) Temporary() bool { return false }

// v02ContractStallingBody yields its first payload once and then blocks until
// Close is called, allowing partial-output timeout and cancellation checks.
type v02ContractStallingBody struct {
	first      []byte
	sent       bool
	started    chan struct{}
	closed     chan struct{}
	startOnce  sync.Once
	closeOnce  sync.Once
	closeCalls atomic.Int32
}

func newV02ContractStallingBody(first string) *v02ContractStallingBody {
	return &v02ContractStallingBody{
		first:   []byte(first),
		started: make(chan struct{}),
		closed:  make(chan struct{}),
	}
}

func (b *v02ContractStallingBody) Read(p []byte) (int, error) {
	if !b.sent {
		b.sent = true
		return copy(p, b.first), nil
	}
	b.startOnce.Do(func() { close(b.started) })
	<-b.closed
	return 0, io.ErrClosedPipe
}

func (b *v02ContractStallingBody) Close() error {
	b.closeCalls.Add(1)
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

func v02ContractChunkedStrings(total, chunk int) [][]byte {
	chunks := make([][]byte, 0, (total+chunk-1)/chunk)
	for left := total; left > 0; left -= chunk {
		n := chunk
		if n > left {
			n = left
		}
		chunks = append(chunks, bytes.Repeat([]byte("a"), n))
	}
	return chunks
}

func TestV02ContractBodySizeBoundariesAndChunkedStreams(t *testing.T) {
	t.Run("fake exact and over boundaries", func(t *testing.T) {
		for _, max := range []int64{1, 7, 32, 4096} {
			max := max
			t.Run(fmt.Sprintf("max_%d", max), func(t *testing.T) {
				exact := strings.Repeat("a", int(max))

				body := &v02ContractTrackingBody{reader: strings.NewReader(exact)}
				rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode:    http.StatusOK,
						Header:        make(http.Header),
						Body:          body,
						ContentLength: -1, // streamed/chunked response
						Request:       req,
					}, nil
				})
				f := v02ContractNewFetcher(t, hf.Config{
					MaxBytes:   max,
					HTTPClient: &http.Client{Transport: rt},
				})
				got, err := f.Fetch(context.Background(), "https://93.184.216.34/file")
				if err != nil {
					t.Fatalf("exact boundary Fetch: %v", err)
				}
				if string(got) != exact {
					t.Fatalf("exact boundary body len=%d, want %d", len(got), len(exact))
				}
				if body.closeCalls.Load() < 1 {
					t.Fatal("exact boundary response body was not closed")
				}

				// Actual body is N+1 bytes despite Content-Length claiming N.
				// Deliver it in small chunks so the cap is reached before the
				// final byte and verify the error is reported rather than truncated.
				chunks := v02ContractChunkedStrings(int(max), 3)
				chunks = append(chunks, []byte("b"))
				overBody := &v02ContractTrackingBody{reader: &v02ContractChunkReader{chunks: chunks}}
				overRT := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode:    http.StatusOK,
						Header:        make(http.Header),
						Body:          overBody,
						ContentLength: max, // lying, too small
						Request:       req,
					}, nil
				})
				overFetcher := v02ContractNewFetcher(t, hf.Config{
					MaxBytes:   max,
					HTTPClient: &http.Client{Transport: overRT},
				})
				got, err = overFetcher.Fetch(context.Background(), "https://93.184.216.34/secret-path")
				if !errors.Is(err, hf.ErrTooLarge) {
					t.Fatalf("lying Content-Length oversize err = %v, want ErrTooLarge", err)
				}
				if got != nil {
					t.Fatalf("oversize Fetch returned %d truncated bytes, want nil body", len(got))
				}
				if overBody.closeCalls.Load() < 1 {
					t.Fatal("oversize response body was not closed")
				}
				if strings.Contains(err.Error(), "secret-path") || strings.Contains(err.Error(), "example.com") {
					t.Fatalf("oversize error leaked URL: %q", err.Error())
				}

				// FetchTo may expose bytes written before the cap was crossed, but
				// must return ErrTooLarge and never write more than max bytes.
				chunks2 := v02ContractChunkedStrings(int(max), 3)
				chunks2 = append(chunks2, []byte("b"))
				streamBody := &v02ContractTrackingBody{reader: &v02ContractChunkReader{chunks: chunks2}}
				streamRT := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode:    http.StatusOK,
						Header:        make(http.Header),
						Body:          streamBody,
						ContentLength: -1,
						Request:       req,
					}, nil
				})
				streamFetcher := v02ContractNewFetcher(t, hf.Config{
					MaxBytes:   max,
					HTTPClient: &http.Client{Transport: streamRT},
				})
				var dst bytes.Buffer
				n, err := streamFetcher.FetchTo(context.Background(), "https://93.184.216.34/file", &dst)
				if !errors.Is(err, hf.ErrTooLarge) {
					t.Fatalf("streaming oversize FetchTo err = %v, want ErrTooLarge", err)
				}
				if n != max || int64(dst.Len()) != max || dst.String() != exact {
					t.Fatalf("streaming oversize FetchTo n=%d dst=%d, want %d bytes and ErrTooLarge", n, dst.Len(), max)
				}
				if streamBody.closeCalls.Load() < 1 {
					t.Fatal("streaming oversize response body was not closed")
				}
			})
		}

		t.Run("declared length over cap is rejected without reading or truncating", func(t *testing.T) {
			body := &v02ContractTrackingBody{reader: strings.NewReader("must-not-be-read-secret")}
			rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    http.StatusOK,
					Header:        make(http.Header),
					Body:          body,
					ContentLength: 9,
					Request:       req,
				}, nil
			})
			f := v02ContractNewFetcher(t, hf.Config{
				MaxBytes:   8,
				HTTPClient: &http.Client{Transport: rt},
			})
			got, err := f.Fetch(context.Background(), "https://93.184.216.34/file")
			if !errors.Is(err, hf.ErrTooLarge) {
				t.Fatalf("err = %v, want ErrTooLarge", err)
			}
			if got != nil {
				t.Fatalf("returned %d body bytes after declared oversized Content-Length", len(got))
			}
			if body.readCalls.Load() != 0 {
				t.Fatalf("body read %d times despite declared oversized Content-Length", body.readCalls.Load())
			}
			if body.closeCalls.Load() < 1 {
				t.Fatal("declared oversized response body was not closed")
			}
			if strings.Contains(err.Error(), "must-not-be-read-secret") {
				t.Fatalf("oversize error leaked body: %v", err)
			}
		})
	})

	t.Run("real TLS chunked streams", func(t *testing.T) {
		const limit = 64
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flusher, ok := w.(http.Flusher)
			if !ok {
				t.Error("response writer is not flushable")
				return
			}
			w.WriteHeader(http.StatusOK)
			total := limit
			if r.URL.Path == "/over" {
				total = limit + 1
			}
			for off := 0; off < total; off += 7 {
				n := 7
				if off+n > total {
					n = total - off
				}
				_, _ = w.Write(bytes.Repeat([]byte("a"), n))
				flusher.Flush()
			}
		}))
		defer srv.Close()

		f, dial := v02ContractFetcherForServer(t, srv, func(cfg *hf.Config) {
			cfg.MaxBytes = limit
		})
		got, err := f.Fetch(context.Background(), "https://example.com/exact")
		if err != nil {
			t.Fatalf("chunked exact Fetch: %v", err)
		}
		if len(got) != limit || string(got) != strings.Repeat("a", limit) {
			t.Fatalf("chunked exact body len=%d, want %d", len(got), limit)
		}

		var exactDst bytes.Buffer
		n, err := f.FetchTo(context.Background(), "https://example.com/exact", &exactDst)
		if err != nil {
			t.Fatalf("chunked exact FetchTo: %v", err)
		}
		if n != limit || exactDst.Len() != limit {
			t.Fatalf("chunked exact FetchTo n=%d dst=%d, want %d", n, exactDst.Len(), limit)
		}

		got, err = f.Fetch(context.Background(), "https://example.com/over")
		if !errors.Is(err, hf.ErrTooLarge) {
			t.Fatalf("chunked oversize Fetch err = %v, want ErrTooLarge", err)
		}
		if got != nil {
			t.Fatalf("chunked oversize Fetch returned %d bytes, want nil", len(got))
		}
		if strings.Contains(err.Error(), "/over") || strings.Contains(err.Error(), "example.com") {
			t.Fatalf("chunked oversize error leaked URL: %v", err)
		}

		var overDst bytes.Buffer
		n, err = f.FetchTo(context.Background(), "https://example.com/over", &overDst)
		if !errors.Is(err, hf.ErrTooLarge) {
			t.Fatalf("chunked oversize FetchTo err = %v, want ErrTooLarge", err)
		}
		if n < 0 || n > limit || int64(overDst.Len()) != n {
			t.Fatalf("chunked oversize FetchTo n=%d dst=%d, want 0<=n<=%d and dst==n", n, overDst.Len(), limit)
		}
		if overDst.Len() > 0 && overDst.String() != strings.Repeat("a", overDst.Len()) {
			t.Fatalf("chunked oversize FetchTo wrote unexpected bytes")
		}
		targets := dial.Targets()
		if len(targets) != 4 {
			t.Fatalf("dial targets = %v, want 4 pinned requests", targets)
		}
		for _, target := range targets {
			if target != "93.184.216.34:443" {
				t.Fatalf("dial target = %q, want pinned public address:443", target)
			}
		}
	})
}

func TestV02ContractErrorBodiesNotTruncatedAndBounded(t *testing.T) {
	t.Run("partial body then read error reports ErrResponseRead", func(t *testing.T) {
		body := &v02ContractTrackingBody{reader: io.MultiReader(
			strings.NewReader("part"),
			v02ContractErrReader{err: errors.New("secret read detail")},
		)}
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        make(http.Header),
				Body:          body,
				ContentLength: -1,
				Request:       req,
			}, nil
		})
		f := v02ContractNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: rt}})
		var dst bytes.Buffer
		n, err := f.FetchTo(context.Background(), "https://93.184.216.34/file", &dst)
		if !errors.Is(err, hf.ErrResponseRead) {
			t.Fatalf("err = %v, want ErrResponseRead", err)
		}
		if n != 4 || dst.String() != "part" {
			t.Fatalf("partial read result n=%d dst=%q, want 4/part", n, dst.String())
		}
		if body.closeCalls.Load() < 1 {
			t.Fatal("partially read response body was not closed")
		}
		if strings.Contains(err.Error(), "secret read detail") {
			t.Fatalf("read error leaked detail: %v", err)
		}

		body2 := &v02ContractTrackingBody{reader: io.MultiReader(
			strings.NewReader("part"),
			v02ContractErrReader{err: errors.New("secret read detail")},
		)}
		rt2 := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        make(http.Header),
				Body:          body2,
				ContentLength: -1,
				Request:       req,
			}, nil
		})
		f2 := v02ContractNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: rt2}})
		got, err := f2.Fetch(context.Background(), "https://93.184.216.34/secret-path")
		if !errors.Is(err, hf.ErrResponseRead) {
			t.Fatalf("Fetch err = %v, want ErrResponseRead", err)
		}
		if got != nil {
			t.Fatalf("Fetch returned %d partial bytes alongside read error", len(got))
		}
		if body2.closeCalls.Load() < 1 {
			t.Fatal("Fetch did not close body on read error")
		}
	})

	t.Run("short destination write reports ErrWrite and close", func(t *testing.T) {
		body := &v02ContractTrackingBody{reader: strings.NewReader("abcdef")}
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        make(http.Header),
				Body:          body,
				ContentLength: 6,
				Request:       req,
			}, nil
		})
		f := v02ContractNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: rt}})
		w := &v02ContractShortWriter{limit: 2, err: errors.New("secret disk failure")}
		n, err := f.FetchTo(context.Background(), "https://93.184.216.34/secret-path", w)
		if !errors.Is(err, hf.ErrWrite) {
			t.Fatalf("err = %v, want ErrWrite", err)
		}
		if n != 2 || w.wrote != 2 {
			t.Fatalf("written n=%d writer=%d, want 2", n, w.wrote)
		}
		if body.closeCalls.Load() < 1 {
			t.Fatal("response body not closed after write error")
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "abcdef") {
			t.Fatalf("write error leaked detail/body: %v", err)
		}
	})

	t.Run("empty reads are bounded", func(t *testing.T) {
		body := &v02ContractTrackingBody{reader: v02ContractEmptyReader{}}
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        make(http.Header),
				Body:          body,
				ContentLength: -1,
				Request:       req,
			}, nil
		})
		f := v02ContractNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: rt}})
		start := time.Now()
		_, err := f.Fetch(context.Background(), "https://93.184.216.34/file")
		if !errors.Is(err, hf.ErrResponseRead) {
			t.Fatalf("err = %v, want ErrResponseRead", err)
		}
		if body.readCalls.Load() < 100 || body.readCalls.Load() > 102 {
			t.Fatalf("empty reader read calls = %d, want bounded around 101", body.readCalls.Load())
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("empty read protection took %v", elapsed)
		}
		if body.closeCalls.Load() < 1 {
			t.Fatal("response body not closed after empty-read bound")
		}
	})
}

func TestV02ContractTimeoutCancelResolveAndTransportClassification(t *testing.T) {
	t.Run("resolve timeout classified as timeout", func(t *testing.T) {
		res := &v02ContractResolver{wait: true}
		var rtCalled atomic.Bool
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			rtCalled.Store(true)
			return v02ContractOKResponse(req, "ok"), nil
		})
		f := v02ContractNewFetcher(t, hf.Config{
			Resolver:       res,
			ResolveTimeout: 25 * time.Millisecond,
			Timeout:        time.Second,
			HTTPClient:     &http.Client{Transport: rt},
		})
		start := time.Now()
		_, err := f.Fetch(context.Background(), "https://example.com/file")
		if !errors.Is(err, hf.ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want ErrTimeout/DeadlineExceeded", err)
		}
		if errors.Is(err, hf.ErrResolve) || errors.Is(err, hf.ErrTransport) {
			t.Fatalf("resolve timeout misclassified: %v", err)
		}
		if res.Calls() != 1 || rtCalled.Load() {
			t.Fatalf("resolver calls=%d transportCalled=%v, want 1/false", res.Calls(), rtCalled.Load())
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("resolve timeout took %v", elapsed)
		}
	})

	t.Run("resolve error classified as ErrResolve", func(t *testing.T) {
		dnsErr := &net.DNSError{Err: "no such host secret detail", Name: "secret.example"}
		res := &v02ContractResolver{err: dnsErr}
		f := v02ContractNewFetcher(t, hf.Config{
			Resolver: res,
			HTTPClient: &http.Client{Transport: v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				t.Fatal("transport called after resolve failure")
				return nil, nil
			})},
		})
		_, err := f.Fetch(context.Background(), "https://example.com/file")
		if !errors.Is(err, hf.ErrResolve) {
			t.Fatalf("err = %v, want ErrResolve", err)
		}
		if errors.Is(err, hf.ErrTransport) || errors.Is(err, hf.ErrTimeout) || errors.Is(err, hf.ErrBlockedAddress) {
			t.Fatalf("resolve error also matched another class: %v", err)
		}
		var gotDNS *net.DNSError
		if !errors.As(err, &gotDNS) {
			t.Fatalf("error does not preserve DNS cause: %v", err)
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "example.com") {
			t.Fatalf("resolve error leaked details: %q", err.Error())
		}
	})

	t.Run("cancel during round trip classified as canceled", func(t *testing.T) {
		started := make(chan struct{})
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			close(started)
			<-req.Context().Done()
			return nil, req.Context().Err()
		})
		f := v02ContractNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: rt}})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := f.Fetch(ctx, "https://93.184.216.34/file")
			done <- err
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("round trip did not start")
		}
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, hf.ErrCanceled) || !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want ErrCanceled/Canceled", err)
			}
			if errors.Is(err, hf.ErrTimeout) {
				t.Fatalf("canceled request also matched ErrTimeout: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Fetch did not return after cancellation")
		}
	})

	t.Run("round trip error classification matrix", func(t *testing.T) {
		cases := []struct {
			name   string
			rtErr  error
			want   []error
			forbid []error
		}{
			{
				name:   "generic transport",
				rtErr:  errors.New("transport secret detail"),
				want:   []error{hf.ErrTransport},
				forbid: []error{hf.ErrTLS, hf.ErrResolve, hf.ErrTimeout, hf.ErrCanceled},
			},
			{
				name:   "net timeout",
				rtErr:  v02ContractNetError{timeout: true},
				want:   []error{hf.ErrTimeout, context.DeadlineExceeded},
				forbid: []error{hf.ErrTransport, hf.ErrResolve},
			},
			{
				name:   "deadline exceeded",
				rtErr:  context.DeadlineExceeded,
				want:   []error{hf.ErrTimeout, context.DeadlineExceeded},
				forbid: []error{hf.ErrTransport, hf.ErrCanceled},
			},
			{
				name:   "canceled error while context active",
				rtErr:  context.Canceled,
				want:   []error{hf.ErrCanceled, context.Canceled},
				forbid: []error{hf.ErrTimeout, hf.ErrTransport},
			},
			{
				name:   "dns error from transport",
				rtErr:  &net.DNSError{Err: "dial dns secret detail"},
				want:   []error{hf.ErrResolve},
				forbid: []error{hf.ErrTransport, hf.ErrTLS},
			},
			{
				name:   "x509 unknown authority",
				rtErr:  x509.UnknownAuthorityError{},
				want:   []error{hf.ErrTLS},
				forbid: []error{hf.ErrTransport, hf.ErrResolve},
			},
			{
				name:   "tls record header",
				rtErr:  tls.RecordHeaderError{Msg: "secret tls record detail"},
				want:   []error{hf.ErrTLS},
				forbid: []error{hf.ErrTransport, hf.ErrResolve},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return nil, tc.rtErr
				})
				f := v02ContractNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: rt}})
				got, err := f.Fetch(context.Background(), "https://93.184.216.34/secret-path")
				if err == nil {
					t.Fatal("expected error")
				}
				if got != nil {
					t.Fatalf("returned %d bytes alongside error", len(got))
				}
				for _, want := range tc.want {
					if !errors.Is(err, want) {
						t.Errorf("err = %v, want errors.Is(%v)", err, want)
					}
				}
				for _, forbid := range tc.forbid {
					if errors.Is(err, forbid) {
						t.Errorf("err = %v unexpectedly matches %v", err, forbid)
					}
				}
				if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "93.184.216.34") {
					t.Fatalf("error leaked transport detail: %q", err.Error())
				}
			})
		}
	})

	t.Run("dial timeout via default transport classified as timeout", func(t *testing.T) {
		dial := &v02ContractDialer{err: v02ContractNetError{timeout: true}}
		f := v02ContractNewFetcher(t, hf.Config{
			Resolver:    v02ContractPublicResolver(),
			DialContext: dial.DialContext,
		})
		_, err := f.Fetch(context.Background(), "https://example.com/file")
		if !errors.Is(err, hf.ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want ErrTimeout/DeadlineExceeded", err)
		}
		if errors.Is(err, hf.ErrTransport) {
			t.Fatalf("dial timeout also matched ErrTransport: %v", err)
		}
		targets := dial.Targets()
		if len(targets) != 1 || targets[0] != "93.184.216.34:443" {
			t.Fatalf("dial targets = %v, want pinned public address", targets)
		}
	})

	t.Run("read error classification matrix", func(t *testing.T) {
		cases := []struct {
			name    string
			readErr error
			want    []error
			forbid  []error
		}{
			{
				name:    "generic read error",
				readErr: errors.New("secret generic read detail"),
				want:    []error{hf.ErrResponseRead},
				forbid:  []error{hf.ErrTimeout, hf.ErrCanceled, hf.ErrTLS, hf.ErrTransport},
			},
			{
				name:    "canceled read error",
				readErr: context.Canceled,
				want:    []error{hf.ErrCanceled, context.Canceled},
				forbid:  []error{hf.ErrResponseRead, hf.ErrTimeout},
			},
			{
				name:    "deadline read error",
				readErr: context.DeadlineExceeded,
				want:    []error{hf.ErrTimeout, context.DeadlineExceeded},
				forbid:  []error{hf.ErrResponseRead, hf.ErrCanceled},
			},
			{
				name:    "net timeout read error",
				readErr: v02ContractNetError{timeout: true},
				want:    []error{hf.ErrTimeout, context.DeadlineExceeded},
				forbid:  []error{hf.ErrResponseRead, hf.ErrCanceled},
			},
			{
				name:    "tls string read error",
				readErr: errors.New("tls: secret bad record"),
				want:    []error{hf.ErrTLS},
				forbid:  []error{hf.ErrResponseRead, hf.ErrTransport},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				body := &v02ContractTrackingBody{reader: v02ContractErrReader{err: tc.readErr}}
				rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode:    http.StatusOK,
						Header:        make(http.Header),
						Body:          body,
						ContentLength: -1,
						Request:       req,
					}, nil
				})
				f := v02ContractNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: rt}})
				_, err := f.Fetch(context.Background(), "https://93.184.216.34/file")
				if err == nil {
					t.Fatal("expected read error")
				}
				for _, want := range tc.want {
					if !errors.Is(err, want) {
						t.Errorf("err = %v, want errors.Is(%v)", err, want)
					}
				}
				for _, forbid := range tc.forbid {
					if errors.Is(err, forbid) {
						t.Errorf("err = %v unexpectedly matches %v", err, forbid)
					}
				}
				if strings.Contains(err.Error(), "secret") {
					t.Fatalf("read error leaked detail: %q", err.Error())
				}
				if body.closeCalls.Load() < 1 {
					t.Fatal("response body not closed on read error")
				}
			})
		}
	})

	t.Run("partial body then read timeout keeps written count and closes", func(t *testing.T) {
		body := newV02ContractStallingBody("partial")
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        make(http.Header),
				Body:          body,
				ContentLength: -1,
				Request:       req,
			}, nil
		})
		f := v02ContractNewFetcher(t, hf.Config{
			Timeout:     time.Second,
			ReadTimeout: 20 * time.Millisecond,
			HTTPClient:  &http.Client{Transport: rt},
		})
		var dst bytes.Buffer
		start := time.Now()
		n, err := f.FetchTo(context.Background(), "https://93.184.216.34/file", &dst)
		if !errors.Is(err, hf.ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want ErrTimeout/DeadlineExceeded", err)
		}
		if n != 7 || dst.String() != "partial" {
			t.Fatalf("n=%d dst=%q, want 7/partial", n, dst.String())
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("partial read timeout took %v", elapsed)
		}
		if body.closeCalls.Load() < 1 {
			t.Fatal("stalled body not closed on read timeout")
		}
	})

	t.Run("partial body then cancel keeps written count and closes", func(t *testing.T) {
		body := newV02ContractStallingBody("partial")
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        make(http.Header),
				Body:          body,
				ContentLength: -1,
				Request:       req,
			}, nil
		})
		f := v02ContractNewFetcher(t, hf.Config{
			Timeout:    time.Second,
			HTTPClient: &http.Client{Transport: rt},
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var dst bytes.Buffer
		type result struct {
			n   int64
			err error
		}
		done := make(chan result, 1)
		go func() {
			n, err := f.FetchTo(ctx, "https://93.184.216.34/file", &dst)
			done <- result{n: n, err: err}
		}()
		select {
		case <-body.started:
		case <-time.After(2 * time.Second):
			t.Fatal("body reader did not reach blocking read")
		}
		cancel()
		select {
		case res := <-done:
			if !errors.Is(res.err, hf.ErrCanceled) || !errors.Is(res.err, context.Canceled) {
				t.Fatalf("err = %v, want ErrCanceled/Canceled", res.err)
			}
			if res.n != 7 || dst.String() != "partial" {
				t.Fatalf("n=%d dst=%q, want 7/partial", res.n, dst.String())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("FetchTo did not return after cancellation")
		}
		if body.closeCalls.Load() < 1 {
			t.Fatal("stalled body not closed on cancellation")
		}
	})
}

func TestV02ContractStatusRedirectAndTLSPolicy(t *testing.T) {
	t.Run("real TLS redirects are never followed", func(t *testing.T) {
		cases := []struct {
			name     string
			status   int
			location string
		}{
			{name: "same_origin", status: http.StatusFound, location: "https://example.com/redirected"},
			{name: "cross_origin", status: http.StatusMovedPermanently, location: "https://other.example/redirected"},
			{name: "https_to_http_downgrade", status: http.StatusTemporaryRedirect, location: "http://example.com/plain"},
			{name: "relative_loop", status: http.StatusPermanentRedirect, location: "/loop"},
			{name: "same_url_loop", status: http.StatusSeeOther, location: "https://example.com/start"},
			{name: "multiple_choices_300", status: http.StatusMultipleChoices, location: "https://example.com/other"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var hits atomic.Int32
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					w.Header().Set("Location", tc.location)
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, "SECRET_REDIRECT_BODY")
				}))
				defer srv.Close()
				f, dial := v02ContractFetcherForServer(t, srv, nil)
				got, err := f.Fetch(context.Background(), "https://example.com/start")
				if !errors.Is(err, hf.ErrRedirect) {
					t.Fatalf("err = %v, want ErrRedirect", err)
				}
				if got != nil {
					t.Fatalf("returned %d redirect body bytes", len(got))
				}
				if hits.Load() != 1 {
					t.Fatalf("server hits = %d, want 1 (redirect must not be followed)", hits.Load())
				}
				for _, leak := range []string{"SECRET_REDIRECT_BODY", "SECRET", "redirected", "other.example", "example.com", "/start"} {
					if strings.Contains(err.Error(), leak) {
						t.Fatalf("redirect error leaked %q: %v", leak, err)
					}
				}
				targets := dial.Targets()
				if len(targets) != 1 || targets[0] != "93.184.216.34:443" {
					t.Fatalf("dial targets = %v, want one pinned target", targets)
				}
			})
		}
	})

	t.Run("non-200 status is ErrStatus and body is not surfaced", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusPartialContent)
			_, _ = io.WriteString(w, "SECRET_STATUS_BODY")
		}))
		defer srv.Close()
		f, _ := v02ContractFetcherForServer(t, srv, nil)
		got, err := f.Fetch(context.Background(), "https://example.com/secret-status-path")
		if !errors.Is(err, hf.ErrStatus) {
			t.Fatalf("err = %v, want ErrStatus", err)
		}
		if got != nil {
			t.Fatalf("returned %d status-error body bytes", len(got))
		}
		if !strings.Contains(err.Error(), "206") {
			t.Fatalf("status error missing code: %v", err)
		}
		if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "secret-status-path") {
			t.Fatalf("status error leaked detail: %v", err)
		}
	})

	t.Run("TLS verification hooks and insecure skip verify cannot weaken checks", func(t *testing.T) {
		var reqHits atomic.Bool
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqHits.Store(true)
			_, _ = io.WriteString(w, "SECRET_TLS_BODY")
		}))
		defer srv.Close()

		var peerHookCalled, connHookCalled atomic.Bool
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS10,
				RootCAs:            x509.NewCertPool(), // does not trust the test server cert
				VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
					peerHookCalled.Store(true)
					return nil
				},
				VerifyConnection: func(tls.ConnectionState) error {
					connHookCalled.Store(true)
					return nil
				},
			},
		}
		f, dial := v02ContractFetcherForServer(t, srv, func(cfg *hf.Config) {
			cfg.HTTPClient = &http.Client{Transport: tr}
		})
		_, err := f.Fetch(context.Background(), "https://example.com/secret-tls-path")
		if !errors.Is(err, hf.ErrTLS) {
			t.Fatalf("err = %v, want ErrTLS despite injected bypass hooks", err)
		}
		if peerHookCalled.Load() || connHookCalled.Load() {
			t.Fatalf("injected TLS hooks were invoked: peer=%v conn=%v", peerHookCalled.Load(), connHookCalled.Load())
		}
		if reqHits.Load() {
			t.Fatal("request reached handler despite untrusted certificate")
		}
		if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "example.com") || strings.Contains(err.Error(), "secret-tls-path") {
			t.Fatalf("TLS error leaked detail: %v", err)
		}
		targets := dial.Targets()
		if len(targets) != 1 || targets[0] != "93.184.216.34:443" {
			t.Fatalf("dial targets = %v, want pinned public target", targets)
		}
	})

	t.Run("trusted certificate succeeds only when injected TLS hooks are cleared", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}))
		defer srv.Close()

		var peerHookCalled, connHookCalled atomic.Bool
		base := srv.Client().Transport.(*http.Transport).Clone()
		base.TLSClientConfig = base.TLSClientConfig.Clone()
		base.TLSClientConfig.InsecureSkipVerify = true
		base.TLSClientConfig.VerifyPeerCertificate = func([][]byte, [][]*x509.Certificate) error {
			peerHookCalled.Store(true)
			return errors.New("injected peer hook must not run")
		}
		base.TLSClientConfig.VerifyConnection = func(tls.ConnectionState) error {
			connHookCalled.Store(true)
			return errors.New("injected connection hook must not run")
		}
		f, _ := v02ContractFetcherForServer(t, srv, func(cfg *hf.Config) {
			cfg.HTTPClient = &http.Client{Transport: base}
		})
		got, err := f.Fetch(context.Background(), "https://example.com/file")
		if err != nil {
			t.Fatalf("Fetch with trusted cert: %v", err)
		}
		if string(got) != "ok" {
			t.Fatalf("body = %q, want ok", got)
		}
		if peerHookCalled.Load() || connHookCalled.Load() {
			t.Fatalf("injected TLS hooks ran: peer=%v conn=%v", peerHookCalled.Load(), connHookCalled.Load())
		}
	})
}

func TestV02ContractURLValidationAndDestinationPolicy(t *testing.T) {
	longLabel := strings.Repeat("a", 63)
	longHost := strings.Join([]string{longLabel, longLabel, longLabel, longLabel}, ".")

	rejectCases := []struct {
		name string
		raw  string
		want error
	}{
		{name: "invalid_utf8", raw: "https://example.com/\xff", want: hf.ErrInvalidURL},
		{name: "tab_control", raw: "https://example.com/a\tb", want: hf.ErrInvalidURL},
		{name: "carriage_return", raw: "https://example.com/a\rb", want: hf.ErrInvalidURL},
		{name: "del_control", raw: "https://example.com/a\x7fb", want: hf.ErrInvalidURL},
		{name: "nul_control", raw: "https://example.com/a\x00b", want: hf.ErrInvalidURL},
		{name: "httpx_scheme", raw: "httpx://example.com/x", want: hf.ErrUnsupportedScheme},
		{name: "wss_scheme", raw: "wss://example.com/x", want: hf.ErrUnsupportedScheme},
		{name: "bare_userinfo", raw: "https://user@example.com/x", want: hf.ErrForbiddenURL},
		{name: "empty_userinfo", raw: "https://@example.com/x", want: hf.ErrForbiddenURL},
		{name: "host_lookalike_userinfo", raw: "https://example.com@evil.example/SECRETPATH", want: hf.ErrForbiddenURL},
		{name: "empty_query", raw: "https://example.com/x?", want: hf.ErrForbiddenURL},
		{name: "empty_fragment", raw: "https://example.com/x#", want: hf.ErrForbiddenURL},
		{name: "query_and_fragment", raw: "https://example.com/x?a=SECRET#frag", want: hf.ErrForbiddenURL},
		{name: "encoded_question_upper", raw: "https://example.com/x%3Fsecret", want: hf.ErrForbiddenURL},
		{name: "encoded_hash", raw: "https://example.com/x%23secret", want: hf.ErrForbiddenURL},
		{name: "encoded_dot_upper", raw: "https://example.com/a%2Eb", want: hf.ErrForbiddenURL},
		{name: "encoded_slash_upper", raw: "https://example.com/a%2Fb", want: hf.ErrForbiddenURL},
		{name: "encoded_backslash_upper", raw: "https://example.com/a%5Cb", want: hf.ErrForbiddenURL},
		{name: "encoded_del", raw: "https://example.com/a%7Fb", want: hf.ErrForbiddenURL},
		{name: "encoded_unit_separator", raw: "https://example.com/a%1Fb", want: hf.ErrForbiddenURL},
		{name: "truncated_percent", raw: "https://example.com/a%", want: hf.ErrInvalidURL},
		{name: "short_percent", raw: "https://example.com/a%A", want: hf.ErrInvalidURL},
		{name: "nonhex_percent", raw: "https://example.com/a%G0", want: hf.ErrInvalidURL},
		{name: "empty_host_with_port", raw: "https://:443/x", want: hf.ErrInvalidURL},
		{name: "port_zero", raw: "https://example.com:0/x", want: hf.ErrInvalidURL},
		{name: "port_65536", raw: "https://example.com:65536/x", want: hf.ErrInvalidURL},
		{name: "port_non_numeric", raw: "https://example.com:abc/x", want: hf.ErrInvalidURL},
		{name: "port_plus_sign", raw: "https://example.com:+443/x", want: hf.ErrInvalidURL},
		{name: "port_negative", raw: "https://example.com:-1/x", want: hf.ErrInvalidURL},
		{name: "double_colon_port", raw: "https://example.com::443/x", want: hf.ErrInvalidURL},
		{name: "underscore_host", raw: "https://exa_mple.com/x", want: hf.ErrInvalidURL},
		{name: "empty_host_label", raw: "https://example..com/x", want: hf.ErrInvalidURL},
		{name: "label_too_long", raw: "https://" + strings.Repeat("a", 64) + ".com/x", want: hf.ErrInvalidURL},
		{name: "host_too_long", raw: "https://" + longHost + "/x", want: hf.ErrInvalidURL},
		{name: "unicode_host", raw: "https://ex\u00e4mple.com/x", want: hf.ErrInvalidURL},
		{name: "unclosed_ipv6", raw: "https://[2606:4700:4700::1111/x", want: hf.ErrInvalidURL},
		{name: "backslash_after_scheme", raw: "https:\\example.com/x", want: hf.ErrForbiddenURL},
	}
	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			res := &v02ContractResolver{err: errors.New("resolver must not be called")}
			var rtCalls atomic.Int32
			rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				rtCalls.Add(1)
				return v02ContractOKResponse(req, "ok"), nil
			})
			f := v02ContractNewFetcher(t, hf.Config{
				Resolver:   res,
				HTTPClient: &http.Client{Transport: rt},
			})
			_, err := f.Fetch(context.Background(), tc.raw)
			if !errors.Is(err, tc.want) {
				t.Fatalf("raw=%q err = %v, want %v", tc.raw, err, tc.want)
			}
			if res.Calls() != 0 || rtCalls.Load() != 0 {
				t.Fatalf("resolver calls=%d transport calls=%d, want 0/0", res.Calls(), rtCalls.Load())
			}
			if tc.raw != "" && strings.Contains(err.Error(), tc.raw) {
				t.Fatalf("error leaked raw URL: %q", err.Error())
			}
			for _, secret := range []string{"SECRET", "secret", "evil.example"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error leaked %q: %q", secret, err.Error())
				}
			}
		})
	}

	t.Run("valid URL length and literal boundaries", func(t *testing.T) {
		prefix := "https://example.com/"
		exactURL := prefix + strings.Repeat("a", hf.MaxURLBytes-len(prefix))
		if len(exactURL) != hf.MaxURLBytes {
			t.Fatalf("test URL length = %d, want %d", len(exactURL), hf.MaxURLBytes)
		}
		var seenScheme atomic.Value
		res := v02ContractPublicResolver()
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			seenScheme.Store(req.URL.Scheme)
			return v02ContractOKResponse(req, "ok"), nil
		})
		f := v02ContractNewFetcher(t, hf.Config{
			Resolver:   res,
			HTTPClient: &http.Client{Transport: rt},
		})
		for _, raw := range []string{exactURL, "HTTPS://example.com/file"} {
			seenScheme.Store("")
			got, err := f.Fetch(context.Background(), raw)
			if err != nil {
				t.Fatalf("valid URL len=%d Fetch: %v", len(raw), err)
			}
			if string(got) != "ok" {
				t.Fatalf("body = %q, want ok", got)
			}
			if scheme, _ := seenScheme.Load().(string); scheme != "https" {
				t.Fatalf("request scheme = %q, want normalized https", scheme)
			}
		}
		if res.Calls() != 2 {
			t.Fatalf("resolver calls = %d, want 2 for hostname URLs", res.Calls())
		}

		overURL := exactURL + "a"
		_, err := f.Fetch(context.Background(), overURL)
		if !errors.Is(err, hf.ErrInvalidURL) {
			t.Fatalf("MaxURLBytes+1 err = %v, want ErrInvalidURL", err)
		}
		if res.Calls() != 2 {
			t.Fatalf("resolver called for overlong URL: calls=%d", res.Calls())
		}

		// Public IPv6 literal is accepted without DNS resolution.
		ipRes := &v02ContractResolver{err: errors.New("resolver must not run for IP literal")}
		ipFetcher := v02ContractNewFetcher(t, hf.Config{
			Resolver:   ipRes,
			HTTPClient: &http.Client{Transport: rt},
		})
		if _, err := ipFetcher.Fetch(context.Background(), "https://[2606:4700:4700::1111]/file"); err != nil {
			t.Fatalf("public IPv6 literal Fetch: %v", err)
		}
		if ipRes.Calls() != 0 {
			t.Fatalf("resolver calls = %d for IP literal, want 0", ipRes.Calls())
		}
	})

	t.Run("direct blocked IP literals and special hostnames rejected before dial", func(t *testing.T) {
		blockedRaw := []struct {
			name string
			raw  string
		}{
			{name: "loopback_v4", raw: "https://127.0.0.1/file"},
			{name: "loopback_v4_with_port", raw: "https://127.0.0.1:4444/file"},
			{name: "private_10", raw: "https://10.1.2.3/file"},
			{name: "private_172_upper", raw: "https://172.31.255.255/file"},
			{name: "private_192", raw: "https://192.168.1.1/file"},
			{name: "cgnat_upper", raw: "https://100.127.255.255/file"},
			{name: "metadata_v4", raw: "https://169.254.169.254/latest/meta-data"},
			{name: "unspecified_v4", raw: "https://0.0.0.0/file"},
			{name: "documentation_v4", raw: "https://192.0.2.10/file"},
			{name: "benchmark_v4", raw: "https://198.18.0.1/file"},
			{name: "multicast_v4", raw: "https://224.0.0.1/file"},
			{name: "reserved_v4", raw: "https://240.0.0.1/file"},
			{name: "broadcast_v4", raw: "https://255.255.255.255/file"},
			{name: "loopback_v6", raw: "https://[::1]/file"},
			{name: "unspecified_v6", raw: "https://[::]/file"},
			{name: "ula_v6", raw: "https://[fc00::1]/file"},
			{name: "ula_v6_fd", raw: "https://[fd12:3456::1]/file"},
			{name: "link_local_v6", raw: "https://[fe80::1]/file"},
			{name: "multicast_v6", raw: "https://[ff02::1]/file"},
			{name: "documentation_v6", raw: "https://[2001:db8::1]/file"},
			{name: "nat64_loopback", raw: "https://[64:ff9b::127.0.0.1]/file"},
			{name: "nat64_private", raw: "https://[64:ff9b::10.0.0.1]/file"},
			{name: "mapped_loopback", raw: "https://[::ffff:127.0.0.1]/file"},
			{name: "mapped_metadata", raw: "https://[::ffff:169.254.169.254]/file"},
			{name: "six_to_four_loopback", raw: "https://[2002:7f00:1::1]/file"},
			{name: "teredo", raw: "https://[2001::1]/file"},
			{name: "discard", raw: "https://[100::1]/file"},
			{name: "reserved_3fff", raw: "https://[3fff::1]/file"},
		}
		for _, tc := range blockedRaw {
			t.Run("blocked_"+tc.name, func(t *testing.T) {
				res := &v02ContractResolver{err: errors.New("resolver must not be called for IP literal")}
				var rtCalls atomic.Int32
				rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					rtCalls.Add(1)
					return v02ContractOKResponse(req, "ok"), nil
				})
				f := v02ContractNewFetcher(t, hf.Config{
					Resolver:   res,
					HTTPClient: &http.Client{Transport: rt},
				})
				got, err := f.Fetch(context.Background(), tc.raw)
				if !errors.Is(err, hf.ErrBlockedAddress) {
					t.Fatalf("err = %v, want ErrBlockedAddress", err)
				}
				if got != nil {
					t.Fatalf("returned %d bytes for blocked destination", len(got))
				}
				if res.Calls() != 0 || rtCalls.Load() != 0 {
					t.Fatalf("resolver calls=%d transport calls=%d, want 0/0", res.Calls(), rtCalls.Load())
				}
				if strings.Contains(err.Error(), tc.raw) {
					t.Fatalf("blocked error leaked raw URL: %v", err)
				}
			})
		}

		specialHosts := []struct {
			name string
			raw  string
		}{
			{name: "uppercase_localhost", raw: "https://LOCALHOST/file"},
			{name: "uppercase_sub_localhost", raw: "https://foo.LOCALHOST/file"},
			{name: "metadata_google_internal_mixed", raw: "https://Metadata.Google.Internal/file"},
			{name: "metadata_goog_upper", raw: "https://METADATA.GOOG/file"},
			{name: "metadata_goog", raw: "https://metadata.goog/file"},
		}
		for _, tc := range specialHosts {
			t.Run("host_"+tc.name, func(t *testing.T) {
				res := &v02ContractResolver{err: errors.New("resolver must not be called for blocked hostname")}
				var rtCalls atomic.Int32
				rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					rtCalls.Add(1)
					return v02ContractOKResponse(req, "ok"), nil
				})
				f := v02ContractNewFetcher(t, hf.Config{
					Resolver:   res,
					HTTPClient: &http.Client{Transport: rt},
				})
				_, err := f.Fetch(context.Background(), tc.raw)
				if !errors.Is(err, hf.ErrBlockedAddress) {
					t.Fatalf("err = %v, want ErrBlockedAddress", err)
				}
				if res.Calls() != 0 || rtCalls.Load() != 0 {
					t.Fatalf("resolver calls=%d transport calls=%d, want 0/0", res.Calls(), rtCalls.Load())
				}
			})
		}
	})

	t.Run("path prefix encoded bypass and case boundaries", func(t *testing.T) {
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return v02ContractOKResponse(req, "ok"), nil
		})
		f := v02ContractNewFetcher(t, hf.Config{
			PathPrefix: "/allowed",
			HTTPClient: &http.Client{Transport: rt},
		})
		for _, raw := range []string{
			"https://93.184.216.34/allowed",
			"https://93.184.216.34/allowed/",
			"https://93.184.216.34/allowed/sub/file",
		} {
			if _, err := f.Fetch(context.Background(), raw); err != nil {
				t.Fatalf("Fetch(%s): %v", raw, err)
			}
		}
		for _, raw := range []string{
			"https://93.184.216.34/allowedx",
			"https://93.184.216.34/Allowed/file",
			"https://93.184.216.34/allowed-other/file",
		} {
			if _, err := f.Fetch(context.Background(), raw); !errors.Is(err, hf.ErrPathNotAllowed) {
				t.Fatalf("Fetch(%s) err = %v, want ErrPathNotAllowed", raw, err)
			}
		}
		for _, raw := range []string{
			"https://93.184.216.34/allowed%2fescape",
			"https://93.184.216.34/allowed%2Fescape",
			"https://93.184.216.34/allowed%2e%2e/secret",
			"https://93.184.216.34/allowed/%2E%2E/secret",
		} {
			if _, err := f.Fetch(context.Background(), raw); !errors.Is(err, hf.ErrForbiddenURL) {
				t.Fatalf("Fetch(%s) err = %v, want ErrForbiddenURL", raw, err)
			}
		}
	})
}

func TestV02ContractResponseBodyCloseAndConnectionReuse(t *testing.T) {
	t.Run("response bodies are closed on success and every failure path", func(t *testing.T) {
		type closeCase struct {
			name          string
			reader        func() io.Reader
			status        int
			contentLength int64
			header        http.Header
			call          func(*hf.Fetcher) error
			wantErr       error
			wantZeroReads bool
		}
		cases := []closeCase{
			{
				name:          "success",
				reader:        func() io.Reader { return strings.NewReader("ok") },
				status:        http.StatusOK,
				contentLength: 2,
				call: func(f *hf.Fetcher) error {
					_, err := f.Fetch(context.Background(), "https://93.184.216.34/file")
					return err
				},
			},
			{
				name:          "status_error",
				reader:        func() io.Reader { return strings.NewReader("SECRET_STATUS_BODY") },
				status:        http.StatusServiceUnavailable,
				contentLength: 18,
				call: func(f *hf.Fetcher) error {
					_, err := f.Fetch(context.Background(), "https://93.184.216.34/file")
					return err
				},
				wantErr: hf.ErrStatus,
			},
			{
				name:          "redirect",
				reader:        func() io.Reader { return strings.NewReader("SECRET_REDIRECT_BODY") },
				status:        http.StatusFound,
				contentLength: 20,
				header:        http.Header{"Location": []string{"https://example.com/next"}},
				call: func(f *hf.Fetcher) error {
					_, err := f.Fetch(context.Background(), "https://93.184.216.34/start")
					return err
				},
				wantErr: hf.ErrRedirect,
			},
			{
				name:          "content_length_over_cap",
				reader:        func() io.Reader { return strings.NewReader("unused") },
				status:        http.StatusOK,
				contentLength: 9,
				call: func(f *hf.Fetcher) error {
					_, err := f.Fetch(context.Background(), "https://93.184.216.34/file")
					return err
				},
				wantErr:       hf.ErrTooLarge,
				wantZeroReads: true,
			},
			{
				name:          "read_error",
				reader:        func() io.Reader { return v02ContractErrReader{err: errors.New("secret read error")} },
				status:        http.StatusOK,
				contentLength: -1,
				call: func(f *hf.Fetcher) error {
					_, err := f.Fetch(context.Background(), "https://93.184.216.34/file")
					return err
				},
				wantErr: hf.ErrResponseRead,
			},
			{
				name:          "writer_error",
				reader:        func() io.Reader { return strings.NewReader("abc") },
				status:        http.StatusOK,
				contentLength: 3,
				call: func(f *hf.Fetcher) error {
					_, err := f.FetchTo(context.Background(), "https://93.184.216.34/file", v02ContractErrWriter{
						err: errors.New("secret writer error"),
					})
					return err
				},
				wantErr: hf.ErrWrite,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				body := &v02ContractTrackingBody{reader: tc.reader()}
				header := tc.header
				if header == nil {
					header = make(http.Header)
				}
				rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode:    tc.status,
						Header:        header,
						Body:          body,
						ContentLength: tc.contentLength,
						Request:       req,
					}, nil
				})
				f := v02ContractNewFetcher(t, hf.Config{
					MaxBytes:   8,
					HTTPClient: &http.Client{Transport: rt},
				})
				err := tc.call(f)
				if tc.wantErr == nil {
					if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
				} else if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if body.closeCalls.Load() < 1 {
					t.Fatal("response body was not closed")
				}
				if tc.wantZeroReads && body.readCalls.Load() != 0 {
					t.Fatalf("body was read %d times, want 0", body.readCalls.Load())
				}
			})
		}
	})

	t.Run("connections are not reused across requests", func(t *testing.T) {
		var newConns, requests, sawClose atomic.Int32
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.Close || strings.EqualFold(r.Header.Get("Connection"), "close") {
				sawClose.Add(1)
			}
			_, _ = io.WriteString(w, "ok")
		}))
		srv.EnableHTTP2 = false
		srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				newConns.Add(1)
			}
		}
		srv.StartTLS()
		defer srv.Close()

		dial := &v02ContractDialer{localAddr: srv.Listener.Addr().String()}
		f := v02ContractNewFetcher(t, hf.Config{
			Resolver:    v02ContractPublicResolver(),
			DialContext: dial.DialContext,
			HTTPClient:  srv.Client(),
			Timeout:     5 * time.Second,
		})
		for i := 0; i < 2; i++ {
			got, err := f.Fetch(context.Background(), fmt.Sprintf("https://example.com/file-%d", i))
			if err != nil {
				t.Fatalf("Fetch %d: %v", i, err)
			}
			if string(got) != "ok" {
				t.Fatalf("Fetch %d body = %q, want ok", i, got)
			}
		}
		if requests.Load() != 2 {
			t.Fatalf("requests = %d, want 2", requests.Load())
		}
		if newConns.Load() != 2 {
			t.Fatalf("new connections = %d, want 2 (keep-alives disabled)", newConns.Load())
		}
		if sawClose.Load() != 2 {
			t.Fatalf("requests with Connection: close = %d, want 2", sawClose.Load())
		}
		targets := dial.Targets()
		if len(targets) != 2 {
			t.Fatalf("dial targets = %v, want 2", targets)
		}
		for _, target := range targets {
			if target != "93.184.216.34:443" {
				t.Fatalf("dial target = %q, want pinned public address:443", target)
			}
		}
	})
}

func TestV02ContractFallbackAvailabilityPredicateBoundaries(t *testing.T) {
	baseCfg := func(rt http.RoundTripper) hf.Config {
		return hf.Config{
			Resolver:   v02ContractPublicResolver(),
			HTTPClient: &http.Client{Transport: rt},
		}
	}

	cases := []struct {
		name      string
		cfg       func() hf.Config
		rawURL    string
		maxBytes  int64
		wantErr   error
		wantAvail bool
	}{
		{
			name: "timeout_is_availability",
			cfg: func() hf.Config {
				return baseCfg(v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return nil, context.DeadlineExceeded
				}))
			},
			rawURL:    "https://example.com/secret-timeout",
			maxBytes:  64,
			wantErr:   hf.ErrTimeout,
			wantAvail: true,
		},
		{
			name: "resolve_is_availability",
			cfg: func() hf.Config {
				return hf.Config{
					Resolver: &v02ContractResolver{err: errors.New("resolver secret down")},
					HTTPClient: &http.Client{Transport: v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						t.Fatal("transport called after resolve error")
						return nil, nil
					})},
				}
			},
			rawURL:    "https://example.com/secret-resolve",
			maxBytes:  64,
			wantErr:   hf.ErrResolve,
			wantAvail: true,
		},
		{
			name: "transport_is_availability",
			cfg: func() hf.Config {
				return baseCfg(v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return nil, errors.New("transport secret down")
				}))
			},
			rawURL:    "https://example.com/secret-transport",
			maxBytes:  64,
			wantErr:   hf.ErrTransport,
			wantAvail: true,
		},
		{
			name: "response_read_is_availability",
			cfg: func() hf.Config {
				return baseCfg(v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode:    http.StatusOK,
						Header:        make(http.Header),
						Body:          io.NopCloser(v02ContractErrReader{err: errors.New("read secret down")}),
						ContentLength: -1,
						Request:       req,
					}, nil
				}))
			},
			rawURL:    "https://example.com/secret-read",
			maxBytes:  64,
			wantErr:   hf.ErrResponseRead,
			wantAvail: true,
		},
		{
			name: "status_is_not_availability",
			cfg: func() hf.Config {
				return baseCfg(v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode:    http.StatusTooManyRequests,
						Header:        make(http.Header),
						Body:          io.NopCloser(strings.NewReader("SECRET_STATUS_BODY")),
						ContentLength: 18,
						Request:       req,
					}, nil
				}))
			},
			rawURL:    "https://example.com/secret-status",
			maxBytes:  64,
			wantErr:   hf.ErrStatus,
			wantAvail: false,
		},
		{
			name: "redirect_is_not_availability",
			cfg: func() hf.Config {
				return baseCfg(v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode:    http.StatusFound,
						Header:        http.Header{"Location": []string{"https://example.com/next"}},
						Body:          io.NopCloser(strings.NewReader("SECRET_REDIRECT_BODY")),
						ContentLength: 20,
						Request:       req,
					}, nil
				}))
			},
			rawURL:    "https://example.com/secret-redirect",
			maxBytes:  64,
			wantErr:   hf.ErrRedirect,
			wantAvail: false,
		},
		{
			name: "too_large_is_not_availability",
			cfg: func() hf.Config {
				return baseCfg(v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode:    http.StatusOK,
						Header:        make(http.Header),
						Body:          io.NopCloser(strings.NewReader("SECRET_OVERSIZED_BODY")),
						ContentLength: 21,
						Request:       req,
					}, nil
				}))
			},
			rawURL:    "https://example.com/secret-large",
			maxBytes:  8,
			wantErr:   hf.ErrTooLarge,
			wantAvail: false,
		},
		{
			name: "tls_is_not_availability",
			cfg: func() hf.Config {
				return baseCfg(v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return nil, x509.UnknownAuthorityError{}
				}))
			},
			rawURL:    "https://example.com/secret-tls",
			maxBytes:  64,
			wantErr:   hf.ErrTLS,
			wantAvail: false,
		},
		{
			name: "blocked_address_is_not_availability",
			cfg: func() hf.Config {
				return hf.Config{
					Resolver: &v02ContractResolver{err: errors.New("resolver must not be called")},
					HTTPClient: &http.Client{Transport: v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						t.Fatal("transport must not be called")
						return nil, nil
					})},
				}
			},
			rawURL:    "https://127.0.0.1/secret-blocked",
			maxBytes:  64,
			wantErr:   hf.ErrBlockedAddress,
			wantAvail: false,
		},
		{
			name: "invalid_url_is_not_availability",
			cfg: func() hf.Config {
				return baseCfg(v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					t.Fatal("transport must not be called")
					return nil, nil
				}))
			},
			rawURL:    "https://example.com/%zz",
			maxBytes:  64,
			wantErr:   hf.ErrInvalidURL,
			wantAvail: false,
		},
		{
			name: "unsupported_scheme_is_not_availability",
			cfg: func() hf.Config {
				return baseCfg(v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					t.Fatal("transport must not be called")
					return nil, nil
				}))
			},
			rawURL:    "http://example.com/secret-plain-http",
			maxBytes:  64,
			wantErr:   hf.ErrUnsupportedScheme,
			wantAvail: false,
		},
		{
			name: "forbidden_url_is_not_availability",
			cfg: func() hf.Config {
				return baseCfg(v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					t.Fatal("transport must not be called")
					return nil, nil
				}))
			},
			rawURL:    "https://example.com/file?token=SECRET",
			maxBytes:  64,
			wantErr:   hf.ErrForbiddenURL,
			wantAvail: false,
		},
		{
			name: "path_not_allowed_is_not_availability",
			cfg: func() hf.Config {
				cfg := baseCfg(v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					t.Fatal("transport must not be called")
					return nil, nil
				}))
				cfg.PathPrefix = "/allowed"
				return cfg
			},
			rawURL:    "https://example.com/secret-outside-prefix",
			maxBytes:  64,
			wantErr:   hf.ErrPathNotAllowed,
			wantAvail: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			adapter := externalsource.NewHTTPSFetcher(tc.cfg())
			got, err := adapter.Fetch(context.Background(), tc.rawURL, tc.maxBytes)
			if err == nil {
				t.Fatal("expected error")
			}
			if got != nil {
				t.Fatalf("returned %d bytes alongside error", len(got))
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want errors.Is(%v)", err, tc.wantErr)
			}
			if gotAvail := externalsource.IsAvailability(err); gotAvail != tc.wantAvail {
				t.Fatalf("IsAvailability(err) = %v, want %v for %v", gotAvail, tc.wantAvail, err)
			}
			if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "secret") {
				t.Fatalf("adapter error leaked detail: %q", err.Error())
			}
		})
	}

	t.Run("caller cancellation in flight is never availability", func(t *testing.T) {
		started := make(chan struct{})
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			close(started)
			<-req.Context().Done()
			return nil, req.Context().Err()
		})
		adapter := externalsource.NewHTTPSFetcher(baseCfg(rt))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		type result struct {
			data []byte
			err  error
		}
		done := make(chan result, 1)
		go func() {
			data, err := adapter.Fetch(ctx, "https://example.com/secret-cancel", 64)
			done <- result{data: data, err: err}
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("adapter fetch did not start")
		}
		cancel()
		select {
		case res := <-done:
			if res.err == nil {
				t.Fatal("expected cancellation error")
			}
			if res.data != nil {
				t.Fatalf("returned %d bytes on cancellation", len(res.data))
			}
			if externalsource.IsAvailability(res.err) {
				t.Fatalf("in-flight cancellation classified as availability: %v", res.err)
			}
			if !errors.Is(res.err, hf.ErrCanceled) && !errors.Is(res.err, context.Canceled) {
				t.Fatalf("err = %v, want cancellation class", res.err)
			}
			if strings.Contains(res.err.Error(), "secret") || strings.Contains(res.err.Error(), "example.com") {
				t.Fatalf("cancellation error leaked detail: %q", res.err.Error())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("adapter Fetch did not return after cancellation")
		}
	})

	t.Run("pre-canceled context is not availability", func(t *testing.T) {
		adapter := externalsource.NewHTTPSFetcher(baseCfg(v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			t.Fatal("transport called for canceled context")
			return nil, nil
		})))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		data, err := adapter.Fetch(ctx, "https://example.com/secret-cancel", 64)
		if err == nil {
			t.Fatal("expected cancellation error")
		}
		if data != nil {
			t.Fatalf("returned %d bytes for canceled context", len(data))
		}
		if externalsource.IsAvailability(err) {
			t.Fatalf("pre-canceled context classified as availability: %v", err)
		}
		if externalsource.CodeOf(err) != externalsource.CodeCancelled {
			t.Fatalf("error code = %q, want %q", externalsource.CodeOf(err), externalsource.CodeCancelled)
		}
	})
}
