package httpsfetch_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pscku/internal/external"
	hf "pscku/internal/httpsfetch"
)

// Compile-time check of the Fetch/FetchTo methods used with v1 manifest payloads.
var _ interface {
	Fetch(context.Context, string) ([]byte, error)
	FetchTo(context.Context, string, io.Writer) (int64, error)
} = (*hf.Fetcher)(nil)

type fakeResolver struct {
	mu    sync.Mutex
	calls int
	addrs map[string][]net.IPAddr
	err   error
}

func (r *fakeResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	r.calls++
	r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.err != nil {
		return nil, r.err
	}
	r.mu.Lock()
	addrs := append([]net.IPAddr(nil), r.addrs[strings.ToLower(host)]...)
	r.mu.Unlock()
	return addrs, nil
}

func (r *fakeResolver) Calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type dialRecorder struct {
	localAddr string
	mu        sync.Mutex
	targets   []string
	failAddr  string
}

func (d *dialRecorder) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.targets = append(d.targets, addr)
	fail := d.failAddr != "" && addr == d.failAddr
	d.mu.Unlock()
	if fail {
		return nil, errors.New("injected dial failure")
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, d.localAddr)
}

func (d *dialRecorder) Targets() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.targets...)
}

func mustNewFetcher(t *testing.T, cfg hf.Config) *hf.Fetcher {
	t.Helper()
	f, err := hf.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return f
}

func okRoundTripper(body string) roundTripFunc {
	return func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Status:        "200 OK",
			Header:        make(http.Header),
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	}
}

func publicResolver(ip string) *fakeResolver {
	return &fakeResolver{addrs: map[string][]net.IPAddr{
		"example.com": {{IP: net.ParseIP(ip)}},
	}}
}

func TestFetchValidHTTPS(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")

	type seenReq struct {
		method string
		host   string
		ua     string
		ae     string
	}
	seen := make(chan seenReq, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- seenReq{
			method: r.Method,
			host:   r.Host,
			ua:     r.Header.Get("User-Agent"),
			ae:     r.Header.Get("Accept-Encoding"),
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()

	var proxyCalled atomic.Bool
	client := srv.Client()
	tr := client.Transport.(*http.Transport).Clone()
	tr.Proxy = func(*http.Request) (*url.URL, error) {
		proxyCalled.Store(true)
		return nil, errors.New("proxy must not be used")
	}
	client.Transport = tr
	// Deliberately set ambient proxy environment variables as well.

	res := publicResolver("93.184.216.34")
	rec := &dialRecorder{localAddr: srv.Listener.Addr().String()}
	f := mustNewFetcher(t, hf.Config{
		Resolver:    res,
		DialContext: rec.DialContext,
		HTTPClient:  client,
	})

	got, err := f.Fetch(context.Background(), "https://example.com/v1/manifest.json")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(got) != `{"ok":true}` {
		t.Fatalf("body = %q", got)
	}
	var sr seenReq
	select {
	case sr = <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not observe request")
	}
	if sr.method != http.MethodGet {
		t.Errorf("method = %q, want GET", sr.method)
	}
	if sr.host != "example.com" {
		t.Errorf("Host = %q, want example.com", sr.host)
	}
	if sr.ua != hf.UserAgent {
		t.Errorf("User-Agent = %q, want %q", sr.ua, hf.UserAgent)
	}
	if sr.ae != "identity" {
		t.Errorf("Accept-Encoding = %q, want identity", sr.ae)
	}
	if res.Calls() != 1 {
		t.Errorf("resolver calls = %d, want 1", res.Calls())
	}
	targets := rec.Targets()
	if len(targets) != 1 || targets[0] != "93.184.216.34:443" {
		t.Errorf("dial targets = %v, want [93.184.216.34:443]", targets)
	}
	if proxyCalled.Load() {
		t.Error("ambient/injected proxy was used")
	}
}

func TestFetcherWithManifestV1Payload(t *testing.T) {
	const manifest = `{"schema":"pscku.manifest.v1","name":"demo","revision":1,"generated_at":"2026-12-20T00:00:00Z","packages":[]}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, manifest)
	}))
	defer srv.Close()

	res := publicResolver("93.184.216.34")
	rec := &dialRecorder{localAddr: srv.Listener.Addr().String()}
	f := mustNewFetcher(t, hf.Config{
		Resolver:    res,
		DialContext: rec.DialContext,
		HTTPClient:  srv.Client(),
	})

	got, err := f.Fetch(context.Background(), "https://example.com/manifest.json")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(got) != manifest {
		t.Fatalf("Fetch body = %q, want manifest payload", got)
	}
	limits := external.Limits{
		ManifestBytes:   1 << 20,
		SignatureBytes:  1 << 20,
		MaxPackages:     100,
		MaxPackageBytes: 1 << 20,
	}
	m, err := external.Parse(got, limits)
	if err != nil {
		t.Fatalf("external.Parse(Fetch body): %v", err)
	}
	if m.Schema != external.SchemaV1 || m.Name != "demo" || m.Revision != 1 {
		t.Fatalf("parsed manifest = %+v, want schema=%q name=demo revision=1", m, external.SchemaV1)
	}

	var streamed bytes.Buffer
	n, err := f.FetchTo(context.Background(), "https://example.com/manifest.json", &streamed)
	if err != nil {
		t.Fatalf("FetchTo: %v", err)
	}
	if n != int64(len(manifest)) || streamed.String() != manifest {
		t.Fatalf("FetchTo wrote %d bytes %q, want %d-byte manifest", n, streamed.String(), len(manifest))
	}
	if _, err := external.Parse(streamed.Bytes(), limits); err != nil {
		t.Fatalf("external.Parse(FetchTo body): %v", err)
	}
}

func TestFetchPinnedAddressFallbackAndNormalization(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	res := &fakeResolver{addrs: map[string][]net.IPAddr{
		"example.com": {
			{IP: net.ParseIP("8.8.8.8")},
			{IP: net.ParseIP("::ffff:93.184.216.34")},
		},
	}}
	rec := &dialRecorder{
		localAddr: srv.Listener.Addr().String(),
		failAddr:  "8.8.8.8:443",
	}
	f := mustNewFetcher(t, hf.Config{
		Resolver:    res,
		DialContext: rec.DialContext,
		HTTPClient:  srv.Client(),
	})
	got, err := f.Fetch(context.Background(), "https://example.com/file")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(got) != "ok" {
		t.Fatalf("body = %q", got)
	}
	targets := rec.Targets()
	want := []string{"8.8.8.8:443", "93.184.216.34:443"}
	if len(targets) != len(want) || targets[0] != want[0] || targets[1] != want[1] {
		t.Fatalf("dial targets = %v, want %v", targets, want)
	}
	if res.Calls() != 1 {
		t.Fatalf("resolver calls = %d, want 1 (resolve once)", res.Calls())
	}
}

func TestFetchAllowsPublicNAT64(t *testing.T) {
	res := &fakeResolver{addrs: map[string][]net.IPAddr{
		"example.com": {{IP: net.ParseIP("64:ff9b::8.8.8.8")}},
	}}
	rt := okRoundTripper("ok")
	f := mustNewFetcher(t, hf.Config{
		Resolver:   res,
		HTTPClient: &http.Client{Transport: rt},
	})
	if _, err := f.Fetch(context.Background(), "https://example.com/file"); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
}

func TestFetchOversizedBody(t *testing.T) {
	cases := []struct {
		name          string
		maxBytes      int64
		body          string
		contentLength int64
		wantErr       bool
	}{
		{name: "stream over cap", maxBytes: 32, body: strings.Repeat("x", 33), contentLength: -1, wantErr: true},
		{name: "declared content length over cap", maxBytes: 32, body: "small", contentLength: 1000, wantErr: true},
		{name: "exact cap", maxBytes: 32, body: strings.Repeat("x", 32), contentLength: -1, wantErr: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    http.StatusOK,
					Header:        make(http.Header),
					Body:          io.NopCloser(strings.NewReader(tc.body)),
					ContentLength: tc.contentLength,
					Request:       req,
				}, nil
			})
			f := mustNewFetcher(t, hf.Config{
				MaxBytes:   tc.maxBytes,
				HTTPClient: &http.Client{Transport: rt},
			})
			got, err := f.Fetch(context.Background(), "https://93.184.216.34/file")
			if tc.wantErr {
				if !errors.Is(err, hf.ErrTooLarge) {
					t.Fatalf("err = %v, want ErrTooLarge", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Fetch: %v", err)
			}
			if len(got) != len(tc.body) {
				t.Fatalf("len = %d, want %d", len(got), len(tc.body))
			}
		})
	}
}

func TestFetchToStreamsWithCap(t *testing.T) {
	rt := okRoundTripper(strings.Repeat("a", 40))
	f := mustNewFetcher(t, hf.Config{
		MaxBytes:   32,
		HTTPClient: &http.Client{Transport: rt},
	})
	var buf bytes.Buffer
	n, err := f.FetchTo(context.Background(), "https://93.184.216.34/file", &buf)
	if !errors.Is(err, hf.ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if n != 0 || buf.Len() != 0 {
		t.Fatalf("wrote %d bytes (%d buffered) beyond cap", n, buf.Len())
	}
}

func TestFetchTimeout(t *testing.T) {
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	f := mustNewFetcher(t, hf.Config{
		Timeout:    25 * time.Millisecond,
		HTTPClient: &http.Client{Transport: rt},
	})
	start := time.Now()
	_, err := f.Fetch(context.Background(), "https://93.184.216.34/slow")
	if !errors.Is(err, hf.ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Fetch took %v; timeout not enforced promptly", elapsed)
	}
}

func TestFetchCanceledBeforeStart(t *testing.T) {
	called := false
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		called = true
		return okRoundTripper("x")(req)
	})
	f := mustNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: rt}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := f.Fetch(ctx, "https://93.184.216.34/file")
	if !errors.Is(err, hf.ErrCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want ErrCanceled/context.Canceled", err)
	}
	if called {
		t.Fatal("transport called for canceled request")
	}
}

type blockingBody struct {
	started   chan struct{}
	closed    chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
}

func newBlockingBody() *blockingBody {
	return &blockingBody{started: make(chan struct{}), closed: make(chan struct{})}
}

func (b *blockingBody) Read([]byte) (int, error) {
	b.startOnce.Do(func() { close(b.started) })
	<-b.closed
	return 0, io.ErrClosedPipe
}

func (b *blockingBody) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

func TestFetchCanceledDuringBodyRead(t *testing.T) {
	body := newBlockingBody()
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        make(http.Header),
			Body:          body,
			ContentLength: -1,
			Request:       req,
		}, nil
	})
	f := mustNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: rt}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := f.Fetch(ctx, "https://93.184.216.34/file")
		done <- err
	}()
	select {
	case <-body.started:
	case <-time.After(2 * time.Second):
		t.Fatal("body read did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, hf.ErrCanceled) || !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want ErrCanceled/context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Fetch did not return after cancellation")
	}
}

func TestFetchReadTimeoutDuringStalledBody(t *testing.T) {
	body := newBlockingBody()
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        make(http.Header),
			Body:          body,
			ContentLength: -1,
			Request:       req,
		}, nil
	})
	f := mustNewFetcher(t, hf.Config{
		Timeout:     time.Second,
		ReadTimeout: 20 * time.Millisecond,
		HTTPClient:  &http.Client{Transport: rt},
	})
	start := time.Now()
	_, err := f.Fetch(context.Background(), "https://93.184.216.34/file")
	if !errors.Is(err, hf.ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want ErrTimeout/DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("read timeout took %v", elapsed)
	}
}

func TestFetchReadTimeoutUsesInjectableClock(t *testing.T) {
	var calls atomic.Int64
	base := time.Unix(1700000000, 0)
	clock := func() time.Time {
		n := calls.Add(1)
		return base.Add(time.Duration(n) * 10 * time.Second)
	}
	rt := okRoundTripper("hello")
	f := mustNewFetcher(t, hf.Config{
		Timeout:     30 * time.Second,
		ReadTimeout: 5 * time.Second,
		Clock:       clock,
		HTTPClient:  &http.Client{Transport: rt},
	})
	_, err := f.Fetch(context.Background(), "https://93.184.216.34/file")
	if !errors.Is(err, hf.ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout from injected clock", err)
	}
	if calls.Load() == 0 {
		t.Fatal("injected clock was not used")
	}
}

func TestFetchRejectsRedirects(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		t.Run(fmt.Sprintf("status_%d", code), func(t *testing.T) {
			var calls atomic.Int32
			rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls.Add(1)
				h := make(http.Header)
				h.Set("Location", "https://example.org/redirected")
				return &http.Response{
					StatusCode: code,
					Header:     h,
					Body:       io.NopCloser(strings.NewReader("redirect")),
					Request:    req,
				}, nil
			})
			// CheckRedirect returning nil would follow if the fetcher did not
			// override redirect behavior.
			client := &http.Client{
				Transport:     rt,
				CheckRedirect: func(*http.Request, []*http.Request) error { return nil },
			}
			f := mustNewFetcher(t, hf.Config{HTTPClient: client})
			_, err := f.Fetch(context.Background(), "https://93.184.216.34/start")
			if !errors.Is(err, hf.ErrRedirect) {
				t.Fatalf("err = %v, want ErrRedirect", err)
			}
			if calls.Load() != 1 {
				t.Fatalf("transport calls = %d, want 1", calls.Load())
			}
		})
	}
}

func TestFetchRejectsPrivateAndSpecialAddresses(t *testing.T) {
	ips := []struct {
		name string
		ip   string
	}{
		{name: "ipv4_loopback", ip: "127.0.0.1"},
		{name: "ipv6_loopback", ip: "::1"},
		{name: "ipv4_private_10", ip: "10.0.0.1"},
		{name: "ipv4_private_172", ip: "172.16.0.1"},
		{name: "ipv4_private_192", ip: "192.168.1.1"},
		{name: "cgnat", ip: "100.64.0.1"},
		{name: "metadata_v4", ip: "169.254.169.254"},
		{name: "link_local_v6", ip: "fe80::1"},
		{name: "ula_v6", ip: "fc00::1"},
		{name: "multicast_v4", ip: "224.0.0.1"},
		{name: "multicast_v6", ip: "ff02::1"},
		{name: "unspecified_v4", ip: "0.0.0.0"},
		{name: "unspecified_v6", ip: "::"},
		{name: "documentation_v4", ip: "192.0.2.1"},
		{name: "documentation_v6", ip: "2001:db8::1"},
		{name: "benchmark", ip: "198.18.0.1"},
		{name: "reserved_v4", ip: "240.0.0.1"},
		{name: "ipv4_mapped_loopback", ip: "::ffff:127.0.0.1"},
		{name: "ipv4_mapped_metadata", ip: "::ffff:169.254.169.254"},
		{name: "nat64_loopback", ip: "64:ff9b::127.0.0.1"},
		{name: "nat64_metadata", ip: "64:ff9b::169.254.169.254"},
		{name: "nat64_local", ip: "64:ff9b:1::1"},
		{name: "six_to_four", ip: "2002:7f00:1::1"},
		{name: "teredo", ip: "2001::1"},
		{name: "ipv4_compatible", ip: "::8.8.8.8"},
		{name: "discard", ip: "100::1"},
		{name: "site_local", ip: "fec0::1"},
	}
	for _, tc := range ips {
		t.Run(tc.name, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("bad fixture IP %q", tc.ip)
			}
			res := &fakeResolver{addrs: map[string][]net.IPAddr{
				"example.com": {{IP: ip}},
			}}
			var rtCalled atomic.Bool
			rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				rtCalled.Store(true)
				return okRoundTripper("x")(req)
			})
			f := mustNewFetcher(t, hf.Config{
				Resolver:   res,
				HTTPClient: &http.Client{Transport: rt},
			})
			_, err := f.Fetch(context.Background(), "https://example.com/file")
			if !errors.Is(err, hf.ErrBlockedAddress) {
				t.Fatalf("err = %v, want ErrBlockedAddress", err)
			}
			if rtCalled.Load() {
				t.Fatal("transport called for blocked address")
			}
			if res.Calls() != 1 {
				t.Fatalf("resolver calls = %d, want 1", res.Calls())
			}
		})
	}
}

func TestFetchRejectsAnyBlockedAddressInAnswerSet(t *testing.T) {
	res := &fakeResolver{addrs: map[string][]net.IPAddr{
		"example.com": {
			{IP: net.ParseIP("8.8.8.8")},
			{IP: net.ParseIP("10.0.0.1")},
		},
	}}
	var rtCalled atomic.Bool
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		rtCalled.Store(true)
		return okRoundTripper("x")(req)
	})
	f := mustNewFetcher(t, hf.Config{
		Resolver:   res,
		HTTPClient: &http.Client{Transport: rt},
	})
	_, err := f.Fetch(context.Background(), "https://example.com/file")
	if !errors.Is(err, hf.ErrBlockedAddress) {
		t.Fatalf("err = %v, want ErrBlockedAddress", err)
	}
	if rtCalled.Load() {
		t.Fatal("transport called when one address was blocked")
	}
}

func TestFetchResolverFailureAndLocalHostnames(t *testing.T) {
	t.Run("resolver error", func(t *testing.T) {
		res := &fakeResolver{err: errors.New("dns secret detail")}
		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			t.Fatal("transport must not be called")
			return nil, nil
		})
		f := mustNewFetcher(t, hf.Config{
			Resolver:   res,
			HTTPClient: &http.Client{Transport: rt},
		})
		_, err := f.Fetch(context.Background(), "https://example.com/file")
		if !errors.Is(err, hf.ErrResolve) {
			t.Fatalf("err = %v, want ErrResolve", err)
		}
		if strings.Contains(err.Error(), "secret detail") {
			t.Fatalf("error leaked resolver detail: %v", err)
		}
	})
	t.Run("empty answer", func(t *testing.T) {
		res := &fakeResolver{addrs: map[string][]net.IPAddr{}}
		f := mustNewFetcher(t, hf.Config{Resolver: res})
		_, err := f.Fetch(context.Background(), "https://example.com/file")
		if !errors.Is(err, hf.ErrResolve) {
			t.Fatalf("err = %v, want ErrResolve", err)
		}
	})
	for _, host := range []string{"localhost", "foo.localhost", "metadata.google.internal"} {
		t.Run(host, func(t *testing.T) {
			res := &fakeResolver{addrs: map[string][]net.IPAddr{
				host: {{IP: net.ParseIP("8.8.8.8")}},
			}}
			rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				t.Fatal("transport must not be called")
				return nil, nil
			})
			f := mustNewFetcher(t, hf.Config{
				Resolver:   res,
				HTTPClient: &http.Client{Transport: rt},
			})
			_, err := f.Fetch(context.Background(), "https://"+host+"/file")
			if !errors.Is(err, hf.ErrBlockedAddress) {
				t.Fatalf("err = %v, want ErrBlockedAddress", err)
			}
			if res.Calls() != 0 {
				t.Fatalf("resolver calls = %d, want 0", res.Calls())
			}
		})
	}
}

func TestFetchRejectsMalformedAndForbiddenURLs(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want error
	}{
		{name: "empty", raw: "", want: hf.ErrInvalidURL},
		{name: "space", raw: "https://example.com/a b", want: hf.ErrInvalidURL},
		{name: "control", raw: "https://example.com/a\nb", want: hf.ErrInvalidURL},
		{name: "http", raw: "http://example.com/x", want: hf.ErrUnsupportedScheme},
		{name: "ftp", raw: "ftp://example.com/x", want: hf.ErrUnsupportedScheme},
		{name: "file", raw: "file:///etc/passwd", want: hf.ErrUnsupportedScheme},
		{name: "data", raw: "data:text/plain,SECRETDATA", want: hf.ErrUnsupportedScheme},
		{name: "relative", raw: "//example.com/x", want: hf.ErrUnsupportedScheme},
		{name: "opaque", raw: "https:example.com/x", want: hf.ErrInvalidURL},
		{name: "userinfo", raw: "https://user:pass@example.com/x", want: hf.ErrForbiddenURL},
		{name: "query", raw: "https://example.com/x?token=SECRETQUERY", want: hf.ErrForbiddenURL},
		{name: "fragment", raw: "https://example.com/x#secretfragment", want: hf.ErrForbiddenURL},
		{name: "backslash", raw: "https://example.com/a\\b", want: hf.ErrForbiddenURL},
		{name: "dot_segment", raw: "https://example.com/a/../b", want: hf.ErrForbiddenURL},
		{name: "single_dot", raw: "https://example.com/./b", want: hf.ErrForbiddenURL},
		{name: "encoded_dot", raw: "https://example.com/%2e%2e/b", want: hf.ErrForbiddenURL},
		{name: "encoded_slash", raw: "https://example.com/a%2fb", want: hf.ErrForbiddenURL},
		{name: "encoded_backslash", raw: "https://example.com/a%5cb", want: hf.ErrForbiddenURL},
		{name: "encoded_nul", raw: "https://example.com/a%00b", want: hf.ErrForbiddenURL},
		{name: "encoded_newline", raw: "https://example.com/a%0ab", want: hf.ErrForbiddenURL},
		{name: "encoded_query", raw: "https://example.com/a%3fb", want: hf.ErrForbiddenURL},
		{name: "malformed_percent", raw: "https://example.com/%zz", want: hf.ErrInvalidURL},
		{name: "empty_host", raw: "https:///path", want: hf.ErrInvalidURL},
		{name: "empty_port", raw: "https://example.com:/x", want: hf.ErrInvalidURL},
		{name: "bad_port", raw: "https://example.com:99999/x", want: hf.ErrInvalidURL},
		{name: "trailing_dot_host", raw: "https://example.com./x", want: hf.ErrInvalidURL},
		{name: "bad_host_label", raw: "https://-bad.example/x", want: hf.ErrInvalidURL},
		{name: "zone_id", raw: "https://[fe80::1%25eth0]/x", want: hf.ErrInvalidURL},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := &fakeResolver{err: errors.New("resolver must not be called")}
			rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				t.Fatal("transport must not be called")
				return nil, nil
			})
			f := mustNewFetcher(t, hf.Config{
				Resolver:   res,
				HTTPClient: &http.Client{Transport: rt},
			})
			_, err := f.Fetch(context.Background(), tc.raw)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if res.Calls() != 0 {
				t.Fatalf("resolver calls = %d, want 0", res.Calls())
			}
			if tc.raw != "" && strings.Contains(err.Error(), tc.raw) {
				t.Fatalf("error leaked raw URL: %v", err)
			}
			for _, secret := range []string{"pass", "SECRETQUERY", "SECRETDATA", "secretfragment", "/etc/passwd"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error leaked %q: %v", secret, err)
				}
			}
		})
	}
}

func TestFetchPathPolicy(t *testing.T) {
	t.Run("prefix", func(t *testing.T) {
		rt := okRoundTripper("ok")
		f := mustNewFetcher(t, hf.Config{
			PathPrefix: "/allowed/",
			HTTPClient: &http.Client{Transport: rt},
		})
		for _, raw := range []string{
			"https://93.184.216.34/allowed",
			"https://93.184.216.34/allowed/file.json",
		} {
			if _, err := f.Fetch(context.Background(), raw); err != nil {
				t.Fatalf("Fetch(%s): %v", raw, err)
			}
		}
		for _, raw := range []string{
			"https://93.184.216.34/",
			"https://93.184.216.34/other",
			"https://93.184.216.34/allowed-evil",
			"https://93.184.216.34/allowed/../secret",
		} {
			_, err := f.Fetch(context.Background(), raw)
			if !errors.Is(err, hf.ErrPathNotAllowed) && !errors.Is(err, hf.ErrForbiddenURL) {
				t.Fatalf("Fetch(%s) err = %v, want path/URL rejection", raw, err)
			}
		}
	})
	t.Run("root only", func(t *testing.T) {
		rt := okRoundTripper("ok")
		f := mustNewFetcher(t, hf.Config{
			RequireRootPath: true,
			HTTPClient:      &http.Client{Transport: rt},
		})
		for _, raw := range []string{"https://93.184.216.34", "https://93.184.216.34/"} {
			if _, err := f.Fetch(context.Background(), raw); err != nil {
				t.Fatalf("Fetch(%s): %v", raw, err)
			}
		}
		if _, err := f.Fetch(context.Background(), "https://93.184.216.34/file"); !errors.Is(err, hf.ErrPathNotAllowed) {
			t.Fatalf("err = %v, want ErrPathNotAllowed", err)
		}
	})
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	cases := []hf.Config{
		{MaxBytes: -1},
		{MaxHeaderBytes: -1},
		{Timeout: -1},
		{ResolveTimeout: -1},
		{ConnectTimeout: -1},
		{TLSHandshakeTimeout: -1},
		{ResponseHeaderTimeout: -1},
		{ReadTimeout: -1},
		{PathPrefix: "relative"},
		{PathPrefix: "/a/../b"},
		{PathPrefix: "/a?b"},
		{PathPrefix: "/a b"},
		{PathPrefix: "/%2e%2e"},
	}
	for i, cfg := range cases {
		if _, err := hf.New(cfg); !errors.Is(err, hf.ErrConfig) {
			t.Errorf("case %d: err = %v, want ErrConfig", i, err)
		}
	}
}

func TestFetchTLSFailures(t *testing.T) {
	t.Run("untrusted certificate", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}))
		defer srv.Close()
		rec := &dialRecorder{localAddr: srv.Listener.Addr().String()}
		f := mustNewFetcher(t, hf.Config{
			Resolver:    publicResolver("93.184.216.34"),
			DialContext: rec.DialContext,
		})
		_, err := f.Fetch(context.Background(), "https://example.com/secret-path")
		if !errors.Is(err, hf.ErrTLS) {
			t.Fatalf("err = %v, want ErrTLS", err)
		}
		if strings.Contains(err.Error(), "secret-path") {
			t.Fatalf("error leaked URL path: %v", err)
		}
		targets := rec.Targets()
		if len(targets) == 0 || targets[0] != "93.184.216.34:443" {
			t.Fatalf("dial targets = %v, want public IP target", targets)
		}
	})

	t.Run("hostname mismatch", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}))
		defer srv.Close()
		res := &fakeResolver{addrs: map[string][]net.IPAddr{
			"wrong.example": {{IP: net.ParseIP("93.184.216.34")}},
		}}
		rec := &dialRecorder{localAddr: srv.Listener.Addr().String()}
		f := mustNewFetcher(t, hf.Config{
			Resolver:    res,
			DialContext: rec.DialContext,
			HTTPClient:  srv.Client(),
		})
		_, err := f.Fetch(context.Background(), "https://wrong.example/file")
		if !errors.Is(err, hf.ErrTLS) {
			t.Fatalf("err = %v, want ErrTLS", err)
		}
	})

	t.Run("insecure skip verify is ignored", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}))
		defer srv.Close()
		client := srv.Client()
		tr := client.Transport.(*http.Transport).Clone()
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		tr.TLSClientConfig.InsecureSkipVerify = true
		client.Transport = tr
		res := &fakeResolver{addrs: map[string][]net.IPAddr{
			"wrong.example": {{IP: net.ParseIP("93.184.216.34")}},
		}}
		rec := &dialRecorder{localAddr: srv.Listener.Addr().String()}
		f := mustNewFetcher(t, hf.Config{
			Resolver:    res,
			DialContext: rec.DialContext,
			HTTPClient:  client,
		})
		_, err := f.Fetch(context.Background(), "https://wrong.example/file")
		if !errors.Is(err, hf.ErrTLS) {
			t.Fatalf("err = %v, want ErrTLS despite injected InsecureSkipVerify", err)
		}
	})

	t.Run("plaintext server", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		rec := &dialRecorder{localAddr: srv.Listener.Addr().String()}
		f := mustNewFetcher(t, hf.Config{
			Resolver:    publicResolver("93.184.216.34"),
			DialContext: rec.DialContext,
		})
		_, err := f.Fetch(context.Background(), "https://example.com/file")
		if !errors.Is(err, hf.ErrTLS) {
			t.Fatalf("err = %v, want ErrTLS", err)
		}
	})
}

func TestFetchStatusAndReadErrors(t *testing.T) {
	statuses := []int{http.StatusNoContent, http.StatusCreated, http.StatusNotFound, http.StatusInternalServerError}
	for _, code := range statuses {
		t.Run(fmt.Sprintf("status_%d", code), func(t *testing.T) {
			rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: code,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("body")),
					Request:    req,
				}, nil
			})
			f := mustNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: rt}})
			_, err := f.Fetch(context.Background(), "https://93.184.216.34/secret-token")
			if !errors.Is(err, hf.ErrStatus) {
				t.Fatalf("err = %v, want ErrStatus", err)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("%d", code)) {
				t.Fatalf("error missing status code: %v", err)
			}
			if strings.Contains(err.Error(), "secret-token") {
				t.Fatalf("error leaked URL path: %v", err)
			}
		})
	}

	t.Run("body read error", func(t *testing.T) {
		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        make(http.Header),
				Body:          io.NopCloser(errReader{err: errors.New("underlying secret read detail")}),
				ContentLength: -1,
				Request:       req,
			}, nil
		})
		f := mustNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: rt}})
		_, err := f.Fetch(context.Background(), "https://93.184.216.34/file")
		if !errors.Is(err, hf.ErrResponseRead) {
			t.Fatalf("err = %v, want ErrResponseRead", err)
		}
		if strings.Contains(err.Error(), "secret read detail") {
			t.Fatalf("error leaked underlying detail: %v", err)
		}
	})

	t.Run("writer error", func(t *testing.T) {
		rt := okRoundTripper("abc")
		f := mustNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: rt}})
		_, err := f.FetchTo(context.Background(), "https://93.184.216.34/file", errWriter{})
		if !errors.Is(err, hf.ErrWrite) {
			t.Fatalf("err = %v, want ErrWrite", err)
		}
	})
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("write failed secret") }

func TestTransportErrorIsSanitized(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	// Deliberately fail every dial; ensure the URL and dial detail are hidden.
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("dial secret detail for " + addr)
	}
	f := mustNewFetcher(t, hf.Config{
		Resolver:    publicResolver("93.184.216.34"),
		DialContext: dial,
		HTTPClient:  srv.Client(),
	})
	_, err := f.Fetch(context.Background(), "https://example.com/secret-path?not-allowed")
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, hf.ErrForbiddenURL) {
		// The query is rejected before any transport attempt.
		t.Fatalf("err = %v, want ErrForbiddenURL", err)
	}
	_, err = f.Fetch(context.Background(), "https://example.com/secret-path")
	if !errors.Is(err, hf.ErrTransport) {
		t.Fatalf("err = %v, want ErrTransport", err)
	}
	for _, leak := range []string{"secret-path", "secret detail", "93.184.216.34", "not-allowed"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("error leaked %q: %v", leak, err)
		}
	}
}

func TestFetchToNilWriter(t *testing.T) {
	f := mustNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: okRoundTripper("x")}})
	if _, err := f.FetchTo(context.Background(), "https://93.184.216.34/file", nil); !errors.Is(err, hf.ErrConfig) {
		t.Fatalf("err = %v, want ErrConfig", err)
	}
}

func TestFetchNilContextAndNilFetcher(t *testing.T) {
	var nilF *hf.Fetcher
	if _, err := nilF.Fetch(context.Background(), "https://93.184.216.34/file"); !errors.Is(err, hf.ErrConfig) {
		t.Fatalf("nil fetcher err = %v, want ErrConfig", err)
	}
	f := mustNewFetcher(t, hf.Config{HTTPClient: &http.Client{Transport: okRoundTripper("ok")}})
	//nolint:staticcheck // intentionally verify nil context normalization
	if got, err := f.Fetch(nil, "https://93.184.216.34/file"); err != nil || string(got) != "ok" {
		t.Fatalf("Fetch(nil ctx) = %q, %v", got, err)
	}
}
