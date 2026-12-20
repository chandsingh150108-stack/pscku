// Package httpsfetch implements bounded, SSRF-resistant HTTPS fetching for
// untrusted external manifest and artifact URLs.
//
// It enforces HTTPS only, rejects credentials/query/fragment/path confusion,
// refuses redirects, validates every resolved address against special-purpose
// ranges, and dials only the validated address while preserving the original
// hostname for TLS verification and the Host header. All transfers are bounded
// by byte and time limits, ambient proxy settings are ignored, and errors never
// contain raw URL material.
package httpsfetch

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
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// UserAgent is the fixed, sanitized User-Agent sent with every request.
	UserAgent = "pscku/0.1"

	// MaxURLBytes is the maximum accepted URL length.
	MaxURLBytes = 2048

	// DefaultMaxBytes is the default response size limit (4 MiB).
	DefaultMaxBytes int64 = 4 << 20
	// DefaultMaxHeaderBytes bounds response headers.
	DefaultMaxHeaderBytes int64 = 64 << 10
	// DefaultTimeout bounds the complete fetch, including resolution and body.
	DefaultTimeout = 30 * time.Second
	// DefaultResolveTimeout bounds DNS resolution.
	DefaultResolveTimeout = 10 * time.Second
	// DefaultConnectTimeout bounds each connection attempt.
	DefaultConnectTimeout = 10 * time.Second
	// DefaultTLSHandshakeTimeout bounds the TLS handshake.
	DefaultTLSHandshakeTimeout = 10 * time.Second
	// DefaultResponseHeaderTimeout bounds time to response headers.
	DefaultResponseHeaderTimeout = 15 * time.Second
	// DefaultReadTimeout bounds an idle body read.
	DefaultReadTimeout = 15 * time.Second
)

// Sentinel errors. Callers should classify failures with errors.Is.
var (
	ErrInvalidURL        = errors.New("httpsfetch: invalid URL")
	ErrUnsupportedScheme = errors.New("httpsfetch: unsupported URL scheme")
	ErrForbiddenURL      = errors.New("httpsfetch: forbidden URL component")
	ErrPathNotAllowed    = errors.New("httpsfetch: URL path is not allowed")
	ErrRedirect          = errors.New("httpsfetch: redirects are not followed")
	ErrTooLarge          = errors.New("httpsfetch: response exceeds size limit")
	ErrStatus            = errors.New("httpsfetch: unexpected HTTP status")
	ErrBlockedAddress    = errors.New("httpsfetch: resolved address is not publicly routable")
	ErrResolve           = errors.New("httpsfetch: DNS resolution failed")
	ErrTimeout           = errors.New("httpsfetch: timeout")
	ErrCanceled          = errors.New("httpsfetch: request canceled")
	ErrTLS               = errors.New("httpsfetch: TLS verification or handshake failed")
	ErrTransport         = errors.New("httpsfetch: HTTP transport failed")
	ErrResponseRead      = errors.New("httpsfetch: response read failed")
	ErrWrite             = errors.New("httpsfetch: response write failed")
	ErrConfig            = errors.New("httpsfetch: invalid configuration")
)

// Resolver resolves a hostname to IP addresses. *net.Resolver satisfies it.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Config configures a Fetcher. Zero values select the Default* settings.
//
// Resolver, DialContext, HTTPClient, and Clock are injectable seams for
// deterministic offline tests. They do not relax URL, redirect, TLS, proxy, or
// destination-address policy.
type Config struct {
	// MaxBytes bounds the response body. Zero uses DefaultMaxBytes.
	MaxBytes int64

	// Timeout bounds the complete operation (resolution, connect, headers, and
	// body). Zero uses DefaultTimeout.
	Timeout time.Duration
	// ResolveTimeout bounds DNS lookup. Zero uses DefaultResolveTimeout.
	ResolveTimeout time.Duration
	// ConnectTimeout bounds each dial attempt. Zero uses DefaultConnectTimeout.
	ConnectTimeout time.Duration
	// TLSHandshakeTimeout bounds the TLS handshake. Zero uses
	// DefaultTLSHandshakeTimeout.
	TLSHandshakeTimeout time.Duration
	// ResponseHeaderTimeout bounds waiting for response headers. Zero uses
	// DefaultResponseHeaderTimeout.
	ResponseHeaderTimeout time.Duration
	// ReadTimeout bounds an idle response-body read. Zero uses DefaultReadTimeout.
	ReadTimeout time.Duration
	// MaxHeaderBytes bounds response headers. Zero uses DefaultMaxHeaderBytes.
	MaxHeaderBytes int64

	// PathPrefix optionally restricts requests to paths equal to the prefix or
	// below it at a path-segment boundary. The prefix must begin with '/'.
	PathPrefix string
	// RequireRootPath rejects any URL path other than "" or "/".
	RequireRootPath bool

	// Resolver overrides DNS resolution. Nil uses net.DefaultResolver.
	Resolver Resolver
	// DialContext is the underlying dialer invoked with an already validated
	// IP:port target. It must not itself resolve hostnames. Nil uses net.Dialer.
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
	// HTTPClient supplies an optional client whose Transport is used (with
	// security settings re-enforced). Other client fields are ignored.
	HTTPClient *http.Client
	// Clock supplies the current time. Nil uses time.Now.
	Clock func() time.Time
}

// Fetcher performs safe, bounded HTTPS GET requests. It is safe for concurrent
// use. Construct it with New.
type Fetcher struct {
	maxBytes              int64
	timeout               time.Duration
	resolveTimeout        time.Duration
	connectTimeout        time.Duration
	tlsHandshakeTimeout   time.Duration
	responseHeaderTimeout time.Duration
	readTimeout           time.Duration
	maxHeaderBytes        int64
	pathPrefix            string
	requireRootPath       bool

	resolver      Resolver
	dial          func(ctx context.Context, network, address string) (net.Conn, error)
	clock         func() time.Time
	baseTransport *http.Transport
	injectedRT    http.RoundTripper
}

// New validates cfg and returns a Fetcher.
func New(cfg Config) (*Fetcher, error) {
	if cfg.MaxBytes < 0 {
		return nil, fmt.Errorf("%w: MaxBytes must not be negative", ErrConfig)
	}
	if cfg.MaxHeaderBytes < 0 {
		return nil, fmt.Errorf("%w: MaxHeaderBytes must not be negative", ErrConfig)
	}
	if err := checkNonNegativeDuration("Timeout", cfg.Timeout); err != nil {
		return nil, err
	}
	if err := checkNonNegativeDuration("ResolveTimeout", cfg.ResolveTimeout); err != nil {
		return nil, err
	}
	if err := checkNonNegativeDuration("ConnectTimeout", cfg.ConnectTimeout); err != nil {
		return nil, err
	}
	if err := checkNonNegativeDuration("TLSHandshakeTimeout", cfg.TLSHandshakeTimeout); err != nil {
		return nil, err
	}
	if err := checkNonNegativeDuration("ResponseHeaderTimeout", cfg.ResponseHeaderTimeout); err != nil {
		return nil, err
	}
	if err := checkNonNegativeDuration("ReadTimeout", cfg.ReadTimeout); err != nil {
		return nil, err
	}
	prefix, err := normalizePathPrefix(cfg.PathPrefix)
	if err != nil {
		return nil, err
	}

	if cfg.MaxBytes == 0 {
		cfg.MaxBytes = DefaultMaxBytes
	}
	if cfg.MaxHeaderBytes == 0 {
		cfg.MaxHeaderBytes = DefaultMaxHeaderBytes
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.ResolveTimeout == 0 {
		cfg.ResolveTimeout = DefaultResolveTimeout
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = DefaultConnectTimeout
	}
	if cfg.TLSHandshakeTimeout == 0 {
		cfg.TLSHandshakeTimeout = DefaultTLSHandshakeTimeout
	}
	if cfg.ResponseHeaderTimeout == 0 {
		cfg.ResponseHeaderTimeout = DefaultResponseHeaderTimeout
	}
	if cfg.ReadTimeout == 0 {
		cfg.ReadTimeout = DefaultReadTimeout
	}

	resolver := cfg.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	dial := cfg.DialContext
	if dial == nil {
		d := &net.Dialer{Timeout: cfg.ConnectTimeout, KeepAlive: 30 * time.Second}
		dial = d.DialContext
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	f := &Fetcher{
		maxBytes:              cfg.MaxBytes,
		timeout:               cfg.Timeout,
		resolveTimeout:        cfg.ResolveTimeout,
		connectTimeout:        cfg.ConnectTimeout,
		tlsHandshakeTimeout:   cfg.TLSHandshakeTimeout,
		responseHeaderTimeout: cfg.ResponseHeaderTimeout,
		readTimeout:           cfg.ReadTimeout,
		maxHeaderBytes:        cfg.MaxHeaderBytes,
		pathPrefix:            prefix,
		requireRootPath:       cfg.RequireRootPath,
		resolver:              resolver,
		dial:                  dial,
		clock:                 clock,
		baseTransport: &http.Transport{
			Proxy:                  nil, // never honor ambient proxy settings
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    cfg.TLSHandshakeTimeout,
			ResponseHeaderTimeout:  cfg.ResponseHeaderTimeout,
			ExpectContinueTimeout:  time.Second,
			DisableCompression:     true,
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: cfg.MaxHeaderBytes,
		},
	}
	if cfg.HTTPClient != nil && cfg.HTTPClient.Transport != nil {
		f.injectedRT = cfg.HTTPClient.Transport
	}
	return f, nil
}

func checkNonNegativeDuration(name string, d time.Duration) error {
	if d < 0 {
		return fmt.Errorf("%w: %s must not be negative", ErrConfig, name)
	}
	return nil
}

func normalizePathPrefix(p string) (string, error) {
	if p == "" {
		return "", nil
	}
	if len(p) > MaxURLBytes {
		return "", fmt.Errorf("%w: PathPrefix is too long", ErrConfig)
	}
	if !utf8.ValidString(p) {
		return "", fmt.Errorf("%w: PathPrefix is not valid UTF-8", ErrConfig)
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("%w: PathPrefix must begin with '/'", ErrConfig)
	}
	if strings.ContainsAny(p, "?#\\") {
		return "", fmt.Errorf("%w: PathPrefix contains a forbidden character", ErrConfig)
	}
	for _, r := range p {
		if r <= 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: PathPrefix contains whitespace or a control character", ErrConfig)
		}
	}
	if err := checkPercentEscapes(p); err != nil {
		return "", fmt.Errorf("%w: PathPrefix contains a forbidden escape", ErrConfig)
	}
	decoded, err := url.PathUnescape(p)
	if err != nil {
		return "", fmt.Errorf("%w: PathPrefix is malformed", ErrConfig)
	}
	if hasDotSegments(decoded) {
		return "", fmt.Errorf("%w: PathPrefix must not contain dot segments", ErrConfig)
	}
	if strings.HasSuffix(decoded, "/") && decoded != "/" {
		decoded = strings.TrimRight(decoded, "/")
	}
	if decoded == "" {
		decoded = "/"
	}
	if path.Clean(decoded) != decoded {
		return "", fmt.Errorf("%w: PathPrefix must be a clean path", ErrConfig)
	}
	return decoded, nil
}

// Fetch retrieves the response body from rawURL under the configured policy.
// It is compatible with the external.Fetcher interface.
func (f *Fetcher) Fetch(ctx context.Context, rawURL string) ([]byte, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: nil fetcher", ErrConfig)
	}
	var buf bytes.Buffer
	if _, err := f.fetchTo(ctx, rawURL, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// FetchTo streams the response body to dst while enforcing the same limits as
// Fetch. It returns the number of bytes written to dst. Callers must discard
// partial output when an error is returned.
func (f *Fetcher) FetchTo(ctx context.Context, rawURL string, dst io.Writer) (int64, error) {
	if f == nil {
		return 0, fmt.Errorf("%w: nil fetcher", ErrConfig)
	}
	if dst == nil {
		return 0, fmt.Errorf("%w: destination writer is nil", ErrConfig)
	}
	return f.fetchTo(ctx, rawURL, dst)
}

func (f *Fetcher) fetchTo(ctx context.Context, rawURL string, dst io.Writer) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, contextFailure(err)
	}

	u, err := f.validateURL(rawURL)
	if err != nil {
		return 0, err
	}
	started := f.now()

	reqCtx := ctx
	if f.timeout > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, f.timeout)
		defer cancel()
	}
	addrs, err := f.resolveAndValidate(reqCtx, u.Hostname())
	if err != nil {
		return 0, err
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, fmt.Errorf("%w: could not construct request", ErrInvalidURL)
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "identity")
	req.Close = true

	rt, cleanup := f.requestTransport(addrs)
	defer cleanup()

	client := &http.Client{
		Transport: rt,
		Jar:       nil,
		Timeout:   0, // reqCtx enforces the configured total timeout
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, f.classifyRequestError(reqCtx, err)
	}
	if resp == nil || resp.Body == nil {
		return 0, ErrTransport
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		return 0, ErrRedirect
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("%w: status %d", ErrStatus, resp.StatusCode)
	}
	if resp.ContentLength > f.maxBytes {
		return 0, fmt.Errorf("%w: limit %d bytes", ErrTooLarge, f.maxBytes)
	}

	// Closing the body unblocks a reader that is waiting on the network when
	// the request context is canceled or times out. Custom RoundTrippers still
	// get the context checked around every Read.
	stopClose := context.AfterFunc(reqCtx, func() { _ = resp.Body.Close() })
	defer stopClose()

	var (
		timerMu      sync.Mutex
		readTimer    *time.Timer
		readTimedOut bool
	)
	armReadTimer := func() {
		if f.readTimeout <= 0 {
			return
		}
		timerMu.Lock()
		defer timerMu.Unlock()
		if readTimer == nil {
			readTimer = time.AfterFunc(f.readTimeout, func() {
				timerMu.Lock()
				readTimedOut = true
				timerMu.Unlock()
				_ = resp.Body.Close()
			})
		} else {
			readTimer.Reset(f.readTimeout)
		}
	}
	stopReadTimer := func() {
		timerMu.Lock()
		if readTimer != nil {
			readTimer.Stop()
		}
		timerMu.Unlock()
	}
	defer stopReadTimer()

	buf := make([]byte, 32*1024)
	var written int64
	emptyReads := 0

	for {
		if err := reqCtx.Err(); err != nil {
			return written, contextFailure(err)
		}
		now := f.now()
		if f.timeout > 0 && now.Sub(started) >= f.timeout {
			return written, safeWrap(ErrTimeout, context.DeadlineExceeded)
		}
		armReadTimer()
		readStart := f.now()
		n, rerr := resp.Body.Read(buf)
		timerMu.Lock()
		timedOut := readTimedOut
		timerMu.Unlock()
		if timedOut {
			return written, safeWrap(ErrTimeout, context.DeadlineExceeded)
		}
		if n > 0 {
			if f.readTimeout > 0 && f.now().Sub(readStart) >= f.readTimeout {
				return written, safeWrap(ErrTimeout, context.DeadlineExceeded)
			}
			if written+int64(n) > f.maxBytes {
				return written, fmt.Errorf("%w: limit %d bytes", ErrTooLarge, f.maxBytes)
			}
			mw, werr := dst.Write(buf[:n])
			if mw > 0 {
				written += int64(mw)
			}
			if werr != nil || mw != n {
				return written, ErrWrite
			}
			emptyReads = 0
		} else if rerr == nil {
			emptyReads++
			if emptyReads > 100 {
				return written, ErrResponseRead
			}
		}
		if rerr != nil {
			if ctxErr := reqCtx.Err(); ctxErr != nil {
				return written, contextFailure(ctxErr)
			}
			if errors.Is(rerr, io.EOF) {
				break
			}
			return written, classifyReadError(rerr)
		}
	}
	if err := reqCtx.Err(); err != nil {
		return written, contextFailure(err)
	}
	return written, nil
}

func (f *Fetcher) now() time.Time {
	if f.clock != nil {
		return f.clock()
	}
	return time.Now()
}

// validateURL validates rawURL and applies path policy. Error messages are
// fixed templates and never include the raw URL.
func (f *Fetcher) validateURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: URL is empty", ErrInvalidURL)
	}
	if len(raw) > MaxURLBytes {
		return nil, fmt.Errorf("%w: URL exceeds %d bytes", ErrInvalidURL, MaxURLBytes)
	}
	if !utf8.ValidString(raw) {
		return nil, fmt.Errorf("%w: URL is not valid UTF-8", ErrInvalidURL)
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return nil, fmt.Errorf("%w: URL contains whitespace or a control character", ErrInvalidURL)
		}
		if r == '\\' {
			return nil, fmt.Errorf("%w: URL contains a backslash", ErrForbiddenURL)
		}
	}
	if strings.ContainsAny(raw, "?#") {
		return nil, fmt.Errorf("%w: query and fragment are not allowed", ErrForbiddenURL)
	}
	if err := checkPercentEscapes(raw); err != nil {
		return nil, err
	}

	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL", ErrInvalidURL)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("%w: only https is allowed", ErrUnsupportedScheme)
	}
	u.Scheme = "https"
	if u.Opaque != "" {
		return nil, fmt.Errorf("%w: opaque URLs are not allowed", ErrInvalidURL)
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return nil, fmt.Errorf("%w: userinfo is not allowed", ErrForbiddenURL)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("%w: query and fragment are not allowed", ErrForbiddenURL)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("%w: URL must include a host", ErrInvalidURL)
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, fmt.Errorf("%w: URL has an empty port", ErrInvalidURL)
	}
	if err := validateHostAndPort(u.Hostname(), u.Port()); err != nil {
		return nil, err
	}
	if u.Path != "" && !strings.HasPrefix(u.Path, "/") {
		return nil, fmt.Errorf("%w: URL path must be absolute", ErrInvalidURL)
	}
	if strings.ContainsAny(u.Path, "\\") {
		return nil, fmt.Errorf("%w: URL path contains a backslash", ErrForbiddenURL)
	}
	for _, r := range u.Path {
		if r < 0x20 || r == 0x7f {
			return nil, fmt.Errorf("%w: URL path contains a control character", ErrInvalidURL)
		}
	}
	if hasDotSegments(u.EscapedPath()) || hasDotSegments(u.Path) {
		return nil, fmt.Errorf("%w: URL path must not contain dot segments", ErrForbiddenURL)
	}

	if f.requireRootPath && u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("%w: only the root path is allowed", ErrPathNotAllowed)
	}
	if f.pathPrefix != "" && f.pathPrefix != "/" {
		p := u.Path
		if p == "" {
			p = "/"
		}
		if p != f.pathPrefix && !strings.HasPrefix(p, f.pathPrefix+"/") {
			return nil, fmt.Errorf("%w: path is outside the configured prefix", ErrPathNotAllowed)
		}
	}
	return u, nil
}

func checkPercentEscapes(raw string) error {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' {
			continue
		}
		if i+2 >= len(raw) {
			return fmt.Errorf("%w: malformed percent escape", ErrInvalidURL)
		}
		hi, ok := fromHex(raw[i+1])
		if !ok {
			return fmt.Errorf("%w: malformed percent escape", ErrInvalidURL)
		}
		lo, ok := fromHex(raw[i+2])
		if !ok {
			return fmt.Errorf("%w: malformed percent escape", ErrInvalidURL)
		}
		b := hi<<4 | lo
		switch {
		case b <= 0x20 || b == 0x7f:
			return fmt.Errorf("%w: percent-encoded control character", ErrForbiddenURL)
		case b == '.' || b == '/' || b == '\\' || b == '?' || b == '#':
			return fmt.Errorf("%w: percent-encoded path delimiter", ErrForbiddenURL)
		}
		i += 2
	}
	return nil
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func hasDotSegments(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func validateHostAndPort(host, port string) error {
	if host == "" {
		return fmt.Errorf("%w: host is empty", ErrInvalidURL)
	}
	if port != "" {
		if strings.HasPrefix(port, "+") || strings.HasPrefix(port, "-") {
			return fmt.Errorf("%w: invalid port", ErrInvalidURL)
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("%w: invalid port", ErrInvalidURL)
		}
	}
	if strings.Contains(host, "%") {
		return fmt.Errorf("%w: host must not contain a zone identifier", ErrInvalidURL)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return fmt.Errorf("%w: host must not contain a zone identifier", ErrInvalidURL)
		}
		return nil
	}
	if strings.HasSuffix(host, ".") {
		return fmt.Errorf("%w: host must not end with a dot", ErrInvalidURL)
	}
	if len(host) > 253 {
		return fmt.Errorf("%w: host is too long", ErrInvalidURL)
	}
	for _, r := range host {
		if r > 0x7f {
			return fmt.Errorf("%w: host must be ASCII", ErrInvalidURL)
		}
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("%w: invalid host label", ErrInvalidURL)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("%w: invalid host label", ErrInvalidURL)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("%w: invalid character in host", ErrInvalidURL)
			}
		}
	}
	return nil
}

func isBlockedHostname(host string) bool {
	h := strings.ToLower(host)
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	switch h {
	case "metadata.google.internal", "metadata.goog":
		return true
	}
	return false
}

var (
	blockedIPv4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.31.196.0/24"),
		netip.MustParsePrefix("192.52.193.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("192.175.48.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	blockedIPv6 = []netip.Prefix{
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("::ffff:0:0/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("fec0::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	ipv6Global     = netip.MustParsePrefix("2000::/3")
)

func (f *Fetcher) resolveAndValidate(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		checked, err := validatePublicAddr(ip)
		if err != nil {
			return nil, err
		}
		return []netip.Addr{checked}, nil
	}
	if isBlockedHostname(host) {
		return nil, fmt.Errorf("%w: local or metadata hostname", ErrBlockedAddress)
	}

	rctx := ctx
	if f.resolveTimeout > 0 {
		var cancel context.CancelFunc
		rctx, cancel = context.WithTimeout(ctx, f.resolveTimeout)
		defer cancel()
	}
	ips, err := f.resolver.LookupIPAddr(rctx, host)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, contextFailure(ctxErr)
		}
		if errors.Is(rctx.Err(), context.DeadlineExceeded) {
			return nil, safeWrap(ErrTimeout, context.DeadlineExceeded)
		}
		return nil, safeWrap(ErrResolve, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: no addresses returned", ErrResolve)
	}

	seen := make(map[netip.Addr]struct{}, len(ips))
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if ip.Zone != "" {
			return nil, fmt.Errorf("%w: zoned addresses are not allowed", ErrBlockedAddress)
		}
		var a netip.Addr
		if v4 := ip.IP.To4(); v4 != nil {
			var b [4]byte
			copy(b[:], v4)
			a = netip.AddrFrom4(b)
		} else {
			var ok bool
			a, ok = netip.AddrFromSlice(ip.IP)
			if !ok {
				return nil, fmt.Errorf("%w: resolver returned an invalid address", ErrResolve)
			}
			if a.Is4In6() {
				a = a.Unmap()
			}
		}
		checked, err := validatePublicAddr(a)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[checked]; dup {
			continue
		}
		seen[checked] = struct{}{}
		addrs = append(addrs, checked)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: no usable addresses returned", ErrResolve)
	}
	return addrs, nil
}

func validatePublicAddr(a netip.Addr) (netip.Addr, error) {
	if !a.IsValid() || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%w: invalid address", ErrBlockedAddress)
	}
	a = a.Unmap()
	if a.Is4() {
		if isBlockedIPv4(a) {
			return netip.Addr{}, fmt.Errorf("%w: special-purpose IPv4 range", ErrBlockedAddress)
		}
		return a, nil
	}
	if nat64WellKnown.Contains(a) {
		b := a.As16()
		v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		if isBlockedIPv4(v4) {
			return netip.Addr{}, fmt.Errorf("%w: NAT64 address embeds a special-purpose IPv4 range", ErrBlockedAddress)
		}
		return a, nil
	}
	if !a.IsGlobalUnicast() || isBlockedIPv6(a) || !ipv6Global.Contains(a) {
		return netip.Addr{}, fmt.Errorf("%w: special-purpose IPv6 range", ErrBlockedAddress)
	}
	return a, nil
}

func isBlockedIPv4(a netip.Addr) bool {
	for _, p := range blockedIPv4 {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func isBlockedIPv6(a netip.Addr) bool {
	for _, p := range blockedIPv6 {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// requestTransport returns a per-request transport whose dialer is pinned to
// the already validated addresses. For custom RoundTrippers the addresses were
// still validated and resolved once before this call.
func (f *Fetcher) requestTransport(addrs []netip.Addr) (http.RoundTripper, func()) {
	var base http.RoundTripper = f.baseTransport
	if f.injectedRT != nil {
		base = f.injectedRT
	}
	tr, ok := base.(*http.Transport)
	if !ok {
		return base, func() {}
	}
	ctr := tr.Clone()
	ctr.Proxy = nil
	ctr.Dial = nil
	ctr.DialTLS = nil
	ctr.DialTLSContext = nil
	ctr.DialContext = f.dialPinned(addrs)
	ctr.DisableCompression = true
	ctr.DisableKeepAlives = true
	ctr.TLSHandshakeTimeout = f.tlsHandshakeTimeout
	ctr.ResponseHeaderTimeout = f.responseHeaderTimeout
	ctr.MaxResponseHeaderBytes = f.maxHeaderBytes

	var tc *tls.Config
	if ctr.TLSClientConfig != nil {
		tc = ctr.TLSClientConfig.Clone()
	} else {
		tc = &tls.Config{}
	}
	tc.InsecureSkipVerify = false
	if tc.MinVersion < tls.VersionTLS12 {
		tc.MinVersion = tls.VersionTLS12
	}
	tc.ServerName = "" // derived from the original URL host by net/http
	tc.VerifyPeerCertificate = nil
	tc.VerifyConnection = nil
	ctr.TLSClientConfig = tc

	return ctr, ctr.CloseIdleConnections
}

func (f *Fetcher) dialPinned(addrs []netip.Addr) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if len(addrs) == 0 {
			return nil, fmt.Errorf("%w: no validated address", ErrBlockedAddress)
		}
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: malformed dial address", ErrTransport)
		}
		if port == "" {
			port = "443"
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("%w: invalid dial port", ErrInvalidURL)
		}

		var lastErr error
		for _, a := range addrs {
			target := net.JoinHostPort(a.String(), port)
			dctx := ctx
			var cancel context.CancelFunc
			if f.connectTimeout > 0 {
				dctx, cancel = context.WithTimeout(ctx, f.connectTimeout)
			}
			conn, err := f.dial(dctx, network, target)
			if cancel != nil {
				cancel()
			}
			if err == nil {
				return conn, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				break
			}
		}
		if lastErr == nil {
			lastErr = errors.New("dial failed")
		}
		return nil, lastErr
	}
}

func (f *Fetcher) classifyRequestError(ctx context.Context, err error) error {
	if ctx != nil && ctx.Err() != nil {
		return contextFailure(ctx.Err())
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		if ue.Timeout() {
			return safeWrap(ErrTimeout, context.DeadlineExceeded)
		}
		err = ue.Err
	}
	if errors.Is(err, context.Canceled) {
		return safeWrap(ErrCanceled, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return safeWrap(ErrTimeout, context.DeadlineExceeded)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return safeWrap(ErrTimeout, context.DeadlineExceeded)
	}
	if isTLSError(err) {
		return ErrTLS
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return ErrResolve
	}
	return ErrTransport
}

func classifyReadError(err error) error {
	if errors.Is(err, context.Canceled) {
		return safeWrap(ErrCanceled, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return safeWrap(ErrTimeout, context.DeadlineExceeded)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return safeWrap(ErrTimeout, context.DeadlineExceeded)
	}
	if isTLSError(err) {
		return ErrTLS
	}
	return ErrResponseRead
}

func isTLSError(err error) bool {
	if err == nil {
		return false
	}
	var certErr *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	if errors.As(err, &certErr) || errors.As(err, &unknown) || errors.As(err, &hostErr) ||
		errors.As(err, &invalid) || errors.As(err, &record) || errors.As(err, &alert) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "tls:") ||
		strings.Contains(msg, "x509:") ||
		strings.Contains(msg, "server gave HTTP response to HTTPS client")
}

func contextFailure(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return safeWrap(ErrCanceled, context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return safeWrap(ErrTimeout, context.DeadlineExceeded)
	default:
		return safeWrap(ErrTransport, err)
	}
}

// safeError preserves errors.Is/errors.As identity for kind and cause while
// exposing only the fixed sentinel message. Underlying transport/URL text is
// never rendered, preventing URL credentials or query material from leaking
// through error strings.
type safeError struct {
	kind  error
	cause error
}

func (e *safeError) Error() string {
	if e.kind != nil {
		return e.kind.Error()
	}
	return "httpsfetch: error"
}

func (e *safeError) Unwrap() []error {
	if e.cause != nil && e.cause != e.kind {
		return []error{e.kind, e.cause}
	}
	return []error{e.kind}
}

func safeWrap(kind, cause error) error {
	if cause == nil {
		return kind
	}
	return &safeError{kind: kind, cause: cause}
}
