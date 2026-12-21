package aur

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type failingReadCloser struct {
	err error
}

func (r failingReadCloser) Read([]byte) (int, error) { return 0, r.err }
func (r failingReadCloser) Close() error             { return nil }

type partialErrorBody struct {
	data []byte
	err  error
}

func (b *partialErrorBody) Read(p []byte) (int, error) {
	if len(b.data) > 0 {
		n := copy(p, b.data)
		b.data = b.data[n:]
		return n, nil
	}
	return 0, b.err
}
func (b *partialErrorBody) Close() error { return nil }

type cancelingErrorBody struct {
	cancel context.CancelFunc
	err    error
}

func (b *cancelingErrorBody) Read([]byte) (int, error) {
	if b.cancel != nil {
		b.cancel()
		b.cancel = nil
	}
	return 0, b.err
}
func (b *cancelingErrorBody) Close() error { return nil }

type timeoutTestError struct{}

func (timeoutTestError) Error() string   { return "SECRET-TIMEOUT-DETAIL" }
func (timeoutTestError) Timeout() bool   { return true }
func (timeoutTestError) Temporary() bool { return true }

func newTransportTestClient(rt http.RoundTripper) *Client {
	return &Client{
		BaseURL:    "https://aur.example.invalid",
		HTTPClient: &http.Client{Transport: rt},
		MaxRetries: 0,
		RetryDelay: 0,
	}
}

func okBodyResponse(req *http.Request, status int, body io.ReadCloser) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     make(http.Header),
		Body:       body,
		Request:    req,
	}
}

func TestTransportErrorSanitizedAndIsTransportOnly(t *testing.T) {
	const (
		sentinel = "SECRET-CAUSE-https://aur.example.invalid/rpc/v5/search/secretquerytoken?arg%5B%5D=secrettargettoken"
		secret   = "secretquerytoken"
		target   = "secrettargettoken"
	)
	cause := errors.New(sentinel)
	te := &TransportError{Op: "search", Phase: "timeout", Timeout: true, Err: cause}
	msg := te.Error()
	if msg == "" {
		t.Fatal("Error() returned empty string")
	}
	for _, leak := range []string{sentinel, secret, target, "aur.example.invalid", "arg%5B%5D"} {
		if strings.Contains(msg, leak) {
			t.Fatalf("TransportError.Error() leaked %q: %q", leak, msg)
		}
	}
	if !strings.Contains(msg, "transport") {
		t.Fatalf("Error() = %q, want fixed transport text", msg)
	}
	if !errors.Is(te, cause) {
		t.Fatal("TransportError does not unwrap to cause")
	}
	if !IsTransportOnly(te) {
		t.Fatal("IsTransportOnly(direct TransportError) = false")
	}
	if !IsTransportOnly(fmt.Errorf("outer: %w", te)) {
		t.Fatal("IsTransportOnly(wrapped TransportError) = false")
	}
	if !IsTransportOnly(errors.Join(errors.New("other"), te)) {
		t.Fatal("IsTransportOnly(joined TransportError) = false")
	}
	for _, nonTransport := range []error{
		nil,
		errors.New("dial tcp: connection refused"),
		errors.New("EOF"),
		context.Canceled,
		context.DeadlineExceeded,
		&url.Error{Op: "Get", URL: "https://example.invalid", Err: errors.New("redirect")},
		&TransportError{},
	} {
		if nonTransport == nil {
			if IsTransportOnly(nil) {
				t.Fatal("IsTransportOnly(nil) = true")
			}
			continue
		}
		if _, isTyped := nonTransport.(*TransportError); isTyped {
			continue
		}
		if IsTransportOnly(nonTransport) {
			t.Fatalf("IsTransportOnly(%T %v) = true, want false", nonTransport, nonTransport)
		}
	}
	var nilTransport *TransportError
	if IsTransportOnly(nilTransport) {
		t.Fatal("IsTransportOnly(typed nil TransportError) = true")
	}
	if got := nilTransport.Error(); got == "" {
		t.Fatal("nil TransportError.Error() empty")
	}

	// Hostile public fields must not inject content into the fixed error text.
	hostile := &TransportError{Op: secret, Phase: sentinel, Err: cause}
	hostileMsg := hostile.Error()
	for _, leak := range []string{secret, sentinel, target} {
		if strings.Contains(hostileMsg, leak) {
			t.Fatalf("Hostile TransportError.Error() leaked %q: %q", leak, hostileMsg)
		}
	}
}

func TestTransportClassification(t *testing.T) {
	const (
		secret = "secretquerytoken"
		target = "secrettargettoken"
	)
	cases := []struct {
		name        string
		err         error
		want        bool
		wantPhase   string
		wantTimeout bool
	}{
		{
			name:      "dns",
			err:       &net.DNSError{Err: "SECRET-DNS-DETAIL", Name: "aur.example.invalid", IsNotFound: true},
			want:      true,
			wantPhase: "dns",
		},
		{
			name:        "dns timeout",
			err:         &net.DNSError{Err: "SECRET-DNS-TIMEOUT", Name: "aur.example.invalid", IsTimeout: true},
			want:        true,
			wantPhase:   "dns",
			wantTimeout: true,
		},
		{
			name: "connect refused net op",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED},
			},
			want:      true,
			wantPhase: "connect",
		},
		{
			name:      "refused wrapped syscall",
			err:       fmt.Errorf("wrapped: %w", syscall.ECONNREFUSED),
			want:      true,
			wantPhase: "connect",
		},
		{
			name: "reset net op",
			err: &net.OpError{
				Op:  "read",
				Net: "tcp",
				Err: &os.SyscallError{Syscall: "read", Err: syscall.ECONNRESET},
			},
			want:      true,
			wantPhase: "reset",
		},
		{
			name:      "reset direct syscall",
			err:       syscall.ECONNRESET,
			want:      true,
			wantPhase: "reset",
		},
		{
			name: "unreachable network",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: &os.SyscallError{Syscall: "connect", Err: syscall.ENETUNREACH},
			},
			want:      true,
			wantPhase: "unreachable",
		},
		{
			name: "unreachable host",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: &os.SyscallError{Syscall: "connect", Err: syscall.EHOSTUNREACH},
			},
			want:      true,
			wantPhase: "unreachable",
		},
		{
			name:        "network timeout",
			err:         &net.OpError{Op: "dial", Net: "tcp", Err: timeoutTestError{}},
			want:        true,
			wantPhase:   "timeout",
			wantTimeout: true,
		},
		{
			name:        "client internal deadline with background ctx",
			err:         fmt.Errorf("client timeout: %w", context.DeadlineExceeded),
			want:        true,
			wantPhase:   "timeout",
			wantTimeout: true,
		},
		{
			name:      "eof",
			err:       io.EOF,
			want:      true,
			wantPhase: "eof",
		},
		{
			name:      "unexpected eof",
			err:       io.ErrUnexpectedEOF,
			want:      true,
			wantPhase: "eof",
		},
		{
			name:      "generic dial op error",
			err:       &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("SECRET-DIAL")},
			want:      true,
			wantPhase: "connect",
		},
		{
			name: "arbitrary string is never inferred",
			err:  errors.New("dial tcp: connection refused SECRET"),
			want: false,
		},
		{
			name: "tls certificate verification",
			err: &tls.CertificateVerificationError{
				Err: x509.UnknownAuthorityError{},
			},
			want: false,
		},
		{
			name: "x509 unknown authority",
			err:  x509.UnknownAuthorityError{},
			want: false,
		},
		{
			name: "x509 hostname",
			err:  x509.HostnameError{Host: "SECRET-HOST"},
			want: false,
		},
		{
			name: "tls record header",
			err:  tls.RecordHeaderError{Msg: "SECRET-TLS-RECORD"},
			want: false,
		},
		{
			name: "tls alert",
			err:  tls.AlertError(40),
			want: false,
		},
		{
			name: "tls remote alert net op",
			err:  &net.OpError{Op: "remote error", Err: errors.New("SECRET-TLS-REMOTE-ALERT")},
			want: false,
		},
		{
			name: "tls local error net op",
			err:  &net.OpError{Op: "local error", Err: errors.New("SECRET-TLS-LOCAL-ERROR")},
			want: false,
		},
		{
			name: "tls wrapped in url error",
			err: &url.Error{
				Op:  "Get",
				URL: "https://aur.example.invalid/rpc/v5/search/" + secret + "?arg%5B%5D=" + target,
				Err: &tls.CertificateVerificationError{Err: x509.HostnameError{Host: "aur.example.invalid"}},
			},
			want: false,
		},
		{
			name: "redirect error",
			err:  errors.New("stopped after 10 redirects SECRET"),
			want: false,
		},
		{
			name: "unsupported scheme error",
			err:  &url.Error{Op: "Get", URL: "ftp://aur.example.invalid/secret", Err: errors.New("unsupported protocol scheme \"ftp\"")},
			want: false,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return nil, tc.err
			}))
			_, err := c.Search(context.Background(), secret)
			if err == nil {
				t.Fatal("Search succeeded, want error")
			}
			var transportErr *TransportError
			got := errors.As(err, &transportErr)
			if got != tc.want {
				t.Fatalf("errors.As(*TransportError) = %v, want %v (err = %T %v)", got, tc.want, err, err)
			}
			if IsTransportOnly(err) != tc.want {
				t.Fatalf("IsTransportOnly = %v, want %v", IsTransportOnly(err), tc.want)
			}
			if !tc.want {
				return
			}
			if transportErr.Phase != tc.wantPhase {
				t.Errorf("Phase = %q, want %q", transportErr.Phase, tc.wantPhase)
			}
			if transportErr.Timeout != tc.wantTimeout {
				t.Errorf("Timeout = %v, want %v", transportErr.Timeout, tc.wantTimeout)
			}
			if transportErr.Op != "search" {
				t.Errorf("Op = %q, want search", transportErr.Op)
			}
			if transportErr.Err == nil {
				t.Error("Err is nil, want classified cause")
			}
			text := err.Error()
			for _, leak := range []string{"SECRET", secret, target, "aur.example.invalid"} {
				if strings.Contains(text, leak) {
					t.Errorf("error text leaked %q: %q", leak, text)
				}
			}
		})
	}
}

func TestTransportClassificationInfoOp(t *testing.T) {
	const target = "secrettargettoken"
	c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, &net.OpError{
			Op:  "dial",
			Net: "tcp",
			Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED},
		}
	}))
	_, err := c.Info(context.Background(), target)
	var te *TransportError
	if !errors.As(err, &te) {
		t.Fatalf("Info error = %T (%v), want *TransportError", err, err)
	}
	if te.Op != "multiinfo" && te.Op != "info" {
		t.Errorf("Op = %q, want bounded info operation token", te.Op)
	}
	if te.Phase != "connect" || te.Timeout {
		t.Errorf("TransportError = %+v, want connect timeout=false", te)
	}
	if !IsTransportOnly(err) {
		t.Fatal("IsTransportOnly(info connect error) = false")
	}
	if strings.Contains(err.Error(), target) {
		t.Fatalf("error leaked target: %q", err.Error())
	}
}

func TestTransportBodyReadFailures(t *testing.T) {
	const (
		secret = "secretquerytoken"
		target = "secrettargettoken"
	)

	t.Run("plain read error after partial json", func(t *testing.T) {
		cause := errors.New("SECRET-BODY-READ detail " + secret + " " + target)
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return okBodyResponse(req, http.StatusOK, &partialErrorBody{
				data: []byte(`{"version":5`),
				err:  cause,
			}), nil
		}))
		_, err := c.Search(context.Background(), secret)
		var te *TransportError
		if !errors.As(err, &te) {
			t.Fatalf("error = %T (%v), want *TransportError", err, err)
		}
		if !IsTransportOnly(err) {
			t.Fatal("body read failure must be transport-only")
		}
		if te.Phase != "body_read" || te.Timeout {
			t.Errorf("TransportError = %+v, want body_read timeout=false", te)
		}
		if !errors.Is(err, cause) {
			t.Errorf("errors.Is(err, cause) = false; want cause preserved")
		}
		var malformed *MalformedResponseError
		if errors.As(err, &malformed) {
			t.Errorf("body read failure was misclassified as malformed JSON: %v", err)
		}
		for _, leak := range []string{"SECRET", secret, target} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("error text leaked %q: %q", leak, err.Error())
			}
		}
	})

	t.Run("unexpected eof body", func(t *testing.T) {
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return okBodyResponse(req, http.StatusOK, &failingReadCloser{err: io.ErrUnexpectedEOF}), nil
		}))
		_, err := c.Search(context.Background(), "foo")
		var te *TransportError
		if !errors.As(err, &te) || !IsTransportOnly(err) {
			t.Fatalf("error = %T (%v), want transport body_read", err, err)
		}
		if te.Phase != "body_read" || te.Timeout {
			t.Errorf("TransportError = %+v, want body_read timeout=false", te)
		}
	})

	t.Run("connection reset while reading body", func(t *testing.T) {
		reset := &net.OpError{
			Op:  "read",
			Net: "tcp",
			Err: &os.SyscallError{Syscall: "read", Err: syscall.ECONNRESET},
		}
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return okBodyResponse(req, http.StatusOK, &failingReadCloser{err: reset}), nil
		}))
		_, err := c.Search(context.Background(), "foo")
		var te *TransportError
		if !errors.As(err, &te) || !IsTransportOnly(err) {
			t.Fatalf("error = %T (%v), want transport body_read", err, err)
		}
		if te.Phase != "body_read" || te.Timeout {
			t.Errorf("TransportError = %+v, want body_read timeout=false", te)
		}
	})

	t.Run("timeout while reading body", func(t *testing.T) {
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return okBodyResponse(req, http.StatusOK, &failingReadCloser{err: timeoutTestError{}}), nil
		}))
		_, err := c.Search(context.Background(), "foo")
		var te *TransportError
		if !errors.As(err, &te) || !IsTransportOnly(err) {
			t.Fatalf("error = %T (%v), want transport body_read", err, err)
		}
		if te.Phase != "body_read" || !te.Timeout {
			t.Errorf("TransportError = %+v, want body_read timeout=true", te)
		}
	})

	t.Run("tls record failure while reading body is non-transport", func(t *testing.T) {
		bodyErr := tls.RecordHeaderError{Msg: "SECRET-TLS-RECORD"}
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return okBodyResponse(req, http.StatusOK, &failingReadCloser{err: bodyErr}), nil
		}))
		_, err := c.Search(context.Background(), "foo")
		if err == nil {
			t.Fatal("Search succeeded, want read error")
		}
		if IsTransportOnly(err) {
			t.Fatalf("TLS body failure classified as transport: %T %v", err, err)
		}
		var te *TransportError
		if errors.As(err, &te) {
			t.Fatalf("TLS body failure wrapped in TransportError: %+v", te)
		}
	})

	t.Run("context cancellation during non-2xx body read is not transport", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return okBodyResponse(req, http.StatusNotFound, &cancelingErrorBody{
				cancel: cancel,
				err:    errors.New("SECRET-BODY-CANCEL"),
			}), nil
		}))
		_, err := c.Search(ctx, "foo")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %T (%v), want context.Canceled", err, err)
		}
		if IsTransportOnly(err) {
			t.Fatalf("context cancellation classified as transport: %T %v", err, err)
		}
		var te *TransportError
		if errors.As(err, &te) {
			t.Fatalf("context cancellation wrapped in TransportError: %+v", te)
		}
	})

	t.Run("context cancellation during body read is not transport", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return okBodyResponse(req, http.StatusOK, &cancelingErrorBody{
				cancel: cancel,
				err:    errors.New("SECRET-BODY-CANCEL"),
			}), nil
		}))
		_, err := c.Search(ctx, "foo")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %T (%v), want context.Canceled", err, err)
		}
		if IsTransportOnly(err) {
			t.Fatalf("context cancellation classified as transport: %T %v", err, err)
		}
		var te *TransportError
		if errors.As(err, &te) {
			t.Fatalf("context cancellation wrapped in TransportError: %+v", te)
		}
	})
}

func TestNon2xxStatusPrecedenceOverBodyRead(t *testing.T) {
	t.Run("status overrides body read error", func(t *testing.T) {
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return okBodyResponse(req, http.StatusServiceUnavailable, &failingReadCloser{
				err: errors.New("SECRET-BODY-READ detail"),
			}), nil
		}))
		_, err := c.Search(context.Background(), "foo")
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("error = %T (%v), want *APIError", err, err)
		}
		if apiErr.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("StatusCode = %d, want 503", apiErr.StatusCode)
		}
		if IsTransportOnly(err) {
			t.Fatalf("non-2xx status classified as transport: %v", err)
		}
		var te *TransportError
		if errors.As(err, &te) {
			t.Fatalf("non-2xx status wrapped in TransportError: %+v", te)
		}
		if strings.Contains(apiErr.Message, "SECRET") {
			t.Errorf("APIError message leaked body read detail: %q", apiErr.Message)
		}
	})

	t.Run("non-retryable status overrides body read error", func(t *testing.T) {
		var attempts atomic.Int32
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			attempts.Add(1)
			return okBodyResponse(req, http.StatusNotFound, &failingReadCloser{
				err: errors.New("SECRET-BODY-READ detail"),
			}), nil
		}))
		c.MaxRetries = 2
		_, err := c.Search(context.Background(), "foo")
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			t.Fatalf("error = %T (%v), want APIError 404", err, err)
		}
		if got := attempts.Load(); got != 1 {
			t.Errorf("attempts = %d, want 1 (404 must not retry)", got)
		}
		if IsTransportOnly(err) {
			t.Fatalf("non-2xx status classified as transport: %v", err)
		}
	})

	t.Run("retryable status still retries when body read fails", func(t *testing.T) {
		var attempts atomic.Int32
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			attempts.Add(1)
			return okBodyResponse(req, http.StatusInternalServerError, &failingReadCloser{
				err: errors.New("SECRET-BODY-READ detail"),
			}), nil
		}))
		c.MaxRetries = 1
		_, err := c.Search(context.Background(), "foo")
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusInternalServerError {
			t.Fatalf("error = %T (%v), want APIError 500", err, err)
		}
		if got := attempts.Load(); got != 2 {
			t.Errorf("attempts = %d, want 2 (initial + retry)", got)
		}
		if IsTransportOnly(err) {
			t.Fatalf("non-2xx status classified as transport: %v", err)
		}
	})

	t.Run("non-2xx oversized body is status not response limit", func(t *testing.T) {
		oversized := io.NopCloser(strings.NewReader(strings.Repeat("x", maxResponseBodyBytes+1)))
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return okBodyResponse(req, http.StatusNotFound, oversized), nil
		}))
		_, err := c.Search(context.Background(), "foo")
		if errors.Is(err, ErrResponseTooLarge) {
			t.Fatalf("non-2xx oversized body returned ErrResponseTooLarge, want status error")
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			t.Fatalf("error = %T (%v), want APIError 404", err, err)
		}
		if IsTransportOnly(err) {
			t.Fatalf("non-2xx oversized body classified as transport: %v", err)
		}
	})
}

func TestNonTransportAPIAndParseFailures(t *testing.T) {
	t.Run("rpc error envelope", func(t *testing.T) {
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			body := io.NopCloser(strings.NewReader(`{"version":5,"type":"error","resultcount":0,"results":[],"error":"Too many package results."}`))
			return okBodyResponse(req, http.StatusOK, body), nil
		}))
		_, err := c.Search(context.Background(), "foo")
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("error = %T (%v), want *APIError", err, err)
		}
		if IsTransportOnly(err) {
			t.Fatalf("RPC error classified as transport: %v", err)
		}
	})

	t.Run("malformed json", func(t *testing.T) {
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return okBodyResponse(req, http.StatusOK, io.NopCloser(strings.NewReader("not json"))), nil
		}))
		_, err := c.Search(context.Background(), "foo")
		var malformed *MalformedResponseError
		if !errors.As(err, &malformed) {
			t.Fatalf("error = %T (%v), want *MalformedResponseError", err, err)
		}
		if IsTransportOnly(err) {
			t.Fatalf("malformed JSON classified as transport: %v", err)
		}
	})

	t.Run("schema version mismatch", func(t *testing.T) {
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return okBodyResponse(req, http.StatusOK, io.NopCloser(strings.NewReader(`{"version":4,"type":"search","results":[]}`))), nil
		}))
		_, err := c.Search(context.Background(), "foo")
		var malformed *MalformedResponseError
		if !errors.As(err, &malformed) {
			t.Fatalf("error = %T (%v), want *MalformedResponseError", err, err)
		}
		if IsTransportOnly(err) {
			t.Fatalf("schema mismatch classified as transport: %v", err)
		}
	})

	t.Run("search result limit", func(t *testing.T) {
		results := make([]Package, maxSearchResults+1)
		for i := range results {
			results[i] = Package{Name: fmt.Sprintf("p%d", i)}
		}
		env := rpcEnvelope{Version: 5, Type: "search", ResultCount: len(results), Results: results}
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return okBodyResponse(req, http.StatusOK, io.NopCloser(strings.NewReader(mustJSON(t, env)))), nil
		}))
		_, err := c.Search(context.Background(), "foo")
		var limitErr *ResultLimitError
		if !errors.As(err, &limitErr) {
			t.Fatalf("error = %T (%v), want *ResultLimitError", err, err)
		}
		if IsTransportOnly(err) {
			t.Fatalf("result limit classified as transport: %v", err)
		}
	})

	t.Run("oversized 200 response", func(t *testing.T) {
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return okBodyResponse(req, http.StatusOK, io.NopCloser(strings.NewReader(strings.Repeat(" ", maxResponseBodyBytes+1)))), nil
		}))
		_, err := c.Search(context.Background(), "foo")
		if !errors.Is(err, ErrResponseTooLarge) {
			t.Fatalf("error = %T (%v), want ErrResponseTooLarge", err, err)
		}
		if IsTransportOnly(err) {
			t.Fatalf("oversized response classified as transport: %v", err)
		}
	})

	t.Run("validation error", func(t *testing.T) {
		var calls atomic.Int32
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls.Add(1)
			return okBodyResponse(req, http.StatusOK, io.NopCloser(strings.NewReader(`{}`))), nil
		}))
		_, err := c.Search(context.Background(), "a")
		var verr *ValidationError
		if !errors.As(err, &verr) {
			t.Fatalf("error = %T (%v), want *ValidationError", err, err)
		}
		if IsTransportOnly(err) {
			t.Fatalf("validation error classified as transport: %v", err)
		}
		if got := calls.Load(); got != 0 {
			t.Errorf("round trips = %d, want 0", got)
		}
	})
}

func TestRedirectFailureNotTransport(t *testing.T) {
	t.Run("redirect limit", func(t *testing.T) {
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			http.Redirect(w, r, "/loop", http.StatusFound)
		}))
		defer srv.Close()

		c := New(srv.URL)
		c.MaxRetries = 0
		c.RetryDelay = 0
		_, err := c.Search(context.Background(), "foo")
		if err == nil {
			t.Fatal("Search succeeded, want redirect failure")
		}
		if IsTransportOnly(err) {
			t.Fatalf("redirect failure classified as transport: %T %v", err, err)
		}
		var te *TransportError
		if errors.As(err, &te) {
			t.Fatalf("redirect failure wrapped in TransportError: %+v", te)
		}
		if requests.Load() < 2 {
			t.Errorf("redirect requests = %d, want follow attempts", requests.Load())
		}
	})

	t.Run("redirect policy error", func(t *testing.T) {
		policyErr := errors.New("SECRET redirect policy")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rpc/v5/search/foo" {
				http.Redirect(w, r, "/next", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		c := &Client{
			BaseURL: srv.URL,
			HTTPClient: &http.Client{
				Timeout: 2 * time.Second,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					return policyErr
				},
			},
			MaxRetries: 0,
			RetryDelay: 0,
		}
		_, err := c.Search(context.Background(), "foo")
		if err == nil {
			t.Fatal("Search succeeded, want redirect policy error")
		}
		if IsTransportOnly(err) {
			t.Fatalf("redirect policy failure classified as transport: %T %v", err, err)
		}
		var te *TransportError
		if errors.As(err, &te) {
			t.Fatalf("redirect policy failure wrapped in TransportError: %+v", te)
		}
	})
}

func TestUnsupportedSchemeNotTransport(t *testing.T) {
	c := New("ftp://aur.example.invalid")
	c.MaxRetries = 0
	c.RetryDelay = 0
	_, err := c.Search(context.Background(), "foo")
	if err == nil {
		t.Fatal("Search succeeded, want unsupported scheme error")
	}
	if IsTransportOnly(err) {
		t.Fatalf("unsupported scheme classified as transport: %T %v", err, err)
	}
	var te *TransportError
	if errors.As(err, &te) {
		t.Fatalf("unsupported scheme wrapped in TransportError: %+v", te)
	}
}

func TestTLSVerificationFailureRealHandshakeNotTransport(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"version":5,"type":"search","results":[]}`)
	}))
	defer srv.Close()

	c := New(srv.URL)
	// Deliberately do not trust the test server certificate.
	c.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	c.MaxRetries = 0
	c.RetryDelay = 0
	_, err := c.Search(context.Background(), "foo")
	if err == nil {
		t.Fatal("Search succeeded despite untrusted certificate")
	}
	if IsTransportOnly(err) {
		t.Fatalf("TLS verification failure classified as transport: %T %v", err, err)
	}
	var te *TransportError
	if errors.As(err, &te) {
		t.Fatalf("TLS verification failure wrapped in TransportError: %+v", te)
	}
	var certErr *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	if !errors.As(err, &certErr) && !errors.As(err, &unknownAuthority) {
		t.Fatalf("error = %T (%v), want TLS certificate verification error", err, err)
	}
}

func TestCallerCancellationAndDeadlineNotTransport(t *testing.T) {
	t.Run("pre-canceled context", func(t *testing.T) {
		var calls atomic.Int32
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls.Add(1)
			return okBodyResponse(req, http.StatusOK, io.NopCloser(strings.NewReader(`{}`))), nil
		}))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := c.Search(ctx, "foo")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %T (%v), want context.Canceled", err, err)
		}
		if IsTransportOnly(err) {
			t.Fatalf("caller cancellation classified as transport: %v", err)
		}
		if got := calls.Load(); got != 0 {
			t.Errorf("round trips = %d, want 0", got)
		}
	})

	t.Run("in-flight caller cancellation", func(t *testing.T) {
		started := make(chan struct{}, 1)
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-req.Context().Done()
			return nil, req.Context().Err()
		}))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-started:
				cancel()
			case <-time.After(2 * time.Second):
				cancel()
			}
		}()
		_, err := c.Search(ctx, "foo")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %T (%v), want context.Canceled", err, err)
		}
		if IsTransportOnly(err) {
			t.Fatalf("in-flight cancellation classified as transport: %T %v", err, err)
		}
		var te *TransportError
		if errors.As(err, &te) {
			t.Fatalf("in-flight cancellation wrapped in TransportError: %+v", te)
		}
	})

	t.Run("caller deadline", func(t *testing.T) {
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			<-req.Context().Done()
			return nil, req.Context().Err()
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, err := c.Search(ctx, "foo")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error = %T (%v), want context.DeadlineExceeded", err, err)
		}
		if IsTransportOnly(err) {
			t.Fatalf("caller deadline classified as transport: %T %v", err, err)
		}
		var te *TransportError
		if errors.As(err, &te) {
			t.Fatalf("caller deadline wrapped in TransportError: %+v", te)
		}
	})

	t.Run("client timeout with background ctx is transport timeout", func(t *testing.T) {
		c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			<-req.Context().Done()
			return nil, req.Context().Err()
		}))
		c.HTTPClient.Timeout = 50 * time.Millisecond
		_, err := c.Search(context.Background(), "foo")
		if err == nil {
			t.Fatal("Search succeeded, want client timeout")
		}
		var te *TransportError
		if !errors.As(err, &te) {
			t.Fatalf("error = %T (%v), want *TransportError", err, err)
		}
		if !IsTransportOnly(err) {
			t.Fatal("client timeout must be transport-only")
		}
		if te.Phase != "timeout" || !te.Timeout {
			t.Errorf("TransportError = %+v, want phase timeout timeout=true", te)
		}
	})
}

func TestTransportErrorNotRetried(t *testing.T) {
	var attempts atomic.Int32
	c := newTransportTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		attempts.Add(1)
		return nil, &net.OpError{
			Op:  "dial",
			Net: "tcp",
			Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED},
		}
	}))
	c.MaxRetries = 2
	_, err := c.Search(context.Background(), "foo")
	if !IsTransportOnly(err) {
		t.Fatalf("error = %T (%v), want transport-only", err, err)
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1 (transport-only failures are not retried)", got)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	return string(raw)
}
