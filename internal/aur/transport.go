package aur

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
)

// TransportError reports a transport-only failure of an AUR RPC request.
//
// Only DNS resolution failures, connection refused/reset/unreachable
// failures, network timeouts, EOF/reset errors before a response, and read
// failures while consuming the body of a 2xx response are classified as
// transport-only. TLS/x509, redirect, unsupported-scheme, HTTP/API/RPC,
// parse/schema/limit, validation, and context cancellation failures are never
// represented by TransportError.
//
// Error returns fixed sanitized text derived only from the bounded Op, Phase,
// and Timeout fields. Err is retained solely for errors.Is/errors.As and is
// never serialized.
type TransportError struct {
	Op      string // "search" | "info" | bounded RPC operation token
	Phase   string // bounded: "dns","connect","reset","unreachable","timeout","eof","body_read"
	Timeout bool
	Err     error // classified cause for errors.Is only; never serialized
}

// Error implements error with fixed sanitized text. It never interpolates
// Err.Error(), URLs, query strings, targets, headers, or response content.
func (e *TransportError) Error() string {
	if e == nil {
		return "aur: transport error"
	}
	op := boundedTransportOp(e.Op)
	phase := boundedTransportPhase(e.Phase)
	if e.Timeout {
		return fmt.Sprintf("aur: transport error (%s, %s, timeout)", op, phase)
	}
	return fmt.Sprintf("aur: transport error (%s, %s)", op, phase)
}

// Unwrap returns the classified cause for errors.Is/errors.As.
func (e *TransportError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// IsTransportOnly reports whether err is, or wraps, a classified transport-only
// *TransportError. It never infers transport classification from arbitrary
// error strings or types.
func IsTransportOnly(err error) bool {
	if err == nil {
		return false
	}
	var transportErr *TransportError
	if !errors.As(err, &transportErr) {
		return false
	}
	return transportErr != nil
}

func boundedTransportOp(op string) string {
	switch op {
	case "search", "info", "multiinfo":
		return op
	default:
		return "rpc"
	}
}

func boundedTransportPhase(phase string) string {
	switch phase {
	case "dns", "connect", "reset", "unreachable", "timeout", "eof", "body_read":
		return phase
	default:
		return "unknown"
	}
}

// newTransportError classifies a request-round-trip error. It returns nil for
// non-transport failures. Callers must check ctx.Err() before calling so that
// caller cancellation/deadline is never misclassified as a client timeout.
func newTransportError(op string, err error) *TransportError {
	if err == nil {
		return nil
	}
	if isTLSError(err) {
		return nil
	}
	phase, timeout, ok := classifyTransportCause(err)
	if !ok {
		return nil
	}
	return &TransportError{Op: op, Phase: phase, Timeout: timeout, Err: err}
}

func classifyTransportCause(err error) (phase string, timeout bool, ok bool) {
	if err == nil {
		return "", false, false
	}
	if isTLSError(err) {
		return "", false, false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns", dnsErr.Timeout() || isTimeoutError(err), true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "eof", isTimeoutError(err), true
	}
	if isTimeoutError(err) {
		return "timeout", true, true
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connect", false, true
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED), errors.Is(err, syscall.EPIPE):
		return "reset", false, true
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH),
		errors.Is(err, syscall.ENETDOWN), errors.Is(err, syscall.EHOSTDOWN):
		return "unreachable", false, true
	case errors.Is(err, syscall.ETIMEDOUT):
		return "timeout", true, true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr != nil {
		switch opErr.Op {
		case "dial", "connect":
			return "connect", false, true
		case "read", "write":
			return "reset", false, true
		case "lookup":
			return "dns", false, true
		default:
			return "", false, false
		}
	}
	return "", false, false
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// isTLSError reports whether err is a TLS/x509 verification, protocol, or
// alert failure. These are never transport-only per the v0.3 contract.
func isTLSError(err error) bool {
	if err == nil {
		return false
	}
	var certVerify *tls.CertificateVerificationError
	if errors.As(err, &certVerify) {
		return true
	}
	var recordHeader tls.RecordHeaderError
	if errors.As(err, &recordHeader) {
		return true
	}
	var recordHeaderPtr *tls.RecordHeaderError
	if errors.As(err, &recordHeaderPtr) {
		return true
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return true
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return true
	}
	var unknownAuthorityPtr *x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthorityPtr) {
		return true
	}
	var hostnameErr x509.HostnameError
	if errors.As(err, &hostnameErr) {
		return true
	}
	var certificateInvalid x509.CertificateInvalidError
	if errors.As(err, &certificateInvalid) {
		return true
	}
	var constraintViolation x509.ConstraintViolationError
	if errors.As(err, &constraintViolation) {
		return true
	}
	var insecureAlgorithm x509.InsecureAlgorithmError
	if errors.As(err, &insecureAlgorithm) {
		return true
	}
	var systemRoots x509.SystemRootsError
	if errors.As(err, &systemRoots) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr != nil && (opErr.Op == "remote error" || opErr.Op == "local error") {
		return true
	}
	return false
}
