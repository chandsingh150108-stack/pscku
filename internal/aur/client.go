// Package aur implements a small HTTP client for the Arch User Repository
// (AUR) RPC v5 API.
package aur

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is the base URL used when New is passed an empty base URL.
	DefaultBaseURL = "https://aur.archlinux.org"

	defaultHTTPTimeout = 30 * time.Second
	defaultMaxRetries  = 3
	defaultRetryDelay  = 500 * time.Millisecond

	// maxInfoBatch is the maximum number of arg[] values accepted in a single
	// RPC v5 info request.
	maxInfoBatch = 100

	// maxInfoRequestURLBytes bounds the endpoint URL (including base URL and
	// encoded query) for a single info request.
	maxInfoRequestURLBytes = 4000

	// maxSearchResults is the v1 cap for one normalized search result set.
	// Larger responses are rejected rather than silently truncated.
	maxSearchResults = 500

	// maxResponseBodyBytes bounds how much of a response body is read into
	// memory. Responses larger than this are rejected.
	maxResponseBodyBytes = 8 << 20 // 8 MiB

	// maxPackageNameBytes is the maximum length of an AUR package name.
	maxPackageNameBytes = 255
	// maxQueryBytes is the maximum length of an AUR search query term.
	maxQueryBytes = 256
	// minQueryBytes is the minimum length of an AUR search query term.
	minQueryBytes = 2

	rpcVersion = 5

	userAgent = "pscku/0.1"
)

var defaultHTTPClient = &http.Client{Timeout: defaultHTTPTimeout}

// Client is an AUR RPC v5 HTTP client. The zero value is usable with the
// default base URL and HTTP client, but callers normally construct a Client
// with New and adjust the exported fields as needed.
type Client struct {
	// BaseURL is the AUR instance base URL, without a trailing slash.
	BaseURL string
	// HTTPClient is used for all requests. If nil, a client with a 30 second
	// timeout is used.
	HTTPClient *http.Client
	// MaxRetries is the number of additional attempts made after a retryable
	// response (HTTP 429 or 5xx). Zero means a single attempt.
	MaxRetries int
	// RetryDelay is the delay between retryable attempts.
	RetryDelay time.Duration
}

// New returns a Client configured for baseURL. If baseURL is empty, the
// default AUR base URL is used. The returned client has a 30 second HTTP
// timeout, three retries, and a 500 millisecond retry delay.
func New(baseURL string) *Client {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: defaultHTTPTimeout},
		MaxRetries: defaultMaxRetries,
		RetryDelay: defaultRetryDelay,
	}
}

// Package contains the package metadata returned by the AUR RPC v5 API.
// Fields that a package does not contain may be omitted by the server and are
// left at their zero values. Unknown future fields are ignored.
type Package struct {
	ID             int      `json:"ID"`
	Name           string   `json:"Name"`
	PackageBaseID  int      `json:"PackageBaseID"`
	PackageBase    string   `json:"PackageBase"`
	Version        string   `json:"Version"`
	Description    string   `json:"Description"`
	URL            string   `json:"URL"`
	NumVotes       int      `json:"NumVotes"`
	Popularity     float64  `json:"Popularity"`
	OutOfDate      *int64   `json:"OutOfDate"`
	Maintainer     *string  `json:"Maintainer"`
	Submitter      *string  `json:"Submitter"`
	FirstSubmitted int64    `json:"FirstSubmitted"`
	LastModified   int64    `json:"LastModified"`
	URLPath        string   `json:"URLPath"`
	Depends        []string `json:"Depends"`
	MakeDepends    []string `json:"MakeDepends"`
	OptDepends     []string `json:"OptDepends"`
	CheckDepends   []string `json:"CheckDepends"`
	Conflicts      []string `json:"Conflicts"`
	Provides       []string `json:"Provides"`
	Replaces       []string `json:"Replaces"`
	Groups         []string `json:"Groups"`
	License        []string `json:"License"`
	Keywords       []string `json:"Keywords"`
	CoMaintainers  []string `json:"CoMaintainers"`
}

// UnmarshalJSON decodes a package object, tolerating the AUR's historical
// null/string/integer variations for OutOfDate.
func (p *Package) UnmarshalJSON(data []byte) error {
	type alias Package
	aux := struct {
		OutOfDate json.RawMessage `json:"OutOfDate"`
		*alias
	}{
		alias: (*alias)(p),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	ts, err := parseOptionalTimestamp(aux.OutOfDate)
	if err != nil {
		return err
	}
	p.OutOfDate = ts
	return nil
}

func parseOptionalTimestamp(raw json.RawMessage) (*int64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var n int64
	if err := json.Unmarshal(trimmed, &n); err == nil {
		return &n, nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, nil
		}
		parsed, parseErr := strconv.ParseInt(s, 10, 64)
		if parseErr != nil {
			return nil, fmt.Errorf("aur: invalid OutOfDate timestamp %q: %w", s, parseErr)
		}
		return &parsed, nil
	}
	return nil, fmt.Errorf("aur: invalid OutOfDate value %s", string(trimmed))
}

// APIError reports either a non-2xx HTTP response or an RPC error response.
// For an RPC error delivered with HTTP 200, StatusCode is 200 and Type is
// typically "error".
type APIError struct {
	StatusCode int
	Type       string
	Message    string
}

func (e *APIError) Error() string {
	switch {
	case e.Message != "" && e.Type != "":
		return fmt.Sprintf("aur: api error (%s, status %d): %s", e.Type, e.StatusCode, e.Message)
	case e.Message != "":
		return fmt.Sprintf("aur: api error (status %d): %s", e.StatusCode, e.Message)
	case e.Type != "":
		return fmt.Sprintf("aur: api error (%s, status %d)", e.Type, e.StatusCode)
	default:
		return fmt.Sprintf("aur: api error (status %d)", e.StatusCode)
	}
}

// MalformedResponseError reports a response body that could not be decoded as
// a valid AUR RPC v5 JSON envelope.
type MalformedResponseError struct {
	Err error
}

func (e *MalformedResponseError) Error() string {
	if e.Err == nil {
		return "aur: malformed response"
	}
	return "aur: malformed response: " + e.Err.Error()
}

func (e *MalformedResponseError) Unwrap() error { return e.Err }

// ValidationError reports an invalid package name or search query.
type ValidationError struct {
	Field  string
	Value  string
	Reason string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("aur: invalid %s %q: %s", e.Field, e.Value, e.Reason)
}

// ResultLimitError reports a search response that exceeds the v1 result cap.
// Responses are rejected rather than silently truncated.
type ResultLimitError struct {
	Limit int
	Count int
}

func (e *ResultLimitError) Error() string {
	return fmt.Sprintf("aur: search result count %d exceeds limit %d", e.Count, e.Limit)
}

// ErrResponseTooLarge is returned when a response body exceeds the client's
// size limit. Use errors.Is to test for it.
var ErrResponseTooLarge = errors.New("aur: response body exceeds size limit")

type rpcEnvelope struct {
	Version     int       `json:"version"`
	Type        string    `json:"type"`
	ResultCount int       `json:"resultcount"`
	Results     []Package `json:"results"`
	Error       string    `json:"error,omitempty"`
}

// Search queries AUR package names and descriptions and returns matching
// packages. The query must use AUR name characters, be at least two bytes,
// and is escaped as a single path segment.
func (c *Client) Search(ctx context.Context, query string) ([]Package, error) {
	ctx = normalizeContext(ctx)
	if err := validateQuery(query); err != nil {
		return nil, err
	}
	endpoint := c.baseURL() + "/rpc/v5/search/" + url.PathEscape(query) + "?by=name-desc"
	env, err := c.do(ctx, endpoint, "search")
	if err != nil {
		return nil, err
	}
	count := len(env.Results)
	if env.ResultCount > count {
		count = env.ResultCount
	}
	if count > maxSearchResults {
		return nil, &ResultLimitError{Limit: maxSearchResults, Count: count}
	}
	return normalizeResults(env.Results), nil
}

// Info fetches metadata for the named packages. Names are validated and
// deduplicated before any request is made and split into batches of at most
// 100 names per RPC request with a bounded encoded request URL.
func (c *Client) Info(ctx context.Context, names ...string) ([]Package, error) {
	ctx = normalizeContext(ctx)
	if len(names) == 0 {
		return []Package{}, nil
	}
	for _, name := range names {
		if err := validatePackageName(name); err != nil {
			return nil, err
		}
	}

	unique := deduplicate(names)
	results := make([]Package, 0)
	for start := 0; start < len(unique); {
		batch, end := c.nextInfoBatch(unique, start)
		values := url.Values{}
		for _, name := range batch {
			values.Add("arg[]", name)
		}
		endpoint := c.baseURL() + "/rpc/v5/info?" + values.Encode()
		env, err := c.do(ctx, endpoint, "multiinfo")
		if err != nil {
			return nil, err
		}
		results = append(results, env.Results...)
		start = end
	}
	return results, nil
}

// nextInfoBatch returns the longest permitted prefix of names[start:] that
// fits the batch-count and request-URL bounds.
func (c *Client) nextInfoBatch(names []string, start int) ([]string, int) {
	base := c.baseURL() + "/rpc/v5/info?"
	batch := make([]string, 0, maxInfoBatch)
	for i := start; i < len(names) && len(batch) < maxInfoBatch; i++ {
		trialValues := url.Values{}
		for _, name := range batch {
			trialValues.Add("arg[]", name)
		}
		trialValues.Add("arg[]", names[i])
		trialEncoded := trialValues.Encode()
		if len(batch) > 0 && len(base)+len(trialEncoded) > maxInfoRequestURLBytes {
			break
		}
		batch = append(batch, names[i])
	}
	if len(batch) == 0 && start < len(names) {
		// A single validated name cannot exceed the URL bound with a normal
		// base URL; always make progress if a pathological base URL does.
		batch = append(batch, names[start])
	}
	return batch, start + len(batch)
}

func deduplicate(names []string) []string {
	seen := make(map[string]struct{}, len(names))
	unique := make([]string, 0, len(names))
	for _, name := range names {
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		unique = append(unique, name)
	}
	return unique
}

func (c *Client) baseURL() string {
	if c == nil {
		return DefaultBaseURL
	}
	base := strings.TrimSpace(c.BaseURL)
	if base == "" {
		return DefaultBaseURL
	}
	return strings.TrimRight(base, "/")
}

func (c *Client) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return defaultHTTPClient
}

func (c *Client) maxRetries() int {
	if c == nil || c.MaxRetries < 0 {
		return 0
	}
	return c.MaxRetries
}

func (c *Client) retryDelay() time.Duration {
	if c == nil || c.RetryDelay < 0 {
		return 0
	}
	return c.RetryDelay
}

func normalizeContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// validatePackageName enforces the v1 package name grammar:
// 1-255 ASCII bytes matching ^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$.
func validatePackageName(value string) error {
	if value == "" {
		return &ValidationError{Field: "name", Value: value, Reason: "must not be empty"}
	}
	if len(value) > maxPackageNameBytes {
		return &ValidationError{
			Field:  "name",
			Value:  value,
			Reason: fmt.Sprintf("must be at most %d bytes", maxPackageNameBytes),
		}
	}
	return validateIdentifierBytes("name", value)
}

// validateQuery enforces the AUR search-term rules: AUR name characters,
// 2-256 bytes, no controls/path separators, and no leading '-' or '.'.
func validateQuery(value string) error {
	if value == "" {
		return &ValidationError{Field: "query", Value: value, Reason: "must not be empty"}
	}
	if len(value) < minQueryBytes {
		return &ValidationError{
			Field:  "query",
			Value:  value,
			Reason: fmt.Sprintf("must be at least %d bytes", minQueryBytes),
		}
	}
	if len(value) > maxQueryBytes {
		return &ValidationError{
			Field:  "query",
			Value:  value,
			Reason: fmt.Sprintf("must be at most %d bytes", maxQueryBytes),
		}
	}
	return validateIdentifierBytes("query", value)
}

func validateIdentifierBytes(field, value string) error {
	if value[0] == '-' || value[0] == '.' {
		return &ValidationError{Field: field, Value: value, Reason: "must not start with '-' or '.'"}
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '@' || b == '.' || b == '_' || b == '+' || b == '-' {
			continue
		}
		switch {
		case b < 0x20 || b == 0x7f:
			return &ValidationError{Field: field, Value: value, Reason: "must not contain control characters"}
		case b == '/' || b == '\\':
			return &ValidationError{Field: field, Value: value, Reason: "must not contain path separators"}
		default:
			return &ValidationError{
				Field:  field,
				Value:  value,
				Reason: "contains invalid characters; allowed: letters, digits, @ . _ + -",
			}
		}
	}
	return nil
}

func (c *Client) do(ctx context.Context, endpoint, expectedType string) (*rpcEnvelope, error) {
	attempts := c.maxRetries() + 1
	if attempts < 1 {
		attempts = 1
	}
	retryDelay := c.retryDelay()

	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		env, retryable, err := c.doOnce(ctx, endpoint, expectedType)
		if err == nil {
			return env, nil
		}
		if !retryable || attempt == attempts-1 {
			return nil, err
		}
		if err := waitRetry(ctx, retryDelay); err != nil {
			return nil, err
		}
	}
	return nil, ctx.Err()
}

func (c *Client) doOnce(ctx context.Context, endpoint, expectedType string) (*rpcEnvelope, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, false, fmt.Errorf("aur: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, false, ctxErr
		}
		if transportErr := newTransportError(expectedType, err); transportErr != nil {
			return nil, false, transportErr
		}
		return nil, false, fmt.Errorf("aur: request failed: %w", err)
	}
	body, readErr := readResponseBody(resp.Body)
	_ = resp.Body.Close()

	statusOK := resp.StatusCode >= 200 && resp.StatusCode <= 299
	if !statusOK {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, false, ctxErr
		}
		// A non-2xx HTTP status always takes precedence over any body-read
		// failure and is never classified as a transport-only error.
		if readErr != nil {
			return nil, isRetryableStatus(resp.StatusCode), apiErrorFromResponse(resp.StatusCode, nil)
		}
		apiErr := apiErrorFromResponse(resp.StatusCode, body)
		return nil, isRetryableStatus(resp.StatusCode), apiErr
	}
	if readErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, false, ctxErr
		}
		if errors.Is(readErr, ErrResponseTooLarge) {
			return nil, false, readErr
		}
		if isTLSError(readErr) {
			return nil, false, fmt.Errorf("aur: read response: %w", readErr)
		}
		return nil, false, &TransportError{
			Op:      expectedType,
			Phase:   "body_read",
			Timeout: isTimeoutError(readErr),
			Err:     readErr,
		}
	}

	env, err := decodeEnvelope(body)
	if err != nil {
		return nil, false, err
	}
	if env.Type == "error" || env.Error != "" {
		return nil, false, &APIError{
			StatusCode: resp.StatusCode,
			Type:       env.Type,
			Message:    env.Error,
		}
	}
	if err := validateEnvelope(env, expectedType); err != nil {
		return nil, false, err
	}
	return env, false, nil
}

func validateEnvelope(env *rpcEnvelope, expectedType string) error {
	if env.Version != rpcVersion {
		return &MalformedResponseError{Err: fmt.Errorf("unexpected RPC version %d, want %d", env.Version, rpcVersion)}
	}
	if env.Type != expectedType {
		return &MalformedResponseError{Err: fmt.Errorf("unexpected RPC type %q, want %q", env.Type, expectedType)}
	}
	return nil
}

func readResponseBody(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxResponseBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxResponseBodyBytes {
		return nil, fmt.Errorf("%w (limit %d bytes)", ErrResponseTooLarge, maxResponseBodyBytes)
	}
	return body, nil
}

func decodeEnvelope(body []byte) (*rpcEnvelope, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, &MalformedResponseError{Err: errors.New("expected a JSON object")}
	}
	var env rpcEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, &MalformedResponseError{Err: err}
	}
	return &env, nil
}

func apiErrorFromResponse(status int, body []byte) *APIError {
	apiErr := &APIError{StatusCode: status}
	if len(body) > 0 {
		var env rpcEnvelope
		if err := json.Unmarshal(body, &env); err == nil {
			apiErr.Type = env.Type
			apiErr.Message = env.Error
		}
	}
	if apiErr.Message == "" {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 256 {
			msg = msg[:256] + "..."
		}
		if msg == "" {
			msg = http.StatusText(status)
		}
		apiErr.Message = msg
	}
	return apiErr
}

func isRetryableStatus(status int) bool {
	return status == http.StatusTooManyRequests || (status >= 500 && status <= 599)
}

func waitRetry(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func normalizeResults(results []Package) []Package {
	if results == nil {
		return []Package{}
	}
	return results
}
