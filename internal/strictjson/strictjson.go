// Package strictjson implements strict, bounded JSON decoding helpers for
// pscku configuration, registry, manifest, and state documents.
//
// Decoding enforces:
//   - valid UTF-8 with no byte-order mark;
//   - no duplicate object keys at any nesting depth (including escaped keys);
//   - no unescaped control characters in strings and no stray control bytes;
//   - no trailing data after the single top-level JSON value;
//   - bounded input size and bounded container nesting depth;
//   - unknown-field rejection via json.Decoder.DisallowUnknownFields by
//     default;
//   - optional rejection of JSON null values anywhere in the document.
//
// Input byte slices are never modified. Errors are deterministic *Error values
// carrying a Kind, byte offset, one-based line/column when available, and a
// JSON path where applicable.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultMaxBytes is the default maximum accepted input size (1 MiB).
	DefaultMaxBytes = 1 << 20
	// DefaultMaxDepth is the default maximum container nesting depth. A
	// top-level object or array counts as depth 1.
	DefaultMaxDepth = 32
)

// Kind classifies a strict JSON decoding failure.
type Kind string

const (
	// KindInvalidUTF8 indicates the input is not valid UTF-8.
	KindInvalidUTF8 Kind = "invalid_utf8"
	// KindBOM indicates the input begins with a byte-order mark.
	KindBOM Kind = "bom"
	// KindDuplicateKey indicates a repeated object member name.
	KindDuplicateKey Kind = "duplicate_key"
	// KindTrailingData indicates data follows the top-level JSON value.
	KindTrailingData Kind = "trailing_data"
	// KindTooLarge indicates the input exceeds the configured byte limit.
	KindTooLarge Kind = "too_large"
	// KindTooDeep indicates the input exceeds the configured nesting limit.
	KindTooDeep Kind = "too_deep"
	// KindControlChar indicates a raw/unescaped control character.
	KindControlChar Kind = "control_char"
	// KindNull indicates a null value rejected by DisallowNull.
	KindNull Kind = "null"
	// KindSyntax indicates malformed JSON (including empty input).
	KindSyntax Kind = "syntax"
	// KindUnknownField indicates an unknown struct field.
	KindUnknownField Kind = "unknown_field"
	// KindType indicates a JSON value does not match the target Go type.
	KindType Kind = "type"
	// KindInvalidTarget indicates a nil or non-pointer decode target.
	KindInvalidTarget Kind = "invalid_target"
	// KindRead indicates a failure reading from the input reader.
	KindRead Kind = "read"
)

// Options controls strict decoding bounds and optional rules. Zero values use
// the package defaults (DefaultMaxBytes and DefaultMaxDepth).
type Options struct {
	// MaxBytes bounds the input size. Values <= 0 use DefaultMaxBytes.
	MaxBytes int
	// MaxDepth bounds container nesting depth, where a top-level object or
	// array is depth 1. Values <= 0 use DefaultMaxDepth.
	MaxDepth int
	// DisallowNull rejects JSON null values anywhere in the document.
	DisallowNull bool
	// AllowUnknownFields disables DisallowUnknownFields for struct targets.
	AllowUnknownFields bool
}

// Error is a deterministic, typed strict-JSON failure.
type Error struct {
	Kind Kind
	// Message is a stable, human-readable description.
	Message string
	// Offset is the zero-based byte offset in the input, or -1 if unknown.
	Offset int64
	// Line is the one-based line number, or 0 if unknown.
	Line int
	// Column is the one-based byte column, or 0 if unknown.
	Column int
	// Path is the JSON path using "$", ".name", and "[index]" notation, or ""
	// if unknown. The root value has path "$".
	Path string
	// Field is the offending key or struct field name when applicable.
	Field string
	// Cause is the underlying error, when one exists.
	Cause error
}

// Error implements error.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString("strictjson: ")
	b.WriteString(string(e.Kind))
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(clip(e.Message, 256))
	}
	if e.Path != "" {
		b.WriteString(" at ")
		b.WriteString(clip(e.Path, 256))
	}
	if e.Field != "" {
		b.WriteString(" field ")
		b.WriteString(strconv.Quote(clip(e.Field, 128)))
	}
	if e.Line > 0 {
		fmt.Fprintf(&b, " (line %d, column %d, offset %d)", e.Line, e.Column, e.Offset)
	} else if e.Offset >= 0 {
		fmt.Fprintf(&b, " (offset %d)", e.Offset)
	}
	if e.Cause != nil {
		b.WriteString(": ")
		b.WriteString(clip(e.Cause.Error(), 256))
	}
	return b.String()
}

// Unwrap returns the underlying cause.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// KindOf extracts the Kind from an error produced by this package.
func KindOf(err error) (Kind, bool) {
	var se *Error
	if errors.As(err, &se) && se != nil {
		return se.Kind, true
	}
	return "", false
}

// IsKind reports whether err is a strictjson error with the given kind.
func IsKind(err error, kind Kind) bool {
	k, ok := KindOf(err)
	return ok && k == kind
}

// Unmarshal strictly decodes data into v using default bounds, unknown-field
// rejection, and null allowed.
func Unmarshal(data []byte, v any) error {
	return UnmarshalWithOptions(data, v, Options{})
}

// UnmarshalWithOptions strictly decodes data into v using opts.
func UnmarshalWithOptions(data []byte, v any, opts Options) error {
	if err := validateTarget(v); err != nil {
		return err
	}
	return unmarshalBytes(data, v, normalizeOptions(opts))
}

// Decode strictly decodes a single bounded JSON document from r into v using
// default bounds, unknown-field rejection, and null allowed.
func Decode(r io.Reader, v any) error {
	return DecodeWithOptions(r, v, Options{})
}

// DecodeWithOptions strictly decodes a single bounded JSON document from r
// into v using opts.
func DecodeWithOptions(r io.Reader, v any, opts Options) error {
	if err := validateTarget(v); err != nil {
		return err
	}
	opts = normalizeOptions(opts)
	if r == nil {
		return &Error{Kind: KindRead, Message: "nil reader", Offset: -1}
	}
	data, err := readBounded(r, opts.MaxBytes)
	if err != nil {
		return err
	}
	return unmarshalBytes(data, v, opts)
}

func normalizeOptions(o Options) Options {
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxBytes
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = DefaultMaxDepth
	}
	return o
}

func validateTarget(v any) error {
	if v == nil {
		return &Error{Kind: KindInvalidTarget, Message: "decode target must be a non-nil pointer", Offset: -1}
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Ptr || rv.IsNil() {
		return &Error{Kind: KindInvalidTarget, Message: "decode target must be a non-nil pointer", Offset: -1}
	}
	return nil
}

func readBounded(r io.Reader, max int) ([]byte, error) {
	limit := int64(max)
	if limit < math.MaxInt64 {
		limit++
	}
	lr := io.LimitReader(r, limit)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, &Error{Kind: KindRead, Message: "cannot read input", Offset: -1, Cause: err}
	}
	if len(data) > max {
		return nil, &Error{
			Kind:    KindTooLarge,
			Message: fmt.Sprintf("input exceeds maximum size of %d bytes", max),
			Offset:  -1,
		}
	}
	return data, nil
}

func unmarshalBytes(data []byte, v any, opts Options) error {
	if len(data) > opts.MaxBytes {
		return &Error{
			Kind:    KindTooLarge,
			Message: fmt.Sprintf("input exceeds maximum size of %d bytes", opts.MaxBytes),
			Offset:  -1,
		}
	}
	if err := validateBytes(data); err != nil {
		return err
	}
	if err := scanStrict(data, opts); err != nil {
		return err
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	if !opts.AllowUnknownFields {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(v); err != nil {
		return mapDecodeError(data, dec, err)
	}
	return nil
}

// validateBytes checks BOM, UTF-8 validity, and raw control characters.
func validateBytes(data []byte) error {
	if len(data) == 0 {
		// Empty input is handled as a syntax error by the scanner.
		return nil
	}
	if hasBOM(data) {
		return newError(KindBOM, "input must not begin with a byte-order mark", data, 0, "$", nil)
	}
	if !utf8.Valid(data) {
		off := firstInvalidUTF8(data)
		return newError(KindInvalidUTF8, "input is not valid UTF-8", data, int64(off), "$", nil)
	}
	inString := false
	escaped := false
	for i := 0; i < len(data); i++ {
		b := data[i]
		if inString {
			if escaped {
				if b < 0x20 {
					return newError(KindControlChar, "invalid control character in escape sequence", data, int64(i), "$", nil)
				}
				escaped = false
				continue
			}
			switch b {
			case '\\':
				escaped = true
			case '"':
				inString = false
			default:
				if b < 0x20 {
					return newError(KindControlChar, "unescaped control character in string", data, int64(i), "$", nil)
				}
			}
			continue
		}
		switch b {
		case '"':
			inString = true
		case ' ', '\t', '\n', '\r':
			// Valid JSON whitespace outside strings.
		default:
			if b < 0x20 {
				return newError(KindControlChar, "invalid control character", data, int64(i), "$", nil)
			}
		}
	}
	return nil
}

func hasBOM(data []byte) bool {
	// UTF-8, UTF-16 LE/BE, and UTF-32 LE/BE byte-order marks.
	return bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) ||
		bytes.HasPrefix(data, []byte{0xFF, 0xFE}) ||
		bytes.HasPrefix(data, []byte{0xFE, 0xFF}) ||
		bytes.HasPrefix(data, []byte{0x00, 0x00, 0xFE, 0xFF})
}

func firstInvalidUTF8(data []byte) int {
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			return i
		}
		i += size
	}
	return 0
}

func scanStrict(data []byte, opts Options) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := scanValue(dec, data, 0, "$", opts); err != nil {
		return err
	}
	start := dec.InputOffset()
	if _, err := dec.Token(); err != io.EOF {
		off := trailingOffset(data, start)
		var cause error
		if err != nil {
			cause = err
		}
		return newError(KindTrailingData, "trailing data after top-level JSON value", data, off, "$", cause)
	}
	return nil
}

func scanValue(dec *json.Decoder, data []byte, depth int, path string, opts Options) error {
	tok, err := dec.Token()
	if err != nil {
		return tokenError(dec, data, path, err)
	}
	switch t := tok.(type) {
	case nil:
		if opts.DisallowNull {
			return newError(KindNull, "null value is not allowed", data, tokenEndOffset(dec), path, nil)
		}
		return nil
	case json.Delim:
		switch t {
		case '{':
			if depth+1 > opts.MaxDepth {
				return newError(KindTooDeep, fmt.Sprintf("JSON nesting exceeds maximum depth of %d", opts.MaxDepth), data, tokenEndOffset(dec), path, nil)
			}
			seen := make(map[string]struct{})
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return tokenError(dec, data, path, err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return newError(KindSyntax, "object member name is not a string", data, tokenEndOffset(dec), path, nil)
				}
				childPath := pathKey(path, key)
				if _, dup := seen[key]; dup {
					return newError(KindDuplicateKey, "duplicate object key", data, tokenEndOffset(dec), childPath, nil)
				}
				seen[key] = struct{}{}
				if err := scanValue(dec, data, depth+1, childPath, opts); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return tokenError(dec, data, path, err)
			}
			if end != json.Delim('}') {
				return newError(KindSyntax, "object is not properly closed", data, tokenEndOffset(dec), path, nil)
			}
		case '[':
			if depth+1 > opts.MaxDepth {
				return newError(KindTooDeep, fmt.Sprintf("JSON nesting exceeds maximum depth of %d", opts.MaxDepth), data, tokenEndOffset(dec), path, nil)
			}
			idx := 0
			for dec.More() {
				if err := scanValue(dec, data, depth+1, pathIndex(path, idx), opts); err != nil {
					return err
				}
				idx++
			}
			end, err := dec.Token()
			if err != nil {
				return tokenError(dec, data, path, err)
			}
			if end != json.Delim(']') {
				return newError(KindSyntax, "array is not properly closed", data, tokenEndOffset(dec), path, nil)
			}
		default:
			return newError(KindSyntax, "unexpected JSON delimiter", data, tokenEndOffset(dec), path, nil)
		}
	default:
		return nil
	}
	return nil
}

func tokenError(dec *json.Decoder, data []byte, path string, err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return newError(KindSyntax, "unexpected end of JSON input", data, int64(len(data)), path, nil)
	}
	var se *json.SyntaxError
	if errors.As(err, &se) && se != nil {
		off := se.Offset - 1
		if off < 0 {
			off = 0
		}
		return newError(KindSyntax, "invalid JSON syntax", data, off, path, se)
	}
	return newError(KindSyntax, "invalid JSON document", data, dec.InputOffset(), path, err)
}

func tokenEndOffset(dec *json.Decoder) int64 {
	off := dec.InputOffset()
	if off > 0 {
		off--
	}
	return off
}

func trailingOffset(data []byte, start int64) int64 {
	i := start
	if i < 0 {
		i = 0
	}
	for i < int64(len(data)) {
		switch data[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

func mapDecodeError(data []byte, dec *json.Decoder, err error) error {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) && te != nil {
		off := te.Offset - 1
		if off < 0 {
			off = 0
		}
		path := "$"
		field := te.Field
		if field != "" {
			path += "." + field
		}
		msg := "JSON value has the wrong type"
		if te.Type != nil {
			msg = fmt.Sprintf("cannot decode JSON %s into %s", te.Value, te.Type.String())
		}
		return newError(KindType, msg, data, off, path, nil)
	}

	const unknownPrefix = "json: unknown field "
	errText := err.Error()
	if strings.HasPrefix(errText, unknownPrefix) {
		raw := strings.TrimPrefix(errText, unknownPrefix)
		field := raw
		if unquoted, uerr := strconv.Unquote(raw); uerr == nil {
			field = unquoted
		}
		return newError(KindUnknownField, "unknown field", data, tokenEndOffset(dec), "$", nil).withField(field)
	}

	var se *json.SyntaxError
	if errors.As(err, &se) && se != nil {
		off := se.Offset - 1
		if off < 0 {
			off = 0
		}
		return newError(KindSyntax, "invalid JSON syntax", data, off, "$", se)
	}
	return newError(KindSyntax, "invalid JSON document", data, dec.InputOffset(), "$", err)
}

func (e *Error) withField(field string) *Error {
	e.Field = field
	return e
}

func newError(kind Kind, msg string, data []byte, offset int64, path string, cause error) *Error {
	e := &Error{
		Kind:    kind,
		Message: msg,
		Offset:  -1,
		Path:    path,
		Cause:   cause,
	}
	if offset >= 0 {
		if max := int64(len(data)); offset > max {
			offset = max
		}
		e.Offset = offset
		e.Line, e.Column = lineColumn(data, offset)
	}
	return e
}

func lineColumn(data []byte, offset int64) (int, int) {
	if offset < 0 {
		return 0, 0
	}
	if offset > int64(len(data)) {
		offset = int64(len(data))
	}
	line, col := 1, 1
	for i := int64(0); i < offset; i++ {
		if data[i] == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}

func pathKey(base, key string) string {
	if isIdentifier(key) {
		return base + "." + key
	}
	return base + "[" + strconv.Quote(key) + "]"
}

func pathIndex(base string, idx int) string {
	return base + "[" + strconv.Itoa(idx) + "]"
}

func isIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
				return false
			}
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func clip(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	// Avoid splitting a UTF-8 rune.
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
