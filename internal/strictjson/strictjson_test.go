package strictjson_test

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"pscku/internal/strictjson"
)

type sampleConfig struct {
	Schema  string `json:"schema"`
	Enabled bool   `json:"enabled"`
	Count   int    `json:"count"`
	Nested  struct {
		Name string `json:"name"`
	} `json:"nested"`
}

func requireError(t *testing.T, err error) *strictjson.Error {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	var se *strictjson.Error
	if !errors.As(err, &se) {
		t.Fatalf("error %T (%v) is not *strictjson.Error", err, err)
	}
	if se.Kind == "" {
		t.Fatal("strictjson.Error has empty Kind")
	}
	return se
}

func requireKind(t *testing.T, err error, kind strictjson.Kind) *strictjson.Error {
	t.Helper()
	se := requireError(t, err)
	if se.Kind != kind {
		t.Fatalf("error kind = %q, want %q (error: %v)", se.Kind, kind, err)
	}
	if got, ok := strictjson.KindOf(err); !ok || got != kind {
		t.Fatalf("KindOf = (%q, %v), want (%q, true)", got, ok, kind)
	}
	if !strictjson.IsKind(err, kind) {
		t.Fatalf("IsKind(%q) = false", kind)
	}
	return se
}

func TestUnmarshalValidDocuments(t *testing.T) {
	t.Parallel()

	var cfg sampleConfig
	input := []byte("{\n\t\"schema\": \"pscku.config.v1\",\n\t\"enabled\": true,\n\t\"count\": 7,\n\t\"nested\": {\"name\": \"caf\\u00e9 \\u0001\"}\n}")
	if err := strictjson.Unmarshal(input, &cfg); err != nil {
		t.Fatalf("Unmarshal valid config: %v", err)
	}
	if cfg.Schema != "pscku.config.v1" || !cfg.Enabled || cfg.Count != 7 {
		t.Fatalf("decoded config = %+v", cfg)
	}
	if cfg.Nested.Name != "café \x01" {
		t.Fatalf("decoded nested name = %q", cfg.Nested.Name)
	}

	var arr []int
	if err := strictjson.Unmarshal([]byte("[1, 2, 3]"), &arr); err != nil {
		t.Fatalf("Unmarshal array: %v", err)
	}
	if !reflect.DeepEqual(arr, []int{1, 2, 3}) {
		t.Fatalf("decoded array = %v", arr)
	}

	var obj map[string]any
	if err := strictjson.Unmarshal([]byte(`{"a":1,"b":true,"c":"x","d":[null]}`), &obj); err != nil {
		t.Fatalf("Unmarshal map: %v", err)
	}
	if obj["a"] != float64(1) || obj["b"] != true || obj["c"] != "x" {
		t.Fatalf("decoded map = %#v", obj)
	}

	var emptyObj struct{}
	if err := strictjson.Unmarshal([]byte("{}"), &emptyObj); err != nil {
		t.Fatalf("Unmarshal empty object: %v", err)
	}
	var emptyArr []int
	if err := strictjson.Unmarshal([]byte("[]"), &emptyArr); err != nil {
		t.Fatalf("Unmarshal empty array: %v", err)
	}

	var withNull struct {
		Name *string `json:"name"`
	}
	if err := strictjson.Unmarshal([]byte(`{"name":null}`), &withNull); err != nil {
		t.Fatalf("Unmarshal default-allowed null: %v", err)
	}
	if withNull.Name != nil {
		t.Fatalf("null decoded to non-nil pointer: %v", *withNull.Name)
	}

	// Non-ASCII UTF-8 and the replacement character are valid UTF-8.
	var str string
	if err := strictjson.Unmarshal([]byte("\"héllo \uFFFD\""), &str); err != nil {
		t.Fatalf("Unmarshal unicode string: %v", err)
	}

	// Trailing JSON whitespace is permitted.
	var trailing sampleConfig
	if err := strictjson.Unmarshal([]byte("{\"schema\":\"x\"} \t\r\n "), &trailing); err != nil {
		t.Fatalf("Unmarshal with trailing whitespace: %v", err)
	}
	if trailing.Schema != "x" {
		t.Fatalf("schema = %q", trailing.Schema)
	}
}

func TestDecodeValidAndPreservesBytes(t *testing.T) {
	t.Parallel()

	data := []byte(`{"schema":"pscku.config.v1","enabled":true,"count":2}`)
	original := append([]byte(nil), data...)
	var cfg sampleConfig
	if err := strictjson.Decode(bytes.NewReader(data), &cfg); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if !bytes.Equal(data, original) {
		t.Fatal("Decode mutated input bytes")
	}
	if cfg.Schema != "pscku.config.v1" || !cfg.Enabled || cfg.Count != 2 {
		t.Fatalf("decoded config = %+v", cfg)
	}
}

func TestRejectBOM(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		data []byte
	}{
		{"utf8", append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"a":1}`)...)},
		{"utf16le", []byte{0xFF, 0xFE, '{', 0, '}', 0}},
		{"utf16be", []byte{0xFE, 0xFF, 0, '{', 0, '}'}},
		{"utf32be", []byte{0x00, 0x00, 0xFE, 0xFF, 0, 0, 0, '{'}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var v any
			se := requireKind(t, strictjson.Unmarshal(tc.data, &v), strictjson.KindBOM)
			if se.Offset != 0 || se.Line != 1 || se.Column != 1 {
				t.Fatalf("position = offset %d line %d col %d, want 0/1/1", se.Offset, se.Line, se.Column)
			}
		})
	}
}

func TestRejectInvalidUTF8(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		data   []byte
		offset int64
	}{
		{"invalid byte", []byte{'"', 0xFF, '"'}, 1},
		{"invalid continuation", []byte{'"', 0xC3, 0x28, '"'}, 1},
		{"truncated sequence", []byte{'"', 0xE2, 0x82}, 1},
		{"outside string", []byte{'{', 0x80, '}'}, 1},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var v any
			se := requireKind(t, strictjson.Unmarshal(tc.data, &v), strictjson.KindInvalidUTF8)
			if se.Offset != tc.offset {
				t.Fatalf("offset = %d, want %d", se.Offset, tc.offset)
			}
			if se.Line != 1 || se.Column != int(tc.offset)+1 {
				t.Fatalf("line/col = %d/%d, want 1/%d", se.Line, se.Column, tc.offset+1)
			}
		})
	}
}

func TestRejectDuplicateKeysEverywhere(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		data string
		path string
	}{
		{"top level", `{"a":1,"a":2}`, "$.a"},
		{"escaped duplicate", `{"a":1,"\u0061":2}`, "$.a"},
		{"nested object", `{"x":{"y":1,"y":2}}`, "$.x.y"},
		{"inside array", `{"x":[{"z":1,"z":2}]}`, "$.x[0].z"},
		{"non identifier key", `{"a b":1,"a b":2}`, `$["a b"]`},
		{"empty key", `{"":1,"":2}`, `$[""]`},
		{"duplicate after null", `{"a":null,"a":1}`, "$.a"},
		{"deeply nested", `{"a":[0,{"b":[{"c":1,"c":2}]}]}`, "$.a[1].b[0].c"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var v any
			se := requireKind(t, strictjson.Unmarshal([]byte(tc.data), &v), strictjson.KindDuplicateKey)
			if se.Path != tc.path {
				t.Fatalf("path = %q, want %q", se.Path, tc.path)
			}
			if se.Offset < 0 || se.Line != 1 || se.Column < 1 {
				t.Fatalf("missing position: offset=%d line=%d col=%d", se.Offset, se.Line, se.Column)
			}
		})
	}

	// Line and column reporting on a later line.
	var v any
	se := requireKind(t, strictjson.Unmarshal([]byte("{\n  \"a\": 1,\n  \"a\": 2\n}"), &v), strictjson.KindDuplicateKey)
	if se.Path != "$.a" {
		t.Fatalf("path = %q", se.Path)
	}
	if se.Line != 3 {
		t.Fatalf("line = %d, want 3", se.Line)
	}
	if se.Column < 1 || se.Offset <= 0 {
		t.Fatalf("column=%d offset=%d", se.Column, se.Offset)
	}
}

func TestRejectTrailingDataAndMalformed(t *testing.T) {
	t.Parallel()

	trailing := []string{
		`{} {}`,
		`{}{}`,
		`[]x`,
		`true false`,
		`1 2`,
		`{"a":1}` + "\n" + `{"a":2}`,
		`{"a":1}x`,
	}
	for _, input := range trailing {
		input := input
		t.Run("trailing_"+input, func(t *testing.T) {
			t.Parallel()
			var v any
			se := requireKind(t, strictjson.Unmarshal([]byte(input), &v), strictjson.KindTrailingData)
			if se.Offset < 0 {
				t.Fatalf("offset = %d, want >= 0", se.Offset)
			}
		})
	}

	malformed := []string{
		"",
		"   \n\t",
		`{"a":`,
		`{"a" 1}`,
		`[1,2`,
		`{"a":01}`,
		`{"a":tru}`,
		`"unterminated`,
	}
	for _, input := range malformed {
		input := input
		t.Run("malformed_"+input, func(t *testing.T) {
			t.Parallel()
			var v any
			se := requireKind(t, strictjson.Unmarshal([]byte(input), &v), strictjson.KindSyntax)
			if se.Line < 0 || se.Column < 0 {
				t.Fatalf("invalid position: line=%d col=%d", se.Line, se.Column)
			}
		})
	}
}

func TestRejectControlCharacters(t *testing.T) {
	t.Parallel()

	bad := []struct {
		name string
		data []byte
	}{
		{"nul in string", []byte("{\"a\":\"x\x00y\"}")},
		{"soh in string", []byte("{\"a\":\"x\x01y\"}")},
		{"lf in string", []byte("{\"a\":\"x\ny\"}")},
		{"cr in string", []byte("{\"a\":\"x\ry\"}")},
		{"tab in string", []byte("{\"a\":\"x\ty\"}")},
		{"escaped marker is still raw control", []byte("{\"a\":\"x\\\x01y\"}")},
		{"soh outside string", []byte("{ \x01 }")},
		{"nul outside string", []byte("{}\x00")},
		{"us outside string", []byte("{}\x1f")},
	}
	for _, tc := range bad {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var v any
			se := requireKind(t, strictjson.Unmarshal(tc.data, &v), strictjson.KindControlChar)
			if se.Offset < 0 || se.Line < 1 || se.Column < 1 {
				t.Fatalf("position = offset %d line %d col %d", se.Offset, se.Line, se.Column)
			}
		})
	}

	// Escaped control characters are valid JSON.
	good := []struct {
		input string
		want  string
	}{
		{`{"a":"line1\nline2"}`, "line1\nline2"},
		{`{"a":"tab\there"}`, "tab\there"},
		{`{"a":"\u0000\u001f"}`, "\x00\x1f"},
		{`{"a":"escaped quote \" and slash \\"}`, "escaped quote \" and slash \\"},
	}
	for _, tc := range good {
		var obj struct {
			A string `json:"a"`
		}
		if err := strictjson.Unmarshal([]byte(tc.input), &obj); err != nil {
			t.Fatalf("Unmarshal %q: %v", tc.input, err)
		}
		if obj.A != tc.want {
			t.Fatalf("decoded %q = %q, want %q", tc.input, obj.A, tc.want)
		}
	}
}

func TestDisallowNull(t *testing.T) {
	t.Parallel()

	cases := []struct {
		input string
		path  string
	}{
		{`null`, "$"},
		{`{"a":null}`, "$.a"},
		{`{"a":[1,null]}`, "$.a[1]"},
		{`{"a":{"b":null}}`, "$.a.b"},
		{`[{"x":null}]`, "$[0].x"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.input, func(t *testing.T) {
			t.Parallel()
			var v any
			se := requireKind(t, strictjson.UnmarshalWithOptions([]byte(tc.input), &v, strictjson.Options{DisallowNull: true}), strictjson.KindNull)
			if se.Path != tc.path {
				t.Fatalf("path = %q, want %q", se.Path, tc.path)
			}
			if se.Offset < 0 || se.Line < 1 || se.Column < 1 {
				t.Fatalf("position = offset %d line %d col %d", se.Offset, se.Line, se.Column)
			}
		})
	}

	var v any
	if err := strictjson.UnmarshalWithOptions([]byte(`{"a":[1,{"b":"x"}]}`), &v, strictjson.Options{DisallowNull: true}); err != nil {
		t.Fatalf("non-null document rejected: %v", err)
	}
	if err := strictjson.UnmarshalWithOptions([]byte(`{"a":null}`), &v, strictjson.Options{DisallowNull: false}); err != nil {
		t.Fatalf("null rejected with DisallowNull=false: %v", err)
	}
}

func TestBoundsSizeUnmarshalAndDecode(t *testing.T) {
	t.Parallel()

	valid := []byte(`{"schema":"x"}`)
	if err := strictjson.UnmarshalWithOptions(valid, &sampleConfig{}, strictjson.Options{MaxBytes: len(valid)}); err != nil {
		t.Fatalf("exact MaxBytes rejected: %v", err)
	}
	var cfg sampleConfig
	se := requireKind(t, strictjson.UnmarshalWithOptions(valid, &cfg, strictjson.Options{MaxBytes: len(valid) - 1}), strictjson.KindTooLarge)
	if se.Offset != -1 {
		t.Fatalf("oversize offset = %d, want -1", se.Offset)
	}

	// Default limit boundary.
	pad := bytes.Repeat([]byte(" "), strictjson.DefaultMaxBytes-len(valid))
	atLimit := append(append([]byte(nil), valid...), pad...)
	if len(atLimit) != strictjson.DefaultMaxBytes {
		t.Fatalf("test setup length = %d", len(atLimit))
	}
	if err := strictjson.Unmarshal(atLimit, &sampleConfig{}); err != nil {
		t.Fatalf("input at DefaultMaxBytes rejected: %v", err)
	}
	over := append(append([]byte(nil), atLimit...), ' ')
	se = requireKind(t, strictjson.Unmarshal(over, &sampleConfig{}), strictjson.KindTooLarge)
	if se.Offset != -1 {
		t.Fatalf("default oversize offset = %d, want -1", se.Offset)
	}

	// Decode reader boundaries with a custom limit.
	if err := strictjson.DecodeWithOptions(bytes.NewReader(valid), &sampleConfig{}, strictjson.Options{MaxBytes: len(valid)}); err != nil {
		t.Fatalf("Decode exact MaxBytes rejected: %v", err)
	}
	se = requireKind(t, strictjson.DecodeWithOptions(bytes.NewReader(append(append([]byte(nil), valid...), ' ')), &cfg, strictjson.Options{MaxBytes: len(valid)}), strictjson.KindTooLarge)
	if se.Offset != -1 {
		t.Fatalf("Decode oversize offset = %d, want -1", se.Offset)
	}

	// Decode default limit boundary.
	if err := strictjson.Decode(bytes.NewReader(atLimit), &sampleConfig{}); err != nil {
		t.Fatalf("Decode at DefaultMaxBytes rejected: %v", err)
	}
	requireKind(t, strictjson.Decode(bytes.NewReader(over), &sampleConfig{}), strictjson.KindTooLarge)
}

type countingReader struct {
	data  []byte
	pos   int
	total int
}

func (r *countingReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	r.total += n
	return n, nil
}

func TestDecodeBoundedRead(t *testing.T) {
	t.Parallel()

	r := &countingReader{data: bytes.Repeat([]byte(" "), 1000)}
	var v any
	requireKind(t, strictjson.DecodeWithOptions(r, &v, strictjson.Options{MaxBytes: 16}), strictjson.KindTooLarge)
	if r.total > 17 {
		t.Fatalf("reader consumed %d bytes, want at most MaxBytes+1 (17)", r.total)
	}
}

func TestBoundsDepth(t *testing.T) {
	t.Parallel()

	// Custom limit: root container counts as depth 1.
	var v any
	if err := strictjson.UnmarshalWithOptions([]byte(`{"a":{}}`), &v, strictjson.Options{MaxDepth: 2}); err != nil {
		t.Fatalf("depth 2 rejected with MaxDepth=2: %v", err)
	}
	se := requireKind(t, strictjson.UnmarshalWithOptions([]byte(`{"a":{"b":{}}}`), &v, strictjson.Options{MaxDepth: 2}), strictjson.KindTooDeep)
	if se.Path != "$.a.b" {
		t.Fatalf("depth error path = %q, want $.a.b", se.Path)
	}
	if se.Offset < 0 || se.Line < 1 {
		t.Fatalf("depth error missing position: %+v", se)
	}
	if err := strictjson.UnmarshalWithOptions([]byte(`[[1,2],[3]]`), &v, strictjson.Options{MaxDepth: 2}); err != nil {
		t.Fatalf("array depth 2 rejected with MaxDepth=2: %v", err)
	}
	se = requireKind(t, strictjson.UnmarshalWithOptions([]byte(`[[[]]]`), &v, strictjson.Options{MaxDepth: 2}), strictjson.KindTooDeep)
	if se.Path != "$[0][0]" {
		t.Fatalf("array depth error path = %q, want $[0][0]", se.Path)
	}

	// Default boundary: 32 nested arrays accepted, 33 rejected.
	atDepth := func(n int) []byte {
		return []byte(strings.Repeat("[", n) + strings.Repeat("]", n))
	}
	if err := strictjson.Unmarshal(atDepth(strictjson.DefaultMaxDepth), &v); err != nil {
		t.Fatalf("depth %d rejected at default: %v", strictjson.DefaultMaxDepth, err)
	}
	se = requireKind(t, strictjson.Unmarshal(atDepth(strictjson.DefaultMaxDepth+1), &v), strictjson.KindTooDeep)
	wantPath := "$" + strings.Repeat("[0]", strictjson.DefaultMaxDepth)
	if se.Path != wantPath {
		t.Fatalf("default depth error path = %q, want %q", se.Path, wantPath)
	}

	// Primitives and shallow scalars are not containers and always fit depth 1.
	for _, primitive := range []string{`1`, `"s"`, `true`, `null`, `{}`} {
		var val any
		if err := strictjson.UnmarshalWithOptions([]byte(primitive), &val, strictjson.Options{MaxDepth: 1}); err != nil {
			t.Fatalf("primitive/root %q rejected with MaxDepth=1: %v", primitive, err)
		}
	}
}

func TestUnknownFieldsAndTypeErrors(t *testing.T) {
	t.Parallel()

	var cfg sampleConfig
	se := requireKind(t, strictjson.Unmarshal([]byte(`{"schema":"x","extra":2}`), &cfg), strictjson.KindUnknownField)
	if se.Field != "extra" {
		t.Fatalf("unknown field = %q, want extra", se.Field)
	}
	if se.Path != "$" {
		t.Fatalf("unknown field path = %q, want $", se.Path)
	}

	// Unknown fields in nested structs are also rejected.
	se = requireKind(t, strictjson.Unmarshal([]byte(`{"nested":{"name":"ok","nope":1}}`), &cfg), strictjson.KindUnknownField)
	if se.Field != "nope" {
		t.Fatalf("nested unknown field = %q, want nope", se.Field)
	}

	if err := strictjson.UnmarshalWithOptions([]byte(`{"schema":"x","extra":2,"nested":{"nope":1}}`), &cfg, strictjson.Options{AllowUnknownFields: true}); err != nil {
		t.Fatalf("AllowUnknownFields=true rejected unknown fields: %v", err)
	}

	// Wrong scalar type.
	se = requireKind(t, strictjson.Unmarshal([]byte(`{"count":"not-an-int"}`), &cfg), strictjson.KindType)
	if se.Path == "" || se.Offset < 0 || se.Line < 1 {
		t.Fatalf("type error missing path/position: %+v", se)
	}

	// Wrong container type.
	se = requireKind(t, strictjson.Unmarshal([]byte(`{"nested":[]}`), &cfg), strictjson.KindType)
	if se.Path == "" {
		t.Fatalf("type error path empty: %+v", se)
	}
}

func TestInvalidTarget(t *testing.T) {
	t.Parallel()

	var cfg sampleConfig
	var nilPtr *sampleConfig
	cases := []struct {
		name   string
		target any
	}{
		{"nil", nil},
		{"non-pointer", cfg},
		{"typed nil pointer", nilPtr},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			se := requireKind(t, strictjson.Unmarshal([]byte(`{"schema":"x"}`), tc.target), strictjson.KindInvalidTarget)
			if se.Offset != -1 {
				t.Fatalf("offset = %d, want -1", se.Offset)
			}
			se = requireKind(t, strictjson.Decode(strings.NewReader(`{"schema":"x"}`), tc.target), strictjson.KindInvalidTarget)
			if se.Offset != -1 {
				t.Fatalf("Decode offset = %d, want -1", se.Offset)
			}
		})
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) {
	return 0, errors.New("injected read failure")
}

func TestDecodeReadErrors(t *testing.T) {
	t.Parallel()

	var v any
	se := requireKind(t, strictjson.Decode(errReader{}, &v), strictjson.KindRead)
	if se.Cause == nil {
		t.Fatal("read error has nil Cause")
	}
	if se.Offset != -1 {
		t.Fatalf("offset = %d, want -1", se.Offset)
	}

	se = requireKind(t, strictjson.Decode(nil, &v), strictjson.KindRead)
	if se.Offset != -1 {
		t.Fatalf("nil reader offset = %d, want -1", se.Offset)
	}
}

func TestInputNotMutatedAndDeterministicErrors(t *testing.T) {
	t.Parallel()

	inputs := [][]byte{
		[]byte(`{"a":1,"a":2}`),
		[]byte("{\n  \"a\": 1,\n  \"a\": 2\n}"),
		append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{}`)...),
		[]byte{'"', 0xFF, '"'},
		[]byte("{\"a\":\"x\x00y\"}"),
		[]byte(`{} {}`),
		[]byte(`{"schema":"x","extra":1}`),
		[]byte(`{"count":"bad"}`),
	}
	for _, input := range inputs {
		original := append([]byte(nil), input...)
		var v sampleConfig
		err1 := strictjson.Unmarshal(input, &v)
		err2 := strictjson.Unmarshal(input, &v)
		if !bytes.Equal(input, original) {
			t.Fatalf("Unmarshal mutated input %q", input)
		}
		if err1 == nil || err2 == nil {
			t.Fatalf("expected errors for %q", input)
		}
		if err1.Error() != err2.Error() {
			t.Fatalf("non-deterministic error:\n  %s\n  %s", err1, err2)
		}
		se1 := requireError(t, err1)
		se2 := requireError(t, err2)
		if se1.Kind != se2.Kind || se1.Message != se2.Message || se1.Offset != se2.Offset ||
			se1.Line != se2.Line || se1.Column != se2.Column || se1.Path != se2.Path || se1.Field != se2.Field {
			t.Fatalf("non-deterministic typed error:\n  %+v\n  %+v", se1, se2)
		}
		if !strings.Contains(err1.Error(), string(se1.Kind)) {
			t.Fatalf("error string %q does not mention kind %q", err1.Error(), se1.Kind)
		}
	}

	// Non-strictjson errors are not misclassified.
	if _, ok := strictjson.KindOf(errors.New("plain")); ok {
		t.Fatal("KindOf accepted a plain error")
	}
	if strictjson.IsKind(errors.New("plain"), strictjson.KindSyntax) {
		t.Fatal("IsKind accepted a plain error")
	}
	var nilErr *strictjson.Error
	if nilErr.Error() != "<nil>" {
		t.Fatalf("nil Error() = %q", nilErr.Error())
	}
	if nilErr.Unwrap() != nil {
		t.Fatal("nil Error.Unwrap() != nil")
	}
}

func TestErrorStringIsBounded(t *testing.T) {
	t.Parallel()

	longKey := strings.Repeat("k", 2048)
	input := `{"` + longKey + `":1,"` + longKey + `":2}`
	var v any
	se := requireKind(t, strictjson.Unmarshal([]byte(input), &v), strictjson.KindDuplicateKey)
	msg := se.Error()
	if len(msg) > 1024 {
		t.Fatalf("error string length = %d, want <= 1024", len(msg))
	}
	if !strings.Contains(msg, "duplicate_key") || !strings.Contains(msg, "line 1") {
		t.Fatalf("error string missing details: %q", msg)
	}
}

func FuzzUnmarshal(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"a":1}`),
		[]byte(`{"a":1,"a":2}`),
		[]byte(`{"nested":{"x":[1,2,{"y":null}]}}`),
		[]byte(`{} trailing`),
		[]byte("{\"a\":\"x\x00y\"}"),
		append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{}`)...),
		[]byte{'"', 0xFF, '"'},
		[]byte(`[[[[[[[[[[1]]]]]]]]]]`),
		[]byte(``),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		original := append([]byte(nil), data...)
		var v any
		err1 := strictjson.UnmarshalWithOptions(data, &v, strictjson.Options{
			MaxBytes:     4096,
			MaxDepth:     16,
			DisallowNull: true,
		})
		var v2 any
		err2 := strictjson.UnmarshalWithOptions(data, &v2, strictjson.Options{
			MaxBytes: 4096,
			MaxDepth: 16,
		})
		if !bytes.Equal(data, original) {
			t.Fatal("input mutated during fuzz decode")
		}
		if err1 != nil {
			se := requireError(t, err1)
			if se.Kind == "" {
				t.Fatal("empty kind")
			}
		}
		if err2 != nil {
			se := requireError(t, err2)
			if se.Kind == "" {
				t.Fatal("empty kind")
			}
		}
	})
}
