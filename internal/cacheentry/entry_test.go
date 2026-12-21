package cacheentry

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	testKey     = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testKey2    = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	testDigest  = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	testDigest2 = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	testTS      = "2026-12-21T00:00:00Z"
)

func jsonString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func validEntry() Entry {
	ts := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	return Entry{
		Schema:     SchemaEntryV1,
		Kind:       KindAURRPC,
		Key:        testKey,
		Digest:     testDigest,
		Size:       2048,
		CreatedAt:  ts,
		FetchedAt:  ts,
		LastUsedAt: ts,
	}
}

func newRecordWithTimes(size int64, created, fetched, lastUsed string) string {
	return `{"schema":` + jsonString(SchemaEntryV1) +
		`,"kind":` + jsonString(KindAURRPC) +
		`,"key":` + jsonString(testKey) +
		`,"digest":` + jsonString(testDigest) +
		`,"size":` + strconv.FormatInt(size, 10) +
		`,"created_at":` + jsonString(created) +
		`,"fetched_at":` + jsonString(fetched) +
		`,"last_used_at":` + jsonString(lastUsed) + `}`
}

func newRecordWithSize(size int64) string {
	return newRecordWithTimes(size, testTS, testTS, testTS)
}

// fieldBounds locates the raw JSON value following "field": in a flat record.
func fieldBounds(t *testing.T, record, field string) (int, int) {
	t.Helper()
	marker := `"` + field + `":`
	idx := strings.Index(record, marker)
	if idx < 0 {
		t.Fatalf("field %q not found in record", field)
	}
	start := idx + len(marker)
	inString := false
	escaped := false
	i := start
	for i < len(record) {
		c := record[i]
		if inString {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
		} else {
			if c == '"' {
				inString = true
			} else if c == ',' || c == '}' {
				break
			}
		}
		i++
	}
	return start, i
}

func setRawField(t *testing.T, record, field, raw string) string {
	t.Helper()
	start, end := fieldBounds(t, record, field)
	return record[:start] + raw + record[end:]
}

func dropField(t *testing.T, record, field string) string {
	t.Helper()
	start, end := fieldBounds(t, record, field)
	markerStart := start - len(`"`+field+`":`)
	if end < len(record) && record[end] == ',' {
		end++
	} else if markerStart > 0 && record[markerStart-1] == ',' {
		markerStart--
	}
	return record[:markerStart] + record[end:]
}

func addField(record, field, raw string) string {
	if !strings.HasSuffix(record, "}") {
		panic("record does not end with }")
	}
	body := strings.TrimSuffix(record, "}")
	if strings.TrimSpace(body) == "{" {
		return body + `"` + field + `":` + raw + "}"
	}
	return body + `,"` + field + `":` + raw + "}"
}

func ptrTime(t time.Time) *time.Time {
	return &t
}

func legacyRecord(key string, size int64) string {
	return fmt.Sprintf(`{"schema":%s,"key":%s,"digest":%s,"size":%d}`,
		jsonString(SchemaEntryV1), jsonString(key), jsonString(testDigest), size)
}

func legacyRecordWithCreated(key string, size int64, createdRaw string) string {
	return fmt.Sprintf(`{"schema":%s,"key":%s,"digest":%s,"size":%d,"created_at":%s}`,
		jsonString(SchemaEntryV1), jsonString(key), jsonString(testDigest), size, createdRaw)
}

func requireInvalid(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected ErrInvalid, got nil")
	}
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected errors.Is(err, ErrInvalid), got %v", err)
	}
}

func TestFrozenConstants(t *testing.T) {
	if SchemaEntryV1 != "pscku.cache.entry.v1" {
		t.Fatalf("SchemaEntryV1 = %q", SchemaEntryV1)
	}
	if KindAURRPC != "aur-rpc" {
		t.Fatalf("KindAURRPC = %q", KindAURRPC)
	}
	if MaxEntryBytes != 8388608 {
		t.Fatalf("MaxEntryBytes = %d", MaxEntryBytes)
	}
	if MaxEntryRecordBytes != 16384 {
		t.Fatalf("MaxEntryRecordBytes = %d", MaxEntryRecordBytes)
	}
	if MetadataClassCapBytes != 268435456 {
		t.Fatalf("MetadataClassCapBytes = %d", MetadataClassCapBytes)
	}
	if ErrInvalid == nil || ErrInvalid.Error() != "cacheentry: invalid entry" {
		t.Fatalf("ErrInvalid = %v", ErrInvalid)
	}
}

func TestGoldenEncodeAndDecode(t *testing.T) {
	e := validEntry()
	want := `{"schema":"pscku.cache.entry.v1","kind":"aur-rpc","key":"` + testKey +
		`","digest":"` + testDigest + `","size":2048,"created_at":"2026-12-21T00:00:00Z","fetched_at":"2026-12-21T00:00:00Z","last_used_at":"2026-12-21T00:00:00Z"}` + "\n"

	got, err := EncodeEntry(e)
	if err != nil {
		t.Fatalf("EncodeEntry: %v", err)
	}
	if string(got) != want {
		t.Fatalf("canonical bytes mismatch\n got: %q\nwant: %q", string(got), want)
	}
	if strings.Count(string(got), "\n") != 1 || !strings.HasSuffix(string(got), "\n") {
		t.Fatalf("canonical bytes must end with exactly one newline: %q", string(got))
	}

	parsed, err := ParseNewEntry(got, KindAURRPC, testKey)
	if err != nil {
		t.Fatalf("ParseNewEntry(golden): %v", err)
	}
	if !reflect.DeepEqual(parsed, e) {
		t.Fatalf("round-trip mismatch\n got: %#v\nwant: %#v", parsed, e)
	}

	again, err := EncodeEntry(parsed)
	if err != nil {
		t.Fatalf("EncodeEntry(parsed): %v", err)
	}
	if string(again) != want {
		t.Fatalf("re-encoded canonical bytes mismatch\n got: %q\nwant: %q", string(again), want)
	}
}

func TestParseNewEntryValid(t *testing.T) {
	base := validEntry()
	altRecord := strings.NewReplacer(testKey, testKey2, testDigest, testDigest2).Replace(newRecordWithSize(1))
	altWant := Entry{
		Schema:     SchemaEntryV1,
		Kind:       KindAURRPC,
		Key:        testKey2,
		Digest:     testDigest2,
		Size:       1,
		CreatedAt:  base.CreatedAt,
		FetchedAt:  base.FetchedAt,
		LastUsedAt: base.LastUsedAt,
	}
	pretty := " \n\t{\n  \"last_used_at\": \"" + testTS + "\",\n  \"schema\": \"" + SchemaEntryV1 +
		"\",\n  \"fetched_at\": \"" + testTS + "\",\n  \"digest\": \"" + testDigest +
		"\",\n  \"size\": 2048,\n  \"key\": \"" + testKey + "\",\n  \"created_at\": \"" + testTS +
		"\",\n  \"kind\": \"" + KindAURRPC + "\"\n}\n"
	escapedFields := strings.Replace(
		strings.Replace(newRecordWithSize(2048), `"schema":`, `"sche\u006da":`, 1),
		`"key":`, `"ke\u0079":`, 1,
	)
	leap := time.Date(2024, 2, 29, 23, 59, 59, 0, time.UTC)
	maxTime := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	yearOne := time.Date(1, 1, 1, 0, 0, 1, 0, time.UTC)

	cases := []struct {
		name string
		data string
		kind string
		key  string
		want Entry
	}{
		{
			name: "canonical",
			data: newRecordWithSize(2048),
			kind: KindAURRPC,
			key:  testKey,
			want: base,
		},
		{
			name: "alternate key and digest",
			data: altRecord,
			kind: KindAURRPC,
			key:  testKey2,
			want: altWant,
		},
		{
			name: "reordered pretty whitespace",
			data: pretty,
			kind: KindAURRPC,
			key:  testKey,
			want: base,
		},
		{
			name: "leading and trailing whitespace",
			data: " \n\t" + newRecordWithSize(2048) + "\r\n ",
			kind: KindAURRPC,
			key:  testKey,
			want: base,
		},
		{
			name: "escaped field names",
			data: escapedFields,
			kind: KindAURRPC,
			key:  testKey,
			want: base,
		},
		{
			name: "increasing timestamps with leap day and max year",
			data: newRecordWithTimes(2048, "2024-02-29T23:59:59Z", testTS, "9999-12-31T23:59:59Z"),
			kind: KindAURRPC,
			key:  testKey,
			want: Entry{
				Schema: SchemaEntryV1, Kind: KindAURRPC, Key: testKey, Digest: testDigest, Size: 2048,
				CreatedAt: leap, FetchedAt: base.FetchedAt, LastUsedAt: maxTime,
			},
		},
		{
			name: "year one non-zero timestamp",
			data: newRecordWithTimes(2048, "0001-01-01T00:00:01Z", "0001-01-01T00:00:01Z", "0001-01-01T00:00:01Z"),
			kind: KindAURRPC,
			key:  testKey,
			want: Entry{
				Schema: SchemaEntryV1, Kind: KindAURRPC, Key: testKey, Digest: testDigest, Size: 2048,
				CreatedAt: yearOne, FetchedAt: yearOne, LastUsedAt: yearOne,
			},
		},
		{
			name: "seven digit size",
			data: newRecordWithSize(1234567),
			kind: KindAURRPC,
			key:  testKey,
			want: func() Entry { e := base; e.Size = 1234567; return e }(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseNewEntry([]byte(tc.data), tc.kind, tc.key)
			if err != nil {
				t.Fatalf("ParseNewEntry: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseNewEntry mismatch\n got: %#v\nwant: %#v", got, tc.want)
			}
			if got.CreatedAt.Location() != time.UTC || got.FetchedAt.Location() != time.UTC || got.LastUsedAt.Location() != time.UTC {
				t.Fatalf("parsed timestamps must be normalized to UTC: %#v", got)
			}
		})
	}
}

func TestParseNewEntryRejects(t *testing.T) {
	base := newRecordWithSize(2048)
	set := func(field, raw string) []byte {
		return []byte(setRawField(t, base, field, raw))
	}
	drop := func(field string) []byte {
		return []byte(dropField(t, base, field))
	}
	add := func(field, raw string) []byte {
		return []byte(addField(base, field, raw))
	}

	type testCase struct {
		name string
		data []byte
		kind string
		key  string
	}
	tests := []testCase{
		{"empty input", []byte(""), "", ""},
		{"whitespace only", []byte(" \t\r\n"), "", ""},
		{"top-level array", []byte("[" + base + "]"), "", ""},
		{"top-level string", []byte(`"entry"`), "", ""},
		{"top-level number", []byte("1"), "", ""},
		{"top-level null", []byte("null"), "", ""},
		{"top-level bool", []byte("true"), "", ""},
		{"malformed truncated", []byte(base[:len(base)-1]), "", ""},
		{"malformed trailing comma in object", []byte(strings.TrimSuffix(base, "}") + ",}"), "", ""},
		{"malformed missing colon", []byte(strings.Replace(base, `"size":2048`, `"size" 2048`, 1)), "", ""},
		{"malformed single quotes", []byte(strings.ReplaceAll(base, `"`, `'`)), "", ""},
		{"trailing object", []byte(base + "{}"), "", ""},
		{"trailing token", []byte(base + " x"), "", ""},
		{"trailing comma", []byte(base + ","), "", ""},
		{"trailing null", []byte(base + " null"), "", ""},
		{"trailing raw nul", append([]byte(base), 0), "", ""},
		{"BOM prefix", append([]byte{0xEF, 0xBB, 0xBF}, []byte(base)...), "", ""},
		{"invalid UTF-8 in value", []byte(strings.Replace(base, jsonString(testKey), `"`+string([]byte{0x61, 0xFF})+`"`, 1)), "", ""},
		{"unescaped newline in string", []byte(strings.Replace(base, jsonString(testKey), "\"abc\ndef\"", 1)), "", ""},
		{"unescaped tab in string", []byte(strings.Replace(base, jsonString(testKey), "\"abc\tdef\"", 1)), "", ""},
		{"unknown extra field", add("extra", "1"), "", ""},
		{"unknown field with object value", add("meta", `{"a":1}`), "", ""},
		{"duplicate key", add("key", jsonString(testKey)), "", ""},
		{"duplicate schema", add("schema", jsonString(SchemaEntryV1)), "", ""},
		{"duplicate key via escape", []byte(strings.Replace(base, "{", `{"ke\u0079":`+jsonString(testKey)+",", 1)), "", ""},
		{"wrong schema", set("schema", jsonString("pscku.cache.entry.v2")), "", ""},
		{"empty schema", set("schema", jsonString("")), "", ""},
		{"schema number", set("schema", "1"), "", ""},
		{"schema bool", set("schema", "true"), "", ""},
		{"wrong kind value", set("kind", jsonString("aur_rpc")), "", ""},
		{"uppercase kind value", set("kind", jsonString("AUR-RPC")), "", ""},
		{"empty kind value", set("kind", jsonString("")), "", ""},
		{"kind array", set("kind", "[]"), "", ""},
		{"wrong kind argument other", []byte(base), "other", testKey},
		{"wrong kind argument underscore", []byte(base), "aur_rpc", testKey},
		{"wrong kind argument uppercase", []byte(base), "AUR-RPC", testKey},
		{"wrong kind argument leading space", []byte(base), " aur-rpc", testKey},
		{"wrong key value uppercase", set("key", jsonString(strings.ToUpper(testKey))), "", ""},
		{"wrong key value short", set("key", jsonString(testKey[:63])), "", ""},
		{"wrong key value long", set("key", jsonString(testKey+"0")), "", ""},
		{"wrong key value nonhex", set("key", jsonString("g"+testKey[1:])), "", ""},
		{"wrong key value empty", set("key", jsonString("")), "", ""},
		{"wrong key value path", set("key", jsonString("../"+testKey[3:])), "", ""},
		{"key value mismatches argument", set("key", jsonString(testKey2)), "", ""},
		{"key object", set("key", "{}"), "", ""},
		{"wrong key argument uppercase", []byte(base), "", strings.ToUpper(testKey)},
		{"wrong key argument short", []byte(base), "", testKey[:63]},
		{"wrong key argument long", []byte(base), "", testKey + "0"},
		{"wrong key argument mismatch", []byte(base), "", testKey2},
		{"digest uppercase", set("digest", jsonString(strings.ToUpper(testDigest))), "", ""},
		{"digest short", set("digest", jsonString(testDigest[:63])), "", ""},
		{"digest long", set("digest", jsonString(testDigest+"0")), "", ""},
		{"digest nonhex", set("digest", jsonString("g"+testDigest[1:])), "", ""},
		{"digest empty", set("digest", jsonString("")), "", ""},
		{"digest slash", set("digest", jsonString(testDigest[:32]+"/"+testDigest[33:])), "", ""},
		{"size zero", set("size", "0"), "", ""},
		{"size negative", set("size", "-1"), "", ""},
		{"size negative zero", set("size", "-0"), "", ""},
		{"size min int64", set("size", "-9223372036854775808"), "", ""},
		{"size max int64", set("size", "9223372036854775807"), "", ""},
		{"size over max entry", set("size", strconv.FormatInt(MaxEntryBytes+1, 10)), "", ""},
		{"size overflow", set("size", "9223372036854775808"), "", ""},
		{"size string", set("size", `"2048"`), "", ""},
		{"size float", set("size", "2048.0"), "", ""},
		{"size exponent", set("size", "2.048e3"), "", ""},
		{"size bool", set("size", "true"), "", ""},
		{"size array", set("size", "[2048]"), "", ""},
		{"size object", set("size", `{"v":2048}`), "", ""},
		{"created_at number", set("created_at", "1"), "", ""},
		{"fetched_at bool", set("fetched_at", "true"), "", ""},
		{"last_used_at array", set("last_used_at", "[]"), "", ""},
	}
	for _, field := range []string{"schema", "kind", "key", "digest", "size", "created_at", "fetched_at", "last_used_at"} {
		tests = append(tests, testCase{"missing " + field, drop(field), "", ""})
		tests = append(tests, testCase{"null " + field, set(field, "null"), "", ""})
	}

	// Timestamp ordering failures: created_at <= fetched_at <= last_used_at.
	tests = append(tests,
		testCase{"created_at after fetched_at", []byte(newRecordWithTimes(2048, "2026-12-21T00:00:02Z", "2026-12-21T00:00:01Z", "2026-12-21T00:00:03Z")), "", ""},
		testCase{"fetched_at after last_used_at", []byte(newRecordWithTimes(2048, "2026-12-21T00:00:00Z", "2026-12-21T00:00:02Z", "2026-12-21T00:00:01Z")), "", ""},
		testCase{"created_at after both later", []byte(newRecordWithTimes(2048, "2026-12-21T00:00:03Z", "2026-12-21T00:00:01Z", "2026-12-21T00:00:02Z")), "", ""},
	)

	badTimestamps := []struct {
		name  string
		value string
	}{
		{"empty", ""},
		{"offset zero", "2026-12-21T00:00:00+00:00"},
		{"offset positive", "2026-12-21T00:00:00+02:00"},
		{"offset negative", "2026-12-21T00:00:00-02:00"},
		{"fractional", "2026-12-21T00:00:00.000Z"},
		{"fractional digits", "2026-12-21T00:00:00.123456789Z"},
		{"lowercase t", "2026-12-21t00:00:00Z"},
		{"lowercase z", "2026-12-21T00:00:00z"},
		{"space separator", "2026-12-21 00:00:00Z"},
		{"missing zone", "2026-12-21T00:00:00"},
		{"missing seconds", "2026-12-21T00:00Z"},
		{"leading space", " " + testTS},
		{"trailing space", testTS + " "},
		{"trailing newline", testTS + "\n"},
		{"month 13", "2026-13-01T00:00:00Z"},
		{"month 00", "2026-00-01T00:00:00Z"},
		{"day 00", "2026-12-00T00:00:00Z"},
		{"day 32", "2026-12-32T00:00:00Z"},
		{"february 30", "2026-02-30T00:00:00Z"},
		{"non-leap february 29", "2026-02-29T00:00:00Z"},
		{"april 31", "2026-04-31T00:00:00Z"},
		{"hour 24", "2026-12-21T24:00:00Z"},
		{"minute 60", "2026-12-21T00:60:00Z"},
		{"second 60", "2026-12-21T00:00:60Z"},
		{"year 0000", "0000-01-01T00:00:00Z"},
		{"zero time", "0001-01-01T00:00:00Z"},
		{"five digit year", "10000-01-01T00:00:00Z"},
		{"unicode digits", "２０２６-12-21T00:00:00Z"},
	}
	for _, field := range []string{"created_at", "fetched_at", "last_used_at"} {
		for _, bt := range badTimestamps {
			var record string
			switch field {
			case "created_at":
				record = newRecordWithTimes(2048, bt.value, testTS, testTS)
			case "fetched_at":
				record = newRecordWithTimes(2048, testTS, bt.value, testTS)
			default:
				record = newRecordWithTimes(2048, testTS, testTS, bt.value)
			}
			tests = append(tests, testCase{field + "/" + bt.name, []byte(record), "", ""})
		}
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kind, key := tc.kind, tc.key
			if kind == "" {
				kind = KindAURRPC
			}
			if key == "" {
				key = testKey
			}
			got, err := ParseNewEntry(tc.data, kind, key)
			requireInvalid(t, err)
			if !reflect.DeepEqual(got, Entry{}) {
				t.Fatalf("rejected parse returned non-zero Entry: %#v", got)
			}
		})
	}

	for _, tc := range []struct {
		name string
		kind string
		key  string
	}{
		{"empty kind argument", "", testKey},
		{"empty key argument", KindAURRPC, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseNewEntry([]byte(base), tc.kind, tc.key)
			requireInvalid(t, err)
		})
	}
}

func TestParseNewEntryBounds(t *testing.T) {
	base := newRecordWithSize(2048)
	if int64(len(base)) >= MaxEntryRecordBytes {
		t.Fatalf("test base record unexpectedly large: %d", len(base))
	}

	exactRecord := base + strings.Repeat(" ", int(MaxEntryRecordBytes)-len(base))
	if int64(len(exactRecord)) != MaxEntryRecordBytes {
		t.Fatalf("exact record length = %d", len(exactRecord))
	}
	e, err := ParseNewEntry([]byte(exactRecord), KindAURRPC, testKey)
	if err != nil {
		t.Fatalf("ParseNewEntry at exact record bound: %v", err)
	}
	if e.Size != 2048 {
		t.Fatalf("size = %d", e.Size)
	}

	_, err = ParseNewEntry([]byte(exactRecord+" "), KindAURRPC, testKey)
	requireInvalid(t, err)

	if _, err := ParseNewEntry([]byte(strings.Repeat(" ", int(MaxEntryRecordBytes)+1)), KindAURRPC, testKey); err == nil {
		t.Fatalf("expected oversized record without JSON to be rejected")
	}

	// Combined bound: len(record) + size == MaxEntryBytes accepted; one extra
	// byte in either the record or the size is rejected.
	const padLen = 1000
	sizeAtBoundary := MaxEntryBytes - padLen
	if sizeAtBoundary < 1 || sizeAtBoundary > MaxEntryBytes {
		t.Fatalf("bad boundary size %d", sizeAtBoundary)
	}
	rec := newRecordWithSize(sizeAtBoundary)
	if len(rec) > padLen {
		t.Fatalf("base record length %d exceeds pad length %d", len(rec), padLen)
	}
	padded := rec + strings.Repeat(" ", padLen-len(rec))
	if int64(len(padded))+sizeAtBoundary != MaxEntryBytes {
		t.Fatalf("combined = %d, want %d", int64(len(padded))+sizeAtBoundary, MaxEntryBytes)
	}
	e, err = ParseNewEntry([]byte(padded), KindAURRPC, testKey)
	if err != nil {
		t.Fatalf("ParseNewEntry at exact combined bound: %v", err)
	}
	if e.Size != sizeAtBoundary {
		t.Fatalf("size = %d, want %d", e.Size, sizeAtBoundary)
	}

	_, err = ParseNewEntry([]byte(padded+" "), KindAURRPC, testKey)
	requireInvalid(t, err)

	recPlus := newRecordWithSize(sizeAtBoundary + 1)
	if len(recPlus) != len(rec) {
		t.Fatalf("expected same record length for 7-digit size: %d vs %d", len(recPlus), len(rec))
	}
	paddedPlus := recPlus + strings.Repeat(" ", padLen-len(recPlus))
	if int64(len(paddedPlus))+(sizeAtBoundary+1) != MaxEntryBytes+1 {
		t.Fatalf("combined = %d, want %d", int64(len(paddedPlus))+(sizeAtBoundary+1), MaxEntryBytes+1)
	}
	_, err = ParseNewEntry([]byte(paddedPlus), KindAURRPC, testKey)
	requireInvalid(t, err)
}

func TestValidateNewEntryValid(t *testing.T) {
	baseTS := validEntry().CreatedAt
	cases := []struct {
		name   string
		mutate func(*Entry)
	}{
		{"base", func(e *Entry) {}},
		{"size one", func(e *Entry) { e.Size = 1 }},
		{"size max entry", func(e *Entry) { e.Size = MaxEntryBytes }},
		{"equal timestamps", func(e *Entry) {
			e.CreatedAt, e.FetchedAt, e.LastUsedAt = baseTS, baseTS, baseTS
		}},
		{"strictly increasing timestamps", func(e *Entry) {
			e.CreatedAt = baseTS
			e.FetchedAt = baseTS.Add(time.Second)
			e.LastUsedAt = baseTS.Add(2 * time.Second)
		}},
		{"leap day", func(e *Entry) {
			t := time.Date(2024, 2, 29, 23, 59, 59, 0, time.UTC)
			e.CreatedAt, e.FetchedAt, e.LastUsedAt = t, t, t
		}},
		{"earliest non-zero timestamp", func(e *Entry) {
			t := time.Date(1, 1, 1, 0, 0, 1, 0, time.UTC)
			e.CreatedAt, e.FetchedAt, e.LastUsedAt = t, t, t
		}},
		{"max timestamp", func(e *Entry) {
			t := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
			e.CreatedAt, e.FetchedAt, e.LastUsedAt = t, t, t
		}},
		{"fixed zone named utc with zero offset", func(e *Entry) {
			t := baseTS.In(time.FixedZone("UTC+0", 0))
			e.CreatedAt, e.FetchedAt, e.LastUsedAt = t, t, t
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := validEntry()
			tc.mutate(&e)
			if err := ValidateNewEntry(e, KindAURRPC, e.Key); err != nil {
				t.Fatalf("ValidateNewEntry: %v", err)
			}
		})
	}
}

func TestValidateNewEntryRejects(t *testing.T) {
	baseTS := validEntry().CreatedAt
	type testCase struct {
		name       string
		mutate     func(*Entry)
		customArgs bool
		argKind    string
		argKey     string
	}
	tests := []testCase{
		{"empty schema", func(e *Entry) { e.Schema = "" }, false, "", ""},
		{"wrong schema", func(e *Entry) { e.Schema = "pscku.cache.entry.v2" }, false, "", ""},
		{"wrong kind field", func(e *Entry) { e.Kind = "aur_rpc" }, false, "", ""},
		{"wrong key field", func(e *Entry) { e.Key = testKey2 }, false, "", ""},
		{"empty key field", func(e *Entry) { e.Key = "" }, false, "", ""},
		{"uppercase digest", func(e *Entry) { e.Digest = strings.ToUpper(testDigest) }, false, "", ""},
		{"short digest", func(e *Entry) { e.Digest = testDigest[:63] }, false, "", ""},
		{"nonhex digest", func(e *Entry) { e.Digest = "g" + testDigest[1:] }, false, "", ""},
		{"empty digest", func(e *Entry) { e.Digest = "" }, false, "", ""},
		{"size zero", func(e *Entry) { e.Size = 0 }, false, "", ""},
		{"size negative", func(e *Entry) { e.Size = -1 }, false, "", ""},
		{"size min int64", func(e *Entry) { e.Size = -1 << 63 }, false, "", ""},
		{"size over max", func(e *Entry) { e.Size = MaxEntryBytes + 1 }, false, "", ""},
		{"created after fetched", func(e *Entry) {
			e.CreatedAt = baseTS.Add(2 * time.Second)
			e.FetchedAt = baseTS.Add(time.Second)
			e.LastUsedAt = baseTS.Add(2 * time.Second)
		}, false, "", ""},
		{"fetched after last used", func(e *Entry) {
			e.CreatedAt = baseTS
			e.FetchedAt = baseTS.Add(2 * time.Second)
			e.LastUsedAt = baseTS.Add(time.Second)
		}, false, "", ""},
		{"created equals fetched but last earlier", func(e *Entry) {
			e.CreatedAt = baseTS.Add(time.Second)
			e.FetchedAt = baseTS.Add(time.Second)
			e.LastUsedAt = baseTS
		}, false, "", ""},
		{"empty kind argument", func(e *Entry) {}, true, "", testKey},
		{"unknown kind argument", func(e *Entry) {}, true, "other", testKey},
		{"uppercase kind argument", func(e *Entry) {}, true, "AUR-RPC", testKey},
		{"empty key argument", func(e *Entry) {}, true, KindAURRPC, ""},
		{"uppercase key argument", func(e *Entry) {}, true, KindAURRPC, strings.ToUpper(testKey)},
		{"short key argument", func(e *Entry) {}, true, KindAURRPC, testKey[:63]},
		{"mismatched key argument", func(e *Entry) {}, true, KindAURRPC, testKey2},
	}

	timeFields := []struct {
		name string
		set  func(*Entry, time.Time)
	}{
		{"created_at", func(e *Entry, t time.Time) { e.CreatedAt = t }},
		{"fetched_at", func(e *Entry, t time.Time) { e.FetchedAt = t }},
		{"last_used_at", func(e *Entry, t time.Time) { e.LastUsedAt = t }},
	}
	badTimes := []struct {
		name string
		t    time.Time
	}{
		{"zero time", time.Time{}},
		{"fractional second", baseTS.Add(time.Nanosecond)},
		{"positive zone offset", baseTS.In(time.FixedZone("UTC+2", 2*3600))},
		{"negative zone offset", baseTS.In(time.FixedZone("UTC-2", -2*3600))},
		{"year zero", time.Date(0, 12, 21, 0, 0, 0, 0, time.UTC)},
		{"year 10000", time.Date(10000, 12, 21, 0, 0, 0, 0, time.UTC)},
		{"negative year", time.Date(-1, 12, 21, 0, 0, 0, 0, time.UTC)},
	}
	for _, f := range timeFields {
		for _, bt := range badTimes {
			fieldSet := f.set
			badTime := bt.t
			tests = append(tests, testCase{f.name + " " + bt.name, func(e *Entry) { fieldSet(e, badTime) }, false, "", ""})
		}
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := validEntry()
			if tc.mutate != nil {
				tc.mutate(&e)
			}
			kind, key := KindAURRPC, testKey
			if tc.customArgs {
				kind, key = tc.argKind, tc.argKey
			}
			err := ValidateNewEntry(e, kind, key)
			requireInvalid(t, err)
		})
	}
}

func TestEncodeEntryRejects(t *testing.T) {
	baseTS := validEntry().CreatedAt
	cases := []struct {
		name   string
		mutate func(*Entry)
	}{
		{"wrong schema", func(e *Entry) { e.Schema = "bad" }},
		{"wrong kind", func(e *Entry) { e.Kind = "other" }},
		{"short key", func(e *Entry) { e.Key = testKey[:63] }},
		{"uppercase key", func(e *Entry) { e.Key = strings.ToUpper(testKey) }},
		{"short digest", func(e *Entry) { e.Digest = testDigest[:63] }},
		{"size zero", func(e *Entry) { e.Size = 0 }},
		{"size negative", func(e *Entry) { e.Size = -1 }},
		{"size max entry over combined", func(e *Entry) { e.Size = MaxEntryBytes }},
		{"size over max entry", func(e *Entry) { e.Size = MaxEntryBytes + 1 }},
		{"zero timestamp", func(e *Entry) { e.CreatedAt = time.Time{} }},
		{"fractional timestamp", func(e *Entry) { e.CreatedAt = baseTS.Add(time.Nanosecond) }},
		{"non-UTC timestamp", func(e *Entry) { e.LastUsedAt = baseTS.In(time.FixedZone("UTC+1", 3600)) }},
		{"reversed timestamps", func(e *Entry) {
			e.CreatedAt = baseTS.Add(time.Second)
			e.FetchedAt = baseTS
			e.LastUsedAt = baseTS.Add(2 * time.Second)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := validEntry()
			tc.mutate(&e)
			got, err := EncodeEntry(e)
			requireInvalid(t, err)
			if len(got) != 0 {
				t.Fatalf("rejected EncodeEntry returned bytes: %q", got)
			}
		})
	}
}

func TestEncodeEntryCombinedBoundAndUTCNormalization(t *testing.T) {
	probe := validEntry()
	probe.Size = 1234567 // 7 digits, same width as the boundary size below
	probeRecord, err := EncodeEntry(probe)
	if err != nil {
		t.Fatalf("EncodeEntry(probe): %v", err)
	}
	recordLen := int64(len(probeRecord))

	e := probe
	e.Size = MaxEntryBytes - recordLen
	out, err := EncodeEntry(e)
	if err != nil {
		t.Fatalf("EncodeEntry at exact combined bound: %v", err)
	}
	if int64(len(out)) != recordLen {
		t.Fatalf("record length changed with size digits: got %d want %d", len(out), recordLen)
	}
	if int64(len(out))+e.Size != MaxEntryBytes {
		t.Fatalf("combined = %d, want %d", int64(len(out))+e.Size, MaxEntryBytes)
	}
	parsed, err := ParseNewEntry(out, KindAURRPC, testKey)
	if err != nil {
		t.Fatalf("ParseNewEntry at exact combined bound: %v", err)
	}
	if parsed.Size != e.Size {
		t.Fatalf("parsed size = %d, want %d", parsed.Size, e.Size)
	}

	e.Size++
	got, err := EncodeEntry(e)
	requireInvalid(t, err)
	if len(got) != 0 {
		t.Fatalf("rejected EncodeEntry returned bytes")
	}

	zoneZero := validEntry()
	loc := time.FixedZone("UTC+0", 0)
	zoneZero.CreatedAt = zoneZero.CreatedAt.In(loc)
	zoneZero.FetchedAt = zoneZero.FetchedAt.In(loc)
	zoneZero.LastUsedAt = zoneZero.LastUsedAt.In(loc)
	encoded, err := EncodeEntry(zoneZero)
	if err != nil {
		t.Fatalf("EncodeEntry with zero offset zone: %v", err)
	}
	wantSuffix := `"created_at":"2026-12-21T00:00:00Z","fetched_at":"2026-12-21T00:00:00Z","last_used_at":"2026-12-21T00:00:00Z"}` + "\n"
	if !strings.HasSuffix(string(encoded), wantSuffix) {
		t.Fatalf("zero-offset zone not encoded as UTC Z: %q", string(encoded))
	}
}

func TestEntryRelPathValid(t *testing.T) {
	keys := []string{
		testKey,
		testKey2,
		strings.Repeat("0", 64),
		strings.Repeat("f", 64),
		"deadbeef" + strings.Repeat("0", 56),
	}
	for _, key := range keys {
		got, err := EntryRelPath(KindAURRPC, key)
		if err != nil {
			t.Fatalf("EntryRelPath(%q): %v", key, err)
		}
		want := "entries/aur-rpc/" + key + ".json"
		if got != want {
			t.Fatalf("EntryRelPath = %q, want %q", got, want)
		}
		if strings.HasPrefix(got, "/") {
			t.Fatalf("EntryRelPath must be relative: %q", got)
		}
		if strings.Count(got, "/") != 2 {
			t.Fatalf("EntryRelPath must have exactly two separators: %q", got)
		}
	}
}

func TestEntryRelPathRejects(t *testing.T) {
	badKeys := []struct {
		name string
		key  string
	}{
		{"empty key", ""},
		{"short key 63", testKey[:63]},
		{"long key 65", testKey + "0"},
		{"uppercase key", strings.ToUpper(testKey)},
		{"nonhex g", "g" + testKey[1:]},
		{"uppercase G", "G" + testKey[1:]},
		{"non-ascii key", strings.Repeat("é", 32)},
		{"dots", ".."},
		{"dot slash traversal", "../" + testKey[1:]},
		{"embedded slash", testKey[:32] + "/" + testKey[33:]},
		{"embedded backslash", testKey[:32] + `\` + testKey[33:]},
		{"leading space", " " + testKey[1:]},
		{"trailing space", testKey[:63] + " "},
		{"leading plus", "+" + testKey[1:]},
		{"leading nul", "\x00" + testKey[1:]},
		{"leading newline", "\n" + testKey[1:]},
		{"leading percent", "%" + testKey[1:]},
		{"path prefix in key", "entries/" + strings.Repeat("a", 56)},
		{"json suffix", strings.Repeat("a", 59) + ".json"},
		{"spaces", strings.Repeat(" ", 64)},
	}
	for _, tc := range badKeys {
		t.Run("key/"+tc.name, func(t *testing.T) {
			got, err := EntryRelPath(KindAURRPC, tc.key)
			requireInvalid(t, err)
			if got != "" {
				t.Fatalf("rejected EntryRelPath returned %q", got)
			}
		})
	}

	badKinds := []struct {
		name string
		kind string
	}{
		{"empty kind", ""},
		{"underscore kind", "aur_rpc"},
		{"uppercase kind", "AUR-RPC"},
		{"other kind", "other"},
		{"path traversal kind", "../aur-rpc"},
		{"kind with slash", "aur-rpc/.."},
		{"leading space kind", " aur-rpc"},
		{"trailing space kind", "aur-rpc "},
		{"nul kind", "aur-rpc\x00"},
		{"prefixed kind", "entries/aur-rpc"},
	}
	for _, tc := range badKinds {
		t.Run("kind/"+tc.name, func(t *testing.T) {
			got, err := EntryRelPath(tc.kind, testKey)
			requireInvalid(t, err)
			if got != "" {
				t.Fatalf("rejected EntryRelPath returned %q", got)
			}
		})
	}
}

func TestParseLegacyEntryValid(t *testing.T) {
	minimal := LegacyEntry{Schema: SchemaEntryV1, Key: "entry-p", Digest: testDigest, Size: 26}
	longKey := strings.Repeat("k", 128)
	pretty := " \n{\n  \"size\": 26,\n  \"digest\": \"" + testDigest +
		"\",\n  \"key\": \"entry-p\",\n  \"schema\": \"" + SchemaEntryV1 + "\"\n}\n"

	cases := []struct {
		name string
		data string
		want LegacyEntry
	}{
		{
			name: "minimal v0.2 entry",
			data: legacyRecord("entry-p", 26),
			want: minimal,
		},
		{
			name: "v0.2 kept fixture",
			data: `{"schema":"pscku.cache.entry.v1","key":"kept","digest":"` + testDigest + `","size":26}`,
			want: LegacyEntry{Schema: SchemaEntryV1, Key: "kept", Digest: testDigest, Size: 26},
		},
		{
			name: "zero legacy size",
			data: legacyRecord("kept", 0),
			want: LegacyEntry{Schema: SchemaEntryV1, Key: "kept", Digest: testDigest, Size: 0},
		},
		{
			name: "max int64 legacy size",
			data: legacyRecord("A_b.c-9", 9223372036854775807),
			want: LegacyEntry{Schema: SchemaEntryV1, Key: "A_b.c-9", Digest: testDigest, Size: 9223372036854775807},
		},
		{
			name: "128 byte key token",
			data: legacyRecord(longKey, 1),
			want: LegacyEntry{Schema: SchemaEntryV1, Key: longKey, Digest: testDigest, Size: 1},
		},
		{
			name: "64 hex legacy key token",
			data: legacyRecord(testKey, 1),
			want: LegacyEntry{Schema: SchemaEntryV1, Key: testKey, Digest: testDigest, Size: 1},
		},
		{
			name: "reordered pretty whitespace",
			data: pretty,
			want: minimal,
		},
		{
			name: "escaped field name",
			data: strings.Replace(legacyRecord("entry-p", 26), `"key":`, `"ke\u0079":`, 1),
			want: minimal,
		},
	}

	validTimes := []struct {
		name string
		raw  string
		want time.Time
	}{
		{"UTC seconds", "2026-12-21T00:00:00Z", time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)},
		{"UTC fractional", "2026-12-21T00:00:00.123456789Z", time.Date(2026, 12, 21, 0, 0, 0, 123456789, time.UTC)},
		{"positive offset", "2026-12-21T02:30:00+02:00", time.Date(2026, 12, 21, 0, 30, 0, 0, time.UTC)},
		{"negative offset", "2026-12-20T22:00:00-02:00", time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)},
		{"fractional with offset", "2026-12-21T05:30:00.5+05:30", time.Date(2026, 12, 21, 0, 0, 0, 500000000, time.UTC)},
		{"comma fractional", "2026-12-21T00:00:00,5Z", time.Date(2026, 12, 21, 0, 0, 0, 500000000, time.UTC)},
		{"offset crossing year", "2026-12-31T23:30:00-01:00", time.Date(2027, 1, 1, 0, 30, 0, 0, time.UTC)},
		{"numeric zero offset", "2026-12-21T00:00:00+00:00", time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)},
	}
	for _, vt := range validTimes {
		cases = append(cases, struct {
			name string
			data string
			want LegacyEntry
		}{
			name: "created_at " + vt.name,
			data: legacyRecordWithCreated("entry-p", 26, jsonString(vt.raw)),
			want: LegacyEntry{
				Schema: SchemaEntryV1, Key: "entry-p", Digest: testDigest, Size: 26,
				CreatedAt: ptrTime(vt.want),
			},
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseLegacyEntry([]byte(tc.data))
			if err != nil {
				t.Fatalf("ParseLegacyEntry: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseLegacyEntry mismatch\n got: %#v\nwant: %#v", got, tc.want)
			}
			if got.CreatedAt != nil && got.CreatedAt.Location() != time.UTC {
				t.Fatalf("legacy created_at not normalized to UTC: %v", got.CreatedAt)
			}
		})
	}
}

func TestParseLegacyEntryRejects(t *testing.T) {
	base := legacyRecord("entry-p", 26)
	withCreated := legacyRecordWithCreated("entry-p", 26, jsonString(testTS))
	set := func(record, field, raw string) []byte {
		return []byte(setRawField(t, record, field, raw))
	}
	drop := func(record, field string) []byte {
		return []byte(dropField(t, record, field))
	}

	type testCase struct {
		name string
		data []byte
	}
	tests := []testCase{
		{"empty input", []byte("")},
		{"whitespace only", []byte(" \t\r\n")},
		{"top-level array", []byte("[" + base + "]")},
		{"top-level string", []byte(`"entry"`)},
		{"top-level number", []byte("1")},
		{"top-level null", []byte("null")},
		{"top-level bool", []byte("true")},
		{"malformed truncated", []byte(base[:len(base)-1])},
		{"malformed trailing comma", []byte(strings.TrimSuffix(base, "}") + ",}")},
		{"trailing object", []byte(base + "{}")},
		{"trailing token", []byte(base + " x")},
		{"trailing comma", []byte(base + ",")},
		{"trailing raw nul", append([]byte(base), 0)},
		{"BOM prefix", append([]byte{0xEF, 0xBB, 0xBF}, []byte(base)...)},
		{"invalid UTF-8 in key", []byte(strings.Replace(base, jsonString("entry-p"), `"entry-`+string([]byte{0xFF})+`"`, 1))},
		{"unescaped newline in key", []byte(strings.Replace(base, jsonString("entry-p"), "\"entry\np\"", 1))},
		{"unknown extra field", []byte(addField(base, "extra", "1"))},
		{"unknown kind field", []byte(addField(base, "kind", jsonString(KindAURRPC)))},
		{"unknown fetched_at field", []byte(addField(base, "fetched_at", jsonString(testTS)))},
		{"unknown last_used_at field", []byte(addField(base, "last_used_at", jsonString(testTS)))},
		{"full new record rejected as legacy", []byte(newRecordWithSize(2048))},
		{"duplicate key", []byte(addField(base, "key", jsonString("kept")))},
		{"duplicate schema", []byte(addField(base, "schema", jsonString(SchemaEntryV1)))},
		{"duplicate created_at", []byte(addField(withCreated, "created_at", jsonString(testTS)))},
		{"duplicate key via escape", []byte(strings.Replace(base, "{", `{"ke\u0079":`+jsonString("kept")+",", 1))},
		{"wrong schema", set(base, "schema", jsonString("pscku.cache.entry.v2"))},
		{"empty schema", set(base, "schema", jsonString(""))},
		{"schema number", set(base, "schema", "1")},
		{"schema bool", set(base, "schema", "true")},
		{"schema array", set(base, "schema", "[]")},
		{"schema object", set(base, "schema", "{}")},
		{"key number", set(base, "key", "1")},
		{"key bool", set(base, "key", "true")},
		{"key array", set(base, "key", "[]")},
		{"key empty", set(base, "key", jsonString(""))},
		{"key too long", set(base, "key", jsonString(strings.Repeat("k", 129)))},
		{"key slash", set(base, "key", jsonString("entry/p"))},
		{"key backslash", set(base, "key", jsonString("entry\\p"))},
		{"key space", set(base, "key", jsonString("entry p"))},
		{"key colon", set(base, "key", jsonString("entry:p"))},
		{"key unicode", set(base, "key", jsonString("très"))},
		{"key newline", set(base, "key", jsonString("entry\np"))},
		{"key tab", set(base, "key", jsonString("entry\tp"))},
		{"key percent", set(base, "key", jsonString("entry%p"))},
		{"key dollar", set(base, "key", jsonString("entry$p"))},
		{"key plus", set(base, "key", jsonString("entry+p"))},
		{"key quote", set(base, "key", jsonString("entry\"p"))},
		{"key nul", set(base, "key", jsonString("entry\x00p"))},
		{"digest uppercase", set(base, "digest", jsonString(strings.ToUpper(testDigest)))},
		{"digest short", set(base, "digest", jsonString(testDigest[:63]))},
		{"digest long", set(base, "digest", jsonString(testDigest+"0"))},
		{"digest nonhex", set(base, "digest", jsonString("g"+testDigest[1:]))},
		{"digest empty", set(base, "digest", jsonString(""))},
		{"digest slash", set(base, "digest", jsonString(testDigest[:32]+"/"+testDigest[33:]))},
		{"digest space", set(base, "digest", jsonString(" "+testDigest[1:]))},
		{"size negative", set(base, "size", "-1")},
		{"size min int64", set(base, "size", "-9223372036854775808")},
		{"size below min int64", set(base, "size", "-9223372036854775809")},
		{"size overflow", set(base, "size", "9223372036854775808")},
		{"size string", set(base, "size", `"26"`)},
		{"size float", set(base, "size", "26.0")},
		{"size exponent", set(base, "size", "26e0")},
		{"size bool", set(base, "size", "true")},
		{"size array", set(base, "size", "[26]")},
		{"size object", set(base, "size", `{"v":26}`)},
		{"created_at null", []byte(legacyRecordWithCreated("entry-p", 26, "null"))},
		{"created_at number", []byte(legacyRecordWithCreated("entry-p", 26, "123"))},
		{"created_at bool", []byte(legacyRecordWithCreated("entry-p", 26, "true"))},
		{"created_at array", []byte(legacyRecordWithCreated("entry-p", 26, "[]"))},
		{"created_at object", []byte(legacyRecordWithCreated("entry-p", 26, "{}"))},
	}
	for _, field := range []string{"schema", "key", "digest", "size"} {
		tests = append(tests, testCase{"missing " + field, drop(base, field)})
		tests = append(tests, testCase{"null " + field, set(base, field, "null")})
	}

	badLegacyTimes := []struct {
		name  string
		value string
	}{
		{"empty", ""},
		{"not a timestamp", "not-a-timestamp"},
		{"missing zone", "2026-12-21T00:00:00"},
		{"space separator", "2026-12-21 00:00:00Z"},
		{"february 30", "2026-02-30T00:00:00Z"},
		{"lowercase z", "2026-12-21T00:00:00z"},
		{"lowercase t", "2026-12-21t00:00:00Z"},
		{"offset out of range", "2026-12-21T00:00:00+25:00"},
		{"leading space", " " + testTS},
		{"trailing space", testTS + " "},
		{"month 13", "2026-13-01T00:00:00Z"},
		{"hour 24", "2026-12-21T24:00:00Z"},
		{"minute 60", "2026-12-21T00:60:00Z"},
		{"second 60", "2026-12-21T00:00:60Z"},
		{"empty fraction", "2026-12-21T00:00:00.Z"},
		{"trailing junk", testTS + "extra"},
	}
	for _, bt := range badLegacyTimes {
		tests = append(tests, testCase{
			name: "created_at " + bt.name,
			data: []byte(legacyRecordWithCreated("entry-p", 26, jsonString(bt.value))),
		})
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseLegacyEntry(tc.data)
			requireInvalid(t, err)
			if !reflect.DeepEqual(got, LegacyEntry{}) {
				t.Fatalf("rejected legacy parse returned non-zero LegacyEntry: %#v", got)
			}
		})
	}
}
