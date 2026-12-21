// Package cacheentry implements the strict pscku.cache.entry.v1 metadata
// schema, validation rules, canonical encoding, and path derivation.
//
// The package is pure: it performs no filesystem, network, clock, or
// environment access. New entries use the strict v0.3 shape; legacy top-level
// entries retain the documented v0.2 shape and tolerance rules so existing
// caches remain readable.
package cacheentry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"
	"unicode/utf8"
)

const (
	// SchemaEntryV1 is the generic cache entry metadata schema identifier
	// (retained from v0.2).
	SchemaEntryV1 = "pscku.cache.entry.v1"
	// KindAURRPC is the entry kind for AUR RPC metadata. It is also the
	// subdirectory name under entries/.
	KindAURRPC = "aur-rpc"
	// MaxEntryBytes is the maximum combined size of one entry record plus its
	// referenced snapshot blob.
	MaxEntryBytes int64 = 8388608
	// MaxEntryRecordBytes is the maximum size of one entry JSON record.
	MaxEntryRecordBytes int64 = 16384
	// MetadataClassCapBytes is the fixed live AUR metadata class cap.
	MetadataClassCapBytes int64 = 268435456
)

// ErrInvalid is the sentinel wrapped by every validation failure returned by
// this package.
var ErrInvalid = errors.New("cacheentry: invalid entry")

// strictTimeLayout is the exact UTC timestamp format required for new entry
// records: YYYY-MM-DDTHH:MM:SSZ with a real calendar date and no fractional
// seconds.
const strictTimeLayout = "2006-01-02T15:04:05Z"

const (
	// maxLegacyKeyBytes is the v0.2 token length bound retained for legacy
	// top-level entries.
	maxLegacyKeyBytes = 128
	// lowerHexKeyBytes is the exact length of a cache key or blob digest.
	lowerHexKeyBytes = 64
)

// Entry is a strict v0.3 generic cache entry record.
type Entry struct {
	Schema     string
	Kind       string
	Key        string
	Digest     string
	Size       int64
	CreatedAt  time.Time
	FetchedAt  time.Time
	LastUsedAt time.Time
}

// LegacyEntry is a v0.2 top-level cache entry record. New code never creates
// legacy entries.
type LegacyEntry struct {
	Schema    string
	Key       string
	Digest    string
	Size      int64
	CreatedAt *time.Time
}

var newEntryFields = map[string]bool{
	"schema":       true,
	"kind":         true,
	"key":          true,
	"digest":       true,
	"size":         true,
	"created_at":   true,
	"fetched_at":   true,
	"last_used_at": true,
}

var newEntryRequired = []string{
	"schema",
	"kind",
	"key",
	"digest",
	"size",
	"created_at",
	"fetched_at",
	"last_used_at",
}

var legacyEntryFields = map[string]bool{
	"schema":     true,
	"key":        true,
	"digest":     true,
	"size":       true,
	"created_at": true,
}

var legacyEntryRequired = []string{
	"schema",
	"key",
	"digest",
	"size",
}

func invalid(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalid, reason)
}

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func isLowerHex64(s string) bool {
	if len(s) != lowerHexKeyBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

// isLegacyKeyToken mirrors the v0.2 safeToken validation: 1..128 ASCII bytes
// from [A-Za-z0-9_.-]. Legacy keys are not required to be 64-hex filenames.
func isLegacyKeyToken(s string) bool {
	if len(s) == 0 || len(s) > maxLegacyKeyBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func validateKindKey(kind, key string) error {
	if kind != KindAURRPC {
		return invalid("unsupported cache entry kind")
	}
	if !isLowerHex64(key) {
		return invalid("cache entry key must be 64 lowercase hex characters")
	}
	return nil
}

// checkStrictTime validates a time.Time representation of a v0.3 entry
// timestamp: non-zero, whole seconds, UTC offset zero, four-digit year
// 1..9999, and exact round-trip through YYYY-MM-DDTHH:MM:SSZ.
func checkStrictTime(name string, t time.Time) error {
	if t.IsZero() {
		return invalidf("%s is unset", name)
	}
	if t.Nanosecond() != 0 {
		return invalidf("%s must not contain fractional seconds", name)
	}
	if _, off := t.Zone(); off != 0 {
		return invalidf("%s must be UTC", name)
	}
	if t.Year() < 1 || t.Year() > 9999 {
		return invalidf("%s must use a four-digit year", name)
	}
	utc := t.UTC()
	s := utc.Format(strictTimeLayout)
	parsed, err := time.Parse(strictTimeLayout, s)
	if err != nil || !parsed.Equal(t) || parsed.UTC().Format(strictTimeLayout) != s {
		return invalidf("%s must be a real UTC calendar time", name)
	}
	return nil
}

// parseStrictTime parses an exact YYYY-MM-DDTHH:MM:SSZ UTC timestamp.
func parseStrictTime(name, s string) (time.Time, error) {
	if len(s) != len(strictTimeLayout) {
		return time.Time{}, invalidf("%s has wrong format", name)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 4, 7:
			if c != '-' {
				return time.Time{}, invalidf("%s has wrong format", name)
			}
		case 10:
			if c != 'T' {
				return time.Time{}, invalidf("%s has wrong format", name)
			}
		case 13, 16:
			if c != ':' {
				return time.Time{}, invalidf("%s has wrong format", name)
			}
		case 19:
			if c != 'Z' {
				return time.Time{}, invalidf("%s has wrong format", name)
			}
		default:
			if c < '0' || c > '9' {
				return time.Time{}, invalidf("%s has wrong format", name)
			}
		}
	}
	t, err := time.Parse(strictTimeLayout, s)
	if err != nil {
		return time.Time{}, invalidf("%s is not a valid UTC calendar time", name)
	}
	t = t.UTC()
	if err := checkStrictTime(name, t); err != nil {
		return time.Time{}, err
	}
	if t.UTC().Format(strictTimeLayout) != s {
		return time.Time{}, invalidf("%s is not canonical RFC3339 UTC", name)
	}
	return t, nil
}

// parseLegacyTime implements the repair-compatible v0.2 timestamp tolerance:
// time.RFC3339Nano, including fractional seconds and numeric UTC offsets,
// normalized to UTC.
func parseLegacyTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, invalid("created_at is empty")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, invalid("created_at is not a valid RFC3339 timestamp")
	}
	return t.UTC(), nil
}

func hasBOM(data []byte) bool {
	return len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF
}

// decodeStrictObject decodes a single flat JSON object with exact allowed
// fields, no duplicate keys, no null values, no nested containers, valid
// UTF-8 without BOM, and no trailing data.
func decodeStrictObject(data []byte, allowed map[string]bool, required []string) (map[string]any, error) {
	if len(data) == 0 {
		return nil, invalid("empty entry record")
	}
	if hasBOM(data) {
		return nil, invalid("UTF-8 byte-order mark is not allowed")
	}
	if !utf8.Valid(data) {
		return nil, invalid("entry record is not valid UTF-8")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, invalid("malformed JSON")
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, invalid("entry record must be a JSON object")
	}

	fields := make(map[string]any, len(required))
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, invalid("malformed JSON")
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, invalid("malformed JSON object key")
		}
		if !allowed[key] {
			return nil, invalid("unknown field")
		}
		if _, dup := fields[key]; dup {
			return nil, invalid("duplicate field")
		}
		valTok, err := dec.Token()
		if err != nil {
			return nil, invalid("malformed JSON")
		}
		switch v := valTok.(type) {
		case nil:
			return nil, invalidf("field %q must not be null", key)
		case string:
			fields[key] = v
		case json.Number:
			fields[key] = v
		case json.Delim:
			return nil, invalidf("field %q has wrong type", key)
		default:
			return nil, invalidf("field %q has wrong type", key)
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, invalid("malformed JSON")
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return nil, invalid("malformed JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, invalid("trailing data after entry object")
	}

	for _, name := range required {
		if _, ok := fields[name]; !ok {
			return nil, invalidf("missing required field %q", name)
		}
	}
	return fields, nil
}

func stringField(fields map[string]any, name string) (string, error) {
	v, ok := fields[name]
	if !ok {
		return "", invalidf("missing required field %q", name)
	}
	s, ok := v.(string)
	if !ok {
		return "", invalidf("field %q must be a string", name)
	}
	return s, nil
}

func int64Field(fields map[string]any, name string) (int64, error) {
	v, ok := fields[name]
	if !ok {
		return 0, invalidf("missing required field %q", name)
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, invalidf("field %q must be an integer", name)
	}
	i, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil {
		return 0, invalidf("field %q must be a 64-bit integer", name)
	}
	return i, nil
}

// ParseNewEntry strictly decodes and validates a v0.3 cache entry record
// bound to kind and key. It enforces the 16 KiB record bound and the combined
// record-plus-blob 8 MiB bound.
func ParseNewEntry(data []byte, kind, key string) (Entry, error) {
	if err := validateKindKey(kind, key); err != nil {
		return Entry{}, err
	}
	if len(data) == 0 {
		return Entry{}, invalid("empty entry record")
	}
	if int64(len(data)) > MaxEntryRecordBytes {
		return Entry{}, invalidf("entry record exceeds %d bytes", MaxEntryRecordBytes)
	}

	fields, err := decodeStrictObject(data, newEntryFields, newEntryRequired)
	if err != nil {
		return Entry{}, err
	}

	schema, err := stringField(fields, "schema")
	if err != nil {
		return Entry{}, err
	}
	entryKind, err := stringField(fields, "kind")
	if err != nil {
		return Entry{}, err
	}
	entryKey, err := stringField(fields, "key")
	if err != nil {
		return Entry{}, err
	}
	digest, err := stringField(fields, "digest")
	if err != nil {
		return Entry{}, err
	}
	size, err := int64Field(fields, "size")
	if err != nil {
		return Entry{}, err
	}
	createdRaw, err := stringField(fields, "created_at")
	if err != nil {
		return Entry{}, err
	}
	fetchedRaw, err := stringField(fields, "fetched_at")
	if err != nil {
		return Entry{}, err
	}
	lastUsedRaw, err := stringField(fields, "last_used_at")
	if err != nil {
		return Entry{}, err
	}

	createdAt, err := parseStrictTime("created_at", createdRaw)
	if err != nil {
		return Entry{}, err
	}
	fetchedAt, err := parseStrictTime("fetched_at", fetchedRaw)
	if err != nil {
		return Entry{}, err
	}
	lastUsedAt, err := parseStrictTime("last_used_at", lastUsedRaw)
	if err != nil {
		return Entry{}, err
	}

	e := Entry{
		Schema:     schema,
		Kind:       entryKind,
		Key:        entryKey,
		Digest:     digest,
		Size:       size,
		CreatedAt:  createdAt,
		FetchedAt:  fetchedAt,
		LastUsedAt: lastUsedAt,
	}
	if err := ValidateNewEntry(e, kind, key); err != nil {
		return Entry{}, err
	}
	if int64(len(data)) > MaxEntryBytes-e.Size {
		return Entry{}, invalid("entry record plus blob exceeds the per-entry byte cap")
	}
	return e, nil
}

// ValidateNewEntry validates a v0.3 Entry and its kind/key binding. It does
// not enforce record-byte or combined record-plus-blob bounds, which require
// the encoded or on-disk record length.
func ValidateNewEntry(e Entry, kind, key string) error {
	if err := validateKindKey(kind, key); err != nil {
		return err
	}
	if e.Schema != SchemaEntryV1 {
		return invalid("unsupported entry schema")
	}
	if e.Kind != kind {
		return invalid("entry kind does not match its path binding")
	}
	if e.Key != key {
		return invalid("entry key does not match its path binding")
	}
	if !isLowerHex64(e.Digest) {
		return invalid("entry digest must be 64 lowercase hex characters")
	}
	if e.Size < 1 || e.Size > MaxEntryBytes {
		return invalidf("entry size must be between 1 and %d bytes", MaxEntryBytes)
	}
	if err := checkStrictTime("created_at", e.CreatedAt); err != nil {
		return err
	}
	if err := checkStrictTime("fetched_at", e.FetchedAt); err != nil {
		return err
	}
	if err := checkStrictTime("last_used_at", e.LastUsedAt); err != nil {
		return err
	}
	if e.CreatedAt.After(e.FetchedAt) {
		return invalid("created_at must not be after fetched_at")
	}
	if e.FetchedAt.After(e.LastUsedAt) {
		return invalid("fetched_at must not be after last_used_at")
	}
	return nil
}

type wireEntry struct {
	Schema     string `json:"schema"`
	Kind       string `json:"kind"`
	Key        string `json:"key"`
	Digest     string `json:"digest"`
	Size       int64  `json:"size"`
	CreatedAt  string `json:"created_at"`
	FetchedAt  string `json:"fetched_at"`
	LastUsedAt string `json:"last_used_at"`
}

// EncodeEntry validates e and returns its canonical compact JSON encoding in
// the documented key order with one trailing newline. It enforces the 16 KiB
// record bound and the combined record-plus-blob 8 MiB bound.
func EncodeEntry(e Entry) ([]byte, error) {
	if err := ValidateNewEntry(e, e.Kind, e.Key); err != nil {
		return nil, err
	}
	out, err := json.Marshal(wireEntry{
		Schema:     e.Schema,
		Kind:       e.Kind,
		Key:        e.Key,
		Digest:     e.Digest,
		Size:       e.Size,
		CreatedAt:  e.CreatedAt.UTC().Format(strictTimeLayout),
		FetchedAt:  e.FetchedAt.UTC().Format(strictTimeLayout),
		LastUsedAt: e.LastUsedAt.UTC().Format(strictTimeLayout),
	})
	if err != nil {
		return nil, invalid("entry could not be encoded")
	}
	out = append(out, '\n')
	if int64(len(out)) > MaxEntryRecordBytes {
		return nil, invalidf("entry record exceeds %d bytes", MaxEntryRecordBytes)
	}
	if int64(len(out)) > MaxEntryBytes-e.Size {
		return nil, invalid("entry record plus blob exceeds the per-entry byte cap")
	}
	return out, nil
}

// ParseLegacyEntry strictly validates the legacy v0.2 top-level entry shape
// (schema, key, digest, size, optional created_at) with repair-compatible
// timestamp and key-token tolerance. It never accepts v0.3-only fields.
func ParseLegacyEntry(data []byte) (LegacyEntry, error) {
	fields, err := decodeStrictObject(data, legacyEntryFields, legacyEntryRequired)
	if err != nil {
		return LegacyEntry{}, err
	}

	schema, err := stringField(fields, "schema")
	if err != nil {
		return LegacyEntry{}, err
	}
	key, err := stringField(fields, "key")
	if err != nil {
		return LegacyEntry{}, err
	}
	digest, err := stringField(fields, "digest")
	if err != nil {
		return LegacyEntry{}, err
	}
	size, err := int64Field(fields, "size")
	if err != nil {
		return LegacyEntry{}, err
	}

	e := LegacyEntry{
		Schema: schema,
		Key:    key,
		Digest: digest,
		Size:   size,
	}
	if e.Schema != SchemaEntryV1 {
		return LegacyEntry{}, invalid("unsupported entry schema")
	}
	if !isLegacyKeyToken(e.Key) {
		return LegacyEntry{}, invalid("legacy entry key is malformed")
	}
	if !isLowerHex64(e.Digest) {
		return LegacyEntry{}, invalid("entry digest must be 64 lowercase hex characters")
	}
	if e.Size < 0 {
		return LegacyEntry{}, invalid("legacy entry size must not be negative")
	}
	if raw, ok := fields["created_at"]; ok {
		s, ok := raw.(string)
		if !ok {
			return LegacyEntry{}, invalid("created_at must be a string")
		}
		t, err := parseLegacyTime(s)
		if err != nil {
			return LegacyEntry{}, err
		}
		e.CreatedAt = &t
	}
	return e, nil
}

// EntryRelPath returns the canonical slash-separated cache-relative path for
// a new entry: entries/aur-rpc/<key>.json. Only KindAURRPC and a 64-lowerhex
// key are accepted; raw caller input is never used directly as a path.
func EntryRelPath(kind, key string) (string, error) {
	if err := validateKindKey(kind, key); err != nil {
		return "", err
	}
	return "entries/" + KindAURRPC + "/" + key + ".json", nil
}
