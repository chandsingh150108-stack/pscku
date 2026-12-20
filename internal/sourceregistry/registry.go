// Package sourceregistry implements the strict, durable pscku external-source
// registry (schema "pscku.sources.v1").
//
// The registry is a single JSON document at
// $XDG_CONFIG_HOME/pscku/sources.json, protected as a regular non-symlink file
// mode 0600 directly inside a private directory mode 0700 owned by the
// invoking user. Existing unreadable, corrupt, wrong-owner, wrong-mode, or
// symlinked state fails closed and is never truncated or repaired.
//
// Loads are strict: UTF-8 without BOM, no duplicate JSON member names, no
// null values, no unknown fields, no trailing data, all fields required, and
// all-or-nothing validation. v1 accepts only signed "manifest" sources; any
// other kind (including the historical "pacman-repo") fails closed with
// policy.source_unsupported.
//
// Writes are serialized by an advisory flock on a private sidecar lock file
// and committed with a same-directory temporary file, complete write, fsync,
// atomic rename, and directory fsync. Mutations reload the existing registry
// under the lock, validate the result, and never overwrite an existing corrupt
// or insecure registry.
//
// This package performs no network fetching and no OpenPGP keyring import.
package sourceregistry

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"
)

// SchemaV1 is the only supported source registry schema.
const SchemaV1 = "pscku.sources.v1"

// KindManifest is the only external source kind accepted in v1.
const KindManifest = "manifest"

// MaxRegistryBytes bounds the complete registry document and its read buffer.
const MaxRegistryBytes = 4 << 20

// Location length limits mirror the external loader: remote manifest URLs are
// bounded at 2048 bytes and all locations at MaxPathBytes (4096 bytes).
const (
	maxRemoteLocationBytes = 2048
	maxLocalLocationBytes  = 4096
)

// Documented limit defaults and bounds from cli-contract.md §3.8.
const (
	ManifestBytesDefault    int64 = 1048576
	ManifestBytesMin        int64 = 1
	ManifestBytesMax        int64 = 16777216
	SignatureBytesDefault   int64 = 65536
	SignatureBytesMin       int64 = 1
	SignatureBytesMax       int64 = 1048576
	MaxPackagesDefault      int64 = 4096
	MaxPackagesMin          int64 = 1
	MaxPackagesMax          int64 = 65536
	MaxPackageBytesDefault  int64 = 2147483648
	MaxPackageBytesMin      int64 = 1
	MaxPackageBytesMax      int64 = 17179869184
	StalenessSecondsDefault int64 = 86400
	StalenessSecondsMin     int64 = 1
	StalenessSecondsMax     int64 = 2592000
)

// Canonical error codes used by this package.
const (
	CodeSourceUnsupported       = "policy.source_unsupported"
	CodeSourceExists            = "source.exists"
	CodeSourceNotFound          = "source.not_found"
	CodeInvalidArgument         = "usage.invalid_argument"
	CodeConfigSyntax            = "config.syntax"
	CodeConfigDuplicateKey      = "config.duplicate_key"
	CodeConfigUnknownKey        = "config.unknown_key"
	CodeConfigLimit             = "config.limit"
	CodeConfigPermission        = "config.permission"
	CodeConfigUnreadable        = "config.unreadable"
	CodeConfigRange             = "config.range"
	CodeConfigType              = "config.type"
	CodeConfigSchemaMissing     = "config.schema_missing"
	CodeConfigSchemaUnsupported = "config.schema_unsupported"
	CodeIOError                 = "io.error"
)

// Sentinel errors matched by Error.Is in addition to Code comparisons.
var (
	ErrSourceUnsupported = errors.New("sourceregistry: source kind unsupported")
	ErrSourceExists      = errors.New("sourceregistry: source already exists")
	ErrSourceNotFound    = errors.New("sourceregistry: source not found")
	ErrInvalid           = errors.New("sourceregistry: invalid registry")
	ErrInsecure          = errors.New("sourceregistry: insecure registry path")
	ErrCorrupt           = errors.New("sourceregistry: corrupt registry")
)

// Error is a typed registry error carrying a canonical CLI error code and exit
// status. Errors never include raw untrusted source locations.
type Error struct {
	code    string
	exit    int
	message string
	cause   error
}

// Error implements error.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.cause != nil {
		return fmt.Sprintf("sourceregistry: %s: %v", e.message, e.cause)
	}
	return "sourceregistry: " + e.message
}

// Code returns the canonical error code.
func (e *Error) Code() string {
	if e == nil {
		return ""
	}
	return e.code
}

// ExitCode returns the canonical CLI exit status for this error.
func (e *Error) ExitCode() int {
	if e == nil {
		return 1
	}
	return e.exit
}

// Unwrap returns the underlying cause, if any.
func (e *Error) Unwrap() error { return e.cause }

// Is supports errors.Is against the package sentinels.
func (e *Error) Is(target error) bool {
	if e == nil {
		return false
	}
	switch target {
	case ErrSourceUnsupported:
		return e.code == CodeSourceUnsupported
	case ErrSourceExists:
		return e.code == CodeSourceExists
	case ErrSourceNotFound:
		return e.code == CodeSourceNotFound
	case ErrInvalid:
		return e.code == CodeInvalidArgument || strings.HasPrefix(e.code, "config.")
	case ErrInsecure:
		return e.code == CodeConfigPermission
	case ErrCorrupt:
		return e.code == CodeConfigSyntax || e.code == CodeConfigDuplicateKey ||
			e.code == CodeConfigUnknownKey || e.code == CodeConfigLimit ||
			e.code == CodeConfigRange || e.code == CodeConfigType ||
			e.code == CodeConfigSchemaMissing || e.code == CodeConfigSchemaUnsupported
	default:
		return false
	}
}

func newError(code string, exit int, message string, cause error) *Error {
	return &Error{code: code, exit: exit, message: message, cause: cause}
}

// CodeOf extracts the canonical code from err, or "" when err has no code.
func CodeOf(err error) string {
	if err == nil {
		return ""
	}
	var re *Error
	if errors.As(err, &re) {
		return re.Code()
	}
	return ""
}

// ExitCodeOf extracts the canonical exit status from err, defaulting to 1.
func ExitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var re *Error
	if errors.As(err, &re) {
		return re.ExitCode()
	}
	return 1
}

// Registry is the top-level pscku.sources.v1 document.
type Registry struct {
	Schema  string   `json:"schema"`
	Sources []Source `json:"sources"`
}

// Source is one external source entry. Registry order is resolution order.
type Source struct {
	ID             string   `json:"id"`
	Kind           string   `json:"kind"`
	Location       string   `json:"location"`
	Fingerprints   []string `json:"fingerprints"`
	AllowedOrigins []string `json:"allowed_origins"`
	Enabled        bool     `json:"enabled"`
	Limits         Limits   `json:"limits"`
}

// Limits are the per-source bounded parser/download limits.
type Limits struct {
	ManifestBytes    int64 `json:"manifest_bytes"`
	SignatureBytes   int64 `json:"signature_bytes"`
	MaxPackages      int64 `json:"max_packages"`
	MaxPackageBytes  int64 `json:"max_package_bytes"`
	StalenessSeconds int64 `json:"staleness_seconds"`
}

// DefaultLimits returns the documented source-add defaults.
func DefaultLimits() Limits {
	return Limits{
		ManifestBytes:    ManifestBytesDefault,
		SignatureBytes:   SignatureBytesDefault,
		MaxPackages:      MaxPackagesDefault,
		MaxPackageBytes:  MaxPackageBytesDefault,
		StalenessSeconds: StalenessSecondsDefault,
	}
}

// NewRegistry returns a valid empty registry.
func NewRegistry() *Registry {
	return &Registry{Schema: SchemaV1, Sources: []Source{}}
}

// DefaultPath returns the fixed registry path
// $XDG_CONFIG_HOME/pscku/sources.json (or $HOME/.config/pscku/sources.json).
// Relative or empty XDG_CONFIG_HOME values fall back to HOME per the contract.
func DefaultPath() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(filepath.Clean(xdg), "pscku", "sources.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" || !filepath.IsAbs(home) {
		return "", newError(CodeConfigUnreadable, 3, "cannot determine user config directory", nil)
	}
	return filepath.Join(filepath.Clean(home), ".config", "pscku", "sources.json"), nil
}

var (
	idRE          = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	fingerprintRE = regexp.MustCompile(`^(?:[0-9A-F]{40}|[0-9A-F]{64})$`)
)

func isHostAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if !isHostAlnum(label[0]) || !isHostAlnum(label[len(label)-1]) {
			return false
		}
		for i := 1; i < len(label)-1; i++ {
			b := label[i]
			if !isHostAlnum(b) && b != '-' {
				return false
			}
		}
	}
	return true
}

var reservedIDs = map[string]struct{}{
	"official": {},
	"external": {},
	"aur":      {},
	"local":    {},
}

// NewSource builds a source entry with kind=manifest, enabled=true, default
// limits, normalized uppercase fingerprints, and validated fields.
func NewSource(id, location string, fingerprints, allowedOrigins []string) (Source, error) {
	src := normalizeSource(Source{
		ID:             id,
		Kind:           KindManifest,
		Location:       location,
		Fingerprints:   fingerprints,
		AllowedOrigins: allowedOrigins,
		Enabled:        true,
		Limits:         DefaultLimits(),
	})
	if err := validateSource(src, false); err != nil {
		return Source{}, err
	}
	return src, nil
}

// Validate checks that reg satisfies the pscku.sources.v1 schema invariants.
// It validates programmatic input and returns typed errors (usage.invalid_argument
// for invalid fields, policy.source_unsupported for unsupported kinds).
func Validate(reg *Registry) error {
	return validateRegistry(reg, false)
}

// ValidateSource validates a single Source. Fingerprint case is accepted and
// canonicalized by callers on write; ValidateSource itself does not mutate.
func ValidateSource(src Source) error {
	return validateSource(normalizeSource(src), false)
}

// Parse strictly parses and validates registry JSON bytes. It rejects BOM,
// invalid UTF-8, duplicate keys, nulls, unknown fields, trailing data, missing
// fields, wrong types, and all schema violations all-or-nothing. Fingerprints
// are normalized to uppercase.
func Parse(data []byte) (*Registry, error) {
	if len(data) > MaxRegistryBytes {
		return nil, newError(CodeConfigLimit, 3,
			fmt.Sprintf("registry exceeds maximum size of %d bytes", MaxRegistryBytes), nil)
	}
	if len(data) == 0 {
		return nil, newError(CodeConfigSyntax, 3, "empty registry document", nil)
	}
	if !utf8.Valid(data) {
		return nil, newError(CodeConfigSyntax, 3, "registry is not valid UTF-8", nil)
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, newError(CodeConfigSyntax, 3, "registry must not contain a UTF-8 byte-order mark", nil)
	}
	if err := scanStrictJSON(data); err != nil {
		return nil, err
	}

	// Decode via map[string]json.RawMessage so object member names are matched
	// exactly (encoding/json struct decoding is case-insensitive).
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil || top == nil {
		return nil, newError(CodeConfigSyntax, 3, "invalid registry JSON", nil)
	}
	for k := range top {
		if k != "schema" && k != "sources" {
			return nil, newError(CodeConfigUnknownKey, 3, "registry contains an unknown field", nil)
		}
	}
	schemaRaw, ok := top["schema"]
	if !ok {
		return nil, newError(CodeConfigSchemaMissing, 3, "missing required field \"schema\"", nil)
	}
	var schema string
	if err := json.Unmarshal(schemaRaw, &schema); err != nil {
		return nil, newError(CodeConfigSyntax, 3, "invalid \"schema\" field", nil)
	}
	if schema != SchemaV1 {
		return nil, newError(CodeConfigSchemaUnsupported, 3, "unsupported registry schema", nil)
	}
	sourcesRaw, ok := top["sources"]
	if !ok {
		return nil, newError(CodeConfigSyntax, 3, "missing required field \"sources\"", nil)
	}
	var srcVals []json.RawMessage
	if err := json.Unmarshal(sourcesRaw, &srcVals); err != nil || srcVals == nil {
		return nil, newError(CodeConfigSyntax, 3, "invalid \"sources\" field", nil)
	}

	reg := &Registry{
		Schema:  schema,
		Sources: make([]Source, 0, len(srcVals)),
	}
	sourceKeys := []string{
		"id", "kind", "location", "fingerprints",
		"allowed_origins", "enabled", "limits",
	}
	limitKeys := []string{
		"manifest_bytes", "signature_bytes", "max_packages",
		"max_package_bytes", "staleness_seconds",
	}
	for i := range srcVals {
		var sm map[string]json.RawMessage
		if err := json.Unmarshal(srcVals[i], &sm); err != nil || sm == nil {
			return nil, newError(CodeConfigSyntax, 3,
				fmt.Sprintf("source at index %d is not an object", i), nil)
		}
		// Check kind before exact key/presence checks so any unsupported kind
		// fails closed with the contract code.
		if kindRaw, ok := sm["kind"]; ok {
			var kind string
			if err := json.Unmarshal(kindRaw, &kind); err != nil {
				return nil, newError(CodeConfigSyntax, 3,
					fmt.Sprintf("source at index %d has invalid kind", i), nil)
			}
			if kind != KindManifest {
				return nil, newError(CodeSourceUnsupported, 5,
					"unsupported source kind; v1 accepts only manifest", nil)
			}
		}
		if err := checkExactKeys(sm, sourceKeys); err != nil {
			return nil, err
		}
		var src Source
		if err := decodeString(sm, "id", &src.ID); err != nil {
			return nil, sourceFieldError(i, "id", err)
		}
		if err := decodeString(sm, "kind", &src.Kind); err != nil {
			return nil, sourceFieldError(i, "kind", err)
		}
		if src.Kind != KindManifest {
			return nil, newError(CodeSourceUnsupported, 5,
				"unsupported source kind; v1 accepts only manifest", nil)
		}
		if err := decodeString(sm, "location", &src.Location); err != nil {
			return nil, sourceFieldError(i, "location", err)
		}
		if err := decodeStringSlice(sm, "fingerprints", &src.Fingerprints); err != nil {
			return nil, sourceFieldError(i, "fingerprints", err)
		}
		if err := decodeStringSlice(sm, "allowed_origins", &src.AllowedOrigins); err != nil {
			return nil, sourceFieldError(i, "allowed_origins", err)
		}
		if err := decodeBool(sm, "enabled", &src.Enabled); err != nil {
			return nil, sourceFieldError(i, "enabled", err)
		}
		var lm map[string]json.RawMessage
		if err := json.Unmarshal(sm["limits"], &lm); err != nil || lm == nil {
			return nil, sourceFieldError(i, "limits", errors.New("must be an object"))
		}
		if err := checkExactKeys(lm, limitKeys); err != nil {
			return nil, err
		}
		if err := decodeInt64(lm, "manifest_bytes", &src.Limits.ManifestBytes); err != nil {
			return nil, sourceFieldError(i, "limits.manifest_bytes", err)
		}
		if err := decodeInt64(lm, "signature_bytes", &src.Limits.SignatureBytes); err != nil {
			return nil, sourceFieldError(i, "limits.signature_bytes", err)
		}
		if err := decodeInt64(lm, "max_packages", &src.Limits.MaxPackages); err != nil {
			return nil, sourceFieldError(i, "limits.max_packages", err)
		}
		if err := decodeInt64(lm, "max_package_bytes", &src.Limits.MaxPackageBytes); err != nil {
			return nil, sourceFieldError(i, "limits.max_package_bytes", err)
		}
		if err := decodeInt64(lm, "staleness_seconds", &src.Limits.StalenessSeconds); err != nil {
			return nil, sourceFieldError(i, "limits.staleness_seconds", err)
		}
		reg.Sources = append(reg.Sources, normalizeSource(src))
	}
	if err := validateRegistry(reg, true); err != nil {
		return nil, err
	}
	return cloneRegistry(reg), nil
}

func checkExactKeys(obj map[string]json.RawMessage, allowed []string) error {
	want := make(map[string]struct{}, len(allowed))
	for _, k := range allowed {
		want[k] = struct{}{}
	}
	for k := range obj {
		if _, ok := want[k]; !ok {
			return newError(CodeConfigUnknownKey, 3, "registry contains an unknown field", nil)
		}
	}
	for _, k := range allowed {
		if _, ok := obj[k]; !ok {
			return newError(CodeConfigSyntax, 3, fmt.Sprintf("missing required field %q", k), nil)
		}
	}
	return nil
}

func decodeString(obj map[string]json.RawMessage, key string, out *string) error {
	raw, ok := obj[key]
	if !ok {
		return errors.New("missing field")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s must be a string", key)
	}
	return nil
}

func decodeBool(obj map[string]json.RawMessage, key string, out *bool) error {
	raw, ok := obj[key]
	if !ok {
		return errors.New("missing field")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s must be a boolean", key)
	}
	return nil
}

func decodeInt64(obj map[string]json.RawMessage, key string, out *int64) error {
	raw, ok := obj[key]
	if !ok {
		return errors.New("missing field")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s must be an integer", key)
	}
	return nil
}

func decodeStringSlice(obj map[string]json.RawMessage, key string, out *[]string) error {
	raw, ok := obj[key]
	if !ok {
		return errors.New("missing field")
	}
	var vals []string
	if err := json.Unmarshal(raw, &vals); err != nil {
		return fmt.Errorf("%s must be an array of strings", key)
	}
	if vals == nil {
		return fmt.Errorf("%s must be an array of strings", key)
	}
	*out = vals
	return nil
}

func sourceFieldError(index int, field string, err error) error {
	return newError(CodeConfigSyntax, 3,
		fmt.Sprintf("source at index %d has invalid %s field", index, field), nil)
}

const maxJSONDepth = 32

func scanStrictJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := scanJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return newError(CodeConfigSyntax, 3, "registry contains trailing data", nil)
		}
		return newError(CodeConfigSyntax, 3, "registry contains trailing data", nil)
	}
	return nil
}

func scanJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return newError(CodeConfigSyntax, 3, "registry JSON nesting exceeds maximum depth", nil)
	}
	tok, err := dec.Token()
	if err != nil {
		return newError(CodeConfigSyntax, 3, "invalid registry JSON", nil)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			seen := make(map[string]struct{})
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return newError(CodeConfigSyntax, 3, "invalid registry JSON object", nil)
				}
				key, ok := keyTok.(string)
				if !ok {
					return newError(CodeConfigSyntax, 3, "registry object member name is not a string", nil)
				}
				if _, dup := seen[key]; dup {
					return newError(CodeConfigDuplicateKey, 3, "registry contains a duplicate JSON member", nil)
				}
				seen[key] = struct{}{}
				if err := scanJSONValue(dec, depth+1); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return newError(CodeConfigSyntax, 3, "registry JSON object is not properly closed", nil)
			}
		case '[':
			for dec.More() {
				if err := scanJSONValue(dec, depth+1); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return newError(CodeConfigSyntax, 3, "registry JSON array is not properly closed", nil)
			}
		default:
			return newError(CodeConfigSyntax, 3, "registry contains an unexpected JSON delimiter", nil)
		}
	case nil:
		return newError(CodeConfigSyntax, 3, "registry must not contain null values", nil)
	default:
		_ = t
	}
	return nil
}

func normalizeSource(src Source) Source {
	cp := src
	if src.Fingerprints != nil {
		cp.Fingerprints = make([]string, len(src.Fingerprints))
		for i, fp := range src.Fingerprints {
			cp.Fingerprints[i] = strings.ToUpper(fp)
		}
	} else {
		cp.Fingerprints = []string{}
	}
	if src.AllowedOrigins != nil {
		cp.AllowedOrigins = make([]string, len(src.AllowedOrigins))
		copy(cp.AllowedOrigins, src.AllowedOrigins)
	} else {
		cp.AllowedOrigins = []string{}
	}
	return cp
}

func cloneSource(src Source) Source {
	cp := src
	cp.Fingerprints = append([]string(nil), src.Fingerprints...)
	if cp.Fingerprints == nil {
		cp.Fingerprints = []string{}
	}
	cp.AllowedOrigins = append([]string(nil), src.AllowedOrigins...)
	if cp.AllowedOrigins == nil {
		cp.AllowedOrigins = []string{}
	}
	return cp
}

func normalizeRegistry(reg *Registry) *Registry {
	if reg == nil {
		return nil
	}
	cp := &Registry{Schema: reg.Schema, Sources: make([]Source, len(reg.Sources))}
	for i := range reg.Sources {
		cp.Sources[i] = normalizeSource(reg.Sources[i])
	}
	return cp
}

func cloneRegistry(reg *Registry) *Registry {
	if reg == nil {
		return nil
	}
	cp := &Registry{Schema: reg.Schema, Sources: make([]Source, len(reg.Sources))}
	for i := range reg.Sources {
		cp.Sources[i] = cloneSource(reg.Sources[i])
	}
	return cp
}

func validateRegistry(reg *Registry, fromDisk bool) error {
	if reg == nil {
		return invalidErr(fromDisk, CodeInvalidArgument, "registry is nil", nil)
	}
	if reg.Schema != SchemaV1 {
		if fromDisk {
			return newError(CodeConfigSchemaUnsupported, 3, "unsupported registry schema", nil)
		}
		return newError(CodeInvalidArgument, 2, "invalid registry schema", nil)
	}
	seen := make(map[string]struct{}, len(reg.Sources))
	for i := range reg.Sources {
		src := normalizeSource(reg.Sources[i])
		if err := validateSource(src, fromDisk); err != nil {
			return err
		}
		if _, dup := seen[src.ID]; dup {
			code := CodeInvalidArgument
			exit := 2
			if fromDisk {
				code = CodeConfigSyntax
				exit = 3
			}
			return newError(code, exit, "registry contains duplicate source id", nil)
		}
		seen[src.ID] = struct{}{}
	}
	return nil
}

func invalidErr(fromDisk bool, addCode string, msg string, field *fieldError) error {
	if fromDisk {
		code := CodeConfigSyntax
		if field != nil && field.category == "range" {
			code = CodeConfigRange
		} else if field != nil && field.category == "type" {
			code = CodeConfigType
		}
		return newError(code, 3, msg, nil)
	}
	return newError(addCode, 2, msg, nil)
}

type fieldError struct {
	field    string
	category string
	msg      string
}

func (e *fieldError) Error() string {
	if e.field == "" {
		return e.msg
	}
	return e.field + ": " + e.msg
}

func validateSource(src Source, fromDisk bool) error {
	if src.Kind != KindManifest {
		return newError(CodeSourceUnsupported, 5,
			"unsupported source kind; v1 accepts only manifest", nil)
	}
	if err := validateID(src.ID); err != nil {
		return invalidErr(fromDisk, CodeInvalidArgument, "invalid source id", nil)
	}
	if err := validateLocation(src.Location); err != nil {
		f := &fieldError{field: "location", category: "syntax", msg: err.Error()}
		return invalidErr(fromDisk, CodeInvalidArgument, f.Error(), f)
	}
	if len(src.Fingerprints) == 0 {
		return invalidErr(fromDisk, CodeInvalidArgument, "fingerprints must not be empty", nil)
	}
	seenFP := make(map[string]struct{}, len(src.Fingerprints))
	for _, fp := range src.Fingerprints {
		norm := strings.ToUpper(fp)
		if !fingerprintRE.MatchString(norm) {
			return invalidErr(fromDisk, CodeInvalidArgument,
				"fingerprint must be a full 40- or 64-hex OpenPGP fingerprint", nil)
		}
		if _, dup := seenFP[norm]; dup {
			return invalidErr(fromDisk, CodeInvalidArgument, "duplicate fingerprint", nil)
		}
		seenFP[norm] = struct{}{}
	}
	seenOrigin := make(map[string]struct{}, len(src.AllowedOrigins))
	for _, origin := range src.AllowedOrigins {
		if err := validateOrigin(origin); err != nil {
			f := &fieldError{field: "allowed_origins", category: "syntax", msg: err.Error()}
			return invalidErr(fromDisk, CodeInvalidArgument, f.Error(), f)
		}
		if _, dup := seenOrigin[origin]; dup {
			return invalidErr(fromDisk, CodeInvalidArgument, "duplicate allowed origin", nil)
		}
		seenOrigin[origin] = struct{}{}
	}
	if err := validateLimits(src.Limits); err != nil {
		f := &fieldError{field: "limits", category: "range", msg: err.Error()}
		return invalidErr(fromDisk, CodeInvalidArgument, f.Error(), f)
	}
	return nil
}

func validateID(id string) error {
	if !idRE.MatchString(id) {
		return errors.New("id must match ^[a-z0-9][a-z0-9_-]{0,31}$")
	}
	if _, reserved := reservedIDs[id]; reserved {
		return errors.New("id is reserved")
	}
	return nil
}

func validateLimits(l Limits) error {
	checks := []struct {
		name     string
		value    int64
		min, max int64
	}{
		{"manifest_bytes", l.ManifestBytes, ManifestBytesMin, ManifestBytesMax},
		{"signature_bytes", l.SignatureBytes, SignatureBytesMin, SignatureBytesMax},
		{"max_packages", l.MaxPackages, MaxPackagesMin, MaxPackagesMax},
		{"max_package_bytes", l.MaxPackageBytes, MaxPackageBytesMin, MaxPackageBytesMax},
		{"staleness_seconds", l.StalenessSeconds, StalenessSecondsMin, StalenessSecondsMax},
	}
	for _, c := range checks {
		if c.value < c.min || c.value > c.max {
			return fmt.Errorf("%s must be between %d and %d", c.name, c.min, c.max)
		}
	}
	return nil
}

func hasControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateLocation(loc string) error {
	if loc == "" {
		return errors.New("location must not be empty")
	}
	if len(loc) > maxLocalLocationBytes {
		return errors.New("location exceeds maximum length")
	}
	for i := 0; i < len(loc); i++ {
		b := loc[i]
		if b < 0x20 || b == 0x7f {
			return errors.New("location must not contain control characters")
		}
	}
	if strings.Contains(loc, "\\") {
		return errors.New("location must not contain backslashes")
	}
	if strings.HasPrefix(loc, "https://") {
		return validateHTTPSLocation(loc)
	}
	if strings.HasPrefix(loc, "/") {
		return validateLocalLocation(loc)
	}
	return errors.New("location must be an absolute https URL or absolute local directory path")
}

// validateLocalLocation mirrors the external loader's clean absolute non-root
// directory grammar: no backslashes, controls, trailing slash, empty segments,
// or "."/".." segments. Spaces within local directory names remain allowed.
func validateLocalLocation(loc string) error {
	if len(loc) == 0 || loc[0] != '/' {
		return errors.New("local location must be an absolute path")
	}
	if loc == "/" {
		return errors.New("local location must not be the filesystem root")
	}
	if strings.ContainsRune(loc, '\\') {
		return errors.New("local location must not contain backslashes")
	}
	if path.Clean(loc) != loc {
		return errors.New("local location must be a clean absolute directory path")
	}
	trimmed := strings.TrimPrefix(loc, "/")
	if trimmed == "" {
		return errors.New("local location must not be the filesystem root")
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("local location must not contain empty, '.' or '..' components")
		}
	}
	return nil
}

func validateHTTPSLocation(raw string) error {
	if len(raw) > maxRemoteLocationBytes {
		return errors.New("remote location exceeds maximum URL length")
	}
	if strings.ContainsAny(raw, "?#") {
		return errors.New("location must not contain a query or fragment")
	}
	lower := strings.ToLower(raw)
	for _, enc := range []string{"%2e", "%2f", "%5c", "%00"} {
		if strings.Contains(lower, enc) {
			return errors.New("location must not contain encoded path separators or dot segments")
		}
	}
	rest := strings.TrimPrefix(raw, "https://")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return errors.New("remote manifest URL must include a host and file path")
	}
	authority := rest[:slash]
	rawPath := rest[slash:]
	if strings.ContainsRune(authority, '@') {
		return errors.New("location must not contain credentials")
	}
	u, err := url.Parse("https://" + authority)
	if err != nil {
		return errors.New("location is not a valid URL")
	}
	if u.Scheme != "https" || u.Opaque != "" || u.User != nil ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.RawFragment != "" {
		return errors.New("location must be an absolute https URL")
	}
	if u.Host != authority {
		return errors.New("location has unexpected URL authority")
	}
	if err := validateHostPort(u, false); err != nil {
		return err
	}
	if err := validateRemoteLocationPath(rawPath); err != nil {
		return err
	}
	return nil
}

// validateRemoteLocationPath requires a non-root absolute file path with no
// trailing slash, empty segments, or dot segments.
func validateRemoteLocationPath(rawPath string) error {
	if rawPath == "" || rawPath[0] != '/' {
		return errors.New("remote manifest URL path must be absolute")
	}
	if rawPath == "/" || strings.HasSuffix(rawPath, "/") {
		return errors.New("remote manifest URL path must name a file")
	}
	for _, seg := range strings.Split(rawPath[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("remote manifest URL path must not contain empty or dot path segments")
		}
	}
	return nil
}

func validateOrigin(origin string) error {
	if !strings.HasPrefix(origin, "https://") {
		return errors.New("allowed origin must be an exact https://host[:port] origin")
	}
	if hasControlOrSpace(origin) || strings.Contains(origin, "\\") {
		return errors.New("allowed origin contains invalid characters")
	}
	if strings.ContainsAny(origin, "?#@") {
		return errors.New("allowed origin must not contain path, query, fragment, or userinfo")
	}
	rest := strings.TrimPrefix(origin, "https://")
	if rest == "" || strings.Contains(rest, "/") {
		return errors.New("allowed origin must not contain a path")
	}
	u, err := url.Parse(origin)
	if err != nil {
		return errors.New("allowed origin is not a valid origin")
	}
	if u.Scheme != "https" || u.Opaque != "" || u.User != nil ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.RawFragment != "" {
		return errors.New("allowed origin must be an exact https://host[:port] origin")
	}
	if err := validateHostPort(u, true); err != nil {
		return err
	}
	return nil
}

func validateHostPort(u *url.URL, requireLowercase bool) error {
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("URL host is required")
	}
	if strings.Contains(u.Host, "%") {
		return errors.New("URL host zone identifiers are not allowed")
	}
	host := u.Host
	hostname := u.Hostname()
	if requireLowercase && hostname != strings.ToLower(hostname) {
		return errors.New("allowed origin host must be lowercase")
	}
	if strings.HasPrefix(host, "[") {
		closeIdx := strings.IndexByte(host, ']')
		if closeIdx < 0 {
			return errors.New("malformed IPv6 host")
		}
		addr, err := netip.ParseAddr(hostname)
		if err != nil || !addr.Is6() {
			return errors.New("malformed IPv6 host")
		}
		tail := host[closeIdx+1:]
		if tail != "" {
			if !strings.HasPrefix(tail, ":") || len(tail) == 1 {
				return errors.New("malformed host port")
			}
			if err := validatePort(tail[1:]); err != nil {
				return err
			}
		}
		return nil
	}
	if !validHostname(hostname) {
		return errors.New("malformed URL host")
	}
	if strings.Contains(host, ":") {
		idx := strings.LastIndexByte(host, ':')
		if idx < 0 || idx == len(host)-1 {
			return errors.New("malformed host port")
		}
		if err := validatePort(host[idx+1:]); err != nil {
			return err
		}
		// A non-bracketed unbracketed IPv6 literal or stray colon is rejected.
		if strings.Count(host, ":") > 1 {
			return errors.New("malformed URL host")
		}
	} else if u.Port() != "" {
		return errors.New("malformed host port")
	}
	return nil
}

func validatePort(port string) error {
	if port == "" {
		return errors.New("empty host port")
	}
	if len(port) > 5 {
		return errors.New("host port is out of range")
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return errors.New("host port must be numeric")
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("host port is out of range")
	}
	return nil
}

// Store is a handle to the registry file at a fixed path. Loads are atomic and
// lock-free; mutating operations and Save take an exclusive advisory flock and
// an in-process mutex.
type Store struct {
	path string
	mu   sync.Mutex
}

// Open validates path and returns a Store handle. It does not create the
// directory, lock, or registry file.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, newError(CodeInvalidArgument, 2, "empty registry path", nil)
	}
	if strings.IndexByte(path, 0) >= 0 {
		return nil, newError(CodeInvalidArgument, 2, "registry path contains NUL", nil)
	}
	if !filepath.IsAbs(path) {
		return nil, newError(CodeInvalidArgument, 2, "registry path must be absolute", nil)
	}
	if filepath.Clean(path) != path || path == string(os.PathSeparator) {
		return nil, newError(CodeInvalidArgument, 2, "registry path must be clean and name a file", nil)
	}
	return &Store{path: path}, nil
}

// Path returns the registry file path.
func (s *Store) Path() string { return s.path }

func (s *Store) lockPath() string { return s.path + ".lock" }

// Load reads and validates the registry. A missing registry file (or missing
// directory) yields an empty valid registry. Existing unreadable, corrupt,
// wrong-owner, wrong-mode, or symlinked registry state returns a typed error.
func (s *Store) Load() (*Registry, error) {
	reg, _, err := s.readExisting()
	if err != nil {
		return nil, err
	}
	return reg, nil
}

// List returns the configured sources in registry order. It is read-only and
// returns an empty non-nil slice when the registry does not exist.
func (s *Store) List() ([]Source, error) {
	reg, err := s.Load()
	if err != nil {
		return nil, err
	}
	out := make([]Source, len(reg.Sources))
	for i := range reg.Sources {
		out[i] = cloneSource(reg.Sources[i])
	}
	return out, nil
}

// Save atomically replaces the registry document. The new registry is
// validated first; an existing corrupt or insecure registry is never
// overwritten. Writes use a same-directory temp file, fsync, rename, and
// directory fsync.
func (s *Store) Save(reg *Registry) error {
	if reg == nil {
		return newError(CodeInvalidArgument, 2, "nil registry", nil)
	}
	norm := normalizeRegistry(reg)
	if err := validateRegistry(norm, false); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.ensureDir(); err != nil {
		return err
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return err
	}
	defer unlock()

	// Fail closed: never overwrite an existing corrupt or insecure registry.
	if _, exists, err := s.readExisting(); err != nil {
		return err
	} else if exists {
		// Existing file was validated by readExisting.
	}
	if _, err := s.ensureDir(); err != nil {
		return err
	}
	if err := s.writeAtomic(norm); err != nil {
		return err
	}
	return nil
}

// Add validates src, appends it to the registry in append order, and persists
// atomically. A duplicate id returns a typed source.exists error; an
// unsupported kind returns policy.source_unsupported.
func (s *Store) Add(src Source) (Source, error) {
	norm := normalizeSource(src)
	if err := validateSource(norm, false); err != nil {
		return Source{}, err
	}
	var added Source
	err := s.update(func(reg *Registry) (bool, error) {
		for i := range reg.Sources {
			if reg.Sources[i].ID == norm.ID {
				return false, newError(CodeSourceExists, 5,
					fmt.Sprintf("source %q already exists", norm.ID), nil)
			}
		}
		reg.Sources = append(reg.Sources, cloneSource(norm))
		added = cloneSource(norm)
		return true, nil
	})
	if err != nil {
		return Source{}, err
	}
	return added, nil
}

// Remove deletes the source with id, preserving the order of other entries. A
// missing id returns source.not_found.
func (s *Store) Remove(id string) error {
	if err := validateID(id); err != nil {
		return newError(CodeInvalidArgument, 2, "invalid source id", nil)
	}
	return s.update(func(reg *Registry) (bool, error) {
		idx := -1
		for i := range reg.Sources {
			if reg.Sources[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return false, newError(CodeSourceNotFound, 4,
				fmt.Sprintf("source %q not found", id), nil)
		}
		reg.Sources = append(reg.Sources[:idx], reg.Sources[idx+1:]...)
		return true, nil
	})
}

// Enable sets enabled=true for id and returns the updated source. Enabling an
// already-enabled source is an idempotent success that does not rewrite the
// registry. Missing id returns source.not_found.
func (s *Store) Enable(id string) (Source, error) {
	return s.setEnabled(id, true)
}

// Disable sets enabled=false for id and returns the updated source. Disabling
// an already-disabled source is an idempotent success that does not rewrite
// the registry. Missing id returns source.not_found.
func (s *Store) Disable(id string) (Source, error) {
	return s.setEnabled(id, false)
}

func (s *Store) setEnabled(id string, enabled bool) (Source, error) {
	if err := validateID(id); err != nil {
		return Source{}, newError(CodeInvalidArgument, 2, "invalid source id", nil)
	}
	var result Source
	err := s.update(func(reg *Registry) (bool, error) {
		for i := range reg.Sources {
			if reg.Sources[i].ID != id {
				continue
			}
			if reg.Sources[i].Enabled == enabled {
				result = cloneSource(reg.Sources[i])
				return false, nil
			}
			reg.Sources[i].Enabled = enabled
			result = cloneSource(reg.Sources[i])
			return true, nil
		}
		return false, newError(CodeSourceNotFound, 4,
			fmt.Sprintf("source %q not found", id), nil)
	})
	if err != nil {
		return Source{}, err
	}
	return result, nil
}

// update locks the registry, reloads and validates the existing state, applies
// fn, and atomically writes the result only when fn requests a change.
func (s *Store) update(fn func(*Registry) (bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.ensureDir(); err != nil {
		return err
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return err
	}
	defer unlock()

	reg, _, err := s.readExisting()
	if err != nil {
		return err
	}
	changed, err := fn(reg)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	norm := normalizeRegistry(reg)
	if err := validateRegistry(norm, false); err != nil {
		return err
	}
	if _, err := s.ensureDir(); err != nil {
		return err
	}
	return s.writeAtomic(norm)
}

// ensureDir verifies parent path components and creates the private registry
// directory (0700) when missing. It returns the registry directory.
func (s *Store) ensureDir() (string, error) {
	dir := filepath.Dir(s.path)
	if err := checkAncestors(dir, true); err != nil {
		return "", err
	}
	return dir, nil
}

var errPathMissing = errors.New("path missing")

// checkAncestors walks every component of dir from the filesystem root. Each
// existing component must be a real directory (never a symlink), owned by the
// invoking UID or root, and not group/world-writable unless sticky. The final
// component (the registry directory) must be owned by the invoking UID with
// exact mode 0700 and no special mode bits. Missing components are created
// with mode 0700 when create is true; otherwise errPathMissing is returned.
func checkAncestors(dir string, create bool) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return insecurePathError("registry directory path is not clean and absolute")
	}
	volume := filepath.VolumeName(dir)
	rest := strings.TrimPrefix(dir, volume)
	rest = strings.TrimPrefix(rest, string(os.PathSeparator))
	var parts []string
	if rest != "" {
		parts = strings.Split(rest, string(os.PathSeparator))
	}
	if len(parts) == 0 {
		// The filesystem root can never be a private pscku directory.
		return insecurePathError("registry directory must not be the filesystem root")
	}
	cur := volume + string(os.PathSeparator)
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return insecurePathError("registry directory path contains an invalid component")
		}
		cur = filepath.Join(cur, part)
		isLeaf := i == len(parts)-1
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			if !create {
				return errPathMissing
			}
			created := false
			if mkErr := os.Mkdir(cur, 0o700); mkErr == nil {
				created = true
			} else if !errors.Is(mkErr, os.ErrExist) {
				return newError(CodeIOError, 1, fmt.Sprintf("create directory %q", cur), mkErr)
			}
			info, err = os.Lstat(cur)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return newError(CodeConfigPermission, 3, fmt.Sprintf("inspect directory %q", cur), err)
			}
			// Verify the object before chmod so a racing symlink is never
			// followed. Only newly created directories are chmod'd.
			if created {
				if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
					return insecurePathError(fmt.Sprintf("registry directory component %q is not a real directory", cur))
				}
				if chErr := os.Chmod(cur, 0o700); chErr != nil {
					return newError(CodeIOError, 1, fmt.Sprintf("chmod directory %q", cur), chErr)
				}
				info, err = os.Lstat(cur)
				if err != nil {
					return newError(CodeIOError, 1, fmt.Sprintf("inspect created directory %q", cur), err)
				}
			}
		} else if err != nil {
			return newError(CodeConfigPermission, 3, fmt.Sprintf("inspect directory %q", cur), err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return insecurePathError(fmt.Sprintf("registry directory component %q is a symlink", cur))
		}
		if !info.IsDir() {
			return insecurePathError(fmt.Sprintf("registry directory component %q is not a directory", cur))
		}
		if err := checkOwner(cur, info, !isLeaf); err != nil {
			return err
		}
		if isLeaf {
			if info.Mode().Perm() != 0o700 {
				return insecurePathError(fmt.Sprintf("registry directory %q has mode %04o, want 0700", cur, info.Mode().Perm()))
			}
			if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
				return insecurePathError(fmt.Sprintf("registry directory %q has special mode bits", cur))
			}
		} else {
			if info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
				return insecurePathError(fmt.Sprintf("parent directory %q is group/world-writable", cur))
			}
		}
	}
	return nil
}

func insecurePathError(msg string) error {
	return newError(CodeConfigPermission, 3, msg, nil)
}

func checkOwner(path string, info os.FileInfo, allowRoot bool) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return newError(CodeConfigPermission, 3, fmt.Sprintf("inspect owner of %q", path), nil)
	}
	euid := os.Geteuid()
	if int(st.Uid) == euid {
		return nil
	}
	if allowRoot && st.Uid == 0 {
		// Root is permitted as an ancestor only; the private leaf is checked
		// strictly against the invoking euid by the caller passing allowRoot
		// as false for the leaf.
		return nil
	}
	return newError(CodeConfigPermission, 3,
		fmt.Sprintf("%q is owned by uid %d, want %d", path, st.Uid, euid), nil)
}

func checkRegistryFile(path string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return insecurePathError(fmt.Sprintf("registry %q is a symlink", path))
	}
	if !info.Mode().IsRegular() {
		return insecurePathError(fmt.Sprintf("registry %q is not a regular file", path))
	}
	if info.Mode().Perm() != 0o600 {
		return insecurePathError(fmt.Sprintf("registry %q has mode %04o, want 0600", path, info.Mode().Perm()))
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return insecurePathError(fmt.Sprintf("registry %q has special mode bits", path))
	}
	if err := checkOwner(path, info, false); err != nil {
		return err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return insecurePathError(fmt.Sprintf("registry %q must not be hard-linked", path))
	}
	return nil
}

func (s *Store) readExisting() (*Registry, bool, error) {
	dir := filepath.Dir(s.path)
	if err := checkAncestors(dir, false); err != nil {
		if errors.Is(err, errPathMissing) {
			return NewRegistry(), false, nil
		}
		return nil, false, err
	}
	// Lstat first to reject symlinks/special files without opening a FIFO.
	lst, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return NewRegistry(), false, nil
	}
	if err != nil {
		return nil, false, newError(CodeConfigUnreadable, 3, fmt.Sprintf("inspect registry %q", s.path), err)
	}
	if err := checkRegistryFile(s.path, lst); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(s.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return NewRegistry(), false, nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, false, insecurePathError(fmt.Sprintf("registry %q is a symlink", s.path))
		}
		return nil, false, newError(CodeConfigUnreadable, 3, fmt.Sprintf("read registry %q", s.path), err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, newError(CodeConfigUnreadable, 3, fmt.Sprintf("stat registry %q", s.path), err)
	}
	if err := checkRegistryFile(s.path, info); err != nil {
		return nil, false, err
	}
	if info.Size() > MaxRegistryBytes {
		return nil, false, newError(CodeConfigLimit, 3,
			fmt.Sprintf("registry exceeds maximum size of %d bytes", MaxRegistryBytes), nil)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxRegistryBytes+1))
	if err != nil {
		return nil, false, newError(CodeConfigUnreadable, 3, fmt.Sprintf("read registry %q", s.path), err)
	}
	if len(data) > MaxRegistryBytes {
		return nil, false, newError(CodeConfigLimit, 3,
			fmt.Sprintf("registry exceeds maximum size of %d bytes", MaxRegistryBytes), nil)
	}
	reg, err := Parse(data)
	if err != nil {
		return nil, false, err
	}
	return reg, true, nil
}

func (s *Store) acquireLock() (func(), error) {
	f, err := openLockFile(s.lockPath())
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err == nil {
			break
		}
		if err == syscall.EINTR {
			continue
		}
		_ = f.Close()
		return nil, newError(CodeIOError, 1, fmt.Sprintf("lock registry %q", s.path), err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func openLockFile(path string) (*os.File, error) {
	for attempt := 0; attempt < 4; attempt++ {
		info, err := os.Lstat(path)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return nil, insecurePathError(fmt.Sprintf("registry lock %q is a symlink", path))
			}
			if !info.Mode().IsRegular() {
				return nil, insecurePathError(fmt.Sprintf("registry lock %q is not a regular file", path))
			}
			if info.Mode().Perm() != 0o600 {
				return nil, insecurePathError(fmt.Sprintf("registry lock %q has mode %04o, want 0600", path, info.Mode().Perm()))
			}
			if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
				return nil, insecurePathError(fmt.Sprintf("registry lock %q has special mode bits", path))
			}
			if err := checkOwner(path, info, false); err != nil {
				return nil, err
			}
			if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
				return nil, insecurePathError(fmt.Sprintf("registry lock %q must not be hard-linked", path))
			}
			f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				if errors.Is(err, syscall.ELOOP) {
					return nil, insecurePathError(fmt.Sprintf("registry lock %q is a symlink", path))
				}
				return nil, newError(CodeIOError, 1, fmt.Sprintf("open registry lock %q", path), err)
			}
			finfo, err := f.Stat()
			if err != nil || !finfo.Mode().IsRegular() || finfo.Mode().Perm() != 0o600 {
				_ = f.Close()
				if err != nil {
					return nil, newError(CodeIOError, 1, fmt.Sprintf("stat registry lock %q", path), err)
				}
				return nil, insecurePathError(fmt.Sprintf("registry lock %q changed type or mode", path))
			}
			if err := checkOwner(path, finfo, false); err != nil {
				_ = f.Close()
				return nil, err
			}
			return f, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, newError(CodeConfigPermission, 3, fmt.Sprintf("inspect registry lock %q", path), err)
		}
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, newError(CodeIOError, 1, fmt.Sprintf("create registry lock %q", path), err)
		}
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return nil, newError(CodeIOError, 1, fmt.Sprintf("chmod registry lock %q", path), err)
		}
		finfo, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, newError(CodeIOError, 1, fmt.Sprintf("stat registry lock %q", path), err)
		}
		if !finfo.Mode().IsRegular() || finfo.Mode().Perm() != 0o600 {
			_ = f.Close()
			return nil, insecurePathError(fmt.Sprintf("registry lock %q has unexpected type or mode", path))
		}
		if err := checkOwner(path, finfo, false); err != nil {
			_ = f.Close()
			return nil, err
		}
		return f, nil
	}
	return nil, newError(CodeIOError, 1, fmt.Sprintf("open registry lock %q", path), os.ErrExist)
}

func (s *Store) writeAtomic(reg *Registry) error {
	data, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return newError(CodeIOError, 1, "encode registry", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.path)
	// Re-check the directory immediately before creating the temp file.
	if err := checkAncestors(dir, false); err != nil {
		return err
	}
	tmp, tmpName, err := createPrivateTemp(dir)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	n, err := tmp.Write(data)
	if err != nil || n != len(data) {
		_ = tmp.Close()
		if err == nil {
			err = io.ErrShortWrite
		}
		return newError(CodeIOError, 1, "write registry temp file", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return newError(CodeIOError, 1, "sync registry temp file", err)
	}
	if err := tmp.Close(); err != nil {
		return newError(CodeIOError, 1, "close registry temp file", err)
	}
	// Final directory check before publication.
	if err := checkAncestors(dir, false); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return newError(CodeIOError, 1, fmt.Sprintf("rename registry temp file to %q", s.path), err)
	}
	cleanup = false

	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return newError(CodeIOError, 1, fmt.Sprintf("open registry directory %q for sync", dir), err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return newError(CodeIOError, 1, fmt.Sprintf("sync registry directory %q", dir), syncErr)
	}
	if closeErr != nil {
		return newError(CodeIOError, 1, fmt.Sprintf("close registry directory %q", dir), closeErr)
	}
	return nil
}

func createPrivateTemp(dir string) (*os.File, string, error) {
	for attempt := 0; attempt < 32; attempt++ {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, "", newError(CodeIOError, 1, "generate temp file name", err)
		}
		name := ".sources-" + hex.EncodeToString(buf[:]) + ".tmp"
		path := filepath.Join(dir, name)
		f, err := os.OpenFile(path,
			os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, "", newError(CodeIOError, 1, "create registry temp file", err)
		}
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return nil, "", newError(CodeIOError, 1, "chmod registry temp file", err)
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			_ = f.Close()
			_ = os.Remove(path)
			if err != nil {
				return nil, "", newError(CodeIOError, 1, "stat registry temp file", err)
			}
			return nil, "", newError(CodeIOError, 1, "registry temp file has unexpected type or mode", nil)
		}
		return f, path, nil
	}
	return nil, "", newError(CodeIOError, 1, "could not allocate unique registry temp file", nil)
}

// Package-level Load/Save helpers operate on the fixed registry path.
func Load(path string) (*Registry, error) {
	s, err := Open(path)
	if err != nil {
		return nil, err
	}
	return s.Load()
}

func Save(path string, reg *Registry) error {
	s, err := Open(path)
	if err != nil {
		return err
	}
	return s.Save(reg)
}
