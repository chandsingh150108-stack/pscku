// Package helperproto implements the closed request grammar shared by the
// unprivileged pscku caller and the fixed root-owned helper at
// /usr/lib/pscku/pscku-helper.
//
// The package is intentionally pure and self-contained: it uses only the Go
// standard library and never executes processes, reads configuration, touches
// the filesystem, or performs I/O. Both sides of the privilege boundary must
// validate requests independently; the helper must not trust a caller-side
// validation result.
//
// v1 defines exactly three actions:
//
//	install <targets...>       -> pacman -S --needed --color never -- <targets...>
//	remove <exact names...>    -> pacman -R --color never -- <names...>
//	full-upgrade (no operands) -> pacman -Syu --color never
//
// The grammar deliberately rejects caller-supplied options (including
// --noconfirm), paths, URLs, -U, leading '-' or '.', bare '-', empty/extra
// operands, control characters, whitespace, shell metacharacters, and any
// root/config/dbpath/keyring/hook/cache/log overrides.
package helperproto

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// ProtocolVersion is the fixed helper request protocol version. There is no
	// negotiation and no downgrade path.
	ProtocolVersion = 1

	// Schema is the fixed JSON request schema identifier.
	Schema = "pscku.helper.request.v1"

	// MaxTargets is the maximum number of operands for an install or remove
	// request. Full-upgrade accepts none.
	MaxTargets = 256

	// MaxTotalOperandBytes bounds the sum of raw operand lengths in bytes.
	MaxTotalOperandBytes = 64 * 1024

	// MaxPackageNameLen bounds an Arch package name in bytes.
	MaxPackageNameLen = 255

	// MaxRepoNameLen bounds an official repository qualifier in bytes.
	MaxRepoNameLen = 64

	// MaxVersionLen bounds a version-constraint token in bytes.
	MaxVersionLen = 255

	// MaxTargetLen bounds one raw install target: the largest legal
	// repo/name<op>version combination.
	MaxTargetLen = MaxRepoNameLen + 1 + MaxPackageNameLen + 2 + MaxVersionLen

	// MaxWireBytes bounds an encoded JSON document or line request in bytes.
	// It comfortably exceeds the largest valid request (64 KiB of operands plus
	// JSON/line framing) while preventing unbounded parsing.
	MaxWireBytes = 128 * 1024
)

// Action is one of the closed v1 helper actions.
type Action string

const (
	// ActionInstall maps to `pacman -S --needed --color never -- <targets...>`.
	ActionInstall Action = "install"
	// ActionRemove maps to `pacman -R --color never -- <names...>`.
	ActionRemove Action = "remove"
	// ActionFullUpgrade maps to `pacman -Syu --color never` with no operands.
	ActionFullUpgrade Action = "full-upgrade"
)

// ErrorCode is a stable machine-readable validation/encoding failure class.
type ErrorCode string

const (
	CodeInvalidAction     ErrorCode = "invalid_action"
	CodeInvalidTarget     ErrorCode = "invalid_target"
	CodeInvalidPackage    ErrorCode = "invalid_package_name"
	CodeInvalidRepo       ErrorCode = "invalid_repo_name"
	CodeInvalidConstraint ErrorCode = "invalid_constraint"
	CodeForbiddenOption   ErrorCode = "forbidden_option"
	CodeInvalidOperands   ErrorCode = "invalid_operands"
	CodeDuplicateOperand  ErrorCode = "duplicate_operand"
	CodeLimitExceeded     ErrorCode = "limit_exceeded"
	CodeProtocolMismatch  ErrorCode = "protocol_mismatch"
	CodeInvalidEncoding   ErrorCode = "invalid_encoding"
	CodeUnknownField      ErrorCode = "unknown_field"
	CodeDuplicateField    ErrorCode = "duplicate_field"
	CodeMissingField      ErrorCode = "missing_field"
	CodeTrailingData      ErrorCode = "trailing_data"
)

// Sentinel errors returned (possibly wrapped) by this package. All errors
// produced by this package are *Error values that unwrap to one of these
// sentinels and expose a stable Code.
var (
	ErrInvalidAction      = errors.New("helperproto: invalid action")
	ErrInvalidTarget      = errors.New("helperproto: invalid target")
	ErrInvalidPackageName = errors.New("helperproto: invalid package name")
	ErrInvalidRepoName    = errors.New("helperproto: invalid repository name")
	ErrInvalidConstraint  = errors.New("helperproto: invalid version constraint")
	ErrForbiddenOption    = errors.New("helperproto: forbidden option-like operand")
	ErrInvalidOperands    = errors.New("helperproto: invalid operands")
	ErrDuplicateOperand   = errors.New("helperproto: duplicate operand")
	ErrLimitExceeded      = errors.New("helperproto: limit exceeded")
	ErrProtocolMismatch   = errors.New("helperproto: protocol version mismatch")
	ErrInvalidEncoding    = errors.New("helperproto: invalid request encoding")
	ErrUnknownField       = errors.New("helperproto: unknown request field")
	ErrDuplicateField     = errors.New("helperproto: duplicate request field")
	ErrMissingField       = errors.New("helperproto: missing request field")
	ErrTrailingData       = errors.New("helperproto: trailing request data")
)

// Error is a typed helper-protocol failure. Field names the offending logical
// field ("action", "operand", "schema", ...), Index is the zero-based operand
// index when applicable or -1 otherwise, and Reason is a bounded static
// explanation that never embeds untrusted input.
type Error struct {
	Code   ErrorCode
	Field  string
	Index  int
	Reason string

	err error
}

// Error implements error.
func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("helperproto: ")
	if e.Code != "" {
		b.WriteString(string(e.Code))
	} else if e.err != nil {
		b.WriteString(e.err.Error())
	}
	if e.Field != "" {
		b.WriteString(": ")
		b.WriteString(e.Field)
		if e.Index >= 0 {
			b.WriteByte('[')
			b.WriteString(strconv.Itoa(e.Index))
			b.WriteByte(']')
		}
	}
	if e.Reason != "" {
		b.WriteString(": ")
		b.WriteString(e.Reason)
	} else if e.err != nil && e.Code == "" {
		b.WriteString(": ")
		b.WriteString(e.err.Error())
	}
	return b.String()
}

// Unwrap exposes the sentinel error for errors.Is.
func (e *Error) Unwrap() error { return e.err }

func sentinelFor(code ErrorCode) error {
	switch code {
	case CodeInvalidAction:
		return ErrInvalidAction
	case CodeInvalidTarget:
		return ErrInvalidTarget
	case CodeInvalidPackage:
		return ErrInvalidPackageName
	case CodeInvalidRepo:
		return ErrInvalidRepoName
	case CodeInvalidConstraint:
		return ErrInvalidConstraint
	case CodeForbiddenOption:
		return ErrForbiddenOption
	case CodeInvalidOperands:
		return ErrInvalidOperands
	case CodeDuplicateOperand:
		return ErrDuplicateOperand
	case CodeLimitExceeded:
		return ErrLimitExceeded
	case CodeProtocolMismatch:
		return ErrProtocolMismatch
	case CodeInvalidEncoding:
		return ErrInvalidEncoding
	case CodeUnknownField:
		return ErrUnknownField
	case CodeDuplicateField:
		return ErrDuplicateField
	case CodeMissingField:
		return ErrMissingField
	case CodeTrailingData:
		return ErrTrailingData
	default:
		return ErrInvalidEncoding
	}
}

func newError(code ErrorCode, field string, index int, reason string) *Error {
	return &Error{
		Code:   code,
		Field:  field,
		Index:  index,
		Reason: reason,
		err:    sentinelFor(code),
	}
}

// Target is a validated install operand: optional official repository
// qualification, package name, and optional version constraint.
type Target struct {
	// Repo is the optional official repository qualifier.
	Repo string
	// Name is the validated package name.
	Name string
	// Op is one of "", ">=", "<=", "=", ">", or "<".
	Op string
	// Version is the raw version token when Op is non-empty.
	Version string
}

// Request is the closed helper request: one validated action and its exact
// validated operands. Exported fields permit manual construction in tests and
// callers, so every method that maps or encodes a request revalidates it.
type Request struct {
	Action   Action
	Operands []string
}

// ParseAction validates one closed action token.
func ParseAction(s string) (Action, error) {
	switch Action(s) {
	case ActionInstall:
		return ActionInstall, nil
	case ActionRemove:
		return ActionRemove, nil
	case ActionFullUpgrade:
		return ActionFullUpgrade, nil
	default:
		return "", newError(CodeInvalidAction, "action", -1, "action is not one of install, remove, full-upgrade")
	}
}

// Validate reports whether a is one of the closed v1 actions.
func (a Action) Validate() error {
	_, err := ParseAction(string(a))
	return err
}

// IsValid reports whether a is one of the closed v1 actions.
func (a Action) IsValid() bool {
	return a.Validate() == nil
}

// ValidatePackageName validates an Arch package name per the CLI contract:
// 1-255 ASCII bytes matching ^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$.
// Names never begin with '.' or '-'; exact case is preserved.
func ValidatePackageName(name string) error {
	if name == "" {
		return newError(CodeInvalidPackage, "name", -1, "package name is empty")
	}
	if len(name) > MaxPackageNameLen {
		return newError(CodeLimitExceeded, "name", -1, "package name exceeds 255 bytes")
	}
	first := name[0]
	if first == '-' {
		return newError(CodeInvalidPackage, "name", -1, "package name begins with '-'")
	}
	if first == '.' {
		return newError(CodeInvalidPackage, "name", -1, "package name begins with '.'")
	}
	if !isPackageNameStart(first) {
		return newError(CodeInvalidPackage, "name", -1, "package name contains a disallowed character")
	}
	for i := 1; i < len(name); i++ {
		if !isPackageNameByte(name[i]) {
			return newError(CodeInvalidPackage, "name", -1, "package name contains a disallowed character")
		}
	}
	return nil
}

// IsValidPackageName reports whether ValidatePackageName accepts name.
func IsValidPackageName(name string) bool {
	return ValidatePackageName(name) == nil
}

// ValidateRepoName validates an optional official repository qualifier:
// 1-64 ASCII bytes matching ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$. The special
// local database name is never a sync target and is rejected.
func ValidateRepoName(repo string) error {
	if repo == "" {
		return newError(CodeInvalidRepo, "repo", -1, "repository name is empty")
	}
	if len(repo) > MaxRepoNameLen {
		return newError(CodeLimitExceeded, "repo", -1, "repository name exceeds 64 bytes")
	}
	if !isASCIIAlnum(repo[0]) {
		return newError(CodeInvalidRepo, "repo", -1, "repository name must begin with an ASCII letter or digit")
	}
	for i := 1; i < len(repo); i++ {
		c := repo[i]
		if !isASCIIAlnum(c) && c != '.' && c != '_' && c != '-' {
			return newError(CodeInvalidRepo, "repo", -1, "repository name contains a disallowed character")
		}
	}
	if repo == "local" {
		return newError(CodeInvalidRepo, "repo", -1, "local database is not a sync repository target")
	}
	return nil
}

// ParseInstallTarget parses and validates one install operand: optional
// single official repo/ qualification, package name, and optional version
// constraint with longest operator match (>=, <=, =, >, <).
func ParseInstallTarget(raw string) (Target, error) {
	if len(raw) > MaxTargetLen {
		return Target{}, newError(CodeLimitExceeded, "target", -1, "install target exceeds maximum length")
	}
	if raw == "" {
		return Target{}, newError(CodeInvalidTarget, "target", -1, "install target is empty")
	}
	if raw[0] == '-' {
		return Target{}, newError(CodeForbiddenOption, "target", -1, "operands beginning with '-' are not permitted")
	}
	if raw[0] == '.' {
		return Target{}, newError(CodeInvalidTarget, "target", -1, "operands beginning with '.' are not permitted")
	}

	var t Target
	namePart := raw
	if slash := strings.IndexByte(raw, '/'); slash >= 0 {
		// A comparison operator before the slash means the slash is part of a
		// version token, which is invalid; let constraint validation reject it
		// rather than misparsing the prefix as a repository name.
		opBeforeSlash := false
		if opIdx := strings.IndexAny(raw, "<>="); opIdx >= 0 && opIdx < slash {
			opBeforeSlash = true
		}
		if !opBeforeSlash {
			if slash == 0 {
				return Target{}, newError(CodeInvalidTarget, "target", -1, "repository qualifier is empty")
			}
			if strings.IndexByte(raw[slash+1:], '/') >= 0 {
				return Target{}, newError(CodeInvalidTarget, "target", -1, "target contains multiple path separators")
			}
			repo := raw[:slash]
			if err := ValidateRepoName(repo); err != nil {
				return Target{}, err
			}
			namePart = raw[slash+1:]
			if namePart == "" {
				return Target{}, newError(CodeInvalidTarget, "target", -1, "package name after repository qualifier is empty")
			}
			t.Repo = repo
		}
	}

	opIdx := strings.IndexAny(namePart, "<>=")
	if opIdx < 0 {
		if err := ValidatePackageName(namePart); err != nil {
			return Target{}, err
		}
		t.Name = namePart
		return t, nil
	}

	name := namePart[:opIdx]
	if name == "" {
		return Target{}, newError(CodeInvalidTarget, "target", -1, "package name before constraint is empty")
	}
	if err := ValidatePackageName(name); err != nil {
		return Target{}, err
	}
	rest := namePart[opIdx:]
	op := rest[:1]
	rest = rest[1:]
	if len(rest) > 0 && rest[0] == '=' && (op == ">" || op == "<") {
		op += "="
		rest = rest[1:]
	}
	if rest == "" {
		return Target{}, newError(CodeInvalidConstraint, "constraint", -1, "version constraint has an empty version")
	}
	if strings.ContainsAny(rest, "<>=") {
		return Target{}, newError(CodeInvalidConstraint, "constraint", -1, "version constraint contains multiple comparison operators")
	}
	if err := validateVersionToken(rest); err != nil {
		return Target{}, err
	}
	t.Name = name
	t.Op = op
	t.Version = rest
	return t, nil
}

// ValidateInstallTarget validates one install operand without returning its
// parsed components.
func ValidateInstallTarget(raw string) error {
	_, err := ParseInstallTarget(raw)
	return err
}

// ValidateRemoveOperand validates one exact installed-package name for the
// remove action. Repository qualification and version constraints are rejected.
func ValidateRemoveOperand(raw string) error {
	if len(raw) > MaxPackageNameLen {
		return newError(CodeLimitExceeded, "target", -1, "remove operand exceeds 255 bytes")
	}
	if raw == "" {
		return newError(CodeInvalidTarget, "target", -1, "remove operand is empty")
	}
	if raw[0] == '-' {
		return newError(CodeForbiddenOption, "target", -1, "operands beginning with '-' are not permitted")
	}
	if raw[0] == '.' {
		return newError(CodeInvalidTarget, "target", -1, "operands beginning with '.' are not permitted")
	}
	if strings.IndexByte(raw, '/') >= 0 {
		return newError(CodeInvalidTarget, "target", -1, "repository qualification is not permitted for remove")
	}
	if strings.IndexAny(raw, "<>=") >= 0 {
		return newError(CodeInvalidTarget, "target", -1, "version constraints are not permitted for remove")
	}
	return ValidatePackageName(raw)
}

func validateVersionToken(version string) error {
	if version == "" {
		return newError(CodeInvalidConstraint, "constraint", -1, "version token is empty")
	}
	if len(version) > MaxVersionLen {
		return newError(CodeLimitExceeded, "constraint", -1, "version token exceeds 255 bytes")
	}
	for i := 0; i < len(version); i++ {
		c := version[i]
		if !isASCIIAlnum(c) && c != '@' && c != '.' && c != '_' && c != '+' && c != '~' && c != ':' && c != '-' {
			return newError(CodeInvalidConstraint, "constraint", -1, "version token contains a disallowed character")
		}
	}
	return nil
}

func isASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isPackageNameStart(c byte) bool {
	return isASCIIAlnum(c) || c == '@' || c == '_' || c == '+'
}

func isPackageNameByte(c byte) bool {
	return isPackageNameStart(c) || c == '.' || c == '-'
}

// NewRequest validates action and operands and returns a Request that owns a
// defensive copy of the operand slice.
func NewRequest(action Action, operands ...string) (Request, error) {
	req := Request{
		Action:   action,
		Operands: cloneStrings(operands),
	}
	if err := req.Validate(); err != nil {
		return Request{}, err
	}
	return req, nil
}

// Clone returns a deep copy of the request.
func (r Request) Clone() Request {
	return Request{
		Action:   r.Action,
		Operands: cloneStrings(r.Operands),
	}
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// Validate revalidates the closed action grammar and every operand from
// scratch. It is safe to call on a manually constructed Request.
func (r Request) Validate() error {
	if err := r.Action.Validate(); err != nil {
		return err
	}
	switch r.Action {
	case ActionFullUpgrade:
		if len(r.Operands) != 0 {
			return newError(CodeInvalidOperands, "operands", -1, "full-upgrade takes no operands")
		}
		return nil
	case ActionInstall, ActionRemove:
		if len(r.Operands) == 0 {
			return newError(CodeInvalidOperands, "operands", -1, "action requires at least one operand")
		}
		if len(r.Operands) > MaxTargets {
			return newError(CodeLimitExceeded, "operands", -1, "too many operands (maximum 256)")
		}
		seen := make(map[string]struct{}, len(r.Operands))
		total := 0
		for i, op := range r.Operands {
			if len(op) > MaxTotalOperandBytes-total {
				return newError(CodeLimitExceeded, "operands", i, "total operand size exceeds 65536 bytes")
			}
			total += len(op)
			var err error
			if r.Action == ActionInstall {
				err = ValidateInstallTarget(op)
			} else {
				err = ValidateRemoveOperand(op)
			}
			if err != nil {
				return contextualizeOperandError(err, i)
			}
			if _, dup := seen[op]; dup {
				return newError(CodeDuplicateOperand, "operand", i, "duplicate operand")
			}
			seen[op] = struct{}{}
		}
		return nil
	default:
		// Unreachable after Action.Validate, retained for exhaustiveness.
		return newError(CodeInvalidAction, "action", -1, "unknown action")
	}
}

func contextualizeOperandError(err error, index int) error {
	var ve *Error
	if !errors.As(err, &ve) {
		return err
	}
	cp := *ve
	cp.Index = index
	switch cp.Field {
	case "target", "":
		cp.Field = "operand"
	default:
		cp.Field = "operand." + cp.Field
	}
	return &cp
}

// HelperArgs returns the canonical helper command vector (action followed by
// operands) after revalidating the request.
func (r Request) HelperArgs() ([]string, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	args := make([]string, 0, 1+len(r.Operands))
	args = append(args, string(r.Action))
	args = append(args, r.Operands...)
	return args, nil
}

// PacmanArgs maps a validated request to the fixed canonical pacman argument
// vector (excluding the fixed pacman executable path). No caller-supplied
// flags are ever produced, and every operand follows the terminating "--".
func (r Request) PacmanArgs() ([]string, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	switch r.Action {
	case ActionInstall:
		args := make([]string, 0, 5+len(r.Operands))
		args = append(args, "-S", "--needed", "--color", "never", "--")
		args = append(args, r.Operands...)
		return args, nil
	case ActionRemove:
		args := make([]string, 0, 4+len(r.Operands))
		args = append(args, "-R", "--color", "never", "--")
		args = append(args, r.Operands...)
		return args, nil
	case ActionFullUpgrade:
		return []string{"-Syu", "--color", "never"}, nil
	default:
		return nil, newError(CodeInvalidAction, "action", -1, "unknown action")
	}
}

// DecodeArgs parses the helper request argv tail [action, operands...]. It is
// strict: the first element must be one of the closed actions and every
// remaining element is validated as an operand for that action.
func DecodeArgs(args []string) (Request, error) {
	if len(args) == 0 {
		return Request{}, newError(CodeInvalidEncoding, "request", -1, "empty argument vector")
	}
	if len(args)-1 > MaxTargets {
		return Request{}, newError(CodeLimitExceeded, "operands", -1, "too many operands (maximum 256)")
	}
	action, err := ParseAction(args[0])
	if err != nil {
		return Request{}, err
	}
	return NewRequest(action, args[1:]...)
}

// EncodeJSON returns the deterministic canonical JSON encoding of r.
func EncodeJSON(r Request) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	// Validated operands are ASCII from the package/repo/version grammar and
	// can never contain quotes, backslashes, or control characters.
	buf := make([]byte, 0, 128+len(r.Operands)*16)
	buf = append(buf, `{"schema":"`...)
	buf = append(buf, Schema...)
	buf = append(buf, `","action":"`...)
	buf = append(buf, string(r.Action)...)
	buf = append(buf, `","operands":[`...)
	for i, op := range r.Operands {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, '"')
		buf = append(buf, op...)
		buf = append(buf, '"')
	}
	buf = append(buf, ']', '}')
	return buf, nil
}

// MarshalJSON implements json.Marshaler with the deterministic canonical
// schema encoding.
func (r Request) MarshalJSON() ([]byte, error) {
	return EncodeJSON(r)
}

// UnmarshalJSON implements json.Unmarshaler using the strict bounded decoder.
func (r *Request) UnmarshalJSON(data []byte) error {
	if r == nil {
		return newError(CodeInvalidEncoding, "request", -1, "nil request receiver")
	}
	req, err := DecodeJSON(data)
	if err != nil {
		return err
	}
	*r = req
	return nil
}

// DecodeJSON strictly decodes a bounded JSON request object. It rejects
// unknown fields, duplicate fields (including escaped-equivalent names),
// missing fields, wrong types, null values, wrong schema/version values,
// trailing data, invalid UTF-8, and oversized input.
func DecodeJSON(data []byte) (Request, error) {
	if len(data) > MaxWireBytes {
		return Request{}, newError(CodeLimitExceeded, "request", -1, "encoded request exceeds maximum size")
	}
	if len(data) == 0 {
		return Request{}, newError(CodeInvalidEncoding, "request", -1, "encoded request is empty")
	}
	if !utf8.Valid(data) {
		return Request{}, newError(CodeInvalidEncoding, "request", -1, "encoded request is not valid UTF-8")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return Request{}, newError(CodeInvalidEncoding, "request", -1, "malformed JSON request")
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return Request{}, newError(CodeInvalidEncoding, "request", -1, "request must be a JSON object")
	}

	seen := make(map[string]bool, 3)
	var schema string
	var actionRaw string
	var operands []string
	haveSchema := false
	haveAction := false
	haveOperands := false

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return Request{}, newError(CodeInvalidEncoding, "request", -1, "malformed JSON request field name")
		}
		key, ok := keyTok.(string)
		if !ok {
			return Request{}, newError(CodeInvalidEncoding, "request", -1, "request field name must be a string")
		}
		if seen[key] {
			return Request{}, newError(CodeDuplicateField, "request", -1, "duplicate request field")
		}
		seen[key] = true

		switch key {
		case "schema":
			haveSchema = true
			value, err := decodeJSONStringField(dec, "schema")
			if err != nil {
				return Request{}, err
			}
			schema = value
		case "action":
			haveAction = true
			value, err := decodeJSONStringField(dec, "action")
			if err != nil {
				return Request{}, err
			}
			actionRaw = value
		case "operands":
			haveOperands = true
			value, err := decodeJSONOperands(dec)
			if err != nil {
				return Request{}, err
			}
			operands = value
		default:
			return Request{}, newError(CodeUnknownField, "request", -1, "unknown request field")
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return Request{}, newError(CodeInvalidEncoding, "request", -1, "malformed JSON request object")
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return Request{}, newError(CodeInvalidEncoding, "request", -1, "malformed JSON request object")
	}

	trailing, err := dec.Token()
	if err == nil {
		_ = trailing
		return Request{}, newError(CodeTrailingData, "request", -1, "trailing data after request object")
	}
	if err != io.EOF {
		return Request{}, newError(CodeTrailingData, "request", -1, "trailing data after request object")
	}

	if !haveSchema {
		return Request{}, newError(CodeMissingField, "schema", -1, "missing required request field")
	}
	if !haveAction {
		return Request{}, newError(CodeMissingField, "action", -1, "missing required request field")
	}
	if !haveOperands {
		return Request{}, newError(CodeMissingField, "operands", -1, "missing required request field")
	}

	if schema != Schema {
		return Request{}, newError(CodeProtocolMismatch, "schema", -1, "unsupported helper protocol schema")
	}
	action, err := ParseAction(actionRaw)
	if err != nil {
		return Request{}, err
	}
	return NewRequest(action, operands...)
}

func decodeJSONStringField(dec *json.Decoder, field string) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", newError(CodeInvalidEncoding, field, -1, "malformed JSON field value")
	}
	s, ok := tok.(string)
	if !ok {
		return "", newError(CodeInvalidEncoding, field, -1, "field value must be a string")
	}
	return s, nil
}

func decodeJSONOperands(dec *json.Decoder) ([]string, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, newError(CodeInvalidEncoding, "operands", -1, "malformed operands value")
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '[' {
		return nil, newError(CodeInvalidEncoding, "operands", -1, "operands must be an array of strings")
	}
	operands := make([]string, 0)
	for dec.More() {
		if len(operands) >= MaxTargets {
			return nil, newError(CodeLimitExceeded, "operands", -1, "too many operands (maximum 256)")
		}
		elemTok, err := dec.Token()
		if err != nil {
			return nil, newError(CodeInvalidEncoding, "operands", -1, "malformed operand value")
		}
		s, ok := elemTok.(string)
		if !ok {
			return nil, newError(CodeInvalidEncoding, "operands", len(operands), "operand must be a string")
		}
		if len(s) > MaxTargetLen {
			return nil, newError(CodeLimitExceeded, "operands", len(operands), "operand exceeds maximum length")
		}
		operands = append(operands, s)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, newError(CodeInvalidEncoding, "operands", -1, "malformed operands array")
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
		return nil, newError(CodeInvalidEncoding, "operands", -1, "malformed operands array")
	}
	return operands, nil
}

// EncodeLine returns a single canonical line request without a trailing
// newline: the action followed by space-separated operands. Operands are
// guaranteed by the grammar to contain no whitespace or control characters.
func EncodeLine(r Request) (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	if len(r.Operands) == 0 {
		return string(r.Action), nil
	}
	var b strings.Builder
	b.WriteString(string(r.Action))
	for _, op := range r.Operands {
		b.WriteByte(' ')
		b.WriteString(op)
	}
	return b.String(), nil
}

// DecodeLine strictly parses one line request. A single trailing '\n' is
// accepted and stripped; '\r' and embedded/extra newlines are rejected.
func DecodeLine(line string) (Request, error) {
	if len(line) > MaxWireBytes {
		return Request{}, newError(CodeLimitExceeded, "request", -1, "encoded line request exceeds maximum size")
	}
	if strings.HasSuffix(line, "\n") {
		line = line[:len(line)-1]
	}
	if line == "" {
		return Request{}, newError(CodeInvalidEncoding, "request", -1, "line request is empty")
	}

	spaces := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c < 0x20 || c == 0x7f {
			return Request{}, newError(CodeInvalidEncoding, "request", -1, "control character in line request")
		}
		if c == ' ' {
			spaces++
		}
	}
	if spaces > MaxTargets {
		return Request{}, newError(CodeLimitExceeded, "operands", -1, "too many operands (maximum 256)")
	}
	if line[0] == ' ' || line[len(line)-1] == ' ' || strings.Contains(line, "  ") {
		return Request{}, newError(CodeInvalidEncoding, "request", -1, "irregular line request spacing")
	}

	fields := strings.Split(line, " ")
	action, err := ParseAction(fields[0])
	if err != nil {
		return Request{}, err
	}
	return NewRequest(action, fields[1:]...)
}
