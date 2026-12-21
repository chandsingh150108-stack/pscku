package logmanage

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxFieldBytes   = 1024
	maxAttributes   = 16
	maxArrayItems   = 16
	maxNumericValue = int64(1 << 53)
	maxParseDepth   = 32
	maxParseValues  = 4096
)

var (
	timestampRe     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`)
	appVersionRe    = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$`)
	invocationRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	profileRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	enumTokenRe     = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	errorCodeRe     = regexp.MustCompile(`^[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)*$`)
	sourceIDRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	approvalIDRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	policyVersionRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	packageNameRe   = regexp.MustCompile(`^[A-Za-z0-9@._+/-]{1,128}$`)
	hexRe           = regexp.MustCompile(`^[0-9a-f]+$`)
	originRe        = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://[A-Za-z0-9.\-:\[\]_]+$`)
)

const markerURL = "<custom-source>"

type fieldSet map[string]struct{}

func fields(keys ...string) fieldSet {
	s := make(fieldSet, len(keys))
	for _, k := range keys {
		s[k] = struct{}{}
	}
	return s
}

func (s fieldSet) has(key string) bool {
	_, ok := s[key]
	return ok
}

var jsonCommonKeys = map[string]struct{}{
	"schema_version": {}, "ts": {}, "level": {}, "event": {},
	"app_version": {}, "component": {}, "invocation_id": {}, "seq": {},
	"redaction_version": {},
}

var eventSpecs = map[string]fieldSet{
	"app.start":                    fields("mode", "profile", "result", "exit_code", "duration_ms"),
	"app.exit":                     fields("mode", "profile", "result", "exit_code", "duration_ms"),
	"command.start":                fields("operation", "result", "error_code", "duration_ms", "target_count"),
	"command.finish":               fields("operation", "result", "error_code", "duration_ms", "target_count"),
	"config.load":                  fields("source_class", "result", "error_code"),
	"repo.refresh":                 fields("source_kind", "result", "error_code", "duration_ms", "url_origin", "source_id"),
	"source.verify":                fields("source_kind", "result", "error_code", "duration_ms", "url_origin", "source_id"),
	"package.resolve":              fields("requested", "resolved", "skipped", "source_kind", "result", "error_code"),
	"package.plan":                 fields("requested", "resolved", "skipped", "source_kind", "result", "error_code"),
	"transaction.start":            fields("operation", "backend", "result", "error_code", "exit_code", "target_count", "duration_ms", "target_names"),
	"transaction.finish":           fields("operation", "backend", "result", "error_code", "exit_code", "target_count", "duration_ms", "target_names"),
	"build.start":                  fields("sandbox", "result", "error_code", "exit_code", "duration_ms", "artifact_count", "log_retained", "package_base", "commit"),
	"build.finish":                 fields("sandbox", "result", "error_code", "exit_code", "duration_ms", "artifact_count", "log_retained", "package_base", "commit"),
	"security.verification_failed": fields("error_code", "source_kind", "operation", "artifact_sha256", "target_names"),
	"security.override_used":       fields("error_code", "source_kind", "operation", "override_kind", "target_names"),
	"approval.changed":             fields("action", "approval_kind", "approval_id", "package_base", "commit"),
	"consent.changed":              fields("purpose", "action", "policy_version"),
	"diagnostics.export":           fields("scope", "destination_class", "result", "byte_count"),
	"telemetry.queue":              fields("category", "record_count", "result", "error_code"),
	"telemetry.flush":              fields("category", "record_count", "result", "error_code"),
	"logging.error":                fields("error_code", "dropped_count"),
}

var operations = setOf(
	"search", "info", "install", "remove", "upgrade", "upgradeable", "list",
	"source.add", "source.list", "source.remove", "source.enable", "source.disable",
	"aur.search", "aur.info", "aur.review", "aur.build", "aur.install",
	"repair", "doctor", "version", "help", "preview", "build", "full-upgrade",
)

var components = setOf(
	"cli", "config", "pacman", "aur", "builder", "cache", "external",
	"logging", "diagnostics", "telemetry",
)

func setOf(values ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(values))
	for _, v := range values {
		m[v] = struct{}{}
	}
	return m
}

func forbiddenControlRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	if r == 0x2028 || r == 0x2029 {
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

type strictKind uint8

const (
	kindObject strictKind = iota + 1
	kindArray
	kindString
	kindNumber
	kindBool
	kindNull
)

type strictValue struct {
	kind    strictKind
	str     string
	num     string
	boolean bool
	arr     []strictValue
	obj     map[string]strictValue
}

type parseKind int

const (
	parseOK parseKind = iota
	parseSyntax
	parseDuplicate
	parseInvalidValue
)

type strictParser struct {
	data   []byte
	pos    int
	depth  int
	values int
}

func (p *strictParser) parseValue() (strictValue, parseKind) {
	p.values++
	if p.values > maxParseValues || p.depth > maxParseDepth || p.pos >= len(p.data) {
		return strictValue{}, parseSyntax
	}
	switch p.data[p.pos] {
	case '{':
		return p.parseObject()
	case '[':
		return p.parseArray()
	case '"':
		s, k := p.parseString()
		if k != parseOK {
			return strictValue{}, k
		}
		return strictValue{kind: kindString, str: s}, parseOK
	case 't':
		if !bytes.HasPrefix(p.data[p.pos:], []byte("true")) {
			return strictValue{}, parseSyntax
		}
		p.pos += 4
		return strictValue{kind: kindBool, boolean: true}, parseOK
	case 'f':
		if !bytes.HasPrefix(p.data[p.pos:], []byte("false")) {
			return strictValue{}, parseSyntax
		}
		p.pos += 5
		return strictValue{kind: kindBool, boolean: false}, parseOK
	case 'n':
		if !bytes.HasPrefix(p.data[p.pos:], []byte("null")) {
			return strictValue{}, parseSyntax
		}
		p.pos += 4
		return strictValue{kind: kindNull}, parseOK
	default:
		c := p.data[p.pos]
		if c == '-' || (c >= '0' && c <= '9') {
			return p.parseNumber()
		}
		return strictValue{}, parseSyntax
	}
}

func (p *strictParser) parseObject() (strictValue, parseKind) {
	p.pos++
	p.depth++
	if p.depth > maxParseDepth {
		return strictValue{}, parseSyntax
	}
	defer func() { p.depth-- }()
	obj := make(map[string]strictValue)
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return strictValue{kind: kindObject, obj: obj}, parseOK
	}
	for {
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return strictValue{}, parseSyntax
		}
		key, k := p.parseString()
		if k != parseOK {
			return strictValue{}, k
		}
		if _, dup := obj[key]; dup {
			return strictValue{}, parseDuplicate
		}
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return strictValue{}, parseSyntax
		}
		p.pos++
		val, vk := p.parseValue()
		if vk != parseOK {
			return strictValue{}, vk
		}
		obj[key] = val
		if p.pos >= len(p.data) {
			return strictValue{}, parseSyntax
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return strictValue{kind: kindObject, obj: obj}, parseOK
		default:
			return strictValue{}, parseSyntax
		}
	}
}

func (p *strictParser) parseArray() (strictValue, parseKind) {
	p.pos++
	p.depth++
	if p.depth > maxParseDepth {
		return strictValue{}, parseSyntax
	}
	defer func() { p.depth-- }()
	arr := make([]strictValue, 0)
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return strictValue{kind: kindArray, arr: arr}, parseOK
	}
	for {
		val, k := p.parseValue()
		if k != parseOK {
			return strictValue{}, k
		}
		arr = append(arr, val)
		if p.pos >= len(p.data) {
			return strictValue{}, parseSyntax
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return strictValue{kind: kindArray, arr: arr}, parseOK
		default:
			return strictValue{}, parseSyntax
		}
	}
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var v uint16
	for _, c := range b {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v += uint16(c - '0')
		case c >= 'a' && c <= 'f':
			v += uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v += uint16(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

func (p *strictParser) parseString() (string, parseKind) {
	if p.pos >= len(p.data) || p.data[p.pos] != '"' {
		return "", parseSyntax
	}
	p.pos++
	var b strings.Builder
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == '"' {
			p.pos++
			return b.String(), parseOK
		}
		if c == '\\' {
			p.pos++
			if p.pos >= len(p.data) {
				return "", parseSyntax
			}
			esc := p.data[p.pos]
			p.pos++
			var r rune
			switch esc {
			case '"':
				r = '"'
			case '\\':
				r = '\\'
			case '/':
				r = '/'
			case 'b':
				r = '\b'
			case 'f':
				r = '\f'
			case 'n':
				r = '\n'
			case 'r':
				r = '\r'
			case 't':
				r = '\t'
			case 'u':
				if p.pos+4 > len(p.data) {
					return "", parseInvalidValue
				}
				u, ok := parseHex4(p.data[p.pos : p.pos+4])
				if !ok {
					return "", parseInvalidValue
				}
				p.pos += 4
				if u >= 0xD800 && u <= 0xDBFF {
					if p.pos+6 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
						return "", parseInvalidValue
					}
					lo, ok := parseHex4(p.data[p.pos+2 : p.pos+6])
					if !ok || lo < 0xDC00 || lo > 0xDFFF {
						return "", parseInvalidValue
					}
					p.pos += 6
					r = utf16.DecodeRune(rune(u), rune(lo))
				} else if u >= 0xDC00 && u <= 0xDFFF {
					return "", parseInvalidValue
				} else {
					r = rune(u)
				}
			default:
				return "", parseInvalidValue
			}
			if forbiddenControlRune(r) {
				return "", parseInvalidValue
			}
			b.WriteRune(r)
			continue
		}
		if c < 0x20 {
			return "", parseSyntax
		}
		r, size := utf8.DecodeRune(p.data[p.pos:])
		if r == utf8.RuneError && size == 1 {
			return "", parseInvalidValue
		}
		if forbiddenControlRune(r) {
			return "", parseInvalidValue
		}
		b.WriteRune(r)
		p.pos += size
	}
	return "", parseSyntax
}

func (p *strictParser) parseNumber() (strictValue, parseKind) {
	start := p.pos
	if p.pos < len(p.data) && p.data[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.data) {
		return strictValue{}, parseSyntax
	}
	switch {
	case p.data[p.pos] == '0':
		p.pos++
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return strictValue{}, parseSyntax
		}
	case p.data[p.pos] >= '1' && p.data[p.pos] <= '9':
		p.pos++
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	default:
		return strictValue{}, parseSyntax
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return strictValue{}, parseSyntax
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return strictValue{}, parseSyntax
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	return strictValue{kind: kindNumber, num: string(p.data[start:p.pos])}, parseOK
}

func validTimestamp(s string) bool {
	if !timestampRe.MatchString(s) {
		return false
	}
	t, err := time.Parse("2006-01-02T15:04:05.000Z", s)
	if err != nil {
		return false
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z") == s
}

// validateRecordLine strictly validates one raw JSONL line (including its
// terminating newline if present) and returns either a populated Payload or a
// closed record-level reason.
func validateRecordLine(raw []byte, maxRecordBytes int64) (Payload, string) {
	if int64(len(raw)) > maxRecordBytes {
		return Payload{}, reasonRecordTooLarge
	}
	if len(raw) == 0 {
		return Payload{}, reasonBlankLine
	}
	if raw[len(raw)-1] != '\n' {
		return Payload{}, reasonUnterminated
	}
	content := raw[:len(raw)-1]
	if len(content) == 0 {
		return Payload{}, reasonBlankLine
	}
	if bytes.HasPrefix(content, []byte{0xEF, 0xBB, 0xBF}) {
		return Payload{}, reasonInvalidUTF8
	}
	if !utf8.Valid(content) {
		return Payload{}, reasonInvalidUTF8
	}
	for i := 0; i < len(content); {
		r, size := utf8.DecodeRune(content[i:])
		if r == utf8.RuneError && size == 1 {
			return Payload{}, reasonInvalidUTF8
		}
		if forbiddenControlRune(r) {
			return Payload{}, reasonControlCharacter
		}
		i += size
	}
	p := &strictParser{data: content}
	val, pk := p.parseValue()
	switch pk {
	case parseOK:
	case parseDuplicate:
		return Payload{}, reasonDuplicateKey
	case parseInvalidValue:
		return Payload{}, reasonInvalidValue
	default:
		return Payload{}, reasonInvalidJSON
	}
	if val.kind != kindObject {
		return Payload{}, reasonNotObject
	}
	if p.pos != len(content) {
		return Payload{}, reasonTrailingData
	}
	return validateObject(val.obj)
}

func getStrictString(v strictValue) (string, string) {
	if v.kind != kindString {
		return "", reasonWrongType
	}
	if len(v.str) > maxFieldBytes {
		return "", reasonFieldTooLarge
	}
	for _, r := range v.str {
		if forbiddenControlRune(r) {
			return "", reasonInvalidValue
		}
	}
	return v.str, ""
}

func stringRegex(v strictValue, re *regexp.Regexp) (string, string) {
	s, reason := getStrictString(v)
	if reason != "" {
		return "", reason
	}
	if !re.MatchString(s) {
		return "", reasonInvalidValue
	}
	return s, ""
}

func stringEnum(v strictValue, set map[string]struct{}) (string, string) {
	s, reason := getStrictString(v)
	if reason != "" {
		return "", reason
	}
	if _, ok := set[s]; !ok {
		return "", reasonInvalidValue
	}
	return s, ""
}

func strictNonNegInt(v strictValue) (int64, string) {
	if v.kind != kindNumber {
		return 0, reasonWrongType
	}
	if v.num == "" {
		return 0, reasonInvalidValue
	}
	for i := 0; i < len(v.num); i++ {
		if v.num[i] < '0' || v.num[i] > '9' {
			return 0, reasonInvalidValue
		}
	}
	n, err := strconv.ParseInt(v.num, 10, 64)
	if err != nil || n < 0 || n > maxNumericValue {
		return 0, reasonInvalidValue
	}
	return n, ""
}

func strictInt(v strictValue) (*int, string) {
	n, reason := strictNonNegInt(v)
	if reason != "" {
		return nil, reason
	}
	out := int(n)
	return &out, ""
}

func strictInt64(v strictValue) (*int64, string) {
	n, reason := strictNonNegInt(v)
	if reason != "" {
		return nil, reason
	}
	out := n
	return &out, ""
}

func validateObject(obj map[string]strictValue) (Payload, string) {
	required := []string{
		"schema_version", "ts", "level", "event", "app_version",
		"component", "seq", "redaction_version",
	}
	for _, key := range required {
		if _, ok := obj[key]; !ok {
			return Payload{}, reasonMissingField
		}
	}
	evVal := obj["event"]
	if evVal.kind != kindString {
		return Payload{}, reasonWrongType
	}
	if len(evVal.str) > maxFieldBytes {
		return Payload{}, reasonFieldTooLarge
	}
	event := evVal.str
	if event == "" {
		return Payload{}, reasonInvalidValue
	}
	spec, ok := eventSpecs[event]
	if !ok {
		return Payload{}, reasonInvalidValue
	}

	attrCount := 0
	for key := range obj {
		if _, common := jsonCommonKeys[key]; !common {
			attrCount++
		}
	}
	if attrCount > maxAttributes {
		return Payload{}, reasonTooManyAttributes
	}
	for key := range obj {
		if _, common := jsonCommonKeys[key]; common {
			continue
		}
		if !spec.has(key) {
			return Payload{}, reasonUnknownField
		}
	}

	var rec Payload
	rec.Event = event

	schemaVal := obj["schema_version"]
	s, reason := getStrictString(schemaVal)
	if reason != "" {
		return Payload{}, reason
	}
	if s != "1" {
		return Payload{}, reasonInvalidValue
	}
	rec.SchemaVersion = s

	tsVal := obj["ts"]
	s, reason = getStrictString(tsVal)
	if reason != "" {
		return Payload{}, reason
	}
	if !validTimestamp(s) {
		return Payload{}, reasonInvalidValue
	}
	rec.TS = s

	levelVal := obj["level"]
	s, reason = stringEnum(levelVal, setOf("DEBUG", "INFO", "WARN", "ERROR"))
	if reason != "" {
		return Payload{}, reason
	}
	rec.Level = s

	appVal := obj["app_version"]
	s, reason = stringRegex(appVal, appVersionRe)
	if reason != "" {
		return Payload{}, reason
	}
	rec.AppVersion = s

	compVal := obj["component"]
	s, reason = stringEnum(compVal, components)
	if reason != "" {
		return Payload{}, reason
	}
	rec.Component = s

	if invVal, ok := obj["invocation_id"]; ok {
		s, reason = stringRegex(invVal, invocationRe)
		if reason != "" {
			return Payload{}, reason
		}
		rec.InvocationID = s
	}

	seqVal := obj["seq"]
	if seqVal.kind != kindNumber {
		return Payload{}, reasonWrongType
	}
	if seqVal.num == "" {
		return Payload{}, reasonInvalidValue
	}
	for i := 0; i < len(seqVal.num); i++ {
		if seqVal.num[i] < '0' || seqVal.num[i] > '9' {
			return Payload{}, reasonInvalidValue
		}
	}
	seq, err := strconv.ParseUint(seqVal.num, 10, 64)
	if err != nil || seq == 0 {
		return Payload{}, reasonInvalidValue
	}
	rec.Seq = seq

	redVal := obj["redaction_version"]
	s, reason = getStrictString(redVal)
	if reason != "" {
		return Payload{}, reason
	}
	if s != "1" {
		return Payload{}, reasonInvalidValue
	}
	rec.RedactionVersion = s

	if reason := validateEventFields(obj, spec, &rec); reason != "" {
		return Payload{}, reason
	}
	return rec, ""
}

func validateEventFields(obj map[string]strictValue, spec fieldSet, rec *Payload) string {
	if spec.has("mode") {
		if v, ok := obj["mode"]; ok {
			s, r := stringEnum(v, setOf("online", "offline"))
			if r != "" {
				return r
			}
			rec.Mode = s
		}
	}
	if spec.has("profile") {
		if v, ok := obj["profile"]; ok {
			s, r := stringRegex(v, profileRe)
			if r != "" {
				return r
			}
			rec.Profile = s
		}
	}
	if spec.has("operation") {
		if v, ok := obj["operation"]; ok {
			s, r := stringEnum(v, operations)
			if r != "" {
				return r
			}
			rec.Operation = s
		}
	}
	if spec.has("result") {
		if v, ok := obj["result"]; ok {
			s, r := stringRegex(v, enumTokenRe)
			if r != "" {
				return r
			}
			rec.Result = s
		}
	}
	if spec.has("error_code") {
		if v, ok := obj["error_code"]; ok {
			s, r := stringRegex(v, errorCodeRe)
			if r != "" {
				return r
			}
			rec.ErrorCode = s
		}
	}
	if spec.has("duration_ms") {
		if v, ok := obj["duration_ms"]; ok {
			p, r := strictInt64(v)
			if r != "" {
				return r
			}
			rec.DurationMS = p
		}
	}
	if spec.has("exit_code") {
		if v, ok := obj["exit_code"]; ok {
			p, r := strictInt(v)
			if r != "" {
				return r
			}
			rec.ExitCode = p
		}
	}
	if spec.has("target_count") {
		if v, ok := obj["target_count"]; ok {
			p, r := strictInt(v)
			if r != "" {
				return r
			}
			rec.TargetCount = p
		}
	}
	if spec.has("requested") {
		if v, ok := obj["requested"]; ok {
			p, r := strictInt(v)
			if r != "" {
				return r
			}
			rec.Requested = p
		}
	}
	if spec.has("resolved") {
		if v, ok := obj["resolved"]; ok {
			p, r := strictInt(v)
			if r != "" {
				return r
			}
			rec.Resolved = p
		}
	}
	if spec.has("skipped") {
		if v, ok := obj["skipped"]; ok {
			p, r := strictInt(v)
			if r != "" {
				return r
			}
			rec.Skipped = p
		}
	}
	if spec.has("source_kind") {
		if v, ok := obj["source_kind"]; ok {
			s, r := stringEnum(v, setOf("official", "aur", "external", "custom"))
			if r != "" {
				return r
			}
			rec.SourceKind = s
		}
	}
	if spec.has("source_class") {
		if v, ok := obj["source_class"]; ok {
			s, r := stringEnum(v, setOf("default", "user", "env", "flag"))
			if r != "" {
				return r
			}
			rec.SourceClass = s
		}
	}
	if spec.has("source_id") {
		if v, ok := obj["source_id"]; ok {
			s, r := stringRegex(v, sourceIDRe)
			if r != "" {
				return r
			}
			rec.SourceID = s
		}
	}
	if spec.has("sandbox") {
		if v, ok := obj["sandbox"]; ok {
			s, r := stringEnum(v, setOf("bwrap", "nspawn", "podman"))
			if r != "" {
				return r
			}
			rec.Sandbox = s
		}
	}
	if spec.has("backend") {
		if v, ok := obj["backend"]; ok {
			s, r := stringRegex(v, enumTokenRe)
			if r != "" {
				return r
			}
			rec.Backend = s
		}
	}
	if spec.has("artifact_count") {
		if v, ok := obj["artifact_count"]; ok {
			p, r := strictInt(v)
			if r != "" {
				return r
			}
			rec.ArtifactCount = p
		}
	}
	if spec.has("log_retained") {
		if v, ok := obj["log_retained"]; ok {
			if v.kind != kindBool {
				return reasonWrongType
			}
			b := v.boolean
			rec.LogRetained = &b
		}
	}
	if spec.has("url_origin") {
		if v, ok := obj["url_origin"]; ok {
			s, r := getStrictString(v)
			if r != "" {
				return r
			}
			if s != markerURL && !originRe.MatchString(s) {
				return reasonInvalidValue
			}
			rec.URLOrigin = s
		}
	}
	if spec.has("action") {
		if v, ok := obj["action"]; ok {
			s, r := stringEnum(v, setOf("approve", "reject", "revoke", "grant"))
			if r != "" {
				return r
			}
			rec.Action = s
		}
	}
	if spec.has("approval_kind") {
		if v, ok := obj["approval_kind"]; ok {
			s, r := stringRegex(v, enumTokenRe)
			if r != "" {
				return r
			}
			rec.ApprovalKind = s
		}
	}
	if spec.has("approval_id") {
		if v, ok := obj["approval_id"]; ok {
			s, r := stringRegex(v, approvalIDRe)
			if r != "" {
				return r
			}
			rec.ApprovalID = s
		}
	}
	if spec.has("purpose") {
		if v, ok := obj["purpose"]; ok {
			s, r := stringEnum(v, setOf("local_logs", "diagnostics", "crash_reports", "usage_telemetry"))
			if r != "" {
				return r
			}
			rec.Purpose = s
		}
	}
	if spec.has("policy_version") {
		if v, ok := obj["policy_version"]; ok {
			s, r := stringRegex(v, policyVersionRe)
			if r != "" {
				return r
			}
			rec.PolicyVersion = s
		}
	}
	if spec.has("scope") {
		if v, ok := obj["scope"]; ok {
			s, r := stringRegex(v, enumTokenRe)
			if r != "" {
				return r
			}
			rec.Scope = s
		}
	}
	if spec.has("destination_class") {
		if v, ok := obj["destination_class"]; ok {
			s, r := stringEnum(v, setOf("stdout", "file", "preview"))
			if r != "" {
				return r
			}
			rec.DestinationClass = s
		}
	}
	if spec.has("byte_count") {
		if v, ok := obj["byte_count"]; ok {
			p, r := strictInt64(v)
			if r != "" {
				return r
			}
			rec.ByteCount = p
		}
	}
	if spec.has("category") {
		if v, ok := obj["category"]; ok {
			s, r := stringRegex(v, enumTokenRe)
			if r != "" {
				return r
			}
			rec.Category = s
		}
	}
	if spec.has("record_count") {
		if v, ok := obj["record_count"]; ok {
			p, r := strictInt(v)
			if r != "" {
				return r
			}
			rec.RecordCount = p
		}
	}
	if spec.has("commit") {
		if v, ok := obj["commit"]; ok {
			s, r := getStrictString(v)
			if r != "" {
				return r
			}
			if (len(s) != 40 && len(s) != 64) || !hexRe.MatchString(s) {
				return reasonInvalidValue
			}
			rec.Commit = s
		}
	}
	if spec.has("package_base") {
		if v, ok := obj["package_base"]; ok {
			s, r := stringRegex(v, packageNameRe)
			if r != "" {
				return r
			}
			rec.PackageBase = s
		}
	}
	if spec.has("artifact_sha256") {
		if v, ok := obj["artifact_sha256"]; ok {
			s, r := getStrictString(v)
			if r != "" {
				return r
			}
			if len(s) != 64 || !hexRe.MatchString(s) {
				return reasonInvalidValue
			}
			rec.ArtifactSHA256 = s
		}
	}
	if spec.has("override_kind") {
		if v, ok := obj["override_kind"]; ok {
			s, r := stringRegex(v, enumTokenRe)
			if r != "" {
				return r
			}
			rec.OverrideKind = s
		}
	}
	if spec.has("dropped_count") {
		if v, ok := obj["dropped_count"]; ok {
			p, r := strictInt(v)
			if r != "" {
				return r
			}
			rec.DroppedCount = p
		}
	}
	if spec.has("target_names") {
		if v, ok := obj["target_names"]; ok {
			if v.kind != kindArray {
				return reasonWrongType
			}
			if len(v.arr) < 1 || len(v.arr) > maxArrayItems {
				return reasonInvalidValue
			}
			names := make([]string, 0, len(v.arr))
			for _, item := range v.arr {
				s, r := stringRegex(item, packageNameRe)
				if r != "" {
					return r
				}
				names = append(names, s)
			}
			rec.TargetNames = names
		}
	}
	return ""
}
