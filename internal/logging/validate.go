package logging

import (
	"bytes"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

var timestampRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`)

var errInvalidStrictRecord = errors.New("logging: invalid record")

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

type strictParser struct {
	data   []byte
	pos    int
	depth  int
	values int
}

const (
	maxStrictDepth  = 32
	maxStrictValues = 4096
)

func forbiddenControlRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	if r == 0x2028 || r == 0x2029 {
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

// validateStrictRecord validates one complete, compact, newline-terminated
// JSONL record against the closed logging schema and returns its seq.
func validateStrictRecord(line []byte) (uint64, error) {
	if len(line) == 0 || len(line) > MaxRecordBytes {
		return 0, errInvalidStrictRecord
	}
	if line[len(line)-1] != '\n' {
		return 0, errInvalidStrictRecord
	}
	content := line[:len(line)-1]
	if len(content) == 0 {
		return 0, errInvalidStrictRecord
	}
	if bytes.HasPrefix(content, []byte{0xEF, 0xBB, 0xBF}) {
		return 0, errInvalidStrictRecord
	}
	if bytes.IndexByte(content, '\n') >= 0 {
		return 0, errInvalidStrictRecord
	}
	if !utf8.Valid(content) {
		return 0, errInvalidStrictRecord
	}
	for i := 0; i < len(content); {
		r, size := utf8.DecodeRune(content[i:])
		if r == utf8.RuneError && size == 1 {
			return 0, errInvalidStrictRecord
		}
		if forbiddenControlRune(r) {
			return 0, errInvalidStrictRecord
		}
		i += size
	}
	p := &strictParser{data: content}
	val, err := p.parseValue()
	if err != nil || p.pos != len(content) {
		return 0, errInvalidStrictRecord
	}
	if val.kind != kindObject {
		return 0, errInvalidStrictRecord
	}
	return validateRecordObject(val.obj)
}

func (p *strictParser) parseValue() (strictValue, error) {
	p.values++
	if p.values > maxStrictValues || p.depth > maxStrictDepth || p.pos >= len(p.data) {
		return strictValue{}, errInvalidStrictRecord
	}
	switch p.data[p.pos] {
	case '{':
		return p.parseObject()
	case '[':
		return p.parseArray()
	case '"':
		s, err := p.parseString()
		if err != nil {
			return strictValue{}, err
		}
		return strictValue{kind: kindString, str: s}, nil
	case 't':
		if !bytes.HasPrefix(p.data[p.pos:], []byte("true")) {
			return strictValue{}, errInvalidStrictRecord
		}
		p.pos += 4
		return strictValue{kind: kindBool, boolean: true}, nil
	case 'f':
		if !bytes.HasPrefix(p.data[p.pos:], []byte("false")) {
			return strictValue{}, errInvalidStrictRecord
		}
		p.pos += 5
		return strictValue{kind: kindBool, boolean: false}, nil
	case 'n':
		if !bytes.HasPrefix(p.data[p.pos:], []byte("null")) {
			return strictValue{}, errInvalidStrictRecord
		}
		p.pos += 4
		return strictValue{kind: kindNull}, nil
	default:
		c := p.data[p.pos]
		if c == '-' || (c >= '0' && c <= '9') {
			return p.parseNumber()
		}
		return strictValue{}, errInvalidStrictRecord
	}
}

func (p *strictParser) parseObject() (strictValue, error) {
	p.pos++
	p.depth++
	if p.depth > maxStrictDepth {
		return strictValue{}, errInvalidStrictRecord
	}
	defer func() { p.depth-- }()
	obj := make(map[string]strictValue)
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return strictValue{kind: kindObject, obj: obj}, nil
	}
	for {
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return strictValue{}, errInvalidStrictRecord
		}
		key, err := p.parseString()
		if err != nil {
			return strictValue{}, err
		}
		if _, dup := obj[key]; dup {
			return strictValue{}, errInvalidStrictRecord
		}
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return strictValue{}, errInvalidStrictRecord
		}
		p.pos++
		val, err := p.parseValue()
		if err != nil {
			return strictValue{}, err
		}
		obj[key] = val
		if p.pos >= len(p.data) {
			return strictValue{}, errInvalidStrictRecord
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return strictValue{kind: kindObject, obj: obj}, nil
		default:
			return strictValue{}, errInvalidStrictRecord
		}
	}
}

func (p *strictParser) parseArray() (strictValue, error) {
	p.pos++
	p.depth++
	if p.depth > maxStrictDepth {
		return strictValue{}, errInvalidStrictRecord
	}
	defer func() { p.depth-- }()
	arr := make([]strictValue, 0)
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return strictValue{kind: kindArray, arr: arr}, nil
	}
	for {
		val, err := p.parseValue()
		if err != nil {
			return strictValue{}, err
		}
		arr = append(arr, val)
		if p.pos >= len(p.data) {
			return strictValue{}, errInvalidStrictRecord
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return strictValue{kind: kindArray, arr: arr}, nil
		default:
			return strictValue{}, errInvalidStrictRecord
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

func (p *strictParser) parseString() (string, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != '"' {
		return "", errInvalidStrictRecord
	}
	p.pos++
	var b strings.Builder
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == '"' {
			p.pos++
			return b.String(), nil
		}
		if c == '\\' {
			p.pos++
			if p.pos >= len(p.data) {
				return "", errInvalidStrictRecord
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
					return "", errInvalidStrictRecord
				}
				u, ok := parseHex4(p.data[p.pos : p.pos+4])
				if !ok {
					return "", errInvalidStrictRecord
				}
				p.pos += 4
				if u >= 0xD800 && u <= 0xDBFF {
					if p.pos+6 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
						return "", errInvalidStrictRecord
					}
					lo, ok := parseHex4(p.data[p.pos+2 : p.pos+6])
					if !ok || lo < 0xDC00 || lo > 0xDFFF {
						return "", errInvalidStrictRecord
					}
					p.pos += 6
					r = utf16.DecodeRune(rune(u), rune(lo))
				} else if u >= 0xDC00 && u <= 0xDFFF {
					return "", errInvalidStrictRecord
				} else {
					r = rune(u)
				}
			default:
				return "", errInvalidStrictRecord
			}
			if forbiddenControlRune(r) {
				return "", errInvalidStrictRecord
			}
			b.WriteRune(r)
			continue
		}
		if c < 0x20 {
			return "", errInvalidStrictRecord
		}
		r, size := utf8.DecodeRune(p.data[p.pos:])
		if r == utf8.RuneError && size == 1 {
			return "", errInvalidStrictRecord
		}
		if forbiddenControlRune(r) {
			return "", errInvalidStrictRecord
		}
		b.WriteRune(r)
		p.pos += size
	}
	return "", errInvalidStrictRecord
}

func (p *strictParser) parseNumber() (strictValue, error) {
	start := p.pos
	if p.pos < len(p.data) && p.data[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.data) {
		return strictValue{}, errInvalidStrictRecord
	}
	switch {
	case p.data[p.pos] == '0':
		p.pos++
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return strictValue{}, errInvalidStrictRecord
		}
	case p.data[p.pos] >= '1' && p.data[p.pos] <= '9':
		p.pos++
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	default:
		return strictValue{}, errInvalidStrictRecord
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return strictValue{}, errInvalidStrictRecord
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
			return strictValue{}, errInvalidStrictRecord
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	return strictValue{kind: kindNumber, num: string(p.data[start:p.pos])}, nil
}

func strictString(v strictValue) (string, bool) {
	if v.kind != kindString || len(v.str) > MaxFieldBytes {
		return "", false
	}
	return v.str, true
}

func strictStringMatch(v strictValue, re *regexp.Regexp) bool {
	s, ok := strictString(v)
	return ok && re.MatchString(s)
}

func strictNonNegInt(v strictValue, max int64) (int64, bool) {
	if v.kind != kindNumber || v.num == "" {
		return 0, false
	}
	for i := 0; i < len(v.num); i++ {
		if v.num[i] < '0' || v.num[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(v.num, 10, 64)
	if err != nil || n < 0 || n > max {
		return 0, false
	}
	return n, true
}

func strictSeq(v strictValue) (uint64, bool) {
	if v.kind != kindNumber || v.num == "" {
		return 0, false
	}
	for i := 0; i < len(v.num); i++ {
		if v.num[i] < '0' || v.num[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(v.num, 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	return n, true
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

func validateRecordObject(obj map[string]strictValue) (uint64, error) {
	required := []string{
		"schema_version", "ts", "level", "event", "app_version",
		"component", "seq", "redaction_version",
	}
	for _, key := range required {
		if _, ok := obj[key]; !ok {
			return 0, errInvalidStrictRecord
		}
	}
	eventVal, ok := obj["event"]
	if !ok {
		return 0, errInvalidStrictRecord
	}
	eventStr, ok := strictString(eventVal)
	if !ok {
		return 0, errInvalidStrictRecord
	}
	event := Event(eventStr)
	spec, ok := eventSpecs[event]
	if !ok {
		return 0, errInvalidStrictRecord
	}

	var seqOut uint64
	attrCount := 0
	for key, val := range obj {
		switch key {
		case "schema_version":
			s, ok := strictString(val)
			if !ok || s != SchemaVersion {
				return 0, errInvalidStrictRecord
			}
		case "ts":
			s, ok := strictString(val)
			if !ok || !validTimestamp(s) {
				return 0, errInvalidStrictRecord
			}
		case "level":
			s, ok := strictString(val)
			if !ok {
				return 0, errInvalidStrictRecord
			}
			if _, valid := Level(s).rank(); !valid {
				return 0, errInvalidStrictRecord
			}
		case "event":
			if eventStr == "" {
				return 0, errInvalidStrictRecord
			}
		case "app_version":
			if !strictStringMatch(val, appVersionRe) {
				return 0, errInvalidStrictRecord
			}
		case "component":
			s, ok := strictString(val)
			if !ok || !Component(s).valid() {
				return 0, errInvalidStrictRecord
			}
		case "invocation_id":
			if !strictStringMatch(val, invocationRe) {
				return 0, errInvalidStrictRecord
			}
		case "seq":
			seq, ok := strictSeq(val)
			if !ok {
				return 0, errInvalidStrictRecord
			}
			seqOut = seq
		case "redaction_version":
			s, ok := strictString(val)
			if !ok || s != RedactionVersion {
				return 0, errInvalidStrictRecord
			}
		default:
			if !spec.has(key) {
				return 0, errInvalidStrictRecord
			}
			attrCount++
			if attrCount > MaxAttributes {
				return 0, errInvalidStrictRecord
			}
			if !validateEventField(key, val) {
				return 0, errInvalidStrictRecord
			}
		}
	}
	if seqOut == 0 {
		return 0, errInvalidStrictRecord
	}
	return seqOut, nil
}

func validateEventField(key string, v strictValue) bool {
	switch key {
	case "mode":
		s, ok := strictString(v)
		return ok && (s == "online" || s == "offline")
	case "profile":
		return strictStringMatch(v, profileRe)
	case "operation":
		s, ok := strictString(v)
		if !ok {
			return false
		}
		_, valid := operations[s]
		return valid
	case "result":
		return strictStringMatch(v, enumTokenRe)
	case "error_code":
		return strictStringMatch(v, errorCodeRe)
	case "duration_ms", "byte_count", "exit_code", "target_count", "requested",
		"resolved", "skipped", "artifact_count", "record_count", "dropped_count":
		_, ok := strictNonNegInt(v, maxNumericValue)
		return ok
	case "source_kind":
		s, ok := strictString(v)
		if !ok {
			return false
		}
		switch s {
		case "official", "aur", "external", "custom":
			return true
		}
		return false
	case "source_class":
		s, ok := strictString(v)
		if !ok {
			return false
		}
		switch s {
		case "default", "user", "env", "flag":
			return true
		}
		return false
	case "source_id":
		return strictStringMatch(v, sourceIDRe)
	case "sandbox":
		s, ok := strictString(v)
		if !ok {
			return false
		}
		switch s {
		case "bwrap", "nspawn", "podman":
			return true
		}
		return false
	case "backend", "scope", "category", "approval_kind", "override_kind":
		return strictStringMatch(v, enumTokenRe)
	case "log_retained":
		return v.kind == kindBool
	case "url_origin":
		s, ok := strictString(v)
		return ok && (s == MarkerURL || originRe.MatchString(s))
	case "action":
		s, ok := strictString(v)
		if !ok {
			return false
		}
		switch s {
		case "approve", "reject", "revoke", "grant":
			return true
		}
		return false
	case "approval_id":
		return strictStringMatch(v, approvalIDRe)
	case "purpose":
		s, ok := strictString(v)
		if !ok {
			return false
		}
		switch s {
		case "local_logs", "diagnostics", "crash_reports", "usage_telemetry":
			return true
		}
		return false
	case "policy_version":
		return strictStringMatch(v, policyVersionRe)
	case "destination_class":
		s, ok := strictString(v)
		if !ok {
			return false
		}
		switch s {
		case "stdout", "file", "preview":
			return true
		}
		return false
	case "commit":
		s, ok := strictString(v)
		return ok && (len(s) == 40 || len(s) == 64) && hexRe.MatchString(s)
	case "package_base":
		return strictStringMatch(v, packageNameRe)
	case "artifact_sha256":
		s, ok := strictString(v)
		return ok && len(s) == 64 && hexRe.MatchString(s)
	case "target_names":
		if v.kind != kindArray || len(v.arr) < 1 || len(v.arr) > MaxArrayItems {
			return false
		}
		for _, item := range v.arr {
			s, ok := strictString(item)
			if !ok || !packageNameRe.MatchString(s) {
				return false
			}
		}
		return true
	case "path":
		s, ok := strictString(v)
		if !ok {
			return false
		}
		if s == MarkerPath || symbolicPathRe.MatchString(s) {
			return true
		}
		return s == "/etc/pacman.conf" || s == "/etc/pacman.d/mirrorlist"
	default:
		return false
	}
}
