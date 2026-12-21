package aurcache

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// maxSnapshotDocumentBytes is a defensive bound for decoding a single
// snapshot document. It exceeds the maximum canonical encoding of a valid
// snapshot (4096 items with maximum-length fields) while bounding allocation.
const maxSnapshotDocumentBytes = 64 << 20

// EncodeSnapshot validates s and returns its canonical compact JSON encoding:
// UTF-8 without BOM, fixed key order, no insignificant whitespace, no
// trailing newline, minimal RFC 8259 string escaping, and raw non-ASCII UTF-8.
func EncodeSnapshot(s Snapshot) ([]byte, error) {
	if reason := validateSnapshotShape(s, nil); reason != "" {
		return nil, corruptError(reason)
	}
	buf := make([]byte, 0, 128+len(s.Items)*96)
	buf = append(buf, `{"schema":`...)
	buf = appendJSONString(buf, s.Schema)
	buf = append(buf, `,"operation":`...)
	buf = appendJSONString(buf, string(s.Operation))
	buf = append(buf, `,"items":[`...)
	for i, item := range s.Items {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"name":`...)
		buf = appendJSONString(buf, item.Name)
		buf = append(buf, `,"pkgbase":`...)
		buf = appendJSONString(buf, item.PackageBase)
		buf = append(buf, `,"version":`...)
		buf = appendJSONString(buf, item.Version)
		buf = append(buf, `,"description":`...)
		if item.Description == nil {
			buf = append(buf, "null"...)
		} else {
			buf = appendJSONString(buf, *item.Description)
		}
		buf = append(buf, '}')
	}
	buf = append(buf, `]}`...)
	return buf, nil
}

// DecodeSnapshotExpected strictly decodes one canonical snapshot document and
// enforces that its operation equals op.
func DecodeSnapshotExpected(data []byte, op Op) (Snapshot, error) {
	if op != OpSearch && op != OpInfo {
		return Snapshot{}, corruptError("invalid_expected_operation")
	}
	return decodeSnapshot(data, &op)
}

// DecodeSnapshotAny strictly decodes one canonical snapshot document for
// either supported operation, enforcing that operation's item bounds.
func DecodeSnapshotAny(data []byte) (Snapshot, error) {
	return decodeSnapshot(data, nil)
}

func decodeSnapshot(data []byte, expected *Op) (Snapshot, error) {
	snap, reason := parseSnapshotDocument(data)
	if reason != "" {
		return Snapshot{}, corruptError(reason)
	}
	if reason := validateSnapshotShape(snap, expected); reason != "" {
		return Snapshot{}, corruptError(reason)
	}
	return snap, nil
}

func corruptError(reason string) *Error {
	return &Error{
		Code:   "cache.corrupt",
		Reason: reason,
		Err:    ErrCorrupt,
	}
}

func maxItemsForOp(op Op) int {
	switch op {
	case OpSearch:
		return MaxSearchSnapshotItems
	case OpInfo:
		return MaxInfoSnapshotItems
	default:
		return 0
	}
}

// validateSnapshotShape validates schema, operation, item count bounds,
// string grammars/bounds, and canonical strict ordering/uniqueness.
func validateSnapshotShape(s Snapshot, expected *Op) string {
	if s.Schema != SnapshotSchemaV1 {
		return "invalid_schema"
	}
	if s.Operation != OpSearch && s.Operation != OpInfo {
		return "invalid_operation"
	}
	if expected != nil && s.Operation != *expected {
		return "operation_mismatch"
	}
	maxItems := maxItemsForOp(s.Operation)
	if len(s.Items) == 0 {
		return "empty_items"
	}
	if len(s.Items) > maxItems {
		return "too_many_items"
	}
	for i := range s.Items {
		item := s.Items[i]
		if !validPackageName(item.Name) {
			return "invalid_name"
		}
		if !validPackageName(item.PackageBase) {
			return "invalid_pkgbase"
		}
		if !validVersion(item.Version) {
			return "invalid_version"
		}
		if item.Description != nil && !validDescription(*item.Description) {
			return "invalid_description"
		}
		if i > 0 && compareSnapshotItems(s.Items[i-1], item) >= 0 {
			return "items_not_canonical"
		}
	}
	return ""
}

func validPackageName(name string) bool {
	if len(name) < 1 || len(name) > MaxPackageNameBytes {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if i == 0 {
			if !isPackageNameFirstByte(b) {
				return false
			}
			continue
		}
		if !isPackageNameRestByte(b) {
			return false
		}
	}
	return true
}

func isPackageNameFirstByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '@' || b == '_' || b == '+'
}

func isPackageNameRestByte(b byte) bool {
	return isPackageNameFirstByte(b) || b == '.' || b == '-'
}

func validVersion(version string) bool {
	if len(version) < 1 || len(version) > MaxVersionBytes {
		return false
	}
	for i := 0; i < len(version); i++ {
		b := version[i]
		if (b >= 'a' && b <= 'z') ||
			(b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') ||
			b == '@' || b == '.' || b == '_' || b == '+' ||
			b == '~' || b == ':' || b == '-' {
			continue
		}
		return false
	}
	return true
}

func validDescription(desc string) bool {
	if len(desc) < 1 || len(desc) > MaxDescriptionBytes {
		return false
	}
	if !utf8.ValidString(desc) {
		return false
	}
	for _, r := range desc {
		if r <= 0x1f || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	return true
}

// compareSnapshotItems orders items bytewise by name, version, pkgbase, then
// description (nil sorts before any string).
func compareSnapshotItems(a, b SnapshotItem) int {
	if a.Name != b.Name {
		return strings.Compare(a.Name, b.Name)
	}
	if a.Version != b.Version {
		return strings.Compare(a.Version, b.Version)
	}
	if a.PackageBase != b.PackageBase {
		return strings.Compare(a.PackageBase, b.PackageBase)
	}
	switch {
	case a.Description == nil && b.Description == nil:
		return 0
	case a.Description == nil:
		return -1
	case b.Description == nil:
		return 1
	default:
		return strings.Compare(*a.Description, *b.Description)
	}
}

func appendJSONString(buf []byte, s string) []byte {
	const hexDigits = "0123456789abcdef"
	buf = append(buf, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			buf = append(buf, '\\', '"')
		case '\\':
			buf = append(buf, '\\', '\\')
		case '\b':
			buf = append(buf, '\\', 'b')
		case '\f':
			buf = append(buf, '\\', 'f')
		case '\n':
			buf = append(buf, '\\', 'n')
		case '\r':
			buf = append(buf, '\\', 'r')
		case '\t':
			buf = append(buf, '\\', 't')
		default:
			if c < 0x20 {
				buf = append(buf, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0x0f])
			} else {
				buf = append(buf, c)
			}
		}
	}
	buf = append(buf, '"')
	return buf
}

type snapshotParser struct {
	data []byte
	pos  int
}

func parseSnapshotDocument(data []byte) (Snapshot, string) {
	if len(data) == 0 {
		return Snapshot{}, "invalid_json"
	}
	if len(data) > maxSnapshotDocumentBytes {
		return Snapshot{}, "too_large"
	}
	if bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}) ||
		bytes.HasPrefix(data, []byte{0xff, 0xfe}) ||
		bytes.HasPrefix(data, []byte{0xfe, 0xff}) ||
		bytes.HasPrefix(data, []byte{0x00, 0x00, 0xfe, 0xff}) {
		return Snapshot{}, "bom"
	}
	if !utf8.Valid(data) {
		return Snapshot{}, "invalid_utf8"
	}

	p := &snapshotParser{data: data}
	p.skipWS()
	if p.pos >= len(p.data) || p.data[p.pos] != '{' {
		return Snapshot{}, p.valueTypeReason()
	}
	p.pos++

	var snap Snapshot
	var seen uint8
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
	} else {
		for {
			p.skipWS()
			key, reason := p.parseString()
			if reason != "" {
				return Snapshot{}, "invalid_json"
			}
			p.skipWS()
			if p.pos >= len(p.data) || p.data[p.pos] != ':' {
				return Snapshot{}, "invalid_json"
			}
			p.pos++
			p.skipWS()

			switch key {
			case "schema":
				if seen&1 != 0 {
					return Snapshot{}, "duplicate_key"
				}
				seen |= 1
				v, reason := p.parseString()
				if reason != "" {
					return Snapshot{}, reason
				}
				snap.Schema = v
			case "operation":
				if seen&2 != 0 {
					return Snapshot{}, "duplicate_key"
				}
				seen |= 2
				v, reason := p.parseString()
				if reason != "" {
					return Snapshot{}, reason
				}
				snap.Operation = Op(v)
			case "items":
				if seen&4 != 0 {
					return Snapshot{}, "duplicate_key"
				}
				seen |= 4
				items, reason := p.parseItems()
				if reason != "" {
					return Snapshot{}, reason
				}
				snap.Items = items
			default:
				return Snapshot{}, "unknown_field"
			}

			p.skipWS()
			if p.pos >= len(p.data) {
				return Snapshot{}, "invalid_json"
			}
			switch p.data[p.pos] {
			case ',':
				p.pos++
				continue
			case '}':
				p.pos++
			default:
				return Snapshot{}, "invalid_json"
			}
			break
		}
	}
	if seen != 7 {
		return Snapshot{}, "missing_field"
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return Snapshot{}, "trailing_data"
	}
	return snap, ""
}

func (p *snapshotParser) parseItems() ([]SnapshotItem, string) {
	if p.pos >= len(p.data) || p.data[p.pos] != '[' {
		return nil, p.valueTypeReason()
	}
	p.pos++
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return []SnapshotItem{}, ""
	}
	items := make([]SnapshotItem, 0, 8)
	for {
		p.skipWS()
		item, reason := p.parseItem()
		if reason != "" {
			return nil, reason
		}
		items = append(items, item)
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, "invalid_json"
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
			continue
		case ']':
			p.pos++
			return items, ""
		default:
			return nil, "invalid_json"
		}
	}
}

func (p *snapshotParser) parseItem() (SnapshotItem, string) {
	var item SnapshotItem
	if p.pos >= len(p.data) || p.data[p.pos] != '{' {
		if p.pos >= len(p.data) {
			return item, "invalid_json"
		}
		return item, p.valueTypeReason()
	}
	p.pos++
	var seen uint8
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return item, "missing_field"
	}
	for {
		p.skipWS()
		key, reason := p.parseString()
		if reason != "" {
			return item, "invalid_json"
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return item, "invalid_json"
		}
		p.pos++
		p.skipWS()

		switch key {
		case "name":
			if seen&1 != 0 {
				return item, "duplicate_key"
			}
			seen |= 1
			v, reason := p.parseString()
			if reason != "" {
				return item, reason
			}
			item.Name = v
		case "pkgbase":
			if seen&2 != 0 {
				return item, "duplicate_key"
			}
			seen |= 2
			v, reason := p.parseString()
			if reason != "" {
				return item, reason
			}
			item.PackageBase = v
		case "version":
			if seen&4 != 0 {
				return item, "duplicate_key"
			}
			seen |= 4
			v, reason := p.parseString()
			if reason != "" {
				return item, reason
			}
			item.Version = v
		case "description":
			if seen&8 != 0 {
				return item, "duplicate_key"
			}
			seen |= 8
			if p.pos < len(p.data) && p.data[p.pos] == 'n' {
				if !p.consumeNull() {
					return item, "invalid_json"
				}
				item.Description = nil
			} else {
				v, reason := p.parseString()
				if reason != "" {
					return item, reason
				}
				desc := v
				item.Description = &desc
			}
		default:
			return item, "unknown_field"
		}

		p.skipWS()
		if p.pos >= len(p.data) {
			return item, "invalid_json"
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
			continue
		case '}':
			p.pos++
		default:
			return item, "invalid_json"
		}
		break
	}
	if seen != 15 {
		return item, "missing_field"
	}
	return item, ""
}

func (p *snapshotParser) parseString() (string, string) {
	if p.pos >= len(p.data) || p.data[p.pos] != '"' {
		if p.pos >= len(p.data) {
			return "", "invalid_json"
		}
		return "", p.valueTypeReason()
	}
	p.pos++
	var b strings.Builder
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == '"' {
			p.pos++
			return b.String(), ""
		}
		if c == '\\' {
			p.pos++
			if p.pos >= len(p.data) {
				return "", "invalid_json"
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r1, ok := p.parseHex4()
				if !ok {
					return "", "invalid_json"
				}
				switch {
				case r1 >= 0xd800 && r1 <= 0xdbff:
					if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
						return "", "invalid_json"
					}
					p.pos += 2
					r2, ok := p.parseHex4()
					if !ok || r2 < 0xdc00 || r2 > 0xdfff {
						return "", "invalid_json"
					}
					r := rune(0x10000 + ((r1 - 0xd800) << 10) + (r2 - 0xdc00))
					b.WriteRune(r)
				case r1 >= 0xdc00 && r1 <= 0xdfff:
					return "", "invalid_json"
				default:
					b.WriteRune(rune(r1))
				}
			default:
				return "", "invalid_json"
			}
			continue
		}
		if c < 0x20 {
			return "", "control_char"
		}
		b.WriteByte(c)
		p.pos++
	}
	return "", "invalid_json"
}

func (p *snapshotParser) parseHex4() (uint32, bool) {
	if p.pos+4 > len(p.data) {
		return 0, false
	}
	var v uint32
	for i := 0; i < 4; i++ {
		c := p.data[p.pos+i]
		var d uint32
		switch {
		case c >= '0' && c <= '9':
			d = uint32(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint32(c-'A') + 10
		default:
			return 0, false
		}
		v = v<<4 | d
	}
	p.pos += 4
	return v, true
}

func (p *snapshotParser) consumeNull() bool {
	if p.pos+4 > len(p.data) || !bytes.Equal(p.data[p.pos:p.pos+4], []byte("null")) {
		return false
	}
	p.pos += 4
	return true
}

func (p *snapshotParser) valueTypeReason() string {
	if p.pos < len(p.data) && p.data[p.pos] == 'n' && p.consumeNull() {
		return "null_value"
	}
	return "invalid_type"
}

func (p *snapshotParser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}
