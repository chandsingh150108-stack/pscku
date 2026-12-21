package orphan

// This file implements the conservative pure fnmatch(0) subset used for
// orphan-mode HoldPkg matching. It intentionally does not use path.Match or
// libc and rejects unsupported constructs at compile time.

type fnAtomKind uint8

const (
	fnAtomLiteral fnAtomKind = iota
	fnAtomAny
	fnAtomStar
	fnAtomClass
)

type fnRange struct {
	lo byte
	hi byte
}

type fnAtom struct {
	kind   fnAtomKind
	lit    byte
	neg    bool
	ranges []fnRange
}

// HoldPattern is a compiled conservative HoldPkg pattern.
type HoldPattern struct {
	pattern string
	atoms   []fnAtom
}

// CompileHoldPattern compiles one HoldPkg pattern under the supported ASCII
// fnmatch(0) subset. Unsupported or malformed patterns fail closed with
// config.syntax.
func CompileHoldPattern(pattern string) (HoldPattern, error) {
	if len(pattern) == 0 || len(pattern) > MaxHoldPatternBytes {
		return HoldPattern{}, holdPatternError(reasonInvalidHoldPkgPattern)
	}
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if c < 0x20 || c > 0x7e {
			return HoldPattern{}, holdPatternError(reasonInvalidHoldPkgPattern)
		}
	}
	atoms, err := compileHoldAtoms(pattern)
	if err != nil {
		return HoldPattern{}, err
	}
	return HoldPattern{pattern: pattern, atoms: atoms}, nil
}

// CompileHoldPatterns compiles patterns in input order and enforces the fixed
// HoldPkg count, per-pattern length, and total byte caps.
func CompileHoldPatterns(patterns []string) ([]HoldPattern, error) {
	if len(patterns) > MaxHoldPatterns {
		return nil, holdPatternError(reasonInvalidHoldPkgPattern)
	}
	totalBytes := 0
	for _, pattern := range patterns {
		if len(pattern) > MaxHoldPatternBytes {
			return nil, holdPatternError(reasonInvalidHoldPkgPattern)
		}
		totalBytes += len(pattern)
		if totalBytes > MaxHoldTotalPatternBytes {
			return nil, holdPatternError(reasonInvalidHoldPkgPattern)
		}
	}
	out := make([]HoldPattern, 0, len(patterns))
	for _, pattern := range patterns {
		compiled, err := CompileHoldPattern(pattern)
		if err != nil {
			return nil, err
		}
		out = append(out, compiled)
	}
	return out, nil
}

// Match reports whether name matches the compiled pattern.
func (p HoldPattern) Match(name string) bool {
	if len(p.atoms) == 0 {
		return false
	}
	n := len(name)
	prev := make([]bool, n+1)
	cur := make([]bool, n+1)
	prev[0] = true
	for _, atom := range p.atoms {
		for i := range cur {
			cur[i] = false
		}
		if atom.kind == fnAtomStar {
			cur[0] = prev[0]
			for i := 1; i <= n; i++ {
				cur[i] = prev[i] || cur[i-1]
			}
		} else {
			for i := 1; i <= n; i++ {
				if prev[i-1] && atom.matches(name[i-1]) {
					cur[i] = true
				}
			}
		}
		prev, cur = cur, prev
	}
	return prev[n]
}

// String returns the original pattern text.
func (p HoldPattern) String() string {
	return p.pattern
}

// MatchHold compiles pattern and checks name.
func MatchHold(pattern, name string) (bool, error) {
	compiled, err := CompileHoldPattern(pattern)
	if err != nil {
		return false, err
	}
	return compiled.Match(name), nil
}

func (a fnAtom) matches(c byte) bool {
	switch a.kind {
	case fnAtomLiteral:
		return c == a.lit
	case fnAtomAny:
		return true
	case fnAtomClass:
		in := false
		for _, r := range a.ranges {
			if c >= r.lo && c <= r.hi {
				in = true
				break
			}
		}
		if a.neg {
			return !in
		}
		return in
	default:
		return false
	}
}

func compileHoldAtoms(pattern string) ([]fnAtom, *Error) {
	atoms := make([]fnAtom, 0, len(pattern))
	for i := 0; i < len(pattern); {
		c := pattern[i]
		switch c {
		case '*':
			if len(atoms) == 0 || atoms[len(atoms)-1].kind != fnAtomStar {
				atoms = append(atoms, fnAtom{kind: fnAtomStar})
			}
			i++
		case '?':
			atoms = append(atoms, fnAtom{kind: fnAtomAny})
			i++
		case '\\':
			return nil, holdPatternError(reasonUnsupportedHoldPkgPattern)
		case ']':
			return nil, holdPatternError(reasonInvalidHoldPkgPattern)
		case '[':
			atom, next, err := parseHoldBracket(pattern, i)
			if err != nil {
				return nil, err
			}
			atoms = append(atoms, atom)
			i = next
		default:
			atoms = append(atoms, fnAtom{kind: fnAtomLiteral, lit: c})
			i++
		}
	}
	return atoms, nil
}

func parseHoldBracket(pattern string, start int) (fnAtom, int, *Error) {
	pos := start + 1
	neg := false
	if pos < len(pattern) && pattern[pos] == '!' {
		neg = true
		pos++
	}
	firstLiteralClose := false
	if pos < len(pattern) && pattern[pos] == ']' {
		firstLiteralClose = true
		pos++
	}

	closeIdx := -1
	for k := pos; k < len(pattern); k++ {
		if pattern[k] == ']' {
			closeIdx = k
			break
		}
	}
	if closeIdx < 0 {
		return fnAtom{}, 0, holdPatternError(reasonInvalidHoldPkgPattern)
	}

	memberBytes := make([]byte, 0, closeIdx-pos+1)
	if firstLiteralClose {
		memberBytes = append(memberBytes, ']')
	}
	memberBytes = append(memberBytes, pattern[pos:closeIdx]...)
	if len(memberBytes) == 0 {
		return fnAtom{}, 0, holdPatternError(reasonInvalidHoldPkgPattern)
	}

	ranges, err := parseHoldClassMembers(memberBytes, neg)
	if err != nil {
		return fnAtom{}, 0, err
	}
	return fnAtom{kind: fnAtomClass, neg: neg, ranges: ranges}, closeIdx + 1, nil
}

func parseHoldClassMembers(members []byte, neg bool) ([]fnRange, *Error) {
	ranges := make([]fnRange, 0, len(members))
	for i := 0; i < len(members); {
		c := members[i]
		if c == '\\' {
			return nil, holdPatternError(reasonUnsupportedHoldPkgPattern)
		}
		if c == '[' {
			if i+1 < len(members) && (members[i+1] == ':' || members[i+1] == '.' || members[i+1] == '=') {
				return nil, holdPatternError(reasonUnsupportedHoldPkgPattern)
			}
			return nil, holdPatternError(reasonInvalidHoldPkgPattern)
		}
		if c == '^' && i == 0 && !neg {
			return nil, holdPatternError(reasonUnsupportedHoldPkgPattern)
		}
		if c == ']' {
			if i != 0 {
				return nil, holdPatternError(reasonInvalidHoldPkgPattern)
			}
			ranges = append(ranges, fnRange{lo: ']', hi: ']'})
			i++
			continue
		}
		if c == '^' && i == 0 && neg {
			ranges = append(ranges, fnRange{lo: '^', hi: '^'})
			i++
			continue
		}
		if c == '-' {
			if i == 0 || i == len(members)-1 {
				ranges = append(ranges, fnRange{lo: '-', hi: '-'})
				i++
				continue
			}
			return nil, holdPatternError(reasonInvalidHoldPkgPattern)
		}
		if !isHoldClassLiteral(c) {
			return nil, holdPatternError(reasonInvalidHoldPkgPattern)
		}
		if i+1 < len(members) && members[i+1] == '-' && i+2 < len(members) {
			end := members[i+2]
			if !isHoldClassRangeEnd(end) {
				return nil, holdPatternError(reasonInvalidHoldPkgPattern)
			}
			if c > end {
				return nil, holdPatternError(reasonInvalidHoldPkgPattern)
			}
			ranges = append(ranges, fnRange{lo: c, hi: end})
			i += 3
			continue
		}
		ranges = append(ranges, fnRange{lo: c, hi: c})
		i++
	}
	if len(ranges) == 0 {
		return nil, holdPatternError(reasonInvalidHoldPkgPattern)
	}
	return ranges, nil
}

func isHoldClassLiteral(c byte) bool {
	if c < 0x20 || c > 0x7e {
		return false
	}
	switch c {
	case '[', ']', '\\', '-':
		return false
	default:
		return true
	}
}

func isHoldClassRangeEnd(c byte) bool {
	if c < 0x20 || c > 0x7e {
		return false
	}
	switch c {
	case '[', ']', '\\', '-':
		return false
	default:
		return true
	}
}
