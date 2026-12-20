// Package version implements Arch Linux / libalpm compatible package version
// comparison and version constraint parsing and matching.
//
// Versions are treated as ASCII byte strings of the form
// "[epoch:]pkgver[-pkgrel]". Epoch defaults to "0" when omitted. A pkgrel is
// present only when a hyphen separates it from pkgver; as in libalpm, pkgrel
// is compared only when both operands supply one.
package version

import (
	"errors"
	"fmt"
	"strings"
)

// Compare compares two Arch package versions using the libalpm / vercmp(8)
// ordering. It returns -1 if a is older than b, 0 if they compare equal, and
// 1 if a is newer than b.
//
// Epochs are compared first, then pkgver, then pkgrel when both versions have
// a pkgrel. Numeric segments compare numerically without integer overflow
// (leading zeroes are ignored), alphabetic segments compare by ASCII byte
// order, and non-alphanumeric separators only matter by the length of their
// runs. This mirrors alpm_pkg_vercmp; malformed inputs are accepted rather
// than rejected.
func Compare(a, b string) int {
	epochA, verA, relA, hasRelA := parseEVR(a)
	epochB, verB, relB, hasRelB := parseEVR(b)

	if cmp := rpmvercmp(epochA, epochB); cmp != 0 {
		return cmp
	}
	if cmp := rpmvercmp(verA, verB); cmp != 0 {
		return cmp
	}
	if hasRelA && hasRelB {
		return rpmvercmp(relA, relB)
	}
	return 0
}

// parseEVR splits an Arch version string into epoch, pkgver, and optional
// pkgrel following libalpm's parseEVR rules. Leading ASCII digits followed by
// ':' form the epoch (an empty prefix before ':' defaults to "0"); otherwise
// the epoch is "0" and the whole string is the version portion. The last '-'
// in the version portion separates pkgrel.
func parseEVR(s string) (epoch, pkgver, pkgrel string, hasPkgrel bool) {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	if i < len(s) && s[i] == ':' {
		epoch = s[:i]
		if epoch == "" {
			epoch = "0"
		}
		s = s[i+1:]
	} else {
		epoch = "0"
	}

	if dash := strings.LastIndexByte(s, '-'); dash >= 0 {
		return epoch, s[:dash], s[dash+1:], true
	}
	return epoch, s, "", false
}

// rpmvercmp compares two version fragments using libalpm's segment algorithm.
func rpmvercmp(a, b string) int {
	if a == b {
		return 0
	}

	one, two := 0, 0
	ptr1, ptr2 := 0, 0

	for one < len(a) && two < len(b) {
		for one < len(a) && !isAlnum(a[one]) {
			one++
		}
		for two < len(b) && !isAlnum(b[two]) {
			two++
		}

		// If either string ran out, we are finished with the loop.
		if one >= len(a) || two >= len(b) {
			break
		}

		// Different separator run lengths decide the comparison.
		if one-ptr1 != two-ptr2 {
			if one-ptr1 < two-ptr2 {
				return -1
			}
			return 1
		}

		ptr1 = one
		ptr2 = two

		isnum := false
		if isDigit(a[ptr1]) {
			for ptr1 < len(a) && isDigit(a[ptr1]) {
				ptr1++
			}
			for ptr2 < len(b) && isDigit(b[ptr2]) {
				ptr2++
			}
			isnum = true
		} else {
			for ptr1 < len(a) && isAlpha(a[ptr1]) {
				ptr1++
			}
			for ptr2 < len(b) && isAlpha(b[ptr2]) {
				ptr2++
			}
		}

		segA := a[one:ptr1]
		segB := b[two:ptr2]

		// b has no segment of the same type as a.
		if len(segB) == 0 {
			if isnum {
				return 1
			}
			return -1
		}

		if isnum {
			// Strip leading zeroes; compare by significant length then bytes.
			segA = strings.TrimLeft(segA, "0")
			segB = strings.TrimLeft(segB, "0")
			if len(segA) > len(segB) {
				return 1
			}
			if len(segB) > len(segA) {
				return -1
			}
		}

		if segA != segB {
			if segA < segB {
				return -1
			}
			return 1
		}

		one = ptr1
		two = ptr2
	}

	oneDone := one >= len(a)
	twoDone := two >= len(b)
	if oneDone && twoDone {
		return 0
	}

	// libalpm's terminal rule: remaining alphabetic text sorts older than an
	// ended string, while remaining non-alphabetic text (such as a trailing
	// separator) sorts newer.
	if (oneDone && (twoDone || !isAlpha(b[two]))) || (!oneDone && isAlpha(a[one])) {
		return -1
	}
	return 1
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlpha(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }

// ParseConstraint parses a version constraint operand. Supported operators
// are ">=", "<=", ">", "<", and "="; a bare version is treated as equality.
// It returns the operator and the version bound. Bounds use the closed v1
// token grammar [A-Za-z0-9@._+~:-]{1,255}. Empty constraints, missing
// operands, whitespace, non-ASCII or control bytes, characters outside the
// grammar, oversized tokens, extra operator characters, and malformed epoch
// prefixes are rejected.
func ParseConstraint(s string) (op, bound string, err error) {
	if s == "" {
		return "", "", errors.New("empty version constraint")
	}

	switch {
	case strings.HasPrefix(s, ">="):
		op, bound = ">=", s[2:]
	case strings.HasPrefix(s, "<="):
		op, bound = "<=", s[2:]
	case strings.HasPrefix(s, ">"):
		op, bound = ">", s[1:]
	case strings.HasPrefix(s, "<"):
		op, bound = "<", s[1:]
	case strings.HasPrefix(s, "="):
		op, bound = "=", s[1:]
	default:
		op, bound = "=", s
	}

	if bound == "" {
		return "", "", fmt.Errorf("constraint %q has no version operand", s)
	}
	if err := validateVersionToken(bound); err != nil {
		return "", "", fmt.Errorf("invalid constraint %q: %w", s, err)
	}
	return op, bound, nil
}

// CheckConstraint reports whether version satisfies constraint. Constraints
// use the operators ">=", "<=", ">", "<", and "="; a bare version means
// equality. Comparison follows Compare, so a constraint bound that omits
// pkgrel ignores pkgrel on the package version. An error is returned for an
// invalid version or constraint string, including empty inputs.
func CheckConstraint(version, constraint string) (bool, error) {
	if err := validateVersionToken(version); err != nil {
		return false, fmt.Errorf("invalid version %q: %w", version, err)
	}
	op, bound, err := ParseConstraint(constraint)
	if err != nil {
		return false, err
	}

	cmp := Compare(version, bound)
	switch op {
	case "=":
		return cmp == 0, nil
	case ">=":
		return cmp >= 0, nil
	case "<=":
		return cmp <= 0, nil
	case ">":
		return cmp > 0, nil
	case "<":
		return cmp < 0, nil
	default:
		// ParseConstraint only produces the operators above.
		return false, fmt.Errorf("unsupported constraint operator %q", op)
	}
}

// maxVersionTokenLen is the v1 bound for version and constraint operands.
const maxVersionTokenLen = 255

// validateVersionToken enforces the closed v1 version token grammar
// [A-Za-z0-9@._+~:-]{1,255} and validates any epoch prefix strictly.
func validateVersionToken(v string) error {
	if v == "" {
		return errors.New("empty version")
	}
	if len(v) > maxVersionTokenLen {
		return fmt.Errorf("version exceeds %d bytes", maxVersionTokenLen)
	}
	for i := 0; i < len(v); i++ {
		if !isVersionTokenChar(v[i]) {
			return fmt.Errorf("invalid character %q at byte %d", v[i], i)
		}
	}

	if colon := strings.IndexByte(v, ':'); colon >= 0 {
		if colon == 0 {
			return errors.New("empty epoch prefix")
		}
		for i := 0; i < colon; i++ {
			if !isDigit(v[i]) {
				return errors.New("non-numeric epoch prefix")
			}
		}
		if strings.IndexByte(v[colon+1:], ':') >= 0 {
			return errors.New("multiple ':' in version")
		}
	}
	return nil
}

// isVersionTokenChar reports whether c is allowed by the closed v1 version
// token grammar [A-Za-z0-9@._+~:-].
func isVersionTokenChar(c byte) bool {
	if isAlnum(c) {
		return true
	}
	switch c {
	case '@', '.', '_', '+', '~', ':', '-':
		return true
	default:
		return false
	}
}
