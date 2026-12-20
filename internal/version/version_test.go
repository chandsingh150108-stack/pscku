package version

import (
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	tests := []struct {
		name string
		a    string
		b    string
		want int
	}{
		{"equal identical", "1.0-1", "1.0-1", 0},
		{"alpha segments lexicographic", "1.0a", "1.0b", -1},
		{"remaining alpha sorts older", "1.0rc", "1.0", -1},
		{"extra dot alpha sorts newer", "1.0", "1.0.a", -1},
		{"alpha vs numeric", "1.0.a", "1.0.1", -1},
		{"extra numeric segment newer", "1", "1.0", -1},
		{"separator characters interchangeable", "2.0", "2_0", 0},
		{"plus is separator", "1.0+1", "1.0.1", 0},
		{"longer separator run newer", "2.0", "2..0", -1},
		{"longer separator run newer mirrored", "2___a", "2_a", 1},
		{"leading zeroes in numeric segment", "1.01", "1.1", 0},
		{"uppercase sorts before lowercase", "1.0a", "1.0A", 1},
		{"tilde is ordinary separator", "1.0~rc1", "1.0", 1},
		{"alpha suffix older", "1.0rc1", "1.0", -1},
		{"alpha suffix vs extra segment", "1a", "1.0", -1},
		{"ended version newer than alpha suffix", "1", "1a", 1},
		{"missing pkgrel ignored", "1.0-1", "1.0", 0},
		{"pkgrel compared when both present", "1.5-1", "1.5-2", -1},
		{"missing pkgrel on first ignored", "1.5", "1.5-2", 0},
		{"pkgrel subrelease newer", "1.0-1", "1.0-1.1", -1},
		{"pkgrel numeric ordering", "1.0-1.1", "1.0-1.10", -1},
		{"pkgrel leading zeroes", "1.0-1.01", "1.0-1.1", 0},
		{"pkgver dominates pkgrel", "1.0a-2", "1.0-1", -1},
		{"epoch dominates pkgver", "1:1.0", "0:1.1", 1},
		{"epoch manpage example", "2:1.0-1", "1:3.6-1", 1},
		{"explicit zero epoch equals missing", "0:1.0", "1.0", 0},
		{"epoch leading zeroes", "01:1.0", "1:1.0", 0},
		{"empty epoch prefix treated as zero", ":1.0", "0:1.0", 0},
		{"arbitrarily long epoch", "123456789012345678901234567890:1", "123456789012345678901234567891:1", -1},
		{"non-epoch colon is separator", "1.0:2", "1.0.2", 0},
		{"trailing separator sorts newer", "1.0.", "1.0", 1},
		{"leading separator sorts newer", ".1", "1", 1},
		{"empty release ignored when other lacks release", "1.0-", "1.0", 0},
		{"empty release sorts below zero release", "1.0-", "1.0-0", -1},
		{"alpha release older than numeric release", "1.0-rc1", "1.0-1", -1},
		{"empty input versus numeric", "", "1", -1},
		{"empty input versus alpha", "", "a", 1},
		{"epoch removal prevents upgrade", "1:1.0-1", "2.0-1", 1},
		{"long numeric segments no overflow", "1.9999999999999999999999999999999999999999", "1.10000000000000000000000000000000000000000", -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Compare(tt.a, tt.b); got != tt.want {
				t.Fatalf("Compare(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
			if got := Compare(tt.b, tt.a); got != -tt.want {
				t.Fatalf("antisymmetry: Compare(%q, %q) = %d, want %d", tt.b, tt.a, got, -tt.want)
			}
		})
	}
}

func TestParseConstraint(t *testing.T) {
	valid := []struct {
		in      string
		wantOp  string
		wantVer string
	}{
		{"1.0", "=", "1.0"},
		{"=1.0", "=", "1.0"},
		{">=1.0", ">=", "1.0"},
		{"<=1.0", "<=", "1.0"},
		{">1.0", ">", "1.0"},
		{"<1.0", "<", "1.0"},
		{">=1:2.0-1", ">=", "1:2.0-1"},
		{"=1.0~rc1", "=", "1.0~rc1"},
		{">=1.0_a+b", ">=", "1.0_a+b"},
		{"<2_0", "<", "2_0"},
		{"=12:user@host-1.0+git~rc_2-3", "=", "12:user@host-1.0+git~rc_2-3"},
		{"=" + strings.Repeat("a", 255), "=", strings.Repeat("a", 255)},
	}
	for _, tt := range valid {
		op, ver, err := ParseConstraint(tt.in)
		if err != nil {
			t.Errorf("ParseConstraint(%q) unexpected error: %v", tt.in, err)
			continue
		}
		if op != tt.wantOp || ver != tt.wantVer {
			t.Errorf("ParseConstraint(%q) = (%q, %q), want (%q, %q)", tt.in, op, ver, tt.wantOp, tt.wantVer)
		}
	}

	invalid := []string{
		"",
		">=",
		"<=",
		">",
		"<",
		"=",
		"1.0 beta",
		" >=1.0",
		">=1.0 ",
		"=>1.0",
		"=<1.0",
		"==1.0",
		">>1.0",
		">>=1.0",
		"1.0<2.0",
		":1.0",
		"abc:1.0",
		"1:1.0:2",
		"1.0:2",
		"1.0\x00",
		"1.0\x7f",
		"1.0\xff",
		"1.0\n",
		"1.0\t",
		">=1.0;rm",
		">=/1.0",
		">=1.0$",
		`>=1.0\`,
		">=1.0'",
		`>=1.0"`,
		">=1.0!",
		">=1.0#",
		">=1.0%",
		">=1.0&",
		">=1.0*",
		">=1.0(",
		">=1.0)",
		">=1.0[",
		">=1.0]",
		">=1.0{",
		">=1.0}",
		">=1.0|",
		">=1.0`",
		strings.Repeat("a", 256),
		"=" + strings.Repeat("a", 256),
	}
	for _, in := range invalid {
		if op, ver, err := ParseConstraint(in); err == nil {
			t.Errorf("ParseConstraint(%q) = (%q, %q), want error", in, op, ver)
		}
	}
}

func TestCheckConstraint(t *testing.T) {
	tests := []struct {
		name       string
		version    string
		constraint string
		want       bool
	}{
		{"bare equality", "1.5-2", "1.5", true},
		{"bare equality ignored pkgrel", "1.5-2", "1.5", true},
		{"explicit equality", "1.5-2", "=1.5", true},
		{"explicit equality differs pkgrel", "1.5-2", "=1.5-1", false},
		{"greater than with omitted pkgrel is false on equality", "1.5-2", ">1.5", false},
		{"greater or equal omitted pkgrel", "1.5-2", ">=1.5", true},
		{"greater than both pkgrel", "1.5-2", ">1.5-1", true},
		{"greater than same pkgrel", "1.5-2", ">1.5-2", false},
		{"less or equal same version", "1.5-2", "<=1.5-2", true},
		{"less than older", "1.4-1", "<1.5", true},
		{"less than newer is false", "1.6-1", "<1.5", false},
		{"higher epoch satisfies greater", "1:1.0-1", ">=1.0", true},
		{"constraint epoch defaults zero", "1:1.0-1", "=1.0", false},
		{"explicit epoch matches", "1:1.0-1", "=1:1.0", true},
		{"explicit zero epoch matches missing", "1.0-1", "=0:1.0-1", true},
		{"epoch leading zeroes", "1:1.0-1", "=01:1.0-1", true},
		{"numeric leading zeroes", "1.01-1", "=1.1", true},
		{"separator equivalence underscore dot", "2_0-1", "=2.0", true},
		{"pkgrel subrelease greater", "1.0-1.1", ">1.0-1", true},
		{"pkgrel subrelease equality", "1.0-1.1", "=1.0-1.0", false},
		{"alpha pkgver older", "1.0a-1", "<1.0-1", true},
		{"tilde is not prerelease", "1.0~rc1-1", ">1.0-1", true},
		{"uppercase older", "1.0A-1", "<1.0a-1", true},
		{"greater than equal false", "2.0-1", ">2.0-1", false},
		{"less than equal false", "2.0-1", "<2.0-1", false},
		{"bare older false", "1.0", "2.0", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CheckConstraint(tt.version, tt.constraint)
			if err != nil {
				t.Fatalf("CheckConstraint(%q, %q) unexpected error: %v", tt.version, tt.constraint, err)
			}
			if got != tt.want {
				t.Fatalf("CheckConstraint(%q, %q) = %v, want %v", tt.version, tt.constraint, got, tt.want)
			}
		})
	}
}

func TestCheckConstraintErrors(t *testing.T) {
	tests := []struct {
		name       string
		version    string
		constraint string
	}{
		{"empty version", "", ">=1.0"},
		{"empty constraint", "1.0", ""},
		{"missing bound", "1.0", ">="},
		{"invalid extra operator", "1.0", ">=1.0<2.0"},
		{"whitespace in constraint", "1.0", ">= 1.0"},
		{"whitespace in version", "1.0 ", ">=1.0"},
		{"non-ascii version", "1.0é", ">=1.0"},
		{"non-ascii constraint", "1.0", ">=1.0é"},
		{"bad epoch prefix", "1.0", "abc:1.0"},
		{"empty epoch prefix", "1.0", ":1.0"},
		{"control character", "1.0", ">=1.0\n"},
		{"non-leading colon", "1.0", ">=1.0:2"},
		{"disallowed version character", "1.0;rm", ">=1.0"},
		{"disallowed constraint character", "1.0", ">=1.0$"},
		{"oversized version", strings.Repeat("a", 256), ">=1.0"},
		{"oversized constraint", "1.0", ">=" + strings.Repeat("a", 256)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := CheckConstraint(tt.version, tt.constraint); err == nil {
				t.Fatalf("CheckConstraint(%q, %q) = %v, want error", tt.version, tt.constraint, got)
			}
		})
	}
}

func TestParseEVR(t *testing.T) {
	tests := []struct {
		in        string
		epoch     string
		pkgver    string
		pkgrel    string
		hasPkgrel bool
	}{
		{"1.0", "0", "1.0", "", false},
		{"1.0-2", "0", "1.0", "2", true},
		{"1:1.0-2", "1", "1.0", "2", true},
		{"01:1.0", "01", "1.0", "", false},
		{":1.0", "0", "1.0", "", false},
		{"1.0-", "0", "1.0", "", true},
		{"1.0-a-b", "0", "1.0-a", "b", true},
		{"1.0:2", "0", "1.0:2", "", false},
	}
	for _, tt := range tests {
		epoch, pkgver, pkgrel, hasPkgrel := parseEVR(tt.in)
		if epoch != tt.epoch || pkgver != tt.pkgver || pkgrel != tt.pkgrel || hasPkgrel != tt.hasPkgrel {
			t.Errorf("parseEVR(%q) = (%q, %q, %q, %v), want (%q, %q, %q, %v)",
				tt.in, epoch, pkgver, pkgrel, hasPkgrel,
				tt.epoch, tt.pkgver, tt.pkgrel, tt.hasPkgrel)
		}
	}
}
