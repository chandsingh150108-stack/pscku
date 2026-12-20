package externalsource

import (
	"errors"
	"strings"
	"testing"
	"time"

	"pscku/internal/external"
)

func testLimits() external.Limits {
	return external.Limits{
		ManifestBytes:   1 << 20,
		SignatureBytes:  1 << 16,
		MaxPackages:     1024,
		MaxPackageBytes: 1 << 30,
	}
}

func validSource() Source {
	return Source{
		ID:             "example",
		Location:       "https://example.invalid/path/manifest.json",
		Fingerprints:   []string{strings.Repeat("AB", 20)},
		AllowedOrigins: []string{"https://cdn.example.net"},
		Limits:         testLimits(),
		StatePath:      "/home/test/.local/state/pscku/v1/sources/example.json",
		KeyringDir:     "/home/test/.local/state/pscku/v1/keyrings/example",
	}
}

func TestValidateAndNormalizeSource(t *testing.T) {
	src := validSource()
	src.Fingerprints = []string{strings.Repeat("ab", 20)}
	src.AllowedOrigins = []string{"https://CDN.Example:443", "https://other.example:8443"}
	if err := ValidateSource(src); err != nil {
		t.Fatalf("ValidateSource(valid) error = %v", err)
	}
	norm, err := NormalizeSource(src)
	if err != nil {
		t.Fatalf("NormalizeSource(valid) error = %v", err)
	}
	if norm.Fingerprints[0] != strings.Repeat("AB", 20) {
		t.Fatalf("Fingerprints = %v, want uppercase", norm.Fingerprints)
	}
	if norm.AllowedOrigins[0] != "https://cdn.example" || norm.AllowedOrigins[1] != "https://other.example:8443" {
		t.Fatalf("AllowedOrigins = %v", norm.AllowedOrigins)
	}

	src64 := validSource()
	src64.Fingerprints = []string{strings.Repeat("cd", 32)}
	if err := ValidateSource(src64); err != nil {
		t.Fatalf("64-hex fingerprint rejected: %v", err)
	}

	srcLocal := validSource()
	srcLocal.Location = "/srv/pscku/source"
	srcLocal.AllowedOrigins = nil
	normLocal, err := NormalizeSource(srcLocal)
	if err != nil {
		t.Fatalf("local source rejected: %v", err)
	}
	if normLocal.AllowedOrigins == nil || len(normLocal.AllowedOrigins) != 0 {
		t.Fatalf("nil AllowedOrigins normalized to %#v, want empty non-nil", normLocal.AllowedOrigins)
	}
}

func TestValidateSourceRejectsInvalid(t *testing.T) {
	tooManyFPs := make([]string, MaxFingerprints+1)
	for i := range tooManyFPs {
		// Distinct 40-hex values are not needed for the count bound; use a
		// malformed value on the last entry only if count were accepted.
		tooManyFPs[i] = strings.Repeat("A", 40)
	}
	cases := []struct {
		name string
		mod  func(*Source)
	}{
		{"empty id", func(s *Source) { s.ID = "" }},
		{"uppercase id", func(s *Source) { s.ID = "Example" }},
		{"dash first id", func(s *Source) { s.ID = "-example" }},
		{"long id", func(s *Source) { s.ID = strings.Repeat("a", 33) }},
		{"reserved official", func(s *Source) { s.ID = "official" }},
		{"reserved external", func(s *Source) { s.ID = "external" }},
		{"reserved aur", func(s *Source) { s.ID = "aur" }},
		{"reserved local", func(s *Source) { s.ID = "local" }},
		{"http location", func(s *Source) { s.Location = "http://example.invalid/manifest.json" }},
		{"relative location", func(s *Source) { s.Location = "relative/path" }},
		{"root local location", func(s *Source) { s.Location = "/" }},
		{"local traversal", func(s *Source) { s.Location = "/srv/../etc" }},
		{"query location", func(s *Source) { s.Location = "https://example.invalid/m.json?x=1" }},
		{"manifest bytes zero", func(s *Source) { s.Limits.ManifestBytes = 0 }},
		{"signature bytes negative", func(s *Source) { s.Limits.SignatureBytes = -1 }},
		{"max packages zero", func(s *Source) { s.Limits.MaxPackages = 0 }},
		{"max package bytes zero", func(s *Source) { s.Limits.MaxPackageBytes = 0 }},
		{"limits over cap", func(s *Source) { s.Limits.ManifestBytes = 1 << 60 }},
		{"no fingerprints", func(s *Source) { s.Fingerprints = nil }},
		{"too many fingerprints", func(s *Source) { s.Fingerprints = tooManyFPs }},
		{"short 39 fingerprint", func(s *Source) { s.Fingerprints = []string{strings.Repeat("A", 39)} }},
		{"odd 41 fingerprint", func(s *Source) { s.Fingerprints = []string{strings.Repeat("A", 41)} }},
		{"nonhex fingerprint", func(s *Source) { s.Fingerprints = []string{strings.Repeat("G", 40)} }},
		{"duplicate fingerprint case", func(s *Source) {
			s.Fingerprints = []string{strings.Repeat("ab", 20), strings.Repeat("AB", 20)}
		}},
		{"origin plain http", func(s *Source) { s.AllowedOrigins = []string{"http://cdn.example"} }},
		{"origin with path", func(s *Source) { s.AllowedOrigins = []string{"https://cdn.example/path"} }},
		{"origin trailing slash", func(s *Source) { s.AllowedOrigins = []string{"https://cdn.example/"} }},
		{"origin userinfo", func(s *Source) { s.AllowedOrigins = []string{"https://user@cdn.example"} }},
		{"origin query", func(s *Source) { s.AllowedOrigins = []string{"https://cdn.example?x"} }},
		{"origin fragment", func(s *Source) { s.AllowedOrigins = []string{"https://cdn.example#x"} }},
		{"origin port zero", func(s *Source) { s.AllowedOrigins = []string{"https://cdn.example:0"} }},
		{"origin port too high", func(s *Source) { s.AllowedOrigins = []string{"https://cdn.example:70000"} }},
		{"origin bad host underscore", func(s *Source) { s.AllowedOrigins = []string{"https://bad_host.example"} }},
		{"origin bad host hyphen", func(s *Source) { s.AllowedOrigins = []string{"https://-bad.example"} }},
		{"origin duplicate canonical", func(s *Source) {
			s.AllowedOrigins = []string{"https://cdn.example:443", "https://CDN.Example"}
		}},
		{"state path empty", func(s *Source) { s.StatePath = "" }},
		{"state path relative", func(s *Source) { s.StatePath = "state/example.json" }},
		{"state path root", func(s *Source) { s.StatePath = "/" }},
		{"state path not clean", func(s *Source) { s.StatePath = "/a/../b.json" }},
		{"state path trailing slash", func(s *Source) { s.StatePath = "/a/b/" }},
		{"state path control", func(s *Source) { s.StatePath = "/a/b\x00.json" }},
		{"state path backslash", func(s *Source) { s.StatePath = "/a\\b.json" }},
		{"keyring dir relative", func(s *Source) { s.KeyringDir = "keyrings/example" }},
		{"keyring dir root", func(s *Source) { s.KeyringDir = "/" }},
		{"keyring dir dot", func(s *Source) { s.KeyringDir = "/a/./b" }},
		{"keyring dir control", func(s *Source) { s.KeyringDir = "/a/\tb" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := validSource()
			tc.mod(&src)
			err := ValidateSource(src)
			if err == nil {
				t.Fatalf("ValidateSource() = nil, want error")
			}
			if CodeOf(err) != CodeSourceUnavailable {
				t.Fatalf("CodeOf(err) = %q, want %q", CodeOf(err), CodeSourceUnavailable)
			}
			if _, nerr := NormalizeSource(src); nerr == nil {
				t.Fatalf("NormalizeSource() = nil error, want error")
			}
		})
	}
}

func TestConfigFingerprintDeterministic(t *testing.T) {
	a := validSource()
	a.Fingerprints = []string{strings.Repeat("ab", 20)}
	a.AllowedOrigins = []string{"https://CDN.Example:443", "https://second.example"}

	b := validSource()
	b.Fingerprints = []string{strings.Repeat("AB", 20)}
	b.AllowedOrigins = []string{"https://second.example", "https://cdn.example"}

	fpA, err := ConfigFingerprint(a)
	if err != nil {
		t.Fatalf("ConfigFingerprint(a) error = %v", err)
	}
	fpB, err := ConfigFingerprint(b)
	if err != nil {
		t.Fatalf("ConfigFingerprint(b) error = %v", err)
	}
	if fpA != fpB {
		t.Fatalf("fingerprints differ for equivalent configs: %q vs %q", fpA, fpB)
	}
	if err := ValidateConfigFingerprint(fpA); err != nil {
		t.Fatalf("ValidateConfigFingerprint(%q) error = %v", fpA, err)
	}
	again, _ := ConfigFingerprint(a)
	if again != fpA {
		t.Fatalf("ConfigFingerprint not deterministic: %q vs %q", again, fpA)
	}

	mutations := []struct {
		name string
		mod  func(*Source)
	}{
		{"location", func(s *Source) { s.Location = "https://example.invalid/other/manifest.json" }},
		{"port", func(s *Source) { s.Location = "https://example.invalid:8443/path/manifest.json" }},
		{"fingerprint", func(s *Source) { s.Fingerprints = []string{strings.Repeat("AB", 32)} }},
		{"allowed origin", func(s *Source) { s.AllowedOrigins = []string{"https://other.example"} }},
		{"manifest bytes limit", func(s *Source) { s.Limits.ManifestBytes = 2 << 20 }},
		{"signature bytes limit", func(s *Source) { s.Limits.SignatureBytes = 2 << 16 }},
		{"max packages limit", func(s *Source) { s.Limits.MaxPackages = 2048 }},
		{"max package bytes limit", func(s *Source) { s.Limits.MaxPackageBytes = 2 << 30 }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			m := validSource()
			tc.mod(&m)
			fp, err := ConfigFingerprint(m)
			if err != nil {
				t.Fatalf("ConfigFingerprint error = %v", err)
			}
			if fp == fpA {
				t.Fatalf("fingerprint did not change for %s", tc.name)
			}
		})
	}

	invalid := validSource()
	invalid.ID = "Official"
	if _, err := ConfigFingerprint(invalid); err == nil {
		t.Fatalf("ConfigFingerprint(invalid) = nil error, want error")
	}
	invalidFP := []string{
		"",
		strings.Repeat("A", 64),
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("g", 64),
	}
	for _, fp := range invalidFP {
		if err := ValidateConfigFingerprint(fp); err == nil {
			t.Fatalf("ValidateConfigFingerprint(%q) = nil, want error", fp)
		}
	}
}

func TestErrorSafetyAndAvailability(t *testing.T) {
	cause := errors.New("secret-cause https://user:pass@host/path")
	e := &Error{
		Code:       CodeVerificationFailed,
		Diagnostic: DiagnosticManifestRollback,
		Message:    "manifest\nrollback\tSECRET",
		SourceID:   "example",
		Stage:      StageVerify,
		Err:        cause,
		Details:    map[string]any{"url": "https://secret.example"},
	}
	msg := e.Error()
	if strings.Contains(msg, "secret-cause") || strings.Contains(msg, "user:pass") || strings.Contains(msg, "https://") {
		t.Fatalf("Error() leaked cause/details: %q", msg)
	}
	if strings.ContainsAny(msg, "\n\r\t") {
		t.Fatalf("Error() contains control characters: %q", msg)
	}
	if !strings.Contains(msg, CodeVerificationFailed) || !strings.Contains(msg, "example") {
		t.Fatalf("Error() missing canonical fields: %q", msg)
	}
	if !errors.Is(e, cause) {
		t.Fatalf("errors.Is(err, cause) = false")
	}
	var got *Error
	if !errors.As(e, &got) || got != e {
		t.Fatalf("errors.As failed")
	}
	if CodeOf(e) != CodeVerificationFailed || DiagnosticOf(e) != DiagnosticManifestRollback {
		t.Fatalf("CodeOf/DiagnosticOf mismatch")
	}
	if _, ok := AsError(e); !ok {
		t.Fatalf("AsError failed")
	}
	if CodeOf(nil) != "" || CodeOf(cause) != "" {
		t.Fatalf("CodeOf(untyped) should be empty")
	}

	if IsAvailability(nil) || IsAvailability(cause) || IsAvailability(errors.New("x")) {
		t.Fatalf("unrelated errors classified as availability")
	}
	if !IsAvailability(WrapAvailability(cause)) {
		t.Fatalf("WrapAvailability not classified")
	}
	wrapped := WrapAvailability(cause)
	if !errors.Is(wrapped, cause) || !errors.Is(wrapped, ErrAvailability) {
		t.Fatalf("availability wrapper does not unwrap to cause/sentinel")
	}
	if strings.Contains(wrapped.Error(), "secret-cause") {
		t.Fatalf("availability Error() leaked cause: %q", wrapped.Error())
	}
	if already := WrapAvailability(wrapped); already != wrapped {
		t.Fatalf("WrapAvailability did not preserve already wrapped error")
	}
	if !IsAvailability(WrapAvailability(nil)) {
		t.Fatalf("WrapAvailability(nil) is not availability sentinel")
	}
	var nilErr *Error
	if nilErr.Error() == "" {
		t.Fatalf("nil Error() returned empty")
	}
}

func TestCloneSnapshot(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	snap := &Snapshot{
		SourceID: "example",
		Revision: 7,
		Packages: []external.Package{{Name: "pkg", URL: "pkgs/pkg.pkg.tar.zst"}},
	}
	cp := CloneSnapshot(snap)
	cp.Packages[0].Name = "mutated"
	if snap.Packages[0].Name != "pkg" {
		t.Fatalf("CloneSnapshot aliased Packages slice")
	}
	if CloneSnapshot(nil) != nil {
		t.Fatalf("CloneSnapshot(nil) != nil")
	}
	_ = now
}
