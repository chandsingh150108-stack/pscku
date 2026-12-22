package external

import "testing"

// TestGo123BracketHostValidation locks in bracket-host validation that does not
// depend on the version of net/url. Go 1.23 url.Parse accepts invalid bracketed
// literals such as "[v1.fe80::]" and bracketed IPv4 addresses, so the manifest
// validator must enforce IPv6 syntax itself on every toolchain.
func TestGo123BracketHostValidation(t *testing.T) {
	valid := []string{
		"https://[2001:db8::1]/x",
		"https://[::1]/x",
		"https://[2001:db8::1]:8443/x",
		"https://[::1]:65535/x",
		"https://[fe80::1]/x",
		"https://[2001:0db8:0000:0000:0000:0000:0000:0001]/x",
		"https://[::ffff:192.0.2.1]/x",
	}
	for _, rawURL := range valid {
		rawURL := rawURL
		t.Run("valid "+rawURL, func(t *testing.T) {
			if err := ValidatePackageURLReference(rawURL); err != nil {
				t.Fatalf("ValidatePackageURLReference(%q) error = %v; want nil", rawURL, err)
			}
		})
	}

	invalid := []string{
		"https://[v1.fe80::]/x",
		"https://[127.0.0.1]/x",
		"https://[192.0.2.1]:443/x",
		"https://[]/x",
		"https://[::1/x",
		"https://[2001:db8::1/x",
		"https://[2001:db8:::1]/x",
		"https://[2001:db8::1::2]/x",
		"https://[2001:db8::g]/x",
		"https://[::1%25lo]/x",
		"https://[fe80::1%25eth0]/x",
		"https://[::1]]/x",
		"https://[::1]x/y",
		"https://[::1]:/x",
		"https://[::1]:bad/x",
		"https://[::1]:0/x",
		"https://[::1]:65536/x",
	}
	for _, rawURL := range invalid {
		rawURL := rawURL
		t.Run("invalid "+rawURL, func(t *testing.T) {
			if err := ValidatePackageURLReference(rawURL); err == nil {
				t.Fatalf("ValidatePackageURLReference(%q) error = nil; want error", rawURL)
			}
		})
	}
}
