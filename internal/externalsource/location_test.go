package externalsource

import (
	"strings"
	"testing"

	"pscku/internal/external"
)

func pkgWithURL(raw string) external.Package {
	return external.Package{
		Name:     "example",
		Version:  "1.0-1",
		Arch:     "x86_64",
		Filename: "example-1.0-1-x86_64.pkg.tar.zst",
		URL:      raw,
		SHA256:   strings.Repeat("ab", 32),
		Size:     10,
	}
}

func TestClassifyLocation(t *testing.T) {
	valid := []struct {
		name string
		raw  string
		want Location
	}{
		{
			name: "remote canonicalized origin and default port",
			raw:  "https://Example.COM:443/dir/manifest.json",
			want: Location{
				Kind:         LocationRemoteHTTPS,
				Root:         "https://example.com",
				ManifestRef:  "https://example.com/dir/manifest.json",
				SignatureRef: "https://example.com/dir/manifest.json.sig",
			},
		},
		{
			name: "remote nondefault port",
			raw:  "https://host.example:8443/a/b.json",
			want: Location{
				Kind:         LocationRemoteHTTPS,
				Root:         "https://host.example:8443",
				ManifestRef:  "https://host.example:8443/a/b.json",
				SignatureRef: "https://host.example:8443/a/b.json.sig",
			},
		},
		{
			name: "remote ipv6",
			raw:  "https://[2001:DB8::1]:443/m.json",
			want: Location{
				Kind:         LocationRemoteHTTPS,
				Root:         "https://[2001:db8::1]",
				ManifestRef:  "https://[2001:db8::1]/m.json",
				SignatureRef: "https://[2001:db8::1]/m.json.sig",
			},
		},
		{
			name: "remote root path file",
			raw:  "https://host.example/manifest.json",
			want: Location{
				Kind:         LocationRemoteHTTPS,
				Root:         "https://host.example",
				ManifestRef:  "https://host.example/manifest.json",
				SignatureRef: "https://host.example/manifest.json.sig",
			},
		},
		{
			name: "local directory",
			raw:  "/srv/pscku/example",
			want: Location{
				Kind:         LocationLocalDir,
				Root:         "/srv/pscku/example",
				ManifestRef:  "manifest.json",
				SignatureRef: "manifest.json.sig",
			},
		},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ClassifyLocation(tc.raw)
			if err != nil {
				t.Fatalf("ClassifyLocation(%q) error = %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("ClassifyLocation(%q) = %+v, want %+v", tc.raw, got, tc.want)
			}
		})
	}

	invalid := []string{
		"",
		" https://host.example/m.json",
		"relative/path",
		"http://host.example/m.json",
		"file:///tmp/m.json",
		"https://host.example",
		"https://host.example/",
		"https://host.example//m.json",
		"https://host.example/dir/",
		"https://host.example/./m.json",
		"https://host.example/a/../m.json",
		"https://host.example/m.json?x=1",
		"https://host.example/m.json#frag",
		"https://user@host.example/m.json",
		"https://user:pass@host.example/m.json",
		"https://host.example/%2e%2e/m.json",
		"https://host.example/a%2fb.json",
		"https://host.example/a%5Cb.json",
		"https://host.example/a%00b.json",
		"https://host.example/a\\b/m.json",
		"https://host.example/a\tb/m.json",
		"https://host.example:/m.json",
		"https://host.example:0/m.json",
		"https://host.example:99999/m.json",
		"https://bad_host.example/m.json",
		"https://-bad.example/m.json",
		"https://[::1/m.json",
		"https://[2001:db8::zz]/m.json",
		"https://[fe80::1%25eth0]/m.json",
		"/",
		"//server/share",
		"/a//b",
		"/a/./b",
		"/a/../b",
		"/a/",
		"/a\\b",
		"/a\x01b",
		"/a\x00b",
		"/a/\x7fb",
	}
	for _, raw := range invalid {
		t.Run("invalid "+raw, func(t *testing.T) {
			if got, err := ClassifyLocation(raw); err == nil {
				t.Fatalf("ClassifyLocation(%q) = %+v, nil; want error", raw, got)
			}
		})
	}
}

func TestValidatePackageLocationsRemote(t *testing.T) {
	loc, err := ClassifyLocation("https://host.example/dir/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{"https://CDN.Example:443"}

	validURLs := []string{
		"packages/example-1.0-1-x86_64.pkg.tar.zst",
		"example-1.0-1-x86_64.pkg.tar.zst",
		"nested/deeper/pkg.pkg.tar.zst",
		"https://host.example/pkg.pkg.tar.zst",
		"https://host.example:443/pkg.pkg.tar.zst",
		"https://HOST.example/a/b/pkg.pkg.tar.zst",
		"https://cdn.example/pkg.pkg.tar.zst",
		"https://cdn.example:443/pkg.pkg.tar.zst",
		"https://CDN.Example:443/pkg.pkg.tar.zst",
	}
	for _, u := range validURLs {
		t.Run("valid "+u, func(t *testing.T) {
			if err := ValidatePackageLocations(loc, []external.Package{pkgWithURL(u)}, allowed); err != nil {
				t.Fatalf("ValidatePackageLocations(%q) error = %v", u, err)
			}
		})
	}
	if err := ValidatePackageLocations(loc, nil, allowed); err != nil {
		t.Fatalf("ValidatePackageLocations(empty) error = %v", err)
	}

	invalidURLs := []string{
		"../escape.pkg.tar.zst",
		"a/../b.pkg.tar.zst",
		"a/./b.pkg.tar.zst",
		"./b.pkg.tar.zst",
		"/absolute.pkg.tar.zst",
		"//other.example/x.pkg.tar.zst",
		"https://other.example/x.pkg.tar.zst",
		"https://host.example.evil/x.pkg.tar.zst",
		"https://sub.host.example/x.pkg.tar.zst",
		"https://host.example:8443/x.pkg.tar.zst",
		"https://cdn.example.evil/x.pkg.tar.zst",
		"https://cdn.example:8443/x.pkg.tar.zst",
		"https://cdn.example/",
		"https://cdn.example/a//b.pkg.tar.zst",
		"https://cdn.example/a/../x.pkg.tar.zst",
		"https://user@host.example/x.pkg.tar.zst",
		"https://host.example/x.pkg.tar.zst?y=1",
		"https://host.example/x.pkg.tar.zst#frag",
		"https://host.example:0/x.pkg.tar.zst",
		"https://bad_host.example/x.pkg.tar.zst",
		"http://host.example/x.pkg.tar.zst",
		"file:///x.pkg.tar.zst",
		"packages/%2e%2e/x.pkg.tar.zst",
		"packages%2fx.pkg.tar.zst",
		"packages%5cx.pkg.tar.zst",
		"packages/x%00y.pkg.tar.zst",
		"packages\\x.pkg.tar.zst",
		"packages/x?y=1",
		"packages/x#frag",
		"packages/",
		"packages//x.pkg.tar.zst",
		"packages/x.pkg.tar.zst\x00",
	}
	for _, u := range invalidURLs {
		t.Run("invalid "+u, func(t *testing.T) {
			if err := ValidatePackageLocations(loc, []external.Package{pkgWithURL(u)}, allowed); err == nil {
				t.Fatalf("ValidatePackageLocations(%q) = nil, want error", u)
			}
		})
	}

	if err := ValidatePackageLocations(loc, []external.Package{pkgWithURL("x.pkg.tar.zst")}, []string{"http://bad.example"}); err == nil {
		t.Fatalf("invalid allowed origin accepted")
	}
	if err := ValidatePackageLocations(Location{}, []external.Package{pkgWithURL("x.pkg.tar.zst")}, nil); err == nil {
		t.Fatalf("zero location accepted")
	}
	badLoc := loc
	badLoc.SignatureRef = "https://host.example/dir/other.sig"
	if err := ValidatePackageLocations(badLoc, nil, nil); err == nil {
		t.Fatalf("mismatched remote signature ref accepted")
	}
}

func TestValidatePackageLocationsLocal(t *testing.T) {
	loc, err := ClassifyLocation("/srv/pscku/source")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{
		"example-1.0-1-x86_64.pkg.tar.zst",
		"packages/example-1.0-1-x86_64.pkg.tar.zst",
		"a/b/c/pkg.pkg.tar.zst",
	} {
		if err := ValidatePackageLocations(loc, []external.Package{pkgWithURL(u)}, nil); err != nil {
			t.Fatalf("ValidatePackageLocations(local %q) error = %v", u, err)
		}
	}
	invalid := []string{
		"/abs.pkg.tar.zst",
		"https://host.example/pkg.pkg.tar.zst",
		"http://host.example/pkg.pkg.tar.zst",
		"file:///tmp/pkg.pkg.tar.zst",
		"//host.example/pkg.pkg.tar.zst",
		"../escape.pkg.tar.zst",
		"a/../b.pkg.tar.zst",
		"a/./b.pkg.tar.zst",
		"./pkg.pkg.tar.zst",
		"pkg.pkg.tar.zst/",
		"a//b.pkg.tar.zst",
		"a\\b.pkg.tar.zst",
		"pkg.pkg.tar.zst?x=1",
		"pkg.pkg.tar.zst#frag",
		"%2e%2e/pkg.pkg.tar.zst",
		"a%2fb.pkg.tar.zst",
		"a%5cb.pkg.tar.zst",
		"a%00b.pkg.tar.zst",
		"",
	}
	for _, u := range invalid {
		t.Run("invalid local "+u, func(t *testing.T) {
			if err := ValidatePackageLocations(loc, []external.Package{pkgWithURL(u)}, nil); err == nil {
				t.Fatalf("ValidatePackageLocations(local %q) = nil, want error", u)
			}
		})
	}
	badLoc := loc
	badLoc.ManifestRef = "other.json"
	if err := ValidatePackageLocations(badLoc, nil, nil); err == nil {
		t.Fatalf("mismatched local refs accepted")
	}
	if err := ValidatePackageLocations(Location{Kind: LocationLocalDir, Root: "/"}, nil, nil); err == nil {
		t.Fatalf("local root / accepted")
	}
}

func TestNormalizeOriginCanonical(t *testing.T) {
	cases := map[string]string{
		"https://Example.COM":       "https://example.com",
		"https://Example.COM:443":   "https://example.com",
		"https://example.com:0443":  "https://example.com",
		"https://example.com:8443":  "https://example.com:8443",
		"https://example.com:08443": "https://example.com:8443",
		"https://[2001:DB8::1]:443": "https://[2001:db8::1]",
		"https://[2001:DB8:0::1]":   "https://[2001:db8::1]",
	}
	for raw, want := range cases {
		got, err := normalizeOrigin(raw)
		if err != nil {
			t.Fatalf("normalizeOrigin(%q) error = %v", raw, err)
		}
		if got != want {
			t.Fatalf("normalizeOrigin(%q) = %q, want %q", raw, got, want)
		}
	}
	for _, raw := range []string{
		"https://example.com/",
		"https://example.com/path",
		"https://example.com:",
		"https://example.com:65536",
		"https://example.com:abc",
		"https://example.com:1:2",
		"https://",
		"http://example.com",
		"https://example.com?x",
		"https://example.com#x",
		"https://user@example.com",
		"https://example..com",
		"https://.example.com",
		"https://example.com.",
		"https://example.com\\",
	} {
		if got, err := normalizeOrigin(raw); err == nil {
			t.Fatalf("normalizeOrigin(%q) = %q, nil; want error", raw, got)
		}
	}
}
