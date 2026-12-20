package redact

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	canaryPassword = "CANARY_PASSWORD_7f3a9c2e1b"
	canaryToken    = "CANARY_TOKEN_42d8e6f0a1"
	canaryKey      = "CANARY_KEY_9c4b2a7d11"
	canaryUser     = "canary-user-6e1d"
	canaryUserPass = "CANARY_USERINFO_PASS_3a9f"
	canaryQuery    = "CANARY_QUERY_SECRET_8b2c"
	canaryFrag     = "CANARY_FRAGMENT_5d7e"
	canaryJWT      = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUllKT1dUIn0.CANARYJWTSIG_4f8a2b"
	canaryPEMBody  = "CANARYPEMBODY_1a2b3c4d5e6f"
	canaryBasic    = "Q0FOQVJZQkFTSUNfM2Y1ZTdk"
)

func mustNotContain(t *testing.T, label, got string, forbidden ...string) {
	t.Helper()
	for _, f := range forbidden {
		if f != "" && strings.Contains(got, f) {
			t.Fatalf("%s leaked forbidden value %q in %q", label, f, got)
		}
	}
}

func mustPreserve(t *testing.T, label, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s = %q, want %q", label, got, want)
	}
}

func TestSecretAssignmentsAndCanaries(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		preserve []string
	}{
		{"password=", "password=" + canaryPassword, []string{"password=", SecretMarker}},
		{"passwd colon", "passwd: " + canaryPassword, []string{"passwd: ", SecretMarker}},
		{"json", `{"user":"alice","password":"` + canaryPassword + `"}`, []string{`"password":"` + SecretMarker + `"`, `"user":"alice"`}},
		{"single quote", "token='" + canaryToken + "'", []string{"token='", SecretMarker}},
		{"flag", "--api-key=" + canaryKey, []string{"--api-key=", SecretMarker}},
		{"camel", "accessToken=" + canaryToken, []string{"accessToken=", SecretMarker}},
		{"x header", "X-Api-Key: " + canaryKey, []string{"X-Api-Key: ", SecretMarker}},
		{"authorization header", "Authorization: Bearer " + canaryToken + "\nnext", []string{"Authorization: ", SecretMarker, `\nnext`}},
		{"proxy auth", "Proxy-Authorization: Basic " + canaryBasic, []string{"Proxy-Authorization: ", SecretMarker}},
		{"cookie", "Cookie: session=canary_cookie_value; theme=dark", []string{"Cookie: ", SecretMarker}},
		{"cookie multiple", "Cookie: foo=CANARY_FIRST_COOKIE; bar=CANARY_SECOND_COOKIE", []string{"Cookie: ", SecretMarker}},
		{"escaped quote", `password="escaped \"quoted\" ` + canaryPassword + `"`, []string{"password=", SecretMarker}},
		{"passphrase spaces", "passphrase: " + canaryPassword + " with spaces", []string{"passphrase: ", SecretMarker}},
		{"key", "key=" + canaryKey, []string{"key=", SecretMarker}},
		{"secret", "client_secret=" + canaryPassword, []string{"client_secret=", SecretMarker}},
		{"dotted", "db.password=" + canaryPassword, []string{"db.password=", SecretMarker}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeText(tc.input)
			mustNotContain(t, tc.name, got, canaryPassword, canaryToken, canaryKey, "canary_cookie_value", "CANARY_FIRST_COOKIE", "CANARY_SECOND_COOKIE")
			for _, want := range tc.preserve {
				if !strings.Contains(got, want) {
					t.Fatalf("%s output %q missing %q", tc.name, got, want)
				}
			}
		})
	}
}

func TestCommonSecretForms(t *testing.T) {
	pem := "before\n-----BEGIN RSA PRIVATE KEY-----\n" + canaryPEMBody + "\n-----END RSA PRIVATE KEY-----\nafter"
	got := SanitizeText(pem)
	mustNotContain(t, "pem", got, canaryPEMBody, "BEGIN RSA PRIVATE KEY")
	if !strings.Contains(got, "before") || !strings.Contains(got, "after") || !strings.Contains(got, SecretMarker) {
		t.Fatalf("pem output = %q", got)
	}

	inputs := []struct {
		name string
		in   string
		bad  string
	}{
		{"bearer", "request used Bearer " + canaryToken + " ok", canaryToken},
		{"basic", "header Basic " + canaryBasic, canaryBasic},
		{"jwt", "jwt=" + canaryJWT, canaryJWT},
		{"jwt bare", "oauth " + canaryJWT + " done", canaryJWT},
		{"github", "token ghp_1234567890abcdefXYZ", "ghp_1234567890abcdefXYZ"},
		{"github pat", "github_pat_1234567890_abcdefXYZ", "github_pat_1234567890_abcdefXYZ"},
		{"gitlab", "glpat-abcdef1234567890", "glpat-abcdef1234567890"},
		{"openai", "sk-canary1234567890abcdef", "sk-canary1234567890abcdef"},
		{"aws", "AKIA1234567890ABCDEF", "AKIA1234567890ABCDEF"},
		{"slack", "xoxb-1234567890-abcdef", "xoxb-1234567890-abcdef"},
		{"npm", "npm_1234567890abcdef", "npm_1234567890abcdef"},
	}
	for _, tc := range inputs {
		t.Run(tc.name, func(t *testing.T) {
			out := SanitizeText(tc.in)
			mustNotContain(t, tc.name, out, tc.bad)
			if !strings.Contains(out, SecretMarker) {
				t.Fatalf("expected marker, got %q", out)
			}
		})
	}
}

func TestURLSanitization(t *testing.T) {
	raw := "https://" + canaryUser + ":" + canaryUserPass + "@mirror.example.invalid/repo/os/x86_64/pkg.pkg.tar.zst?token=" + canaryQuery + "&X-Amz-Signature=deadbeef#" + canaryFrag
	got := SanitizeURL(raw)
	mustNotContain(t, "url", got, canaryUser, canaryUserPass, canaryQuery, canaryFrag, "token=", "X-Amz-Signature", "#")
	mustPreserve(t, "url preserved", got, "https://mirror.example.invalid/repo/os/x86_64/pkg.pkg.tar.zst")

	// Non-secret URL preserved.
	clean := "https://mirror.example.invalid/repo/os/x86_64/pkg.pkg.tar.zst"
	mustPreserve(t, "clean url", SanitizeURL(clean), clean)

	// Embedded URL in free text.
	text := "download from " + raw + "," + canaryUserPass + " and retry"
	out := SanitizeText(text)
	mustNotContain(t, "embedded url", out, canaryUser, canaryUserPass, canaryQuery, canaryFrag)
	if !strings.Contains(out, "https://mirror.example.invalid/repo/os/x86_64/pkg.pkg.tar.zst") {
		t.Fatalf("embedded url not preserved: %q", out)
	}
	if !strings.Contains(out, "and retry") {
		t.Fatalf("surrounding text lost: %q", out)
	}

	// Malformed percent escape must fail closed on userinfo/query.
	malformed := "https://" + canaryUser + ":" + canaryUserPass + "@bad.invalid/%zz?token=" + canaryQuery + "#" + canaryFrag
	mgot := SanitizeURL(malformed)
	mustNotContain(t, "malformed url", mgot, canaryUser, canaryUserPass, canaryQuery, canaryFrag, "token=")
	if !strings.HasPrefix(mgot, "https://bad.invalid/") {
		t.Fatalf("malformed url output = %q", mgot)
	}

	// URL with userinfo only.
	ugot := SanitizeURL("https://" + canaryUser + ":" + canaryUserPass + "@host.invalid")
	mustNotContain(t, "userinfo only", ugot, canaryUser, canaryUserPass)
	mustPreserve(t, "userinfo only preserved host", ugot, "https://host.invalid")

	// Custom options: redact all hosts.
	s := New(Options{RedactAllHosts: true})
	allHosts := s.URL(clean)
	mustPreserve(t, "redact all hosts", allHosts, "https://"+HostMarker+"/repo/os/x86_64/pkg.pkg.tar.zst")

	// URL credentials in path token form are redacted.
	p := SanitizeURL("https://host.invalid/path/" + canaryJWT)
	mustNotContain(t, "url path jwt", p, canaryJWT)
}

func TestControlAndTerminalSafety(t *testing.T) {
	in := "line1\r\nline2\x00\x1b[31mRED\x1b[0m\x1b]0;evil-title\x07visible\x7f\xc2\x9b2Jend"
	got := SanitizeText(in)
	if strings.ContainsAny(got, "\r\n\x00\x1b\x7f") {
		t.Fatalf("raw control remained: %q", got)
	}
	if strings.Contains(got, "[31m") || strings.Contains(got, "evil-title") || strings.Contains(got, "2J") {
		t.Fatalf("terminal escape content remained: %q", got)
	}
	for _, want := range []string{`line1\r\nline2`, `\x00`, "RED", "visible", `\x7f`, "end"} {
		if !strings.Contains(got, want) {
			t.Fatalf("output %q missing %q", got, want)
		}
	}

	// C1 control escaped, not emitted raw.
	c1 := SanitizeText("a\u0085b")
	if !utf8.ValidString(c1) || strings.ContainsRune(c1, 0x85) || !strings.Contains(c1, `\u0085`) {
		t.Fatalf("c1 output = %q", c1)
	}

	// Unterminated and 2-byte escape forms are stripped safely.
	esc := SanitizeText("a\x1b7b\x1b]0;unterminated secret")
	mustNotContain(t, "escapes", esc, "\x1b", "unterminated secret")
	if !strings.Contains(esc, "ab") {
		t.Fatalf("escaped output = %q", esc)
	}
}

func TestMalformedUTF8AndHugeInput(t *testing.T) {
	bad := "ok\xff\xfe\x80end"
	got := SanitizeText(bad)
	if !utf8.ValidString(got) {
		t.Fatalf("sanitized malformed UTF-8 invalid: %q", got)
	}
	if strings.ContainsAny(got, "\xff\xfe") {
		t.Fatalf("invalid raw bytes remained: %q", got)
	}
	if !strings.Contains(got, `\xff`) || !strings.Contains(got, "end") {
		t.Fatalf("malformed output = %q", got)
	}

	huge := strings.Repeat("A", 200000)
	hg := SanitizeText(huge)
	if len(hg) > DefaultMaxBytes {
		t.Fatalf("huge output length %d > %d", len(hg), DefaultMaxBytes)
	}
	if !strings.HasSuffix(hg, TruncatedMarker) {
		t.Fatalf("huge output not marked truncated: suffix %q", hg[len(hg)-20:])
	}

	hugeWithSecret := "prefix password=" + canaryPassword + " " + strings.Repeat("B", 200000)
	hs := SanitizeText(hugeWithSecret)
	if len(hs) > DefaultMaxBytes {
		t.Fatalf("huge secret output length %d", len(hs))
	}
	mustNotContain(t, "huge with secret", hs, canaryPassword)
	if !strings.Contains(hs, "password="+SecretMarker) {
		t.Fatalf("huge secret marker missing: %q", hs)
	}

	// Custom tiny limit must remain bounded and valid.
	for _, max := range []int{1, 5, 10, 11, 12, 20} {
		small := SanitizeTextLimit("abcdefghijklmnopqrstuvwxyz"+canaryPassword, max)
		if len(small) > max {
			t.Fatalf("limit %d output len %d (%q)", max, len(small), small)
		}
		mustNotContain(t, "tiny limit", small, canaryPassword)
	}

	// Huge control-heavy input remains bounded.
	controls := strings.Repeat("\x00\x1b[31mX", 50000)
	small := SanitizeTextLimit(controls, 64)
	if len(small) > 64 || !utf8.ValidString(small) {
		t.Fatalf("control huge output len=%d valid=%v", len(small), utf8.ValidString(small))
	}

	// Truncation does not split a UTF-8 rune.
	multi := strings.Repeat("é", 100)
	for _, max := range []int{20, 21, 22, 37, 50} {
		o := SanitizeTextLimit(multi, max)
		if len(o) > max || !utf8.ValidString(o) {
			t.Fatalf("utf8 truncation max=%d len=%d valid=%v", max, len(o), utf8.ValidString(o))
		}
	}
}

func TestNonSecretPreservation(t *testing.T) {
	inputs := []string{
		"package=firefox version=128.0-1 arch=x86_64",
		"path=/usr/bin/firefox mode=0755",
		"hello, world! naïve café 日本語 🙂",
		"url=https://mirror.example.invalid/repo/os/x86_64/pkg.pkg.tar.zst",
		"plain text with words basic usage, basic configuration, and keyword monkey",
	}
	for _, in := range inputs {
		got := SanitizeText(in)
		mustPreserve(t, "preserve "+in, got, in)
	}

	if IsSecretKey("keyword") || IsSecretKey("monkey") || IsSecretKey("public") || IsSecretKey("user") || IsSecretKey("hostname") {
		t.Fatal("non-secret keys classified as secret")
	}
	for _, k := range []string{"password", "PASSWORD", "passwd", "passphrase", "token", "api_key", "api-key", "APIKey", "accessToken", "privateKey", "client_secret", "authorization", "Proxy-Authorization", "cookie", "Set-Cookie", "session_id", "x-amz-signature", "key"} {
		if !IsSecretKey(k) {
			t.Fatalf("secret key %q not classified secret", k)
		}
	}
}

func TestFieldsAndSecretWrapper(t *testing.T) {
	fields := map[string]string{
		"user":     "alice",
		"password": canaryPassword,
		"token":    canaryToken,
		"note":     "contains password=" + canaryPassword,
	}
	got := SanitizeFields(fields)
	mustPreserve(t, "user field", got["user"], "alice")
	mustPreserve(t, "password field", got["password"], SecretMarker)
	mustPreserve(t, "token field", got["token"], SecretMarker)
	mustNotContain(t, "note field", got["note"], canaryPassword)
	if got["note"] != "contains password="+SecretMarker {
		t.Fatalf("note = %q", got["note"])
	}

	mustPreserve(t, "Field secret", SanitizeField("password", canaryPassword), SecretMarker)
	mustPreserve(t, "Field pair", SanitizeField("pair", "value"), "value")

	s := New(Options{MaxBytes: 8})
	if got := s.Field("password", canaryPassword); got != SecretMarker[:8] {
		t.Fatalf("tiny field marker = %q", got)
	}

	sec := NewSecret(canaryPassword)
	for _, formatted := range []string{
		fmt.Sprint(sec), fmt.Sprintf("%v", sec), fmt.Sprintf("%s", sec), fmt.Sprintf("%q", sec),
		fmt.Sprintf("%+v", sec), fmt.Sprintf("%#v", sec), sec.GoString(),
	} {
		mustNotContain(t, "Secret format", formatted, canaryPassword)
	}
	b, err := json.Marshal(sec)
	if err != nil {
		t.Fatal(err)
	}
	mustNotContain(t, "Secret json", string(b), canaryPassword)
	tb, err := sec.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	mustNotContain(t, "Secret text", string(tb), canaryPassword)

	// slog should not expose the wrapped value.
	var buf strings.Builder
	h := slog.NewJSONHandler(&buf, nil)
	logger := slog.New(h)
	logger.Info("test", "secret", sec, "wrapped", slog.AnyValue(sec))
	mustNotContain(t, "Secret slog", buf.String(), canaryPassword)
}

func TestDetectionWithoutExposure(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"password=" + canaryPassword, "credential-assignment"},
		{"Bearer " + canaryToken, "bearer-token"},
		{"Basic " + canaryBasic, "basic-auth"},
		{canaryJWT, "jwt"},
		{"ghp_1234567890abcdefXYZ", "known-token"},
		{"-----BEGIN PRIVATE KEY-----\n" + canaryPEMBody + "\n-----END PRIVATE KEY-----", "private-key"},
		{"https://user:" + canaryUserPass + "@host.invalid/x", "url-userinfo"},
		{"https://host.invalid/x?token=" + canaryQuery, "url-query"},
	}
	for _, tc := range cases {
		kinds := SecretKinds(tc.in)
		found := false
		for _, k := range kinds {
			if k == tc.want {
				found = true
			}
			mustNotContain(t, "kind", k, canaryPassword, canaryToken, canaryUserPass, canaryQuery, canaryPEMBody, canaryJWT)
		}
		if !found {
			t.Fatalf("SecretKinds(%q) = %v, want %q", tc.in, kinds, tc.want)
		}
		if !ContainsSecret(tc.in) {
			t.Fatalf("ContainsSecret(%q) = false", tc.in)
		}
	}
	if ContainsSecret("plain package=firefox") {
		t.Fatal("non-secret classified as secret")
	}
	if kinds := SecretKinds(""); kinds != nil {
		t.Fatalf("empty kinds = %v", kinds)
	}
}

func TestOptionalPersonalRedaction(t *testing.T) {
	s := New(Options{
		RedactHome:  true,
		RedactTilde: true,
		HomeDir:     "/home/alice",
		RedactHost:  true,
		Hostname:    "Mirror.Internal.Example",
	})
	in := "home=/home/alice/projects/x config=/home/bob/.config/pscku/config.json tilde=~/secret/file other=~carol/private no=/homework"
	got := s.Text(in)
	mustNotContain(t, "home redaction", got, "/home/alice", "/home/bob", "~/secret", "~carol")
	for _, want := range []string{HomeMarker + "/projects/x", HomeMarker + "/.config/pscku/config.json", HomeMarker + "/secret/file", HomeMarker + "/private", "/homework"} {
		if !strings.Contains(got, want) {
			t.Fatalf("home output %q missing %q", got, want)
		}
	}

	hostIn := "connecting to mirror.internal.example and MIRROR.INTERNAL.EXAMPLE:443 not-mirror.internal.example"
	hostOut := s.Text(hostIn)
	mustPreserve(t, "host redaction", hostOut, "connecting to "+HostMarker+" and "+HostMarker+":443 not-mirror.internal.example")

	// Default options preserve home and host.
	plain := "path=/home/alice/x host=mirror.internal.example"
	mustPreserve(t, "default preserves", SanitizeText(plain), plain)
}

func TestIdempotence(t *testing.T) {
	inputs := []string{
		"password=" + canaryPassword,
		`{"token":"` + canaryToken + `","user":"alice"}`,
		"https://" + canaryUser + ":" + canaryUserPass + "@host.invalid/x?token=" + canaryQuery,
		"line\r\x1b[31mred\x1b[0m",
		"Bearer " + canaryToken,
		"-----BEGIN PRIVATE KEY-----\n" + canaryPEMBody + "\n-----END PRIVATE KEY-----",
	}
	for _, in := range inputs {
		once := SanitizeText(in)
		twice := SanitizeText(once)
		mustPreserve(t, "idempotent", twice, once)
		mustNotContain(t, "idempotent", twice, canaryPassword, canaryToken, canaryUser, canaryUserPass, canaryQuery, canaryPEMBody)
	}
}
