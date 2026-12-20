package helperproto

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func requireCode(t *testing.T, err error, code ErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %q, got nil", code)
	}
	var ve *Error
	if !errors.As(err, &ve) {
		t.Fatalf("error %v has type %T, want *Error", err, err)
	}
	if ve.Code != code {
		t.Fatalf("error code = %q (%v), want %q", ve.Code, err, code)
	}
	if !errors.Is(err, sentinelFor(code)) {
		t.Fatalf("error %v does not unwrap to sentinel for %q", err, code)
	}
}

func TestValidatePackageName(t *testing.T) {
	valid := []string{
		"bash",
		"python-pip",
		"gcc-libs",
		"lib32-glibc",
		"ttf-jetbrains-mono",
		"foo@bar",
		"foo.bar_baz+1-2",
		"0ad",
		"@scope",
		"_under",
		"+plus",
		"a",
		"MixedCase",
		"ABC123",
		strings.Repeat("a", MaxPackageNameLen),
		"a" + strings.Repeat(".", MaxPackageNameLen-1),
	}
	for _, name := range valid {
		if err := ValidatePackageName(name); err != nil {
			t.Errorf("ValidatePackageName(%q) = %v, want nil", name, err)
		}
		if !IsValidPackageName(name) {
			t.Errorf("IsValidPackageName(%q) = false, want true", name)
		}
	}

	invalid := []struct {
		name string
		code ErrorCode
	}{
		{"", CodeInvalidPackage},
		{"-", CodeInvalidPackage},
		{"-foo", CodeInvalidPackage},
		{"--noconfirm", CodeInvalidPackage},
		{".", CodeInvalidPackage},
		{"..", CodeInvalidPackage},
		{".hidden", CodeInvalidPackage},
		{"foo bar", CodeInvalidPackage},
		{"foo\tbar", CodeInvalidPackage},
		{"foo\nbar", CodeInvalidPackage},
		{"foo\rbar", CodeInvalidPackage},
		{"foo/bar", CodeInvalidPackage},
		{"foo\\bar", CodeInvalidPackage},
		{"../etc/passwd", CodeInvalidPackage},
		{"/etc/passwd", CodeInvalidPackage},
		{"https://evil.example/pkg", CodeInvalidPackage},
		{"file:///tmp/pkg.pkg.tar.zst", CodeInvalidPackage},
		{"foo;rm", CodeInvalidPackage},
		{"foo$bar", CodeInvalidPackage},
		{"foo|bar", CodeInvalidPackage},
		{"foo&bar", CodeInvalidPackage},
		{"foo`bar`", CodeInvalidPackage},
		{"foo$(bar)", CodeInvalidPackage},
		{"foo*", CodeInvalidPackage},
		{"foo?", CodeInvalidPackage},
		{"foo[bar]", CodeInvalidPackage},
		{"foo{bar}", CodeInvalidPackage},
		{"foo'bar", CodeInvalidPackage},
		{`foo"bar`, CodeInvalidPackage},
		{"foo\x00bar", CodeInvalidPackage},
		{"foo\x1bbar", CodeInvalidPackage},
		{"foo\x7fbar", CodeInvalidPackage},
		{"caf\u00e9", CodeInvalidPackage},
		{"\u2603", CodeInvalidPackage},
		{"foo:bar", CodeInvalidPackage},
		{"foo=bar", CodeInvalidPackage},
		{"foo>=1", CodeInvalidPackage},
		{"foo<1", CodeInvalidPackage},
		{"foo~1", CodeInvalidPackage},
		{"foo%bar", CodeInvalidPackage},
		{"foo!bar", CodeInvalidPackage},
		{"foo#bar", CodeInvalidPackage},
		{string([]byte{0xff}), CodeInvalidPackage},
		{strings.Repeat("a", MaxPackageNameLen+1), CodeLimitExceeded},
	}
	for _, tc := range invalid {
		err := ValidatePackageName(tc.name)
		requireCode(t, err, tc.code)
		if IsValidPackageName(tc.name) {
			t.Errorf("IsValidPackageName(%q) = true, want false", tc.name)
		}
	}
}

func TestValidateRepoName(t *testing.T) {
	valid := []string{"core", "extra", "repo_1", "A.B", "a-b", "0repo", strings.Repeat("a", MaxRepoNameLen)}
	for _, repo := range valid {
		if err := ValidateRepoName(repo); err != nil {
			t.Errorf("ValidateRepoName(%q) = %v, want nil", repo, err)
		}
	}

	invalid := []struct {
		repo string
		code ErrorCode
	}{
		{"", CodeInvalidRepo},
		{"local", CodeInvalidRepo},
		{".repo", CodeInvalidRepo},
		{"-repo", CodeInvalidRepo},
		{"_repo", CodeInvalidRepo},
		{"repo+", CodeInvalidRepo},
		{"repo@", CodeInvalidRepo},
		{"repo/other", CodeInvalidRepo},
		{"repo name", CodeInvalidRepo},
		{"repo\n", CodeInvalidRepo},
		{"repo:", CodeInvalidRepo},
		{"caf\u00e9", CodeInvalidRepo},
		{strings.Repeat("a", MaxRepoNameLen+1), CodeLimitExceeded},
	}
	for _, tc := range invalid {
		requireCode(t, ValidateRepoName(tc.repo), tc.code)
	}
}

func TestParseInstallTarget(t *testing.T) {
	valid := []struct {
		raw  string
		want Target
	}{
		{"bash", Target{Name: "bash"}},
		{"MixedCase", Target{Name: "MixedCase"}},
		{"core/bash", Target{Repo: "core", Name: "bash"}},
		{"extra-test/foo-bar", Target{Repo: "extra-test", Name: "foo-bar"}},
		{"foo>=1.2.3-4", Target{Name: "foo", Op: ">=", Version: "1.2.3-4"}},
		{"foo<=2", Target{Name: "foo", Op: "<=", Version: "2"}},
		{"foo=1:2.3~rc1", Target{Name: "foo", Op: "=", Version: "1:2.3~rc1"}},
		{"foo>1", Target{Name: "foo", Op: ">", Version: "1"}},
		{"foo<2", Target{Name: "foo", Op: "<", Version: "2"}},
		{"core/foo>=1@x+y_z:w~-", Target{Repo: "core", Name: "foo", Op: ">=", Version: "1@x+y_z:w~-"}},
		{"foo=.1", Target{Name: "foo", Op: "=", Version: ".1"}},
		{"foo>=-U", Target{Name: "foo", Op: ">=", Version: "-U"}},
		{
			"core/" + strings.Repeat("n", MaxPackageNameLen) + ">=" + strings.Repeat("1", MaxVersionLen),
			Target{
				Repo:    "core",
				Name:    strings.Repeat("n", MaxPackageNameLen),
				Op:      ">=",
				Version: strings.Repeat("1", MaxVersionLen),
			},
		},
	}
	for _, tc := range valid {
		got, err := ParseInstallTarget(tc.raw)
		if err != nil {
			t.Errorf("ParseInstallTarget(%q) error = %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseInstallTarget(%q) = %#v, want %#v", tc.raw, got, tc.want)
		}
		if err := ValidateInstallTarget(tc.raw); err != nil {
			t.Errorf("ValidateInstallTarget(%q) = %v", tc.raw, err)
		}
	}

	invalid := []struct {
		raw  string
		code ErrorCode
	}{
		{"", CodeInvalidTarget},
		{"-", CodeForbiddenOption},
		{".", CodeInvalidTarget},
		{"-Syu", CodeForbiddenOption},
		{"--noconfirm", CodeForbiddenOption},
		{"--root=/tmp", CodeForbiddenOption},
		{"--root", CodeForbiddenOption},
		{"-U", CodeForbiddenOption},
		{"/etc/passwd", CodeInvalidTarget},
		{"/tmp/pkg.pkg.tar.zst", CodeInvalidTarget},
		{"../etc/passwd", CodeInvalidTarget},
		{"./foo", CodeInvalidTarget},
		{"foo/", CodeInvalidTarget},
		{"foo//bar", CodeInvalidTarget},
		{"a/b/c", CodeInvalidTarget},
		{"local/foo", CodeInvalidRepo},
		{"bad_repo+/foo", CodeInvalidRepo},
		{"repo/.hidden", CodeInvalidPackage},
		{"repo/-foo", CodeInvalidPackage},
		{">=1", CodeInvalidTarget},
		{"foo>", CodeInvalidConstraint},
		{"foo>=", CodeInvalidConstraint},
		{"foo<=", CodeInvalidConstraint},
		{"foo=", CodeInvalidConstraint},
		{"foo>==1", CodeInvalidConstraint},
		{"foo==1", CodeInvalidConstraint},
		{"foo<>1", CodeInvalidConstraint},
		{"foo=>1", CodeInvalidConstraint},
		{"foo>=1>2", CodeInvalidConstraint},
		{"foo>1<2", CodeInvalidConstraint},
		{"foo>=1=2", CodeInvalidConstraint},
		{"foo>=1/2", CodeInvalidConstraint},
		{"foo>=1 2", CodeInvalidConstraint},
		{"foo>=1\\2", CodeInvalidConstraint},
		{"foo>=caf\u00e9", CodeInvalidConstraint},
		{"foo>=1\x00", CodeInvalidConstraint},
		{"foo bar", CodeInvalidPackage},
		{"foo\tbar", CodeInvalidPackage},
		{"foo\nbar", CodeInvalidPackage},
		{"foo\rbar", CodeInvalidPackage},
		{"foo\x00bar", CodeInvalidPackage},
		{"foo\x1bbar", CodeInvalidPackage},
		{"foo;rm", CodeInvalidPackage},
		{"foo&bar", CodeInvalidPackage},
		{"foo|bar", CodeInvalidPackage},
		{"foo$(id)", CodeInvalidPackage},
		{"foo`id`", CodeInvalidPackage},
		{"foo'bar", CodeInvalidPackage},
		{`foo"bar`, CodeInvalidPackage},
		{"caf\u00e9", CodeInvalidPackage},
		{"https://evil.example/pkg", CodeInvalidTarget},
		{"file:///tmp/pkg.pkg.tar.zst", CodeInvalidTarget},
		{strings.Repeat("a", MaxTargetLen+1), CodeLimitExceeded},
	}
	for _, tc := range invalid {
		_, err := ParseInstallTarget(tc.raw)
		requireCode(t, err, tc.code)
	}
}

func TestValidateRemoveOperand(t *testing.T) {
	valid := []string{"bash", "python-pip", "MixedCase", "foo.bar_baz+1-2", strings.Repeat("a", MaxPackageNameLen)}
	for _, name := range valid {
		if err := ValidateRemoveOperand(name); err != nil {
			t.Errorf("ValidateRemoveOperand(%q) = %v", name, err)
		}
	}

	invalid := []struct {
		raw  string
		code ErrorCode
	}{
		{"", CodeInvalidTarget},
		{"-", CodeForbiddenOption},
		{"--noconfirm", CodeForbiddenOption},
		{"-U", CodeForbiddenOption},
		{"--root=/tmp", CodeForbiddenOption},
		{".hidden", CodeInvalidTarget},
		{".", CodeInvalidTarget},
		{"core/bash", CodeInvalidTarget},
		{"../bash", CodeInvalidTarget},
		{"bash>=1", CodeInvalidTarget},
		{"bash=1", CodeInvalidTarget},
		{"bash<1", CodeInvalidTarget},
		{"bash foo", CodeInvalidPackage},
		{"bash\n", CodeInvalidPackage},
		{"bash\x00", CodeInvalidPackage},
		{"bash;rm", CodeInvalidPackage},
		{"caf\u00e9", CodeInvalidPackage},
		{strings.Repeat("a", MaxPackageNameLen+1), CodeLimitExceeded},
	}
	for _, tc := range invalid {
		requireCode(t, ValidateRemoveOperand(tc.raw), tc.code)
	}
}

func TestRequestPacmanArgs(t *testing.T) {
	tests := []struct {
		name     string
		action   Action
		operands []string
		want     []string
	}{
		{
			"install",
			ActionInstall,
			[]string{"bash", "core/zsh>=5", "extra/foo-bar"},
			[]string{"-S", "--needed", "--color", "never", "--", "bash", "core/zsh>=5", "extra/foo-bar"},
		},
		{
			"remove",
			ActionRemove,
			[]string{"bash", "python-pip"},
			[]string{"-R", "--color", "never", "--", "bash", "python-pip"},
		},
		{
			"full-upgrade",
			ActionFullUpgrade,
			nil,
			[]string{"-Syu", "--color", "never"},
		},
	}
	for _, tc := range tests {
		req, err := NewRequest(tc.action, tc.operands...)
		if err != nil {
			t.Fatalf("%s: NewRequest: %v", tc.name, err)
		}
		got, err := req.PacmanArgs()
		if err != nil {
			t.Fatalf("%s: PacmanArgs: %v", tc.name, err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: PacmanArgs = %#v, want %#v", tc.name, got, tc.want)
		}
		assertSafePacmanArgs(t, tc.action, got)

		helperArgs, err := req.HelperArgs()
		if err != nil {
			t.Fatalf("%s: HelperArgs: %v", tc.name, err)
		}
		wantHelper := append([]string{string(tc.action)}, tc.operands...)
		if !reflect.DeepEqual(helperArgs, wantHelper) {
			t.Errorf("%s: HelperArgs = %#v, want %#v", tc.name, helperArgs, wantHelper)
		}
		decoded, err := DecodeArgs(helperArgs)
		if err != nil {
			t.Fatalf("%s: DecodeArgs: %v", tc.name, err)
		}
		if !reflect.DeepEqual(decoded, req) {
			t.Errorf("%s: DecodeArgs = %#v, want %#v", tc.name, decoded, req)
		}
	}
}

func assertSafePacmanArgs(t *testing.T, action Action, args []string) {
	t.Helper()
	for _, arg := range args {
		switch arg {
		case "--noconfirm", "-U", "--root", "--dbpath", "--config", "--hookdir", "--gpgdir", "--cachedir", "--logfile", "-Sy":
			t.Errorf("pacman argv %#v contains forbidden flag %q", args, arg)
		}
		for _, prefix := range []string{"--root=", "--dbpath=", "--config=", "--hookdir=", "--gpgdir=", "--cachedir=", "--logfile=", "--noconfirm="} {
			if strings.HasPrefix(arg, prefix) {
				t.Errorf("pacman argv %#v contains forbidden flag %q", args, arg)
			}
		}
	}
	switch action {
	case ActionInstall:
		if len(args) < 5 || !reflect.DeepEqual(args[:5], []string{"-S", "--needed", "--color", "never", "--"}) {
			t.Errorf("install argv prefix = %#v", args)
		}
	case ActionRemove:
		if len(args) < 4 || !reflect.DeepEqual(args[:4], []string{"-R", "--color", "never", "--"}) {
			t.Errorf("remove argv prefix = %#v", args)
		}
	case ActionFullUpgrade:
		if !reflect.DeepEqual(args, []string{"-Syu", "--color", "never"}) {
			t.Errorf("full-upgrade argv = %#v", args)
		}
	}
}

func TestRequestValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		req  Request
		code ErrorCode
	}{
		{"unknown action", Request{Action: "upgrade"}, CodeInvalidAction},
		{"uppercase action", Request{Action: "Install", Operands: []string{"bash"}}, CodeInvalidAction},
		{"action with space", Request{Action: "install "}, CodeInvalidAction},
		{"install empty operands", Request{Action: ActionInstall}, CodeInvalidOperands},
		{"remove empty operands", Request{Action: ActionRemove, Operands: []string{}}, CodeInvalidOperands},
		{"full-upgrade operand", Request{Action: ActionFullUpgrade, Operands: []string{"bash"}}, CodeInvalidOperands},
		{"full-upgrade flag operand", Request{Action: ActionFullUpgrade, Operands: []string{"--noconfirm"}}, CodeInvalidOperands},
		{"install flag operand", Request{Action: ActionInstall, Operands: []string{"--noconfirm"}}, CodeForbiddenOption},
		{"install path operand", Request{Action: ActionInstall, Operands: []string{"/tmp/a.pkg.tar.zst"}}, CodeInvalidTarget},
		{"remove repo-qualified", Request{Action: ActionRemove, Operands: []string{"core/bash"}}, CodeInvalidTarget},
		{"remove constraint", Request{Action: ActionRemove, Operands: []string{"bash=5"}}, CodeInvalidTarget},
		{"install duplicate", Request{Action: ActionInstall, Operands: []string{"bash", "bash"}}, CodeDuplicateOperand},
		{"remove duplicate", Request{Action: ActionRemove, Operands: []string{"bash", "bash"}}, CodeDuplicateOperand},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			requireCode(t, tc.req.Validate(), tc.code)
			if args, err := tc.req.PacmanArgs(); err == nil || args != nil {
				t.Errorf("PacmanArgs = (%#v, %v), want (nil, error)", args, err)
			}
			if args, err := tc.req.HelperArgs(); err == nil || args != nil {
				t.Errorf("HelperArgs = (%#v, %v), want (nil, error)", args, err)
			}
			if _, err := EncodeJSON(tc.req); err == nil {
				t.Errorf("EncodeJSON succeeded for invalid request")
			}
			if _, err := EncodeLine(tc.req); err == nil {
				t.Errorf("EncodeLine succeeded for invalid request")
			}
		})
	}
}

func TestRequestLimitsAndOwnership(t *testing.T) {
	// Exactly MaxTargets operands is accepted.
	operands := make([]string, MaxTargets)
	for i := range operands {
		operands[i] = "p" + string(rune('a'+(i%26))) + string(rune('a'+((i/26)%26))) + string(rune('a'+((i/676)%26)))
	}
	// Ensure uniqueness.
	seen := map[string]bool{}
	for i := range operands {
		for seen[operands[i]] {
			operands[i] += "x"
		}
		seen[operands[i]] = true
	}
	if _, err := NewRequest(ActionInstall, operands...); err != nil {
		t.Fatalf("256 unique operands rejected: %v", err)
	}
	tooMany := append(append([]string(nil), operands...), "unique-extra")
	requireCode(t, func() error { _, err := NewRequest(ActionInstall, tooMany...); return err }(), CodeLimitExceeded)

	// Total raw operand bytes over 64 KiB is rejected; just under is accepted.
	makeLong := func(count int) []string {
		out := make([]string, count)
		for i := range out {
			// repo/name>=version target of length ~300.
			out[i] = "r/" + strings.Repeat("a", 100) + ">=" + strings.Repeat("0", 190) + string(rune('a'+(i%26))) + strings.Repeat("z", i/26)
		}
		return out
	}
	over := makeLong(225)
	if _, err := NewRequest(ActionInstall, over...); err == nil {
		t.Fatalf("oversized total operand set accepted")
	} else {
		requireCode(t, err, CodeLimitExceeded)
	}

	// Owned copy: mutating caller input after construction cannot alter request.
	pkgs := []string{"bash"}
	req, err := NewRequest(ActionInstall, pkgs...)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	pkgs[0] = "--noconfirm"
	if !reflect.DeepEqual(req.Operands, []string{"bash"}) {
		t.Errorf("request mutated through caller slice: %#v", req.Operands)
	}
	args, err := req.PacmanArgs()
	if err != nil {
		t.Fatalf("PacmanArgs: %v", err)
	}
	args[len(args)-1] = "--noconfirm"
	again, err := req.PacmanArgs()
	if err != nil {
		t.Fatalf("PacmanArgs again: %v", err)
	}
	if again[len(again)-1] != "bash" {
		t.Errorf("request mutated through returned argv: %#v", again)
	}
}

func TestJSONRoundTripAndCanonicalEncoding(t *testing.T) {
	tests := []struct {
		req  Request
		want string
	}{
		{
			Request{Action: ActionInstall, Operands: []string{"bash", "core/zsh>=5"}},
			`{"schema":"pscku.helper.request.v1","action":"install","operands":["bash","core/zsh>=5"]}`,
		},
		{
			Request{Action: ActionRemove, Operands: []string{"bash", "python-pip"}},
			`{"schema":"pscku.helper.request.v1","action":"remove","operands":["bash","python-pip"]}`,
		},
		{
			Request{Action: ActionFullUpgrade},
			`{"schema":"pscku.helper.request.v1","action":"full-upgrade","operands":[]}`,
		},
	}
	for _, tc := range tests {
		got, err := EncodeJSON(tc.req)
		if err != nil {
			t.Fatalf("EncodeJSON: %v", err)
		}
		if string(got) != tc.want {
			t.Errorf("EncodeJSON = %s, want %s", got, tc.want)
		}
		got2, err := EncodeJSON(tc.req)
		if err != nil || !bytes.Equal(got, got2) {
			t.Errorf("EncodeJSON not deterministic: %q vs %q (%v)", got, got2, err)
		}
		decoded, err := DecodeJSON(got)
		if err != nil {
			t.Fatalf("DecodeJSON: %v", err)
		}
		if !reflect.DeepEqual(decoded, tc.req.Clone()) && !(len(decoded.Operands) == 0 && len(tc.req.Operands) == 0) {
			t.Errorf("DecodeJSON = %#v, want %#v", decoded, tc.req)
		}

		// encoding/json integration. Note that json.Marshal applies its own
		// HTML escaping to MarshalJSON output (for example '>' -> '\u003e'), so
		// exact canonical bytes are asserted on EncodeJSON above; here we
		// require a valid round-trip.
		marshaled, err := json.Marshal(tc.req)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		if !json.Valid(marshaled) {
			t.Errorf("json.Marshal returned invalid JSON: %s", marshaled)
		}
		var viaJSON Request
		if err := json.Unmarshal(marshaled, &viaJSON); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		if !reflect.DeepEqual(viaJSON.Operands, tc.req.Operands) && !(len(viaJSON.Operands) == 0 && len(tc.req.Operands) == 0) {
			t.Errorf("json.Unmarshal = %#v, want %#v", viaJSON, tc.req)
		}
	}

	// Standard JSON whitespace and field reordering are accepted unambiguously.
	spaced := []byte("{\n  \"operands\" : [\"bash\"],\n  \"action\": \"install\",\n  \"schema\": \"pscku.helper.request.v1\"\n}\n")
	decoded, err := DecodeJSON(spaced)
	if err != nil {
		t.Fatalf("DecodeJSON whitespace: %v", err)
	}
	if decoded.Action != ActionInstall || !reflect.DeepEqual(decoded.Operands, []string{"bash"}) {
		t.Errorf("DecodeJSON whitespace = %#v", decoded)
	}

	// Escaped string contents decode before validation; duplicate keys with
	// escaped-equivalent spellings are still rejected separately below.
	escaped := []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":["ba\u0073h"]}`)
	decoded, err = DecodeJSON(escaped)
	if err != nil {
		t.Fatalf("DecodeJSON escaped operand: %v", err)
	}
	if !reflect.DeepEqual(decoded.Operands, []string{"bash"}) {
		t.Errorf("DecodeJSON escaped operand = %#v", decoded.Operands)
	}
}

func TestDecodeJSONRejections(t *testing.T) {
	validPrefix := `{"schema":"pscku.helper.request.v1","action":"install","operands":["bash"]}`
	manyOperands := func(n int) []byte {
		var b strings.Builder
		b.WriteString(`{"schema":"pscku.helper.request.v1","action":"install","operands":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"p`)
			b.WriteString(strconvItoa(i))
			b.WriteByte('"')
		}
		b.WriteString(`]}`)
		return []byte(b.String())
	}

	tests := []struct {
		name string
		data []byte
		code ErrorCode
	}{
		{"empty", []byte(""), CodeInvalidEncoding},
		{"null", []byte("null"), CodeInvalidEncoding},
		{"array", []byte("[]"), CodeInvalidEncoding},
		{"string", []byte(`"install"`), CodeInvalidEncoding},
		{"malformed", []byte(`{"schema":`), CodeInvalidEncoding},
		{"empty object", []byte(`{}`), CodeMissingField},
		{"missing schema", []byte(`{"action":"install","operands":["bash"]}`), CodeMissingField},
		{"missing action", []byte(`{"schema":"pscku.helper.request.v1","operands":["bash"]}`), CodeMissingField},
		{"missing operands", []byte(`{"schema":"pscku.helper.request.v1","action":"install"}`), CodeMissingField},
		{"unknown field", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":["bash"],"extra":true}`), CodeUnknownField},
		{"unknown field escaped", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":["bash"],"extr\u0061":true}`), CodeUnknownField},
		{"duplicate schema", []byte(`{"schema":"pscku.helper.request.v1","schema":"pscku.helper.request.v1","action":"install","operands":["bash"]}`), CodeDuplicateField},
		{"duplicate action", []byte(`{"schema":"pscku.helper.request.v1","action":"remove","action":"install","operands":["bash"]}`), CodeDuplicateField},
		{"duplicate action escaped", []byte(`{"schema":"pscku.helper.request.v1","action":"remove","ac\u0074ion":"install","operands":["bash"]}`), CodeDuplicateField},
		{"duplicate operands", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":["bash"],"operands":["bash"]}`), CodeDuplicateField},
		{"wrong schema version", []byte(`{"schema":"pscku.helper.request.v2","action":"install","operands":["bash"]}`), CodeProtocolMismatch},
		{"wrong schema type", []byte(`{"schema":1,"action":"install","operands":["bash"]}`), CodeInvalidEncoding},
		{"null schema", []byte(`{"schema":null,"action":"install","operands":["bash"]}`), CodeInvalidEncoding},
		{"action type", []byte(`{"schema":"pscku.helper.request.v1","action":1,"operands":["bash"]}`), CodeInvalidEncoding},
		{"action null", []byte(`{"schema":"pscku.helper.request.v1","action":null,"operands":["bash"]}`), CodeInvalidEncoding},
		{"unknown action", []byte(`{"schema":"pscku.helper.request.v1","action":"upgrade","operands":["bash"]}`), CodeInvalidAction},
		{"uppercase action", []byte(`{"schema":"pscku.helper.request.v1","action":"Install","operands":["bash"]}`), CodeInvalidAction},
		{"operands null", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":null}`), CodeInvalidEncoding},
		{"operands string", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":"bash"}`), CodeInvalidEncoding},
		{"operands object", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":{}}`), CodeInvalidEncoding},
		{"operand number", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":[1]}`), CodeInvalidEncoding},
		{"operand null", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":[null]}`), CodeInvalidEncoding},
		{"operand nested array", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":[["bash"]]}`), CodeInvalidEncoding},
		{"operand object", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":[{}]}`), CodeInvalidEncoding},
		{"trailing object", []byte(validPrefix + `{}`), CodeTrailingData},
		{"trailing garbage", []byte(validPrefix + `x`), CodeTrailingData},
		{"trailing bracket", []byte(validPrefix + `]`), CodeTrailingData},
		{"invalid utf8", []byte("{\"schema\":\"pscku.helper.request.v1\",\"action\":\"install\",\"operands\":[\"\xff\"]}"), CodeInvalidEncoding},
		{"bom", append([]byte{0xef, 0xbb, 0xbf}, []byte(validPrefix)...), CodeInvalidEncoding},
		{"nul raw", []byte("{\"schema\":\"pscku.helper.request.v1\",\"action\":\"install\",\"operands\":[\"bash\x00\"]}"), CodeInvalidEncoding},
		{"install empty operands", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":[]}`), CodeInvalidOperands},
		{"remove empty operands", []byte(`{"schema":"pscku.helper.request.v1","action":"remove","operands":[]}`), CodeInvalidOperands},
		{"full-upgrade operand", []byte(`{"schema":"pscku.helper.request.v1","action":"full-upgrade","operands":["bash"]}`), CodeInvalidOperands},
		{"noconfirm operand", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":["--noconfirm"]}`), CodeForbiddenOption},
		{"local upgrade flag operand", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":["-U"]}`), CodeForbiddenOption},
		{"path operand", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":["/etc/passwd"]}`), CodeInvalidTarget},
		{"url operand", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":["file:///tmp/x.pkg.tar.zst"]}`), CodeInvalidTarget},
		{"newline escape injection", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":["bash\nremove"]}`), CodeInvalidPackage},
		{"duplicate operand", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":["bash","bash"]}`), CodeDuplicateOperand},
		{"oversized wire", bytes.Repeat([]byte(" "), MaxWireBytes+1), CodeLimitExceeded},
		{"oversized operand", []byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":["` + strings.Repeat("a", MaxTargetLen+1) + `"]}`), CodeLimitExceeded},
		{"too many operands", manyOperands(MaxTargets + 1), CodeLimitExceeded},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := DecodeJSON(tc.data)
			requireCode(t, err, tc.code)
			if !reflect.DeepEqual(req, Request{}) {
				t.Errorf("DecodeJSON on error returned %#v, want zero Request", req)
			}
		})
	}

	// Exactly MaxTargets operands decodes successfully.
	if _, err := DecodeJSON(manyOperands(MaxTargets)); err != nil {
		t.Errorf("DecodeJSON with %d operands: %v", MaxTargets, err)
	}
}

func strconvItoa(i int) string {
	if i == 0 {
		return "0"
	}
	var digits [20]byte
	pos := len(digits)
	for i > 0 {
		pos--
		digits[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(digits[pos:])
}

func TestLineEncoding(t *testing.T) {
	tests := []struct {
		req  Request
		want string
	}{
		{Request{Action: ActionInstall, Operands: []string{"bash", "core/zsh>=5"}}, "install bash core/zsh>=5"},
		{Request{Action: ActionRemove, Operands: []string{"bash", "python-pip"}}, "remove bash python-pip"},
		{Request{Action: ActionFullUpgrade}, "full-upgrade"},
	}
	for _, tc := range tests {
		got, err := EncodeLine(tc.req)
		if err != nil {
			t.Fatalf("EncodeLine: %v", err)
		}
		if got != tc.want {
			t.Errorf("EncodeLine = %q, want %q", got, tc.want)
		}
		decoded, err := DecodeLine(got)
		if err != nil {
			t.Fatalf("DecodeLine(%q): %v", got, err)
		}
		if !reflect.DeepEqual(decoded.Operands, tc.req.Operands) && !(len(decoded.Operands) == 0 && len(tc.req.Operands) == 0) {
			t.Errorf("DecodeLine = %#v, want %#v", decoded, tc.req)
		}
		if decoded.Action != tc.req.Action {
			t.Errorf("DecodeLine action = %q, want %q", decoded.Action, tc.req.Action)
		}
		withLF, err := DecodeLine(got + "\n")
		if err != nil {
			t.Errorf("DecodeLine(%q + LF): %v", got, err)
		}
		if withLF.Action != tc.req.Action {
			t.Errorf("DecodeLine with LF action = %q, want %q", withLF.Action, tc.req.Action)
		}
	}

	invalid := []struct {
		name string
		line string
		code ErrorCode
	}{
		{"empty", "", CodeInvalidEncoding},
		{"only newline", "\n", CodeInvalidEncoding},
		{"only spaces", "   ", CodeInvalidEncoding},
		{"install no operands", "install", CodeInvalidOperands},
		{"remove no operands", "remove", CodeInvalidOperands},
		{"leading space", " install bash", CodeInvalidEncoding},
		{"trailing space", "install bash ", CodeInvalidEncoding},
		{"double space", "install  bash", CodeInvalidEncoding},
		{"tab", "install\tbash", CodeInvalidEncoding},
		{"crlf", "install bash\r\n", CodeInvalidEncoding},
		{"embedded newline", "install bash\nremove bash", CodeInvalidEncoding},
		{"extra newline", "install bash\n\n", CodeInvalidEncoding},
		{"nul", "install bash\x00", CodeInvalidEncoding},
		{"escape", "install bash\x1b", CodeInvalidEncoding},
		{"unknown action", "upgrade", CodeInvalidAction},
		{"uppercase action", "Install bash", CodeInvalidAction},
		{"install flag", "install --noconfirm", CodeForbiddenOption},
		{"install raw flag", "install -U", CodeForbiddenOption},
		{"install override", "install --root=/tmp", CodeForbiddenOption},
		{"install path", "install /tmp/x.pkg.tar.zst", CodeInvalidTarget},
		{"install url", "install https://evil.example/x", CodeInvalidTarget},
		{"install trailing slash", "install core/", CodeInvalidTarget},
		{"install constraint invalid", "install bash>=", CodeInvalidConstraint},
		{"install control inside", "install ba\nsh", CodeInvalidEncoding},
		{"install unicode", "install caf\u00e9", CodeInvalidPackage},
		{"full-upgrade operand", "full-upgrade bash", CodeInvalidOperands},
		{"full-upgrade flag operand", "full-upgrade --noconfirm", CodeInvalidOperands},
		{"duplicate", "install bash bash", CodeDuplicateOperand},
		{"remove repo-qualified", "remove core/bash", CodeInvalidTarget},
		{"remove constraint", "remove bash>=1", CodeInvalidTarget},
		{"oversized line", strings.Repeat("a", MaxWireBytes+1), CodeLimitExceeded},
		{"too many operands", "install" + strings.Repeat(" a", MaxTargets+1), CodeLimitExceeded},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			req, err := DecodeLine(tc.line)
			requireCode(t, err, tc.code)
			if !reflect.DeepEqual(req, Request{}) {
				t.Errorf("DecodeLine on error returned %#v, want zero Request", req)
			}
		})
	}
}

func TestDecodeArgsRejections(t *testing.T) {
	invalid := []struct {
		name string
		args []string
		code ErrorCode
	}{
		{"nil", nil, CodeInvalidEncoding},
		{"empty", []string{}, CodeInvalidEncoding},
		{"unknown action", []string{"upgrade", "bash"}, CodeInvalidAction},
		{"uppercase action", []string{"Install", "bash"}, CodeInvalidAction},
		{"install no operands", []string{"install"}, CodeInvalidOperands},
		{"remove no operands", []string{"remove"}, CodeInvalidOperands},
		{"full-upgrade operand", []string{"full-upgrade", "bash"}, CodeInvalidOperands},
		{"full-upgrade flag", []string{"full-upgrade", "--noconfirm"}, CodeInvalidOperands},
		{"noconfirm operand", []string{"install", "--noconfirm"}, CodeForbiddenOption},
		{"raw flag operand", []string{"remove", "-Rns"}, CodeForbiddenOption},
		{"root override", []string{"install", "--root=/tmp"}, CodeForbiddenOption},
		{"dbpath override", []string{"install", "--dbpath", "/tmp"}, CodeForbiddenOption},
		{"config override", []string{"install", "--config=/tmp/pacman.conf"}, CodeForbiddenOption},
		{"hookdir override", []string{"install", "--hookdir=/tmp"}, CodeForbiddenOption},
		{"keyring override", []string{"install", "--gpgdir=/tmp"}, CodeForbiddenOption},
		{"cachedir override", []string{"install", "--cachedir=/tmp"}, CodeForbiddenOption},
		{"logfile override", []string{"install", "--logfile=/tmp/log"}, CodeForbiddenOption},
		{"local package operand", []string{"install", "-U"}, CodeForbiddenOption},
		{"path operand", []string{"install", "../pkg.pkg.tar.zst"}, CodeInvalidTarget},
		{"url operand", []string{"install", "https://evil.example/pkg"}, CodeInvalidTarget},
		{"newline operand", []string{"remove", "bash\n"}, CodeInvalidPackage},
		{"duplicate", []string{"install", "bash", "bash"}, CodeDuplicateOperand},
		{"too many operands", append([]string{"install"}, makeOperands(MaxTargets+1)...), CodeLimitExceeded},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			req, err := DecodeArgs(tc.args)
			requireCode(t, err, tc.code)
			if !reflect.DeepEqual(req, Request{}) {
				t.Errorf("DecodeArgs on error returned %#v, want zero Request", req)
			}
		})
	}
}

func makeOperands(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "p" + strconvItoa(i)
	}
	return out
}

func TestErrorMessagesAreBoundedAndInputFree(t *testing.T) {
	secret := "--noconfirm-CANARY-" + strings.Repeat("x", 20)
	err := ValidateInstallTarget(secret)
	requireCode(t, err, CodeForbiddenOption)
	if strings.Contains(err.Error(), "CANARY") || strings.Contains(err.Error(), strings.Repeat("x", 20)) {
		t.Errorf("error message echoed untrusted input: %v", err)
	}
	if len(err.Error()) > 256 {
		t.Errorf("error message unexpectedly long: %d bytes", len(err.Error()))
	}
}

func FuzzParseInstallTarget(f *testing.F) {
	for _, seed := range []string{"bash", "core/bash>=1.2", "--noconfirm", "../x", "caf\u00e9", "foo>=", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		target, err := ParseInstallTarget(raw)
		if err != nil {
			return
		}
		if target.Name == "" {
			t.Fatalf("accepted target with empty name: %q", raw)
		}
		req := Request{Action: ActionInstall, Operands: []string{raw}}
		if verr := req.Validate(); verr != nil {
			t.Fatalf("ParseInstallTarget accepted %q but Validate failed: %v", raw, verr)
		}
		args, verr := req.PacmanArgs()
		if verr != nil {
			t.Fatalf("PacmanArgs failed for accepted target %q: %v", raw, verr)
		}
		assertSafePacmanArgs(t, ActionInstall, args)
	})
}

func FuzzDecodeJSON(f *testing.F) {
	f.Add([]byte(`{"schema":"pscku.helper.request.v1","action":"install","operands":["bash"]}`))
	f.Add([]byte(`{"schema":"pscku.helper.request.v1","action":"full-upgrade","operands":[]}`))
	f.Add([]byte(`{"schema":"pscku.helper.request.v1","action":"remove","operands":["bash"]}`))
	f.Add([]byte(`{"action":"install"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := DecodeJSON(data)
		if err != nil {
			return
		}
		args, err := req.PacmanArgs()
		if err != nil {
			t.Fatalf("valid decoded request failed PacmanArgs: %v", err)
		}
		assertSafePacmanArgs(t, req.Action, args)
		encoded, err := EncodeJSON(req)
		if err != nil {
			t.Fatalf("EncodeJSON failed for decoded request: %v", err)
		}
		again, err := DecodeJSON(encoded)
		if err != nil {
			t.Fatalf("DecodeJSON round-trip failed: %v", err)
		}
		if again.Action != req.Action || !reflect.DeepEqual(again.Operands, req.Operands) && !(len(again.Operands) == 0 && len(req.Operands) == 0) {
			t.Fatalf("round-trip mismatch: %#v vs %#v", again, req)
		}
	})
}

func FuzzDecodeLine(f *testing.F) {
	for _, seed := range []string{
		"install bash",
		"remove bash python-pip",
		"full-upgrade",
		"install --noconfirm",
		"",
		"install bash\nremove bash",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) {
		req, err := DecodeLine(line)
		if err != nil {
			return
		}
		encoded, err := EncodeLine(req)
		if err != nil {
			t.Fatalf("EncodeLine failed for decoded request: %v", err)
		}
		again, err := DecodeLine(encoded)
		if err != nil {
			t.Fatalf("DecodeLine round-trip failed: %v", err)
		}
		if again.Action != req.Action || !reflect.DeepEqual(again.Operands, req.Operands) && !(len(again.Operands) == 0 && len(req.Operands) == 0) {
			t.Fatalf("round-trip mismatch: %#v vs %#v", again, req)
		}
	})
}

func FuzzDecodeArgs(f *testing.F) {
	f.Add("install", "bash", true)
	f.Add("remove", "bash", true)
	f.Add("full-upgrade", "", false)
	f.Add("install", "--noconfirm", true)
	f.Fuzz(func(t *testing.T, action string, operand string, withOperand bool) {
		args := []string{action}
		if withOperand {
			args = append(args, operand)
		}
		req, err := DecodeArgs(args)
		if err != nil {
			return
		}
		helperArgs, err := req.HelperArgs()
		if err != nil {
			t.Fatalf("HelperArgs failed: %v", err)
		}
		again, err := DecodeArgs(helperArgs)
		if err != nil {
			t.Fatalf("DecodeArgs round-trip failed: %v", err)
		}
		if again.Action != req.Action || !reflect.DeepEqual(again.Operands, req.Operands) && !(len(again.Operands) == 0 && len(req.Operands) == 0) {
			t.Fatalf("round-trip mismatch: %#v vs %#v", again, req)
		}
	})
}
