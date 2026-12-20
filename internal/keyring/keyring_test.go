package keyring

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	testFPR1 = "0123456789ABCDEF0123456789ABCDEF01234567"
	testFPR2 = "FEDCBA9876543210FEDCBA9876543210FEDCBA98"
)

var testFPR64 = strings.Repeat("0123456789ABCDEF", 4)

// --- fixtures (never real keys) ---

func packet(tag byte, body []byte) []byte {
	if len(body) > 191 {
		panic("test packet body too large")
	}
	out := []byte{0xC0 | tag, byte(len(body))}
	return append(out, body...)
}

func oldPacket(tag byte, body []byte) []byte {
	if len(body) > 255 {
		panic("test packet body too large")
	}
	return append([]byte{0x80 | (tag << 2), byte(len(body))}, body...)
}

func publicKeyBody() []byte {
	// Minimal structural public-key packet body (version 4, timestamp, algo,
	// fake MPI bytes). Packet validation in this package only checks framing;
	// tests never invoke gpg.
	return []byte{4, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
}

func validKeyBytes() []byte {
	var out []byte
	out = append(out, packet(6, publicKeyBody())...)
	out = append(out, packet(13, []byte("Test User <test@example.invalid>"))...)
	out = append(out, packet(2, []byte{4, 0, 1, 2, 3, 4, 5, 6})...)
	return out
}

func armorWithType(data []byte, blockType string, crcOverride *string) []byte {
	b64 := base64.StdEncoding.EncodeToString(data)
	var body strings.Builder
	for len(b64) > 64 {
		body.WriteString(b64[:64])
		body.WriteByte('\n')
		b64 = b64[64:]
	}
	body.WriteString(b64)
	body.WriteByte('\n')
	crc := crc24(data)
	crcRaw := []byte{byte(crc >> 16), byte(crc >> 8), byte(crc)}
	crcB64 := base64.StdEncoding.EncodeToString(crcRaw)
	if crcOverride != nil {
		crcB64 = *crcOverride
	}
	header := "-----BEGIN " + blockType + "-----"
	footer := "-----END " + blockType + "-----"
	return []byte(header + "\n\n" + body.String() + "=" + crcB64 + "\n" + footer + "\n")
}

func armorPublic(data []byte) []byte {
	return armorWithType(data, "PGP PUBLIC KEY BLOCK", nil)
}

func writeFixture(t *testing.T, name string, data []byte) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	return path
}

// --- fake gpg runner ---

type fakeCall struct {
	name string
	args []string
	env  []string
}

type fakeRunner struct {
	mu      sync.Mutex
	calls   []fakeCall
	root    string
	handler func(call fakeCall) ([]byte, error)
}

func newFakeRunner(t *testing.T, root string) *fakeRunner {
	t.Helper()
	f := &fakeRunner{root: root}
	f.handler = f.defaultHandler
	return f
}

func (f *fakeRunner) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	f.mu.Lock()
	call := fakeCall{name: name, args: append([]string(nil), args...), env: append([]string(nil), env...)}
	f.calls = append(f.calls, call)
	handler := f.handler
	f.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	return handler(call)
}

func (f *fakeRunner) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeRunner) snapshotCalls() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func (f *fakeRunner) defaultHandler(call fakeCall) ([]byte, error) {
	if call.name != GPGBinary {
		return nil, fmt.Errorf("fake runner: unexpected executable %q", call.name)
	}
	home := argValue(call.args, "--homedir")
	if home == "" {
		return nil, errors.New("fake runner: missing --homedir")
	}
	if hasArg(call.args, "--list-secret-keys") {
		return []byte(fmt.Sprintf("[GNUPG:] KEY_CONSIDERED %s 0\n", testFPR1)), nil
	}
	return nil, errors.New("fake runner: unconfigured call")
}

func argValue(args []string, flag string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

func hasArg(args []string, want string) bool {
	return slices.Contains(args, want)
}

func envMap(env []string) map[string]string {
	out := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			out[k] = v
		}
	}
	return out
}

func importStatus(fprs ...string) []byte {
	var b strings.Builder
	for _, fpr := range fprs {
		fmt.Fprintf(&b, "[GNUPG:] IMPORT_OK %s 0\n", fpr)
	}
	n := len(fprs)
	if n == 0 {
		n = 1
	}
	fmt.Fprintf(&b, "[GNUPG:] IMPORT_RES %d %d 0 1 0 0 0 0 0 0 0 0 0 0\n", n, n)
	return []byte(b.String())
}

func colonKeyLine(validity string, expiry string, fpr string) string {
	return fmt.Sprintf("pub:%s:2048:1:0123456789ABCDEF:1600000000:%s::u:::scESC::::::23::0:\nfpr:::::::::%s:\nuid:u::::1600000000::HASH::Test User <test@example.invalid>::::::::::0:\n", validity, expiry, fpr)
}

func colonKeys(fprs []string) []byte {
	var b strings.Builder
	for _, fpr := range fprs {
		b.WriteString(colonKeyLine("u", "", fpr))
	}
	return []byte(b.String())
}

// gpgFake configures a fake runner for the import/list flow.
type gpgFake struct {
	fake *fakeRunner

	mu sync.Mutex

	importPlan     [][]string
	importCall     int
	importRaw      []byte
	importErr      error
	importRawQueue [][]byte

	createKeyFiles   bool
	createSecretDir  bool
	createUnknown    bool
	pubringSymlinkTo string
	extraEphemeral   bool

	homeFPRs map[string][]string

	listKeysQueue    [][]string
	listKeysRawQueue [][]byte
	listKeysErr      error

	listSecretRaw []byte
	listSecretErr error

	stagedPaths []string
	stagedData  [][]byte
}

func newGPG(t *testing.T, root string) *gpgFake {
	t.Helper()
	g := &gpgFake{
		homeFPRs:       make(map[string][]string),
		createKeyFiles: true,
	}
	g.fake = newFakeRunner(t, root)
	g.fake.handler = g.handle
	return g
}

func (g *gpgFake) calls() []fakeCall { return g.fake.snapshotCalls() }
func (g *gpgFake) callCount() int    { return g.fake.callCount() }

func (g *gpgFake) handle(call fakeCall) ([]byte, error) {
	if call.name != GPGBinary {
		return nil, fmt.Errorf("unexpected executable %q", call.name)
	}
	home := argValue(call.args, "--homedir")
	if home == "" {
		return nil, errors.New("missing --homedir")
	}
	info, err := os.Lstat(home)
	if err != nil {
		return nil, fmt.Errorf("homedir missing: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, fmt.Errorf("homedir not private 0700 dir: %v", info.Mode())
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	switch {
	case hasArg(call.args, "--import"):
		if g.importErr != nil {
			return nil, g.importErr
		}
		staged := call.args[len(call.args)-1]
		sinfo, err := os.Lstat(staged)
		if err != nil {
			return nil, fmt.Errorf("staged key file missing: %w", err)
		}
		if !sinfo.Mode().IsRegular() || sinfo.Mode().Perm() != 0o600 {
			return nil, fmt.Errorf("staged key file not regular 0600: %v", sinfo.Mode())
		}
		data, err := os.ReadFile(staged)
		if err != nil {
			return nil, err
		}
		g.stagedPaths = append(g.stagedPaths, staged)
		g.stagedData = append(g.stagedData, data)
		idx := g.importCall
		g.importCall++
		var fprs []string
		if idx < len(g.importPlan) {
			fprs = append([]string(nil), g.importPlan[idx]...)
		}
		g.homeFPRs[home] = append(g.homeFPRs[home], fprs...)
		if err := g.materializeHome(home, fprs); err != nil {
			return nil, err
		}
		if len(g.importRawQueue) > 0 {
			raw := g.importRawQueue[0]
			g.importRawQueue = g.importRawQueue[1:]
			return raw, nil
		}
		if g.importRaw != nil {
			return g.importRaw, nil
		}
		return importStatus(fprs...), nil
	case hasArg(call.args, "--list-secret-keys"):
		if g.listSecretErr != nil {
			return nil, g.listSecretErr
		}
		if g.listSecretRaw != nil {
			return append([]byte(nil), g.listSecretRaw...), nil
		}
		return []byte{}, nil
	case hasArg(call.args, "--list-keys"):
		if g.listKeysErr != nil {
			return nil, g.listKeysErr
		}
		if len(g.listKeysRawQueue) > 0 {
			raw := g.listKeysRawQueue[0]
			g.listKeysRawQueue = g.listKeysRawQueue[1:]
			return raw, nil
		}
		if len(g.listKeysQueue) > 0 {
			fprs := g.listKeysQueue[0]
			g.listKeysQueue = g.listKeysQueue[1:]
			return colonKeys(fprs), nil
		}
		return colonKeys(g.homeFPRs[home]), nil
	default:
		return nil, errors.New("unexpected gpg invocation in test")
	}
}

func (g *gpgFake) materializeHome(home string, fprs []string) error {
	if g.createKeyFiles {
		content := "kbx:" + strings.Join(fprs, ",")
		if err := os.WriteFile(filepath.Join(home, "pubring.kbx"), []byte(content), 0o600); err != nil {
			return err
		}
		if err := os.Chmod(filepath.Join(home, "pubring.kbx"), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(home, "trustdb.gpg"), []byte("trustdb"), 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(home, "random_seed"), []byte("seed"), 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(home, "S.gpg-agent"), []byte("socket"), 0o600); err != nil {
			return err
		}
	}
	if g.extraEphemeral {
		if err := os.WriteFile(filepath.Join(home, "S.gpg-agent.ssh"), []byte("socket"), 0o600); err != nil {
			return err
		}
	}
	if g.createSecretDir {
		if err := os.Mkdir(filepath.Join(home, "private-keys-v1.d"), 0o700); err != nil {
			return err
		}
	}
	if g.createUnknown {
		if err := os.WriteFile(filepath.Join(home, "unknown-file"), []byte("x"), 0o600); err != nil {
			return err
		}
	}
	if g.pubringSymlinkTo != "" {
		_ = os.Remove(filepath.Join(home, "pubring.kbx"))
		if err := os.Symlink(g.pubringSymlinkTo, filepath.Join(home, "pubring.kbx")); err != nil {
			return err
		}
	}
	return nil
}

func assertErrorKind(t *testing.T, err error, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error kind %v, got nil", want)
	}
	if !errors.Is(err, want) {
		t.Fatalf("expected errors.Is(%v, %v), got %v", err, want, err)
	}
	var ke *Error
	if !errors.As(err, &ke) {
		t.Fatalf("expected *Error, got %T: %v", err, err)
	}
}

func assertNoEntries(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		t.Fatalf("read dir %s: %v", dir, err)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("expected %s to have no entries, got %v", dir, names)
	}
}

func assertPrivateDir(t *testing.T, path string) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("%s is not a private 0700 directory: %v", path, info.Mode())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		t.Fatalf("%s is not owned by current euid", path)
	}
}

func assertPrivateFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("%s is not a private 0600 regular file: %v", path, info.Mode())
	}
}

func newManager(t *testing.T, root string, g *gpgFake) *Manager {
	t.Helper()
	m := New(root, g.fake)
	m.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
	return m
}

// --- tests ---

func TestNormalizeFingerprintAndSourceID(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{strings.ToLower(testFPR1), testFPR1},
		{testFPR1, testFPR1},
		{strings.ToLower(testFPR64), testFPR64},
	} {
		got, err := NormalizeFingerprint(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeFingerprint(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{
		"", strings.Repeat("a", 39), strings.Repeat("a", 41), strings.Repeat("a", 63), strings.Repeat("a", 65),
		" " + testFPR1, testFPR1 + " ", strings.ReplaceAll(testFPR1, "0", "g"),
		testFPR1[:20] + " " + testFPR1[21:], "0x" + testFPR1[:38],
	} {
		_, err := NormalizeFingerprint(bad)
		assertErrorKind(t, err, ErrInvalidFingerprint)
	}
	if _, err := NormalizeFingerprints(nil); !errors.Is(err, ErrInvalidFingerprint) {
		t.Fatalf("expected empty fingerprint list rejection, got %v", err)
	}
	if _, err := NormalizeFingerprints([]string{testFPR1, strings.ToLower(testFPR1)}); !errors.Is(err, ErrInvalidFingerprint) {
		t.Fatalf("expected duplicate fingerprint rejection, got %v", err)
	}
	got, err := NormalizeFingerprints([]string{strings.ToLower(testFPR2), testFPR1})
	if err != nil || len(got) != 2 || got[0] != testFPR2 || got[1] != testFPR1 {
		t.Fatalf("unexpected normalized list %v, %v", got, err)
	}

	for _, good := range []string{"a", "example", "a-b_c9", strings.Repeat("a", 32)} {
		if err := ValidateSourceID(good); err != nil {
			t.Fatalf("ValidateSourceID(%q) unexpected error: %v", good, err)
		}
	}
	for _, bad := range []string{
		"", "A", "Upper", "-lead", "_lead", "a.b", "a/b", "../x", "a b", "a\n", strings.Repeat("a", 33),
		"official", "external", "aur", "local", ".hidden",
	} {
		err := ValidateSourceID(bad)
		assertErrorKind(t, err, ErrInvalidSourceID)
	}
	root := t.TempDir()
	dir, err := KeyringDir(root, "example")
	if err != nil {
		t.Fatalf("KeyringDir: %v", err)
	}
	want := filepath.Join(root, "v1", "keyrings", "example")
	if dir != want {
		t.Fatalf("KeyringDir = %q, want %q", dir, want)
	}
	if _, err := KeyringDir(root, "../escape"); !errors.Is(err, ErrInvalidSourceID) {
		t.Fatalf("expected traversal rejection, got %v", err)
	}
}

func TestSanitizedEnv(t *testing.T) {
	env, err := SanitizedEnv("/state/v1/keyrings/x", "/state/v1/keyrings/x-tmp")
	if err != nil {
		t.Fatalf("SanitizedEnv: %v", err)
	}
	if len(env) != 5 {
		t.Fatalf("expected exactly 5 allowlisted env vars, got %d: %v", len(env), env)
	}
	em := envMap(env)
	for k, want := range map[string]string{
		"HOME":      "/state/v1/keyrings/x",
		"GNUPGHOME": "/state/v1/keyrings/x",
		"TMPDIR":    "/state/v1/keyrings/x-tmp",
		"LC_ALL":    "C",
		"LANG":      "C",
	} {
		if em[k] != want {
			t.Fatalf("env %s = %q, want %q", k, em[k], want)
		}
	}
	if len(em) != 5 {
		t.Fatalf("unexpected env keys: %v", em)
	}
	for _, bad := range [][2]string{{"", "/tmp/x"}, {"/tmp/x", ""}, {"relative", "/tmp/x"}, {"/tmp/x", "relative"}, {"/", "/tmp/x"}, {"/tmp/x", "/"}, {"/tmp/\x00x", "/tmp/y"}, {"/tmp/\nx", "/tmp/y"}} {
		_, err := SanitizedEnv(bad[0], bad[1])
		assertErrorKind(t, err, ErrInvalidArgument)
	}
}

func TestValidateKeyMaterial(t *testing.T) {
	valid := validKeyBytes()
	if err := ValidateKeyMaterial(valid); err != nil {
		t.Fatalf("valid binary key rejected: %v", err)
	}
	validArmor := armorPublic(valid)
	if err := ValidateKeyMaterial(validArmor); err != nil {
		t.Fatalf("valid armored key rejected: %v", err)
	}
	withHeaders := bytes.Replace(validArmor, []byte("\n\n"), []byte("\nComment: test\n\n"), 1)
	if err := ValidateKeyMaterial(withHeaders); err != nil {
		t.Fatalf("armored key with header rejected: %v", err)
	}
	// Binary key material may contain NUL bytes.
	if err := ValidateKeyMaterial(append([]byte{}, valid...)); err != nil {
		t.Fatalf("binary key with NULs rejected: %v", err)
	}

	secretNew := packet(5, publicKeyBody())
	assertErrorKind(t, ValidateKeyMaterial(secretNew), ErrSecretKey)
	secretSubkey := packet(7, publicKeyBody())
	assertErrorKind(t, ValidateKeyMaterial(secretSubkey), ErrSecretKey)
	secretOld := oldPacket(5, publicKeyBody())
	assertErrorKind(t, ValidateKeyMaterial(secretOld), ErrSecretKey)
	assertErrorKind(t, ValidateKeyMaterial(armorPublic(secretNew)), ErrSecretKey)
	privateArmor := armorWithType(valid, "PGP PRIVATE KEY BLOCK", nil)
	assertErrorKind(t, ValidateKeyMaterial(privateArmor), ErrSecretKey)
	secretArmor := armorWithType(valid, "PGP SECRET KEY BLOCK", nil)
	assertErrorKind(t, ValidateKeyMaterial(secretArmor), ErrSecretKey)

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"whitespace", []byte(" \n\t")},
		{"garbage", []byte("not a key")},
		{"truncated header", []byte{0xC6}},
		{"truncated new length", []byte{0xC6, 192}},
		{"truncated body", []byte{0xC6, 10, 4, 0, 0, 0}},
		{"truncated old body", []byte{0x98, 10, 4, 0, 0, 0}},
		{"indeterminate old length", []byte{0x9B, 0, 0}},
		{"partial new length", []byte{0xE0, 0, 0}},
		{"unknown tag", []byte{0xCA, 1, 0}},
		{"no pubkey", packet(2, []byte{4, 0, 1})},
		{"short pubkey", packet(6, []byte{4, 0, 1})},
		{"empty userid", append(packet(6, publicKeyBody()), packet(13, nil)...)},
		{"old secret indeterminate length", []byte{0x97}},
		{"armor wrong type", armorWithType(valid, "PGP MESSAGE", nil)},
		{"armor truncated", []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n")},
		{"armor invalid base64", []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!!\n-----END PGP PUBLIC KEY BLOCK-----\n")},
	} {
		if err := ValidateKeyMaterial(tc.data); !errors.Is(err, ErrMalformedKey) && !errors.Is(err, ErrSecretKey) {
			t.Errorf("%s: expected malformed/secret rejection, got %v", tc.name, err)
		}
	}

	// Bad CRC.
	crc := crc24(valid)
	good := base64.StdEncoding.EncodeToString([]byte{byte(crc >> 16), byte(crc >> 8), byte(crc)})
	badCRC := "AAAA"
	if good == badCRC {
		badCRC = "AAAB"
	}
	assertErrorKind(t, ValidateKeyMaterial(armorWithType(valid, "PGP PUBLIC KEY BLOCK", &badCRC)), ErrMalformedKey)
	// Trailing data after footer.
	trailing := append(append([]byte{}, validArmor...), []byte("junk\n")...)
	assertErrorKind(t, ValidateKeyMaterial(trailing), ErrMalformedKey)
	// Too large for direct validation.
	big := make([]byte, MaxKeyFileBytes+1)
	assertErrorKind(t, ValidateKeyMaterial(big), ErrKeyFileTooLarge)
}

func TestImportPublishesPrivateKeyringAndInvocationSafety(t *testing.T) {
	t.Setenv("GNUPGHOME", "/home/user/.gnupg")
	t.Setenv("GPG_AGENT_INFO", "/home/user/.gnupg/S.gpg-agent:123:1")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("PATH", "/tmp/evilbin:/usr/bin")

	root := filepath.Join(t.TempDir(), "pscku")
	sourceID := "example"
	fixture := validKeyBytes()
	keyPath := writeFixture(t, "key.asc", armorPublic(fixture))

	g := newGPG(t, root)
	g.extraEphemeral = true
	g.importPlan = [][]string{{testFPR1}}
	m := newManager(t, root, g)

	res, err := m.Import(context.Background(), sourceID, []string{keyPath}, []string{strings.ToLower(testFPR1)})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if res.SourceID != sourceID || len(res.Fingerprints) != 1 || res.Fingerprints[0] != testFPR1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(res.Imported) != 1 || res.Imported[0] != testFPR1 {
		t.Fatalf("unexpected Imported: %+v", res.Imported)
	}

	target := filepath.Join(root, "v1", "keyrings", sourceID)
	if res.KeyringDir != target {
		t.Fatalf("KeyringDir = %q, want %q", res.KeyringDir, target)
	}
	assertPrivateDir(t, filepath.Join(root, "v1", "keyrings"))
	assertPrivateDir(t, target)
	entries, err := os.ReadDir(target)
	if err != nil {
		t.Fatalf("ReadDir target: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if !slices.Equal(names, []string{"pubring.kbx", "trustdb.gpg"}) {
		t.Fatalf("published keyring entries = %v, want only public keyring files", names)
	}
	for _, name := range names {
		assertPrivateFile(t, filepath.Join(target, name))
	}
	pubring, err := os.ReadFile(filepath.Join(target, "pubring.kbx"))
	if err != nil {
		t.Fatalf("read pubring: %v", err)
	}
	if string(pubring) != "kbx:"+testFPR1 {
		t.Fatalf("unexpected pubring content %q", pubring)
	}
	// No hidden staging or backup directories remain.
	baseEntries, err := os.ReadDir(filepath.Join(root, "v1", "keyrings"))
	if err != nil {
		t.Fatalf("ReadDir keyrings base: %v", err)
	}
	if len(baseEntries) != 1 || baseEntries[0].Name() != sourceID {
		var got []string
		for _, e := range baseEntries {
			got = append(got, e.Name())
		}
		t.Fatalf("unexpected keyrings base entries: %v", got)
	}

	calls := g.calls()
	if len(calls) != 3 {
		t.Fatalf("expected import + list-keys + list-secret-keys calls, got %d", len(calls))
	}
	// Import call.
	ic := calls[0]
	if ic.name != GPGBinary {
		t.Fatalf("gpg executable = %q, want fixed %q", ic.name, GPGBinary)
	}
	for _, want := range []string{"--batch", "--no-tty", "--no-options", "--no-autostart", "--homedir", "--status-fd", "1", "--import"} {
		if !hasArg(ic.args, want) {
			t.Fatalf("import args missing %q: %v", want, ic.args)
		}
	}
	for _, forbidden := range []string{"-c", "sh", "/bin/sh", "bash"} {
		if hasArg(ic.args, forbidden) {
			t.Fatalf("import args unexpectedly contain %q: %v", forbidden, ic.args)
		}
	}
	home := argValue(ic.args, "--homedir")
	if !strings.HasPrefix(home, filepath.Join(root, "v1", "keyrings")+string(os.PathSeparator)) {
		t.Fatalf("homedir %q not under state/v1/keyrings", home)
	}
	stagingRoot := filepath.Dir(home)
	if !strings.HasPrefix(filepath.Base(stagingRoot), ".tmp-"+sourceID+"-") {
		t.Fatalf("homedir staging root %q not hidden staging dir for source", stagingRoot)
	}
	if home == target || strings.HasPrefix(home, target+string(os.PathSeparator)) {
		t.Fatalf("gpg was not given a private staging homedir: %q", home)
	}
	staged := ic.args[len(ic.args)-1]
	if !strings.HasPrefix(staged, stagingRoot+string(os.PathSeparator)) {
		t.Fatalf("staged key file %q not under staging root %q", staged, stagingRoot)
	}
	if len(g.stagedData) != 1 || !bytes.Equal(g.stagedData[0], armorPublic(fixture)) {
		t.Fatalf("staged key file data mismatch")
	}

	// Environment safety.
	em := envMap(ic.env)
	if len(em) != 5 {
		t.Fatalf("expected exactly 5 env vars, got %d: %v", len(em), ic.env)
	}
	if em["HOME"] != home || em["GNUPGHOME"] != home {
		t.Fatalf("HOME/GNUPGHOME not pinned to private homedir: %v", em)
	}
	if em["LC_ALL"] != "C" || em["LANG"] != "C" {
		t.Fatalf("locale not pinned to C: %v", em)
	}
	if !strings.HasPrefix(em["TMPDIR"], stagingRoot+string(os.PathSeparator)) {
		t.Fatalf("TMPDIR %q not under staging root", em["TMPDIR"])
	}
	for _, forbiddenValue := range []string{"/home/user/.gnupg", "/tmp/ssh-agent.sock", "/tmp/evil.so", "/tmp/evilbin"} {
		for _, kv := range ic.env {
			if strings.Contains(kv, forbiddenValue) {
				t.Fatalf("inherited environment leaked into child env: %q", kv)
			}
		}
	}
	for _, forbiddenKey := range []string{"PATH", "GPG_AGENT_INFO", "SSH_AUTH_SOCK", "LD_PRELOAD", "GPG_TTY"} {
		if _, ok := em[forbiddenKey]; ok {
			t.Fatalf("forbidden env key %s present: %v", forbiddenKey, ic.env)
		}
	}

	// List keys call.
	lc := calls[1]
	if !hasArg(lc.args, "--list-keys") || !hasArg(lc.args, "--with-colons") || !hasArg(lc.args, "--fingerprint") {
		t.Fatalf("unexpected list-keys args: %v", lc.args)
	}
	// List secret call.
	sc := calls[2]
	if !hasArg(sc.args, "--list-secret-keys") {
		t.Fatalf("unexpected list-secret-keys args: %v", sc.args)
	}
	for _, c := range calls {
		if c.name != GPGBinary {
			t.Fatalf("non-fixed gpg path used: %q", c.name)
		}
	}
}

func TestImport64CharacterFingerprint(t *testing.T) {
	root := t.TempDir()
	keyPath := writeFixture(t, "key.gpg", validKeyBytes())
	g := newGPG(t, root)
	g.importPlan = [][]string{{testFPR64}}
	m := newManager(t, root, g)
	res, err := m.Import(context.Background(), "src64", []string{keyPath}, []string{strings.ToLower(testFPR64)})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if len(res.Fingerprints) != 1 || res.Fingerprints[0] != testFPR64 {
		t.Fatalf("unexpected fingerprints: %v", res.Fingerprints)
	}
	target := filepath.Join(root, "v1", "keyrings", "src64")
	assertPrivateDir(t, target)
}

func TestImportRejectsInvalidInputsBeforeGPG(t *testing.T) {
	validPath := writeFixture(t, "key.gpg", validKeyBytes())
	oversize := writeFixture(t, "big.gpg", make([]byte, 64))
	dirPath := t.TempDir()
	missing := filepath.Join(t.TempDir(), "missing.gpg")
	symlinkPath := filepath.Join(t.TempDir(), "link.gpg")
	if err := os.Symlink(validPath, symlinkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	malformedPath := writeFixture(t, "bad.gpg", []byte("not a key"))
	secretPath := writeFixture(t, "secret.gpg", armorPublic(packet(5, publicKeyBody())))

	cases := []struct {
		name     string
		id       string
		keyFiles []string
		fprs     []string
		maxBytes int64
		want     error
	}{
		{"invalid source id traversal", "../escape", []string{validPath}, []string{testFPR1}, 0, ErrInvalidSourceID},
		{"reserved source id", "official", []string{validPath}, []string{testFPR1}, 0, ErrInvalidSourceID},
		{"no fingerprints", "src", []string{validPath}, nil, 0, ErrInvalidFingerprint},
		{"bad fingerprint", "src", []string{validPath}, []string{"abc"}, 0, ErrInvalidFingerprint},
		{"duplicate fingerprints", "src", []string{validPath}, []string{testFPR1, strings.ToLower(testFPR1)}, 0, ErrInvalidFingerprint},
		{"no key files", "src", nil, []string{testFPR1}, 0, ErrInvalidArgument},
		{"too many key files", "src", slices.Repeat([]string{validPath}, MaxKeyFiles+1), []string{testFPR1}, 0, ErrKeyFileTooMany},
		{"missing key file", "src", []string{missing}, []string{testFPR1}, 0, ErrIO},
		{"symlink key file", "src", []string{symlinkPath}, []string{testFPR1}, 0, ErrSymlink},
		{"directory key file", "src", []string{dirPath}, []string{testFPR1}, 0, ErrInsecurePath},
		{"oversized key file", "src", []string{oversize}, []string{testFPR1}, 16, ErrKeyFileTooLarge},
		{"malformed key material", "src", []string{malformedPath}, []string{testFPR1}, 0, ErrMalformedKey},
		{"secret key material", "src", []string{secretPath}, []string{testFPR1}, 0, ErrSecretKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "pscku")
			g := newGPG(t, root)
			m := newManager(t, root, g)
			if tc.maxBytes > 0 {
				m.MaxKeyFileBytes = tc.maxBytes
			}
			_, err := m.Import(context.Background(), tc.id, tc.keyFiles, tc.fprs)
			assertErrorKind(t, err, tc.want)
			if g.callCount() != 0 {
				t.Fatalf("gpg was invoked for rejected input: %v", g.calls())
			}
			if _, statErr := os.Lstat(filepath.Join(root, "v1", "keyrings")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("state tree was created for rejected input: %v", statErr)
			}
		})
	}
}

func TestImportAcceptsKeyConsideredStatus(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pscku")
	keyPath := writeFixture(t, "key.gpg", validKeyBytes())
	g := newGPG(t, root)
	g.importPlan = [][]string{{testFPR1}}
	g.importRaw = []byte(fmt.Sprintf("[GNUPG:] KEY_CONSIDERED %s 0\n[GNUPG:] IMPORT_OK %s 1\n[GNUPG:] IMPORT_RES 1 0 0 1 0 0 0 0 0 0 0 0 0 0\n", testFPR1, testFPR1))
	m := newManager(t, root, g)
	if _, err := m.Import(context.Background(), "src", []string{keyPath}, []string{testFPR1}); err != nil {
		t.Fatalf("Import with KEY_CONSIDERED status failed: %v", err)
	}
}

func TestImportStatusParsingRejections(t *testing.T) {
	okLine := fmt.Sprintf("[GNUPG:] IMPORT_OK %s 0\n", testFPR1)
	okRes := "[GNUPG:] IMPORT_RES 1 1 0 1 0 0 0 0 0 0 0 0 0 0\n"
	cases := []struct {
		name string
		raw  string
		want error
	}{
		{"empty status", "", ErrGPGStatus},
		{"missing result", okLine, ErrGPGStatus},
		{"missing import ok", okRes, ErrGPGStatus},
		{"import problem", okLine + "[GNUPG:] IMPORT_PROBLEM 1\n" + okRes, ErrGPGStatus},
		{"nodata", okLine + "[GNUPG:] NODATA 1\n" + okRes, ErrGPGStatus},
		{"import check", okLine + "[GNUPG:] IMPORT_CHECK " + testFPR1 + " 1\n" + okRes, ErrGPGStatus},
		{"duplicate result", okLine + okRes + okRes, ErrGPGStatus},
		{"not imported", okLine + "[GNUPG:] IMPORT_RES 1 1 0 1 0 0 0 0 0 0 0 0 0 1\n", ErrGPGStatus},
		{"no keys imported", okLine + "[GNUPG:] IMPORT_RES 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n", ErrGPGStatus},
		{"secret read", okLine + "[GNUPG:] IMPORT_RES 1 1 0 1 0 0 0 0 0 1 0 0 0 0\n", ErrSecretKey},
		{"secret imported", okLine + "[GNUPG:] IMPORT_RES 1 1 0 1 0 0 0 0 0 0 1 0 0 0\n", ErrSecretKey},
		{"secret duplicate", okLine + "[GNUPG:] IMPORT_RES 1 1 0 1 0 0 0 0 0 0 0 1 0 0\n", ErrSecretKey},
		{"bad prefix", "hello\n", ErrGPGOutput},
		{"truncated newline", okLine + strings.TrimSuffix(okRes, "\n"), ErrGPGOutput},
		{"blank line", okLine + "\n" + okRes, ErrGPGOutput},
		{"empty line only", "\n", ErrGPGOutput},
		{"malformed import ok fingerprint", "[GNUPG:] IMPORT_OK BAD 0\n" + okRes, ErrGPGOutput},
		{"malformed import ok result", fmt.Sprintf("[GNUPG:] IMPORT_OK %s x\n", testFPR1) + okRes, ErrGPGStatus},
		{"malformed import ok fields", fmt.Sprintf("[GNUPG:] IMPORT_OK %s\n", testFPR1) + okRes, ErrGPGStatus},
		{"malformed result field count", okLine + "[GNUPG:] IMPORT_RES 1 1 0 1 0 0 0 0 0 0 0 0 0\n", ErrGPGStatus},
		{"unexpected status tag", okLine + "[GNUPG:] NEWSIG\n" + okRes, ErrGPGStatus},
		{"non-numeric result", okLine + "[GNUPG:] IMPORT_RES 1 x 0 1 0 0 0 0 0 0 0 0 0 0\n", ErrGPGStatus},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "pscku")
			keyPath := writeFixture(t, "key.gpg", validKeyBytes())
			g := newGPG(t, root)
			g.importPlan = [][]string{{testFPR1}}
			g.importRaw = []byte(tc.raw)
			m := newManager(t, root, g)
			_, err := m.Import(context.Background(), "src", []string{keyPath}, []string{testFPR1})
			assertErrorKind(t, err, tc.want)
			target := filepath.Join(root, "v1", "keyrings", "src")
			if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("keyring was published despite failed status: %v", statErr)
			}
			assertNoEntries(t, filepath.Join(root, "v1", "keyrings"))
		})
	}
}

func TestImportListKeyRejectionsAndExpiry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	past := fmt.Sprintf("%d", now.Unix()-10)
	future := fmt.Sprintf("%d", now.Add(24*time.Hour).Unix())
	validPubLine := fmt.Sprintf("pub:u:2048:1:0123456789ABCDEF:1600000000::u:::scESC::::::23::0:\nfpr:::::::::%s:\n", testFPR1)

	cases := []struct {
		name  string
		raw   string
		want  error
		setup func(*gpgFake)
	}{
		{"expired flag", string(colonKeyLine("e", "", testFPR1)), ErrExpiredKey, nil},
		{"revoked flag", string(colonKeyLine("r", "", testFPR1)), ErrRevokedKey, nil},
		{"disabled flag", string(colonKeyLine("d", "", testFPR1)), ErrDisabledKey, nil},
		{"invalid flag", string(colonKeyLine("i", "", testFPR1)), ErrInvalidKey, nil},
		{"expired timestamp", string(colonKeyLine("u", past, testFPR1)), ErrExpiredKey, nil},
		{"malformed expiry", string(colonKeyLine("u", "not-a-time", testFPR1)), ErrGPGOutput, nil},
		{"negative expiry", string(colonKeyLine("u", "-5", testFPR1)), ErrGPGOutput, nil},
		{"invalid fingerprint length", fmt.Sprintf("pub:u:2048:1:KEY:1600000000::u:::scESC::::::23::0:\nfpr:::::::::%s:\n", testFPR1[:39]), ErrGPGOutput, nil},
		{"missing fingerprint before uid", fmt.Sprintf("pub:u:2048:1:KEY:1600000000::u:::scESC::::::23::0:\nuid:u::::1::H::x::::::::::0:\n"), ErrGPGOutput, nil},
		{"raw fingerprint short", "fpr:::::::::" + testFPR1 + ":\n", ErrGPGOutput, nil},
		{"duplicate primary", validPubLine + validPubLine, ErrGPGOutput, nil},
		{"unknown record", validPubLine + "weird:u:x\n", ErrGPGOutput, nil},
		{"truncated pub record", "pub:u\n", ErrGPGOutput, nil},
		{"missing pub", string(colonKeyLine("u", "", testFPR2)), ErrFingerprintMismatch, nil},
		{"secret listing", string(colonKeys([]string{testFPR1})), ErrSecretKey, func(g *gpgFake) {
			g.listSecretRaw = []byte(strings.Replace(string(colonKeyLine("u", "", testFPR1)), "pub:", "sec:", 1))
		}},
		{"secret directory in home", string(colonKeys([]string{testFPR1})), ErrSecretKey, func(g *gpgFake) {
			g.createSecretDir = true
		}},
		{"unknown file in home", string(colonKeys([]string{testFPR1})), ErrInsecurePath, func(g *gpgFake) {
			g.createUnknown = true
		}},
		{"pubring symlink in home", string(colonKeys([]string{testFPR1})), ErrSymlink, func(g *gpgFake) {
			g.pubringSymlinkTo = os.DevNull
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "pscku")
			keyPath := writeFixture(t, "key.gpg", validKeyBytes())
			g := newGPG(t, root)
			g.importPlan = [][]string{{testFPR1}}
			g.listKeysRawQueue = [][]byte{[]byte(tc.raw)}
			if tc.setup != nil {
				tc.setup(g)
			}
			m := newManager(t, root, g)
			_, err := m.Import(context.Background(), "src", []string{keyPath}, []string{testFPR1})
			assertErrorKind(t, err, tc.want)
			target := filepath.Join(root, "v1", "keyrings", "src")
			if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("keyring published despite rejection: %v", statErr)
			}
			assertNoEntries(t, filepath.Join(root, "v1", "keyrings"))
		})
	}

	t.Run("future expiry accepted", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "pscku")
		keyPath := writeFixture(t, "key.gpg", validKeyBytes())
		g := newGPG(t, root)
		g.importPlan = [][]string{{testFPR1}}
		g.listKeysRawQueue = [][]byte{[]byte(colonKeyLine("u", future, testFPR1))}
		m := newManager(t, root, g)
		if _, err := m.Import(context.Background(), "src", []string{keyPath}, []string{testFPR1}); err != nil {
			t.Fatalf("future-expiry key rejected: %v", err)
		}
	})

	t.Run("list secret error", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "pscku")
		keyPath := writeFixture(t, "key.gpg", validKeyBytes())
		g := newGPG(t, root)
		g.importPlan = [][]string{{testFPR1}}
		g.listSecretErr = errors.New("boom")
		m := newManager(t, root, g)
		_, err := m.Import(context.Background(), "src", []string{keyPath}, []string{testFPR1})
		assertErrorKind(t, err, ErrGPG)
	})
}

func TestImportFingerprintMismatches(t *testing.T) {
	cases := []struct {
		name     string
		expected []string
		plan     [][]string
		list     [][]string
		lets     [][]string
		wantFPR  string
	}{
		{"imported key not configured", []string{testFPR1}, [][]string{{testFPR2}}, nil, nil, testFPR2},
		{"configured key missing", []string{testFPR1, testFPR2}, [][]string{{testFPR1}}, nil, nil, testFPR2},
		{"extra key in keyring", []string{testFPR1}, [][]string{{testFPR1, testFPR2}}, nil, nil, testFPR2},
		{"multiple inputs one unexpected", []string{testFPR1}, [][]string{{testFPR1}, {testFPR2}}, nil, nil, testFPR2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "pscku")
			keyPath := writeFixture(t, "key.gpg", validKeyBytes())
			g := newGPG(t, root)
			g.importPlan = tc.plan
			var files []string
			for range tc.plan {
				files = append(files, keyPath)
			}
			m := newManager(t, root, g)
			_, err := m.Import(context.Background(), "src", files, tc.expected)
			assertErrorKind(t, err, ErrFingerprintMismatch)
			var ke *Error
			if !errors.As(err, &ke) || ke.Fingerprint != tc.wantFPR {
				t.Fatalf("expected mismatch fingerprint %q, got %+v", tc.wantFPR, err)
			}
			target := filepath.Join(root, "v1", "keyrings", "src")
			if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("keyring published despite mismatch: %v", statErr)
			}
			assertNoEntries(t, filepath.Join(root, "v1", "keyrings"))
		})
	}
}

func TestImportGPGErrorAndOutputSanitization(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pscku")
	keyPath := writeFixture(t, "key.gpg", validKeyBytes())
	marker := "SUPER_SECRET_CHILD_OUTPUT_MARKER"
	g := newGPG(t, root)
	g.importPlan = [][]string{{testFPR1}}
	g.importErr = errors.New(marker + " /home/user/private/keyring")
	m := newManager(t, root, g)
	_, err := m.Import(context.Background(), "src", []string{keyPath}, []string{testFPR1})
	assertErrorKind(t, err, ErrGPG)
	if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "/home/user/private") {
		t.Fatalf("error leaked child output: %v", err)
	}
	assertNoEntries(t, filepath.Join(root, "v1", "keyrings"))

	// Malformed status output must not be echoed either.
	root2 := filepath.Join(t.TempDir(), "pscku")
	g2 := newGPG(t, root2)
	g2.importPlan = [][]string{{testFPR1}}
	g2.importRaw = []byte(marker + "\n")
	m2 := newManager(t, root2, g2)
	_, err = m2.Import(context.Background(), "src", []string{keyPath}, []string{testFPR1})
	assertErrorKind(t, err, ErrGPGOutput)
	if strings.Contains(err.Error(), marker) {
		t.Fatalf("error leaked raw gpg line: %v", err)
	}
}

func TestImportExistingKeyringAtomicReplacementAndFailureIsolation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pscku")
	sourceID := "example"
	target := filepath.Join(root, "v1", "keyrings", sourceID)
	base := filepath.Join(root, "v1", "keyrings")
	keyPath := writeFixture(t, "key.gpg", validKeyBytes())
	keyPath2 := writeFixture(t, "key2.gpg", validKeyBytes())

	// Initial import of fpr1.
	g1 := newGPG(t, root)
	g1.importPlan = [][]string{{testFPR1}}
	m1 := newManager(t, root, g1)
	if _, err := m1.Import(context.Background(), sourceID, []string{keyPath}, []string{testFPR1}); err != nil {
		t.Fatalf("initial Import: %v", err)
	}
	origPubring, err := os.ReadFile(filepath.Join(target, "pubring.kbx"))
	if err != nil {
		t.Fatalf("read pubring: %v", err)
	}
	origTrust, err := os.ReadFile(filepath.Join(target, "trustdb.gpg"))
	if err != nil {
		t.Fatalf("read trustdb: %v", err)
	}

	// Failed import leaves existing keyring byte-for-byte intact.
	t.Run("import failure preserves existing", func(t *testing.T) {
		g := newGPG(t, root)
		g.listKeysQueue = [][]string{{testFPR1}} // inspect existing
		g.importPlan = [][]string{{testFPR2}}
		g.importErr = errors.New("import failed")
		m := newManager(t, root, g)
		_, err := m.Import(context.Background(), sourceID, []string{keyPath2}, []string{testFPR1, testFPR2})
		assertErrorKind(t, err, ErrGPG)
		got, _ := os.ReadFile(filepath.Join(target, "pubring.kbx"))
		if !bytes.Equal(got, origPubring) {
			t.Fatalf("existing pubring modified after failed import: %q", got)
		}
		gotT, _ := os.ReadFile(filepath.Join(target, "trustdb.gpg"))
		if !bytes.Equal(gotT, origTrust) {
			t.Fatalf("existing trustdb modified after failed import")
		}
		assertPrivateDir(t, target)
		assertNoHiddenEntries(t, base)
	})

	// Mismatch after successful gpg import also leaves existing untouched.
	t.Run("mismatch preserves existing", func(t *testing.T) {
		g := newGPG(t, root)
		g.listKeysQueue = [][]string{{testFPR1}, {testFPR1, testFPR2}}
		g.importPlan = [][]string{{testFPR2}}
		m := newManager(t, root, g)
		_, err := m.Import(context.Background(), sourceID, []string{keyPath2}, []string{testFPR1})
		assertErrorKind(t, err, ErrFingerprintMismatch)
		got, _ := os.ReadFile(filepath.Join(target, "pubring.kbx"))
		if !bytes.Equal(got, origPubring) {
			t.Fatalf("existing pubring modified after mismatch: %q", got)
		}
		assertPrivateDir(t, target)
		assertNoHiddenEntries(t, base)
	})

	// Successful replacement publishes new keyring atomically.
	t.Run("successful replacement", func(t *testing.T) {
		g := newGPG(t, root)
		g.listKeysQueue = [][]string{{testFPR1}, {testFPR1, testFPR2}}
		g.importPlan = [][]string{{testFPR2}}
		m := newManager(t, root, g)
		res, err := m.Import(context.Background(), sourceID, []string{keyPath2}, []string{testFPR1, testFPR2})
		if err != nil {
			t.Fatalf("replacement Import: %v", err)
		}
		if !slices.Equal(res.Fingerprints, []string{testFPR1, testFPR2}) {
			t.Fatalf("unexpected fingerprints: %v", res.Fingerprints)
		}
		if !slices.Equal(res.Imported, []string{testFPR2}) {
			t.Fatalf("unexpected imported: %v", res.Imported)
		}
		got, err := os.ReadFile(filepath.Join(target, "pubring.kbx"))
		if err != nil {
			t.Fatalf("read new pubring: %v", err)
		}
		if string(got) != "kbx:"+testFPR2 {
			t.Fatalf("unexpected replaced pubring content %q", got)
		}
		assertPrivateDir(t, target)
		assertPrivateFile(t, filepath.Join(target, "pubring.kbx"))
		assertNoHiddenEntries(t, base)
	})
}

func assertNoHiddenEntries(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", dir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Fatalf("leftover hidden entry in %s: %s", dir, e.Name())
		}
	}
}

func TestImportConfinementAndInsecurePaths(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pscku")
	keyPath := writeFixture(t, "key.gpg", validKeyBytes())

	t.Run("target symlink rejected", func(t *testing.T) {
		r := filepath.Join(t.TempDir(), "pscku")
		outside := t.TempDir()
		if err := os.MkdirAll(filepath.Join(r, "v1", "keyrings"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(r, "v1"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(r, "v1", "keyrings"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(r, "v1", "keyrings", "src")); err != nil {
			t.Fatal(err)
		}
		g := newGPG(t, r)
		g.importPlan = [][]string{{testFPR1}}
		m := newManager(t, r, g)
		_, err := m.Import(context.Background(), "src", []string{keyPath}, []string{testFPR1})
		assertErrorKind(t, err, ErrSymlink)
		if entries, _ := os.ReadDir(outside); len(entries) != 0 {
			t.Fatalf("wrote outside state root: %v", entries)
		}
	})

	t.Run("keyrings base symlink rejected", func(t *testing.T) {
		r := filepath.Join(t.TempDir(), "pscku")
		outside := t.TempDir()
		if err := os.MkdirAll(filepath.Join(r, "v1"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(r, "v1", "keyrings")); err != nil {
			t.Fatal(err)
		}
		g := newGPG(t, r)
		g.importPlan = [][]string{{testFPR1}}
		m := newManager(t, r, g)
		_, err := m.Import(context.Background(), "src", []string{keyPath}, []string{testFPR1})
		assertErrorKind(t, err, ErrSymlink)
		if entries, _ := os.ReadDir(outside); len(entries) != 0 {
			t.Fatalf("wrote through symlinked keyrings base: %v", entries)
		}
	})

	t.Run("state root component symlink rejected", func(t *testing.T) {
		base := t.TempDir()
		real := filepath.Join(base, "real")
		if err := os.Mkdir(real, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "link")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		r := filepath.Join(link, "pscku")
		g := newGPG(t, r)
		g.importPlan = [][]string{{testFPR1}}
		m := newManager(t, r, g)
		_, err := m.Import(context.Background(), "src", []string{keyPath}, []string{testFPR1})
		assertErrorKind(t, err, ErrSymlink)
		if _, err := os.Lstat(filepath.Join(real, "pscku")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("created state root through symlinked path")
		}
	})

	t.Run("insecure v1 mode rejected", func(t *testing.T) {
		r := filepath.Join(t.TempDir(), "pscku")
		if err := os.MkdirAll(filepath.Join(r, "v1"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(r, "v1"), 0o777); err != nil {
			t.Fatal(err)
		}
		g := newGPG(t, r)
		g.importPlan = [][]string{{testFPR1}}
		m := newManager(t, r, g)
		_, err := m.Import(context.Background(), "src", []string{keyPath}, []string{testFPR1})
		assertErrorKind(t, err, ErrInsecurePath)
	})

	t.Run("insecure keyrings base mode rejected", func(t *testing.T) {
		r := filepath.Join(t.TempDir(), "pscku")
		base := filepath.Join(r, "v1", "keyrings")
		if err := os.MkdirAll(base, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(r, "v1"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(base, 0o755); err != nil {
			t.Fatal(err)
		}
		g := newGPG(t, r)
		g.importPlan = [][]string{{testFPR1}}
		m := newManager(t, r, g)
		_, err := m.Import(context.Background(), "src", []string{keyPath}, []string{testFPR1})
		assertErrorKind(t, err, ErrInsecurePath)
	})

	t.Run("relative state root rejected", func(t *testing.T) {
		g := newGPG(t, root)
		m := New("relative/root", g.fake)
		_, err := m.Import(context.Background(), "src", []string{keyPath}, []string{testFPR1})
		assertErrorKind(t, err, ErrInvalidArgument)
		if g.callCount() != 0 {
			t.Fatalf("gpg called with invalid state root")
		}
	})
}

func TestVerifyAndFingerprints(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pscku")
	sourceID := "example"
	base := filepath.Join(root, "v1", "keyrings")
	target := filepath.Join(base, sourceID)
	keyPath := writeFixture(t, "key.gpg", validKeyBytes())

	g1 := newGPG(t, root)
	g1.importPlan = [][]string{{testFPR1}}
	m1 := newManager(t, root, g1)
	if _, err := m1.Import(context.Background(), sourceID, []string{keyPath}, []string{testFPR1}); err != nil {
		t.Fatalf("setup import: %v", err)
	}
	beforePub, _ := os.ReadFile(filepath.Join(target, "pubring.kbx"))
	beforeEntries, _ := os.ReadDir(target)

	t.Run("verify success and no target mutation", func(t *testing.T) {
		g := newGPG(t, root)
		g.listKeysQueue = [][]string{{testFPR1}}
		m := newManager(t, root, g)
		res, err := m.Verify(context.Background(), sourceID, []string{strings.ToLower(testFPR1)})
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if res.SourceID != sourceID || res.KeyringDir != target || !slices.Equal(res.Fingerprints, []string{testFPR1}) {
			t.Fatalf("unexpected verify result: %+v", res)
		}
		afterPub, _ := os.ReadFile(filepath.Join(target, "pubring.kbx"))
		if !bytes.Equal(beforePub, afterPub) {
			t.Fatalf("Verify mutated target keyring")
		}
		afterEntries, _ := os.ReadDir(target)
		if len(beforeEntries) != len(afterEntries) {
			t.Fatalf("Verify changed target entries")
		}
		assertNoHiddenEntries(t, base)
		// gpg was given a private copy, not the published path.
		for _, c := range g.calls() {
			home := argValue(c.args, "--homedir")
			if home == target || strings.HasPrefix(home, target+string(os.PathSeparator)) {
				t.Fatalf("Verify ran gpg directly on published keyring: %q", home)
			}
		}
	})

	t.Run("fingerprints sorted", func(t *testing.T) {
		g := newGPG(t, root)
		g.listKeysQueue = [][]string{{testFPR2, testFPR1}}
		m := newManager(t, root, g)
		got, err := m.Fingerprints(context.Background(), sourceID)
		if err != nil {
			t.Fatalf("Fingerprints: %v", err)
		}
		if !slices.Equal(got, []string{testFPR1, testFPR2}) {
			t.Fatalf("Fingerprints = %v", got)
		}
	})

	t.Run("verify missing expected", func(t *testing.T) {
		g := newGPG(t, root)
		g.listKeysQueue = [][]string{{testFPR1}}
		m := newManager(t, root, g)
		_, err := m.Verify(context.Background(), sourceID, []string{testFPR1, testFPR2})
		assertErrorKind(t, err, ErrFingerprintMismatch)
	})

	t.Run("verify unlisted key", func(t *testing.T) {
		g := newGPG(t, root)
		g.listKeysQueue = [][]string{{testFPR1, testFPR2}}
		m := newManager(t, root, g)
		_, err := m.Verify(context.Background(), sourceID, []string{testFPR1})
		assertErrorKind(t, err, ErrFingerprintMismatch)
	})

	t.Run("verify missing keyring", func(t *testing.T) {
		r2 := filepath.Join(t.TempDir(), "pscku")
		g := newGPG(t, r2)
		m := newManager(t, r2, g)
		_, err := m.Verify(context.Background(), sourceID, []string{testFPR1})
		assertErrorKind(t, err, ErrKeyringNotFound)
		if g.callCount() != 0 {
			t.Fatalf("gpg invoked for missing keyring")
		}
		if _, err := m.Fingerprints(context.Background(), sourceID); !errors.Is(err, ErrKeyringNotFound) {
			t.Fatalf("expected missing keyring error from Fingerprints, got %v", err)
		}
		if _, err := os.Lstat(filepath.Join(r2, "v1")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read-only Verify/Fingerprints created state tree")
		}
	})

	t.Run("verify invalid key status", func(t *testing.T) {
		g := newGPG(t, root)
		g.listKeysRawQueue = [][]byte{[]byte(colonKeyLine("r", "", testFPR1))}
		m := newManager(t, root, g)
		_, err := m.Verify(context.Background(), sourceID, []string{testFPR1})
		assertErrorKind(t, err, ErrRevokedKey)
	})

	t.Run("verify secret key listing", func(t *testing.T) {
		g := newGPG(t, root)
		g.listKeysQueue = [][]string{{testFPR1}}
		g.listSecretRaw = []byte("sec:u:2048:1:KEY:1::u:::scESC::::::23::0:\n")
		m := newManager(t, root, g)
		_, err := m.Verify(context.Background(), sourceID, []string{testFPR1})
		assertErrorKind(t, err, ErrSecretKey)
	})
}

func TestVerifyInsecurePublishedKeyring(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pscku")
	sourceID := "example"
	target := filepath.Join(root, "v1", "keyrings", sourceID)
	keyPath := writeFixture(t, "key.gpg", validKeyBytes())
	g1 := newGPG(t, root)
	g1.importPlan = [][]string{{testFPR1}}
	m1 := newManager(t, root, g1)
	if _, err := m1.Import(context.Background(), sourceID, []string{keyPath}, []string{testFPR1}); err != nil {
		t.Fatalf("setup import: %v", err)
	}

	t.Run("dir mode 0755 rejected", func(t *testing.T) {
		if err := os.Chmod(target, 0o755); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(target, 0o700)
		g := newGPG(t, root)
		m := newManager(t, root, g)
		_, err := m.Verify(context.Background(), sourceID, []string{testFPR1})
		assertErrorKind(t, err, ErrInsecurePath)
		if g.callCount() != 0 {
			t.Fatalf("gpg invoked on insecure keyring")
		}
	})

	t.Run("file mode 0644 rejected", func(t *testing.T) {
		p := filepath.Join(target, "pubring.kbx")
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(p, 0o600)
		g := newGPG(t, root)
		m := newManager(t, root, g)
		_, err := m.Verify(context.Background(), sourceID, []string{testFPR1})
		assertErrorKind(t, err, ErrInsecurePath)
		if g.callCount() != 0 {
			t.Fatalf("gpg invoked on insecure keyring file")
		}
	})

	t.Run("symlink file rejected", func(t *testing.T) {
		p := filepath.Join(target, "pubring.kbx")
		orig, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		outside := writeFixture(t, "outside.kbx", orig)
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, p); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = os.Remove(p)
			_ = os.WriteFile(p, orig, 0o600)
		}()
		g := newGPG(t, root)
		m := newManager(t, root, g)
		_, err = m.Verify(context.Background(), sourceID, []string{testFPR1})
		assertErrorKind(t, err, ErrSymlink)
		if g.callCount() != 0 {
			t.Fatalf("gpg invoked on symlinked keyring file")
		}
	})

	t.Run("secret directory rejected", func(t *testing.T) {
		secDir := filepath.Join(target, "private-keys-v1.d")
		if err := os.Mkdir(secDir, 0o700); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(secDir)
		g := newGPG(t, root)
		m := newManager(t, root, g)
		_, err := m.Verify(context.Background(), sourceID, []string{testFPR1})
		assertErrorKind(t, err, ErrSecretKey)
		if g.callCount() != 0 {
			t.Fatalf("gpg invoked on keyring with secret material")
		}
	})

	t.Run("unexpected entry rejected", func(t *testing.T) {
		junk := filepath.Join(target, "junk")
		if err := os.WriteFile(junk, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(junk)
		g := newGPG(t, root)
		m := newManager(t, root, g)
		_, err := m.Verify(context.Background(), sourceID, []string{testFPR1})
		assertErrorKind(t, err, ErrInsecurePath)
	})
}

func TestContextTimeoutAndCancel(t *testing.T) {
	keyPath := writeFixture(t, "key.gpg", validKeyBytes())
	fpr := testFPR1

	t.Run("timeout", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "pscku")
		runner := RunnerFunc(func(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		m := New(root, runner)
		m.Timeout = 20 * time.Millisecond
		_, err := m.Import(context.Background(), "src", []string{keyPath}, []string{fpr})
		assertErrorKind(t, err, ErrTimeout)
		assertNoEntries(t, filepath.Join(root, "v1", "keyrings"))
	})

	t.Run("canceled before start", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "pscku")
		called := false
		runner := RunnerFunc(func(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
			called = true
			return nil, errors.New("must not be called")
		})
		m := New(root, runner)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := m.Import(ctx, "src", []string{keyPath}, []string{fpr})
		assertErrorKind(t, err, ErrCanceled)
		if called {
			t.Fatalf("runner called after cancellation")
		}
		if _, err := os.Lstat(filepath.Join(root, "v1")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("state tree created after cancellation")
		}
	})

	t.Run("nil runner rejected", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "pscku")
		m := New(root, nil)
		_, err := m.Import(context.Background(), "src", []string{keyPath}, []string{fpr})
		assertErrorKind(t, err, ErrNoRunner)
		_, err = m.Verify(context.Background(), "src", []string{fpr})
		assertErrorKind(t, err, ErrNoRunner)
	})
}

func TestExecRunnerRejectsNonGPGBinaryAndBoundedBuffer(t *testing.T) {
	// Never spawn a real process in tests: wrong path is rejected before exec.
	_, err := (ExecRunner{}).Run(context.Background(), "/bin/echo", []string{"x"}, []string{"LC_ALL=C"})
	assertErrorKind(t, err, ErrInvalidArgument)

	buf := &limitedBuffer{limit: 4}
	if n, err := buf.Write([]byte("abcd")); err != nil || n != 4 || buf.overflow {
		t.Fatalf("unexpected in-limit write: n=%d err=%v overflow=%v", n, err, buf.overflow)
	}
	if n, err := buf.Write([]byte("ef")); err != nil || n != 2 || !buf.overflow {
		t.Fatalf("expected overflow flag: n=%d err=%v overflow=%v", n, err, buf.overflow)
	}
	if buf.buf.String() != "abcd" {
		t.Fatalf("buffer retained more than limit: %q", buf.buf.String())
	}
}

func TestParseListKeysAuxiliaryRecordsAccepted(t *testing.T) {
	raw := []byte("tru::1:1700000000:0:3:1:5\n" + colonKeyLine("u", "", testFPR1) + "sub:u:2048:1:SUBKEY:1600000000::u:::e::::::23::0:\nfpr:::::::::" + testFPR2 + ":\ngrp::::::::::AAA:\n")
	fprs, err := parseListKeys(raw, time.Unix(1_700_000_000, 0).UTC())
	if err != nil {
		t.Fatalf("parseListKeys: %v", err)
	}
	if !slices.Equal(fprs, []string{testFPR1}) {
		t.Fatalf("got %v, want primary only", fprs)
	}
}
