package sigverify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testPrimaryFingerprint  = "0123456789ABCDEF0123456789ABCDEF01234567"
	testPrimaryFingerprint2 = "89ABCDEF0123456789ABCDEF0123456789ABCDEF"
	testSubkeyFingerprint   = "FEDCBA9876543210FEDCBA9876543210FEDCBA98"
	testKeyID               = "123456789ABCDEF01234567"
)

func testKeyIDFor(fpr string) string {
	return strings.ToUpper(fpr[len(fpr)-16:])
}

func newTestKeyring(t *testing.T) (root, file string) {
	t.Helper()
	root = t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("chmod temp root: %v", err)
	}
	file = filepath.Join(root, ManagedKeyringFile)
	if err := os.WriteFile(file, []byte("synthetic-public-keyring"), 0o600); err != nil {
		t.Fatalf("write test keyring: %v", err)
	}
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatalf("chmod test keyring: %v", err)
	}
	return root, file
}

func goodStatusFor(signingFpr, primaryFpr string, sigTime, sigExpire int64, hashAlgo int) []byte {
	keyID := testKeyIDFor(signingFpr)
	valid := fmt.Sprintf("VALIDSIG %s 2023-11-14 %d %d 4 0 1 %d 00", signingFpr, sigTime, sigExpire, hashAlgo)
	if primaryFpr != "" && primaryFpr != signingFpr {
		valid += " " + primaryFpr
	}
	return []byte(fmt.Sprintf(
		"[GNUPG:] NEWSIG\n"+
			"[GNUPG:] KEY_CONSIDERED %s 0\n"+
			"[GNUPG:] SIG_ID 0123456789ABCDEF 2023-11-14 1700000000\n"+
			"[GNUPG:] GOODSIG %s Test User <test@example.invalid>\n"+
			"[GNUPG:] PUBKEY_ALGO 1\n"+
			"[GNUPG:] HASH_ALGO %d\n"+
			"[GNUPG:] %s\n"+
			"[GNUPG:] TRUST_UNDEFINED 0 pgp\n",
		primaryFpr, keyID, hashAlgo, valid,
	))
}

func goodStatus() []byte {
	return goodStatusFor(testPrimaryFingerprint, testPrimaryFingerprint, 1700000000, 0, 8)
}

func baseRequest(root string) VerifyRequest {
	return VerifyRequest{
		SourceID:     "example",
		Manifest:     []byte("{\"schema\":\"pscku.manifest.v1\",\"revision\":1}\n"),
		Signature:    []byte("synthetic-detached-signature-bytes"),
		Fingerprints: []string{testPrimaryFingerprint},
		KeyringRoot:  root,
		Now:          time.Unix(1700000100, 0).UTC(),
	}
}

type fakeVerifier struct {
	calls  int
	got    VerifyMaterial
	result GPGResult
	err    error
	fn     func(VerifyMaterial) (GPGResult, error)
}

func (f *fakeVerifier) VerifyDetached(ctx context.Context, material VerifyMaterial) (GPGResult, error) {
	f.calls++
	f.got = material
	if f.fn != nil {
		return f.fn(material)
	}
	return f.result, f.err
}

func TestVerifyDetachedAcceptsValidSignatureAndBindsExactBytes(t *testing.T) {
	root, keyringFile := newTestKeyring(t)
	req := baseRequest(root)
	req.Manifest = []byte("{\"schema\":\"pscku.manifest.v1\",\"revision\":7}  \n\t")
	req.Signature = []byte("\x00\x01raw-detached-signature\xff")

	fake := &fakeVerifier{result: GPGResult{ExitCode: 0, Status: goodStatus()}}
	verdict, err := VerifyDetached(context.Background(), fake, req)
	if err != nil {
		t.Fatalf("VerifyDetached: %v", err)
	}
	if !verdict.Verified {
		t.Fatal("verdict.Verified = false, want true")
	}
	if verdict.Fingerprint != testPrimaryFingerprint {
		t.Errorf("Fingerprint = %q, want %q", verdict.Fingerprint, testPrimaryFingerprint)
	}
	if verdict.SigningFingerprint != testPrimaryFingerprint {
		t.Errorf("SigningFingerprint = %q, want %q", verdict.SigningFingerprint, testPrimaryFingerprint)
	}
	if verdict.UID != "Test User <test@example.invalid>" {
		t.Errorf("UID = %q", verdict.UID)
	}
	if verdict.ManifestSHA256 != DigestSHA256(req.Manifest) {
		t.Errorf("ManifestSHA256 = %q, want %q", verdict.ManifestSHA256, DigestSHA256(req.Manifest))
	}
	if verdict.SignatureSHA256 != DigestSHA256(req.Signature) {
		t.Errorf("SignatureSHA256 = %q, want %q", verdict.SignatureSHA256, DigestSHA256(req.Signature))
	}
	if verdict.ManifestBytes != len(req.Manifest) || verdict.SignatureBytes != len(req.Signature) {
		t.Errorf("byte counts = (%d,%d), want (%d,%d)", verdict.ManifestBytes, verdict.SignatureBytes, len(req.Manifest), len(req.Signature))
	}
	if verdict.SourceID != req.SourceID || verdict.SignatureSource != "detached" || verdict.Policy != PolicyDetachedManifestV1 {
		t.Errorf("unexpected verdict metadata: %+v", verdict)
	}
	if verdict.KeyringRoot != root {
		t.Errorf("KeyringRoot = %q, want %q", verdict.KeyringRoot, root)
	}
	if len(verdict.Signers) != 1 || verdict.Signers[0].Fingerprint != testPrimaryFingerprint {
		t.Errorf("Signers = %+v", verdict.Signers)
	}
	if fake.calls != 1 {
		t.Fatalf("verifier calls = %d, want 1", fake.calls)
	}
	if !bytes.Equal(fake.got.Manifest, req.Manifest) {
		t.Error("verifier did not receive exact manifest bytes")
	}
	if !bytes.Equal(fake.got.Signature, req.Signature) {
		t.Error("verifier did not receive exact signature bytes")
	}
	if fake.got.KeyringFile != keyringFile {
		t.Errorf("verifier keyring file = %q, want %q", fake.got.KeyringFile, keyringFile)
	}
	if fake.got.MaxManifestBytes != DefaultMaxManifestBytes || fake.got.MaxSignatureBytes != DefaultMaxSignatureBytes {
		t.Errorf("verifier limits = (%d,%d)", fake.got.MaxManifestBytes, fake.got.MaxSignatureBytes)
	}
}

func TestVerifyDetachedExactManifestByteBindingRejectsModifiedBytes(t *testing.T) {
	root, _ := newTestKeyring(t)
	signed := []byte("{\"schema\":\"pscku.manifest.v1\",\"revision\":1}\n")
	badSig := []byte(fmt.Sprintf("[GNUPG:] NEWSIG\n[GNUPG:] BADSIG %s Test User <test@example.invalid>\n", testKeyIDFor(testPrimaryFingerprint)))
	fake := &fakeVerifier{fn: func(m VerifyMaterial) (GPGResult, error) {
		if !bytes.Equal(m.Manifest, signed) {
			return GPGResult{ExitCode: 1, Status: badSig}, nil
		}
		return GPGResult{ExitCode: 0, Status: goodStatus()}, nil
	}}
	req := baseRequest(root)
	req.Manifest = append([]byte(nil), signed...)
	if _, err := VerifyDetached(context.Background(), fake, req); err != nil {
		t.Fatalf("signed bytes rejected: %v", err)
	}

	modified := append([]byte(nil), signed...)
	modified = append(modified, ' ')
	req.Manifest = modified
	if _, err := VerifyDetached(context.Background(), fake, req); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("modified bytes error = %v, want ErrInvalidSignature", err)
	}
}

func TestVerifyDetachedSubkeyMapsToAllowlistedPrimary(t *testing.T) {
	root, _ := newTestKeyring(t)
	req := baseRequest(root)
	status := goodStatusFor(testSubkeyFingerprint, testPrimaryFingerprint, 1700000000, 0, 8)
	fake := &fakeVerifier{result: GPGResult{Status: status}}
	verdict, err := VerifyDetached(context.Background(), fake, req)
	if err != nil {
		t.Fatalf("subkey signature rejected: %v", err)
	}
	if verdict.Fingerprint != testPrimaryFingerprint || verdict.SigningFingerprint != testSubkeyFingerprint {
		t.Errorf("verdict fingerprints = (%q,%q)", verdict.Fingerprint, verdict.SigningFingerprint)
	}

	// A subkey fingerprint by itself must not authorize the signature.
	req.Fingerprints = []string{testSubkeyFingerprint}
	if _, err := VerifyDetached(context.Background(), fake, req); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("subkey-only allowlist error = %v, want ErrFingerprintMismatch", err)
	}
}

func TestVerifyDetachedAllowsLowercaseAndRotatedFingerprints(t *testing.T) {
	root, _ := newTestKeyring(t)
	req := baseRequest(root)
	req.Fingerprints = []string{strings.ToLower(testPrimaryFingerprint), testPrimaryFingerprint2}
	status2 := goodStatusFor(testPrimaryFingerprint2, testPrimaryFingerprint2, 1700000000, 0, 8)
	fake := &fakeVerifier{result: GPGResult{Status: status2}}
	verdict, err := VerifyDetached(context.Background(), fake, req)
	if err != nil {
		t.Fatalf("rotated allowlist rejected: %v", err)
	}
	if verdict.Fingerprint != testPrimaryFingerprint2 {
		t.Errorf("Fingerprint = %q", verdict.Fingerprint)
	}
}

func TestVerifyDetachedRejectsMultipleSignaturesIfAnyNotAcceptable(t *testing.T) {
	root, _ := newTestKeyring(t)
	req := baseRequest(root)
	req.Fingerprints = []string{testPrimaryFingerprint, testPrimaryFingerprint2}
	good1 := goodStatusFor(testPrimaryFingerprint, testPrimaryFingerprint, 1700000000, 0, 8)
	good2 := goodStatusFor(testPrimaryFingerprint2, testPrimaryFingerprint2, 1700000000, 0, 8)
	bad2 := []byte(fmt.Sprintf("[GNUPG:] NEWSIG\n[GNUPG:] BADSIG %s Other <other@example.invalid>\n", testKeyIDFor(testPrimaryFingerprint2)))
	otherPrimary := "1111111111111111111111111111111111111111"
	unallowlisted := goodStatusFor(otherPrimary, otherPrimary, 1700000000, 0, 8)

	tests := []struct {
		name   string
		status []byte
		want   error
	}{
		{name: "both good", status: append(append([]byte(nil), good1...), good2...), want: nil},
		{name: "second bad", status: append(append([]byte(nil), good1...), bad2...), want: ErrInvalidSignature},
		{name: "second unallowlisted", status: append(append([]byte(nil), good1...), unallowlisted...), want: ErrFingerprintMismatch},
		{name: "second unknown key", status: append(append([]byte(nil), good1...), []byte("[GNUPG:] NEWSIG\n[GNUPG:] NO_PUBKEY ABCDEF0123456789\n")...), want: ErrUnknownKey},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeVerifier{result: GPGResult{Status: tc.status}}
			_, err := VerifyDetached(context.Background(), fake, req)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			} else if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifyDetachedRejectClasses(t *testing.T) {
	root, _ := newTestKeyring(t)
	otherPrimary := "1111111111111111111111111111111111111111"
	keyID := testKeyIDFor(testPrimaryFingerprint)

	tests := []struct {
		name    string
		status  []byte
		exit    int
		wantErr error
	}{
		{
			name:    "unsigned NODATA",
			status:  []byte("[GNUPG:] NODATA 1\n"),
			wantErr: ErrUnsigned,
		},
		{
			name:    "bad signature",
			status:  []byte(fmt.Sprintf("[GNUPG:] NEWSIG\n[GNUPG:] BADSIG %s Test User <test@example.invalid>\n", keyID)),
			exit:    1,
			wantErr: ErrInvalidSignature,
		},
		{
			name:    "unknown key with NO_PUBKEY",
			status:  []byte("[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG ABCDEF0123456789 1 8 00 1700000000 9 -\n[GNUPG:] NO_PUBKEY ABCDEF0123456789\n"),
			exit:    1,
			wantErr: ErrUnknownKey,
		},
		{
			name:    "unknown key ERRSIG rc9",
			status:  []byte("[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG ABCDEF0123456789 1 8 00 1700000000 9 ABCDEF0123456789ABCDEF0123456789ABCDEF01\n"),
			exit:    1,
			wantErr: ErrUnknownKey,
		},
		{
			name:    "generic ERRSIG",
			status:  []byte("[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG ABCDEF0123456789 1 8 00 1700000000 1 -\n"),
			exit:    1,
			wantErr: ErrInvalidSignature,
		},
		{
			name:    "ERRSIG key expired code",
			status:  []byte("[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG ABCDEF0123456789 1 8 00 1700000000 153 -\n"),
			exit:    1,
			wantErr: ErrKeyExpired,
		},
		{
			name:    "ERRSIG signature expired code",
			status:  []byte("[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG ABCDEF0123456789 1 8 00 1700000000 154 -\n"),
			exit:    1,
			wantErr: ErrSignatureExpired,
		},
		{
			name:    "ERRSIG key disabled code",
			status:  []byte("[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG ABCDEF0123456789 1 8 00 1700000000 252 -\n"),
			exit:    1,
			wantErr: ErrKeyDisabled,
		},
		{
			name:    "expired key status",
			status:  []byte(fmt.Sprintf("[GNUPG:] NEWSIG\n[GNUPG:] EXPKEYSIG %s Test User <test@example.invalid>\n", keyID)),
			exit:    1,
			wantErr: ErrKeyExpired,
		},
		{
			name:    "global KEYEXPIRED",
			status:  []byte("[GNUPG:] NEWSIG\n[GNUPG:] KEYEXPIRED 1700000000\n"),
			exit:    1,
			wantErr: ErrKeyExpired,
		},
		{
			name:    "expired signature status",
			status:  []byte(fmt.Sprintf("[GNUPG:] NEWSIG\n[GNUPG:] EXPSIG %s Test User <test@example.invalid>\n", keyID)),
			exit:    1,
			wantErr: ErrSignatureExpired,
		},
		{
			name:    "global SIGEXPIRED",
			status:  []byte("[GNUPG:] NEWSIG\n[GNUPG:] SIGEXPIRED 1700000000\n"),
			exit:    1,
			wantErr: ErrSignatureExpired,
		},
		{
			name:    "revoked key status",
			status:  []byte(fmt.Sprintf("[GNUPG:] NEWSIG\n[GNUPG:] REVKEYSIG %s Test User <test@example.invalid>\n", keyID)),
			exit:    1,
			wantErr: ErrKeyRevoked,
		},
		{
			name:    "global KEYREVOKED",
			status:  []byte("[GNUPG:] NEWSIG\n[GNUPG:] KEYREVOKED\n"),
			exit:    1,
			wantErr: ErrKeyRevoked,
		},
		{
			name:    "disabled key",
			status:  []byte("[GNUPG:] NEWSIG\n[GNUPG:] KEY_DISABLED\n"),
			exit:    1,
			wantErr: ErrKeyDisabled,
		},
		{
			name:    "fingerprint not allowlisted",
			status:  goodStatusFor(otherPrimary, otherPrimary, 1700000000, 0, 8),
			wantErr: ErrFingerprintMismatch,
		},
		{
			name:    "inline or cleartext signature",
			status:  []byte("[GNUPG:] NEWSIG\n[GNUPG:] PLAINTEXT 62 1700000000\n"),
			wantErr: ErrNotDetached,
		},
		{
			name:    "unexpected data",
			status:  []byte("[GNUPG:] UNEXPECTED 0x01\n"),
			wantErr: ErrUnexpectedOutput,
		},
		{
			name:    "weak hash algorithm",
			status:  goodStatusFor(testPrimaryFingerprint, testPrimaryFingerprint, 1700000000, 0, 2),
			wantErr: ErrUnsupportedAlgo,
		},
		{
			name:    "future signature timestamp",
			status:  goodStatusFor(testPrimaryFingerprint, testPrimaryFingerprint, 1800000000, 0, 8),
			wantErr: ErrInvalidSignature,
		},
		{
			name:    "expired VALIDSIG timestamp",
			status:  goodStatusFor(testPrimaryFingerprint, testPrimaryFingerprint, 1600000000, 1600000001, 8),
			wantErr: ErrSignatureExpired,
		},
		{
			name:    "incomplete GOODSIG record",
			status:  []byte(fmt.Sprintf("[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG %s Test User <test@example.invalid>\n", keyID)),
			wantErr: ErrMalformedStatus,
		},
		{
			name:    "incomplete VALIDSIG record",
			status:  []byte(fmt.Sprintf("[GNUPG:] NEWSIG\n[GNUPG:] VALIDSIG %s 2023-11-14 1700000000 0 4 0 1 8 00\n", testPrimaryFingerprint)),
			wantErr: ErrMalformedStatus,
		},
		{
			name:    "empty status",
			status:  nil,
			wantErr: ErrMalformedStatus,
		},
		{
			name:    "unknown status keyword",
			status:  append(append([]byte(nil), goodStatus()...), []byte("[GNUPG:] FROBNICATE 1\n")...),
			wantErr: ErrMalformedStatus,
		},
		{
			name:    "malformed status line",
			status:  []byte("NOT A GNUPG STATUS LINE\n"),
			wantErr: ErrMalformedStatus,
		},
		{
			name:    "gpg failure status",
			status:  []byte("[GNUPG:] FAILURE verify 9\n"),
			exit:    1,
			wantErr: ErrVerifierFailed,
		},
		{
			name:    "gpg warning status",
			status:  []byte("[GNUPG:] WARNING 1 unsafe\n"),
			exit:    1,
			wantErr: ErrVerifierFailed,
		},
		{
			name:    "nonzero exit with good status",
			status:  goodStatus(),
			exit:    2,
			wantErr: ErrVerifierFailed,
		},
		{
			name:    "duplicate GOODSIG",
			status:  []byte(fmt.Sprintf("[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG %s A <a@b.c>\n[GNUPG:] GOODSIG %s B <b@c.d>\n", keyID, keyID)),
			wantErr: ErrMalformedStatus,
		},
		{
			name:    "status too large",
			status:  bytes.Repeat([]byte("a"), DefaultMaxStatusBytes+1),
			wantErr: ErrLimitExceeded,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := baseRequest(root)
			fake := &fakeVerifier{result: GPGResult{ExitCode: tc.exit, Status: tc.status}}
			_, err := VerifyDetached(context.Background(), fake, req)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}

func TestVerifyDetachedRejectsUnexpectedStdoutAndVerifierErrors(t *testing.T) {
	root, _ := newTestKeyring(t)
	req := baseRequest(root)

	fake := &fakeVerifier{result: GPGResult{Status: goodStatus(), Stdout: []byte("noise")}}
	if _, err := VerifyDetached(context.Background(), fake, req); !errors.Is(err, ErrUnexpectedOutput) {
		t.Fatalf("stdout error = %v, want ErrUnexpectedOutput", err)
	}

	fake = &fakeVerifier{result: GPGResult{Status: goodStatus(), Stderr: bytes.Repeat([]byte("e"), DefaultMaxDiagnosticBytes+1)}}
	if _, err := VerifyDetached(context.Background(), fake, req); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("stderr error = %v, want ErrLimitExceeded", err)
	}

	boom := errors.New("spawn failed")
	fake = &fakeVerifier{err: boom}
	if _, err := VerifyDetached(context.Background(), fake, req); !errors.Is(err, ErrVerifierFailed) || !errors.Is(err, boom) {
		t.Fatalf("verifier error = %v, want ErrVerifierFailed and original", err)
	}
}

func TestVerifyDetachedUnsignedRejectedBeforeVerifier(t *testing.T) {
	root, _ := newTestKeyring(t)
	req := baseRequest(root)
	for _, sig := range [][]byte{nil, {}} {
		req.Signature = sig
		fake := &fakeVerifier{result: GPGResult{Status: goodStatus()}}
		if _, err := VerifyDetached(context.Background(), fake, req); !errors.Is(err, ErrUnsigned) {
			t.Fatalf("error = %v, want ErrUnsigned", err)
		}
		if fake.calls != 0 {
			t.Fatalf("verifier called %d times for unsigned manifest", fake.calls)
		}
	}
}

func TestVerifyDetachedRequestValidationAndLimits(t *testing.T) {
	root, _ := newTestKeyring(t)
	tests := []struct {
		name    string
		mutate  func(*VerifyRequest)
		wantErr error
	}{
		{name: "invalid source id", mutate: func(r *VerifyRequest) { r.SourceID = "Bad_ID" }, wantErr: ErrInvalidRequest},
		{name: "reserved source id", mutate: func(r *VerifyRequest) { r.SourceID = "official" }, wantErr: ErrInvalidRequest},
		{name: "no fingerprints", mutate: func(r *VerifyRequest) { r.Fingerprints = nil }, wantErr: ErrInvalidRequest},
		{name: "short fingerprint", mutate: func(r *VerifyRequest) { r.Fingerprints = []string{"0123456789ABCDEF"} }, wantErr: ErrInvalidRequest},
		{name: "nonhex fingerprint", mutate: func(r *VerifyRequest) { r.Fingerprints = []string{strings.Repeat("Z", 40)} }, wantErr: ErrInvalidRequest},
		{name: "manifest limit", mutate: func(r *VerifyRequest) { r.MaxManifestBytes = 4 }, wantErr: ErrLimitExceeded},
		{name: "signature limit", mutate: func(r *VerifyRequest) { r.MaxSignatureBytes = 4 }, wantErr: ErrLimitExceeded},
		{name: "negative manifest limit", mutate: func(r *VerifyRequest) { r.MaxManifestBytes = -1 }, wantErr: ErrInvalidRequest},
		{name: "negative signature limit", mutate: func(r *VerifyRequest) { r.MaxSignatureBytes = -1 }, wantErr: ErrInvalidRequest},
		{name: "manifest limit too high", mutate: func(r *VerifyRequest) { r.MaxManifestBytes = (16 << 20) + 1 }, wantErr: ErrInvalidRequest},
		{name: "signature limit too high", mutate: func(r *VerifyRequest) { r.MaxSignatureBytes = (1 << 20) + 1 }, wantErr: ErrInvalidRequest},
		{name: "negative clock skew", mutate: func(r *VerifyRequest) { r.ClockSkewTolerance = -time.Second }, wantErr: ErrInvalidRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := baseRequest(root)
			tc.mutate(&req)
			fake := &fakeVerifier{result: GPGResult{Status: goodStatus()}}
			if _, err := VerifyDetached(context.Background(), fake, req); !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			if fake.calls != 0 {
				t.Errorf("verifier called %d times on invalid request", fake.calls)
			}
		})
	}

	req := baseRequest(root)
	if _, err := VerifyDetached(context.Background(), nil, req); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nil verifier error = %v", err)
	}
	if _, err := VerifyDetached(nil, &fakeVerifier{}, req); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nil context error = %v", err)
	}
}

func TestKeyringValidationRejectsInsecurePaths(t *testing.T) {
	root, file := newTestKeyring(t)
	if got, err := ValidateKeyring(root, ""); err != nil || got != file {
		t.Fatalf("valid keyring: got (%q,%v), want (%q,nil)", got, err, file)
	}
	if got, err := ValidateKeyring(root, file); err != nil || got != file {
		t.Fatalf("valid explicit keyring: got (%q,%v)", got, err)
	}

	t.Run("missing root", func(t *testing.T) {
		if _, err := ValidateKeyring(filepath.Join(t.TempDir(), "missing"), ""); !errors.Is(err, ErrKeyringInsecure) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("relative root", func(t *testing.T) {
		if _, err := ValidateKeyring("relative/keyring", ""); !errors.Is(err, ErrKeyringInsecure) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("unclean root", func(t *testing.T) {
		if _, err := ValidateKeyring(root+"/.", ""); !errors.Is(err, ErrKeyringInsecure) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("non-private root mode", func(t *testing.T) {
		r, f := newTestKeyring(t)
		if err := os.Chmod(r, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateKeyring(r, f); !errors.Is(err, ErrKeyringInsecure) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("symlinked root", func(t *testing.T) {
		base := t.TempDir()
		realRoot := filepath.Join(base, "real")
		if err := os.Mkdir(realRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realRoot, ManagedKeyringFile), []byte("k"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "link")
		if err := os.Symlink(realRoot, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateKeyring(link, ""); !errors.Is(err, ErrKeyringInsecure) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("non-private keyring file mode", func(t *testing.T) {
		r, f := newTestKeyring(t)
		if err := os.Chmod(f, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateKeyring(r, f); !errors.Is(err, ErrKeyringInsecure) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("symlinked keyring file", func(t *testing.T) {
		r, _ := newTestKeyring(t)
		base := t.TempDir()
		target := filepath.Join(base, "target")
		if err := os.WriteFile(target, []byte("k"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(r, "link.kbx")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateKeyring(r, link); !errors.Is(err, ErrKeyringInsecure) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("keyring file outside root", func(t *testing.T) {
		r, _ := newTestKeyring(t)
		otherRoot, otherFile := newTestKeyring(t)
		_ = otherRoot
		if _, err := ValidateKeyring(r, otherFile); !errors.Is(err, ErrKeyringInsecure) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("root is not a directory", func(t *testing.T) {
		base := t.TempDir()
		if err := os.Chmod(base, 0o700); err != nil {
			t.Fatal(err)
		}
		filePath := filepath.Join(base, "file")
		if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateKeyring(filePath, ""); !errors.Is(err, ErrKeyringInsecure) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("missing keyring file", func(t *testing.T) {
		r, f := newTestKeyring(t)
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateKeyring(r, ""); !errors.Is(err, ErrKeyringInsecure) {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestParseStatusFixtures(t *testing.T) {
	status := append(goodStatus(), goodStatusFor(testPrimaryFingerprint2, testPrimaryFingerprint2, 1700000001, 0, 10)...)
	parsed, err := ParseStatus(status)
	if err != nil {
		t.Fatalf("ParseStatus: %v", err)
	}
	if len(parsed.Failures) != 0 {
		t.Fatalf("unexpected failures: %v", parsed.Failures)
	}
	if len(parsed.Signatures) != 2 {
		t.Fatalf("signatures = %d, want 2", len(parsed.Signatures))
	}
	if parsed.Signatures[0].SigningFingerprint != testPrimaryFingerprint || parsed.Signatures[0].SigTimestamp != 1700000000 || parsed.Signatures[0].HashAlgo != 8 {
		t.Errorf("signature[0] = %+v", parsed.Signatures[0])
	}
	if parsed.Signatures[1].SigningFingerprint != testPrimaryFingerprint2 || parsed.Signatures[1].HashAlgo != 10 {
		t.Errorf("signature[1] = %+v", parsed.Signatures[1])
	}

	sub, err := ParseStatus(goodStatusFor(testSubkeyFingerprint, testPrimaryFingerprint, 1700000000, 0, 8))
	if err != nil {
		t.Fatalf("ParseStatus subkey: %v", err)
	}
	if len(sub.Signatures) != 1 || sub.Signatures[0].PrimaryFingerprint != testPrimaryFingerprint || sub.Signatures[0].SigningFingerprint != testSubkeyFingerprint {
		t.Fatalf("subkey parse = %+v", sub.Signatures)
	}

	malformedCases := []struct {
		name string
		data string
		want error
	}{
		{name: "empty NEWSIG", data: "[GNUPG:] NEWSIG\n[GNUPG:] NEWSIG\n", want: ErrMalformedStatus},
		{name: "blank line", data: "[GNUPG:] NEWSIG\n\n[GNUPG:] NODATA 1\n", want: ErrMalformedStatus},
		{name: "missing prefix", data: "NEWSIG\n", want: ErrMalformedStatus},
		{name: "unknown keyword", data: "[GNUPG:] WHAT 1\n", want: ErrMalformedStatus},
		{name: "NEWSIG args", data: "[GNUPG:] NEWSIG extra\n", want: ErrMalformedStatus},
		{name: "invalid UTF-8", data: "[GNUPG:] GOODSIG 1234\xff\n", want: ErrMalformedStatus},
		{name: "NUL byte", data: "[GNUPG:] NODATA 1\x00\n", want: ErrMalformedStatus},
		{name: "ERRSIG too few fields", data: "[GNUPG:] ERRSIG 1234567890ABCDEF 1 8 00\n", want: ErrMalformedStatus},
		{name: "KEY_CONSIDERED bad fpr", data: "[GNUPG:] KEY_CONSIDERED 1234 0\n", want: ErrMalformedStatus},
		{name: "duplicate VALIDSIG", data: fmt.Sprintf("[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG %s A <a@b.c>\n[GNUPG:] VALIDSIG %s 2023-11-14 1700000000 0 4 0 1 8 00\n[GNUPG:] VALIDSIG %s 2023-11-14 1700000000 0 4 0 1 8 00\n", testKeyID, testPrimaryFingerprint, testPrimaryFingerprint), want: ErrMalformedStatus},
		{name: "line too long", data: "[GNUPG:] UID_HINT " + strings.Repeat("a", MaxStatusLineBytes) + "\n", want: ErrLimitExceeded},
		{name: "ATTRIBUTE status", data: "[GNUPG:] ATTRIBUTE x\n", want: ErrMalformedStatus},
	}
	for _, tc := range malformedCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseStatus([]byte(tc.data)); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}

	pl, err := ParseStatus([]byte("[GNUPG:] PLAINTEXT 62 1700000000\n"))
	if !errors.Is(err, ErrNotDetached) || pl != nil {
		t.Fatalf("PLAINTEXT = (%v,%v), want ErrNotDetached", pl, err)
	}

	failCases := []struct {
		name string
		data string
		want error
	}{
		{name: "no pubkey", data: "[GNUPG:] NO_PUBKEY 1234567890ABCDEF\n", want: ErrUnknownKey},
		{name: "errsig rc9", data: "[GNUPG:] ERRSIG 1234567890ABCDEF 1 8 00 1700000000 9 -\n", want: ErrUnknownKey},
		{name: "key expired", data: "[GNUPG:] NEWSIG\n[GNUPG:] KEYEXPIRED 1700000000\n", want: ErrKeyExpired},
		{name: "sig expired", data: "[GNUPG:] NEWSIG\n[GNUPG:] SIGEXPIRED 1700000000\n", want: ErrSignatureExpired},
		{name: "key revoked", data: "[GNUPG:] NEWSIG\n[GNUPG:] KEYREVOKED\n", want: ErrKeyRevoked},
		{name: "key disabled", data: "[GNUPG:] NEWSIG\n[GNUPG:] KEY_DISABLED\n", want: ErrKeyDisabled},
		{name: "nodata", data: "[GNUPG:] NODATA 1\n", want: ErrUnsigned},
		{name: "warning", data: "[GNUPG:] WARNING 1 text\n", want: ErrVerifierFailed},
		{name: "error", data: "[GNUPG:] ERROR\n", want: ErrVerifierFailed},
		{name: "unexpected", data: "[GNUPG:] UNEXPECTED 0x01\n", want: ErrUnexpectedOutput},
	}
	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseStatus([]byte(tc.data))
			if err != nil {
				t.Fatalf("ParseStatus error = %v", err)
			}
			if len(parsed.Failures) == 0 || !errors.Is(parsed.Failures[0], tc.want) {
				t.Fatalf("failures = %v, want %v", parsed.Failures, tc.want)
			}
		})
	}

	// More than MaxSignatures must fail closed.
	var many strings.Builder
	for i := 0; i < MaxSignatures+1; i++ {
		many.Write(goodStatusFor(testPrimaryFingerprint, testPrimaryFingerprint, 1700000000, 0, 8))
	}
	if _, err := ParseStatus([]byte(many.String())); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("too many signatures error = %v", err)
	}
}

func TestBuildInvocationIsFixedAndSanitized(t *testing.T) {
	t.Setenv("GNUPGHOME", "/evil/home")
	t.Setenv("PATH", "/evil/bin")
	t.Setenv("LD_PRELOAD", "/evil.so")
	t.Setenv("GPG_AGENT_INFO", "/evil/agent")
	t.Setenv("http_proxy", "http://evil.invalid")
	t.Setenv("SUDO_ASKPASS", "/evil/askpass")

	root, keyringFile := newTestKeyring(t)
	sigPath := filepath.Join(root, "sig")
	manifestPath := filepath.Join(root, "manifest")
	// Paths only need to be clean absolute paths for the builder.
	inv, err := BuildInvocation(InvocationRequest{
		Homedir:       root,
		KeyringFile:   keyringFile,
		SignaturePath: sigPath,
		ManifestPath:  manifestPath,
	})
	if err != nil {
		t.Fatalf("BuildInvocation: %v", err)
	}
	if inv.Path != GPGPath {
		t.Fatalf("Path = %q, want %q", inv.Path, GPGPath)
	}
	if inv.StatusFD != StatusFD || inv.Dir != root {
		t.Fatalf("StatusFD/Dir = (%d,%q)", inv.StatusFD, inv.Dir)
	}
	wantArgs := []string{
		"--no-options",
		"--homedir", root,
		"--no-default-keyring",
		"--keyring", keyringFile,
		"--batch",
		"--no-tty",
		"--no-autostart",
		"--no-auto-check-trustdb",
		"--no-auto-key-retrieve",
		"--disable-dirmngr",
		"--quiet",
		"--status-fd=3",
		"--verify",
		"--",
		sigPath,
		manifestPath,
	}
	if !equalStrings(inv.Args, wantArgs) {
		t.Fatalf("Args = %#v\nwant %#v", inv.Args, wantArgs)
	}
	wantEnv := []string{
		"HOME=" + root,
		"GNUPGHOME=" + root,
		"LC_ALL=C",
		"LANG=C",
		"PATH=/usr/bin:/bin",
		"TZ=UTC",
	}
	if !equalStrings(inv.Env, wantEnv) {
		t.Fatalf("Env = %#v\nwant %#v", inv.Env, wantEnv)
	}
	for _, entry := range inv.Env {
		for _, forbidden := range []string{"/evil", "LD_PRELOAD", "GPG_AGENT_INFO", "http_proxy", "SUDO_ASKPASS"} {
			if strings.Contains(entry, forbidden) {
				t.Errorf("environment leaked %q: %q", forbidden, entry)
			}
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestBuildInvocationRejectsInvalidPaths(t *testing.T) {
	root, keyringFile := newTestKeyring(t)
	sig := filepath.Join(root, "sig")
	manifest := filepath.Join(root, "manifest")
	tests := []struct {
		name string
		req  InvocationRequest
	}{
		{name: "relative homedir", req: InvocationRequest{Homedir: "rel", KeyringFile: keyringFile, SignaturePath: sig, ManifestPath: manifest}},
		{name: "empty keyring", req: InvocationRequest{Homedir: root, KeyringFile: "", SignaturePath: sig, ManifestPath: manifest}},
		{name: "relative signature", req: InvocationRequest{Homedir: root, KeyringFile: keyringFile, SignaturePath: "sig", ManifestPath: manifest}},
		{name: "unclean manifest", req: InvocationRequest{Homedir: root, KeyringFile: keyringFile, SignaturePath: sig, ManifestPath: root + "/./manifest"}},
		{name: "control character", req: InvocationRequest{Homedir: root, KeyringFile: keyringFile, SignaturePath: sig, ManifestPath: root + "/mani\nfest"}},
		{name: "NUL character", req: InvocationRequest{Homedir: root, KeyringFile: keyringFile, SignaturePath: sig, ManifestPath: root + "/mani\x00fest"}},
		{name: "keyring outside homedir", req: InvocationRequest{Homedir: root, KeyringFile: filepath.Join(t.TempDir(), "other"), SignaturePath: sig, ManifestPath: manifest}},
		{name: "duplicate operands", req: InvocationRequest{Homedir: root, KeyringFile: keyringFile, SignaturePath: manifest, ManifestPath: manifest}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := BuildInvocation(tc.req); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error = %v, want ErrInvalidRequest", err)
			}
		})
	}
}

type fakeRunner struct {
	calls int
	inv   Invocation
	fn    func(context.Context, Invocation) (ProcessResult, error)
}

func (f *fakeRunner) Run(ctx context.Context, inv Invocation) (ProcessResult, error) {
	f.calls++
	f.inv = inv
	if f.fn != nil {
		return f.fn(ctx, inv)
	}
	return ProcessResult{}, nil
}

func TestGPGCommandVerifierUsesFixedInvocationAndExactTempBytes(t *testing.T) {
	root, keyringFile := newTestKeyring(t)
	manifest := []byte("{\"revision\":3}\n")
	signature := []byte("detached-signature-\x00\xff")
	var observedManifest, observedSignature []byte
	var observedSigPath, observedManifestPath string

	runner := &fakeRunner{fn: func(_ context.Context, inv Invocation) (ProcessResult, error) {
		if inv.Path != GPGPath || inv.StatusFD != StatusFD || inv.Dir != root {
			t.Errorf("unexpected invocation metadata: %+v", inv)
		}
		observedSigPath = inv.Args[len(inv.Args)-2]
		observedManifestPath = inv.Args[len(inv.Args)-1]
		for _, p := range []string{observedSigPath, observedManifestPath} {
			info, err := os.Lstat(p)
			if err != nil {
				t.Fatalf("lstat temp operand %q: %v", p, err)
			}
			if info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
				t.Errorf("temp operand %q mode/type = %v", p, info.Mode())
			}
		}
		var err error
		observedManifest, err = os.ReadFile(observedManifestPath)
		if err != nil {
			t.Fatalf("read temp manifest: %v", err)
		}
		observedSignature, err = os.ReadFile(observedSigPath)
		if err != nil {
			t.Fatalf("read temp signature: %v", err)
		}
		return ProcessResult{ExitCode: 0, Status: goodStatus()}, nil
	}}
	verifier := NewGPGVerifier()
	verifier.Runner = runner

	req := baseRequest(root)
	req.Manifest = manifest
	req.Signature = signature
	verdict, err := VerifyDetached(context.Background(), verifier, req)
	if err != nil {
		t.Fatalf("VerifyDetached: %v", err)
	}
	if !verdict.Verified {
		t.Fatal("verdict not verified")
	}
	if runner.calls != 1 {
		t.Fatalf("runner calls = %d, want 1", runner.calls)
	}
	if !bytes.Equal(observedManifest, manifest) {
		t.Errorf("temp manifest = %q, want %q", observedManifest, manifest)
	}
	if !bytes.Equal(observedSignature, signature) {
		t.Errorf("temp signature = %q, want %q", observedSignature, signature)
	}
	if runner.inv.Args[4] != "--keyring" || runner.inv.Args[5] != keyringFile {
		t.Errorf("keyring operand = %q, want %q", runner.inv.Args[5], keyringFile)
	}
	if _, err := os.Stat(filepath.Dir(observedManifestPath)); !os.IsNotExist(err) {
		t.Errorf("temp directory not removed after verify: %v", err)
	}
	if observedSigPath == observedManifestPath {
		t.Error("signature and manifest temp paths collided")
	}
}

func TestGPGCommandVerifierFailClosedWithoutRealGPG(t *testing.T) {
	root, _ := newTestKeyring(t)
	req := baseRequest(root)

	t.Run("empty signature", func(t *testing.T) {
		runner := &fakeRunner{}
		v := &GPGCommandVerifier{Runner: runner}
		m := VerifyMaterial{SourceID: req.SourceID, Manifest: req.Manifest, KeyringRoot: root}
		if _, err := v.VerifyDetached(context.Background(), m); !errors.Is(err, ErrUnsigned) {
			t.Fatalf("error = %v", err)
		}
		if runner.calls != 0 {
			t.Fatalf("runner called %d times", runner.calls)
		}
	})
	t.Run("insecure keyring", func(t *testing.T) {
		runner := &fakeRunner{}
		v := &GPGCommandVerifier{Runner: runner}
		m := VerifyMaterial{
			SourceID:    req.SourceID,
			Manifest:    req.Manifest,
			Signature:   req.Signature,
			KeyringRoot: filepath.Join(root, "missing"),
		}
		if _, err := v.VerifyDetached(context.Background(), m); !errors.Is(err, ErrKeyringInsecure) {
			t.Fatalf("error = %v", err)
		}
		if runner.calls != 0 {
			t.Fatalf("runner called %d times", runner.calls)
		}
	})
	t.Run("runner error wrapped by VerifyDetached", func(t *testing.T) {
		boom := errors.New("runner exploded")
		runner := &fakeRunner{fn: func(context.Context, Invocation) (ProcessResult, error) {
			return ProcessResult{}, boom
		}}
		v := &GPGCommandVerifier{Runner: runner}
		if _, err := VerifyDetached(context.Background(), v, req); !errors.Is(err, ErrVerifierFailed) || !errors.Is(err, boom) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("nil receiver", func(t *testing.T) {
		var v *GPGCommandVerifier
		if _, err := v.VerifyDetached(context.Background(), VerifyMaterial{}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestGPGCommandVerifierDirectBoundsAndCanceledContext(t *testing.T) {
	root, _ := newTestKeyring(t)
	runner := &fakeRunner{}
	v := &GPGCommandVerifier{Runner: runner}
	base := VerifyMaterial{
		SourceID:    "example",
		Manifest:    []byte("manifest"),
		Signature:   []byte("signature"),
		KeyringRoot: root,
	}
	if _, err := v.VerifyDetached(nil, base); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nil context error = %v", err)
	}
	m := base
	m.MaxManifestBytes = 2
	if _, err := v.VerifyDetached(context.Background(), m); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("manifest limit error = %v", err)
	}
	m = base
	m.MaxSignatureBytes = 2
	if _, err := v.VerifyDetached(context.Background(), m); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("signature limit error = %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.VerifyDetached(canceled, base); !errors.Is(err, ErrVerifierFailed) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context error = %v", err)
	}
	if runner.calls != 0 {
		t.Fatalf("runner called %d times for rejected direct inputs", runner.calls)
	}
}

func TestExecRunnerRejectsNonFixedInvocationBeforeSpawn(t *testing.T) {
	runner := execRunner{}
	if _, err := runner.Run(context.Background(), Invocation{Path: "/bin/sh", StatusFD: StatusFD, Env: []string{"A=B"}}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("non-fixed path error = %v", err)
	}
	if _, err := runner.Run(context.Background(), Invocation{Path: GPGPath, StatusFD: 4, Env: []string{"A=B"}}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("wrong status fd error = %v", err)
	}
	if _, err := runner.Run(context.Background(), Invocation{Path: GPGPath, StatusFD: StatusFD}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("empty env error = %v", err)
	}
	if _, err := runner.Run(nil, Invocation{}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nil context error = %v", err)
	}
}

func TestFingerprintAndSourceValidationHelpers(t *testing.T) {
	for _, raw := range []string{testPrimaryFingerprint, strings.ToLower(testPrimaryFingerprint), strings.Repeat("a", 64)} {
		got, err := NormalizeFingerprint(raw)
		if err != nil || got != strings.ToUpper(raw) {
			t.Errorf("NormalizeFingerprint(%q) = (%q,%v)", raw, got, err)
		}
	}
	for _, raw := range []string{"", "1234", strings.Repeat("a", 39), strings.Repeat("a", 41), strings.Repeat("g", 40), strings.Repeat("a", 63), " " + strings.Repeat("a", 40)} {
		if _, err := NormalizeFingerprint(raw); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("NormalizeFingerprint(%q) error = %v", raw, err)
		}
	}
	for _, id := range []string{"a", "example", "ext-1_a", "0123456789abcdef0123456789abcd"} {
		if err := ValidateSourceID(id); err != nil {
			t.Errorf("ValidateSourceID(%q) = %v", id, err)
		}
	}
	for _, id := range []string{"", "Upper", "-leading", "has space", "official", "external", "aur", "local", strings.Repeat("a", 33)} {
		if err := ValidateSourceID(id); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("ValidateSourceID(%q) = %v, want ErrInvalidRequest", id, err)
		}
	}
	if got := DigestSHA256(nil); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("DigestSHA256(nil) = %q", got)
	}
}

func TestEvaluateRevisionRollbackAndEquivocation(t *testing.T) {
	digestA := strings.Repeat("a", 64)
	digestB := strings.Repeat("b", 64)
	base := RevisionRecord{SchemaVersion: CurrentRevisionSchemaVersion, SourceID: "example", Revision: 5, ManifestSHA256: digestA}

	next, outcome, err := EvaluateRevision(nil, RevisionCandidate{SourceID: "example", Revision: 1, ManifestSHA256: digestA})
	if err != nil || outcome != RevisionAccepted || next.SchemaVersion != 1 || next.Revision != 1 {
		t.Fatalf("initial evaluation = (%+v,%v,%v)", next, outcome, err)
	}

	next, outcome, err = EvaluateRevision(&base, RevisionCandidate{SourceID: "example", Revision: 6, ManifestSHA256: digestB})
	if err != nil || outcome != RevisionAccepted || next.Revision != 6 || next.ManifestSHA256 != digestB {
		t.Fatalf("higher evaluation = (%+v,%v,%v)", next, outcome, err)
	}

	next, outcome, err = EvaluateRevision(&base, RevisionCandidate{SourceID: "example", Revision: 5, ManifestSHA256: digestA})
	if err != nil || outcome != RevisionIdempotent || next != base {
		t.Fatalf("idempotent evaluation = (%+v,%v,%v)", next, outcome, err)
	}

	next, outcome, err = EvaluateRevision(&base, RevisionCandidate{SourceID: "example", Revision: 5, ManifestSHA256: digestB})
	if !errors.Is(err, ErrRevisionEquivocation) || outcome != RevisionRejectedEquivocation || next != base {
		t.Fatalf("equivocation evaluation = (%+v,%v,%v)", next, outcome, err)
	}

	next, outcome, err = EvaluateRevision(&base, RevisionCandidate{SourceID: "example", Revision: 4, ManifestSHA256: digestA})
	if !errors.Is(err, ErrRevisionRollback) || outcome != RevisionRejectedRollback || next != base {
		t.Fatalf("rollback evaluation = (%+v,%v,%v)", next, outcome, err)
	}

	next, outcome, err = EvaluateRevision(&base, RevisionCandidate{SourceID: "other", Revision: 7, ManifestSHA256: digestA})
	if !errors.Is(err, ErrRevisionSourceMismatch) || outcome != "" || next != base {
		t.Fatalf("source mismatch evaluation = (%+v,%v,%v)", next, outcome, err)
	}

	invalidCandidate := []RevisionCandidate{
		{SourceID: "example", Revision: 0, ManifestSHA256: digestA},
		{SourceID: "example", Revision: -1, ManifestSHA256: digestA},
		{SourceID: "example", Revision: MaxRevision + 1, ManifestSHA256: digestA},
		{SourceID: "example", Revision: 7, ManifestSHA256: strings.ToUpper(digestA)},
		{SourceID: "example", Revision: 7, ManifestSHA256: "short"},
		{SourceID: "", Revision: 7, ManifestSHA256: digestA},
		{SourceID: "official", Revision: 7, ManifestSHA256: digestA},
		{SourceID: "Upper", Revision: 7, ManifestSHA256: digestA},
	}
	for _, c := range invalidCandidate {
		if _, _, err := EvaluateRevision(&base, c); !errors.Is(err, ErrRevisionInvalid) {
			t.Errorf("candidate %+v error = %v, want ErrRevisionInvalid", c, err)
		}
	}

	corrupt := base
	corrupt.SchemaVersion = 2
	if _, _, err := EvaluateRevision(&corrupt, RevisionCandidate{SourceID: "example", Revision: 6, ManifestSHA256: digestB}); !errors.Is(err, ErrRevisionState) || !errors.Is(err, ErrRevisionInvalid) {
		t.Errorf("corrupt current error = %v", err)
	}

	maxRev := RevisionCandidate{SourceID: "example", Revision: MaxRevision, ManifestSHA256: digestA}
	if next, outcome, err := EvaluateRevision(nil, maxRev); err != nil || outcome != RevisionAccepted || next.Revision != MaxRevision {
		t.Errorf("max revision evaluation = (%+v,%v,%v)", next, outcome, err)
	}
}

type memRevisionStore struct {
	mu      sync.Mutex
	records map[string]RevisionRecord
	saves   int
	loadErr error
	saveErr error
	loadFn  func(sourceID string) (RevisionRecord, bool, error)
}

func newMemRevisionStore() *memRevisionStore {
	return &memRevisionStore{records: make(map[string]RevisionRecord)}
}

func (s *memRevisionStore) LoadRevision(ctx context.Context, sourceID string) (RevisionRecord, bool, error) {
	if err := ctx.Err(); err != nil {
		return RevisionRecord{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadFn != nil {
		return s.loadFn(sourceID)
	}
	if s.loadErr != nil {
		return RevisionRecord{}, false, s.loadErr
	}
	rec, ok := s.records[sourceID]
	return rec, ok, nil
}

func (s *memRevisionStore) SaveRevision(ctx context.Context, record RevisionRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saveErr != nil {
		return s.saveErr
	}
	s.saves++
	s.records[record.SourceID] = record
	return nil
}

func (s *memRevisionStore) snapshot(sourceID string) (RevisionRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[sourceID]
	return rec, ok
}

func TestRevisionTrackerPersistsAndRejectsDeterministically(t *testing.T) {
	store := newMemRevisionStore()
	tracker, err := NewRevisionTracker(store)
	if err != nil {
		t.Fatalf("NewRevisionTracker: %v", err)
	}
	digestA := strings.Repeat("a", 64)
	digestB := strings.Repeat("b", 64)
	ctx := context.Background()

	rec, outcome, err := tracker.Accept(ctx, RevisionCandidate{SourceID: "example", Revision: 1, ManifestSHA256: digestA})
	if err != nil || outcome != RevisionAccepted || rec.Revision != 1 {
		t.Fatalf("accept rev1 = (%+v,%v,%v)", rec, outcome, err)
	}
	if store.saves != 1 {
		t.Fatalf("saves = %d, want 1", store.saves)
	}

	// A new tracker over the same store observes durable state.
	tracker2, err := NewRevisionTracker(store)
	if err != nil {
		t.Fatal(err)
	}
	rec, outcome, err = tracker2.Accept(ctx, RevisionCandidate{SourceID: "example", Revision: 2, ManifestSHA256: digestB})
	if err != nil || outcome != RevisionAccepted || rec.Revision != 2 {
		t.Fatalf("accept rev2 = (%+v,%v,%v)", rec, outcome, err)
	}
	if store.saves != 2 {
		t.Fatalf("saves = %d, want 2", store.saves)
	}

	rec, outcome, err = tracker2.Accept(ctx, RevisionCandidate{SourceID: "example", Revision: 2, ManifestSHA256: digestB})
	if err != nil || outcome != RevisionIdempotent || rec.Revision != 2 || rec.ManifestSHA256 != digestB {
		t.Fatalf("idempotent = (%+v,%v,%v)", rec, outcome, err)
	}
	if store.saves != 2 {
		t.Fatalf("idempotent rewrote state: saves = %d", store.saves)
	}

	rec, outcome, err = tracker2.Accept(ctx, RevisionCandidate{SourceID: "example", Revision: 2, ManifestSHA256: digestA})
	if !errors.Is(err, ErrRevisionEquivocation) || outcome != RevisionRejectedEquivocation || rec.Revision != 2 || rec.ManifestSHA256 != digestB {
		t.Fatalf("equivocation = (%+v,%v,%v)", rec, outcome, err)
	}
	if store.saves != 2 {
		t.Fatalf("equivocation rewrote state: saves = %d", store.saves)
	}

	rec, outcome, err = tracker2.Accept(ctx, RevisionCandidate{SourceID: "example", Revision: 1, ManifestSHA256: digestA})
	if !errors.Is(err, ErrRevisionRollback) || outcome != RevisionRejectedRollback || rec.Revision != 2 {
		t.Fatalf("rollback = (%+v,%v,%v)", rec, outcome, err)
	}

	rec, outcome, err = tracker2.Check(ctx, RevisionCandidate{SourceID: "example", Revision: 3, ManifestSHA256: digestA})
	if err != nil || outcome != RevisionAccepted || rec.Revision != 3 {
		t.Fatalf("check rev3 = (%+v,%v,%v)", rec, outcome, err)
	}
	if store.saves != 2 {
		t.Fatalf("Check persisted state: saves = %d", store.saves)
	}
	if got, ok := store.snapshot("example"); !ok || got.Revision != 2 {
		t.Fatalf("stored record after Check = (%+v,%v)", got, ok)
	}
}

func TestRevisionTrackerSourceIsolation(t *testing.T) {
	store := newMemRevisionStore()
	tracker, err := NewRevisionTracker(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	digestA := strings.Repeat("a", 64)
	digestB := strings.Repeat("b", 64)

	if _, _, err := tracker.Accept(ctx, RevisionCandidate{SourceID: "alpha", Revision: 5, ManifestSHA256: digestA}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tracker.Accept(ctx, RevisionCandidate{SourceID: "beta", Revision: 1, ManifestSHA256: digestA}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tracker.Accept(ctx, RevisionCandidate{SourceID: "alpha", Revision: 6, ManifestSHA256: digestB}); err != nil {
		t.Fatal(err)
	}
	alpha, _ := store.snapshot("alpha")
	beta, _ := store.snapshot("beta")
	if alpha.Revision != 6 || alpha.ManifestSHA256 != digestB || beta.Revision != 1 || beta.ManifestSHA256 != digestA {
		t.Fatalf("source state leaked: alpha=%+v beta=%+v", alpha, beta)
	}
	if _, _, err := tracker.Accept(ctx, RevisionCandidate{SourceID: "beta", Revision: 0, ManifestSHA256: digestA}); !errors.Is(err, ErrRevisionInvalid) {
		t.Fatalf("beta invalid error = %v", err)
	}
	if _, _, err := tracker.Accept(ctx, RevisionCandidate{SourceID: "beta", Revision: 2, ManifestSHA256: digestB}); err != nil {
		t.Fatalf("beta rev2 rejected: %v", err)
	}
}

func TestRevisionTrackerFailClosedOnStoreAndContextErrors(t *testing.T) {
	digest := strings.Repeat("a", 64)
	candidate := RevisionCandidate{SourceID: "example", Revision: 1, ManifestSHA256: digest}
	ctx := context.Background()

	if _, err := NewRevisionTracker(nil); !errors.Is(err, ErrRevisionState) {
		t.Fatalf("nil store error = %v", err)
	}
	var nilTracker *RevisionTracker
	if _, _, err := nilTracker.Accept(ctx, candidate); !errors.Is(err, ErrRevisionState) {
		t.Fatalf("nil tracker error = %v", err)
	}

	t.Run("load error", func(t *testing.T) {
		store := newMemRevisionStore()
		store.loadErr = errors.New("disk corrupted")
		tracker, _ := NewRevisionTracker(store)
		_, _, err := tracker.Accept(ctx, candidate)
		if !errors.Is(err, ErrRevisionState) || !errors.Is(err, store.loadErr) {
			t.Fatalf("error = %v", err)
		}
		if store.saves != 0 {
			t.Fatalf("saves = %d", store.saves)
		}
	})
	t.Run("save error", func(t *testing.T) {
		store := newMemRevisionStore()
		store.saveErr = errors.New("fsync failed")
		tracker, _ := NewRevisionTracker(store)
		_, _, err := tracker.Accept(ctx, candidate)
		if !errors.Is(err, ErrRevisionState) || !errors.Is(err, store.saveErr) {
			t.Fatalf("error = %v", err)
		}
		if _, ok := store.snapshot("example"); ok {
			t.Fatal("record stored despite SaveRevision error")
		}
	})
	t.Run("corrupt stored record", func(t *testing.T) {
		store := newMemRevisionStore()
		store.records["example"] = RevisionRecord{SchemaVersion: 99, SourceID: "example", Revision: 1, ManifestSHA256: digest}
		tracker, _ := NewRevisionTracker(store)
		_, _, err := tracker.Accept(ctx, candidate)
		if !errors.Is(err, ErrRevisionState) || !errors.Is(err, ErrRevisionInvalid) {
			t.Fatalf("error = %v", err)
		}
		if store.saves != 0 {
			t.Fatalf("saves = %d", store.saves)
		}
	})
	t.Run("store source mismatch", func(t *testing.T) {
		store := newMemRevisionStore()
		store.records["example"] = RevisionRecord{SchemaVersion: 1, SourceID: "other", Revision: 1, ManifestSHA256: digest}
		tracker, _ := NewRevisionTracker(store)
		_, _, err := tracker.Accept(ctx, candidate)
		if !errors.Is(err, ErrRevisionSourceMismatch) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("found false with record", func(t *testing.T) {
		store := newMemRevisionStore()
		store.loadFn = func(string) (RevisionRecord, bool, error) {
			return RevisionRecord{SchemaVersion: 1, SourceID: "example", Revision: 1, ManifestSHA256: digest}, false, nil
		}
		tracker, _ := NewRevisionTracker(store)
		_, _, err := tracker.Accept(ctx, candidate)
		if !errors.Is(err, ErrRevisionState) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("canceled context", func(t *testing.T) {
		store := newMemRevisionStore()
		tracker, _ := NewRevisionTracker(store)
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		_, _, err := tracker.Accept(canceled, candidate)
		if !errors.Is(err, ErrRevisionState) || !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("nil context uses background", func(t *testing.T) {
		store := newMemRevisionStore()
		tracker, _ := NewRevisionTracker(store)
		if _, _, err := tracker.Accept(nil, candidate); err != nil { //nolint:staticcheck // explicit nil-context behavior
			t.Fatalf("nil context error = %v", err)
		}
	})
}

func TestRevisionTrackerConcurrentAcceptIsSerialized(t *testing.T) {
	store := newMemRevisionStore()
	tracker, err := NewRevisionTracker(store)
	if err != nil {
		t.Fatal(err)
	}
	candidate := RevisionCandidate{SourceID: "example", Revision: 1, ManifestSHA256: strings.Repeat("a", 64)}
	const workers = 8
	start := make(chan struct{})
	results := make(chan RevisionOutcome, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, outcome, err := tracker.Accept(context.Background(), candidate)
			results <- outcome
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	close(errs)

	accepted, idempotent := 0, 0
	for outcome := range results {
		switch outcome {
		case RevisionAccepted:
			accepted++
		case RevisionIdempotent:
			idempotent++
		default:
			t.Errorf("unexpected outcome %q", outcome)
		}
	}
	for err := range errs {
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	}
	if accepted != 1 || idempotent != workers-1 {
		t.Fatalf("outcomes accepted=%d idempotent=%d, want 1/%d", accepted, idempotent, workers-1)
	}
	if store.saves != 1 {
		t.Fatalf("saves = %d, want 1", store.saves)
	}
}

func TestRevisionRecordStrictCodec(t *testing.T) {
	rec := RevisionRecord{
		SchemaVersion:  CurrentRevisionSchemaVersion,
		SourceID:       "example",
		Revision:       42,
		ManifestSHA256: strings.Repeat("c", 64),
	}
	encoded, err := EncodeRevisionRecord(rec)
	if err != nil {
		t.Fatalf("EncodeRevisionRecord: %v", err)
	}
	if !bytes.HasSuffix(encoded, []byte("\n")) {
		t.Errorf("encoded record lacks trailing newline: %q", encoded)
	}
	decoded, err := DecodeRevisionRecord(encoded)
	if err != nil || decoded != rec {
		t.Fatalf("DecodeRevisionRecord = (%+v,%v), want %+v", decoded, err, rec)
	}

	valid := `{"schema_version":1,"source_id":"example","revision":42,"manifest_sha256":"` + strings.Repeat("c", 64) + `"}`
	if _, err := DecodeRevisionRecord([]byte(valid)); err != nil {
		t.Fatalf("compact decode: %v", err)
	}

	invalidRecord := rec
	invalidRecord.SchemaVersion = 2
	if _, err := EncodeRevisionRecord(invalidRecord); !errors.Is(err, ErrRevisionInvalid) {
		t.Fatalf("encode invalid error = %v", err)
	}

	bad := []struct {
		name string
		data []byte
		want error
	}{
		{name: "empty", data: nil, want: ErrRevisionInvalid},
		{name: "malformed", data: []byte("{"), want: ErrRevisionInvalid},
		{name: "array", data: []byte("[]"), want: ErrRevisionInvalid},
		{name: "trailing", data: []byte(valid + "{}"), want: ErrRevisionInvalid},
		{name: "trailing whitespace value", data: []byte(valid + " 1"), want: ErrRevisionInvalid},
		{name: "duplicate key", data: []byte(`{"schema_version":1,"schema_version":1,"source_id":"example","revision":42,"manifest_sha256":"` + strings.Repeat("c", 64) + `"}`), want: ErrRevisionInvalid},
		{name: "unknown key", data: []byte(`{"schema_version":1,"source_id":"example","revision":42,"manifest_sha256":"` + strings.Repeat("c", 64) + `","extra":1}`), want: ErrRevisionInvalid},
		{name: "missing key", data: []byte(`{"schema_version":1,"source_id":"example","revision":42}`), want: ErrRevisionInvalid},
		{name: "null value", data: []byte(`{"schema_version":1,"source_id":null,"revision":42,"manifest_sha256":"` + strings.Repeat("c", 64) + `"}`), want: ErrRevisionInvalid},
		{name: "float revision", data: []byte(`{"schema_version":1,"source_id":"example","revision":42.0,"manifest_sha256":"` + strings.Repeat("c", 64) + `"}`), want: ErrRevisionInvalid},
		{name: "string revision", data: []byte(`{"schema_version":1,"source_id":"example","revision":"42","manifest_sha256":"` + strings.Repeat("c", 64) + `"}`), want: ErrRevisionInvalid},
		{name: "float schema", data: []byte(`{"schema_version":1.0,"source_id":"example","revision":42,"manifest_sha256":"` + strings.Repeat("c", 64) + `"}`), want: ErrRevisionInvalid},
		{name: "invalid digest", data: []byte(`{"schema_version":1,"source_id":"example","revision":42,"manifest_sha256":"bad"}`), want: ErrRevisionInvalid},
		{name: "invalid schema", data: []byte(`{"schema_version":2,"source_id":"example","revision":42,"manifest_sha256":"` + strings.Repeat("c", 64) + `"}`), want: ErrRevisionInvalid},
		{name: "invalid source", data: []byte(`{"schema_version":1,"source_id":"official","revision":42,"manifest_sha256":"` + strings.Repeat("c", 64) + `"}`), want: ErrRevisionInvalid},
		{name: "BOM", data: append([]byte{0xEF, 0xBB, 0xBF}, []byte(valid)...), want: ErrRevisionInvalid},
		{name: "invalid UTF-8", data: []byte{'{', 0xff, '}'}, want: ErrRevisionInvalid},
		{name: "too large", data: bytes.Repeat([]byte(" "), maxRevisionRecordBytes+1), want: ErrLimitExceeded},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeRevisionRecord(tc.data); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}
