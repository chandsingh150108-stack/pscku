package keyring

import (
	"errors"
	"strings"
	"testing"
)

func TestParseImportStatusAcceptsGnuPG24Format(t *testing.T) {
	const fpr = "0123456789ABCDEF0123456789ABCDEF01234567"
	out := []byte(strings.Join([]string{
		"[GNUPG:] KEY_CONSIDERED " + fpr + " 0",
		"[GNUPG:] IMPORT_OK 1 " + fpr,
		"[GNUPG:] IMPORT_RES 1 0 1 0 0 0 0 0 0 0 0 0 0 0 0",
	}, "\n") + "\n")
	if err := parseImportStatus(out); err != nil {
		t.Fatalf("valid GnuPG 2.4 status rejected: %v", err)
	}
}

func TestParseImportStatusRejectsSecretFieldsInGnuPG24Format(t *testing.T) {
	const fpr = "0123456789ABCDEF0123456789ABCDEF01234567"
	// Fields 9, 10, and 11 are secret-key read/import/duplicate counts.
	for _, idx := range []int{9, 10, 11} {
		vals := []string{"1", "0", "1", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"}
		vals[idx] = "1"
		out := []byte("[GNUPG:] IMPORT_OK 1 " + fpr + "\n[GNUPG:] IMPORT_RES " + strings.Join(vals, " ") + "\n")
		if err := parseImportStatus(out); !errors.Is(err, ErrSecretKey) {
			t.Fatalf("secret field index %d: error = %v, want ErrSecretKey", idx, err)
		}
	}
}
