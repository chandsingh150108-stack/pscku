package keyring

import (
	"errors"
	"strings"
	"testing"
)

func TestParseImportStatusAcceptsGnuPG24Format(t *testing.T) {
	const fpr = "0123456789ABCDEF0123456789ABCDEF01234567"
	for _, out := range []string{
		"[GNUPG:] KEY_CONSIDERED " + fpr + " 0\n[GNUPG:] IMPORT_OK 1 " + fpr + "\n[GNUPG:] IMPORT_RES 1 0 1 0 0 0 0 0 0 0 0 0 0 0 0\n",
		"[GNUPG:] IMPORT_OK 1 " + fpr + "\n[GNUPG:] IMPORT_RES 1 0 1 0 0 1 1 2 1 0 0 0 0 0\n",
		"[GNUPG:] IMPORT_OK 1\n[GNUPG:] IMPORT_RES 1 0 1 0 0 0 0 0 0 0 0 0 0 0 0\n",
	} {
		if err := parseImportStatus([]byte(out)); err != nil {
			t.Fatalf("valid GnuPG 2.4 status rejected: %v", err)
		}
	}
}

func TestParseImportStatusRejectsSecretFieldsInGnuPG24Format(t *testing.T) {
	const fpr = "0123456789ABCDEF0123456789ABCDEF01234567"
	// Fields 9, 10, and 11 are secret-key read/import/duplicate counts for both
	// 14- and 15-field IMPORT_RES lines.
	for _, width := range []int{14, 15} {
		for _, idx := range []int{9, 10, 11} {
			vals := []string{"1", "0", "1", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"}
			if width == 15 {
				vals = append(vals, "0")
			}
			vals[idx] = "1"
			out := []byte("[GNUPG:] IMPORT_OK 1 " + fpr + "\n[GNUPG:] IMPORT_RES " + strings.Join(vals, " ") + "\n")
			if err := parseImportStatus(out); !errors.Is(err, ErrSecretKey) {
				t.Fatalf("width %d secret field index %d: error = %v, want ErrSecretKey", width, idx, err)
			}
		}
	}
	if err := parseImportStatus([]byte("[GNUPG:] IMPORT_OK 16 " + fpr + "\n[GNUPG:] IMPORT_RES 1 0 1 0 0 0 0 0 0 0 0 0 0 0 0\n")); !errors.Is(err, ErrSecretKey) {
		t.Fatalf("IMPORT_OK secret reason bit not rejected: %v", err)
	}
}
