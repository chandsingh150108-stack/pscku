package aurcache

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/url"

	"pscku/internal/aurmeta"
)

// SearchKey derives the canonical cache key for one validated AUR search
// term. The term is validated with aurmeta.ValidateSearchQuery before any key
// bytes are derived; no trimming or case folding is applied.
func SearchKey(term string) (string, error) {
	if err := aurmeta.ValidateSearchQuery(term); err != nil {
		return "", keyValidationError("aur.search", "invalid_search_query", err)
	}
	h := sha256.New()
	h.Write([]byte(KeyDomainV1))
	h.Write([]byte{0})
	h.Write([]byte(OpSearch))
	h.Write([]byte{0})
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(term)))
	h.Write(lenBuf[:])
	h.Write([]byte(term))
	return hex.EncodeToString(h.Sum(nil)), nil
}

// InfoBatchKey derives the canonical cache key for one canonical info batch.
// The batch must contain 1..100 valid package names in strictly ascending
// bytewise order (no duplicates), as produced by
// aurmeta.CanonicalInfoBatches.
func InfoBatchKey(batch []string) (string, error) {
	if len(batch) == 0 {
		return "", &Error{
			Code:      "usage.missing_argument",
			Operation: "aur.info",
			Reason:    "empty_batch",
		}
	}
	if len(batch) > aurmeta.MaxInfoBatch {
		return "", &Error{
			Code:      "usage.invalid_argument",
			Operation: "aur.info",
			Reason:    "too_many_names",
		}
	}
	for i, name := range batch {
		if err := aurmeta.ValidatePackageName(name); err != nil {
			return "", keyValidationError("aur.info", "invalid_package_name", err)
		}
		if i > 0 && name <= batch[i-1] {
			return "", &Error{
				Code:      "usage.invalid_argument",
				Operation: "aur.info",
				Reason:    "noncanonical_batch",
			}
		}
	}
	if !infoBatchQueryFits(batch) {
		return "", &Error{
			Code:      "usage.invalid_argument",
			Operation: "aur.info",
			Reason:    "noncanonical_batch",
		}
	}

	h := sha256.New()
	h.Write([]byte(KeyDomainV1))
	h.Write([]byte{0})
	h.Write([]byte(OpInfo))
	h.Write([]byte{0})
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(batch)))
	h.Write(lenBuf[:])
	for _, name := range batch {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(name)))
		h.Write(lenBuf[:])
		h.Write([]byte(name))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func infoBatchQueryFits(batch []string) bool {
	const baseLen = len("/rpc/v5/info?")
	values := url.Values{}
	for _, name := range batch {
		values.Add("arg[]", name)
	}
	return baseLen+len(values.Encode()) <= aurmeta.MaxInfoEncodedQueryBytes
}

func keyValidationError(operation, reason string, cause error) *Error {
	code := "usage.invalid_argument"
	var ae *aurmeta.Error
	if errors.As(cause, &ae) && ae != nil && ae.ErrorCode != "" {
		code = ae.ErrorCode
	}
	return &Error{
		Code:      code,
		Operation: operation,
		Reason:    reason,
		Err:       cause,
	}
}
