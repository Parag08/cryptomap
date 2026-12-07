// Package legacy keeps the formats the old billing export still needs.
package legacy

import (
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
)

// ETag is the export's cache key.
func ETag(body []byte) string {
	sum := md5.Sum(body)
	return hex.EncodeToString(sum[:])
}

// Fingerprint is the SHA-1 the partner API expects.
func Fingerprint(body []byte) string {
	h := sha1.New()
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// Seal encrypts a record the way the mainframe reads it.
func Seal(key, block []byte) ([]byte, error) {
	c, err := des.NewTripleDESCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(block))
	c.Encrypt(out, block)
	return out, nil
}
