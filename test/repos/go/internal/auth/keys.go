// Package auth issues and checks session tokens.
package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

// NewSigningKey makes the RSA key tokens are signed with.
func NewSigningKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}

// Sign signs a token with RSASSA-PKCS1-v1_5.
func Sign(key *rsa.PrivateKey, token []byte) ([]byte, error) {
	digest := sha256.Sum256(token)
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
}

// Verify checks a token's signature.
func Verify(key *rsa.PublicKey, token, sig []byte) error {
	digest := sha256.Sum256(token)
	return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig)
}

// NewDeviceKey makes the ECDSA key a device enrols with.
func NewDeviceKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// Wrap encrypts a data key for a recipient.
func Wrap(to *rsa.PublicKey, dataKey []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, to, dataKey, nil)
}
