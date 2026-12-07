package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"time"
)

// Session is what the browser is given after a login. Token is the only copy
// of the credential: the database keeps its SHA-256.
type Session struct {
	Token     string
	ExpiresAt time.Time
}

// NewToken returns a random session token and the hash to store for it.
func NewToken() (token string, hash []byte) {
	var b [32]byte
	_, _ = rand.Read(b[:]) // never fails (Go 1.24+)
	token = base64.RawURLEncoding.EncodeToString(b[:])
	return token, HashToken(token)
}

// HashToken is the stored form of a session token. The token is 256 random
// bits, so a plain hash is enough: there is nothing to brute-force.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}
