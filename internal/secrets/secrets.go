// Package secrets encrypts stored connector credentials (sources.config_encrypted)
// with AES-256-GCM under a key derived from CRYPTOMAP_SECRET_KEY.
//
// A sealed value is
//
//	version (1 byte) | key id (4 bytes) | nonce (12 bytes) | ciphertext and tag
//
// The key id names the key that sealed the value, so that a later release can
// hold an old key beside the new one and re-seal values as it reads them.
package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

// Errors of Open. None of them carries the value or the key.
var (
	// ErrMalformed means the bytes are not a sealed value of a known version.
	ErrMalformed = errors.New("not a sealed value")
	// ErrUnknownKey means the value was sealed with a key the box does not
	// hold: CRYPTOMAP_SECRET_KEY has changed since.
	ErrUnknownKey = errors.New("sealed with a different key")
	// ErrTampered means the value, or the context it was sealed for, is not
	// what was sealed.
	ErrTampered = errors.New("sealed value does not authenticate")
)

const (
	// KeyLen is the length of the server key, in bytes.
	KeyLen = 32

	version1 = 1
	keyIDLen = 4
	header   = 1 + keyIDLen

	// HKDF labels: the encryption key and its public id are separate
	// outputs, so the id says nothing about the key.
	infoKey   = "cryptomap connector credentials v1 key"
	infoKeyID = "cryptomap connector credentials v1 key id"
)

const redacted = "[redacted]"

// Value is a decrypted secret. It prints, logs and marshals as "[redacted]";
// Reveal is the only way to its bytes.
type Value struct{ b []byte }

// NewValue wraps a secret.
func NewValue(b []byte) Value { return Value{b: b} }

// Reveal returns the secret.
func (v Value) Reveal() []byte { return v.b }

// String hides the value.
func (Value) String() string { return redacted }

// Format hides the value under every fmt verb, %x and %d included.
func (Value) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// MarshalText hides the value in JSON.
func (Value) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// LogValue hides the value in slog output.
func (Value) LogValue() slog.Value { return slog.StringValue(redacted) }

// Box seals and opens values with one key.
type Box struct {
	aead  cipher.AEAD
	keyID [keyIDLen]byte
}

// New derives the encryption key from the server key, which must be KeyLen
// bytes.
func New(serverKey []byte) (*Box, error) {
	if len(serverKey) != KeyLen {
		return nil, fmt.Errorf("server key must be %d bytes, got %d", KeyLen, len(serverKey))
	}
	key, err := hkdf.Key(sha256.New, serverKey, nil, infoKey, KeyLen)
	if err != nil {
		return nil, fmt.Errorf("derive encryption key: %w", err)
	}
	id, err := hkdf.Key(sha256.New, serverKey, nil, infoKeyID, keyIDLen)
	if err != nil {
		return nil, fmt.Errorf("derive key id: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	b := &Box{aead: aead}
	copy(b.keyID[:], id)
	return b, nil
}

// String names the box without its key.
func (Box) String() string { return "secrets.Box(" + redacted + ")" }

// Format hides the key under every fmt verb.
func (b Box) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// LogValue hides the key in slog output.
func (b Box) LogValue() slog.Value { return slog.StringValue(b.String()) }

// Seal encrypts the value under a fresh random nonce. The context is not
// stored: it binds the result to where it is kept (say, the source's id), and
// Open must be given the same one.
func (b *Box) Seal(v Value, context []byte) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil { // never fails (Go 1.24+)
		return nil, fmt.Errorf("nonce: %w", err)
	}
	out := make([]byte, 0, header+len(nonce)+len(v.b)+b.aead.Overhead())
	out = append(out, version1)
	out = append(out, b.keyID[:]...)
	out = append(out, nonce...)
	// The header is authenticated too: a value cannot be relabelled.
	return b.aead.Seal(out, nonce, v.b, aad(out[:header], context)), nil
}

// Open decrypts a value sealed for the same context.
func (b *Box) Open(sealed, context []byte) (Value, error) {
	if len(sealed) < header+b.aead.NonceSize()+b.aead.Overhead() || sealed[0] != version1 {
		return Value{}, ErrMalformed
	}
	if !bytes.Equal(sealed[1:header], b.keyID[:]) {
		return Value{}, ErrUnknownKey
	}
	nonce, ciphertext := sealed[header:header+b.aead.NonceSize()], sealed[header+b.aead.NonceSize():]
	plain, err := b.aead.Open(nil, nonce, ciphertext, aad(sealed[:header], context))
	if err != nil {
		return Value{}, ErrTampered
	}
	return Value{b: plain}, nil
}

func aad(head, context []byte) []byte {
	return append(append(make([]byte, 0, len(head)+len(context)), head...), context...)
}
