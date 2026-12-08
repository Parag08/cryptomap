package auth

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
)

// ClassicalShare is the X25519 half of the hybrid session key.
func ClassicalShare() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

// PostQuantumShare is the ML-KEM half.
func PostQuantumShare() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}
