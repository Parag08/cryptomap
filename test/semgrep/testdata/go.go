// Annotated cases for rules/semgrep/go.yaml: `ruleid` lines must match, `ok` lines must not.
package sample

import (
	"crypto/des"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"

	"golang.org/x/crypto/curve25519"
)

func rsaCalls(pub *rsa.PublicKey, priv *rsa.PrivateKey, msg, digest []byte) {
	// ruleid: cryptomap.go.rsa-keygen
	rsa.GenerateKey(rand.Reader, 2048)
	// ruleid: cryptomap.go.rsa-encrypt
	rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)
	// ruleid: cryptomap.go.rsa-encrypt
	rsa.EncryptPKCS1v15(rand.Reader, pub, msg)
	// ruleid: cryptomap.go.rsa-encrypt
	rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, msg, nil)
	// ruleid: cryptomap.go.rsa-sign
	rsa.SignPKCS1v15(rand.Reader, priv, 0, digest)
	// ruleid: cryptomap.go.rsa-sign
	rsa.SignPSS(rand.Reader, priv, 0, digest, nil)
	// ruleid: cryptomap.go.rsa-sign
	rsa.VerifyPKCS1v15(pub, 0, digest, msg)
	// ok: cryptomap.go.rsa-keygen
	pub.Size()
}

func eccCalls(priv *ecdsa.PrivateKey, digest []byte) {
	// ruleid: cryptomap.go.ecdsa-keygen, cryptomap.go.elliptic-curve
	ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// ruleid: cryptomap.go.ecdsa-sign
	ecdsa.Sign(rand.Reader, priv, digest)
	// ruleid: cryptomap.go.ecdsa-sign
	ecdsa.SignASN1(rand.Reader, priv, digest)
	// ruleid: cryptomap.go.ecdsa-sign
	ecdsa.VerifyASN1(&priv.PublicKey, digest, nil)
	// ruleid: cryptomap.go.elliptic-curve
	_ = elliptic.P384()
	// ruleid: cryptomap.go.ecdh-p256
	ecdh.P256().GenerateKey(rand.Reader)
	// ruleid: cryptomap.go.ecdh-p384
	ecdh.P384().GenerateKey(rand.Reader)
	// ruleid: cryptomap.go.ecdh-p521
	ecdh.P521().GenerateKey(rand.Reader)
	// ruleid: cryptomap.go.ecdh-x25519
	ecdh.X25519().GenerateKey(rand.Reader)
	// ruleid: cryptomap.go.ecdh-x25519
	curve25519.X25519(nil, nil)
	// ruleid: cryptomap.go.ed25519
	ed25519.GenerateKey(rand.Reader)
	// ruleid: cryptomap.go.ed25519
	ed25519.Sign(nil, digest)
	// ruleid: cryptomap.go.dsa
	dsa.GenerateKey(nil, rand.Reader)
	// ruleid: cryptomap.go.dsa
	dsa.Sign(rand.Reader, nil, digest)
}

func brokenCalls(key, msg []byte) {
	// ruleid: cryptomap.go.md5
	md5.New()
	// ruleid: cryptomap.go.md5
	md5.Sum(msg)
	// ruleid: cryptomap.go.sha1
	sha1.New()
	// ruleid: cryptomap.go.sha1
	sha1.Sum(msg)
	// ok: cryptomap.go.sha1, cryptomap.go.md5
	sha256.Sum256(msg)
	// ruleid: cryptomap.go.des
	des.NewCipher(key)
	// ruleid: cryptomap.go.3des
	des.NewTripleDESCipher(key)
	// ruleid: cryptomap.go.rc4
	rc4.NewCipher(key)
}

func tlsConfigs() []*tls.Config {
	return []*tls.Config{
		&tls.Config{
			// ruleid: cryptomap.go.tls-min-version-tls10
			MinVersion: tls.VersionTLS10,
			CurvePreferences: []tls.CurveID{
				// ruleid: cryptomap.go.tls-curve-x25519
				tls.X25519,
				// ruleid: cryptomap.go.tls-curve-p256
				tls.CurveP256,
				// ruleid: cryptomap.go.tls-curve-p384
				tls.CurveP384,
				// ruleid: cryptomap.go.tls-curve-p521
				tls.CurveP521,
			},
		},
		&tls.Config{
			// ruleid: cryptomap.go.tls-min-version-tls11
			MinVersion: tls.VersionTLS11,
		},
		&tls.Config{
			// ok: cryptomap.go.tls-min-version-tls10, cryptomap.go.tls-min-version-tls11
			MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{
				// ruleid: cryptomap.go.tls-curve-x25519mlkem768
				tls.X25519MLKEM768,
			},
		},
	}
}

// ok: cryptomap.go.tls-curve-x25519
var outsideAConfig = tls.X25519

func pqCalls() {
	// ruleid: cryptomap.go.mlkem768
	mlkem.GenerateKey768()
	// ruleid: cryptomap.go.mlkem1024
	mlkem.GenerateKey1024()
	// ruleid: cryptomap.go.mlkem768
	mlkem.NewEncapsulationKey768(nil)
}
