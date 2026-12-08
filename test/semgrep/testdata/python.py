# Annotated cases for rules/semgrep/python.yaml.
import hashlib

import jwt
from Crypto.Hash import MD5, SHA1
from Crypto.PublicKey import DSA, ECC, RSA
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15 as PKCS1
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed25519, padding, rsa, x25519

# ruleid: cryptomap.python.cryptography-rsa-keygen
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
# ruleid: cryptomap.python.cryptography-ec-keygen
ec_key = ec.generate_private_key(ec.SECP256R1())
# ruleid: cryptomap.python.cryptography-ecdh
shared = ec_key.exchange(ec.ECDH(), ec_key.public_key())
# ruleid: cryptomap.python.cryptography-ecdsa
sig = ec_key.sign(b"m", ec.ECDSA(hashes.SHA256()))
# ruleid: cryptomap.python.cryptography-rsa-oaep
oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
# ruleid: cryptomap.python.cryptography-rsa-sign-padding
pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
# ruleid: cryptomap.python.cryptography-rsa-sign-padding
pkcs = padding.PKCS1v15()
# PKCS1v15 is a signature padding unless it is passed to encrypt or decrypt.
# ruleid: cryptomap.python.cryptography-rsa-sign-padding
sig2 = key.sign(b"m", padding.PKCS1v15(), hashes.SHA256())
# ruleid: cryptomap.python.cryptography-rsa-oaep
sealed = key.public_key().encrypt(b"m", padding.PKCS1v15())
# ruleid: cryptomap.python.cryptography-rsa-oaep
opened = key.decrypt(sealed, padding.PKCS1v15())
# A signature made inside an encrypt call is still a signature.
# ruleid: cryptomap.python.cryptography-rsa-sign-padding, cryptomap.python.cryptography-rsa-oaep
nested = key.public_key().encrypt(key.sign(b"m", padding.PKCS1v15(), hashes.SHA256()), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
# ruleid: cryptomap.python.cryptography-rsa-sign-padding, cryptomap.python.cryptography-rsa-oaep
nested2 = key.public_key().encrypt(key.sign(b"m", padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256()), padding.PKCS1v15())
# ruleid: cryptomap.python.cryptography-rsa-sign-padding
unused = padding.PKCS1v15()
# The padding may be a keyword argument.
# ruleid: cryptomap.python.cryptography-rsa-oaep
kw1 = key.decrypt(sealed, padding=padding.PKCS1v15())
# ruleid: cryptomap.python.cryptography-rsa-sign-padding
kw2 = key.sign(b"m", padding=padding.PKCS1v15(), algorithm=hashes.SHA256())
# Signing encrypted data with another scheme is not an RSA signature padding.
# ruleid: cryptomap.python.cryptography-rsa-oaep, cryptomap.python.cryptography-ecdsa
mixed = ec_key.sign(key.public_key().encrypt(b"m", padding.PKCS1v15()), ec.ECDSA(hashes.SHA256()))
# The padding may be chosen by a conditional, and sits on its own line.
opened3 = key.decrypt(
    sealed,
    # ruleid: cryptomap.python.cryptography-rsa-oaep
    oaep if sealed else padding.PKCS1v15(),
)
sig3 = key.sign(
    b"m",
    # ruleid: cryptomap.python.cryptography-rsa-sign-padding
    padding.PKCS1v15(),
    hashes.SHA256(),
)
# The padding may be imported under another name.
# ruleid: cryptomap.python.cryptography-rsa-oaep
opened4 = key.decrypt(sealed, PKCS1())
# ruleid: cryptomap.python.cryptography-rsa-sign-padding
sig4 = key.sign(b"m", PKCS1(), hashes.SHA256())
# ruleid: cryptomap.python.cryptography-x25519
x = x25519.X25519PrivateKey.generate()
# ruleid: cryptomap.python.cryptography-ed25519
e = ed25519.Ed25519PrivateKey.generate()
# ruleid: cryptomap.python.cryptography-dsa
d = dsa.generate_private_key(key_size=2048)
# ruleid: cryptomap.python.cryptography-dh
params = dh.generate_parameters(generator=2, key_size=2048)

# ruleid: cryptomap.python.pycryptodome-rsa
RSA.generate(2048)
# ruleid: cryptomap.python.pycryptodome-ecc
ECC.generate(curve="P-256")
# ruleid: cryptomap.python.pycryptodome-ed25519
ECC.generate(curve="Ed25519")
# ruleid: cryptomap.python.pycryptodome-ed448
ECC.generate(curve="ed448")
# ruleid: cryptomap.python.pycryptodome-x25519
ECC.generate(curve="Curve25519")
# ruleid: cryptomap.python.pycryptodome-x448
ECC.generate(curve="Curve448")
# ruleid: cryptomap.python.pycryptodome-dsa
DSA.generate(2048)

# ruleid: cryptomap.python.md5
hashlib.md5(b"x")
# ruleid: cryptomap.python.md5
hashlib.new("md5", b"x")
# ruleid: cryptomap.python.md5
MD5.new(b"x")
# ruleid: cryptomap.python.sha1
hashlib.sha1(b"x")
# ruleid: cryptomap.python.sha1
SHA1.new(b"x")
# ok: cryptomap.python.sha1, cryptomap.python.md5
hashlib.sha256(b"x")

# ruleid: cryptomap.python.jwt-rsa
jwt.encode({"sub": "1"}, key, algorithm="RS256")
# ruleid: cryptomap.python.jwt-rsa
jwt.encode({"sub": "1"}, key, algorithm="PS384")
# ruleid: cryptomap.python.jwt-ecdsa
jwt.encode({"sub": "1"}, ec_key, algorithm="ES256")
# ruleid: cryptomap.python.jwt-eddsa
jwt.encode({"sub": "1"}, e, algorithm="EdDSA")
# ruleid: cryptomap.python.jwt-rsa
jwt.decode("t", key, algorithms=["RS256"])
# ruleid: cryptomap.python.jwt-rsa, cryptomap.python.jwt-ecdsa
jwt.decode("t", key, algorithms=["ES384", "RS512"])
# ok: cryptomap.python.jwt-rsa, cryptomap.python.jwt-ecdsa, cryptomap.python.jwt-eddsa
jwt.encode({"sub": "1"}, "secret", algorithm="HS256")
