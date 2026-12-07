"""Access tokens."""
import hashlib

import jwt
from Crypto.PublicKey import RSA

ISSUER = "reports.example.com"


def issue(private_key, subject):
    return jwt.encode({"iss": ISSUER, "sub": subject}, private_key, algorithm="RS256")


def check(public_key, token):
    return jwt.decode(token, public_key, algorithms=["RS256", "ES256"], issuer=ISSUER)


def internal(secret, subject):
    return jwt.encode({"iss": ISSUER, "sub": subject}, secret, algorithm="HS256")


def export_key():
    return RSA.generate(4096).export_key()


def legacy_id(email):
    return hashlib.sha1(email.encode()).hexdigest()
