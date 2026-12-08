"""Key handling for the reporting service."""
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def new_service_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def new_device_key():
    return ec.generate_private_key(ec.SECP384R1())


def shared_secret(private_key, peer_public_key):
    return private_key.exchange(ec.ECDH(), peer_public_key)


def wrap(public_key, data_key):
    return public_key.encrypt(
        data_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def cache_key(body):
    return hashlib.md5(body).hexdigest()


def content_hash(body):
    return hashlib.sha256(body).hexdigest()
