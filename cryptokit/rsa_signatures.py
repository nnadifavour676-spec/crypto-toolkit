"""RSA-2048 key pairs, RSA-PSS digital signatures and RSA-OAEP encryption.

* Signatures use RSA-PSS with SHA-256 (preferred over legacy PKCS#1 v1.5).
* Encryption uses RSA-OAEP with SHA-256. RSA is for small payloads (e.g. wrapping
  a symmetric key); use AES-GCM for bulk data.
* Private keys are written as PKCS#8 PEM, encrypted with a passphrase, with
  file mode 0600.
"""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

KEY_BITS = 2048
PUBLIC_EXPONENT = 65537

__all__ = ["generate_keypair", "save_private_key", "load_private_key", "save_public_key",
           "load_public_key", "sign", "verify", "encrypt", "decrypt", "fingerprint"]

_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def generate_keypair(bits: int = KEY_BITS):
    """Generate an RSA key pair (default 2048-bit). Returns (private_key, public_key)."""
    if bits < 2048:
        raise ValueError("RSA keys below 2048 bits are not acceptable")
    private = rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=bits)
    return private, private.public_key()


def save_private_key(private_key, path: str, passphrase: str) -> None:
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode()),
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)


def load_private_key(path: str, passphrase: str):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=passphrase.encode())


def save_public_key(public_key, path: str) -> None:
    pem = public_key.public_bytes(serialization.Encoding.PEM,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    with open(path, "wb") as f:
        f.write(pem)


def load_public_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def sign(private_key, message: bytes) -> bytes:
    """Create an RSA-PSS/SHA-256 signature over ``message``."""
    return private_key.sign(message, _PSS, hashes.SHA256())


def verify(public_key, message: bytes, signature: bytes) -> bool:
    """Return True only if ``signature`` is a valid signature of ``message``."""
    try:
        public_key.verify(signature, message, _PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def encrypt(public_key, plaintext: bytes) -> bytes:
    """RSA-OAEP encrypt a short message (max ~190 bytes for 2048-bit keys)."""
    return public_key.encrypt(plaintext, _OAEP)


def decrypt(private_key, ciphertext: bytes) -> bytes:
    return private_key.decrypt(ciphertext, _OAEP)


def fingerprint(public_key) -> str:
    """SHA-256 fingerprint of the DER public key, handy for identifying key versions."""
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashes.Hash(hashes.SHA256())
    h.update(der)
    return h.finalize().hex()
