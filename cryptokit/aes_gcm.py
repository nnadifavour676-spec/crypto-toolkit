"""AES-256-GCM authenticated encryption.

Why GCM: it provides confidentiality AND integrity. Any change to the
ciphertext, the IV or the associated data makes decryption fail with
``InvalidTag`` instead of returning corrupted plaintext.

Rules this module enforces
--------------------------
* 256-bit keys only.
* A fresh random 96-bit IV (nonce) for EVERY encryption. Reusing an IV with
  the same key breaks GCM completely, so the IV is never caller-supplied.
* Output format is self-describing:  MAGIC(5) || IV(12) || ciphertext+tag
"""
from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag  # re-exported for callers
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

KEY_SIZE = 32          # bytes -> AES-256
IV_SIZE = 12           # bytes -> 96-bit nonce recommended for GCM
MAGIC = b"AGCM1"       # format/version marker
PW_MAGIC = b"AGPW1"    # password-mode marker
SALT_SIZE = 16

__all__ = ["InvalidTag", "generate_key", "encrypt", "decrypt",
           "encrypt_with_password", "decrypt_with_password",
           "encrypt_file", "decrypt_file"]


def generate_key() -> bytes:
    """Return a new random 256-bit key from the OS CSPRNG."""
    return AESGCM.generate_key(bit_length=256)


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE:
        raise ValueError("AES-256-GCM requires a 32-byte key")


def encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None) -> bytes:
    """Encrypt and authenticate ``plaintext``.

    ``aad`` (associated data) is authenticated but not encrypted. Use it to bind
    a ciphertext to its context, e.g. a user id or record id, so it cannot be
    swapped into another record.
    """
    _check_key(key)
    iv = os.urandom(IV_SIZE)
    return MAGIC + iv + AESGCM(key).encrypt(iv, plaintext, aad)


def decrypt(key: bytes, blob: bytes, aad: bytes | None = None) -> bytes:
    """Verify and decrypt a blob produced by :func:`encrypt`.

    Raises ``InvalidTag`` if the key, IV, ciphertext or ``aad`` is wrong or tampered.
    """
    _check_key(key)
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + IV_SIZE + 16:
        raise ValueError("Not an AGCM1 blob or blob is truncated")
    body = blob[len(MAGIC):]
    iv, ct = body[:IV_SIZE], body[IV_SIZE:]
    return AESGCM(key).decrypt(iv, ct, aad)


# ---- Password-based mode: derive a key with scrypt, then use AES-GCM ----------

def _derive(password: str, salt: bytes) -> bytes:
    # n=2**15 is a sensible interactive-use cost; raise it for offline data.
    return Scrypt(salt=salt, length=KEY_SIZE, n=2**15, r=8, p=1).derive(password.encode())


def encrypt_with_password(password: str, plaintext: bytes, aad: bytes | None = None) -> bytes:
    """Encrypt with a key derived from ``password`` (scrypt + random salt)."""
    salt = os.urandom(SALT_SIZE)
    key = _derive(password, salt)
    iv = os.urandom(IV_SIZE)
    return PW_MAGIC + salt + iv + AESGCM(key).encrypt(iv, plaintext, aad)


def decrypt_with_password(password: str, blob: bytes, aad: bytes | None = None) -> bytes:
    if not blob.startswith(PW_MAGIC):
        raise ValueError("Not an AGPW1 blob")
    body = blob[len(PW_MAGIC):]
    salt, iv, ct = body[:SALT_SIZE], body[SALT_SIZE:SALT_SIZE + IV_SIZE], body[SALT_SIZE + IV_SIZE:]
    return AESGCM(_derive(password, salt)).decrypt(iv, ct, aad)


# ---- File helpers (suitable for small/medium files; whole file is in memory) --

def encrypt_file(key: bytes, src: str, dst: str) -> None:
    with open(src, "rb") as f:
        data = f.read()
    # Bind the ciphertext to the original file name as associated data.
    blob = encrypt(key, data, aad=os.path.basename(src).encode())
    with open(dst, "wb") as f:
        f.write(blob)


def decrypt_file(key: bytes, src: str, dst: str, original_name: str) -> None:
    with open(src, "rb") as f:
        blob = f.read()
    data = decrypt(key, blob, aad=original_name.encode())
    with open(dst, "wb") as f:
        f.write(data)


def key_to_b64(key: bytes) -> str:
    return base64.b64encode(key).decode()


def key_from_b64(text: str) -> bytes:
    return base64.b64decode(text)
