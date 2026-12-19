"""HMAC-SHA256 message authentication.

HMAC proves a message came from someone who holds the shared secret and was not
modified. Always compare tags with ``hmac.compare_digest`` (constant time) and
never with ``==``.
"""
from __future__ import annotations

import hashlib
import hmac
import os

__all__ = ["generate_key", "compute", "verify"]


def generate_key(size: int = 32) -> bytes:
    if size < 32:
        raise ValueError("Use at least 256-bit HMAC keys")
    return os.urandom(size)


def compute(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def verify(key: bytes, message: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(compute(key, message), tag)
