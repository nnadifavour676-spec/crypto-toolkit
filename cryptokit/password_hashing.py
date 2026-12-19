"""bcrypt password hashing with automatic salting and a configurable work factor.

Design notes
------------
* bcrypt generates a unique random 128-bit salt per hash and embeds it, plus the
  cost factor, in the output string, so nothing extra needs to be stored.
* bcrypt only reads the first 72 bytes of input. To avoid silent truncation (and
  the NUL-byte problem), the password is first hashed with SHA-256 and base64
  encoded, giving a fixed 44-byte input.
* Work factor 12 is the default (roughly 250 ms on modern hardware). Raise it over
  time; ``needs_rehash`` lets you upgrade hashes transparently at login.
* Verification is constant-time (``bcrypt.checkpw``).
"""
from __future__ import annotations

import base64
import hashlib

import bcrypt

DEFAULT_ROUNDS = 12
MIN_ROUNDS = 10

__all__ = ["hash_password", "verify_password", "needs_rehash", "cost_of"]


def _prepare(password: str) -> bytes:
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return base64.b64encode(digest)          # 44 bytes, no NULs, < 72 bytes


def hash_password(password: str, rounds: int = DEFAULT_ROUNDS) -> str:
    """Return a bcrypt hash string ($2b$<cost>$<salt+hash>)."""
    if not password:
        raise ValueError("Password must not be empty")
    if rounds < MIN_ROUNDS:
        raise ValueError(f"Work factor below {MIN_ROUNDS} is not acceptable")
    return bcrypt.hashpw(_prepare(password), bcrypt.gensalt(rounds=rounds)).decode()


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time check of ``password`` against a stored hash."""
    try:
        return bcrypt.checkpw(_prepare(password), stored_hash.encode())
    except ValueError:
        return False


def cost_of(stored_hash: str) -> int:
    """Extract the work factor from a bcrypt hash."""
    return int(stored_hash.split("$")[2])


def needs_rehash(stored_hash: str, rounds: int = DEFAULT_ROUNDS) -> bool:
    """True if the stored hash uses a lower work factor than the current policy."""
    return cost_of(stored_hash) < rounds
