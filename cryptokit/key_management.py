"""Versioned key ring with envelope-style key wrapping and rotation.

Concepts
--------
* Data keys (DEKs) encrypt application data with AES-256-GCM.
* A master key (KEK) wraps the data keys when they are persisted. The KEK is NOT
  stored with the data: it comes from the environment / a secrets manager / KMS.
* Every ciphertext starts with a 2-byte key id, so old data stays decryptable
  after rotation.
* Rotation = create a new active key. Old keys remain for decryption only until
  all data has been re-encrypted (``reencrypt``), then they can be retired.
"""
from __future__ import annotations

import base64
import json
import os
import struct
import time

from . import aes_gcm

KEK_ENV_VAR = "CRYPTOKIT_MASTER_KEY"
__all__ = ["KeyRing", "load_master_key_from_env", "KEK_ENV_VAR"]


def load_master_key_from_env(var: str = KEK_ENV_VAR) -> bytes:
    """Read a base64 256-bit master key from an environment variable."""
    raw = os.environ.get(var)
    if not raw:
        raise RuntimeError(f"{var} is not set. Generate one with: "
                           "python -c \"import os,base64;print(base64.b64encode(os.urandom(32)).decode())\"")
    key = base64.b64decode(raw)
    if len(key) != 32:
        raise ValueError(f"{var} must decode to exactly 32 bytes")
    return key


class KeyRing:
    def __init__(self):
        self._keys: dict[int, bytes] = {}
        self._meta: dict[int, dict] = {}
        self.active_id: int | None = None
        self.rotate()          # start with version 1

    # ---- rotation ---------------------------------------------------------
    def rotate(self) -> int:
        """Create a new key, make it the active encryption key, return its id."""
        new_id = (max(self._keys) + 1) if self._keys else 1
        self._keys[new_id] = aes_gcm.generate_key()
        self._meta[new_id] = {"created": int(time.time()), "status": "active"}
        if self.active_id is not None:
            self._meta[self.active_id]["status"] = "decrypt-only"
        self.active_id = new_id
        return new_id

    def retire(self, key_id: int) -> None:
        """Delete a decrypt-only key once nothing is encrypted with it any more."""
        if key_id == self.active_id:
            raise ValueError("Cannot retire the active key")
        self._keys.pop(key_id)
        self._meta.pop(key_id)

    def key_ids(self) -> list[int]:
        return sorted(self._keys)

    # ---- encrypt / decrypt ------------------------------------------------
    def encrypt(self, plaintext: bytes, aad: bytes | None = None) -> bytes:
        kid = struct.pack(">H", self.active_id)
        return kid + aes_gcm.encrypt(self._keys[self.active_id], plaintext, aad)

    def key_id_of(self, blob: bytes) -> int:
        return struct.unpack(">H", blob[:2])[0]

    def decrypt(self, blob: bytes, aad: bytes | None = None) -> bytes:
        kid = self.key_id_of(blob)
        if kid not in self._keys:
            raise KeyError(f"Key id {kid} is unknown or has been retired")
        return aes_gcm.decrypt(self._keys[kid], blob[2:], aad)

    def reencrypt(self, blob: bytes, aad: bytes | None = None) -> bytes:
        """Decrypt with whichever key made ``blob`` and encrypt under the active key."""
        return self.encrypt(self.decrypt(blob, aad), aad)

    # ---- persistence (keys are always wrapped by the master key) -----------
    def export_wrapped(self, master_key: bytes) -> str:
        """Serialise the ring as JSON with every key wrapped (encrypted) by the KEK."""
        out = {"active": self.active_id, "keys": {}}
        for kid, key in self._keys.items():
            wrapped = aes_gcm.encrypt(master_key, key, aad=f"keyring:{kid}".encode())
            out["keys"][str(kid)] = {"wrapped": base64.b64encode(wrapped).decode(), **self._meta[kid]}
        return json.dumps(out, indent=2)

    @classmethod
    def import_wrapped(cls, text: str, master_key: bytes) -> "KeyRing":
        data = json.loads(text)
        ring = cls.__new__(cls)
        ring._keys, ring._meta = {}, {}
        for kid_s, entry in data["keys"].items():
            kid = int(kid_s)
            wrapped = base64.b64decode(entry["wrapped"])
            ring._keys[kid] = aes_gcm.decrypt(master_key, wrapped, aad=f"keyring:{kid}".encode())
            ring._meta[kid] = {"created": entry["created"], "status": entry["status"]}
        ring.active_id = data["active"]
        return ring
