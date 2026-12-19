"""End-to-end demonstration of every module.   Run:  python examples/demo.py"""
import base64
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptokit import aes_gcm, hmac_utils, key_management as km, password_hashing as ph, rsa_signatures as rs
from cryptography.exceptions import InvalidTag


def banner(t):
    print(f"\n{'=' * 64}\n{t}\n{'=' * 64}")


banner("1. AES-256-GCM authenticated encryption (random IV per message)")
key = aes_gcm.generate_key()
msg = b"Account 0012345678 balance: 1,250,000 NGN"
blob1, blob2 = aes_gcm.encrypt(key, msg), aes_gcm.encrypt(key, msg)
print("plaintext        :", msg.decode())
print("ciphertext #1    :", base64.b64encode(blob1).decode()[:60], "...")
print("ciphertext #2    :", base64.b64encode(blob2).decode()[:60], "...  (same input, different IV)")
print("IV #1 / IV #2    :", blob1[5:17].hex(), "/", blob2[5:17].hex())
print("decrypted        :", aes_gcm.decrypt(key, blob1).decode())
tampered = bytearray(blob1); tampered[-1] ^= 1
try:
    aes_gcm.decrypt(key, bytes(tampered))
except InvalidTag:
    print("tamper test      : modified ciphertext REJECTED (InvalidTag)")

banner("2. RSA-2048 key pair + RSA-PSS digital signature")
priv, pub = rs.generate_keypair()
print("key size         :", priv.key_size, "bits")
print("fingerprint      :", rs.fingerprint(pub)[:32], "...")
doc = b"Contract v1: pay 10,000 NGN"
sig = rs.sign(priv, doc)
print("signature length :", len(sig), "bytes")
print("verify original  :", rs.verify(pub, doc, sig))
print("verify tampered  :", rs.verify(pub, b"Contract v1: pay 100,000 NGN", sig))
with tempfile.TemporaryDirectory() as d:
    rs.save_private_key(priv, os.path.join(d, "private.pem"), "demo-passphrase")
    head = open(os.path.join(d, "private.pem")).read().splitlines()[0]
    print("private key file :", head, "(passphrase-protected, mode 0600)")

banner("3. bcrypt password hashing (salt + work factor)")
h1, h2 = ph.hash_password("Tr0ub4dor&3"), ph.hash_password("Tr0ub4dor&3")
print("hash #1          :", h1)
print("hash #2          :", h2, " (same password, different salt)")
print("work factor      :", ph.cost_of(h1))
print("correct password :", ph.verify_password("Tr0ub4dor&3", h1))
print("wrong password   :", ph.verify_password("password123", h1))

banner("4. HMAC-SHA256 message authentication")
hkey = hmac_utils.generate_key()
tag = hmac_utils.compute(hkey, b"user=42&amount=500")
print("tag              :", tag.hex())
print("verify original  :", hmac_utils.verify(hkey, b"user=42&amount=500", tag))
print("verify modified  :", hmac_utils.verify(hkey, b"user=42&amount=5000", tag))

banner("5. Key management: wrapping, rotation and re-encryption")
master = aes_gcm.generate_key()          # in production: from KMS / secrets manager
ring = km.KeyRing()
old = ring.encrypt(b"customer record #1")
print("active key id    :", ring.active_id, "| record key id:", ring.key_id_of(old))
ring.rotate()
print("after rotate     : active key id =", ring.active_id, "| old record still readable:",
      ring.decrypt(old).decode())
moved = ring.reencrypt(old)
ring.retire(1)
print("re-encrypted     : record key id =", ring.key_id_of(moved), "| key 1 retired, ring =", ring.key_ids())
wrapped = ring.export_wrapped(master)
print("persisted keyring: every key wrapped by master key (no raw keys in JSON):")
print("\n".join("    " + line for line in wrapped.splitlines()[:6]), "\n    ...")
print("\nAll demonstrations completed successfully.")
