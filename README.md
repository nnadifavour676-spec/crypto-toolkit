# cryptokit - Cryptography, Key Management & Secure Authentication

**RabTech Academy - Task 05 | Author: Nnadi Favour | Cybersecurity & Ethical Hacking**

Python utility scripts that demonstrate secure, modern cryptographic practice using vetted libraries
(`cryptography`, `bcrypt`). Every feature has automated tests, and the security reasoning is documented in
[`docs/SECURITY.md`](docs/SECURITY.md).

## What is implemented

| Task requirement | Implementation | File |
|---|---|---|
| AES-256 authenticated encryption/decryption with random IVs | AES-256-GCM, fresh 96-bit IV per message, tamper detection, AAD binding, optional password mode (scrypt), file helpers | [`cryptokit/aes_gcm.py`](cryptokit/aes_gcm.py) |
| RSA 2048-bit key pairs + digital signature verification | RSA-2048 generation, passphrase-protected PEM storage, RSA-PSS sign/verify, RSA-OAEP encrypt | [`cryptokit/rsa_signatures.py`](cryptokit/rsa_signatures.py) |
| Secure password hashing with bcrypt (salting + work factor) | bcrypt cost 12, unique salt, long-password safe, rehash policy | [`cryptokit/password_hashing.py`](cryptokit/password_hashing.py) |
| HMAC hashing | HMAC-SHA256 with constant-time verification (RFC 4231 test vector) | [`cryptokit/hmac_utils.py`](cryptokit/hmac_utils.py) |
| Best practices for secret/key storage and rotation | Documentation + working key ring with wrapping, rotation, re-encryption and retirement | [`docs/SECURITY.md`](docs/SECURITY.md), [`cryptokit/key_management.py`](cryptokit/key_management.py) |

## Quick start

```bash
git clone https://github.com/<your-username>/crypto-toolkit.git
cd crypto-toolkit
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python examples/demo.py     # see every feature working
pytest -v                   # run the 28 tests
```

## Usage examples

### AES-256-GCM
```python
from cryptokit import aes_gcm

key = aes_gcm.generate_key()                                   # 256-bit key
blob = aes_gcm.encrypt(key, b"secret", aad=b"user:42")         # random IV inside
plain = aes_gcm.decrypt(key, blob, aad=b"user:42")             # raises InvalidTag if tampered
```

### RSA signatures
```python
from cryptokit import rsa_signatures as rs

private, public = rs.generate_keypair()                        # 2048-bit
sig = rs.sign(private, b"document")
assert rs.verify(public, b"document", sig)
assert not rs.verify(public, b"altered document", sig)
rs.save_private_key(private, "private.pem", passphrase="use-a-strong-one")   # encrypted, 0600
```

### bcrypt
```python
from cryptokit import password_hashing as ph

stored = ph.hash_password("correct horse battery staple")      # $2b$12$...
ph.verify_password("correct horse battery staple", stored)     # True
if ph.needs_rehash(stored, rounds=13):                         # upgrade at next login
    stored = ph.hash_password("correct horse battery staple", rounds=13)
```

### HMAC
```python
from cryptokit import hmac_utils

key = hmac_utils.generate_key()
tag = hmac_utils.compute(key, b"user=42&amount=500")
hmac_utils.verify(key, b"user=42&amount=500", tag)             # True
```

### Key rotation
```python
from cryptokit.key_management import KeyRing, load_master_key_from_env

ring = KeyRing()
old = ring.encrypt(b"record")          # encrypted under key 1
ring.rotate()                          # key 2 is now active; key 1 decrypt-only
new = ring.reencrypt(old)              # move data to key 2
ring.retire(1)                         # delete key 1 once nothing uses it

master = load_master_key_from_env()    # export CRYPTOKIT_MASTER_KEY=<base64 32 bytes>
saved = ring.export_wrapped(master)    # keys stored encrypted, never raw
```

## Project structure

```
crypto-toolkit/
├── cryptokit/
│   ├── aes_gcm.py            AES-256-GCM
│   ├── rsa_signatures.py     RSA-2048, PSS signatures, OAEP
│   ├── password_hashing.py   bcrypt
│   ├── hmac_utils.py         HMAC-SHA256
│   └── key_management.py     key ring, wrapping, rotation
├── tests/test_crypto.py      28 automated tests
├── examples/demo.py          end-to-end demo
├── docs/
│   ├── SECURITY.md           design + key storage & rotation best practices
│   ├── demo_output.txt       captured output of the demo
│   └── test_results.txt      captured pytest results
└── .github/workflows/tests.yml   CI (runs tests on every push)
```

## Security notes
- No custom cryptography: all primitives come from audited libraries.
- Never commit keys. `.gitignore` excludes `*.pem`, `*.key`, `.env`, `keyring.json`.
- Read [`docs/SECURITY.md`](docs/SECURITY.md) for algorithm rationale, rotation schedule and the threat model.

## License
MIT
