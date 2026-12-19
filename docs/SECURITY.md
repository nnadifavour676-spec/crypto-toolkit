# Security Documentation

Author: Nnadi Favour | RabTech Academy - Task 05 (Cryptography, Key Management & Secure Auth)

This document explains the design decisions behind `cryptokit` and gives practical guidance on
**secure secret/key storage and rotation**.

---

## 1. Algorithm choices

| Purpose | Choice | Why | Avoid |
|---|---|---|---|
| Symmetric encryption | **AES-256-GCM** | Authenticated encryption (confidentiality + integrity) in one primitive; hardware accelerated | ECB, unauthenticated CBC/CTR, DES/3DES, RC4 |
| Key derivation from passwords | **scrypt** (N=2^15, r=8, p=1) | Memory-hard, slows GPU/ASIC guessing | Plain SHA-256/MD5 of a password |
| Asymmetric signatures | **RSA-2048 with PSS + SHA-256** | Randomised padding with a security proof | PKCS#1 v1.5 signatures, SHA-1, keys < 2048 bits |
| Asymmetric encryption | **RSA-OAEP (SHA-256)** | Resists padding-oracle attacks | PKCS#1 v1.5 encryption |
| Password storage | **bcrypt**, cost 12, per-password salt | Deliberately slow, salted, tunable | Fast hashes (MD5, SHA-*), unsalted hashes, reversible encryption |
| Message authentication | **HMAC-SHA256** | Standard keyed MAC, constant-time compare | `hash(secret + message)`, `==` comparison |
| Randomness | **`os.urandom` / OS CSPRNG** | Cryptographically secure | `random` module |

All primitives come from the audited `cryptography` and `bcrypt` libraries. **No cryptography is
implemented by hand.**

## 2. Implementation rules enforced by the code

1. **Random IV for every AES-GCM encryption.** IVs are generated inside `encrypt()` and cannot be
   supplied by the caller. Reusing a (key, IV) pair in GCM leaks plaintext relationships and allows
   forgery. Test `test_aes_random_iv_every_time` checks 500 encryptions for uniqueness.
2. **Fail closed.** Any tampering with ciphertext, IV, tag or associated data raises `InvalidTag`;
   corrupted plaintext is never returned.
3. **Associated data (AAD) binding.** Ciphertexts can be bound to context (record id, file name) so
   they cannot be moved to another record undetected.
4. **IV budget.** With random 96-bit IVs, encrypt no more than about 2^32 (~4 billion) messages under a
   single key. The key ring in `key_management.py` makes rotating well before that limit easy.
5. **bcrypt input handling.** bcrypt truncates input at 72 bytes. Passwords are pre-hashed (SHA-256, then
   base64) so long passphrases are never silently truncated.
6. **Work-factor policy.** Hashes below cost 10 are rejected. `needs_rehash()` lets the application upgrade
   old hashes the next time a user logs in.
7. **Constant-time comparisons** (`hmac.compare_digest`, `bcrypt.checkpw`) to avoid timing leaks.
8. **Private keys at rest** are PKCS#8 PEM, passphrase-encrypted, and written with file mode `0600`.

## 3. Secure secret and key storage

### 3.1 Golden rules
- **Never hard-code or commit secrets.** The `.gitignore` blocks `*.pem`, `*.key`, `.env`, `secrets/`
  and `keyring.json`. If a secret is ever committed, treat it as compromised and rotate it. Deleting the
  commit is not enough because git history keeps it.
- **Keep keys away from the data they protect.** A database backup should not contain the key that
  decrypts it.
- **Use a hierarchy (envelope encryption).** Data keys (DEKs) encrypt data; a master key (KEK) wraps the
  DEKs. Only the small KEK needs strong protection. `KeyRing.export_wrapped()` demonstrates this: the
  persisted JSON contains only wrapped keys.
- **Least privilege.** Only the service that needs a key may read it; separate keys per environment
  (dev/test/prod) and per purpose (encryption, signing, HMAC). Never reuse a key across purposes.
- **Never log secrets**, keys, passwords, tokens or plaintext. Redact them in error messages.

### 3.2 Where to store what (best to worst)

| Option | Use for | Notes |
|---|---|---|
| **HSM / cloud KMS** (AWS KMS, Google Cloud KMS, Azure Key Vault HSM) | Master keys, signing keys | Key never leaves the service; you call encrypt/sign APIs; full audit trail |
| **Secrets manager** (HashiCorp Vault, AWS Secrets Manager, Azure Key Vault) | API keys, DB credentials, wrapped keys | Access control, auditing, versioning, automatic rotation |
| **Environment variable injected at runtime** | The KEK in small deployments (`CRYPTOKIT_MASTER_KEY`) | Injected by the orchestrator/CI secret store; not written to disk or the repo |
| **Encrypted file with passphrase** | Offline RSA private keys | Passphrase held in a password manager, file mode 0600 |
| Plain file in the repo or on a shared drive | Nothing | Unacceptable |

### 3.3 Passwords and user secrets
- Store only bcrypt hashes, never plaintext or reversible encryption.
- Enforce a minimum length (12+ characters) and check against breached-password lists; do not force
  arbitrary complexity rules.
- Add rate limiting / lockout and multi-factor authentication around login. Hashing alone does not stop
  online guessing.

## 4. Key rotation

### 4.1 Why rotate
Rotation limits the amount of data exposed by one stolen key, limits the cryptographic usage of each key
(the GCM IV budget), removes access from people who have left, and ensures the team can actually do it
under pressure.

### 4.2 Suggested schedule

| Key type | Routine rotation | Rotate immediately when |
|---|---|---|
| Data encryption keys (AES) | Every 90 days or at about 2^30 messages | Suspected exposure, staff with access leave |
| Master key / KEK | Every 12 months | Suspected exposure, KMS policy breach |
| RSA signing keys | Every 1 to 2 years, with overlap period | Private key leaked, algorithm deprecated |
| HMAC / API secrets | Every 90 days | Appeared in logs, a repo or a chat |
| Passwords (bcrypt cost) | Raise cost every 1 to 2 years | Hardware gets faster; rehash at next login |

### 4.3 Zero-downtime rotation procedure (implemented by `KeyRing`)
1. **Generate** a new key (`ring.rotate()`). It becomes the active key used for all new encryptions.
2. **Keep the old key** in *decrypt-only* state. Every ciphertext carries a 2-byte key id, so the
   correct key is selected automatically and nothing breaks.
3. **Re-encrypt** stored data gradually in the background (`ring.reencrypt(blob)`), or lazily on read.
4. **Verify** that no records reference the old key id.
5. **Retire** the old key (`ring.retire(old_id)`), then securely delete it from every store and backup
   per policy.
6. **Record** the rotation (who, when, why, key ids) in the audit log.

Signing keys use the same idea: publish the new public key, sign with the new key, keep verifying with the
old public key until signatures made by it have expired.

### 4.4 Compromise response checklist
1. Revoke or rotate the exposed key immediately; do not wait for the schedule.
2. Re-encrypt or re-sign anything protected by it.
3. Find out how it leaked (logs, repo history, CI output, backups) and close the gap.
4. Invalidate sessions/tokens derived from the key; force password resets if hashes were exposed.
5. Document the incident and update this guide.

## 5. Threat model summary

| Threat | Mitigation in this project |
|---|---|
| Attacker modifies stored ciphertext | GCM authentication tag; decryption fails closed |
| Ciphertext copied between records | AAD binding to record/file identity |
| Database dump stolen | bcrypt hashes with unique salts; data encrypted with keys stored elsewhere |
| Offline password cracking | bcrypt cost 12; scrypt for password-derived keys |
| Forged or altered signed documents | RSA-PSS verification with the public key |
| Forged API requests | HMAC-SHA256 with constant-time verification |
| Key leakage via source control | `.gitignore` rules, keys loaded from environment / secret store |
| Long-term key exposure | Versioned keys, scheduled rotation, retire-after-reencrypt |
| Timing side channels in comparisons | `compare_digest`, `checkpw` |

## 6. Known limitations (honest scope statement)
- This is an educational toolkit. For production, prefer a managed KMS for key custody rather than
  holding the master key in process memory.
- File helpers load whole files into memory; use a streaming/chunked AEAD format for very large files.
- RSA-2048 is acceptable today; plan a migration path to 3072-bit RSA or Ed25519/ECDSA for new designs.
- Password-derived keys are only as strong as the passphrase chosen.
