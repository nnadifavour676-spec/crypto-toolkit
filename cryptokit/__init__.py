"""cryptokit - small, readable cryptographic utilities built on vetted libraries.

Modules
-------
aes_gcm           AES-256-GCM authenticated encryption (random IVs, optional password mode)
rsa_signatures    RSA-2048 key pairs, RSA-PSS digital signatures, RSA-OAEP encryption
password_hashing  bcrypt password hashing (salt + work factor), pepper-free, rehash support
hmac_utils        HMAC-SHA256 message authentication with constant-time verification
key_management    Versioned key ring with key wrapping and rotation / re-encryption

No custom cryptography is implemented here: every primitive comes from the
`cryptography` and `bcrypt` packages.
"""
__version__ = "1.0.0"
