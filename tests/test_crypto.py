import base64
import os

import pytest
from cryptography.exceptions import InvalidTag

from cryptokit import aes_gcm, hmac_utils, key_management as km, password_hashing as ph, rsa_signatures as rs


# ------------------------------ AES-256-GCM ---------------------------------
def test_aes_roundtrip():
    key = aes_gcm.generate_key()
    msg = b"attack at dawn"
    assert aes_gcm.decrypt(key, aes_gcm.encrypt(key, msg)) == msg


def test_aes_key_is_256_bit():
    assert len(aes_gcm.generate_key()) == 32
    with pytest.raises(ValueError):
        aes_gcm.encrypt(b"short", b"x")


def test_aes_random_iv_every_time():
    key = aes_gcm.generate_key()
    blobs = [aes_gcm.encrypt(key, b"same plaintext") for _ in range(500)]
    ivs = {b[5:17] for b in blobs}
    assert len(ivs) == 500                     # no IV reuse
    assert len(set(blobs)) == 500              # ciphertexts differ for identical input


def test_aes_tamper_detected():
    key = aes_gcm.generate_key()
    blob = bytearray(aes_gcm.encrypt(key, b"important"))
    blob[-1] ^= 0x01
    with pytest.raises(InvalidTag):
        aes_gcm.decrypt(key, bytes(blob))


def test_aes_wrong_key_fails():
    blob = aes_gcm.encrypt(aes_gcm.generate_key(), b"secret")
    with pytest.raises(InvalidTag):
        aes_gcm.decrypt(aes_gcm.generate_key(), blob)


def test_aes_aad_binding():
    key = aes_gcm.generate_key()
    blob = aes_gcm.encrypt(key, b"row data", aad=b"user:1")
    assert aes_gcm.decrypt(key, blob, aad=b"user:1") == b"row data"
    with pytest.raises(InvalidTag):
        aes_gcm.decrypt(key, blob, aad=b"user:2")


def test_aes_password_mode():
    blob = aes_gcm.encrypt_with_password("correct horse battery staple", b"data")
    assert aes_gcm.decrypt_with_password("correct horse battery staple", blob) == b"data"
    with pytest.raises(InvalidTag):
        aes_gcm.decrypt_with_password("wrong", blob)


def test_aes_file_roundtrip(tmp_path):
    key = aes_gcm.generate_key()
    src = tmp_path / "notes.txt"
    src.write_bytes(os.urandom(5000))
    enc, out = tmp_path / "notes.enc", tmp_path / "out.txt"
    aes_gcm.encrypt_file(key, str(src), str(enc))
    aes_gcm.decrypt_file(key, str(enc), str(out), "notes.txt")
    assert out.read_bytes() == src.read_bytes()


# ------------------------------ RSA -----------------------------------------
@pytest.fixture(scope="module")
def keypair():
    return rs.generate_keypair()


def test_rsa_is_2048(keypair):
    assert keypair[0].key_size == 2048


def test_rsa_rejects_weak_keys():
    with pytest.raises(ValueError):
        rs.generate_keypair(1024)


def test_rsa_sign_verify(keypair):
    priv, pub = keypair
    sig = rs.sign(priv, b"release-1.0.tar.gz")
    assert rs.verify(pub, b"release-1.0.tar.gz", sig) is True


def test_rsa_tampered_message_fails(keypair):
    priv, pub = keypair
    sig = rs.sign(priv, b"pay 10")
    assert rs.verify(pub, b"pay 1000", sig) is False


def test_rsa_tampered_signature_fails(keypair):
    priv, pub = keypair
    sig = bytearray(rs.sign(priv, b"msg"))
    sig[0] ^= 0xFF
    assert rs.verify(pub, b"msg", bytes(sig)) is False


def test_rsa_wrong_key_fails(keypair):
    priv, _ = keypair
    _, other_pub = rs.generate_keypair()
    assert rs.verify(other_pub, b"msg", rs.sign(priv, b"msg")) is False


def test_rsa_pem_roundtrip(keypair, tmp_path):
    priv, pub = keypair
    p, q = tmp_path / "priv.pem", tmp_path / "pub.pem"
    rs.save_private_key(priv, str(p), "passphrase")
    rs.save_public_key(pub, str(q))
    assert (os.stat(p).st_mode & 0o777) == 0o600
    assert b"ENCRYPTED" in p.read_bytes()
    loaded = rs.load_private_key(str(p), "passphrase")
    assert rs.verify(rs.load_public_key(str(q)), b"x", rs.sign(loaded, b"x"))
    with pytest.raises(Exception):
        rs.load_private_key(str(p), "wrong passphrase")


def test_rsa_oaep(keypair):
    priv, pub = keypair
    aes_key = aes_gcm.generate_key()
    assert rs.decrypt(priv, rs.encrypt(pub, aes_key)) == aes_key


# ------------------------------ bcrypt --------------------------------------
def test_bcrypt_hash_verify():
    h = ph.hash_password("S3cure!pass")
    assert h.startswith("$2b$12$")
    assert ph.verify_password("S3cure!pass", h)
    assert not ph.verify_password("s3cure!pass", h)


def test_bcrypt_unique_salts():
    assert ph.hash_password("same") != ph.hash_password("same")


def test_bcrypt_long_passwords_not_truncated():
    base = "a" * 80
    h = ph.hash_password(base + "X")
    assert not ph.verify_password(base + "Y", h)    # differs only after byte 72


def test_bcrypt_work_factor_policy():
    assert ph.cost_of(ph.hash_password("x", rounds=10)) == 10
    assert ph.needs_rehash(ph.hash_password("x", rounds=10), rounds=12)
    assert not ph.needs_rehash(ph.hash_password("x", rounds=12), rounds=12)
    with pytest.raises(ValueError):
        ph.hash_password("x", rounds=4)


def test_bcrypt_garbage_hash_is_false():
    assert ph.verify_password("x", "not-a-hash") is False


# ------------------------------ HMAC ----------------------------------------
def test_hmac():
    key = hmac_utils.generate_key()
    tag = hmac_utils.compute(key, b"order=42")
    assert hmac_utils.verify(key, b"order=42", tag)
    assert not hmac_utils.verify(key, b"order=43", tag)
    assert not hmac_utils.verify(hmac_utils.generate_key(), b"order=42", tag)


def test_hmac_known_vector():
    # RFC 4231 test case 2
    key, data = b"Jefe", b"what do ya want for nothing?"
    expected = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    assert hmac_utils.compute(key, data).hex() == expected


# ------------------------------ Key ring / rotation -------------------------
def test_rotation_keeps_old_data_readable():
    ring = km.KeyRing()
    old = ring.encrypt(b"before rotation")
    assert ring.key_id_of(old) == 1
    assert ring.rotate() == 2
    new = ring.encrypt(b"after rotation")
    assert ring.key_id_of(new) == 2
    assert ring.decrypt(old) == b"before rotation"
    assert ring.decrypt(new) == b"after rotation"


def test_reencrypt_then_retire_old_key():
    ring = km.KeyRing()
    old = ring.encrypt(b"data", aad=b"id:7")
    ring.rotate()
    moved = ring.reencrypt(old, aad=b"id:7")
    assert ring.key_id_of(moved) == 2
    ring.retire(1)
    assert ring.decrypt(moved, aad=b"id:7") == b"data"
    with pytest.raises(KeyError):
        ring.decrypt(old, aad=b"id:7")


def test_cannot_retire_active_key():
    ring = km.KeyRing()
    with pytest.raises(ValueError):
        ring.retire(ring.active_id)


def test_wrapped_export_import():
    master = aes_gcm.generate_key()
    ring = km.KeyRing()
    blob = ring.encrypt(b"persist me")
    ring.rotate()
    text = ring.export_wrapped(master)
    assert "persist me" not in text
    restored = km.KeyRing.import_wrapped(text, master)
    assert restored.active_id == 2
    assert restored.decrypt(blob) == b"persist me"
    with pytest.raises(InvalidTag):
        km.KeyRing.import_wrapped(text, aes_gcm.generate_key())


def test_master_key_from_env(monkeypatch):
    monkeypatch.delenv(km.KEK_ENV_VAR, raising=False)
    with pytest.raises(RuntimeError):
        km.load_master_key_from_env()
    monkeypatch.setenv(km.KEK_ENV_VAR, base64.b64encode(os.urandom(32)).decode())
    assert len(km.load_master_key_from_env()) == 32
