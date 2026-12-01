import pytest
from cryptoauto.modules.crypto.aes import generate_key, aes_encrypt, aes_decrypt


def test_gcm_roundtrip():
    key = generate_key(256)
    encrypted = aes_encrypt(b"secret", key, "GCM")
    assert aes_decrypt(encrypted, key, "GCM") == b"secret"


def test_gcm_rejects_modified_ciphertext():
    key = generate_key(256)
    encrypted = bytearray(aes_encrypt(b"secret", key, "GCM"))
    encrypted[-1] ^= 1
    with pytest.raises(ValueError):
        aes_decrypt(bytes(encrypted), key, "GCM")


def test_cbc_roundtrip():
    key = generate_key(128)
    encrypted = aes_encrypt(b"known plaintext", key, "CBC")
    assert aes_decrypt(encrypted, key, "CBC") == b"known plaintext"


def test_ctr_roundtrip():
    key = generate_key(192)
    encrypted = aes_encrypt(bytes(range(256)), key, "CTR")
    assert aes_decrypt(encrypted, key, "CTR") == bytes(range(256))


def test_wrong_key_is_rejected():
    key = generate_key(256)
    encrypted = aes_encrypt(b"secret", key, "GCM")
    with pytest.raises(ValueError):
        aes_decrypt(encrypted, generate_key(256), "GCM")


def test_invalid_key_length_is_rejected():
    with pytest.raises(ValueError):
        aes_encrypt(b"x", b"short", "GCM")
