from __future__ import annotations

import os
import secrets
from cryptography.exceptions import InvalidTag

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"CAES"
VERSION = 1


def generate_key(size: int) -> bytes:
    if size not in (128, 192, 256):
        raise ValueError("AES key size must be 128, 192, or 256 bits")
    return secrets.token_bytes(size // 8)


def aes_encrypt(data: bytes, key: bytes, mode: str = "GCM", nonce: bytes | None = None) -> bytes:
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")
    mode = mode.upper()
    if mode == "GCM":
        nonce = nonce or os.urandom(12)
        if len(nonce) != 12:
            raise ValueError("AES-GCM nonce must be 12 bytes")
        ciphertext = AESGCM(key).encrypt(nonce, data, None)
        return MAGIC + bytes([VERSION]) + mode.encode("ascii").ljust(3, b"\0") + nonce + ciphertext
    iv = nonce or os.urandom(16)
    if len(iv) != 16:
        raise ValueError("AES-CBC/CTR IV must be 16 bytes")
    pad = iv
    if mode == "CBC":
        block_size = 16
        padding = block_size - len(data) % block_size
        padded = data + bytes([padding]) * padding
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    elif mode == "CTR":
        padded = data
        cipher = Cipher(algorithms.AES(key), modes.CTR(iv))
    else:
        raise ValueError("unsupported AES mode; use GCM, CBC, or CTR")
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return MAGIC + bytes([VERSION]) + mode.encode("ascii").ljust(3, b"\0") + iv + ciphertext


def aes_decrypt(blob: bytes, key: bytes, mode: str | None = None) -> bytes:
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")
    if len(blob) < 12 or blob[:4] != MAGIC:
        raise ValueError("invalid CryptoAuto AES file format")
    version = blob[4]
    if version != VERSION:
        raise ValueError(f"unsupported CryptoAuto AES format version: {version}")
    stored_mode = blob[5:8].rstrip(b"\0").decode("ascii")
    if mode and mode.upper() != stored_mode:
        raise ValueError("mode does not match the encrypted file")
    payload = blob[8:]
    if stored_mode == "GCM":
        if len(payload) < 28:
            raise ValueError("truncated AES-GCM ciphertext")
        nonce, ciphertext = payload[:12], payload[12:]
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, None)
        except Exception as exc:
            raise ValueError("AES-GCM authentication failed: wrong key or modified ciphertext") from exc
    iv, ciphertext = payload[:16], payload[16:]
    if len(iv) != 16:
        raise ValueError("truncated AES-CBC/CTR input")
    if stored_mode == "CBC":
        try:
            decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
            padded = decryptor.update(ciphertext) + decryptor.finalize()
        except Exception as exc:
            raise ValueError("invalid AES-CBC ciphertext length") from exc
        if not padded or len(padded) % 16:
            raise ValueError("invalid CBC ciphertext length")
        padding = padded[-1]
        if padding < 1 or padding > 16 or padded[-padding:] != bytes([padding]) * padding:
            raise ValueError("invalid CBC padding")
        return padded[:-padding]
    if stored_mode == "CTR":
        decryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()
    raise ValueError("unsupported AES mode")
