from __future__ import annotations

from cryptoauto.core.scoring import english_score


def xor_bytes(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("XOR key cannot be empty")
    return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))


def single_byte_candidates(data: bytes, limit: int = 20) -> list[tuple[float, int, bytes]]:
    candidates = []
    for key in range(256):
        plain = xor_bytes(data, bytes([key]))
        try:
            text = plain.decode("utf-8")
        except UnicodeDecodeError:
            continue
        candidates.append((english_score(text), key, plain))
    return sorted(candidates, reverse=True)[:limit]


def repeating_xor(data: bytes, key: bytes) -> bytes:
    return xor_bytes(data, key)
