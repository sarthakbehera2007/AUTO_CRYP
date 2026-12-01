from __future__ import annotations

import hashlib
from pathlib import Path


def hash_text(algorithm: str, data: bytes) -> str:
    algorithm = algorithm.lower().replace("-", "")
    aliases = {"sha3": "sha3_256", "blake2": "blake2b"}
    algorithm = aliases.get(algorithm, algorithm)
    try:
        hasher = hashlib.new(algorithm)
    except ValueError as exc:
        raise ValueError(f"unsupported hash algorithm: {algorithm}") from exc
    hasher.update(data)
    return hasher.hexdigest()


def hash_file(path: str, algorithm: str) -> str:
    algorithm = algorithm.lower().replace("-", "")
    if algorithm == "sha3":
        algorithm = "sha3_256"
    try:
        hasher = hashlib.new(algorithm)
    except ValueError as exc:
        raise ValueError(f"unsupported hash algorithm: {algorithm}") from exc
    with open(Path(path), "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def identify_digest(digest: str) -> list[str]:
    clean = digest.strip()
    if len(clean) not in (32, 40, 56, 64, 96, 128):
        return ["unknown length"]
    if any(c not in "0123456789abcdefABCDEF" for c in clean):
        return ["not hexadecimal"]
    by_length = {
        32: ["MD5", "possibly NTLM"],
        40: ["SHA1"],
        56: ["SHA224", "SHA3-224"],
        64: ["SHA256", "SHA3-256", "BLAKE2s"],
        96: ["SHA384", "SHA3-384"],
        128: ["SHA512", "SHA3-512", "BLAKE2b"],
    }
    return by_length[len(clean)]


def verify_hash(path: str, expected: str, algorithm: str = "sha256") -> bool:
    actual = hash_file(path, algorithm)
    return actual.lower() == expected.strip().lower()
