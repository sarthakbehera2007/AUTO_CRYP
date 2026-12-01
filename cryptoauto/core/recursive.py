from __future__ import annotations

from cryptoauto.core.detector import detect
from cryptoauto.modules.encoding.encoding import EncodingEngine, EncodingError

MAX_RECURSION_DEPTH = 8


def recursive_decode(data: bytes, max_depth: int = MAX_RECURSION_DEPTH) -> dict:
    original = data
    chain = []
    warnings = []
    current = data
    engine = EncodingEngine()
    for depth in range(max_depth):
        candidates = detect(current)
        candidate = candidates[0]
        fmt = candidate["format"].lower()
        if fmt in ("plain text", "binary", "json", "unknown", "empty"):
            break
        if fmt not in ("base64", "base32", "base58", "base85", "hex", "url", "gzip", "zlib"):
            warnings.append(f"No compatible recursive decoder for detected format: {candidate['format']}")
            break
        try:
            decoded = engine.decode(fmt, current)
        except EncodingError:
            break
        if decoded == current:
            break
        chain.append(candidate["format"])
        current = decoded
    try:
        output_text = current.decode("utf-8")
        output_kind = "text"
    except UnicodeDecodeError:
        output_text = current.hex(" ")
        output_kind = "hex"
    return {
        "original": original,
        "chain": chain,
        "decoded": current,
        "display": output_text,
        "output_kind": output_kind,
        "warnings": warnings,
        "depth": len(chain),
    }
