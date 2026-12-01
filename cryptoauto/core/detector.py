from __future__ import annotations

import base64
import binascii
import gzip
import json
import re
import zlib

from cryptoauto.core.scoring import english_score, printable_ratio


def detect(data: bytes) -> list[dict]:
    candidates = []
    stripped = data.strip()
    if not stripped:
        return [{"format": "empty", "confidence": 100, "evidence": "Input contains no bytes"}]

    if stripped.startswith(b"\x1f\x8b"):
        candidates.append({"format": "gzip", "confidence": 99, "evidence": "GZIP magic bytes 1f 8b"})
    if stripped.startswith((b"\x78\x9c", b"\x78\xda", b"\x78\x01")):
        candidates.append({"format": "zlib", "confidence": 95, "evidence": "ZLIB compression header"})
    try:
        text = stripped.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is not None:
        if text.startswith("{") or text.startswith("["):
            try:
                json.loads(text)
                candidates.append({"format": "JSON", "confidence": 98, "evidence": "Valid UTF-8 JSON document"})
            except json.JSONDecodeError:
                pass
        if re.fullmatch(r"[0-9A-Fa-f]+", text) and len(text) >= 4 and len(text) % 2 == 0:
            confidence = min(95, 55 + len(text) / 20)
            candidates.append({"format": "hex", "confidence": round(confidence, 1),
                               "evidence": "Even-length hexadecimal character sequence"})
        if re.fullmatch(r"[01]+(?:\s+[01]+)*", text) and len(re.sub(r"\s", "", text)) >= 8:
            candidates.append({"format": "binary", "confidence": 90,
                               "evidence": "Eight-bit binary groups"})
        if re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", text) and len(text) >= 8 and len(text) % 4 == 0:
            try:
                decoded = base64.b64decode(text, validate=True)
                if printable_ratio(decoded) > 0.75:
                    candidates.append({"format": "base64", "confidence": 75,
                                       "evidence": "Valid padded Base64 alphabet and readable decoded bytes"})
            except binascii.Error:
                pass
        if "%" in text and re.search(r"%[0-9A-Fa-f]{2}", text):
            candidates.append({"format": "url", "confidence": 80,
                               "evidence": "Percent-encoded URL triplets"})
        if text.count("%") == 0 and re.fullmatch(r"[.-/ ]+", text) and 10 <= len(text) <= 1000:
            candidates.append({"format": "morse", "confidence": 50,
                               "evidence": "Character set resembles Morse code"})
    if not candidates:
        confidence = round(printable_ratio(stripped) * 100, 1)
        candidates.append({"format": "plain text" if text is not None and confidence > 85 else "binary",
                           "confidence": confidence,
                           "evidence": "Readability and file character analysis"})
    return sorted(candidates, key=lambda item: item["confidence"], reverse=True)
