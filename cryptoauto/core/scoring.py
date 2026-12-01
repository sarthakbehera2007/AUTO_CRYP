from __future__ import annotations

import math

COMMON = set(
    " etaoinshrdlucmfwypvbgkjqxz"
    " ETAOINSHRDLUCMFWYPVBGKJQXZ"
    " the and is to of in for that with you are this have from "
)
ENGLISH_FREQ = {
    "a": 8.167, "b": 1.492, "c": 2.782, "d": 4.253, "e": 12.702,
    "f": 2.228, "g": 2.015, "h": 6.094, "i": 6.966, "j": 0.153,
    "k": 0.772, "l": 4.025, "m": 2.406, "n": 6.749, "o": 7.507,
    "p": 1.929, "q": 0.095, "r": 5.987, "s": 6.327, "t": 9.056,
    "u": 2.758, "v": 0.978, "w": 2.360, "x": 0.150, "y": 1.974,
    "z": 0.074,
}


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(byte in b"\n\r\t" or 32 <= byte <= 126 or 128 <= byte <= 255 for byte in data)
    return good / len(data)


def english_score(text: str) -> float:
    if not text:
        return 0.0
    letters = [c.lower() for c in text if c.isalpha()]
    if not letters:
        return -20.0
    counts = {c: letters.count(c) for c in set(letters)}
    chi = 0.0
    total = len(letters)
    for char, expected in ENGLISH_FREQ.items():
        observed = 100 * counts.get(char, 0) / total
        chi += (observed - expected) ** 2 / max(expected, 0.001)
    lower = text.lower()
    bonus = sum(lower.count(word) * 2 for word in (" the ", " and ", " is ", " of ", " to ", " in "))
    printable = printable_ratio(text.encode("utf-8", "replace"))
    return printable * 100 - chi * 0.15 + bonus


def repetition_key_distances(data: bytes) -> list[tuple[int, float]]:
    results = []
    for size in range(1, min(40, len(data) // 2 + 1)):
        distances = []
        for i in range(len(data) - size):
            block_a = data[i:i+size]
            block_b = data[i+size:i+2*size]
            if len(block_b) == size:
                differing = sum(a != b for a, b in zip(block_a, block_b))
                distances.append(differing / size)
        results.append((size, sum(distances) / len(distances) if distances else 1.0))
    return sorted(results, key=lambda item: item[1])[:10]
