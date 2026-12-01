from __future__ import annotations

from collections import Counter

from cryptoauto.core.scoring import english_score


class Caesar:
    @staticmethod
    def transform(text: str, shift: int) -> str:
        out = []
        for char in text:
            if "A" <= char <= "Z":
                out.append(chr((ord(char) - 65 + shift) % 26 + 65))
            elif "a" <= char <= "z":
                out.append(chr((ord(char) - 97 + shift) % 26 + 97))
            else:
                out.append(char)
        return "".join(out)

    @staticmethod
    def decrypt(text: str, shift: int) -> str:
        return Caesar.transform(text, -shift)

    @staticmethod
    def candidates(text: str, limit: int = 10) -> list[tuple[float, int, str]]:
        ranked = [(english_score(Caesar.decrypt(text, shift)), shift,
                   Caesar.decrypt(text, shift)) for shift in range(26)]
        return sorted(ranked, reverse=True)[:limit]


class Vigenere:
    @staticmethod
    def transform(text: str, key: str, decrypt: bool = False) -> str:
        if not key or not key.isalpha():
            raise ValueError("Vigenere key must contain letters only")
        out, index = [], 0
        for char in text:
            if char.isalpha():
                base = 65 if char.isupper() else 97
                key_char = key[index % len(key)].upper()
                amount = ord(key_char) - 65
                if decrypt:
                    amount = -amount
                out.append(chr((ord(char) - base + amount) % 26 + base))
                index += 1
            else:
                out.append(char)
        return "".join(out)


class Affine:
    @staticmethod
    def gcd(a: int, b: int) -> int:
        while b:
            a, b = b, a % b
        return a

    @staticmethod
    def transform(text: str, a: int, b: int, decrypt: bool = False) -> str:
        if Affine.gcd(a, 26) != 1:
            raise ValueError("Affine multiplier must be coprime with 26")
        if decrypt:
            inverse = pow(a, -1, 26)
        out = []
        for char in text:
            if char.isalpha():
                base = 65 if char.isupper() else 97
                x = ord(char) - base
                y = inverse * (x - b) % 26 if decrypt else (a * x + b) % 26
                out.append(chr(base + y))
            else:
                out.append(char)
        return "".join(out)


class Atbash:
    @staticmethod
    def transform(text: str) -> str:
        out = []
        for char in text:
            if "A" <= char <= "Z":
                out.append(chr(90 - (ord(char) - 65)))
            elif "a" <= char <= "z":
                out.append(chr(122 - (ord(char) - 97)))
            else:
                out.append(char)
        return "".join(out)


class RailFence:
    @staticmethod
    def encrypt(text: str, rails: int) -> str:
        if rails < 2:
            raise ValueError("rails must be at least 2")
        rows = [""] * rails
        row = 0
        direction = 1
        for char in text:
            rows[row] += char
            if row == 0:
                direction = 1
            elif row == rails - 1:
                direction = -1
            row += direction
        return "".join(rows)

    @staticmethod
    def decrypt(text: str, rails: int) -> str:
        if rails < 2:
            raise ValueError("rails must be at least 2")
        pattern = []
        row = 0
        direction = 1
        for _ in text:
            pattern.append(row)
            if row == 0:
                direction = 1
            elif row == rails - 1:
                direction = -1
            row += direction
        counts = Counter(pattern)
        rows = {}
        pos = 0
        for r in range(rails):
            rows[r] = iter(text[pos:pos + counts[r]])
            pos += counts[r]
        return "".join(next(rows[r]) for r in pattern)


def frequency(text: str) -> dict[str, int]:
    return dict(sorted(Counter(c.lower() for c in text if c.isalpha()).items()))
