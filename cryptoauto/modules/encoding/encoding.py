from __future__ import annotations

import base64
import binascii
import html
import quopri
import urllib.parse
import zlib
import gzip
import zipfile
import io


class EncodingError(ValueError):
    pass


class EncodingEngine:
    MORSE = {
        "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
        "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
        "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
        "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
        "Y": "-.--", "Z": "--..", "0": "-----", "1": ".----", "2": "..---",
        "3": "...--", "4": "....-", "5": ".....", "6": "-....", "7": "--...",
        "8": "---..", "9": "----.", ".": ".-.-.-", ",": "--..--", "?": "..--..",
    }

    def encode(self, fmt: str, data: bytes) -> bytes:
        fmt = fmt.lower().replace("-", "").replace("_", "")
        if fmt == "base64":
            return base64.b64encode(data)
        if fmt == "base32":
            return base64.b32encode(data)
        if fmt == "base58":
            return self._base58encode(data)
        if fmt in ("base85", "ascii85"):
            return base64.b85encode(data)
        if fmt == "hex":
            return data.hex().encode()
        if fmt == "binary":
            return " ".join(f"{byte:08b}" for byte in data).encode()
        if fmt == "ascii":
            return bytes(data).decode("ascii").encode("ascii")
        if fmt == "utf8":
            return data.decode("utf-8").encode("utf-8")
        if fmt == "utf16":
            return data.decode("utf-8").encode("utf-16")
        if fmt == "unicodeescape":
            return data.decode("utf-8").encode("unicode_escape")
        if fmt == "url":
            return urllib.parse.quote_from_bytes(data, safe="").encode()
        if fmt == "html":
            return html.escape(data.decode("utf-8")).encode()
        if fmt == "punycode":
            return data.decode("utf-8").encode("idna")
        if fmt == "morse":
            text = data.decode("utf-8").upper()
            words = ["/".join(self.MORSE.get(c, c) for c in word) for word in text.split()]
            return " ".join(words).encode()
        if fmt == "rot13":
            return data.decode("utf-8").translate(str.maketrans(
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
            )).encode()
        if fmt == "gzip":
            return gzip.compress(data)
        if fmt == "zlib":
            return zlib.compress(data)
        if fmt == "zip":
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("data", data)
            return buf.getvalue()
        raise EncodingError(f"unsupported encoding: {fmt}")

    def decode(self, fmt: str, data: bytes) -> bytes:
        fmt = fmt.lower().replace("-", "").replace("_", "")
        try:
            if fmt == "base64":
                return base64.b64decode(b"".join(data.split()), validate=True)
            if fmt == "base32":
                return base64.b32decode(data.strip().upper(), casefold=True)
            if fmt == "base58":
                return self._base58decode(data)
            if fmt in ("base85", "ascii85"):
                return base64.b85decode(data)
            if fmt == "hex":
                cleaned = b"".join(data.split())
                return bytes.fromhex(cleaned.decode("ascii"))
            if fmt == "binary":
                cleaned = b"".join(data.split())
                if len(cleaned) % 8:
                    raise EncodingError("binary input length is not divisible by 8")
                return bytes(int(cleaned[i:i+8], 2) for i in range(0, len(cleaned), 8))
            if fmt == "ascii":
                return data.decode("ascii").encode("ascii")
            if fmt == "utf8":
                return data.decode("utf-8").encode("utf-8")
            if fmt == "utf16":
                return data.decode("utf-16").encode("utf-8")
            if fmt == "unicodeescape":
                return data.decode("unicode_escape").encode("utf-8")
            if fmt == "url":
                return urllib.parse.unquote_to_bytes(data.decode("ascii"))
            if fmt == "html":
                return html.unescape(data.decode("utf-8")).encode("utf-8")
            if fmt == "punycode":
                return data.decode("ascii").encode("utf-8").decode("idna").encode("utf-8")
            if fmt == "morse":
                reverse = {v: k for k, v in self.MORSE.items()}
                return " ".join(
                    "".join(reverse.get(symbol, "?") for symbol in word.split("/"))
                    for word in data.decode().strip().split()
                ).encode()
            if fmt == "rot13":
                return self.encode("rot13", data)
            if fmt == "gzip":
                return gzip.decompress(data)
            if fmt == "zlib":
                return zlib.decompress(data)
            if fmt == "zip":
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    names = zf.namelist()
                    if len(names) != 1:
                        raise EncodingError("ZIP must contain exactly one file")
                    return zf.read(names[0])
        except (binascii.Error, UnicodeDecodeError, UnicodeEncodeError, gzip.BadGzipFile,
                zlib.error, zipfile.BadZipFile) as exc:
            raise EncodingError(str(exc)) from exc
        raise EncodingError(f"unsupported encoding: {fmt}")

    @staticmethod
    def _base58encode(data: bytes) -> bytes:
        alphabet = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        if not data:
            return b""
        zeros = len(data) - len(data.lstrip(b"\0"))
        value = int.from_bytes(data, "big")
        out = bytearray()
        while value:
            value, remainder = divmod(value, 58)
            out.append(alphabet[remainder])
        out.reverse()
        return b"1" * zeros + bytes(out)

    @staticmethod
    def _base58decode(data: bytes) -> bytes:
        alphabet = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        if not data:
            return b""
        zeros = len(data) - len(data.lstrip(b"1"))
        value = 0
        for char in data:
            index = alphabet.find(bytes([char]))
            if index < 0:
                raise EncodingError("invalid Base58 character")
            value = value * 58 + index
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
        return b"\0" * zeros + raw
