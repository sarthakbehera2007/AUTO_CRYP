from __future__ import annotations

from pathlib import Path
import mimetypes


SIGNATURES = {
    b"\x89PNG\r\n\x1a\n": "PNG image",
    b"\xff\xd8\xff": "JPEG image",
    b"GIF87a": "GIF image",
    b"GIF89a": "GIF image",
    b"%PDF": "PDF document",
    b"PK\x03\x04": "ZIP/JAR/DOCX archive",
    b"\x1f\x8b": "GZIP compressed data",
    b"BZh": "BZIP2 compressed data",
    b"\x7fELF": "ELF executable",
    b"\xfd7zXZ\x00": "XZ compressed data",
}


def analyze_file(path: str) -> dict:
    target = Path(path)
    if not target.is_file():
        raise ValueError(f"file does not exist: {path}")
    data = target.read_bytes()
    signature = "Unknown"
    for magic, name in SIGNATURES.items():
        if data.startswith(magic):
            signature = name
            break
    printable = sum(byte in b"\n\r\t" or 32 <= byte <= 126 for byte in data) / max(len(data), 1)
    mime, _ = mimetypes.guess_type(str(target))
    return {
        "path": str(target),
        "size": len(data),
        "mime": mime or "application/octet-stream",
        "signature": signature,
        "printable_ratio": round(printable * 100, 2),
        "hex_preview": data[:64].hex(" "),
    }
