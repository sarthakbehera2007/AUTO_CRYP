from __future__ import annotations

from pathlib import Path

MAX_FILE_SIZE = 64 * 1024 * 1024


def read_input(text: str | None = None, file: str | None = None) -> bytes:
    if file:
        path = Path(file)
        if not path.is_file():
            raise ValueError(f"input file does not exist: {file}")
        data = path.read_bytes()
    elif text is not None:
        data = text.encode("utf-8")
    else:
        raise ValueError("provide text, a file, or piped input")
    if len(data) > MAX_FILE_SIZE:
        raise ValueError(f"input exceeds configured limit of {MAX_FILE_SIZE} bytes")
    return data


def read_stdin_if_empty(stdin_data: str) -> str | None:
    return stdin_data if stdin_data else None


def write_output(data: bytes, path: str | None) -> None:
    if path:
        target = Path(path)
        if target.exists():
            raise ValueError(f"refusing to overwrite existing output file: {path}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
