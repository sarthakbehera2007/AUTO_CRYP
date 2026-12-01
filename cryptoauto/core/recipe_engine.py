from __future__ import annotations

import json
from pathlib import Path

from cryptoauto.modules.encoding.encoding import EncodingEngine, EncodingError


class RecipeEngine:
    def __init__(self):
        self.history = []

    def run(self, data: bytes, operations: list[str]) -> bytes:
        engine = EncodingEngine()
        current = data
        for operation in operations:
            operation = operation.strip().lower()
            if not operation:
                continue
            parts = operation.split(":")
            action = parts[0]
            if action.endswith("-encode") or action.endswith("-decode"):
                action, mode = action.rsplit("-", 1)
                fmt = action
            elif len(parts) == 2:
                mode, fmt = parts
                fmt = fmt.strip()
            else:
                fmt = operation
                mode = "decode"
            try:
                if mode in ("decode", "de"):
                    current = engine.decode(fmt, current)
                elif mode in ("encode", "en"):
                    current = engine.encode(fmt, current)
                else:
                    raise EncodingError(f"unknown recipe operation mode: {mode}")
            except EncodingError as exc:
                raise EncodingError(f"recipe operation '{operation}' failed: {exc}") from exc
            self.history.append({"operation": operation, "output_size": len(current)})
        return current

    def save(self, name: str, operations: list[str], directory: str = "~/.cryptoauto") -> str:
        path = Path(directory).expanduser()
        path.mkdir(parents=True, exist_ok=True)
        target = path / f"{name}.json"
        if target.exists():
            raise ValueError(f"refusing to overwrite saved recipe: {target}")
        target.write_text(json.dumps({"name": name, "operations": operations}, indent=2), encoding="utf-8")
        return str(target)

    def load(self, name: str, directory: str = "~/.cryptoauto") -> list[str]:
        path = Path(directory).expanduser() / f"{name}.json"
        if not path.is_file():
            raise ValueError(f"saved recipe not found: {path}")
        recipe = json.loads(path.read_text(encoding="utf-8"))
        return recipe["operations"]
