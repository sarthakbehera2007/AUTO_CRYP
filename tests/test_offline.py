import ast
from pathlib import Path


def test_no_network_api_calls_in_source():
    root = Path("cryptoauto")
    banned = ("urllib.request", "requests.", "httpx.", "socket.", "urlopen")
    for path in root.rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert all(alias.name not in banned for alias in node.names)
            if isinstance(node, ast.ImportFrom):
                assert not any(module and module.startswith(("urllib.request", "requests", "httpx", "socket"))
                               for module in (node.module,))
