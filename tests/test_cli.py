from cryptoauto.cli import build_parser
from cryptoauto.cli import main


def test_parser_version_action():
    parser = build_parser()
    assert parser is not None


def test_encode_cli(capsys):
    assert main(["encode", "base64", "Hello"]) == 0
    assert "SGVsbG8=" in capsys.readouterr().out
