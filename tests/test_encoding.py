from cryptoauto.modules.encoding.encoding import EncodingEngine
import pytest


def test_base64_roundtrip():
    engine = EncodingEngine()
    assert engine.decode("base64", engine.encode("base64", b"Hello World")) == b"Hello World"


def test_hex_roundtrip():
    engine = EncodingEngine()
    assert engine.decode("hex", engine.encode("hex", b"\x00\xff")) == b"\x00\xff"


def test_binary_roundtrip():
    engine = EncodingEngine()
    assert engine.decode("binary", engine.encode("binary", b"Hi")) == b"Hi"


def test_empty_encoding_roundtrip():
    engine = EncodingEngine()
    assert engine.encode("base64", b"") == b""
    assert engine.decode("base64", b"") == b""


def test_invalid_base64_is_rejected():
    engine = EncodingEngine()
    with pytest.raises(ValueError):
        engine.decode("base64", b"%%%not-base64%%")


def test_invalid_binary_is_rejected():
    engine = EncodingEngine()
    with pytest.raises(ValueError):
        engine.decode("binary", b"0101")
