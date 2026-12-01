from cryptoauto.core.detector import detect


def test_detect_hex():
    candidates = detect(b"48656c6c6f")
    assert candidates[0]["format"] == "hex"


def test_detect_plain_text():
    candidates = detect(b"hello world")
    assert candidates
