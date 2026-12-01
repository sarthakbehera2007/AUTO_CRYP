from cryptoauto.modules.xor.xor import xor_bytes


def test_repeating_xor():
    assert xor_bytes(b"test", b"key") == b"\x1f\x00\n\x1f"
