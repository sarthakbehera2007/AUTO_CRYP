from cryptoauto.core.recursive import recursive_decode


def test_nested_base64_hex():
    import base64
    nested = base64.b64encode(b"48656c6c6f")
    result = recursive_decode(nested)
    assert "Hello" == result["display"]


def test_recursive_preserves_original():
    original = b"plain text"
    result = recursive_decode(original)
    assert result["original"] == original


def test_recursive_depth_is_bounded():
    original = b"48656c6c6f"
    result = recursive_decode(original, max_depth=1)
    assert result["depth"] <= 1
