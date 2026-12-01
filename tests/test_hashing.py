from cryptoauto.modules.hashing.hashing import hash_text, identify_digest


def test_sha256():
    assert hash_text("sha256", b"Hello") == "185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969"


def test_digest_identification():
    assert "SHA256" in identify_digest("a" * 64)
