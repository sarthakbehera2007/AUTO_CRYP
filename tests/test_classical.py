from cryptoauto.modules.classical.classical import Caesar, Vigenere, Atbash


def test_caesar():
    assert Caesar.decrypt("Khoor", 3) == "Hello"


def test_vigenere_roundtrip():
    encrypted = Vigenere.transform("Attack at dawn", "LEMON")
    assert Vigenere.transform(encrypted, "LEMON", decrypt=True) == "Attack at dawn"


def test_atbash():
    assert Atbash.transform("Svool") == "Hello"
