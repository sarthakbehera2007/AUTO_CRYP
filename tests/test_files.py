from cryptoauto.modules.file_analysis.file_analysis import analyze_file


def test_png_signature(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"\x89PNG\r\n\x1a\nhello")
    result = analyze_file(str(path))
    assert result["signature"] == "PNG image"


def test_missing_file_is_rejected(tmp_path):
    from cryptoauto.modules.file_analysis.file_analysis import analyze_file
    import pytest
    with pytest.raises(ValueError):
        analyze_file(str(tmp_path / "missing.bin"))
