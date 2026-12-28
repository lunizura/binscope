import json

import pytest

from bintriage.analysis_extra import (detect_string_language, entropy_series,
                                     series_to_csv, series_to_json, to_csv,
                                     to_json, xor_bruteforce)


# --- entropy_series -------------------------------------------------------

def test_entropy_series_empty():
    assert entropy_series(b"") == []


def test_entropy_series_values_and_offsets():
    series = entropy_series(b"\x00" * 256 + bytes(range(256)), window=256)
    assert series == [{"offset": 0, "entropy": 0.0},
                      {"offset": 256, "entropy": 8.0}]


def test_entropy_series_overlapping_step_and_short_tail():
    series = entropy_series(b"A" * 300, window=256, step=128)
    assert [row["offset"] for row in series] == [0, 128, 256]
    assert all(row["entropy"] == 0.0 for row in series)


def test_entropy_series_bad_params():
    with pytest.raises(ValueError):
        entropy_series(b"data", window=0)
    with pytest.raises(ValueError):
        entropy_series(b"data", step=-1)


def test_entropy_export_csv():
    series = [{"offset": 0, "entropy": 0.0}, {"offset": 256, "entropy": 7.5}]
    assert series_to_csv(series) == "offset,entropy\n0,0.0000\n256,7.5000\n"
    assert to_csv([]) == "offset,entropy\n"


def test_entropy_export_json_roundtrip():
    series = entropy_series(b"\x00" * 256 + b"AB" * 128, window=256)
    assert json.loads(series_to_json(series)) == series
    assert json.loads(to_json([])) == []


def test_entropy_export_malformed():
    with pytest.raises(ValueError):
        series_to_csv([{"offset": 0}])
    with pytest.raises(ValueError):
        series_to_json(["nope"])


# --- detect_string_language ----------------------------------------------

@pytest.mark.parametrize("text,label", [
    ("https://example.com/download/file.exe", "url"),
    ("www.example.com/index", "url"),
    (r"C:\Games\save.dat", "path"),
    ("/usr/local/bin/tool", "path"),
    ("assets/sprites/player.png", "path"),
    ("deadbeef12345678", "hex"),
    ("4D:5A:90:00:03:00", "hex"),
    ("aGVsbG8gd29ybGQhISE=", "base64-like"),
    ("the quick brown fox jumps over the lazy dog", "english"),
    ("error: failed to open the file", "english"),
    ("selamat datang dan terima kasih", "indonesian"),
    ("你好世界这是一个测试字符串", "cjk"),
    ("こんにちは世界", "cjk"),
    ("Привет мир это тест", "cyrillic"),
    ("مرحبا بالعالم هذا اختبار", "arabic"),
    ("VirtualAllocEx", "ascii"),
    ("café résumé naïve façade", "latin"),
    ("", "unknown"),
    ("   ", "unknown"),
])
def test_detect_string_language_labels(text, label):
    result = detect_string_language(text)
    assert result["label"] == label
    assert 0.0 <= result["confidence"] <= 1.0


def test_detect_string_language_confidence_and_graceful():
    assert detect_string_language("https://example.com")["confidence"] > 0.9
    assert detect_string_language(None) == {"label": "unknown",
                                            "confidence": 0.0}
    assert detect_string_language(12345)["label"] == "unknown"
    # A bare hex-looking word with no digit stays ascii, not hex.
    assert detect_string_language("deadbeef")["label"] == "ascii"


# --- xor_bruteforce -------------------------------------------------------

def xor(data, key):
    return bytes(b ^ key for b in data)


def test_xor_finds_embedded_key():
    plain = (b"\x00\x00Hello world this is a secret message for the "
             b"player\x00\x00password error file data\x00")
    results = xor_bruteforce(xor(plain, 0x42))
    assert results[0]["key"] == 0x42
    assert any("Hello world" in s for s in results[0]["sample_strings"])
    assert results[0]["score"] > results[1]["score"]


def test_xor_whole_text_and_uppercase():
    text = b"The quick brown fox jumps over the lazy dog and the file. " * 10
    assert xor_bruteforce(xor(text, 0x37))[0]["key"] == 0x37
    upper = b"HELLO WORLD THIS IS A SECRET MESSAGE FOR THE PLAYER"
    assert xor_bruteforce(xor(upper, 0x55))[0]["key"] == 0x55


def test_xor_api_names():
    plain = (b"\x00VirtualAllocEx\x00WriteProcessMemory\x00"
             b"CreateRemoteThread\x00LoadLibraryA\x00GetProcAddress\x00")
    assert xor_bruteforce(xor(plain, 0xAA))[0]["key"] == 0xAA


def test_xor_empty_short_and_padding():
    assert xor_bruteforce(b"") == []
    assert xor_bruteforce(b"ab") == []
    assert xor_bruteforce(b"\x00" * 4096) == []


def test_xor_top_n_and_min_len():
    plain = b"hello world this is the secret file data for the user"
    results = xor_bruteforce(xor(plain, 0x21), top_n=3)
    assert len(results) == 3
    assert results[0]["key"] == 0x21
    assert xor_bruteforce(xor(plain, 0x21), top_n=0) == []
    with pytest.raises(ValueError):
        xor_bruteforce(b"data", min_len=0)


def test_xor_large_input_sampled():
    # ~2 MB: sampling keeps this fast and still finds the key.
    plain = b"The quick brown fox jumps over the lazy dog. " * 50000
    results = xor_bruteforce(xor(plain, 0x37))
    assert results[0]["key"] == 0x37
    assert results[0]["sample_strings"]
