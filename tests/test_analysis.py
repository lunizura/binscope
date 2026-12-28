import hashlib
import os
import random

from bintriage.analysis import (capabilities, categorise, entropy, entropy_windows,
                               extract_strings, hashes, hexdump, imphash, packing_hints)
from bintriage.formats import parse


def test_entropy_empty():
    assert entropy(b"") == 0.0


def test_entropy_constant():
    assert entropy(b"\x00" * 1000) == 0.0


def test_entropy_two_symbols():
    assert abs(entropy(b"\x00\xff" * 500) - 1.0) < 1e-9


def test_entropy_random_high():
    assert entropy(os.urandom(8192)) > 7.5


def test_entropy_windows_count():
    windows = entropy_windows(b"A" * 2500, 1024)
    assert len(windows) == 3
    assert windows[1]["offset"] == 1024


def test_entropy_windows_values():
    windows = entropy_windows(b"\x00" * 100 + bytes(range(256)) * 4, 100)
    assert windows[0]["entropy"] == 0.0


def test_strings_ascii():
    found = extract_strings(b"\x00\x01hello world\x00\x02", 4)
    assert any(s["value"] == "hello world" for s in found)


def test_strings_min_length():
    found = extract_strings(b"ab\x00abcd\x00", 4)
    values = [s["value"] for s in found]
    assert "abcd" in values and "ab" not in values


def test_strings_utf16(pe_bytes):
    found = extract_strings(pe_bytes, 4)
    assert any(s["value"] == "WideStringMarker" and s["encoding"] == "utf16le"
               for s in found)


def test_strings_offset():
    found = extract_strings(b"\xff\xff\xffmarker\x00", 4)
    assert found[0]["offset"] == 3


def test_categorise_url():
    assert "url" in categorise("https://example.com/x")


def test_categorise_ipv4():
    assert "ipv4" in categorise("connect to 192.168.1.10 now")


def test_categorise_email():
    assert "email" in categorise("mail me at a@b.example")


def test_categorise_windows_path():
    assert "windows-path" in categorise(r"C:\Games\save.dat")


def test_categorise_registry():
    assert "registry" in categorise(r"HKCU\Software\Microsoft\Windows")


def test_categorise_format_string():
    assert "format-string" in categorise("value=%d name=%s")


def test_categorise_api():
    assert "api:anti-debug" in categorise("IsDebuggerPresent")


def test_categorise_plain():
    assert categorise("hello world") == []


def test_hashes():
    data = b"bintriage"
    h = hashes(data)
    assert h["sha256"] == hashlib.sha256(data).hexdigest()
    assert h["md5"] == hashlib.md5(data).hexdigest()
    assert len(h["sha1"]) == 40


def test_imphash(pe_bytes):
    imp = imphash(parse(pe_bytes))
    assert imp and len(imp) == 32


def test_imphash_none_for_unknown():
    assert imphash({"imports": []}) is None


def test_imphash_stable(pe_bytes):
    assert imphash(parse(pe_bytes)) == imphash(parse(pe_bytes))


def test_capabilities(pe_bytes):
    caps = capabilities(parse(pe_bytes))
    assert "process-injection" in caps
    assert "network" in caps
    assert "anti-debug" in caps


def test_capabilities_empty():
    assert capabilities({"imports": []}) == {}


def test_packing_hints_high_entropy():
    rng = random.Random(42)
    data = bytes(rng.randrange(256) for _ in range(8192))
    hints = packing_hints({"format": "unknown", "sections": []}, data)
    assert any("entropy" in h for h in hints)


def test_packing_hints_few_imports(pe_bytes):
    # Few imports alone is not a packed signal (Opus review false positive):
    # the synthetic demo PE must not be called packed.
    hints = packing_hints(parse(pe_bytes), pe_bytes)
    assert not any("imported functions" in h for h in hints)


def test_packing_hints_sets_section_entropy(pe_bytes):
    info = parse(pe_bytes)
    packing_hints(info, pe_bytes)
    assert "entropy" in info["sections"][0]


def test_hexdump_format():
    out = hexdump(b"ABCD" + b"\x00" * 12)
    assert out.startswith("00000000")
    assert "41 42 43 44" in out and "|ABCD" in out


def test_hexdump_offset():
    out = hexdump(b"\x00" * 32 + b"ZZ", offset=32, length=2)
    assert "00000020" in out and "5a 5a" in out
