"""Performance-path correctness on large inputs + loose timing sanity.

The timing bounds here are deliberately generous (an order of magnitude
above observed times on a throttled CI-style CPU) — they exist to catch
algorithmic regressions (e.g. a per-byte Python loop creeping back into
diff), not to micro-benchmark.  See BENCHMARKS.md for real numbers.
"""
import hashlib
import os
import random
import re
import time

import pytest

from bintriage.analysis import (categorise, entropy, entropy_windows,
                               extract_strings, hashes, hexdump)
from bintriage.cli import main
from bintriage.diff import diff_binaries, diff_bytes
from bintriage.scan import BUILTIN_SIGNATURES, scan

MIB = 1024 * 1024


def _structured(size):
    rng = random.Random(1234)
    block = bytearray()
    words = [b"VirtualAllocEx", b"https://example.com/path", b"connect",
             b"C:\\Windows\\System32\\kernel32.dll", b"%d %s %08x"]
    while len(block) < 65536:
        block += rng.randbytes(512)
        for w in words:
            block += w + b"\x00" + w.decode().encode("utf-16-le") + b"\x00\x00"
        block += bytes(1024)
    return (bytes(block) * (size // len(block) + 1))[:size]


# ------------------------------------------------------------- correctness --

def test_diff_matches_naive_reference():
    rng = random.Random(7)
    for _ in range(60):
        n = rng.choice([0, 1, 37, 1000, 9000, 200000])
        a = bytearray(rng.randbytes(n))
        b = bytearray(a)
        for _ in range(rng.randrange(40)):
            if b:
                b[rng.randrange(len(b))] ^= rng.randrange(1, 256)
        if rng.random() < 0.3:
            b += rng.randbytes(rng.randrange(50))
        for gap in (0, 1, 2, 16, 100):
            d = diff_bytes(bytes(a), bytes(b), gap)
            # naive reference
            changed = [i for i in range(min(len(a), len(b))) if a[i] != b[i]]
            regions = []
            for i in changed:
                if regions and i - (regions[-1][1] - 1) <= max(gap, 1):
                    regions[-1][1] = i + 1
                else:
                    regions.append([i, i + 1])
            assert d["changed_bytes"] == len(changed)
            assert [[r["start"], r["end"]] for r in d["regions"]] == regions
            assert d["identical"] == (bytes(a) == bytes(b))


def test_scan_matches_regex_reference():
    rng = random.Random(11)
    patterns = ["4D 5A", "4D 5A ?? ?F", "?F F?", "?? ??", "00 00 00",
                "DE AD ?? EF", "41", "? ? ?"]
    sigs = [{"name": f"s{i}", "pattern": p} for i, p in enumerate(patterns)]
    from bintriage.scan import compile_pattern
    for _ in range(30):
        data = bytes(rng.choice(b"\x00\x4d\x5a\xff\xde\xad\xefAB") for _ in range(4000))
        hits = scan(data, sigs)
        expected = []
        for sig in sigs:
            for m in compile_pattern(sig["pattern"]).finditer(data):
                expected.append((m.start(), sig["name"]))
        assert [(h["offset"], h["name"]) for h in hits] == sorted(expected)


def test_strings_large_structured():
    data = _structured(8 * MIB)
    strings = extract_strings(data, 4)
    assert len(strings) > 50000
    assert [s["offset"] for s in strings] == sorted(s["offset"] for s in strings)
    values = {s["value"] for s in strings}
    assert "VirtualAllocEx" in values and "https://example.com/path" in values
    api = [s for s in strings if s["value"] == "VirtualAllocEx"]
    assert all("api:process-injection" in s["categories"] for s in api)
    limited = extract_strings(data, 4, limit=25)
    assert limited == strings[:25]
    assert extract_strings(data, 4, limit=0) == []


def test_strings_limit_stops_early():
    # A huge tail of zeros after a few strings: limit must not scan it all
    # (and must return exactly the first strings).
    data = b"alpha\x00beta\x00gamma\x00" + bytes(64 * MIB)
    t0 = time.perf_counter()
    got = extract_strings(data, 4, limit=3)
    assert [s["value"] for s in got] == ["alpha", "beta", "gamma"]
    assert time.perf_counter() - t0 < 5.0


def test_entropy_large():
    assert entropy(bytes(16 * MIB)) == 0.0
    rng = random.Random(3)
    assert entropy(rng.randbytes(4 * MIB)) > 7.99
    windows = entropy_windows(bytes(3 * MIB), 1024)
    assert len(windows) == 3072
    assert all(w["entropy"] == 0.0 for w in windows)
    assert entropy_windows(b"", 1024) == []
    with pytest.raises(ValueError):
        entropy_windows(b"abc", 0)


def test_hashes_large():
    data = _structured(4 * MIB)
    h = hashes(data)
    assert h["md5"] == hashlib.md5(data).hexdigest()
    assert h["sha1"] == hashlib.sha1(data).hexdigest()
    assert h["sha256"] == hashlib.sha256(data).hexdigest()
    assert hashes(b"")["sha256"] == hashlib.sha256(b"").hexdigest()


def test_categorise_cache_returns_copies():
    first = categorise("https://example.com/x")
    first.append("mutated")
    assert "mutated" not in categorise("https://example.com/x")


def test_hexdump_base_offset():
    out = hexdump(b"MZ\x90\x00", 0, 4, base_offset=0x1000)
    assert out.startswith("00001000")
    assert "4d 5a 90 00" in out


def test_scan_planted_in_large():
    data = bytearray(16 * MIB)
    data[1000:1002] = b"MZ"
    data[8 * MIB:8 * MIB + 4] = b"\x7fELF"
    data[-16:] = bytes.fromhex("63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76")
    hits = scan(bytes(data), BUILTIN_SIGNATURES)
    by_name = {}
    for h in hits:
        by_name.setdefault(h["name"], []).append(h["offset"])
    assert by_name["pe-mz-header"] == [1000]
    assert by_name["elf-header"] == [8 * MIB]
    assert by_name["aes-sbox-start"] == [16 * MIB - 16]


def test_scan_max_hits_cap():
    # Default cap truncates instead of building an unbounded hit list.
    data = b"\xcc" * (1024 * 1024)
    assert len(scan(data, BUILTIN_SIGNATURES)) == 10_000
    assert len(scan(data, BUILTIN_SIGNATURES, max_hits=1000)) == 1000
    hits = scan(b"\xcc" * 8000, [{"name": "sled", "pattern": "CC " * 7 + "CC"}])
    assert len(hits) == 1000


def test_diff_max_regions_cap():
    rng = random.Random(5)
    a, b = rng.randbytes(MIB), rng.randbytes(MIB)
    d = diff_bytes(a, b, coalesce_gap=0, max_regions=1000)
    assert len(d["regions"]) == 1000 and d["regions_truncated"]
    # changed_bytes stays exact even when the region list is truncated.
    assert d["changed_bytes"] == sum(1 for x, y in zip(a, b) if x != y)


def test_diff_binaries_identical_large():
    data = _structured(4 * MIB)
    d = diff_binaries(data, bytes(data))
    assert d["identical"] and d["strings_added"] == [] and d["strings_removed"] == []


def test_cli_hexdump_and_struct_windowed(tmp_path, capsys):
    # Sparse 64 MiB file: hexdump/struct must read only their window.
    path = tmp_path / "big.bin"
    with open(path, "wb") as fh:
        fh.truncate(64 * MIB)
        fh.seek(64 * MIB - 4)
        fh.write(b"MZ\x90\x00")
    assert main(["--no-color", "hexdump", str(path),
                 "--offset", str(64 * MIB - 4), "--length", "4"]) == 0
    out = capsys.readouterr().out
    assert "4d 5a 90 00" in out
    assert f"{64 * MIB - 4:08x}" in out


def test_cli_struct_windowed(tmp_path, capsys):
    import json as _json
    path = tmp_path / "big.bin"
    with open(path, "wb") as fh:
        fh.truncate(64 * MIB)
        fh.seek(64 * MIB - 8)
        fh.write(b"SV01" + (42).to_bytes(4, "little"))
    definition = tmp_path / "def.json"
    definition.write_text(_json.dumps(
        {"name": "Tail", "fields": [{"name": "magic", "type": "char[4]"},
                                    {"name": "version", "type": "u32"}]}))
    assert main(["--no-color", "struct", str(path), str(definition),
                 "--offset", str(64 * MIB - 8)]) == 0
    out = capsys.readouterr().out
    assert "SV01" in out and "42" in out
    # Out-of-bounds keeps the original error/exit code.
    assert main(["--no-color", "struct", str(path), str(definition),
                 "--offset", str(64 * MIB)]) == 2


def test_cli_strings_streaming_limit_category(tmp_path, capsys):
    path = tmp_path / "big.bin"
    path.write_bytes(_structured(4 * MIB))
    assert main(["--no-color", "strings", str(path), "--limit", "5"]) == 0
    assert len(capsys.readouterr().out.strip().splitlines()) == 5
    assert main(["--no-color", "strings", str(path),
                 "--category", "url", "--limit", "3"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 3 and all("example.com" in line for line in lines)
    assert main(["--no-color", "strings", str(path), "--limit", "-1"]) == 2


def test_cli_info_large_file(tmp_path, capsys):
    path = tmp_path / "big.bin"
    path.write_bytes(_structured(4 * MIB))
    assert main(["--no-color", "info", str(path)]) == 0
    assert "entropy=" in capsys.readouterr().out


# ------------------------------------------------------------------ timing --

def test_diff_identical_large_fast():
    data = _structured(32 * MIB)
    t0 = time.perf_counter()
    d = diff_bytes(data, bytes(data))
    assert d["identical"]
    assert time.perf_counter() - t0 < 5.0  # memcmp; old per-byte loop ~4s+


def test_diff_scattered_large_fast():
    data = bytearray(_structured(32 * MIB))
    patched = bytearray(data)
    for i in range(0, len(patched), 100003):
        patched[i] ^= 0xFF
    t0 = time.perf_counter()
    d = diff_bytes(bytes(data), bytes(patched))
    assert d["changed_bytes"] == len(range(0, len(patched), 100003))
    assert time.perf_counter() - t0 < 10.0


def test_diff_completely_different_fast():
    rng = random.Random(9)
    a, b = rng.randbytes(16 * MIB), rng.randbytes(16 * MIB)
    t0 = time.perf_counter()
    d = diff_bytes(a, b)
    assert d["changed_bytes"] > 15 * MIB
    assert time.perf_counter() - t0 < 10.0


def test_scan_builtin_large_fast():
    data = _structured(16 * MIB)
    t0 = time.perf_counter()
    hits = scan(data, BUILTIN_SIGNATURES)
    assert hits
    assert time.perf_counter() - t0 < 10.0


def test_entropy_windows_large_fast():
    data = _structured(16 * MIB)
    t0 = time.perf_counter()
    windows = entropy_windows(data, 1024)
    assert len(windows) == 16384
    assert time.perf_counter() - t0 < 10.0


def test_strings_large_fast_enough():
    data = _structured(16 * MIB)
    t0 = time.perf_counter()
    strings = extract_strings(data, 4)
    assert len(strings) > 100000
    assert time.perf_counter() - t0 < 20.0
