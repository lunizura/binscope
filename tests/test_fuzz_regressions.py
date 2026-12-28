"""Deterministic regressions for bugs found by bounded fuzzing.

Found with ``examples/fuzz_smoke.py``-style mutation fuzzing (see
``docs/fuzzing.md`` for iterations and method).  Each test pins one
crash/hang class with a minimal deterministic case; the final test
runs a small seeded slice of the harness itself so the mutation
surface stays covered without long fuzzing in CI.
"""
import json
import signal
import struct
import time

import pytest

import importlib

compare = importlib.import_module("bintriage.compare")
scan = importlib.import_module("bintriage.scan")

from bintriage.analysis_v3 import find_functions, section_hashes
from bintriage.elf_macho_extra import elf_symbols
from bintriage.extra import (collect_analysis_summary, collect_extra,
                            section_md5_hash)
from bintriage.formats import detect, parse, parse_elf, parse_macho, parse_pe
from bintriage.formats_extra import detect_dotnet
from bintriage.structparse import parse_struct
from bintriage.yara_lite import YaraLiteError, match_rules, parse_yara_rules


# ---------------------------------------------------------------- formats
@pytest.mark.parametrize("parser,blob,fmt", [
    (parse_pe, b"MZ", "pe"),
    (parse_pe, b"MZ" + bytes(0x3E), "pe"),
    (parse_elf, b"\x7fELF", "elf"),
    (parse_elf, b"\x7fELF\x02\x01" + bytes(10), "elf"),
    (parse_macho, b"\xcf\xfa\xed\xfe", "macho"),
    (parse_macho, b"\xca\xfe\xba\xbe", "macho"),
])
def test_direct_subparsers_degrade_on_truncation(parser, blob, fmt):
    # Module contract: "Unknown or truncated files degrade gracefully
    # instead of raising" -- that includes the direct sub-parsers,
    # not only parse().
    info = parser(blob)
    assert info["format"] == fmt
    assert "error" in info
    json.dumps(info)


def test_fat_macho_truncated_slice_degrades():
    fat = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(
        ">IIIII", 0x01000007, 3, 28, 4, 0) + b"\xcf\xfa\xed\xfe"
    info = parse_macho(fat)
    assert info["format"] == "macho" and info["fat"] is True
    assert info["architectures"][0]["sections"] == []


def test_formats_non_bytes_input():
    assert detect(None) == "unknown"
    assert detect(12345) == "unknown"
    assert parse(None)["format"] == "unknown"
    assert "error" in parse_pe(None)
    assert parse(memoryview(b"MZ"))["format"] == "pe"


# ------------------------------------------------------------------- yara
@pytest.mark.parametrize("text", [
    "rule é { condition: true }",                      # non-ASCII ident
    "rule A { condition: ² }",                         # superscript digit
    'rule A { strings: $a="x" condition: #a > ١٢ }',  # Arabic-Indic digits
    "rule A { condition: true } é",
])
def test_yara_lexer_non_ascii_is_yara_error(text):
    with pytest.raises(YaraLiteError):
        parse_yara_rules(text)


def test_yara_regex_lone_surrogate_is_yara_error():
    with pytest.raises(YaraLiteError):
        parse_yara_rules(
            'rule A { strings: $a=/a\ud800b/ condition: $a }')
    with pytest.raises(YaraLiteError):
        parse_yara_rules(
            'rule A { strings: $a=/[\ud800]/ condition: $a }')


@pytest.mark.parametrize("pattern", [
    r"/a*a*a*b/", r"/.*.*b/", r"/[a-z]*[a-z]*b/", r"/\w*\d*b/",
    r"/a?a?b/", r"/a{0,1000}a{0,1000}b/", r"/(a*)a*b/", r"/a*(a*)b/",
    r"/(ab)*(ab)*c/", r"/a+A+/i",
])
def test_yara_regex_adjacent_overlapping_quantifiers_rejected(pattern):
    with pytest.raises(YaraLiteError, match="ReDoS"):
        parse_yara_rules(
            f"rule R {{ strings: $a={pattern} condition: $a }}")


@pytest.mark.parametrize("pattern,data", [
    (r"/ab+c[0-9]/", b"xxabbbc7"),
    (r"/a.*z/", b"xa123z"),
    (r"/[a-z]*[0-9]*x/", b"abc123x"),
    (r"/\d+\s+\w+/", b"42 hello"),
    (r"/a*b*c/", b"aabbc"),
    (r"/https?:\/\/[a-z0-9.]+\.com/", b"see https://example.com"),
])
def test_yara_regex_disjoint_quantifiers_still_match(pattern, data):
    result = match_rules(
        f"rule R {{ strings: $a={pattern} condition: $a }}", data)
    assert result[0]["matched"] is True


def test_yara_hex_multiple_jumps_no_backtracking_blowup():
    # Regex matching partitioned [0-10000][0-10000] combinatorially
    # (>40 s on 20 KB of "A"); the bitmask DP is milliseconds.
    text = ('rule R { strings: $a={41 [0-10000] [0-10000] 42} '
            'condition: $a }')
    start = time.monotonic()
    assert match_rules(text, b"A" * 20000)[0]["matched"] is False
    assert match_rules(text, b"xxA" + b"y" * 5000 + b"B")[0][
        "strings"] == {"$a": [2]}
    assert time.monotonic() - start < 2.0


def test_yara_hex_jump_offsets():
    text = 'rule R { strings: $a={[0-2] 41 42 [1-2]} condition: $a }'
    result = match_rules(text, b"xxABzzABz")
    assert result[0]["strings"]["$a"] == [0, 1, 2, 4, 5, 6]
    text = 'rule R { strings: $a={4? [0-3] ?2} condition: $a }'
    result = match_rules(text, bytes([0x4A, 0, 0, 0x12, 0x40, 0x22]))
    assert result[0]["strings"]["$a"] == [0, 4]


def test_yara_match_rules_malformed_rules_argument():
    with pytest.raises(YaraLiteError):
        match_rules(12345, b"data")
    with pytest.raises(YaraLiteError):
        match_rules([{"name": "x"}], b"data")


# ------------------------------------------------------------------- scan
def test_scan_max_hits_zero_and_negative():
    sigs = [{"name": "mz", "pattern": "4D 5A"}]
    assert scan.scan(b"MZ MZ", sigs, max_hits=0) == []
    assert scan.scan(b"MZ MZ", sigs, max_hits=-1) == []


@pytest.mark.parametrize("kwargs", [
    {"context": float("nan")}, {"context": float("inf")},
    {"context": None}, {"max_hits": "x"}, {"max_hits": float("nan")},
])
def test_scan_non_integer_limits_are_value_error(kwargs):
    with pytest.raises(ValueError):
        scan.scan(b"MZ", [{"name": "mz", "pattern": "4D 5A"}], **kwargs)


def test_scan_non_bytes_data_is_value_error():
    with pytest.raises(ValueError):
        scan.scan("MZ", [{"name": "mz", "pattern": "4D 5A"}])


# ---------------------------------------------------------------- compare
@pytest.mark.parametrize("old,new", [
    ({"size": float("inf")}, {"size": 1}),
    ({"size": 1}, {"size": float("nan")}),
    ({"entropy": float("nan")}, {"entropy": 1.0}),
    ({"bits": float("inf")}, {"bits": 64}),
    ({"hashes": {"sha256": float("nan")}}, {"hashes": {"sha256": "ab"}}),
    ({"libraries": 5}, {}),
    ({"libraries": {"libc.so.6": 1}}, {}),
])
def test_compare_non_finite_and_malformed_fields(old, new):
    result = compare.compare_reports(old, new)
    json.dumps(result, allow_nan=False)  # strictly JSON-serialisable


def test_compare_huge_size_delta_percent_is_none_not_overflow():
    result = compare.compare_reports({"size": 1}, {"size": 10**400})
    assert result["size"]["delta_percent"] is None
    json.dumps(result, allow_nan=False)


# ------------------------------------------------------------------ extra
@pytest.mark.parametrize("info", [
    {"sections": 5},
    {"sections": {"a": 1}},
    {"sections": None},
    {"sections": [{"name": "\ud800", "offset": float("inf"),
                   "size": float("nan")}]},
    {"arch": "x86",
     "sections": [{"name": "a", "offset": 0, "size": "hello",
                   "flags": "x"}]},
    None,
])
def test_extra_malformed_info_never_raises(info):
    section_md5_hash(b"hello", info)
    summary = collect_analysis_summary(b"hello", info)
    json.dumps(summary, allow_nan=False)


def test_extra_non_bytes_data():
    assert collect_extra(None, None) == {}
    assert collect_analysis_summary(None, None)["function_count"] == 0
    assert section_md5_hash(None, {"sections": []}) is None


def test_detect_dotnet_malformed_directories():
    assert detect_dotnet({"directories": 5})["is_dotnet"] is False
    assert detect_dotnet({"directories": "clrfoo"})["is_dotnet"] is False
    assert detect_dotnet({"directories": ["clr"]})["is_dotnet"] is True
    assert detect_dotnet({"directories": {"clr": 1}})["is_dotnet"] is True


# ------------------------------------------------------------- structparse
def test_parse_struct_bytes_like_and_validation():
    definition = {"fields": [{"name": "magic", "type": "char[4]"},
                             {"name": "v", "type": "u32"}]}
    data = b"SV01" + struct.pack("<I", 3)
    assert parse_struct(memoryview(data), definition)["fields"][1][
        "value"] == 3
    assert parse_struct(bytearray(data), definition)["size"] == 8
    with pytest.raises(ValueError):
        parse_struct("SV01....", definition)
    with pytest.raises(ValueError):
        parse_struct(data, definition, offset=True)


# ------------------------------------------------------------- analysis_v3
def test_section_hashes_overlapping_sections_budgeted():
    data = b"A" * 200_000
    # Identical ranges are hashed once: every row keeps its ssdeep.
    identical = {"sections": [{"name": str(i), "offset": 0,
                               "size": len(data)} for i in range(128)]}
    rows = section_hashes(data, identical)
    assert len(rows) == 128
    assert all(row["ssdeep"] for row in rows)
    # Shifted overlaps cannot amplify ssdeep work without bound:
    # rows past the budget report ssdeep=None, md5 always present.
    shifted = {"sections": [{"name": str(i), "offset": i,
                             "size": len(data)} for i in range(128)]}
    start = time.monotonic()
    rows = section_hashes(data, shifted)
    assert time.monotonic() - start < 5.0
    assert len(rows) == 128
    assert any(row["ssdeep"] is None for row in rows)
    assert all(row["md5"] for row in rows)


def test_find_functions_overlapping_ranges_not_rescanned():
    data = b"\x55\x48\x89\xe5" + b"\x90" * 100
    sections = [{"offset": 0, "size": len(data), "flags": "x"}] * 64
    found = find_functions(data, sections=sections)
    assert [fn["offset"] for fn in found] == [0]


def test_clamp_non_finite_limits(elf_bytes):
    assert find_functions(b"\x55\x48\x89\xe5" * 4,
                          max_results=float("inf")) is not None
    assert elf_symbols(elf_bytes, limit=float("inf"))["format"] == "elf"


# ------------------------------------------------------------ seeded slice
def test_seeded_fuzz_smoke_slice():
    """Small deterministic slice of examples/fuzz_smoke.py (CI-fast)."""
    import fuzz_smoke

    seeds = fuzz_smoke.seed_corpus()
    harness = fuzz_smoke.Harness(seed=20261228, timeout=2.0)
    rng = harness.rng
    old_handler = signal.getsignal(signal.SIGALRM) \
        if hasattr(signal, "SIGALRM") else None
    try:
        for _ in range(400):
            harness.cases += 1
            if rng.random() < 0.65:
                _name, blob = rng.choice(seeds)
                harness.byte_case(fuzz_smoke.mutate(rng, blob, seeds))
            else:
                harness.text_case(seeds)
    finally:
        if old_handler is not None:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)
    assert harness.calls > 1000
    assert harness.failures == []
