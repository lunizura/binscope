"""Regression tests from the v0.3 audit (see AUDIT.md).

Each test pins a bug or hostile-input behaviour found by cross-checking
against readelf/objdump/file and by fuzzing mutated/truncated samples.
"""
import random
import struct
import time

import pytest

from bintriage.analysis import (categorise, entropy_windows, extract_strings,
                               hexdump, packing_hints)
from bintriage.analysis_extra import (detect_string_language, entropy_series,
                                     series_to_json, xor_bruteforce)
from bintriage.cli import main
from bintriage.diff import diff_bytes
from bintriage.elf_macho_extra import elf_relocations
from bintriage.extra import collect_extra
from bintriage.formats import parse, parse_elf, parse_macho, parse_pe
from bintriage.pe_extra import parse_rich_header
from bintriage.report import build_report
from bintriage.scan import compile_pattern, load_signatures, scan
from bintriage.structparse import parse_struct, struct_size
from bintriage.yara_lite import YaraLiteError, match_rules, parse_yara_rules


# --------------------------------------------------------------------- PE
def test_pe_standard_optional_header_layout(pe_bytes):
    """Subsystem/DllCharacteristics at 68/70, dirs after NumberOfRvaAndSizes.

    The synthetic sample previously wrote these at 108/110 and shifted
    the directories by 4, matching an equally wrong parser; objdump
    flagged the sample (subsystem 0, invalid NumberOfRvaAndSizes) and a
    spec-layout PE parsed with no imports at all.
    """
    info = parse_pe(pe_bytes)
    assert info["subsystem"] == "windows-console"
    assert info["mitigations"]["aslr"] and info["mitigations"]["dep"]
    assert info["directories"] == ["import"]
    assert {i["library"] for i in info["imports"]} == {"KERNEL32.dll", "WS2_32.dll"}


def test_pe32_standard_layout():
    headers = bytearray(0x200)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\x00\x00"
    coff = 0x84
    struct.pack_into("<HHIIIHH", headers, coff, 0x14C, 0, 0, 0, 0, 224, 0x2102)
    opt = coff + 20
    struct.pack_into("<H", headers, opt, 0x10B)
    struct.pack_into("<H", headers, opt + 68, 2)       # subsystem GUI
    struct.pack_into("<H", headers, opt + 70, 0x0140)  # ASLR|DEP
    struct.pack_into("<I", headers, opt + 92, 16)      # NumberOfRvaAndSizes
    struct.pack_into("<II", headers, opt + 96 + 8, 0x2000, 20)  # import dir
    info = parse_pe(bytes(headers))
    assert info["bits"] == 32
    assert info["subsystem"] == "windows-gui"
    assert info["mitigations"]["aslr"] and info["mitigations"]["dep"]
    assert info["directories"] == ["import"]


def test_pe_bad_import_name_rva_is_empty_not_mz(pe_bytes):
    data = bytearray(pe_bytes)
    struct.pack_into("<I", data, 0x300 + 12, 0x7FFFFFFF)  # descriptor name RVA
    info = parse_pe(bytes(data))
    assert info["imports"][0]["library"] == ""


def test_pe_section_count_capped_and_unknown_magic(pe_bytes):
    data = bytearray(pe_bytes)
    struct.pack_into("<H", data, 0x86, 60000)  # NumberOfSections
    assert len(parse_pe(bytes(data))["sections"]) <= 96
    data = bytearray(pe_bytes)
    struct.pack_into("<H", data, 0x98, 0x9999)  # optional-header magic
    assert "error" in parse_pe(bytes(data))


def test_pe_short_optional_header(pe_bytes):
    data = bytearray(pe_bytes)
    struct.pack_into("<H", data, 0x94, 2)  # SizeOfOptionalHeader = 2
    info = parse(bytes(data))  # must not read fields past the header
    assert info["format"] == "pe"


# -------------------------------------------------------------------- ELF
def test_elf_invalid_class_and_encoding(elf_bytes):
    data = bytearray(elf_bytes)
    data[4] = 9
    assert "error" in parse_elf(bytes(data))
    data = bytearray(elf_bytes)
    data[5] = 9
    assert "error" in parse_elf(bytes(data))


def test_elf_extended_numbering(elf_bytes):
    data = bytearray(elf_bytes)
    struct.pack_into("<H", data, 60, 0)       # e_shnum overflow marker
    struct.pack_into("<H", data, 62, 0xFFFF)  # SHN_XINDEX
    shoff = struct.unpack_from("<Q", data, 40)[0]
    struct.pack_into("<Q", data, shoff + 32, 6)  # sh_size of section 0
    struct.pack_into("<I", data, shoff + 40, 5)  # sh_link of section 0
    info = parse_elf(bytes(data))
    assert ".dynsym" in [s["name"] for s in info["sections"]]
    assert "printf" in info["imported_symbols"]


def test_elf_huge_dynsym_and_dynamic_sizes(elf_bytes):
    shoff = struct.unpack_from("<Q", elf_bytes, 40)[0]
    data = bytearray(elf_bytes)
    struct.pack_into("<Q", data, shoff + 2 * 64 + 32, 10 ** 12)  # .dynsym size
    info = parse(bytes(data))
    assert "error" not in info and "printf" in info["imported_symbols"]
    data = bytearray(elf_bytes)
    struct.pack_into("<Q", data, shoff + 4 * 64 + 32, 10 ** 12)  # .dynamic size
    struct.pack_into("<Q", data, shoff + 4 * 64 + 56, 1)         # entsize 1
    info = parse(bytes(data))
    assert "error" not in info


def test_elf_object_exports_included(elf_bytes):
    # Turn 'main' (defined FUNC) into a defined OBJECT: readelf lists it
    # as an export, so bintriage should too.
    data = bytearray(elf_bytes)
    dynsym = next(s for s in parse_elf(elf_bytes)["sections"]
                  if s["name"] == ".dynsym")
    data[dynsym["offset"] + 3 * 24 + 4] = 0x11  # 'main': GLOBAL OBJECT
    assert "main" in parse_elf(bytes(data))["exports"]


# ------------------------------------------------------------------ Mach-O
def test_macho_fat_self_reference_no_recursion():
    fat = struct.pack(">II", 0xCAFEBABE, 1) + \
        struct.pack(">IIIII", 0x01000007, 3, 0, 28, 0)
    info = parse(fat)  # previously RecursionError
    assert info["format"] == "macho" and info["fat"] is True


def test_macho_fat64(macho_bytes):
    fat = struct.pack(">II", 0xCAFEBABF, 1) + \
        struct.pack(">IIQQII", 0x01000007, 3, 40, len(macho_bytes), 0, 0) \
        + macho_bytes
    info = parse(fat)
    assert info["fat"] is True and info["sections"]


def test_macho_encryption_info_is_not_a_dylib():
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, 24, 0, 0)
    cmd = struct.pack("<IIIIII", 0x21, 24, 24, 0, 1, 0)  # LC_ENCRYPTION_INFO
    info = parse_macho(hdr + cmd + b"/evil.dylib\x00")
    assert info["imports"] == []


def test_macho_truncated_segment_command():
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, 8, 0, 0)
    cmd = struct.pack("<II", 0x19, 8)  # LC_SEGMENT_64, cmdsize too small
    info = parse(hdr + cmd)
    assert info["format"] == "macho" and info["sections"] == []


# --------------------------------------------------------------- analysis
def test_categorise_long_string_not_quadratic():
    start = time.time()
    assert categorise("a" * 200_000) == []
    assert time.time() - start < 2.0
    assert "email" in categorise("mail a@b.example " + "x" * 100_000)


def test_extract_strings_min_len_validation():
    for bad in (0, -1, 10 ** 10, "4", None):
        with pytest.raises(ValueError):
            extract_strings(b"hello world", bad)


def test_entropy_windows_validation():
    for bad in (0, -5, "x"):
        with pytest.raises(ValueError):
            entropy_windows(b"abcdef", bad)
    with pytest.raises(ValueError):
        entropy_windows(b"A" * 2_000_000, 1)


def test_packing_hints_overlapping_sections_bounded():
    data = bytes(range(256)) * 800
    info = {"format": "elf", "imports": [], "sections": [
        {"name": f".s{i}", "offset": 0, "size": len(data), "flags": "r"}
        for i in range(2000)]}
    start = time.time()
    packing_hints(info, data)
    assert time.time() - start < 2.0
    assert info["sections"][0]["entropy"] > 7.9


def test_hexdump_negative_rejected():
    with pytest.raises(ValueError):
        hexdump(b"ABCD", offset=-1)
    with pytest.raises(ValueError):
        hexdump(b"ABCD", length=-1)


# -------------------------------------------------------------------- scan
def test_scan_hit_cap_and_context_clamp():
    hits = scan(b"MZ" * 100_000, [{"name": "mz", "pattern": "4D 5A"}],
                context=10 ** 9)
    assert len(hits) == 10_000
    assert len(hits[0]["context_hex"]) < 100_000
    hits = scan(b"MZAAAA", [{"name": "mz", "pattern": "4D 5A"}], context=-5)
    assert hits[0]["context_hex"] == "4d 5a"


def test_compile_pattern_validation():
    with pytest.raises(ValueError):
        compile_pattern(5)
    with pytest.raises(ValueError):
        compile_pattern("?? " * 5000)


def test_load_signatures_malformed(tmp_path):
    for payload in ('{"signatures": "abc"}', "[5]",
                    '[{"name": "x", "pattern": 5}]', "5",
                    '[{"name": 5, "pattern": "4D"}]'):
        path = tmp_path / "sigs.json"
        path.write_text(payload)
        with pytest.raises(ValueError):
            load_signatures(str(path))


# -------------------------------------------------------------- structparse
def test_struct_negative_and_malformed_definitions():
    for definition in ({"fields": [{"name": "x", "type": "char[-1]"}]},
                       {"fields": [{"name": "x", "type": "u32[-5]"}]},
                       {"fields": [{"name": "x", "type": "u32[3"}]},
                       {"fields": "abc"},
                       {"fields": [{"name": "x"}]},
                       {"fields": [{"name": "x", "type": 5}]},
                       {"endian": "middle",
                        "fields": [{"name": "x", "type": "u32"}]}):
        with pytest.raises(ValueError):
            parse_struct(b"A" * 100, definition)
    with pytest.raises(ValueError):
        struct_size({"fields": [{"name": "x", "type": "char[2000000]"}]})


# -------------------------------------------------------------------- diff
def test_diff_negative_gap_and_region_cap():
    with pytest.raises(ValueError):
        diff_bytes(b"a", b"b", coalesce_gap=-1)
    a = bytes(2_200_000)
    b = bytearray(a)
    for i in range(0, len(b), 20):
        b[i] = 1
    result = diff_bytes(a, bytes(b))
    assert len(result["regions"]) == 100_000
    assert result["regions_truncated"] is True
    assert result["changed_bytes"] == 110_000


def test_diff_coalescing_unchanged():
    a, b = bytearray(100), bytearray(100)
    b[10] = b[20] = b[60] = 1
    assert len(diff_bytes(bytes(a), bytes(b))["regions"]) == 2


# ----------------------------------------------------------- analysis_extra
def test_entropy_series_and_language_bounds():
    with pytest.raises(ValueError):
        entropy_series(b"A" * 2_000_000, 256, step=1)
    start = time.time()
    assert detect_string_language("a" * 100_000 + ".")["label"] == "ascii"
    assert detect_string_language("a/" * 50_000)["label"] == "base64-like"
    assert time.time() - start < 2.0
    with pytest.raises(ValueError):
        series_to_json([{"offset": 0, "entropy": float("nan")}])


def test_xor_parameter_validation():
    with pytest.raises(ValueError):
        xor_bruteforce(b"hello", min_len=0)
    with pytest.raises(ValueError):
        xor_bruteforce(b"hello", min_len=10 ** 10)
    with pytest.raises(ValueError):
        xor_bruteforce(b"hello", top_n=1.5)


# ----------------------------------------------------------------- pe_extra
def _rich_pe(trailing_decoy=False, decoys=0):
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x3FC)
    key = 0x12345678
    pos = 0x40
    if decoys:
        body = b"Rich\x00\x00\x00\x00" * decoys
        data = bytearray(b"MZ" + b"\x00" * 58 + body + b"\x00" * 64
                         + b"PE\x00\x00")
        struct.pack_into("<I", data, 0x3C, len(data) - 4)
        return bytes(data)
    struct.pack_into("<I", data, pos, struct.unpack("<I", b"DanS")[0] ^ key)
    for i in range(3):
        struct.pack_into("<I", data, pos + 4 + i * 4, key)
    struct.pack_into("<II", data, pos + 16, ((1 << 16) | 2) ^ key, 3 ^ key)
    data[pos + 24:pos + 28] = b"Rich"
    struct.pack_into("<I", data, pos + 28, key)
    if trailing_decoy:
        data[0x3F8:0x3FC] = b"Rich"  # truncated: no room for the key
    return bytes(data)


def test_rich_header_trailing_truncated_decoy():
    result = parse_rich_header(_rich_pe(trailing_decoy=True))
    assert result is not None
    assert result["entries"] == [{"prod_id": 1, "build_id": 2, "count": 3}]


def test_rich_header_many_decoys_not_quadratic():
    start = time.time()
    assert parse_rich_header(_rich_pe(decoys=20_000)) is None
    assert time.time() - start < 2.0


# ----------------------------------------------------------- elf_macho_extra
def test_elf_relocations_overlapping_sections_capped():
    nsect, shoff = 500, 64
    data = bytearray(200_000)
    data[0:4] = b"\x7fELF"
    data[4] = 2
    data[5] = 1
    struct.pack_into("<HHIQQQIHHHHHH", data, 16, 2, 62, 1, 0, 0, shoff, 0,
                     64, 0, 0, 64, nsect, 0)
    for i in range(nsect):  # every section claims the same rela region
        struct.pack_into("<IIQQQQIIQQ", data, shoff + i * 64,
                         0, 4, 0, 0, 100_000, 96_000, 0, 0, 1, 24)
    start = time.time()
    result = elf_relocations(bytes(data))
    assert result["total"] <= 1_000_000
    assert result["truncated"] is True
    assert time.time() - start < 5.0


# ------------------------------------------------------------------ report
def test_report_xss_escaped_everywhere(pe_bytes):
    payload = b"<script>alert(1)</script> " + b'"><svg onload=alert(2)>'
    html = build_report(payload, 'x"><script>alert(3)</script>.exe')
    assert "<script>alert" not in html
    assert "<svg onload" not in html
    data = bytearray(pe_bytes)
    sect = 0x84 + 20 + 240
    data[sect:sect + 8] = b"<script>"
    html = build_report(bytes(data), "x.exe")
    assert "<script>" not in html.replace(
        "<script>\nfunction filterStrings", "")


def test_report_section_rows_capped():
    nsect, opt_size, pe_off = 60000, 240, 0x80
    coff, opt = pe_off + 4, pe_off + 24
    sect = opt + opt_size
    data = bytearray(sect + nsect * 40 + 16)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe_off)
    data[pe_off:pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, coff, 0x8664, nsect, 0, 0, 0,
                     opt_size, 0x22)
    struct.pack_into("<H", data, opt, 0x20B)
    for i in range(nsect):
        off = sect + i * 40
        data[off:off + 8] = b".text\x00\x00\x00"
        struct.pack_into("<IIII", data, off + 8, 16, 0x1000, 16, sect)
    html = build_report(bytes(data), "x.exe")
    assert len(html) < 500_000


# --------------------------------------------------------------------- cli
def test_cli_terminal_escape_injection_sanitised(pe_bytes, tmp_path, capsys):
    data = bytearray(pe_bytes)
    sect = 0x84 + 20 + 240
    data[sect:sect + 8] = b"\x1b[31mEVI"
    path = tmp_path / "evil.exe"
    path.write_bytes(bytes(data))
    assert main(["--no-color", "info", str(path)]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "EVI" in out


def test_cli_errors_are_exit_2_not_tracebacks(tmp_path, capsys):
    target = tmp_path / "x.bin"
    target.write_bytes(b"MZ" + b"\x00" * 100)
    assert main(["info", str(tmp_path)]) == 2          # directory
    assert main(["strings", "-n", "0", str(target)]) == 2
    assert main(["strings", "-n", "-1", str(target)]) == 2
    assert main(["entropy", "--window", "-5", str(target)]) == 2
    assert main(["hexdump", "--offset", "-16", str(target)]) == 2
    assert main(["info", "/nonexistent-bintriage-audit"]) == 2


def test_cli_report_default_name_no_traversal(pe_bytes, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    sub = tmp_path / "sub"
    sub.mkdir()
    target = sub / "sample.exe"
    target.write_bytes(pe_bytes)
    assert main(["--no-color", "report", str(target)]) == 0
    assert (tmp_path / "sample-bintriage.html").exists()
    assert not (sub / "sample-bintriage.html").exists()


# -------------------------------------------------------------------- yara
def test_yara_condition_depth_and_long_chains():
    with pytest.raises(YaraLiteError):
        parse_yara_rules('rule t { strings: $a = "x" condition: '
                         + "not " * 5000 + "$a }")
    with pytest.raises(YaraLiteError):
        parse_yara_rules('rule t { strings: $a = "x" condition: '
                         + "(" * 5000 + "$a" + ")" * 5000 + " }")
    rules = parse_yara_rules('rule t { strings: $a = "x" condition: '
                             + " and ".join(["$a"] * 20000) + " }")
    assert match_rules(rules, b"x")[0]["matched"] is True


def test_yara_hostile_rule_text():
    with pytest.raises(YaraLiteError):
        parse_yara_rules("rule t { condition: filesize < " + "9" * 5000 + " }")
    with pytest.raises(YaraLiteError):
        parse_yara_rules('rule t { strings: $a = { ' + "/* " * 20000
                         + "} condition: $a }")
    with pytest.raises(YaraLiteError):
        parse_yara_rules('rule t { strings: $a = "' + "a" * 9000
                         + '" condition: $a }')
    with pytest.raises(YaraLiteError):
        parse_yara_rules("rule t { strings: $a = { " + "AA " * 5000
                         + "} condition: $a }")


def test_yara_long_text_string_match_is_fast():
    rules = parse_yara_rules('rule t { strings: $a = "' + "a" * 5000
                             + 'b" condition: $a }')
    start = time.time()
    assert match_rules(rules, b"a" * 200_000)[0]["matched"] is False
    assert time.time() - start < 2.0
    assert match_rules(rules, b"a" * 5000 + b"b")[0]["matched"] is True


def test_yara_text_matching_semantics_kept():
    rules = parse_yara_rules(
        'rule t { strings: $a = "AbC" ascii wide nocase $b = "aa" '
        'condition: $a and $b }')
    result = match_rules(rules, b"xxaBcyy" + "abc".encode("utf-16-le")
                         + b"aaaa")[0]
    assert result["matched"] is True
    assert result["strings"]["$b"] == [13, 14, 15]  # overlapping


# ------------------------------------------------------------- fuzz smoke
def test_mutated_samples_never_raise(pe_bytes, elf_bytes, macho_bytes):
    rng = random.Random(1234)
    for seed in (pe_bytes, elf_bytes, macho_bytes):
        cases = [seed[:n] for n in range(0, len(seed), 17)]
        for _ in range(60):
            blob = bytearray(seed)
            for _ in range(rng.randint(1, 16)):
                blob[rng.randrange(len(blob))] = rng.randrange(256)
            cases.append(bytes(blob))
        for off in range(0, min(len(seed) - 8, 256), 4):
            blob = bytearray(seed)
            struct.pack_into("<Q", blob, off, 0xFFFFFFFFFFFFFFFF)
            cases.append(bytes(blob))
        for blob in cases:
            info = parse(blob)
            assert info["format"] in ("pe", "elf", "macho", "unknown")
            collect_extra(blob, info)
            build_report(blob, "fuzz.bin")


def test_macho_fat_nested_depth_capped_and_oob_slice():
    # Fat header whose only slice is the whole file again (offset 0):
    # recursion must stop at the depth cap, not crash, however the
    # attacker sizes the slice. Out-of-bounds offset/size degrade too.
    fat = struct.pack(">II", 0xCAFEBABE, 1) + \
        struct.pack(">IIIII", 0x01000007, 3, 0, 0xFFFFFFFF, 0)
    info = parse(fat)
    assert info["format"] == "macho" and info["fat"] is True
    oob = struct.pack(">II", 0xCAFEBABE, 1) + \
        struct.pack(">IIIII", 0x01000007, 3, 10_000, 50, 0)
    assert parse(oob)["fat"] is True
    # Direct deep nesting via the private depth parameter is capped.
    assert parse_macho(fat, _depth=2)["error"] == "nested fat Mach-O header"
