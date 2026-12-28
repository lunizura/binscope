import json

import pytest

from bintriage.diff import diff_binaries, diff_bytes
from bintriage.scan import BUILTIN_SIGNATURES, compile_pattern, load_signatures, scan
from bintriage.structparse import load_definition, parse_struct, struct_size


# diff
def test_diff_identical():
    d = diff_bytes(b"abc" * 100, b"abc" * 100)
    assert d["identical"] and d["similarity_percent"] == 100.0 and d["regions"] == []


def test_diff_one_byte():
    a, b = bytearray(b"A" * 100), bytearray(b"A" * 100)
    b[50] = 0x42
    d = diff_bytes(bytes(a), bytes(b))
    assert d["changed_bytes"] == 1 and len(d["regions"]) == 1
    assert d["regions"][0]["start"] == 50


def test_diff_coalescing():
    a, b = bytearray(b"A" * 200), bytearray(b"A" * 200)
    b[10] = b[20] = 0x42          # within gap -> one region
    b[150] = 0x42                 # far -> second region
    assert len(diff_bytes(bytes(a), bytes(b))["regions"]) == 2


def test_diff_size_delta():
    d = diff_bytes(b"A" * 100, b"A" * 130)
    assert d["size_delta"] == 30 and d["tail_bytes"] == 30
    assert d["similarity_percent"] < 100


def test_diff_empty():
    assert diff_bytes(b"", b"")["identical"]


def test_diff_binaries_sections(pe_bytes):
    patched = bytearray(pe_bytes)
    patched[0x220] ^= 0xFF
    d = diff_binaries(pe_bytes, bytes(patched))
    assert d["format_a"] == "pe"
    assert any(s["name"] == ".text" and s["status"] == "changed" for s in d["sections"])


def test_diff_binaries_strings():
    a = b"hello world\x00" + b"\x00" * 50
    b = b"hello there\x00" + b"\x00" * 50
    d = diff_binaries(a, b)
    assert "hello there" in d["strings_added"]
    assert "hello world" in d["strings_removed"]


def test_diff_binaries_imports(pe_bytes):
    d = diff_binaries(pe_bytes, pe_bytes)
    assert d["imports_added"] == [] and d["imports_removed"] == []


# scan
def test_scan_exact():
    hits = scan(b"\x00MZ\x90\x00", [{"name": "mz", "pattern": "4D 5A"}])
    assert len(hits) == 1 and hits[0]["offset"] == 1


def test_scan_wildcard():
    hits = scan(bytes([0x4D, 0x5A, 0x99, 0x50]), [{"name": "x", "pattern": "4D 5A ?? 50"}])
    assert len(hits) == 1


def test_scan_nibble_wildcard_high():
    hits = scan(bytes([0x4D, 0x5F]), [{"name": "x", "pattern": "4D 5?"}])
    assert len(hits) == 1
    assert scan(bytes([0x4D, 0x6F]), [{"name": "x", "pattern": "4D 5?"}]) == []


def test_scan_nibble_wildcard_low():
    assert len(scan(bytes([0x1F]), [{"name": "x", "pattern": "?F"}])) == 1
    assert scan(bytes([0x1E]), [{"name": "x", "pattern": "?F"}]) == []


def test_scan_multiple_hits_sorted():
    hits = scan(b"MZxxMZ", [{"name": "mz", "pattern": "4D 5A"}])
    assert [h["offset"] for h in hits] == [0, 4]


def test_scan_context():
    hits = scan(b"\xaa" * 20 + b"MZ" + b"\xbb" * 20,
                [{"name": "mz", "pattern": "4D 5A"}], context=4)
    assert hits[0]["context_hex"].startswith("aa aa aa aa 4d 5a")


def test_scan_invalid_token():
    with pytest.raises(ValueError):
        compile_pattern("4D ZZ")


def test_scan_empty_pattern():
    with pytest.raises(ValueError):
        compile_pattern("  ")


def test_builtin_signatures_valid(pe_bytes):
    hits = scan(pe_bytes, BUILTIN_SIGNATURES)
    names = {h["name"] for h in hits}
    assert "pe-mz-header" in names


def test_builtin_finds_zip_and_png():
    data = b"PK\x03\x04" + b"\x00" * 8 + b"\x89PNG\r\n\x1a\n"
    names = {h["name"] for h in scan(data, BUILTIN_SIGNATURES)}
    assert {"zip-local-header", "png-header"} <= names


def test_load_signatures(tmp_path):
    path = tmp_path / "sigs.json"
    path.write_text(json.dumps({"signatures": [{"name": "a", "pattern": "41 42"}]}))
    sigs = load_signatures(str(path))
    assert sigs[0]["name"] == "a"


def test_load_signatures_list_form(tmp_path):
    path = tmp_path / "sigs.json"
    path.write_text(json.dumps([{"name": "a", "pattern": "41"}]))
    assert load_signatures(str(path))


def test_load_signatures_invalid(tmp_path):
    path = tmp_path / "sigs.json"
    path.write_text(json.dumps([{"name": "a"}]))
    with pytest.raises(ValueError):
        load_signatures(str(path))


# struct
SAVE_DEF = {"name": "SaveHeader", "endian": "little", "fields": [
    {"name": "magic", "type": "char[4]"}, {"name": "version", "type": "u32"},
    {"name": "gold", "type": "i64"}, {"name": "pos", "type": "f32[3]"}]}


def test_struct_size():
    assert struct_size(SAVE_DEF) == 4 + 4 + 8 + 12


def test_struct_parse(save_bytes):
    result = parse_struct(save_bytes, SAVE_DEF)
    fields = {f["name"]: f["value"] for f in result["fields"]}
    assert fields["magic"] == "SV01"
    assert fields["version"] == 3
    assert fields["gold"] == 125000
    assert fields["pos"] == [1.5, -2.25, 42.0]


def test_struct_offsets(save_bytes):
    result = parse_struct(save_bytes, SAVE_DEF, offset=0)
    assert result["fields"][2]["offset"] == 8


def test_struct_big_endian():
    definition = {"endian": "big", "fields": [{"name": "v", "type": "u16"}]}
    assert parse_struct(b"\x01\x02", definition)["fields"][0]["value"] == 0x0102


def test_struct_bytes_field():
    definition = {"fields": [{"name": "raw", "type": "bytes[3]"}]}
    assert parse_struct(b"\xde\xad\xbe", definition)["fields"][0]["value"] == "de ad be"


def test_struct_signed_and_float64():
    import struct as st
    definition = {"fields": [{"name": "a", "type": "i8"}, {"name": "b", "type": "f64"}]}
    result = parse_struct(st.pack("<bd", -5, 3.25), definition)
    assert [f["value"] for f in result["fields"]] == [-5, 3.25]


def test_struct_out_of_bounds(save_bytes):
    with pytest.raises(ValueError):
        parse_struct(save_bytes, SAVE_DEF, offset=1000)


def test_struct_unknown_type():
    with pytest.raises(ValueError):
        struct_size({"fields": [{"name": "x", "type": "u128"}]})


def test_load_definition(tmp_path):
    path = tmp_path / "def.json"
    path.write_text(json.dumps(SAVE_DEF))
    assert load_definition(str(path))["name"] == "SaveHeader"
