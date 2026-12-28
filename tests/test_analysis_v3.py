import base64
import binascii
import gzip
import hashlib
import io
import struct
import zipfile

import pytest

from bintriage.analysis_v3 import (
    TLSH_SUPPORTED, analysis_v3_summary, carve_embedded,
    decode_string_blobs, export_hash, extract_carved, find_encoded_strings,
    find_functions, find_functions_in_info, fuzzy_compare, fuzzy_diff,
    fuzzy_hash, hash_variants, impfuzzy, impfuzzy_compare, parse_ssdeep,
    section_hash, section_hashes, ssdeep_compare, ssdeep_hash,
)

X64_FRAME = b"\x55\x48\x89\xe5\x48\x83\xec\x20"
CC = b"\xcc" * 12


def fn(body):
    return X64_FRAME + body + b"\x5d\xc3" + CC


# --------------------------------------------------------------- functions

def test_find_push_rbp_mov_rbp_rsp():
    funcs = find_functions(CC + X64_FRAME + b"\x90" * 10 + b"\x5d\xc3")
    assert len(funcs) == 1
    assert funcs[0]["offset"] == 12
    assert "push rbp" in funcs[0]["pattern"]
    assert "mov rbp, rsp" in funcs[0]["pattern"]
    assert funcs[0]["confidence"] > 0.8
    assert funcs[0]["heuristic"] is True


def test_find_endbr64_prologue():
    code = CC + b"\xf3\x0f\x1e\xfa" + X64_FRAME + b"\x31\xc0\x5d\xc3"
    funcs = find_functions(code)
    assert [f["offset"] for f in funcs] == [12]
    assert funcs[0]["pattern"].startswith("endbr64")


def test_find_bare_endbr64():
    funcs = find_functions(CC + b"\xf3\x0f\x1e\xfa\x31\xc0\xc3")
    assert [f["offset"] for f in funcs] == [12]


def test_find_push_regs_sub_rsp():
    code = CC + b"\x53\x56\x57\x41\x54\x48\x83\xec\x30" + b"\x90" * 8
    funcs = find_functions(code)
    assert len(funcs) == 1
    assert "push r12" in funcs[0]["pattern"]
    assert "sub rsp, 0x30" in funcs[0]["pattern"]


def test_find_msvc_spill_prologue():
    code = CC + b"\x48\x89\x5c\x24\x08\x57\x48\x83\xec\x20" + b"\x90" * 8
    funcs = find_functions(code)
    assert len(funcs) == 1
    assert "mov [rsp+disp], reg" in funcs[0]["pattern"]


def test_find_sub_rsp_imm32():
    code = CC + b"\x53\x48\x81\xec\x00\x02\x00\x00" + b"\x90" * 8
    funcs = find_functions(code)
    assert len(funcs) == 1
    assert "sub rsp, 0x200" in funcs[0]["pattern"]


def test_x86_prologue():
    funcs = find_functions(b"\x55\x8b\xec\x83\xec\x40\x90\xc3", arch="x86")
    assert len(funcs) == 1
    assert funcs[0]["pattern"] == "push ebp; mov ebp, esp; sub esp, 0x40"
    assert funcs[0]["arch"] == "x86"


def test_x86_pattern_not_x64_frame():
    # 55 8b ec is not a valid x64 frame setup (needs REX.W).
    funcs = find_functions(CC + b"\x55\x8b\xec\x90\xc3", arch="x64")
    assert funcs == []


def test_arch_aliases_and_unknown():
    code = X64_FRAME + b"\xc3"
    assert find_functions(code, arch="amd64")
    assert find_functions(code, arch="x86_64")
    assert find_functions(code, arch="arm64") == []
    assert find_functions(code, arch=None) == []


def test_multiple_functions_and_size_estimates():
    code = fn(b"A" * 40) + fn(b"B" * 40)
    funcs = find_functions(code)
    assert len(funcs) == 2
    assert funcs[0]["size_estimate"] == funcs[1]["offset"] - funcs[0]["offset"]
    assert funcs[1]["size_estimate"] == len(code) - funcs[1]["offset"]


def test_no_functions_in_plain_data():
    assert find_functions(b"hello world, no code here at all") == []
    assert find_functions(b"") == []
    assert find_functions(None) == []
    assert find_functions(12345) == []


def test_implausible_sub_rsp_rejected():
    code = CC + b"\x53\x48\x81\xec\xff\xff\xff\x7f" + b"\x90" * 8
    assert find_functions(code) == []


def test_sections_restrict_scan():
    code = b"\x00" * 64 + X64_FRAME + b"\xc3" + b"\x00" * 64 \
        + X64_FRAME + b"\xc3"
    sections = [{"name": ".text", "offset": 64, "size": 16, "flags": "rx"},
                {"name": ".data", "offset": 144, "size": 16, "flags": "rw"}]
    funcs = find_functions(code, sections=sections)
    assert [f["offset"] for f in funcs] == [64]


def test_sections_no_executable_scans_nothing():
    code = X64_FRAME + b"\xc3"
    sections = [{"name": ".data", "offset": 0, "size": 16, "flags": "rw"}]
    assert find_functions(code, sections=sections) == []


def test_find_functions_in_info(pe_bytes):
    from bintriage.formats import parse
    funcs = find_functions_in_info(pe_bytes, parse(pe_bytes))
    assert funcs and funcs[0]["offset"] == 0x200


def test_min_confidence_and_max_results():
    code = fn(b"A" * 20) * 5
    assert len(find_functions(code, max_results=2)) == 2
    assert find_functions(code, min_confidence=1.1) == []


def test_padding_boosts_confidence():
    bare = find_functions(b"\x53\x48\x83\xec\x20" + b"\x90" * 8)
    padded = find_functions(CC + b"\x53\x48\x83\xec\x20" + b"\x90" * 8)
    assert padded[0]["confidence"] > bare[0]["confidence"]


# ------------------------------------------------------------------ ssdeep

def test_ssdeep_empty():
    assert ssdeep_hash(b"") == "3::"
    assert ssdeep_hash(None) == "3::"


def test_ssdeep_format_and_determinism():
    data = bytes(range(256)) * 40
    h = ssdeep_hash(data)
    assert h == ssdeep_hash(data) == fuzzy_hash(data)
    blocksize, d1, d2 = parse_ssdeep(h)
    assert blocksize >= 3 and d1 and d2
    assert len(d1) <= 64 and len(d2) <= 32


def test_ssdeep_blocksize_grows():
    small = parse_ssdeep(ssdeep_hash(b"x" * 100))[0]
    big = parse_ssdeep(ssdeep_hash(bytes(range(256)) * 400))[0]
    assert big > small


def test_ssdeep_identical_scores_100():
    h = ssdeep_hash(b"some data here" * 100)
    assert ssdeep_compare(h, h) == 100
    assert fuzzy_compare(h, h) == 100


def test_ssdeep_similar_scores_high():
    a = bytes(range(256)) * 40
    b = bytearray(a)
    b[5000:5100] = b"\xff" * 100
    score = ssdeep_compare(ssdeep_hash(a), ssdeep_hash(bytes(b)))
    assert 50 < score < 100


def test_ssdeep_unrelated_scores_low():
    a = ssdeep_hash(bytes(range(256)) * 40)
    b = ssdeep_hash(b"\x00" * 10240)
    assert ssdeep_compare(a, b) < 50


def test_ssdeep_compare_malformed():
    assert ssdeep_compare("nonsense", "3::") == 0
    assert ssdeep_compare(None, None) == 0
    assert ssdeep_compare("3:abc:def", "999999:abc:def") == 0
    assert parse_ssdeep("3:ab!:cd") is None
    assert parse_ssdeep("4:abc:def") is None  # not multiple of 3
    assert parse_ssdeep(42) is None


def test_ssdeep_compare_adjacent_block_sizes():
    # digest2 of the smaller-blocksize hash compares against digest1
    # of the doubled-blocksize hash.
    assert ssdeep_compare("3:ABCDEFGH:IJKLMNOP",
                          "6:IJKLMNOP:QRST") == 100


def test_tlsh_honestly_unsupported():
    assert TLSH_SUPPORTED is False
    assert hash_variants(b"data")["tlsh"] is None


# ------------------------------------------------------------- hash variants

INFO = {
    "imports": [
        {"library": "KERNEL32.dll",
         "functions": ["CreateFileA", "ReadFile", "WriteFile",
                       "CloseHandle", "GetLastError"]},
        {"library": "WS2_32.dll", "functions": ["WSAStartup", "connect"]},
    ],
    "exports": ["Foo", "Bar", "Baz"],
    "sections": [{"name": ".text", "offset": 0, "size": 16, "flags": "rx"},
                 {"name": ".data", "offset": 16, "size": 8, "flags": "rw"}],
}


def test_impfuzzy_present_and_stable():
    h = impfuzzy(INFO)
    assert h and parse_ssdeep(h)
    assert h == impfuzzy(INFO)


def test_impfuzzy_none_without_imports():
    assert impfuzzy({"imports": []}) is None
    assert impfuzzy(None) is None
    assert impfuzzy({"imports": [{"library": "x.dll", "functions": []}]}) is None


def test_impfuzzy_similar_imports_score_high():
    other = {"imports": [
        {"library": "KERNEL32.dll",
         "functions": ["CreateFileA", "ReadFile", "WriteFile",
                       "CloseHandle", "SetLastError"]},
        {"library": "WS2_32.dll", "functions": ["WSAStartup", "connect"]},
    ]}
    assert impfuzzy_compare(INFO, other) > 50
    assert impfuzzy_compare(impfuzzy(INFO), impfuzzy(INFO)) == 100
    assert impfuzzy_compare(None, INFO) == 0


def test_export_hash():
    expected = hashlib.md5(b"foo,bar,baz").hexdigest()
    assert export_hash(INFO) == expected
    assert export_hash(INFO, algo="sha256") == \
        hashlib.sha256(b"foo,bar,baz").hexdigest()
    assert export_hash({"exports": []}) is None
    assert export_hash(None) is None
    assert export_hash(INFO, algo="nope") is None


def test_section_hashes_and_combined():
    data = bytes(range(24))
    rows = section_hashes(data, INFO)
    assert [r["name"] for r in rows] == [".text", ".data"]
    assert rows[0]["md5"] == hashlib.md5(data[:16]).hexdigest()
    assert rows[0]["ssdeep"] == ssdeep_hash(data[:16])
    combined = section_hash(data, INFO)
    assert combined and combined != section_hash(b"\x00" * 24, INFO)
    assert section_hash(data, {"sections": []}) is None
    assert section_hashes(data, None) == []
    assert section_hashes(data, {"sections": ["junk", {"offset": "x"}]}) == []


def test_section_hashes_clamp_to_file():
    rows = section_hashes(b"1234", {"sections": [
        {"name": ".big", "offset": 2, "size": 9999}]})
    assert rows[0]["size_hashed"] == 2


def test_hash_variants_bundle():
    bundle = hash_variants(bytes(range(24)), INFO)
    assert bundle["ssdeep"] == ssdeep_hash(bytes(range(24)))
    assert bundle["imphash"] and bundle["impfuzzy"]
    assert bundle["export_hash"] and bundle["section_hash"]
    assert len(bundle["sections"]) == 2
    assert hash_variants(None, "junk")["ssdeep"] == "3::"


# --------------------------------------------------------- encoded strings

def test_find_base64_string():
    enc = base64.b64encode(b"secret password hunter2!").decode()
    hits = find_encoded_strings(b"xx " + enc.encode() + b" yy")
    assert len(hits) == 1
    assert hits[0]["encoding"] == "base64"
    assert hits[0]["offset"] == 3
    assert hits[0]["decoded"] == "secret password hunter2!"
    assert hits[0]["depth"] == 1


def test_find_hex_string():
    hexs = b"hello hex world!!".hex()
    hits = find_encoded_strings(b"zz " + hexs.encode() + b" zz")
    assert len(hits) == 1
    assert hits[0]["encoding"] == "hex"
    assert hits[0]["decoded"] == "hello hex world!!"


def test_find_hex_with_0x_prefix():
    hexs = "0x" + b"prefixed hex data".hex()
    hits = find_encoded_strings(hexs.encode())
    assert hits and hits[0]["decoded"] == "prefixed hex data"


def test_nested_base64_recursion_one_level():
    inner = base64.b64encode(b"deep secret value").decode()
    outer = base64.b64encode(inner.encode()).decode()
    hits = find_encoded_strings(outer.encode())
    depths = sorted(h["depth"] for h in hits)
    assert depths == [1, 2]
    deep = [h for h in hits if h["depth"] == 2][0]
    assert deep["decoded"] == "deep secret value"
    assert deep["parent_offset"] == 0


def test_triple_nesting_stops_at_depth_two():
    blob = b"bottom layer text"
    for _ in range(3):
        blob = base64.b64encode(blob)
    hits = find_encoded_strings(blob)
    assert max(h["depth"] for h in hits) == 2
    assert all("bottom" not in h["decoded"] for h in hits)


def test_encoded_noise_rejected():
    data = b"plainIdentifierName123 12345678901234567890 someWordsHere ok"
    assert find_encoded_strings(data) == []
    assert find_encoded_strings(b"") == []
    assert find_encoded_strings(None) == []


def test_encoded_caps():
    enc = base64.b64encode(b"repeated secret text").decode().encode()
    hits = find_encoded_strings((enc + b" ") * 20, max_results=3)
    assert len(hits) == 3


def test_decode_string_blobs_from_extract_format():
    enc = base64.b64encode(b"from extracted strings").decode()
    hits = decode_string_blobs([{"offset": 100, "value": "cfg=" + enc},
                                {"offset": 5, "value": "nothing here"},
                                "junk", 42])
    assert len(hits) == 1
    assert hits[0]["offset"] == 104
    assert hits[0]["decoded"] == "from extracted strings"
    assert decode_string_blobs(None) == []


# ----------------------------------------------------------------- carving

def _zip_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("hello.txt", "hello zip world" * 10)
    return buf.getvalue()


def _png_bytes():
    def chunk(ctype, payload):
        return (struct.pack(">I", len(payload)) + ctype + payload
                + struct.pack(">I", binascii.crc32(ctype + payload)
                              & 0xFFFFFFFF))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", b"\x78\x9c\x63\x00\x01\x00\x00\x05\x00\x01")
            + chunk(b"IEND", b""))


def test_carve_all_types(pe_bytes, elf_bytes):
    parts = [pe_bytes, elf_bytes, _zip_bytes(),
             gzip.compress(b"hello gzip world" * 20), _png_bytes(),
             b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF"]
    blob = b"JUNKJUNK"
    offsets = []
    for part in parts:
        offsets.append(len(blob))
        blob += part + b"pad!"
    hits = carve_embedded(blob)
    assert [h["type"] for h in hits] == \
        ["pe", "elf", "zip", "gzip", "png", "pdf"]
    assert [h["offset"] for h in hits] == offsets
    for hit, part in zip(hits, parts):
        assert hit["validated"] is True and hit["nested"] is True
        assert hit["size_estimate"] == len(part)
        assert extract_carved(blob, hit) == part


def test_carve_excludes_offset_zero_by_default(pe_bytes):
    assert carve_embedded(pe_bytes) == []
    hits = carve_embedded(pe_bytes, include_offset_zero=True)
    assert len(hits) == 1 and hits[0]["nested"] is False


def test_carve_rejects_fake_magic():
    blob = (b"xx MZ not a pe at all, padding padding padding"
            b" \x7fELF junk junk PK\x03\x04 junk"
            b" \x89PNG\r\n\x1a\n not really a png"
            b" %PDF-x.y no eof here")
    assert carve_embedded(blob) == []


def test_carve_corrupt_png_crc_rejected():
    png = bytearray(_png_bytes())
    png[40] ^= 0xFF
    assert carve_embedded(b"pad" + bytes(png)) == []


def test_carve_types_filter(pe_bytes):
    blob = b"pad" + pe_bytes + _zip_bytes()
    hits = carve_embedded(blob, types=["zip"])
    assert [h["type"] for h in hits] == ["zip"]
    assert carve_embedded(blob, types=["nope"]) == []


def test_carve_malformed_input():
    assert carve_embedded(None) == []
    assert carve_embedded(b"") == []
    assert carve_embedded(b"MZ") == []
    assert extract_carved(b"data", None) == b""
    assert extract_carved(b"data", {"offset": "x"}) == b""


def test_carve_zip_details():
    hits = carve_embedded(b"pad" + _zip_bytes())
    assert hits[0]["details"]["first_entry"] == "hello.txt"
    assert hits[0]["details"]["has_eocd"] is True


def test_carve_gzip_details_and_truncation():
    gz = gzip.compress(b"hello gzip world" * 20)
    hits = carve_embedded(b"pad" + gz + b"trailer")
    assert hits[0]["size_estimate"] == len(gz)
    assert carve_embedded(b"pad" + gz[:10]) == []


# -------------------------------------------------------------- fuzzy diff

def test_fuzzy_diff_identical():
    a = fn(bytes(range(60))) + fn(b"A" * 60)
    result = fuzzy_diff(a, a)
    assert result["summary"]["matched"] == 2
    assert result["summary"]["changed"] == 0
    assert result["summary"]["similarity"] == 100.0
    assert all(m["identical"] for m in result["matched"])


def test_fuzzy_diff_changed_added_removed():
    a = fn(bytes(range(60))) + fn(b"A" * 60) + fn(b"B" * 60)
    b = fn(bytes(range(60))) + fn(b"A" * 55 + b"XYZ12") + fn(b"C" * 60)
    result = fuzzy_diff(a, b)
    summary = result["summary"]
    assert summary["matched"] == 1
    assert summary["changed"] == 1
    assert summary["added"] == 1
    assert summary["removed"] == 1
    assert 0 < summary["similarity"] < 100
    assert result["changed"][0]["similarity"] > 50


def test_fuzzy_diff_no_functions_fallback():
    result = fuzzy_diff(b"hello world", b"hello world")
    assert result["summary"]["a_functions"] == 0
    assert result["summary"]["similarity"] == 100.0
    assert fuzzy_diff(None, None)["summary"]["similarity"] == 100.0


def test_fuzzy_diff_moved_function_matches():
    a = fn(b"A" * 60) + fn(b"B" * 60)
    b = fn(b"B" * 60) + fn(b"A" * 60)
    result = fuzzy_diff(a, b)
    assert result["summary"]["matched"] == 2
    assert result["summary"]["added"] == 0


def test_fuzzy_diff_heuristic_labelled():
    result = fuzzy_diff(fn(b"A" * 30), fn(b"A" * 30))
    assert result["heuristic"] is True
    assert "ssdeep_similarity" in result["summary"]


# ------------------------------------------------------------------ bundle

def test_analysis_v3_summary(pe_bytes):
    from bintriage.formats import parse
    summary = analysis_v3_summary(pe_bytes, parse(pe_bytes))
    assert summary["function_count"] >= 1
    assert summary["functions_heuristic"] is True
    assert summary["hashes"]["impfuzzy"]
    assert summary["embedded"] == []
    assert analysis_v3_summary(None)["function_count"] == 0
