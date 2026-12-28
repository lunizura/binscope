"""False-signal regressions: packing hints, .NET, ELF PIE, signatures, imphash.

Each test pins a case that used to be reported with more confidence than
the evidence supports (few imports alone => "packed", every ET_DYN =>
pie=yes, ordinal imports hashing differently from pefile, ...).
"""
import hashlib
import json
import random
import struct
from pathlib import Path

from bintriage.analysis import entropy, imphash, normalised_imports, packing_hints
from bintriage.formats import parse, parse_elf
from bintriage.scan import BUILTIN_SIGNATURES, scan

LOW_ENTROPY_DATA = b"\x00" * 4096


def _pe_info(functions=("CreateFileA", "ReadFile", "CloseHandle"),
             library="KERNEL32.dll", sections=None, directories=None):
    info = {"format": "pe", "sections": sections or [],
            "imports": [{"library": library, "functions": list(functions)}]}
    if directories is not None:
        info["directories"] = directories
    return info


def _few_import_hints(hints):
    return [h for h in hints if "imported functions" in h]


# ------------------------------------------------------------- packing --

def test_synthetic_demo_pe_not_flagged_packed(pe_bytes):
    # The demo sample: entropy 2.43, 7 imports, one plain .text section.
    assert round(entropy(pe_bytes), 2) == 2.43
    assert packing_hints(parse(pe_bytes), pe_bytes) == []


def test_few_imports_alone_is_not_a_packing_hint():
    hints = packing_hints(_pe_info(), LOW_ENTROPY_DATA)
    assert _few_import_hints(hints) == []


def test_few_imports_with_high_overall_entropy_is_a_hint():
    hints = packing_hints(_pe_info(), LOW_ENTROPY_DATA, overall_entropy=7.5)
    few = _few_import_hints(hints)
    assert len(few) == 1 and "high overall entropy" in few[0]


def test_few_imports_with_packer_section_name_is_a_hint():
    sections = [{"name": "UPX0", "offset": 0, "size": 512, "flags": "rwx"}]
    hints = packing_hints(_pe_info(sections=sections), LOW_ENTROPY_DATA)
    assert _few_import_hints(hints)
    assert any("packer: upx" in h for h in hints)


def test_few_imports_with_writable_executable_section_is_a_hint():
    sections = [{"name": ".text", "offset": 0, "size": 512, "flags": "rwx"}]
    hints = packing_hints(_pe_info(sections=sections), LOW_ENTROPY_DATA)
    few = _few_import_hints(hints)
    assert len(few) == 1 and "writable+executable" in few[0]


def test_few_imports_with_high_entropy_section_is_a_hint():
    rng = random.Random(42)
    data = bytes(rng.randrange(256) for _ in range(4096))
    sections = [{"name": ".text", "offset": 0, "size": len(data), "flags": "rx"}]
    # overall_entropy pinned low so only the section can corroborate.
    hints = packing_hints(_pe_info(sections=sections), data, overall_entropy=2.0)
    few = _few_import_hints(hints)
    assert len(few) == 1 and "high-entropy section .text" in few[0]


def test_many_imports_high_entropy_has_no_few_imports_hint():
    funcs = tuple(f"Func{i}" for i in range(10))
    hints = packing_hints(_pe_info(funcs), LOW_ENTROPY_DATA, overall_entropy=7.5)
    assert _few_import_hints(hints) == []
    assert any("entropy" in h for h in hints)  # entropy hint itself remains


# ---------------------------------------------------------------- .NET --

def test_dotnet_corexemain_only_not_flagged_even_when_high_entropy():
    info = _pe_info(("_CorExeMain",), library="mscoree.dll")
    hints = packing_hints(info, LOW_ENTROPY_DATA, overall_entropy=7.9)
    assert _few_import_hints(hints) == []


def test_dotnet_cordllmain_only_not_flagged():
    info = _pe_info(("_CorDllMain",), library="mscoree.dll")
    hints = packing_hints(info, LOW_ENTROPY_DATA, overall_entropy=7.9)
    assert _few_import_hints(hints) == []


def test_dotnet_clr_directory_not_flagged():
    info = _pe_info(("_CorExeMain",), library="mscoree.dll",
                    directories=["import", "clr"])
    hints = packing_hints(info, LOW_ENTROPY_DATA, overall_entropy=7.9)
    assert _few_import_hints(hints) == []
    # A caller's negative verdict must not override the visible CLR dir.
    hints = packing_hints(info, LOW_ENTROPY_DATA, overall_entropy=7.9,
                          is_dotnet=False)
    assert _few_import_hints(hints) == []


def test_dotnet_explicit_flag_and_context_suppress_hint():
    for kwargs in ({"is_dotnet": True},
                   {"context": {"is_dotnet": True}},
                   {"context": {"dotnet": {"is_dotnet": True}}},
                   {"context": True}):
        hints = packing_hints(_pe_info(), LOW_ENTROPY_DATA,
                              overall_entropy=7.9, **kwargs)
        assert _few_import_hints(hints) == [], kwargs


def test_non_dotnet_sole_import_still_flagged_with_corroboration():
    info = _pe_info(("LoadLibraryA",))
    hints = packing_hints(info, LOW_ENTROPY_DATA, overall_entropy=7.9)
    assert _few_import_hints(hints)


# ----------------------------------------------------------------- ELF --

def _make_elf(etype, *, entry=0, interp=None, flags_1=None):
    """Minimal ELF64 with optional PT_INTERP / PT_DYNAMIC(DF_1_*) phdrs."""
    phdrs = []
    payload = b""
    header_size = 64
    # Payload offsets depend on the phdr count; reserve for both phdrs.
    payload_off = header_size + 2 * 56
    if interp is not None:
        blob = interp.encode() + b"\x00"
        phdrs.append((3, 4, payload_off + len(payload), len(blob)))  # PT_INTERP
        payload += blob
    if flags_1 is not None:
        blob = struct.pack("<qQqQ", 0x6FFFFFFB, flags_1, 0, 0)  # DT_FLAGS_1, DT_NULL
        phdrs.append((2, 4, payload_off + len(payload), len(blob)))  # PT_DYNAMIC
        payload += blob
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = ident + struct.pack(
        "<HHIQQQIHHHHHH", etype, 62, 1, entry, header_size, 0, 0,
        header_size, 56, len(phdrs), 64, 0, 0)
    phdr_bytes = b"".join(
        struct.pack("<IIQQQQQQ", ptype, pflags, off, 0, 0, size, size, 0)
        for ptype, pflags, off, size in phdrs)
    # Pad to the reserved payload offset so phdr offsets stay truthful
    # when only one (or no) phdr is present.
    return header + phdr_bytes.ljust(payload_off - header_size, b"\x00") + payload


def test_elf_shared_library_is_not_pie():
    info = parse_elf(_make_elf(3))  # ET_DYN, no interpreter: a .so
    assert info["type"] == "shared-object"
    assert info["mitigations"]["pie"] is None


def test_elf_shared_library_entry_point_alone_is_not_pie():
    # Libraries may carry an init entry point; that is not a PIE sign.
    info = parse_elf(_make_elf(3, entry=0x1234))
    assert info["mitigations"]["pie"] is None


def test_elf_pie_executable_has_interpreter():
    info = parse_elf(_make_elf(3, entry=0x1050,
                               interp="/lib64/ld-linux-x86-64.so.2"))
    assert info["interpreter"] == "/lib64/ld-linux-x86-64.so.2"
    assert info["mitigations"]["pie"] is True


def test_elf_static_pie_via_df_1_pie():
    # Static PIE: ET_DYN, no interpreter, DF_1_PIE (0x08000000) set.
    # No section headers here, so this also covers the PT_DYNAMIC path.
    info = parse_elf(_make_elf(3, entry=0x1050, flags_1=0x08000000))
    assert info["mitigations"]["pie"] is True


def test_elf_dynamic_flags_without_df_1_pie_is_not_pie():
    info = parse_elf(_make_elf(3, flags_1=0x1))  # DF_1_NOW only
    assert info["mitigations"]["pie"] is None


def test_elf_non_pie_executable():
    info = parse_elf(_make_elf(2, entry=0x401000,
                               interp="/lib64/ld-linux-x86-64.so.2"))
    assert info["type"] == "executable"
    assert info["mitigations"]["pie"] is False


def test_elf_relocatable_pie_not_applicable():
    assert parse_elf(_make_elf(1))["mitigations"]["pie"] is None


# ------------------------------------------------------------ signatures --

def test_sha256_iv_little_endian_signature():
    path = Path(__file__).resolve().parents[1] / "src/bintriage/data/signatures.json"
    signatures = json.loads(path.read_text(encoding="utf-8"))["signatures"]
    by_name = {sig["name"]: sig for sig in signatures}
    assert len(signatures) == 16 and len(by_name) == 16
    iv_words = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A)
    le_bytes = struct.pack("<4I", *iv_words)
    be_bytes = struct.pack(">4I", *iv_words)
    assert by_name["sha256-iv-le"]["pattern"] == le_bytes.hex(" ").upper()
    assert by_name["sha256-iv"]["pattern"] == be_bytes.hex(" ").upper()
    # The loaded built-in set actually finds the little-endian form.
    hits = {hit["name"] for hit in scan(b"\x00" + le_bytes, BUILTIN_SIGNATURES)}
    assert "sha256-iv-le" in hits and "sha256-iv" not in hits


# --------------------------------------------------------------- imphash --

def _imports(library, functions):
    return {"imports": [{"library": library, "functions": functions}]}


def test_imphash_ws2_32_ordinal_resolves_to_name():
    by_ordinal = _imports("WS2_32.dll", ["ord115", "ord1"])
    by_name = _imports("ws2_32.dll", ["WSAStartup", "accept"])
    assert normalised_imports(by_ordinal) == ["ws2_32.wsastartup", "ws2_32.accept"]
    assert imphash(by_ordinal) == imphash(by_name)


def test_imphash_oleaut32_ordinal_resolves_to_name():
    by_ordinal = _imports("OLEAUT32.dll", ["ord8", "ord2"])
    by_name = _imports("oleaut32.dll", ["VariantInit", "SysAllocString"])
    assert normalised_imports(by_ordinal) == [
        "oleaut32.variantinit", "oleaut32.sysallocstring"]
    assert imphash(by_ordinal) == imphash(by_name)


def test_imphash_unmapped_ordinal_stays_ord_n():
    info = _imports("ws2_32.dll", ["ord999"])
    assert normalised_imports(info) == ["ws2_32.ord999"]
    assert imphash(info) == hashlib.md5(b"ws2_32.ord999").hexdigest()
    # Ordinal tables are per-DLL: kernel32 ord8 is not VariantInit.
    assert normalised_imports(_imports("kernel32.dll", ["ord8"])) == ["kernel32.ord8"]


def test_imphash_named_imports_unchanged():
    info = _imports("KERNEL32.dll", ["CreateFileA", "ReadFile"])
    assert imphash(info) == hashlib.md5(
        b"kernel32.createfilea,kernel32.readfile").hexdigest()


def test_hint_details_stable_ids_and_severities():
    from bintriage.analysis import packing_hint_details
    # packer names other than UPX must not fall through to a generic id
    for packer in ("upx", "aspack", "themida", "vmp", "enigma", "mpress", "petite"):
        info = _pe_info(sections=[{"name": packer.upper() + "0", "flags": "rx",
                                   "offset": 0, "size": 16}])
        details = packing_hint_details(info, LOW_ENTROPY_DATA, overall_entropy=2.0)
        assert {"id": "packer-section-name", "severity": "warning",
                "message": f"section name suggests packer: {packer}"} in details
    # mostly-zero section is info, not overlay, not warning
    data = b"\x00" * 4096
    info = _pe_info(sections=[{"name": ".data", "flags": "rw", "offset": 0, "size": 4096}])
    details = packing_hint_details(info, data, overall_entropy=0.0)
    assert [d["id"] for d in details] == ["mostly-zero-section"]
    assert details[0]["severity"] == "info"
    # entropy severities
    hi = packing_hint_details(_pe_info(), LOW_ENTROPY_DATA, overall_entropy=7.9)
    assert hi[0]["id"] == "high-entropy-overall" and hi[0]["severity"] == "warning"
    mid = packing_hint_details(_pe_info(), LOW_ENTROPY_DATA, overall_entropy=7.0)
    assert mid[0]["id"] == "high-entropy-overall" and mid[0]["severity"] == "info"
