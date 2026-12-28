import struct

from bintriage.formats import detect, parse, parse_elf, parse_macho, parse_pe


def test_detect_pe(pe_bytes):
    assert detect(pe_bytes) == "pe"


def test_detect_elf(elf_bytes):
    assert detect(elf_bytes) == "elf"


def test_detect_macho(macho_bytes):
    assert detect(macho_bytes) == "macho"


def test_detect_unknown():
    assert detect(b"just some text") == "unknown"
    assert parse(b"just some text")["format"] == "unknown"


def test_pe_arch_bits(pe_bytes):
    info = parse_pe(pe_bytes)
    assert info["arch"] == "x86-64" and info["bits"] == 64


def test_pe_sections(pe_bytes):
    info = parse_pe(pe_bytes)
    assert [s["name"] for s in info["sections"]] == [".text"]
    assert "x" in info["sections"][0]["flags"]


def test_pe_imports(pe_bytes):
    info = parse_pe(pe_bytes)
    libs = {i["library"]: i["functions"] for i in info["imports"]}
    assert "VirtualAllocEx" in libs["KERNEL32.dll"]
    assert "connect" in libs["WS2_32.dll"]


def test_pe_mitigations(pe_bytes):
    mit = parse_pe(pe_bytes)["mitigations"]
    assert mit["aslr"] and mit["dep"] and mit["cfg"]


def test_pe_subsystem(pe_bytes):
    assert parse_pe(pe_bytes)["subsystem"] == "windows-console"


def test_pe_directories(pe_bytes):
    assert "import" in parse_pe(pe_bytes)["directories"]


def test_pe_not_dll(pe_bytes):
    assert parse_pe(pe_bytes)["is_dll"] is False


def test_pe_entry_and_base(pe_bytes):
    info = parse_pe(pe_bytes)
    assert info["entry_point"] == 0x1000
    assert info["image_base"] == 0x140000000


def test_pe_mz_without_signature():
    info = parse(b"MZ" + b"\x00" * 100)
    assert info["format"] == "pe" and "error" in info


def test_pe_truncated():
    info = parse(b"MZ\x00\x00")
    assert info["format"] == "pe"


def test_elf_arch_bits(elf_bytes):
    info = parse_elf(elf_bytes)
    assert info["arch"] == "x86-64" and info["bits"] == 64 and info["endian"] == "little"


def test_elf_sections(elf_bytes):
    names = [s["name"] for s in parse_elf(elf_bytes)["sections"]]
    assert ".text" in names and ".dynsym" in names


def test_elf_libraries(elf_bytes):
    assert parse_elf(elf_bytes)["libraries"] == ["libc.so.6"]


def test_elf_imported_symbols(elf_bytes):
    syms = parse_elf(elf_bytes)["imported_symbols"]
    assert "printf" in syms and "__stack_chk_fail" in syms


def test_elf_exports(elf_bytes):
    assert "main" in parse_elf(elf_bytes)["exports"]


def test_elf_mitigations(elf_bytes):
    mit = parse_elf(elf_bytes)["mitigations"]
    assert mit["nx"] is True and mit["canary"] is True and mit["pie"] is False


def test_elf_type(elf_bytes):
    assert parse_elf(elf_bytes)["type"] == "executable"


def test_elf_32bit_header():
    ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    data = ident + struct.pack("<HHIIIIIHHHHHH", 3, 3, 1, 0x8048000, 0, 0, 0,
                               52, 32, 0, 40, 0, 0)
    info = parse_elf(data)
    assert info["bits"] == 32 and info["arch"] == "x86" and info["type"] == "shared-object"
    assert info["mitigations"]["pie"] is None  # ET_DYN, no interp: .so, not PIE


def test_elf_big_endian_header():
    ident = b"\x7fELF" + bytes([2, 2, 1, 0]) + b"\x00" * 8
    data = ident + struct.pack(">HHIQQQIHHHHHH", 2, 21, 1, 0x1000, 0, 0, 0,
                               64, 56, 0, 64, 0, 0)
    info = parse_elf(data)
    assert info["endian"] == "big" and info["arch"] == "PowerPC64"


def test_macho_arch(macho_bytes):
    info = parse_macho(macho_bytes)
    assert info["arch"] == "x86-64" and info["bits"] == 64 and info["fat"] is False


def test_macho_sections(macho_bytes):
    assert parse_macho(macho_bytes)["sections"][0]["name"] == "__TEXT,__text"


def test_macho_dylibs(macho_bytes):
    libs = [i["library"] for i in parse_macho(macho_bytes)["imports"]]
    assert libs == ["/usr/lib/libSystem.B.dylib"]


def test_macho_pie(macho_bytes):
    assert parse_macho(macho_bytes)["pie"] is True


def test_macho_fat(macho_bytes):
    fat = struct.pack(">II", 0xCAFEBABE, 1) + \
        struct.pack(">IIIII", 0x01000007, 3, 28, len(macho_bytes), 0) + macho_bytes
    info = parse_macho(fat)
    assert info["fat"] is True and "x86-64" in info["arch"]
    assert info["sections"]


def test_parse_dispatch(pe_bytes, elf_bytes, macho_bytes):
    assert parse(pe_bytes)["format"] == "pe"
    assert parse(elf_bytes)["format"] == "elf"
    assert parse(macho_bytes)["format"] == "macho"
