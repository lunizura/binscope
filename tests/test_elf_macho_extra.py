"""Tests for bintriage.elf_macho_extra using synthetic ELF/Mach-O bytes."""
import json
import os
import struct

import pytest

from bintriage.elf_macho_extra import (
    elf_gnu_property,
    elf_notes,
    elf_relocations,
    elf_symbols,
    macho_code_signature,
    macho_load_commands,
)

ALL_FUNCS = [elf_symbols, elf_relocations, elf_notes, elf_gnu_property,
             macho_load_commands, macho_code_signature]
BUILD_ID = bytes.fromhex("deadbeef" * 5)
ENTITLEMENTS = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                '<plist version="1.0"><dict>'
                '<key>com.apple.security.app-sandbox</key><true/>'
                '</dict></plist>')


# ------------------------------------------------------------ ELF builders
def _strtab(names):
    blob, offsets = b"\x00", {"": 0}
    for name in names:
        if name not in offsets:
            offsets[name] = len(blob)
            blob += name.encode() + b"\x00"
    return blob, offsets


def _note(e, name, desc, ntype):
    raw = name.encode() + b"\x00"
    pad = lambda b: b + b"\x00" * (-len(b) % 4)  # noqa: E731
    return struct.pack(e + "III", len(raw), len(desc), ntype) + pad(raw) + pad(desc)


def _property(e, ptype, raw, align):
    return struct.pack(e + "II", ptype, len(raw)) + raw + b"\x00" * (-len(raw) % align)


def make_elf(bits=64, endian="<", machine=62, sections=(), phdrs=()):
    """Assemble an ELF from section dicts; .shstrtab and the null section
    are added automatically, ``link`` may name another section."""
    is64 = bits == 64
    ehsize = 64 if is64 else 52
    phentsize = 56 if is64 else 32
    shentsize = 64 if is64 else 40
    names = [s["name"] for s in sections] + [".shstrtab"]
    shstr, shstr_off = _strtab(names)
    sects = [{"name": "", "type": 0, "data": b""}] + list(sections) + [
        {"name": ".shstrtab", "type": 3, "data": shstr}]
    index = {s["name"]: i for i, s in enumerate(sects)}

    offset = ehsize + phentsize * len(phdrs)
    for sect in sects[1:]:
        offset += -offset % 8
        sect["offset"] = offset
        offset += len(sect.get("data", b""))
    shoff = offset + (-offset % 8)

    ident = b"\x7fELF" + bytes([2 if is64 else 1, 1 if endian == "<" else 2, 1, 0]) \
        + b"\x00" * 8
    if is64:
        header = ident + struct.pack(endian + "HHIQQQIHHHHHH", 2, machine, 1,
                                     0x401000, ehsize if phdrs else 0, shoff, 0,
                                     ehsize, phentsize, len(phdrs), shentsize,
                                     len(sects), index[".shstrtab"])
    else:
        header = ident + struct.pack(endian + "HHIIIIIHHHHHH", 2, machine, 1,
                                     0x8000, ehsize if phdrs else 0, shoff, 0,
                                     ehsize, phentsize, len(phdrs), shentsize,
                                     len(sects), index[".shstrtab"])
    out = bytearray(header)
    by_name = {s["name"]: s for s in sects}
    for phdr in phdrs:
        if "section" in phdr:
            target = by_name[phdr["section"]]
            poff, psize = target["offset"], len(target.get("data", b""))
        else:
            poff, psize = phdr.get("offset", 0), phdr.get("size", 0)
        if is64:
            out += struct.pack(endian + "IIQQQQQQ", phdr["type"],
                               phdr.get("flags", 4), poff, 0, 0, psize, psize, 8)
        else:
            out += struct.pack(endian + "IIIIIIII", phdr["type"], poff, 0, 0,
                               psize, psize, phdr.get("flags", 4), 8)
    for sect in sects[1:]:
        out += b"\x00" * (sect["offset"] - len(out))
        out += sect.get("data", b"")
    out += b"\x00" * (shoff - len(out))
    for sect in sects:
        link = sect.get("link", 0)
        if isinstance(link, str):
            link = index[link]
        fields = (shstr_off.get(sect["name"], 0), sect["type"],
                  sect.get("flags", 0), sect.get("addr", 0),
                  sect.get("offset", 0), len(sect.get("data", b"")),
                  link, sect.get("info", 0), 8, sect.get("entsize", 0))
        out += struct.pack(endian + ("IIQQQQIIQQ" if is64 else "IIIIIIIIII"),
                           *fields)
    return bytes(out)


def _sym64(name_i, info, other, shndx, value, size):
    return struct.pack("<IBBHQQ", name_i, info, other, shndx, value, size)


def make_rich_elf64():
    dynstr, dyn = _strtab(["printf", "main", "my_object", "hidden_helper"])
    strtab, strs = _strtab(["rich.c", "static_helper", "main"])
    dynsym = b"".join([
        _sym64(0, 0, 0, 0, 0, 0),
        _sym64(dyn["printf"], 0x12, 0, 0, 0, 0),               # global func, undef
        _sym64(dyn["main"], 0x12, 0, 1, 0x401000, 42),         # global func
        _sym64(dyn["my_object"], 0x21, 0, 1, 0x404000, 16),    # weak object
        _sym64(dyn["hidden_helper"], 0x12, 2, 1, 0x401100, 8),  # hidden
    ])
    symtab = b"".join([
        _sym64(0, 0, 0, 0, 0, 0),
        _sym64(strs["rich.c"], 0x04, 0, 0xFFF1, 0, 0),         # local file
        _sym64(strs["static_helper"], 0x02, 0, 1, 0x401200, 24),  # local func
    ])
    rela = b"".join([
        struct.pack("<QQq", 0x404010, (2 << 32) | 2, -4),      # PC32 -> main
        struct.pack("<QQq", 0x404018, (1 << 32) | 7, 0),       # JUMP_SLOT printf
        struct.pack("<QQq", 0x404020, 8, 0x401000),            # RELATIVE
        struct.pack("<QQq", 0x404028, (1 << 32) | 7, 0),       # JUMP_SLOT again
    ])
    rel = struct.pack("<QQ", 0x404030, (1 << 32) | 2)          # PC32 -> printf
    prop_desc = b"".join([
        _property("<", 0xC0000002, struct.pack("<I", 0b11), 8),   # IBT|SHSTK
        _property("<", 0xC0008002, struct.pack("<I", 0b011), 8),  # ISA baseline+v2
        _property("<", 1, struct.pack("<Q", 0x100000), 8),        # stack size
        _property("<", 2, b"", 8),                                # no copy on protected
    ])
    sections = [
        {"name": ".text", "type": 1, "flags": 0x6, "addr": 0x401000,
         "data": b"\x55\x48\x89\xe5\xc3"},
        {"name": ".dynsym", "type": 11, "link": ".dynstr", "entsize": 24,
         "data": dynsym},
        {"name": ".dynstr", "type": 3, "data": dynstr},
        {"name": ".symtab", "type": 2, "link": ".strtab", "entsize": 24,
         "data": symtab},
        {"name": ".strtab", "type": 3, "data": strtab},
        {"name": ".rela.dyn", "type": 4, "link": ".dynsym", "entsize": 24,
         "data": rela},
        {"name": ".rel.dyn", "type": 9, "link": ".dynsym", "entsize": 16,
         "data": rel},
        {"name": ".note.gnu.build-id", "type": 7,
         "data": _note("<", "GNU", BUILD_ID, 3)},
        {"name": ".note.ABI-tag", "type": 7,
         "data": _note("<", "GNU", struct.pack("<IIII", 0, 5, 15, 0), 1)},
        {"name": ".note.gnu.property", "type": 7,
         "data": _note("<", "GNU", prop_desc, 5)},
        {"name": ".note.package", "type": 7,
         "data": _note("<", "FDO", b'{"name":"rich"}', 0xCAFE1A7E)},
    ]
    phdrs = [{"type": 4, "section": ".note.gnu.build-id"},      # PT_NOTE
             {"type": 4, "section": ".note.ABI-tag"},
             {"type": 0x6474E553, "section": ".note.gnu.property"}]
    return make_elf(sections=sections, phdrs=phdrs)


def make_elf32_be():
    strtab, strs = _strtab(["arm_func", "arm.c"])
    def sym(name_i, value, size, info, shndx):
        return struct.pack(">IIIBBH", name_i, value, size, info, 0, shndx)
    symtab = sym(0, 0, 0, 0, 0) + sym(strs["arm_func"], 0x8000, 12, 0x12, 1) \
        + sym(strs["arm.c"], 0, 0, 0x04, 0xFFF1)
    rel = struct.pack(">II", 0x9000, (1 << 8) | 23)  # R_ARM_RELATIVE
    prop_desc = _property(">", 1, struct.pack(">I", 0x8000), 4)
    sections = [
        {"name": ".text", "type": 1, "flags": 0x6, "data": b"\x00" * 8},
        {"name": ".symtab", "type": 2, "link": ".strtab", "entsize": 16,
         "data": symtab},
        {"name": ".strtab", "type": 3, "data": strtab},
        {"name": ".rel.text", "type": 9, "link": ".symtab", "entsize": 8,
         "data": rel},
        {"name": ".note.gnu.build-id", "type": 7,
         "data": _note(">", "GNU", BUILD_ID, 3)},
        {"name": ".note.gnu.property", "type": 7,
         "data": _note(">", "GNU", prop_desc, 5)},
    ]
    return make_elf(bits=32, endian=">", machine=40, sections=sections,
                    phdrs=[{"type": 4, "section": ".note.gnu.build-id"}])


# ---------------------------------------------------------- Mach-O builders
def _pad8(blob):
    return blob + b"\x00" * (-len(blob) % 8)


def _dylib_cmd(e, cmd, path, current=0x00010203, compat=0x00010000):
    raw = path.encode() + b"\x00"
    size = 24 + len(_pad8(raw))
    return struct.pack(e + "IIIIII", cmd, size, 24, 0x66000000, current,
                       compat) + _pad8(raw)


def _string_cmd(e, cmd, text):
    raw = text.encode() + b"\x00"
    size = 12 + len(raw)
    size += -size % 8
    return struct.pack(e + "III", cmd, size, 12) + raw.ljust(size - 12, b"\x00")


def make_superblob():
    blobs = [(0, 0xFADE0C02, b"\x00" * 32),                    # CodeDirectory
             (2, 0xFADE0C01, b"\x00" * 8),                     # Requirements
             (5, 0xFADE7171, ENTITLEMENTS.encode()),           # Entitlements
             (7, 0xFADE7172, b"\x30\x00"),                     # DER entitlements
             (0x10000, 0xFADE0B01, b"cms-signature")]          # CMS wrapper
    header_size = 12 + 8 * len(blobs)
    offsets, body = [], b""
    for _slot, magic, payload in blobs:
        blob = struct.pack(">II", magic, 8 + len(payload)) + payload
        blob += b"\x00" * (-len(blob) % 8)
        offsets.append(header_size + len(body))
        body += blob
    index = b"".join(struct.pack(">II", slot, off)
                     for (slot, _m, _p), off in zip(blobs, offsets))
    return struct.pack(">III", 0xFADE0CC0, header_size + len(body),
                       len(blobs)) + index + body


def make_macho64(with_signature=True):
    text = b"\x55\x48\x89\xe5\xc3" + b"rich macho\x00"
    sig = make_superblob() if with_signature else b""

    def build(sig_off):
        cmds = []
        seg = struct.pack("<II16sQQQQiiII", 0x19, 72 + 80,
                          b"__TEXT".ljust(16, b"\x00"), 0x100000000, 0x4000,
                          0, 0x4000, 7, 5, 1, 0)
        sect = struct.pack("<16s16sQQIIIIIIII", b"__text".ljust(16, b"\x00"),
                           b"__TEXT".ljust(16, b"\x00"), 0x100000F00, len(text),
                           0, 4, 0, 0, 0x80000400, 0, 0, 0)
        cmds.append(seg + sect)
        cmds.append(struct.pack("<II16sQQQQiiII", 0x19, 72,
                                b"__LINKEDIT".ljust(16, b"\x00"),
                                0x100004000, 0x4000, 0x4000, len(sig), 1, 1, 0, 0))
        cmds.append(_dylib_cmd("<", 0xC, "/usr/lib/libSystem.B.dylib"))
        cmds.append(_dylib_cmd("<", 0x80000018, "/usr/lib/libWeak.dylib"))
        cmds.append(_dylib_cmd("<", 0xD, "@rpath/libRich.dylib"))
        cmds.append(_string_cmd("<", 0x8000001C, "@executable_path/../lib"))
        cmds.append(struct.pack("<II", 0x1B, 24) + bytes(range(16)))  # UUID
        cmds.append(struct.pack("<IIQQ", 0x80000028, 24, 0x3F00, 0))  # LC_MAIN
        cmds.append(struct.pack("<IIIII", 0x2C, 24, 4096, 8192, 1) + b"\x00" * 4)
        cmds.append(struct.pack("<IIII", 0x24, 16, 0x000A0F00, 0x000A0F00))
        cmds.append(struct.pack("<IIIIII", 0x32, 32, 1, 0x000D0000, 0x000D0200,
                                1) + struct.pack("<II", 3, 0x000F0000))
        cmds.append(struct.pack("<II", 0x80000022, 48) + b"\x00" * 40)
        cmds.append(struct.pack("<IIIIII", 0x2, 24, 100, 3, 200, 50))  # SYMTAB
        if with_signature:
            cmds.append(struct.pack("<IIII", 0x1D, 16, sig_off, len(sig)))
        packed = (1 << 40) | (2 << 30) | (3 << 20)
        cmds.append(struct.pack("<IIQ", 0x2A, 16, packed))  # LC_SOURCE_VERSION
        opts = b"-lfoo\x00-bar\x00"
        cmds.append(struct.pack("<III", 0x2D, 24, 2) + opts.ljust(12, b"\x00"))
        cmds.append(struct.pack("<II16sQQ", 0x31, 40, b"rich".ljust(16, b"\x00"),
                                0x5000, 0x40))  # LC_NOTE
        cmds.append(struct.pack("<IIQ", 0x99, 16, 0x1122334455667788))  # unknown
        return b"".join(cmds), len(cmds)

    cmds, ncmds = build(0)
    sig_off = 32 + len(cmds) + len(text)
    cmds, ncmds = build(sig_off)
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, ncmds,
                         len(cmds), 0x200000, 0)
    return header + cmds + text + sig


def make_macho32_be():
    seg = struct.pack(">II16sIIIIiiII", 0x1, 56 + 68, b"__TEXT".ljust(16, b"\x00"),
                      0x1000, 0x1000, 0, 0x1000, 7, 5, 1, 0)
    sect = struct.pack(">16s16sIIIIIIIII", b"__text".ljust(16, b"\x00"),
                       b"__TEXT".ljust(16, b"\x00"), 0x1F00, 16, 0xF00,
                       2, 0, 0, 0x80000400, 0, 0)
    cmds = seg + sect
    cmds += _dylib_cmd(">", 0xC, "/usr/lib/libSystem.B.dylib")
    cmds += struct.pack(">II", 0x1B, 24) + b"\xAA" * 16
    cmds += struct.pack(">IIIII", 0x21, 20, 0, 0, 0)  # ENCRYPTION_INFO, cryptid 0
    header = struct.pack(">IIIIIII", 0xFEEDFACE, 12, 9, 2, 4, len(cmds), 0)
    return header + cmds + b"\x00" * 16


def make_fat(*slices):
    header_size = 8 + 20 * len(slices)
    entries, body, offset = [], b"", header_size
    for cpu, blob in slices:
        entries.append(struct.pack(">IIIII", cpu, 0, offset, len(blob), 0))
        body += blob
        offset += len(blob)
    return struct.pack(">II", 0xCAFEBABE, len(slices)) + b"".join(entries) + body


# ---------------------------------------------------------------- ELF tests
def test_elf_symbols_rich():
    info = elf_symbols(make_rich_elf64())
    assert info["format"] == "elf" and info["arch"] == "x86-64"
    assert info["bits"] == 64 and info["endian"] == "little"
    by_name = {}
    for sym in info["symbols"]:
        by_name.setdefault(sym["name"], []).append(sym)
    main = by_name["main"][0]
    assert (main["type"], main["bind"], main["size"], main["value"]) == \
        ("func", "global", 42, 0x401000)
    assert main["defined"] is True and main["table"] == ".dynsym"
    printf = by_name["printf"][0]
    assert printf["defined"] is False and printf["shndx"] == 0
    assert by_name["my_object"][0]["bind"] == "weak"
    assert by_name["my_object"][0]["type"] == "object"
    assert by_name["hidden_helper"][0]["visibility"] == "hidden"
    assert by_name["rich.c"][0]["type"] == "file"
    assert by_name["rich.c"][0]["table"] == ".symtab"
    assert by_name["static_helper"][0]["bind"] == "local"
    assert info["count"] == info["total"] == 6
    assert info["truncated"] is False
    assert {t["name"] for t in info["tables"]} == {".dynsym", ".symtab"}


def test_elf_symbols_cap():
    info = elf_symbols(make_rich_elf64(), limit=2)
    assert info["count"] == 2 and info["total"] == 6 and info["truncated"] is True


def test_elf_symbols_sample_fixture(elf_bytes):
    names = [s["name"] for s in elf_symbols(elf_bytes)["symbols"]]
    assert "printf" in names and "main" in names


def test_elf_relocations_rich():
    info = elf_relocations(make_rich_elf64())
    assert info["total"] == 5
    assert info["by_type"]["R_X86_64_JUMP_SLOT"] == 2
    assert info["by_type"]["R_X86_64_PC32"] == 2
    assert info["by_type"]["R_X86_64_RELATIVE"] == 1
    assert info["by_type_id"]["7"] == 2
    assert {s["name"]: s["count"] for s in info["sections"]} == \
        {".rela.dyn": 4, ".rel.dyn": 1}
    pc32 = next(s for s in info["samples"] if s["type"] == "R_X86_64_PC32")
    assert pc32["symbol"] == "main" and pc32["addend"] == -4
    rel_sample = next(s for s in info["samples"] if s["section"] == ".rel.dyn")
    assert rel_sample["addend"] is None and rel_sample["symbol"] == "printf"
    relative = next(s for s in info["samples"] if s["type_id"] == 8)
    assert relative["symbol_index"] == 0 and relative["addend"] == 0x401000


def test_elf_relocations_sample_cap():
    info = elf_relocations(make_rich_elf64(), sample_limit=1)
    assert len(info["samples"]) == 1 and info["total"] == 5
    assert info["truncated"] is True


def test_elf_notes_rich():
    info = elf_notes(make_rich_elf64())
    assert info["build_id"] == BUILD_ID.hex()
    assert info["abi_tag"]["os"] == "Linux"
    assert info["abi_tag"]["version"] == "5.15.0"
    # Section + PT_NOTE duplicates of the same note are reported once.
    assert info["count"] == 4
    types = [n["type"] for n in info["notes"]]
    assert "NT_GNU_BUILD_ID" in types and "NT_GNU_ABI_TAG" in types
    assert "NT_GNU_PROPERTY_TYPE_0" in types
    package = next(n for n in info["notes"] if n["name"] == "FDO")
    assert package["desc_text"] == '{"name":"rich"}'


def test_elf_gnu_property_rich():
    info = elf_gnu_property(make_rich_elf64())
    assert info["present"] is True
    assert info["ibt"] is True and info["shstk"] is True
    assert "x86-64-baseline" in info["features"]
    assert "x86-64-v2" in info["features"]
    assert info["stack_size"] == 0x100000
    by_type = {p["type"]: p for p in info["properties"]}
    assert by_type["GNU_PROPERTY_X86_FEATURE_1_AND"]["features"] == ["IBT", "SHSTK"]
    assert by_type["GNU_PROPERTY_X86_ISA_1_NEEDED"]["value"] == 0b011
    assert "GNU_PROPERTY_NO_COPY_ON_PROTECTED" in by_type
    # Reached via both section and PT_GNU_PROPERTY, but counted once.
    assert len(info["properties"]) == 4


def test_elf32_big_endian():
    data = make_elf32_be()
    syms = elf_symbols(data)
    assert syms["bits"] == 32 and syms["endian"] == "big" and syms["arch"] == "ARM"
    arm = next(s for s in syms["symbols"] if s["name"] == "arm_func")
    assert (arm["type"], arm["bind"], arm["size"], arm["value"]) == \
        ("func", "global", 12, 0x8000)
    rel = elf_relocations(data)
    assert rel["by_type"] == {"R_ARM_RELATIVE": 1}
    assert rel["samples"][0]["symbol"] == "arm_func"
    assert elf_notes(data)["build_id"] == BUILD_ID.hex()
    prop = elf_gnu_property(data)
    assert prop["present"] is True and prop["stack_size"] == 0x8000


def test_elf_no_extras():
    data = make_elf(sections=[{"name": ".text", "type": 1, "data": b"\xc3"}])
    assert elf_symbols(data)["symbols"] == []
    assert elf_relocations(data)["total"] == 0
    notes = elf_notes(data)
    assert notes["notes"] == [] and notes["build_id"] is None
    assert notes["abi_tag"] is None
    assert elf_gnu_property(data)["present"] is False


# -------------------------------------------------------------- Mach-O tests
def test_macho_load_commands_rich():
    info = macho_load_commands(make_macho64())
    assert info["format"] == "macho" and info["fat"] is False
    assert info["arch"] == "ARM64" and info["bits"] == 64
    assert info["endian"] == "little"
    by_name = {}
    for cmd in info["commands"]:
        by_name.setdefault(cmd["name"], []).append(cmd)
    text_seg = by_name["LC_SEGMENT_64"][0]
    assert text_seg["segment"] == "__TEXT" and text_seg["nsects"] == 1
    assert text_seg["sections"][0]["name"] == "__text"
    assert by_name["LC_SEGMENT_64"][1]["segment"] == "__LINKEDIT"
    dylib = by_name["LC_LOAD_DYLIB"][0]
    assert dylib["path"] == "/usr/lib/libSystem.B.dylib"
    assert dylib["current_version"] == "1.2.3"
    assert dylib["compatibility_version"] == "1.0.0"
    weak = by_name["LC_LOAD_WEAK_DYLIB"][0]
    assert weak["req_dyld"] is True and weak["path"] == "/usr/lib/libWeak.dylib"
    assert by_name["LC_ID_DYLIB"][0]["path"] == "@rpath/libRich.dylib"
    assert by_name["LC_RPATH"][0]["path"] == "@executable_path/../lib"
    assert by_name["LC_UUID"][0]["uuid"] == "00010203-0405-0607-0809-0a0b0c0d0e0f"
    assert by_name["LC_MAIN"][0]["entryoff"] == 0x3F00
    enc = by_name["LC_ENCRYPTION_INFO_64"][0]
    assert (enc["cryptoff"], enc["cryptsize"], enc["cryptid"]) == (4096, 8192, 1)
    assert enc["encrypted"] is True
    assert by_name["LC_VERSION_MIN_MACOSX"][0]["version"] == "10.15.0"
    build = by_name["LC_BUILD_VERSION"][0]
    assert build["platform"] == "macos" and build["minos"] == "13.0.0"
    assert build["tools"] == [{"tool": 3, "version": "15.0.0"}]
    assert "LC_DYLD_INFO_ONLY" in by_name
    assert by_name["LC_SYMTAB"][0]["nsyms"] == 3
    assert by_name["LC_SOURCE_VERSION"][0]["version"] == "1.2.3"
    assert by_name["LC_LINKER_OPTION"][0]["strings"] == ["-lfoo", "-bar"]
    assert by_name["LC_NOTE"][0]["data_owner"] == "rich"
    assert by_name["LC_NOTE"][0]["data_size"] == 0x40
    sig = by_name["LC_CODE_SIGNATURE"][0]
    assert sig["datasize"] == len(make_superblob()) and sig["dataoff"] > 0
    unknown = info["commands"][-1]
    assert unknown["cmd"] == 0x99 and unknown["cmdsize"] == 16
    assert [c["index"] for c in info["commands"]] == \
        list(range(len(info["commands"])))


def test_macho_load_commands_sample_fixture(macho_bytes):
    info = macho_load_commands(macho_bytes)
    names = [c["name"] for c in info["commands"]]
    assert names == ["LC_SEGMENT_64", "LC_LOAD_DYLIB"]
    assert info["commands"][1]["path"] == "/usr/lib/libSystem.B.dylib"


def test_macho32_big_endian():
    info = macho_load_commands(make_macho32_be())
    assert info["bits"] == 32 and info["endian"] == "big" and info["arch"] == "ARM"
    by_name = {c["name"]: c for c in info["commands"]}
    assert by_name["LC_SEGMENT"]["segment"] == "__TEXT"
    assert by_name["LC_SEGMENT"]["sections"][0]["name"] == "__text"
    assert by_name["LC_LOAD_DYLIB"]["path"] == "/usr/lib/libSystem.B.dylib"
    assert by_name["LC_UUID"]["uuid"].startswith("aaaaaaaa-")
    assert by_name["LC_ENCRYPTION_INFO"]["encrypted"] is False
    assert macho_code_signature(make_macho32_be())["present"] is False


def test_macho_code_signature_rich():
    data = make_macho64()
    info = macho_code_signature(data)
    assert info["present"] is True and info["valid"] is True
    assert info["superblob"] is True and info["blob_count"] == 5
    assert info["size"] == len(make_superblob())
    assert data[info["offset"]:info["offset"] + 4] == b"\xfa\xde\x0c\xc0"
    types = [b["type"] for b in info["blobs"]]
    assert types == ["CodeDirectory", "Requirements", "Entitlements",
                     "DEREntitlements", "SignatureSlot"]
    assert info["blobs"][0]["magic"] == "CSMAGIC_CODEDIRECTORY"
    assert info["entitlements_present"] is True
    assert info["entitlements"] == ENTITLEMENTS
    assert info["der_entitlements_present"] is True


def test_macho_no_code_signature():
    info = macho_code_signature(make_macho64(with_signature=False))
    assert info["present"] is False and info["offset"] is None
    assert info["entitlements"] is None and info["blobs"] == []


def test_macho_fat():
    fat = make_fat((0x0100000C, make_macho64()), (12, make_macho32_be()))
    info = macho_load_commands(fat)
    assert info["fat"] is True and info["arch"] == "ARM64"  # first arch on top
    assert [a["arch"] for a in info["architectures"]] == ["ARM64", "ARM"]
    assert info["commands"] == info["architectures"][0]["commands"]
    assert info["architectures"][1]["endian"] == "big"
    sig = macho_code_signature(fat)
    assert sig["fat"] is True and sig["present"] is True
    assert sig["entitlements"] == ENTITLEMENTS
    assert sig["offset"] > sig["arch_offset"]  # absolute vs slice-relative
    assert sig["architectures"][1]["present"] is False


def test_macho_fat64():
    blob = make_macho64()
    fat = struct.pack(">II", 0xCAFEBABF, 1) + \
        struct.pack(">IIQQII", 0x0100000C, 0, 40, len(blob), 0, 0) + blob
    info = macho_load_commands(fat)
    assert info["fat"] is True and info["arch"] == "ARM64"
    assert macho_code_signature(fat)["entitlements"] == ENTITLEMENTS


# ------------------------------------------------------------- malformed
@pytest.mark.parametrize("data", [b"", b"hello world", b"\x7fELF", b"\xfe\xed\xfa\xcf",
                                  None, "not bytes", 42, b"\x00" * 256])
def test_malformed_inputs_never_raise(data):
    for func in ALL_FUNCS:
        result = func(data)
        assert isinstance(result, dict)
        json.dumps(result)


def test_elf_truncated_and_bogus_headers():
    rich = make_rich_elf64()
    for cut in (16, 40, 63, 64, 100, len(rich) // 2, len(rich) - 1):
        for func in ALL_FUNCS[:4]:
            json.dumps(func(rich[:cut]))
    # Absurd section/program header locations and counts.
    bogus = bytearray(rich)
    struct.pack_into("<Q", bogus, 32, 0xFFFFFFFFFFFFFF00)   # e_phoff
    struct.pack_into("<Q", bogus, 40, 0xFFFFFFFFFFFFFF00)   # e_shoff
    struct.pack_into("<H", bogus, 60, 0xFFFF)               # e_shnum
    struct.pack_into("<H", bogus, 56, 0xFFFF)               # e_phnum
    for func in ALL_FUNCS[:4]:
        json.dumps(func(bytes(bogus)))
    # Bad class / data encoding.
    for byte in (0, 3, 255):
        bad = bytearray(rich)
        bad[4] = byte
        assert elf_symbols(bytes(bad))["format"] == "unknown"
        bad = bytearray(rich)
        bad[5] = byte
        assert elf_notes(bytes(bad))["format"] == "unknown"


def test_elf_bogus_note_and_property():
    sections = [
        {"name": ".note.gnu.build-id", "type": 7,
         "data": struct.pack("<III", 0xFFFFFFF0, 0xFFFFFFF0, 3) + b"GNU\x00"},
        {"name": ".note.gnu.property", "type": 7,
         "data": _note("<", "GNU", struct.pack("<II", 0xC0000002, 0xFFFFFF), 5)},
    ]
    data = make_elf(sections=sections)
    assert elf_notes(data)["build_id"] is None
    assert elf_gnu_property(data)["properties"] == []


def test_macho_truncated_and_bogus_commands():
    rich = make_macho64()
    for cut in (4, 20, 31, 32, 60, len(rich) // 2, len(rich) - 1):
        json.dumps(macho_load_commands(rich[:cut]))
        json.dumps(macho_code_signature(rich[:cut]))
    # cmdsize of zero must not loop forever.
    zero = bytearray(rich)
    struct.pack_into("<I", zero, 36, 0)
    assert macho_load_commands(bytes(zero))["commands"] == []
    # Huge cmdsize / ncmds.
    huge = bytearray(rich)
    struct.pack_into("<I", huge, 36, 0xFFFFFFFF)
    struct.pack_into("<I", huge, 16, 0xFFFFFFFF)  # ncmds
    json.dumps(macho_load_commands(bytes(huge)))
    # Fat header claiming many archs at bogus offsets.
    fat = struct.pack(">II", 0xCAFEBABE, 0xFFFFFFFF) + b"\x00" * 64
    assert macho_load_commands(fat)["commands"] == []
    json.dumps(macho_code_signature(fat))


def test_macho_bogus_code_signature():
    data = bytearray(make_macho64())
    sig = macho_code_signature(bytes(data))
    # Corrupt the superblob magic.
    data[sig["offset"]:sig["offset"] + 4] = b"\x00\x00\x00\x00"
    info = macho_code_signature(bytes(data))
    assert info["present"] is True and info["superblob"] is False
    assert info["entitlements"] is None
    # Absurd blob count inside an otherwise valid superblob.
    data = bytearray(make_macho64())
    struct.pack_into(">I", data, sig["offset"] + 8, 0xFFFFFFFF)
    info = macho_code_signature(bytes(data))
    assert info["blob_count"] <= 256
    json.dumps(info)


def test_results_are_json_serialisable():
    for data in (make_rich_elf64(), make_elf32_be()):
        for func in ALL_FUNCS[:4]:
            json.dumps(func(data))
    for data in (make_macho64(), make_macho32_be(),
                 make_fat((0x0100000C, make_macho64()))):
        json.dumps(macho_load_commands(data))
        json.dumps(macho_code_signature(data))


def test_wrong_format_inputs():
    assert elf_symbols(make_macho64())["format"] == "unknown"
    assert macho_load_commands(make_rich_elf64())["format"] == "unknown"
    assert macho_code_signature(make_rich_elf64())["present"] is False


# ------------------------------------------------------------ real binary
def test_real_python_binary_if_present():
    path = "/usr/bin/python3.12"
    if not os.path.exists(path):
        pytest.skip("no /usr/bin/python3.12 on this machine")
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:4] != b"\x7fELF":
        pytest.skip("/usr/bin/python3.12 is not an ELF binary here")
    notes = elf_notes(data)
    assert notes["build_id"] and len(notes["build_id"]) >= 32
    int(notes["build_id"], 16)  # valid hex
    assert notes["abi_tag"]["os"] == "Linux"
    syms = elf_symbols(data)
    assert any(s["name"].startswith("Py") for s in syms["symbols"])
    rel = elf_relocations(data)
    assert rel["total"] > 0
    prop = elf_gnu_property(data)
    assert prop["present"] is True


def test_elf_gnu_property_aarch64_and_x86_used():
    desc = _property("<", 0xC0000000, struct.pack("<I", 0b11), 8)  # BTI|PAC
    data = make_elf(machine=183, sections=[
        {"name": ".note.gnu.property", "type": 7,
         "data": _note("<", "GNU", desc, 5)}])
    info = elf_gnu_property(data)
    assert info["features"] == ["BTI", "PAC"]
    assert info["properties"][0]["type"] == \
        "GNU_PROPERTY_AARCH64_FEATURE_1_AND"
    desc = _property("<", 0xC0010000, struct.pack("<I", 0b01), 8)  # IBT used
    data = make_elf(sections=[
        {"name": ".note.gnu.property", "type": 7,
         "data": _note("<", "GNU", desc, 5)}])
    info = elf_gnu_property(data)
    assert info["ibt"] is True and info["shstk"] is False
    assert info["properties"][0]["type"] == "GNU_PROPERTY_X86_FEATURE_1_USED"
