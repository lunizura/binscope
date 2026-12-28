"""Deeper ELF / Mach-O details beyond :mod:`bintriage.formats`.

Pure functions on ``bytes`` returning plain JSON-serialisable dicts, in the
same style as ``formats.py``.  Every public function degrades gracefully on
malformed or truncated input instead of raising: unknown formats and broken
structures come back as empty results (with an ``error`` note when something
unexpected went wrong).

ELF:    :func:`elf_symbols`, :func:`elf_relocations`, :func:`elf_notes`,
        :func:`elf_gnu_property`
Mach-O: :func:`macho_load_commands`, :func:`macho_code_signature`
        (32/64-bit, little/big endian, and fat/universal binaries; for fat
        files the top-level result describes the first architecture and an
        ``architectures`` list carries every slice).
"""
from __future__ import annotations

import mmap
import struct
import uuid

from .formats import CPU_MACHO, MACHINE_ELF, _cstr

# Sensible caps so a hostile header cannot make us walk forever.  Counts in
# results still report what was seen; ``truncated`` flags a capped list.
MAX_SYMBOLS = 4096
MAX_SYMBOL_SCAN = 262144
MAX_RELOC_SAMPLES = 32
MAX_RELOC_SCAN = 1_000_000  # total entries scanned across all sections
MAX_NOTES = 256
MAX_PROPERTIES = 128
MAX_SECTIONS = 4096
MAX_SEGMENTS = 1024
MAX_COMMANDS = 512
MAX_FAT_ARCHS = 32
MAX_BLOBS = 256
MAX_ENTITLEMENTS_CHARS = 65536


def _as_bytes(data):
    """Accept any bytes-like object, including ``mmap.mmap`` (returned
    unchanged, zero-copy: callers only slice/index/find/unpack_from).
    Other buffer-protocol objects are materialised once; anything else
    degrades to ``b""`` instead of silently discarding a valid mmap.
    """
    if isinstance(data, (bytes, mmap.mmap)):
        return data
    try:
        return memoryview(data).cast("B").tobytes()
    except (TypeError, ValueError):
        return b""


def _clamp(value, default: int, hard_max: int) -> int:
    try:
        value = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(0, min(value, hard_max))


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


# --------------------------------------------------------------------- ELF
_SHT_SYMTAB, _SHT_STRTAB, _SHT_RELA, _SHT_NOTE, _SHT_REL, _SHT_DYNSYM = 2, 3, 4, 7, 9, 11
_PT_NOTE, _PT_GNU_PROPERTY = 4, 0x6474E553

_SYM_TYPES = {0: "notype", 1: "object", 2: "func", 3: "section", 4: "file",
              5: "common", 6: "tls", 10: "ifunc"}
_SYM_BINDS = {0: "local", 1: "global", 2: "weak", 10: "gnu_unique"}
_SYM_VISIBILITY = {0: "default", 1: "internal", 2: "hidden", 3: "protected"}

# Relocation type names for the architectures bintriage users meet most.
# Anything else falls back to "R_<id>" (the numeric id is always included).
_RELOC_NAMES = {
    62: {0: "R_X86_64_NONE", 1: "R_X86_64_64", 2: "R_X86_64_PC32",
         3: "R_X86_64_GOT32", 4: "R_X86_64_PLT32", 5: "R_X86_64_COPY",
         6: "R_X86_64_GLOB_DAT", 7: "R_X86_64_JUMP_SLOT", 8: "R_X86_64_RELATIVE",
         9: "R_X86_64_GOTPCREL", 10: "R_X86_64_32", 11: "R_X86_64_32S",
         16: "R_X86_64_DTPMOD64", 17: "R_X86_64_DTPOFF64", 18: "R_X86_64_TPOFF64",
         19: "R_X86_64_TLSGD", 20: "R_X86_64_TLSLD", 21: "R_X86_64_DTPOFF32",
         22: "R_X86_64_GOTTPOFF", 23: "R_X86_64_TPOFF32", 24: "R_X86_64_PC64",
         32: "R_X86_64_SIZE32", 33: "R_X86_64_SIZE64", 34: "R_X86_64_GOTPC32_TLSDESC",
         35: "R_X86_64_TLSDESC_CALL", 36: "R_X86_64_TLSDESC", 37: "R_X86_64_IRELATIVE",
         38: "R_X86_64_RELATIVE64", 41: "R_X86_64_GOTPCRELX", 42: "R_X86_64_REX_GOTPCRELX"},
    3: {0: "R_386_NONE", 1: "R_386_32", 2: "R_386_PC32", 3: "R_386_GOT32",
        4: "R_386_PLT32", 5: "R_386_COPY", 6: "R_386_GLOB_DAT", 7: "R_386_JMP_SLOT",
        8: "R_386_RELATIVE", 9: "R_386_GOTOFF", 10: "R_386_GOTPC", 11: "R_386_32PLT",
        14: "R_386_TLS_TPOFF", 15: "R_386_TLS_IE", 16: "R_386_TLS_GOTIE",
        17: "R_386_TLS_LE", 18: "R_386_TLS_GD", 19: "R_386_TLS_LDM",
        32: "R_386_TLS_LDO_32", 33: "R_386_TLS_IE_32", 34: "R_386_TLS_LE_32",
        35: "R_386_TLS_DTPMOD32", 36: "R_386_TLS_DTPOFF32", 37: "R_386_TLS_TPOFF32",
        38: "R_386_SIZE32", 41: "R_386_TLS_DESC", 42: "R_386_IRELATIVE",
        43: "R_386_GOT32X"},
    183: {0: "R_AARCH64_NONE", 257: "R_AARCH64_ABS64", 258: "R_AARCH64_ABS32",
          259: "R_AARCH64_ABS16", 260: "R_AARCH64_PREL64", 261: "R_AARCH64_PREL32",
          275: "R_AARCH64_ADR_PREL_PG_HI21", 277: "R_AARCH64_ADD_ABS_LO12_NC",
          282: "R_AARCH64_JUMP26", 283: "R_AARCH64_CALL26", 284: "R_AARCH64_LDST16_ABS_LO12_NC",
          285: "R_AARCH64_LDST32_ABS_LO12_NC", 286: "R_AARCH64_LDST64_ABS_LO12_NC",
          299: "R_AARCH64_MOVW_UABS_G0_NC", 512: "R_AARCH64_LDST128_ABS_LO12_NC",
          1024: "R_AARCH64_COPY", 1025: "R_AARCH64_GLOB_DAT", 1026: "R_AARCH64_JUMP_SLOT",
          1027: "R_AARCH64_RELATIVE", 1028: "R_AARCH64_TLS_DTPMOD",
          1029: "R_AARCH64_TLS_DTPREL", 1030: "R_AARCH64_TLS_TPREL",
          1031: "R_AARCH64_TLSDESC", 1032: "R_AARCH64_IRELATIVE"},
    40: {0: "R_ARM_NONE", 2: "R_ARM_ABS32", 3: "R_ARM_REL32", 20: "R_ARM_COPY",
         21: "R_ARM_GLOB_DAT", 22: "R_ARM_JUMP_SLOT", 23: "R_ARM_RELATIVE",
         25: "R_ARM_GOTPC", 26: "R_ARM_GOT32", 27: "R_ARM_PLT32", 28: "R_ARM_CALL",
         29: "R_ARM_JUMP24", 42: "R_ARM_PREL31", 43: "R_ARM_MOVW_ABS_NC",
         44: "R_ARM_MOVT_ABS", 45: "R_ARM_THM_MOVW_ABS_NC", 46: "R_ARM_THM_MOVT_ABS",
         104: "R_ARM_TLS_DTPMOD32", 105: "R_ARM_TLS_DTPOFF32", 106: "R_ARM_TLS_TPOFF32"},
    243: {0: "R_RISCV_NONE", 1: "R_RISCV_32", 2: "R_RISCV_64", 3: "R_RISCV_RELATIVE",
          4: "R_RISCV_COPY", 5: "R_RISCV_JUMP_SLOT", 6: "R_RISCV_TLS_DTPMOD32",
          7: "R_RISCV_TLS_DTPMOD64", 8: "R_RISCV_TLS_DTPREL32", 9: "R_RISCV_TLS_DTPREL64",
          10: "R_RISCV_TLS_TPREL32", 11: "R_RISCV_TLS_TPREL64", 16: "R_RISCV_BRANCH",
          17: "R_RISCV_JAL", 18: "R_RISCV_CALL", 19: "R_RISCV_CALL_PLT",
          20: "R_RISCV_GOT_HI20", 23: "R_RISCV_PCREL_HI20", 24: "R_RISCV_PCREL_LO12_I",
          25: "R_RISCV_PCREL_LO12_S", 26: "R_RISCV_HI20", 27: "R_RISCV_LO12_I",
          28: "R_RISCV_LO12_S", 51: "R_RISCV_RELAX", 52: "R_RISCV_ALIGN"},
}


def _elf_header(data: bytes) -> dict | None:
    """Parsed ELF header fields, or None if this is not a plausible ELF."""
    if len(data) < 16 or data[:4] != b"\x7fELF":
        return None
    is64 = data[4] == 2
    if data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    endian = "little" if data[5] == 1 else "big"
    e = "<" if endian == "little" else ">"
    if len(data) < (64 if is64 else 52):
        return None
    etype, machine = struct.unpack_from(e + "HH", data, 16)
    if is64:
        entry, phoff, shoff = struct.unpack_from(e + "QQQ", data, 24)
        _eh, phentsize, phnum, shentsize, shnum, shstrndx = \
            struct.unpack_from(e + "HHHHHH", data, 52)
    else:
        entry, phoff, shoff = struct.unpack_from(e + "III", data, 24)
        _eh, phentsize, phnum, shentsize, shnum, shstrndx = \
            struct.unpack_from(e + "HHHHHH", data, 40)
    return {"is64": is64, "bits": 64 if is64 else 32, "endian": endian, "e": e,
            "type": etype, "machine": machine, "entry": entry, "phoff": phoff,
            "shoff": shoff, "phentsize": phentsize, "phnum": phnum,
            "shentsize": shentsize, "shnum": shnum, "shstrndx": shstrndx}


def _elf_section_at(data: bytes, hdr: dict, index: int) -> dict | None:
    is64, e = hdr["is64"], hdr["e"]
    entsize = hdr["shentsize"]
    if not hdr["shoff"] or entsize < (64 if is64 else 40):
        return None
    off = hdr["shoff"] + index * entsize
    if off < 0 or off + (64 if is64 else 40) > len(data):
        return None
    if is64:
        name_i, stype, flags, addr, offset, size, link, info, _al, sent = \
            struct.unpack_from(e + "IIQQQQIIQQ", data, off)
    else:
        name_i, stype, flags, addr, offset, size, link, info, _al, sent = \
            struct.unpack_from(e + "IIIIIIIIII", data, off)
    return {"index": index, "name_i": name_i, "name": "", "type": stype,
            "flags": flags, "vaddr": addr, "offset": offset, "size": size,
            "link": link, "info": info, "entsize": sent}


def _elf_sections(data: bytes, hdr: dict) -> list[dict]:
    shnum, shstrndx = hdr["shnum"], hdr["shstrndx"]
    first = _elf_section_at(data, hdr, 0) if hdr["shoff"] else None
    if first is not None:  # extended numbering lives in section header 0
        if shnum == 0:
            shnum = first["size"]
        if shstrndx == 0xFFFF:  # SHN_XINDEX
            shstrndx = first["link"]
    sections = []
    for i in range(min(shnum, MAX_SECTIONS)):
        sect = _elf_section_at(data, hdr, i)
        if sect is None:
            break
        sections.append(sect)
    if 0 <= shstrndx < len(sections):
        tab = sections[shstrndx]
        for sect in sections:
            sect["name"] = _strtab_str(data, tab, sect["name_i"])
    return sections


def _elf_segments(data: bytes, hdr: dict, sections: list[dict]) -> list[dict]:
    is64, e = hdr["is64"], hdr["e"]
    phnum = hdr["phnum"]
    if phnum == 0xFFFF and sections:  # PN_XNUM: real count in section 0 sh_info
        phnum = sections[0]["info"]
    if not hdr["phoff"] or hdr["phentsize"] < (56 if is64 else 32):
        return []
    segments = []
    for i in range(min(phnum, MAX_SEGMENTS)):
        off = hdr["phoff"] + i * hdr["phentsize"]
        if off + (56 if is64 else 32) > len(data):
            break
        if is64:
            ptype, pflags, poff, vaddr, _pa, filesz, memsz, _al = \
                struct.unpack_from(e + "IIQQQQQQ", data, off)
        else:
            ptype, poff, vaddr, _pa, filesz, memsz, pflags, _al = \
                struct.unpack_from(e + "IIIIIIII", data, off)
        segments.append({"index": i, "type": ptype, "flags": pflags,
                         "offset": poff, "vaddr": vaddr, "size": filesz,
                         "memsz": memsz})
    return segments


def _strtab_str(data: bytes, tab: dict | None, name_i: int) -> str:
    if not tab or name_i < 0 or name_i >= tab["size"]:
        return ""
    start = tab["offset"] + name_i
    if start >= len(data):
        return ""
    limit = min(512, tab["size"] - name_i, len(data) - start)
    return _cstr(data, start, limit)


def _section_bytes(data: bytes, sect: dict) -> bytes:
    start = sect["offset"]
    if start >= len(data) or sect["type"] == 8:  # SHT_NOBITS occupies no file bytes
        return b""
    return data[start:start + min(sect["size"], len(data) - start)]


def _elf_base(hdr: dict | None) -> dict:
    if hdr is None:
        return {"format": "unknown"}
    return {"format": "elf", "arch": MACHINE_ELF.get(hdr["machine"], hdr["machine"]),
            "bits": hdr["bits"], "endian": hdr["endian"]}


def _read_symbol(data: bytes, hdr: dict, tab: dict, strtab: dict | None,
                 index: int) -> dict | None:
    is64, e = hdr["is64"], hdr["e"]
    entsize = tab["entsize"]
    if entsize < (24 if is64 else 16):
        return None
    off = tab["offset"] + index * entsize
    if off + (24 if is64 else 16) > len(data):
        return None
    if is64:
        name_i, info, other, shndx, value, size = \
            struct.unpack_from(e + "IBBHQQ", data, off)
    else:
        name_i, value, size = struct.unpack_from(e + "III", data, off)
        info, other = data[off + 12], data[off + 13]
        shndx = struct.unpack_from(e + "H", data, off + 14)[0]
    return {"name": _strtab_str(data, strtab, name_i),
            "type": _SYM_TYPES.get(info & 0xF, str(info & 0xF)),
            "type_id": info & 0xF,
            "bind": _SYM_BINDS.get(info >> 4, str(info >> 4)),
            "bind_id": info >> 4,
            "visibility": _SYM_VISIBILITY.get(other & 0x3, str(other & 0x3)),
            "size": size, "value": value, "shndx": shndx,
            "defined": shndx != 0, "index": index, "table": tab["name"]}


def elf_symbols(data: bytes, limit: int = MAX_SYMBOLS) -> dict:
    """Symbols from ``.symtab``/``.dynsym`` (matched by section type).

    Returns ``{format, arch, bits, endian, symbols, count, total, truncated,
    tables}``; each symbol has name/type/bind/size/value/shndx/defined plus
    the table it came from.  Unnamed entries (the null symbol, section
    symbols without names) are skipped.  At most ``limit`` symbols are
    returned (hard cap 65536); ``total`` counts every named symbol seen.
    """
    result = {"format": "unknown", "symbols": [], "count": 0, "total": 0,
              "truncated": False, "tables": []}
    try:
        data = _as_bytes(data)
        hdr = _elf_header(data)
        if hdr is None:
            return result
        result.update(_elf_base(hdr))
        limit = _clamp(limit, MAX_SYMBOLS, 65536)
        sections = _elf_sections(data, hdr)
        scanned = 0
        for sect in sections:
            if sect["type"] not in (_SHT_SYMTAB, _SHT_DYNSYM) or not sect["entsize"]:
                continue
            strtab = sections[sect["link"]] if 0 <= sect["link"] < len(sections) else None
            if strtab is None or strtab["type"] != _SHT_STRTAB:
                wanted = ".strtab" if sect["type"] == _SHT_SYMTAB else ".dynstr"
                strtab = next((s for s in sections if s["name"] == wanted), strtab)
            available = max(0, min(sect["size"], len(data) - sect["offset"]))
            entries = available // sect["entsize"] if sect["offset"] < len(data) else 0
            table = {"name": sect["name"] or
                     (".symtab" if sect["type"] == _SHT_SYMTAB else ".dynsym"),
                     "type": sect["type"], "count": entries, "returned": 0}
            result["tables"].append(table)
            for i in range(entries):
                if scanned >= MAX_SYMBOL_SCAN:
                    result["truncated"] = True
                    break
                scanned += 1
                sym = _read_symbol(data, hdr, sect, strtab, i)
                if sym is None or not sym["name"]:
                    continue
                sym["table"] = table["name"]
                result["total"] += 1
                if len(result["symbols"]) < limit:
                    result["symbols"].append(sym)
                    table["returned"] += 1
                else:
                    result["truncated"] = True
        result["count"] = len(result["symbols"])
        return result
    except Exception as exc:  # never raise on malformed input
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["count"] = len(result["symbols"])
        return result


def elf_relocations(data: bytes, sample_limit: int = MAX_RELOC_SAMPLES) -> dict:
    """Relocation summary from ``.rela*``/``.rel*`` sections (by type).

    Returns ``{format, ..., total, by_type, by_type_id, sections, samples}``
    where ``by_type`` counts by architecture-specific name when known
    (x86-64/x86/AArch64/ARM/RISC-V) and samples carry offset, symbol index
    and name (resolved via the linked symbol table when possible), type and,
    for RELA, the addend.
    """
    result = {"format": "unknown", "total": 0, "by_type": {}, "by_type_id": {},
              "sections": [], "samples": [], "truncated": False}
    try:
        data = _as_bytes(data)
        hdr = _elf_header(data)
        if hdr is None:
            return result
        result.update(_elf_base(hdr))
        sample_limit = _clamp(sample_limit, MAX_RELOC_SAMPLES, 4096)
        is64, e = hdr["is64"], hdr["e"]
        names = _RELOC_NAMES.get(hdr["machine"], {})
        sections = _elf_sections(data, hdr)
        scan_budget = MAX_RELOC_SCAN
        for sect in sections:
            if sect["type"] not in (_SHT_RELA, _SHT_REL) or not sect["entsize"]:
                continue
            is_rela = sect["type"] == _SHT_RELA
            min_entry = (24 if is_rela else 16) if is64 else (12 if is_rela else 8)
            if sect["entsize"] < min_entry or sect["offset"] >= len(data):
                continue
            available = max(0, min(sect["size"], len(data) - sect["offset"]))
            entries = available // sect["entsize"]
            result["sections"].append(
                {"name": sect["name"], "kind": "rela" if is_rela else "rel",
                 "count": entries})
            # Overlapping relocation sections could otherwise make us
            # rescan the same bytes thousands of times.
            if entries > scan_budget:
                entries = scan_budget
                result["truncated"] = True
            scan_budget -= entries
            # Symbol table this relocation section refers to (sh_link).
            symtab = sections[sect["link"]] if 0 <= sect["link"] < len(sections) else None
            strtab = None
            if symtab is not None and 0 <= symtab["link"] < len(sections):
                strtab = sections[symtab["link"]]
            for i in range(entries):
                off = sect["offset"] + i * sect["entsize"]
                if is64:
                    r_offset, r_info = struct.unpack_from(e + "QQ", data, off)
                    sym_index, type_id = r_info >> 32, r_info & 0xFFFFFFFF
                    addend = struct.unpack_from(e + "q", data, off + 16)[0] if is_rela else None
                else:
                    r_offset, r_info = struct.unpack_from(e + "II", data, off)
                    sym_index, type_id = r_info >> 8, r_info & 0xFF
                    addend = struct.unpack_from(e + "i", data, off + 8)[0] if is_rela else None
                type_name = names.get(type_id, f"R_{type_id}")
                result["total"] += 1
                result["by_type"][type_name] = result["by_type"].get(type_name, 0) + 1
                key = str(type_id)
                result["by_type_id"][key] = result["by_type_id"].get(key, 0) + 1
                if len(result["samples"]) < sample_limit:
                    sym_name = ""
                    if symtab is not None and sym_index:
                        sym = _read_symbol(data, hdr, symtab, strtab, sym_index)
                        sym_name = sym["name"] if sym else ""
                    result["samples"].append(
                        {"section": sect["name"], "offset": r_offset,
                         "symbol_index": sym_index, "symbol": sym_name,
                         "type": type_name, "type_id": type_id, "addend": addend})
                else:
                    result["truncated"] = True
        return result
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result


def _iter_notes(data: bytes, hdr: dict, sections: list[dict],
                segments: list[dict]) -> list[dict]:
    """Raw notes from SHT_NOTE sections and PT_NOTE/PT_GNU_PROPERTY segments.

    The same note is often reachable both ways; duplicates are dropped by
    absolute file offset, preferring the section source.
    """
    e = hdr["e"]
    ranges: list[tuple[int, int, str]] = []
    for sect in sections:
        if sect["type"] == _SHT_NOTE and sect["size"]:
            ranges.append((sect["offset"], sect["size"],
                           f"section:{sect['name'] or 'note'}"))
    for seg in segments:
        if seg["type"] in (_PT_NOTE, _PT_GNU_PROPERTY) and seg["size"]:
            label = "PT_GNU_PROPERTY" if seg["type"] == _PT_GNU_PROPERTY else "PT_NOTE"
            ranges.append((seg["offset"], seg["size"], f"segment:{label}"))
    notes, seen = [], set()
    for start, size, source in ranges:
        end = min(len(data), start + size)
        pos = start
        while pos + 12 <= end and len(notes) < MAX_NOTES:
            namesz, descsz, ntype = struct.unpack_from(e + "III", data, pos)
            name_off = pos + 12
            desc_off = name_off + _align_up(namesz, 4)
            next_pos = desc_off + _align_up(descsz, 4)
            if namesz > 4096 or descsz > len(data) or desc_off > end or \
                    desc_off + descsz > end or next_pos <= pos:
                break  # malformed note: stop this range, keep what we have
            if pos not in seen:
                seen.add(pos)
                raw_name = data[name_off:name_off + namesz].split(b"\x00")[0]
                notes.append({"name": raw_name.decode("utf-8", "replace"),
                              "type": ntype, "desc": data[desc_off:desc_off + descsz],
                              "desc_offset": desc_off, "offset": pos, "source": source})
            pos = next_pos
    return notes


_NT_GNU = {1: "NT_GNU_ABI_TAG", 2: "NT_GNU_HWCAP", 3: "NT_GNU_BUILD_ID",
           4: "NT_GNU_GOLD_VERSION", 5: "NT_GNU_PROPERTY_TYPE_0"}
_ABI_OS = {0: "Linux", 1: "Hurd", 2: "Solaris", 3: "FreeBSD", 4: "NetBSD",
           5: "Syllable", 6: "NaCl"}


def elf_notes(data: bytes) -> dict:
    """ELF notes from note sections and PT_NOTE segments.

    Returns ``{format, ..., notes, build_id, abi_tag}``.  ``build_id`` is the
    GNU build-id as hex (or None); ``abi_tag`` is ``{os, os_id, major, minor,
    subminor, version}`` (or None).  Each note carries name, type name/id,
    source, a capped ``desc_hex`` preview and, when printable, ``desc_text``.
    """
    result = {"format": "unknown", "notes": [], "build_id": None, "abi_tag": None}
    try:
        data = _as_bytes(data)
        hdr = _elf_header(data)
        if hdr is None:
            return result
        result.update(_elf_base(hdr))
        sections = _elf_sections(data, hdr)
        segments = _elf_segments(data, hdr, sections)
        for note in _iter_notes(data, hdr, sections, segments):
            desc = note["desc"]
            entry = {"name": note["name"], "type_id": note["type"],
                     "type": _NT_GNU.get(note["type"], str(note["type"]))
                     if note["name"] == "GNU" else str(note["type"]),
                     "desc_size": len(desc), "offset": note["offset"],
                     "source": note["source"], "desc_hex": desc[:64].hex()}
            text = desc.rstrip(b"\x00")
            if text and all(32 <= b < 127 or b in (9, 10, 13) for b in text[:512]):
                entry["desc_text"] = text[:512].decode("utf-8", "replace")
            if note["name"] == "GNU" and note["type"] == 3 and desc:
                entry["build_id"] = desc.hex()
                if result["build_id"] is None:
                    result["build_id"] = desc.hex()
            if note["name"] == "GNU" and note["type"] == 1 and len(desc) >= 16:
                os_id, major, minor, sub = struct.unpack_from(hdr["e"] + "IIII", desc, 0)
                abi = {"os": _ABI_OS.get(os_id, str(os_id)), "os_id": os_id,
                       "major": major, "minor": minor, "subminor": sub,
                       "version": f"{major}.{minor}.{sub}"}
                entry["abi_tag"] = abi
                if result["abi_tag"] is None:
                    result["abi_tag"] = abi
            result["notes"].append(entry)
        result["count"] = len(result["notes"])
        return result
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["count"] = len(result["notes"])
        return result


# GNU property types (see elf.h / gABI processor supplements).  The x86
# FEATURE_1_USED/NEEDED ids follow the same layout as the ISA_1 pair.
_GNU_PROPERTIES = {
    1: "GNU_PROPERTY_STACK_SIZE",
    2: "GNU_PROPERTY_NO_COPY_ON_PROTECTED",
    0xB0008000: "GNU_PROPERTY_1_NEEDED",
    0xC0000000: "GNU_PROPERTY_AARCH64_FEATURE_1_AND",
    0xC0000002: "GNU_PROPERTY_X86_FEATURE_1_AND",
    0xC0008000: "GNU_PROPERTY_X86_FEATURE_1_NEEDED",
    0xC0008002: "GNU_PROPERTY_X86_ISA_1_NEEDED",
    0xC0010000: "GNU_PROPERTY_X86_FEATURE_1_USED",
    0xC0010002: "GNU_PROPERTY_X86_ISA_1_USED",
}
_X86_FEATURE_1 = {0: "IBT", 1: "SHSTK"}
_X86_ISA_1 = {0: "x86-64-baseline", 1: "x86-64-v2", 2: "x86-64-v3", 3: "x86-64-v4"}
_AARCH64_FEATURE_1 = {0: "BTI", 1: "PAC"}


def _property_features(hdr: dict, ptype: int, value: int | None) -> list[str]:
    if value is None:
        return []
    machine = hdr["machine"]
    if ptype in (0xC0000002, 0xC0008000, 0xC0010000) and machine in (3, 62, 0):
        table = _X86_FEATURE_1
    elif ptype in (0xC0008002, 0xC0010002) and machine in (3, 62, 0):
        table = _X86_ISA_1
    elif ptype == 0xC0000000 and machine == 183:
        table = _AARCH64_FEATURE_1
    elif ptype == 0xB0008000:
        table = {0: "indirect_extern_access"}
    else:
        return []
    return [name for bit, name in sorted(table.items()) if value & (1 << bit)]


def elf_gnu_property(data: bytes) -> dict:
    """GNU_PROPERTY features from ``.note.gnu.property`` / PT_GNU_PROPERTY.

    Best-effort decoding of the common properties: x86 feature-1 (IBT/SHSTK)
    and ISA-1 (baseline/v2/v3/v4) used/needed/and, AArch64 BTI/PAC, stack
    size and no-copy-on-protected.  Returns ``{format, ..., present,
    properties, features, ibt, shstk, stack_size}`` where ``features`` is the
    sorted union of decoded feature names across all properties.
    """
    result = {"format": "unknown", "present": False, "properties": [],
              "features": [], "ibt": False, "shstk": False, "stack_size": None}
    try:
        data = _as_bytes(data)
        hdr = _elf_header(data)
        if hdr is None:
            return result
        result.update(_elf_base(hdr))
        sections = _elf_sections(data, hdr)
        segments = _elf_segments(data, hdr, sections)
        align = 8 if hdr["is64"] else 4
        features: set[str] = set()
        for note in _iter_notes(data, hdr, sections, segments):
            if note["name"] != "GNU" or note["type"] != 5:
                continue
            desc, pos = note["desc"], 0
            while pos + 8 <= len(desc) and len(result["properties"]) < MAX_PROPERTIES:
                ptype, datasz = struct.unpack_from(hdr["e"] + "II", desc, pos)
                value_off = pos + 8
                if datasz > len(desc) - value_off:
                    break
                raw = desc[value_off:value_off + datasz]
                value = None
                if datasz == 4:
                    value = struct.unpack(hdr["e"] + "I", raw)[0]
                elif datasz == 8:
                    value = struct.unpack(hdr["e"] + "Q", raw)[0]
                elif datasz == 0:
                    value = 0
                feats = _property_features(hdr, ptype, value)
                features.update(feats)
                name = _GNU_PROPERTIES.get(ptype, f"GNU_PROPERTY_{ptype:#x}")
                if ptype == 0xC0000000 and hdr["machine"] != 183:
                    name = f"GNU_PROPERTY_{ptype:#x}"  # arch-specific range
                result["properties"].append(
                    {"type": name, "type_id": ptype, "data_size": datasz,
                     "value": value, "features": feats, "source": note["source"]})
                if ptype == 1 and value is not None:
                    result["stack_size"] = value
                pos = value_off + _align_up(datasz, align)
        result["present"] = bool(result["properties"])
        result["features"] = sorted(features)
        result["ibt"] = "IBT" in features
        result["shstk"] = "SHSTK" in features
        return result
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result


# ------------------------------------------------------------------- Mach-O
_LC_REQ_DYLD = 0x80000000
_LC_NAMES = {
    0x1: "LC_SEGMENT", 0x2: "LC_SYMTAB", 0x3: "LC_SYMSEG", 0x4: "LC_THREAD",
    0x5: "LC_UNIXTHREAD", 0x6: "LC_LOADFVMLIB", 0x7: "LC_IDFVMLIB",
    0x8: "LC_IDENT", 0x9: "LC_FVMFILE", 0xA: "LC_PREPAGE", 0xB: "LC_DYSYMTAB",
    0xC: "LC_LOAD_DYLIB", 0xD: "LC_ID_DYLIB", 0xE: "LC_LOAD_DYLINKER",
    0xF: "LC_ID_DYLINKER", 0x10: "LC_PREBOUND_DYLIB", 0x11: "LC_ROUTINES",
    0x12: "LC_SUB_FRAMEWORK", 0x13: "LC_SUB_UMBRELLA", 0x14: "LC_SUB_CLIENT",
    0x15: "LC_SUB_LIBRARY", 0x16: "LC_TWOLEVEL_HINTS", 0x17: "LC_PREBIND_CKSUM",
    0x18: "LC_LOAD_WEAK_DYLIB", 0x19: "LC_SEGMENT_64", 0x1A: "LC_ROUTINES_64",
    0x1B: "LC_UUID", 0x1C: "LC_RPATH", 0x1D: "LC_CODE_SIGNATURE",
    0x1E: "LC_SEGMENT_SPLIT_INFO", 0x1F: "LC_REEXPORT_DYLIB",
    0x20: "LC_LAZY_LOAD_DYLIB", 0x21: "LC_ENCRYPTION_INFO", 0x22: "LC_DYLD_INFO",
    0x23: "LC_LOAD_UPWARD_DYLIB", 0x24: "LC_VERSION_MIN_MACOSX",
    0x25: "LC_VERSION_MIN_IPHONEOS", 0x26: "LC_FUNCTION_STARTS",
    0x27: "LC_DYLD_ENVIRONMENT", 0x28: "LC_MAIN", 0x29: "LC_DATA_IN_CODE",
    0x2A: "LC_SOURCE_VERSION", 0x2B: "LC_DYLIB_CODE_SIGN_DRS",
    0x2C: "LC_ENCRYPTION_INFO_64", 0x2D: "LC_LINKER_OPTION",
    0x2E: "LC_LINKER_OPTIMIZATION_HINT", 0x2F: "LC_VERSION_MIN_TVOS",
    0x30: "LC_VERSION_MIN_WATCHOS", 0x31: "LC_NOTE", 0x32: "LC_BUILD_VERSION",
    0x33: "LC_DYLD_EXPORTS_TRIE", 0x34: "LC_DYLD_CHAINED_FIXUPS",
    0x35: "LC_FILESET_ENTRY", 0x36: "LC_ATOM_INFO",
}
# LC_DYLD_INFO_ONLY is LC_DYLD_INFO with the req-dyld bit set.
_DYLIB_CMDS = {0xC, 0xD, 0x18, 0x1F, 0x20, 0x23}
_STRING_CMDS = {0xE: "path", 0xF: "path", 0x12: "path", 0x13: "path",
                0x14: "path", 0x15: "path", 0x1C: "path", 0x27: "path"}
_LINKEDIT_CMDS = {0x1D, 0x1E, 0x26, 0x29, 0x2B, 0x2E, 0x33, 0x34}
_VERSION_MIN_CMDS = {0x24, 0x25, 0x2F, 0x30}
_PLATFORMS = {1: "macos", 2: "ios", 3: "tvos", 4: "watchos", 5: "bridgeos",
              6: "mac-catalyst", 7: "ios-simulator", 8: "tvos-simulator",
              9: "watchos-simulator", 10: "driverkit", 11: "visionos",
              12: "visionos-simulator"}


def _macho_slices(data: bytes) -> list[dict]:
    """Architecture slices: one for a thin file, N for a fat/universal file."""
    magic = data[:4]
    fat_magics = {b"\xca\xfe\xba\xbe": (">", False), b"\xbe\xba\xfe\xca": ("<", False),
                  b"\xca\xfe\xba\xbf": (">", True), b"\xbf\xba\xfe\xca": ("<", True)}
    if magic in fat_magics:
        e, is64 = fat_magics[magic]
        if len(data) < 8:
            return []
        narch = struct.unpack_from(e + "I", data, 4)[0]
        entry_size = 32 if is64 else 20
        slices = []
        for i in range(min(narch, MAX_FAT_ARCHS)):
            off = 8 + i * entry_size
            if off + entry_size > len(data):
                break
            if is64:
                cpu, sub, offset, size = struct.unpack_from(e + "IIQQ", data, off)
            else:
                cpu, sub, offset, size = struct.unpack_from(e + "IIII", data, off)
            if offset >= len(data):
                continue
            slices.append({"cpu_type": cpu, "cpu_subtype": sub,
                           "arch": CPU_MACHO.get(cpu, hex(cpu)),
                           "offset": offset, "size": min(size, len(data) - offset)})
        return slices
    if magic in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                 b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return [{"cpu_type": None, "cpu_subtype": None, "arch": None,
                 "offset": 0, "size": len(data)}]
    return []


def _macho_header(data: bytes, sl: dict) -> dict | None:
    base, end = sl["offset"], sl["offset"] + sl["size"]
    magic = data[base:base + 4]
    if magic not in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                     b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return None
    is64 = magic in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
    endian = "little" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else "big"
    e = "<" if endian == "little" else ">"
    header_size = 32 if is64 else 28
    if base + header_size > end:
        return None
    cpu, sub, filetype, ncmds, sizeofcmds, flags = \
        struct.unpack_from(e + "IIIIII", data, base + 4)
    return {"is64": is64, "bits": 64 if is64 else 32, "endian": endian, "e": e,
            "cpu_type": cpu, "cpu_subtype": sub,
            "arch": CPU_MACHO.get(cpu, hex(cpu)), "filetype": filetype,
            "ncmds": ncmds, "sizeofcmds": sizeofcmds, "flags": flags,
            "header_size": header_size, "base": base, "end": end}


def _fmt_version(value: int) -> str:
    return f"{value >> 16}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def _lc_str(data: bytes, cmd_off: int, cmdsize: int, e: str,
            field_off: int = 8) -> str:
    """An lc_str string: uint32 offset from the start of the command."""
    if cmd_off + field_off + 4 > len(data):
        return ""
    str_off = struct.unpack_from(e + "I", data, cmd_off + field_off)[0]
    if str_off >= cmdsize:
        return ""
    return _cstr(data, cmd_off + str_off, cmdsize - str_off)


def _parse_load_command(data: bytes, hdr: dict, off: int, cmd: int,
                        cmdsize: int, index: int) -> dict:
    e, base_cmd = hdr["e"], cmd & ~_LC_REQ_DYLD
    name = _LC_NAMES.get(base_cmd, f"LC_{base_cmd:#x}")
    if base_cmd == 0x22 and cmd & _LC_REQ_DYLD:
        name = "LC_DYLD_INFO_ONLY"
    entry = {"index": index, "cmd": cmd, "name": name, "cmdsize": cmdsize,
             "offset": off - hdr["base"], "req_dyld": bool(cmd & _LC_REQ_DYLD)}
    avail = max(0, min(cmdsize, len(data) - off, hdr["end"] - off))

    def u32(at: int) -> int:
        return struct.unpack_from(e + "I", data, off + at)[0] if avail >= at + 4 else 0

    def u64(at: int) -> int:
        return struct.unpack_from(e + "Q", data, off + at)[0] if avail >= at + 8 else 0

    if base_cmd in (0x1, 0x19):  # LC_SEGMENT / LC_SEGMENT_64
        seg64 = base_cmd == 0x19
        entry["segment"] = data[off + 8:off + min(24, avail)].split(b"\x00")[0].decode("utf-8", "replace")
        if seg64:
            entry.update(vmaddr=u64(24), vmsize=u64(32), fileoff=u64(40),
                         filesize=u64(48), maxprot=u32(56), initprot=u32(60),
                         nsects=u32(64), flags=u32(68))
            sect_off, sect_size = off + 72, 80
        else:
            entry.update(vmaddr=u32(24), vmsize=u32(28), fileoff=u32(32),
                         filesize=u32(36), maxprot=u32(40), initprot=u32(44),
                         nsects=u32(48), flags=u32(52))
            sect_off, sect_size = off + 56, 68
        sections = []
        for i in range(min(entry["nsects"], 256)):
            so = sect_off + i * sect_size
            if so + sect_size > off + avail:
                break
            sname = data[so:so + 16].split(b"\x00")[0].decode("utf-8", "replace")
            segname = data[so + 16:so + 32].split(b"\x00")[0].decode("utf-8", "replace")
            if seg64:
                addr, size = struct.unpack_from(e + "QQ", data, so + 32)
                offset = struct.unpack_from(e + "I", data, so + 48)[0]
                sflags = struct.unpack_from(e + "I", data, so + 64)[0]
            else:
                addr, size, offset = struct.unpack_from(e + "III", data, so + 32)
                sflags = struct.unpack_from(e + "I", data, so + 52)[0]
            sections.append({"name": sname, "segment": segname, "addr": addr,
                             "size": size, "offset": offset, "flags": sflags})
        entry["sections"] = sections
    elif base_cmd in _DYLIB_CMDS:
        entry["path"] = _lc_str(data, off, avail, e)
        entry["timestamp"] = u32(12)
        entry["current_version"] = _fmt_version(u32(16))
        entry["compatibility_version"] = _fmt_version(u32(20))
    elif base_cmd in _STRING_CMDS:
        entry[_STRING_CMDS[base_cmd]] = _lc_str(data, off, avail, e)
    elif base_cmd == 0x1B and avail >= 24:  # LC_UUID
        entry["uuid"] = str(uuid.UUID(bytes=data[off + 8:off + 24]))
    elif base_cmd == 0x28:  # LC_MAIN
        entry["entryoff"] = u64(8)
        entry["stacksize"] = u64(16)
    elif base_cmd in (0x21, 0x2C):  # LC_ENCRYPTION_INFO(_64)
        entry.update(cryptoff=u32(8), cryptsize=u32(12), cryptid=u32(16),
                     encrypted=u32(16) != 0)
    elif base_cmd in _LINKEDIT_CMDS:  # linkedit_data_command
        entry.update(dataoff=u32(8), datasize=u32(12))
    elif base_cmd == 0x2:  # LC_SYMTAB
        entry.update(symoff=u32(8), nsyms=u32(12), stroff=u32(16), strsize=u32(20))
    elif base_cmd == 0xB:  # LC_DYSYMTAB: 18 uint32 fields
        fields = ["ilocalsym", "nlocalsym", "iextdefsym", "nextdefsym",
                  "iundefsym", "nundefsym", "tocoff", "ntoc", "modtaboff",
                  "nmodtab", "extrefsymoff", "nextrefsyms", "indirectsymoff",
                  "nindirectsyms", "extreloff", "nextrel", "locreloff", "nlocrel"]
        for i, field in enumerate(fields):
            entry[field] = u32(8 + i * 4)
    elif base_cmd in _VERSION_MIN_CMDS:
        entry["version"] = _fmt_version(u32(8))
        entry["sdk"] = _fmt_version(u32(12))
    elif base_cmd == 0x2A:  # LC_SOURCE_VERSION: 24.10.10.10.10 packed
        packed = u64(8)
        parts = [packed >> 40, (packed >> 30) & 0x3FF, (packed >> 20) & 0x3FF,
                 (packed >> 10) & 0x3FF, packed & 0x3FF]
        while len(parts) > 1 and parts[-1] == 0:
            parts.pop()
        entry["version"] = ".".join(str(p) for p in parts)
    elif base_cmd == 0x32:  # LC_BUILD_VERSION
        entry["platform"] = _PLATFORMS.get(u32(8), u32(8))
        entry["minos"] = _fmt_version(u32(12))
        entry["sdk"] = _fmt_version(u32(16))
        entry["ntools"] = u32(20)
        entry["tools"] = [{"tool": u32(24 + i * 8),
                           "version": _fmt_version(u32(28 + i * 8))}
                          for i in range(min(entry["ntools"], 64))
                          if avail >= 32 + i * 8]
    elif base_cmd == 0x31:  # LC_NOTE
        entry["data_owner"] = data[off + 8:off + min(24, avail)].split(b"\x00")[0] \
            .decode("utf-8", "replace")
        entry["data_offset"] = u64(24)
        entry["data_size"] = u64(32)
    elif base_cmd == 0x2D:  # LC_LINKER_OPTION
        entry["count"] = u32(8)
        strings, pos = [], off + 12
        limit = off + avail
        while len(strings) < min(entry["count"], 256) and pos < limit:
            text = _cstr(data, pos, limit - pos)
            strings.append(text)
            pos += len(text.encode("utf-8", "replace")) + 1
        entry["strings"] = strings
    elif base_cmd == 0x10:  # LC_PREBOUND_DYLIB
        entry["path"] = _lc_str(data, off, avail, e)
        entry["nmodules"] = u32(12)
    elif base_cmd == 0x16:  # LC_TWOLEVEL_HINTS
        entry.update(offset=u32(8), nhints=u32(12))
    elif base_cmd == 0x17:  # LC_PREBIND_CKSUM
        entry["cksum"] = u32(8)
    elif base_cmd in (0x11, 0x1A):  # LC_ROUTINES(_64)
        if base_cmd == 0x1A:
            entry.update(init_address=u64(8), init_module=u64(16))
        else:
            entry.update(init_address=u32(8), init_module=u32(12))
    elif base_cmd in (0x4, 0x5):  # LC_THREAD / LC_UNIXTHREAD
        entry.update(flavor=u32(8), count=u32(12))
    elif base_cmd == 0x35:  # LC_FILESET_ENTRY
        entry.update(vmaddr=u64(8), fileoff=u64(16),
                     entry_id=_lc_str(data, off, avail, e, field_off=24))
    elif base_cmd in (0x22,):  # LC_DYLD_INFO(_ONLY): rebase/bind/export ranges
        fields = ["rebase_off", "rebase_size", "bind_off", "bind_size",
                  "weak_bind_off", "weak_bind_size", "lazy_bind_off",
                  "lazy_bind_size", "export_off", "export_size"]
        for i, field in enumerate(fields):
            entry[field] = u32(8 + i * 4)
    return entry


def _slice_commands(data: bytes, sl: dict) -> dict:
    hdr = _macho_header(data, sl)
    if hdr is None:
        return {"arch": sl.get("arch"), "offset": sl["offset"], "size": sl["size"],
                "commands": [], "error": "truncated or invalid Mach-O header"}
    commands = []
    total_sections = 0
    off = hdr["base"] + hdr["header_size"]
    cmds_end = min(hdr["end"], off + hdr["sizeofcmds"]) if hdr["sizeofcmds"] else hdr["end"]
    for i in range(min(hdr["ncmds"], MAX_COMMANDS)):
        if off + 8 > cmds_end or off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(hdr["e"] + "II", data, off)
        if cmdsize < 8:
            break
        entry = _parse_load_command(data, hdr, off, cmd, cmdsize, i)
        if "sections" in entry:
            # 512 segment commands x 256 sections would otherwise
            # materialise 131k section dicts per slice.
            keep = max(0, 8192 - total_sections)
            entry["sections"] = entry["sections"][:keep]
            total_sections += len(entry["sections"])
        commands.append(entry)
        if cmdsize > cmds_end - off:
            break
        off += cmdsize
    return {"arch": hdr["arch"], "cpu_type": hdr["cpu_type"], "bits": hdr["bits"],
            "endian": hdr["endian"], "filetype": hdr["filetype"],
            "flags": hdr["flags"], "offset": sl["offset"], "size": sl["size"],
            "ncmds": hdr["ncmds"], "sizeofcmds": hdr["sizeofcmds"],
            "commands": commands}


def macho_load_commands(data: bytes) -> dict:
    """Detailed Mach-O load commands.

    Returns ``{format, fat, arch, bits, endian, commands, architectures}``.
    Each command has index/cmd/name/cmdsize/offset/req_dyld plus key fields
    for its type: segment name/vmaddr/fileoff/sections, dylib path and
    versions, uuid, LC_MAIN entryoff, encryption info, linkedit data ranges
    (including LC_CODE_SIGNATURE dataoff/datasize), versions, and more.
    For fat files ``commands`` describes the first architecture and
    ``architectures`` lists every slice with its own commands.
    """
    result = {"format": "unknown", "fat": False, "commands": [], "architectures": []}
    try:
        data = _as_bytes(data)
        slices = _macho_slices(data)
        if not slices:
            return result
        result["format"] = "macho"
        result["fat"] = len(slices) > 1 or data[:4] in (
            b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
            b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")
        result["architectures"] = [_slice_commands(data, sl) for sl in slices]
        first = result["architectures"][0]
        for key in ("arch", "bits", "endian", "filetype", "flags", "commands"):
            if key in first:
                result[key] = first[key]
        return result
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result


# Code-signature superblob (all fields big-endian regardless of host arch).
_CSMAGIC = {0xFADE0C00: "CSMAGIC_REQUIREMENT", 0xFADE0C01: "CSMAGIC_REQUIREMENTS",
            0xFADE0C02: "CSMAGIC_CODEDIRECTORY", 0xFADE0B01: "CSMAGIC_BLOBWRAPPER",
            0xFADE0B02: "CSMAGIC_EMBEDDED_SIGNATURE_OLD",
            0xFADE0CC0: "CSMAGIC_EMBEDDED_SIGNATURE",
            0xFADE0CC1: "CSMAGIC_DETACHED_SIGNATURE",
            0xFADE7171: "CSMAGIC_ENTITLEMENTS",
            0xFADE7172: "CSMAGIC_DER_ENTITLEMENTS",
            0xFADE8181: "CSMAGIC_LAUNCH_CONSTRAINT",
            0xFADE8182: "CSMAGIC_LAUNCH_CONSTRAINT_SELF"}
_CSSLOT = {0: "CodeDirectory", 1: "InfoSlot", 2: "Requirements", 3: "ResourceDir",
           4: "ApplicationSpecific", 5: "Entitlements", 6: "RepSpecificSlot",
           7: "DEREntitlements", 0x1000: "AlternateCodeDirectory",
           0x10000: "SignatureSlot"}


def _slice_code_signature(data: bytes, sl: dict) -> dict:
    result = {"arch": sl.get("arch"), "offset": None, "size": 0,
              "present": False, "valid": False, "superblob": False,
              "blob_count": 0, "blobs": [], "entitlements_present": False,
              "entitlements": None, "der_entitlements_present": False}
    info = _slice_commands(data, sl)
    result["arch"] = info.get("arch", result["arch"])
    cmd = next((c for c in info["commands"] if c["name"] == "LC_CODE_SIGNATURE"), None)
    if cmd is None:
        return result
    dataoff, datasize = cmd.get("dataoff", 0), cmd.get("datasize", 0)
    result.update(present=True, offset=sl["offset"] + dataoff, size=datasize,
                  arch_offset=dataoff)
    start = sl["offset"] + dataoff
    end = min(len(data), start + datasize, sl["offset"] + sl["size"])
    if datasize < 12 or start + 12 > end:
        return result
    magic, length, count = struct.unpack_from(">III", data, start)
    if magic not in (0xFADE0CC0, 0xFADE0CC1, 0xFADE0B02):
        return result
    result["superblob"] = True
    result["valid"] = 12 <= length <= datasize
    blob_end = min(end, start + length) if length >= 12 else end
    result["blob_count"] = min(count, MAX_BLOBS)
    for i in range(result["blob_count"]):
        idx_off = start + 12 + i * 8
        if idx_off + 8 > blob_end:
            break
        slot, blob_rel = struct.unpack_from(">II", data, idx_off)
        blob_off = start + blob_rel
        blob = {"type_id": slot, "type": _CSSLOT.get(slot, f"slot_{slot}"),
                "offset": blob_off, "length": 0, "magic": None, "magic_hex": None}
        if blob_off + 8 <= blob_end:
            bmagic, blength = struct.unpack_from(">II", data, blob_off)
            blob.update(magic=_CSMAGIC.get(bmagic, f"{bmagic:#x}"),
                        magic_hex=f"{bmagic:#010x}",
                        length=blength if 8 <= blength <= blob_end - blob_off else 0)
            if bmagic == 0xFADE7171 or slot == 5:
                result["entitlements_present"] = True
                if blob["length"] > 8:
                    raw = data[blob_off + 8:blob_off + blob["length"]]
                    text = raw.decode("utf-8", "replace")
                    result["entitlements"] = text[:MAX_ENTITLEMENTS_CHARS]
                    result["entitlements_truncated"] = \
                        len(text) > MAX_ENTITLEMENTS_CHARS
            if bmagic == 0xFADE7172 or slot == 7:
                result["der_entitlements_present"] = True
        result["blobs"].append(blob)
    result["blob_count"] = len(result["blobs"])
    return result


def macho_code_signature(data: bytes) -> dict:
    """Mach-O code signature (LC_CODE_SIGNATURE superblob) summary.

    Returns ``{format, fat, present, valid, offset, size, superblob,
    blob_count, blobs, entitlements_present, entitlements,
    der_entitlements_present, architectures}``.  ``offset`` is absolute in
    ``data`` (``arch_offset`` is slice-relative, for fat files).  The
    entitlements XML plist text is extracted when an entitlements blob is
    present.  For fat files the top level describes the first architecture.
    """
    result = {"format": "unknown", "fat": False, "present": False, "valid": False,
              "offset": None, "size": 0, "superblob": False, "blob_count": 0,
              "blobs": [], "entitlements_present": False, "entitlements": None,
              "der_entitlements_present": False, "architectures": []}
    try:
        data = _as_bytes(data)
        slices = _macho_slices(data)
        if not slices:
            return result
        result["format"] = "macho"
        result["fat"] = len(slices) > 1 or data[:4] in (
            b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
            b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")
        result["architectures"] = [_slice_code_signature(data, sl) for sl in slices]
        if result["architectures"]:
            keep = result["architectures"]
            result.update(keep[0])
            result["architectures"] = keep
            result["format"] = "macho"
            result["fat"] = len(slices) > 1 or data[:4] in (
                b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")
        return result
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result


__all__ = ["elf_symbols", "elf_relocations", "elf_notes", "elf_gnu_property",
           "macho_load_commands", "macho_code_signature"]
