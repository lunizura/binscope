"""Pure-stdlib PE / ELF / Mach-O parsers.

Every parser returns a plain dict so results serialise straight to JSON.
Unknown or truncated files degrade gracefully instead of raising.
"""
from __future__ import annotations

import struct

MACHINE_PE = {0x014c: "x86", 0x8664: "x86-64", 0x01c0: "ARM", 0xaa64: "ARM64",
              0x0200: "IA64", 0x01f0: "PowerPC", 0x5032: "RISC-V32", 0x5064: "RISC-V64"}
MACHINE_ELF = {3: "x86", 62: "x86-64", 40: "ARM", 183: "ARM64", 243: "RISC-V",
               8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 2: "SPARC", 75: "VAX"}
CPU_MACHO = {7: "x86", 0x01000007: "x86-64", 12: "ARM", 0x0100000C: "ARM64",
             18: "PowerPC", 0x01000012: "PowerPC64"}
SUBSYSTEM = {1: "native", 2: "windows-gui", 3: "windows-console", 9: "windows-ce-gui",
             10: "efi-application", 14: "xbox"}


def _cstr(data: bytes, off: int, limit: int = 512) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end < 0:
        end = min(len(data), off + limit)
    return data[off:end].decode("utf-8", "replace")


def detect(data: bytes) -> str:
    if data[:2] == b"MZ":
        return "pe"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
                    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        return "macho"
    return "unknown"


def parse(data: bytes) -> dict:
    fmt = detect(data)
    try:
        if fmt == "pe":
            return parse_pe(data)
        if fmt == "elf":
            return parse_elf(data)
        if fmt == "macho":
            return parse_macho(data)
    except (struct.error, IndexError, OverflowError) as exc:  # truncated file
        return {"format": fmt, "error": f"truncated or malformed: {exc}",
                "sections": [], "imports": [], "exports": []}
    return {"format": "unknown", "sections": [], "imports": [], "exports": []}


# ---------------------------------------------------------------- PE
def parse_pe(data: bytes) -> dict:
    if len(data) < 0x40:
        raise struct.error("file too small for DOS header")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return {"format": "pe", "error": "MZ stub without PE signature (DOS executable?)",
                "sections": [], "imports": [], "exports": []}
    coff = pe_off + 4
    machine, nsect, timestamp, _sym, _nsym, opt_size, characteristics = \
        struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    is64 = magic == 0x20B
    entry = struct.unpack_from("<I", data, opt + 16)[0]
    image_base = struct.unpack_from("<Q" if is64 else "<I", data, opt + (24 if is64 else 28))[0]
    subsystem = struct.unpack_from("<H", data, opt + (108 if is64 else 92))[0]
    dll_chars = struct.unpack_from("<H", data, opt + (110 if is64 else 94))[0]
    n_dirs_off = opt + (108 if is64 else 92) + 4
    n_dirs = struct.unpack_from("<I", data, n_dirs_off)[0] if opt_size else 0
    dirs = []
    for i in range(min(n_dirs, 16)):
        rva, size = struct.unpack_from("<II", data, n_dirs_off + 4 + i * 8)
        dirs.append((rva, size))

    sections = []
    sect_off = opt + opt_size
    for i in range(nsect):
        off = sect_off + i * 40
        name = data[off:off + 8].split(b"\x00")[0].decode("utf-8", "replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        flags = struct.unpack_from("<I", data, off + 36)[0]
        sections.append({"name": name, "offset": raw_ptr, "size": raw_size,
                         "vaddr": vaddr, "vsize": vsize,
                         "flags": _pe_section_flags(flags)})

    def rva_to_off(rva: int) -> int | None:
        for s in sections:
            span = max(s["vsize"], s["size"])
            if s["vaddr"] <= rva < s["vaddr"] + span:
                return s["offset"] + (rva - s["vaddr"])
        return rva if rva < len(data) else None

    imports: list[dict] = []
    if len(dirs) > 1 and dirs[1][0]:
        desc = rva_to_off(dirs[1][0])
        while desc is not None and desc + 20 <= len(data):
            oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, desc)
            if oft == name_rva == ft == 0:
                break
            dll = _cstr(data, rva_to_off(name_rva) or 0)
            funcs = []
            thunk = rva_to_off(oft or ft)
            step = 8 if is64 else 4
            fmt = "<Q" if is64 else "<I"
            ordinal_flag = 1 << (63 if is64 else 31)
            while thunk is not None and thunk + step <= len(data):
                val = struct.unpack_from(fmt, data, thunk)[0]
                if val == 0:
                    break
                if val & ordinal_flag:
                    funcs.append(f"ord{val & 0xFFFF}")
                else:
                    noff = rva_to_off(val & 0x7FFFFFFF)
                    funcs.append(_cstr(data, (noff or 0) + 2))
                thunk += step
                if len(funcs) > 4096:
                    break
            imports.append({"library": dll, "functions": funcs})
            desc += 20
            if len(imports) > 512:
                break

    exports: list[str] = []
    if dirs and dirs[0][0]:
        eoff = rva_to_off(dirs[0][0])
        if eoff is not None and eoff + 40 <= len(data):
            n_names = struct.unpack_from("<I", data, eoff + 24)[0]
            names_rva = struct.unpack_from("<I", data, eoff + 32)[0]
            noff = rva_to_off(names_rva)
            for i in range(min(n_names, 8192)):
                if noff is None or noff + i * 4 + 4 > len(data):
                    break
                rva = struct.unpack_from("<I", data, noff + i * 4)[0]
                exports.append(_cstr(data, rva_to_off(rva) or 0))

    dir_names = ["export", "import", "resource", "exception", "certificate",
                 "relocation", "debug", "architecture", "global_ptr", "tls",
                 "load_config", "bound_import", "iat", "delay_import", "clr"]
    present = [dir_names[i] for i, (rva, _s) in enumerate(dirs[:15]) if rva]
    return {
        "format": "pe", "arch": MACHINE_PE.get(machine, hex(machine)),
        "bits": 64 if is64 else 32, "endian": "little",
        "entry_point": entry, "image_base": image_base,
        "timestamp": timestamp, "subsystem": SUBSYSTEM.get(subsystem, subsystem),
        "is_dll": bool(characteristics & 0x2000),
        "mitigations": {"aslr": bool(dll_chars & 0x0040), "dep": bool(dll_chars & 0x0100),
                        "cfg": bool(dll_chars & 0x4000), "seh": not bool(dll_chars & 0x0400)},
        "directories": present, "sections": sections,
        "imports": imports, "exports": exports,
    }


def _pe_section_flags(flags: int) -> str:
    out = ""
    if flags & 0x40000000:
        out += "r"
    if flags & 0x80000000:
        out += "w"
    if flags & 0x20000000:
        out += "x"
    return out or "-"


# ---------------------------------------------------------------- ELF
def parse_elf(data: bytes) -> dict:
    if len(data) < 16:
        raise struct.error("file too small for ELF header")
    is64 = data[4] == 2
    endian = "little" if data[5] == 1 else "big"
    e = "<" if endian == "little" else ">"
    etype, machine = struct.unpack_from(e + "HH", data, 16)
    if is64:
        entry, phoff, shoff = struct.unpack_from(e + "QQQ", data, 24)
        ehsize, phentsize, phnum, shentsize, shnum, shstrndx = \
            struct.unpack_from(e + "HHHHHH", data, 52)
    else:
        entry, phoff, shoff = struct.unpack_from(e + "III", data, 24)
        ehsize, phentsize, phnum, shentsize, shnum, shstrndx = \
            struct.unpack_from(e + "HHHHHH", data, 40)

    raw_sections = []
    for i in range(shnum):
        off = shoff + i * shentsize
        if off + shentsize > len(data):
            break
        if is64:
            name_i, stype, flags, addr, offset, size = struct.unpack_from(e + "IIQQQQ", data, off)
            link = struct.unpack_from(e + "I", data, off + 40)[0]
            entsize = struct.unpack_from(e + "Q", data, off + 56)[0]
        else:
            name_i, stype, flags, addr, offset, size = struct.unpack_from(e + "IIIIII", data, off)
            link = struct.unpack_from(e + "I", data, off + 24)[0]
            entsize = struct.unpack_from(e + "I", data, off + 36)[0]
        raw_sections.append({"name_i": name_i, "type": stype, "flags_raw": flags,
                             "vaddr": addr, "offset": offset, "size": size,
                             "link": link, "entsize": entsize})
    shstr = raw_sections[shstrndx] if 0 <= shstrndx < len(raw_sections) else None
    sections = []
    for s in raw_sections:
        name = _cstr(data, shstr["offset"] + s["name_i"]) if shstr else ""
        fl = ("r" if True else "") + ("w" if s["flags_raw"] & 1 else "") + \
             ("x" if s["flags_raw"] & 4 else "")
        sections.append({"name": name, "offset": s["offset"], "size": s["size"],
                         "vaddr": s["vaddr"], "type": s["type"], "flags": fl,
                         "link": s["link"], "entsize": s["entsize"]})

    segments = []
    interpreter = None
    gnu_stack_exec = None
    relro = False
    for i in range(phnum):
        off = phoff + i * phentsize
        if off + phentsize > len(data):
            break
        if is64:
            ptype, pflags, poff, _va, _pa, filesz = struct.unpack_from(e + "IIQQQQ", data, off)
        else:
            ptype, poff, _va, _pa, filesz, _msz, pflags = struct.unpack_from(e + "IIIIIII", data, off)
        segments.append({"type": ptype, "offset": poff, "size": filesz, "flags": pflags})
        if ptype == 3:  # PT_INTERP
            interpreter = _cstr(data, poff)
        if ptype == 0x6474E551:  # PT_GNU_STACK
            gnu_stack_exec = bool(pflags & 1)
        if ptype == 0x6474E552:  # PT_GNU_RELRO
            relro = True

    imports, exports, libraries = [], [], []
    for s in sections:
        if s["name"] == ".dynsym" and s["entsize"]:
            strtab = sections[s["link"]] if s["link"] < len(sections) else None
            count = s["size"] // s["entsize"]
            for i in range(min(count, 16384)):
                off = s["offset"] + i * s["entsize"]
                if is64:
                    name_i, info, _other, shndx = struct.unpack_from(e + "IBBH", data, off)
                else:
                    name_i = struct.unpack_from(e + "I", data, off)[0]
                    info = data[off + 12]
                    shndx = struct.unpack_from(e + "H", data, off + 14)[0]
                if not name_i or not strtab:
                    continue
                name = _cstr(data, strtab["offset"] + name_i)
                if not name:
                    continue
                if shndx == 0:
                    imports.append(name)
                elif info & 0xF == 2:  # STT_FUNC
                    exports.append(name)
        if s["name"] == ".dynamic" and s["entsize"]:
            strtab = sections[s["link"]] if s["link"] < len(sections) else None
            for i in range(s["size"] // s["entsize"]):
                off = s["offset"] + i * s["entsize"]
                tag, val = struct.unpack_from(e + ("qQ" if is64 else "iI"), data, off)
                if tag == 0:
                    break
                if tag == 1 and strtab:  # DT_NEEDED
                    libraries.append(_cstr(data, strtab["offset"] + val))

    canary = any("__stack_chk_fail" in n for n in imports)
    return {
        "format": "elf", "arch": MACHINE_ELF.get(machine, machine),
        "bits": 64 if is64 else 32, "endian": endian,
        "type": {1: "relocatable", 2: "executable", 3: "shared-object", 4: "core"}.get(etype, etype),
        "entry_point": entry, "interpreter": interpreter,
        "mitigations": {"pie": etype == 3, "nx": (not gnu_stack_exec) if gnu_stack_exec is not None else None,
                        "relro": relro, "canary": canary},
        "sections": [{k: v for k, v in s.items() if k not in ("link", "entsize")} for s in sections],
        "segments": segments, "libraries": libraries,
        "imports": [{"library": lib, "functions": []} for lib in libraries] or
                   ([{"library": "(dynamic)", "functions": imports}] if imports else []),
        "imported_symbols": imports, "exports": exports,
    }


# ---------------------------------------------------------------- Mach-O
def parse_macho(data: bytes) -> dict:
    magic = data[:4]
    if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):  # fat
        n = struct.unpack_from(">I", data, 4)[0]
        archs = []
        for i in range(min(n, 16)):
            off = 8 + i * 20
            cpu, _sub, offset, size, _align = struct.unpack_from(">IIIII", data, off)
            sub = parse_macho(data[offset:offset + size]) if offset < len(data) else {}
            archs.append({"arch": CPU_MACHO.get(cpu, hex(cpu)), "offset": offset,
                          "size": size, "sections": sub.get("sections", []),
                          "imports": sub.get("imports", [])})
        first = archs[0] if archs else {}
        return {"format": "macho", "fat": True, "arch": ", ".join(a["arch"] for a in archs),
                "architectures": archs, "sections": first.get("sections", []),
                "imports": first.get("imports", []), "exports": []}
    is64 = magic in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
    endian = "little" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else "big"
    e = "<" if endian == "little" else ">"
    cpu, _sub, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(e + "IIIIII", data, 4)
    off = 32 if is64 else 28
    sections, imports, segments = [], [], []
    entry = None
    for _ in range(min(ncmds, 512)):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(e + "II", data, off)
        if cmdsize < 8:
            break
        base = cmd & ~0x80000000
        if base in (0x1, 0x19):  # LC_SEGMENT / LC_SEGMENT_64
            segname = data[off + 8:off + 24].split(b"\x00")[0].decode("utf-8", "replace")
            if base == 0x19:
                _va, _vs, fileoff, filesize = struct.unpack_from(e + "QQQQ", data, off + 24)
                nsects = struct.unpack_from(e + "I", data, off + 64)[0]
                soff, ssize = off + 72, 80
            else:
                _va, _vs, fileoff, filesize = struct.unpack_from(e + "IIII", data, off + 24)
                nsects = struct.unpack_from(e + "I", data, off + 48)[0]
                soff, ssize = off + 56, 68
            segments.append({"name": segname, "offset": fileoff, "size": filesize})
            for i in range(min(nsects, 256)):
                so = soff + i * ssize
                if so + ssize > len(data):
                    break
                sname = data[so:so + 16].split(b"\x00")[0].decode("utf-8", "replace")
                if base == 0x19:
                    addr, size = struct.unpack_from(e + "QQ", data, so + 32)
                    offset = struct.unpack_from(e + "I", data, so + 48)[0]
                else:
                    addr, size, offset = struct.unpack_from(e + "III", data, so + 32)
                sections.append({"name": f"{segname},{sname}", "offset": offset,
                                 "size": size, "vaddr": addr, "flags": ""})
        elif base in (0xC, 0xD, 0x18, 0x1F, 0x20, 0x21, 0x80000018 & 0x7FFFFFFF) or \
                cmd in (0x80000018, 0x8000001F, 0x80000020, 0x80000021):
            name_off = struct.unpack_from(e + "I", data, off + 8)[0]
            lib = _cstr(data, off + name_off)
            if lib:
                imports.append({"library": lib, "functions": []})
        elif base == 0x28:  # LC_MAIN
            entry = struct.unpack_from(e + "Q", data, off + 8)[0]
        off += cmdsize
    return {"format": "macho", "fat": False, "arch": CPU_MACHO.get(cpu, hex(cpu)),
            "bits": 64 if is64 else 32, "endian": endian,
            "type": {1: "object", 2: "executable", 6: "dylib", 8: "bundle"}.get(filetype, filetype),
            "entry_point": entry, "pie": bool(flags & 0x200000),
            "segments": segments, "sections": sections, "imports": imports, "exports": []}
