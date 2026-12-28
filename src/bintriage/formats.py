"""Pure-stdlib PE / ELF / Mach-O parsers.

Every parser returns a plain dict so results serialise straight to JSON.
Unknown or truncated files degrade gracefully instead of raising.
"""
from __future__ import annotations

import mmap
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


def _as_bytes(data):
    """Bytes-like input as ``bytes``/``mmap``; anything else -> ``None``."""
    if isinstance(data, (bytes, mmap.mmap)):
        return data
    try:
        return memoryview(data).cast("B").tobytes()
    except (TypeError, ValueError):
        return None


def _error(fmt: str, exc: Exception) -> dict:
    return {"format": fmt, "error": f"truncated or malformed: {exc}",
            "sections": [], "imports": [], "exports": []}


def detect(data: bytes) -> str:
    data = _as_bytes(data)
    if data is None:
        return "unknown"
    if data[:2] == b"MZ":
        return "pe"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
                    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                    b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"):  # fat64
        return "macho"
    return "unknown"


def parse(data: bytes) -> dict:
    data = _as_bytes(data)
    if data is None:
        return {"format": "unknown", "sections": [], "imports": [],
                "exports": []}
    fmt = detect(data)
    if fmt == "pe":
        return parse_pe(data)
    if fmt == "elf":
        return parse_elf(data)
    if fmt == "macho":
        return parse_macho(data)
    return {"format": "unknown", "sections": [], "imports": [], "exports": []}


# ---------------------------------------------------------------- PE
def parse_pe(data: bytes) -> dict:
    """Parse a PE file; truncated or
    malformed input returns an ``error`` dict instead of raising."""
    data = _as_bytes(data)
    if data is None:
        return _error("pe", ValueError("expected bytes-like input"))
    try:
        return _parse_pe(data)
    except (struct.error, IndexError, OverflowError, ValueError,
            RecursionError) as exc:
        return _error("pe", exc)


def _parse_pe(data: bytes) -> dict:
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
    magic = struct.unpack_from("<H", data, opt)[0] if opt_size >= 2 else 0
    if magic not in (0x10B, 0x20B):
        return {"format": "pe",
                "error": f"unknown optional-header magic 0x{magic:x}",
                "sections": [], "imports": [], "exports": []}
    is64 = magic == 0x20B

    def opt_field(off: int, fmt: str) -> int:
        # Only read fields the declared optional header actually covers
        # (and that lie inside the file); short headers yield 0.
        width = struct.calcsize(fmt)
        if off + width <= opt_size and opt + off + width <= len(data):
            return struct.unpack_from(fmt, data, opt + off)[0]
        return 0

    entry = opt_field(16, "<I")
    image_base = opt_field(24 if is64 else 28, "<Q" if is64 else "<I")
    # Standard layout (both PE32 and PE32+): Subsystem at 68,
    # DllCharacteristics at 70, NumberOfRvaAndSizes at 108 (PE32+) /
    # 92 (PE32), data directories immediately after it.
    subsystem = opt_field(68, "<H")
    dll_chars = opt_field(70, "<H")
    n_dirs_off = opt + (108 if is64 else 92)
    n_dirs = opt_field(108 if is64 else 92, "<I")
    dirs = []
    for i in range(min(n_dirs, 16)):
        rel = (112 if is64 else 96) + i * 8
        if rel + 8 > opt_size or opt + rel + 8 > len(data):
            break
        dirs.append(struct.unpack_from("<II", data, opt + rel))

    sections = []
    sect_off = opt + opt_size
    # The PE spec caps NumberOfSections at 96; a larger claim is hostile
    # or corrupt and would otherwise flood downstream consumers.
    for i in range(min(nsect, 96)):
        off = sect_off + i * 40
        if off + 40 > len(data):
            break
        name = data[off:off + 8].split(b"\x00")[0].decode("utf-8", "replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        flags = struct.unpack_from("<I", data, off + 36)[0]
        sections.append({"name": name, "offset": raw_ptr, "size": raw_size,
                         "vaddr": vaddr, "vsize": vsize,
                         "flags": _pe_section_flags(flags)})

    def rva_to_off(rva: int) -> int | None:
        for s in sections:
            # Only bytes actually present in the file (raw size) can be
            # read; the virtual-size tail beyond it is zero-fill/BSS.
            if s["vaddr"] <= rva < s["vaddr"] + s["size"]:
                return s["offset"] + (rva - s["vaddr"])
        return rva if 0 <= rva < len(data) else None

    imports: list[dict] = []
    total_funcs = 0
    if len(dirs) > 1 and dirs[1][0]:
        desc = rva_to_off(dirs[1][0])
        while desc is not None and desc + 20 <= len(data):
            oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, desc)
            if oft == name_rva == ft == 0:
                break
            name_off = rva_to_off(name_rva)
            dll = _cstr(data, name_off) if name_off is not None else ""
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
                    funcs.append(_cstr(data, noff + 2) if noff is not None else "")
                thunk += step
                if len(funcs) >= 4096 or total_funcs + len(funcs) >= 65536:
                    break
            total_funcs += len(funcs)
            imports.append({"library": dll, "functions": funcs})
            desc += 20
            if len(imports) >= 512 or total_funcs >= 65536:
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
                name_off = rva_to_off(rva)
                name = _cstr(data, name_off) if name_off is not None else ""
                if name:
                    exports.append(name)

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
    """Parse an ELF file; truncated or
    malformed input returns an ``error`` dict instead of raising."""
    data = _as_bytes(data)
    if data is None:
        return _error("elf", ValueError("expected bytes-like input"))
    try:
        return _parse_elf(data)
    except (struct.error, IndexError, OverflowError, ValueError,
            RecursionError) as exc:
        return _error("elf", exc)


def _parse_elf(data: bytes) -> dict:
    if len(data) < 16:
        raise struct.error("file too small for ELF header")
    if data[4] not in (1, 2) or data[5] not in (1, 2):
        return {"format": "elf",
                "error": f"invalid ELF class/encoding ({data[4]}/{data[5]})",
                "sections": [], "imports": [], "exports": []}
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

    # Extended numbering: real counts live in section header 0 when the
    # header fields overflow (e_shnum==0, e_shstrndx==SHN_XINDEX,
    # e_phnum==PN_XNUM).
    shdr_size = 64 if is64 else 40
    if shoff and shentsize >= shdr_size and shoff + shdr_size <= len(data):
        if is64:
            _n, _t, _f, _a, _o, sh0_size, sh0_link, sh0_info = \
                struct.unpack_from(e + "IIQQQQII", data, shoff)
        else:
            _n, _t, _f, _a, _o, sh0_size, sh0_link, sh0_info = \
                struct.unpack_from(e + "IIIIIIII", data, shoff)
        if shnum == 0:
            shnum = sh0_size
        if shstrndx == 0xFFFF:
            shstrndx = sh0_link
        if phnum == 0xFFFF:
            phnum = sh0_info

    raw_sections = []
    if shoff and shentsize >= shdr_size:
        for i in range(min(shnum, 65536)):
            off = shoff + i * shentsize
            if off + shdr_size > len(data):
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
        name = _cstr(data, shstr["offset"] + s["name_i"],
                     min(512, shstr["size"] - s["name_i"])) \
            if shstr and s["name_i"] < shstr["size"] else ""
        fl = ("r" if True else "") + ("w" if s["flags_raw"] & 1 else "") + \
             ("x" if s["flags_raw"] & 4 else "")
        sections.append({"name": name, "offset": s["offset"], "size": s["size"],
                         "vaddr": s["vaddr"], "type": s["type"], "flags": fl,
                         "link": s["link"], "entsize": s["entsize"]})

    segments = []
    interpreter = None
    has_interp = False
    pt_dynamic = None
    gnu_stack_exec = None
    relro = False
    phdr_size = 56 if is64 else 32
    for i in range(min(phnum, 4096) if phoff and phentsize >= phdr_size else 0):
        off = phoff + i * phentsize
        if off + phdr_size > len(data):
            break
        if is64:
            ptype, pflags, poff, _va, _pa, filesz = struct.unpack_from(e + "IIQQQQ", data, off)
        else:
            ptype, poff, _va, _pa, filesz, _msz, pflags = struct.unpack_from(e + "IIIIIII", data, off)
        segments.append({"type": ptype, "offset": poff, "size": filesz, "flags": pflags})
        if ptype == 3:  # PT_INTERP
            has_interp = True
            interpreter = _cstr(data, poff, min(512, filesz) if filesz else 512)
        if ptype == 2 and pt_dynamic is None:  # PT_DYNAMIC
            pt_dynamic = (poff, filesz)
        if ptype == 0x6474E551:  # PT_GNU_STACK
            gnu_stack_exec = bool(pflags & 1)
        if ptype == 0x6474E552:  # PT_GNU_RELRO
            relro = True

    imports, exports, libraries = [], [], []
    dynamic_flags_1 = None
    sym_budget = 262144   # total dynsym entries scanned, all sections
    dyn_budget = 65536    # total dynamic entries scanned, all sections
    for s in sections:
        sym_size = 24 if is64 else 16
        if s["name"] == ".dynsym" and s["entsize"] >= sym_size and sym_budget > 0:
            strtab = sections[s["link"]] if s["link"] < len(sections) else None
            # Never trust sh_size past the end of the file.
            avail = max(0, min(s["size"], len(data) - s["offset"])) \
                if s["offset"] < len(data) else 0
            count = min(avail // s["entsize"], sym_budget)
            sym_budget -= count
            for i in range(count):
                off = s["offset"] + i * s["entsize"]
                if is64:
                    name_i, info, _other, shndx = struct.unpack_from(e + "IBBH", data, off)
                else:
                    name_i = struct.unpack_from(e + "I", data, off)[0]
                    info = data[off + 12]
                    shndx = struct.unpack_from(e + "H", data, off + 14)[0]
                if not name_i or not strtab:
                    continue
                if name_i >= strtab["size"]:
                    continue
                name = _cstr(data, strtab["offset"] + name_i,
                             min(512, strtab["size"] - name_i))
                if not name:
                    continue
                if shndx == 0:
                    imports.append(name)
                elif (info >> 4) in (1, 2, 10) and (info & 0xF) not in (3, 4):
                    # Defined global/weak symbol: FUNC, OBJECT, NOTYPE
                    # (incl. version symbols), IFUNC, TLS, COMMON...
                    exports.append(name)
        dyn_size = 16 if is64 else 8
        if s["name"] == ".dynamic" and s["entsize"] >= dyn_size and dyn_budget > 0:
            strtab = sections[s["link"]] if s["link"] < len(sections) else None
            avail = max(0, min(s["size"], len(data) - s["offset"])) \
                if s["offset"] < len(data) else 0
            count = min(avail // s["entsize"], dyn_budget)
            dyn_budget -= count
            for i in range(count):
                off = s["offset"] + i * s["entsize"]
                tag, val = struct.unpack_from(e + ("qQ" if is64 else "iI"), data, off)
                if tag == 0:
                    break
                if tag == 0x6FFFFFFB:  # DT_FLAGS_1 (DF_1_PIE lives here)
                    dynamic_flags_1 = val
                if tag == 1 and strtab and val < strtab["size"]:  # DT_NEEDED
                    lib = _cstr(data, strtab["offset"] + val,
                                min(512, strtab["size"] - val))
                    if lib:
                        libraries.append(lib)

    if dynamic_flags_1 is None and pt_dynamic is not None:
        # Stripped binaries may have no .dynamic *section*; the
        # PT_DYNAMIC segment still carries DT_FLAGS_1.  Flags only —
        # DT_NEEDED strings would need vaddr->offset mapping via PT_LOAD.
        dyn_off, dyn_size = pt_dynamic
        dyn_entsize = 16 if is64 else 8
        avail = max(0, min(dyn_size, len(data) - dyn_off)) \
            if dyn_off < len(data) else 0
        for i in range(min(avail // dyn_entsize, 65536)):
            tag, val = struct.unpack_from(
                e + ("qQ" if is64 else "iI"), data, dyn_off + i * dyn_entsize)
            if tag == 0:
                break
            if tag == 0x6FFFFFFB:  # DT_FLAGS_1
                dynamic_flags_1 = val
                break

    # PIE is a property of an *executable*, not of ET_DYN alone: shared
    # libraries are also ET_DYN, so "etype == 3" reported every .so as
    # pie=yes.  An ET_DYN file is a PIE executable when it names an
    # interpreter (PT_INTERP — a shared library has none) or carries
    # DF_1_PIE in DT_FLAGS_1 (static PIE, which has no interpreter).
    # Entry point alone does not distinguish them (libraries may export
    # an init entry), so it is not used.  ET_EXEC is a non-PIE
    # executable (False); every other case — plain shared library,
    # relocatable, core — is not a PIE question at all, reported as
    # None ("could not determine / not applicable", which the CLI and
    # report already omit) rather than a misleading yes/no.
    if etype == 2:  # ET_EXEC
        pie = False
    elif etype == 3 and (has_interp
                         or (dynamic_flags_1 is not None
                             and dynamic_flags_1 & 0x08000000)):  # DF_1_PIE
        pie = True
    else:
        pie = None
    canary = any("__stack_chk_fail" in n for n in imports)
    return {
        "format": "elf", "arch": MACHINE_ELF.get(machine, machine),
        "bits": 64 if is64 else 32, "endian": endian,
        "type": {1: "relocatable", 2: "executable", 3: "shared-object", 4: "core"}.get(etype, etype),
        "entry_point": entry, "interpreter": interpreter,
        "mitigations": {"pie": pie, "nx": (not gnu_stack_exec) if gnu_stack_exec is not None else None,
                        "relro": relro, "canary": canary},
        "sections": [{k: v for k, v in s.items() if k not in ("link", "entsize")} for s in sections],
        "segments": segments, "libraries": libraries,
        "imports": [{"library": lib, "functions": []} for lib in libraries] or
                   ([{"library": "(dynamic)", "functions": imports}] if imports else []),
        "imported_symbols": imports, "exports": exports,
    }


# ---------------------------------------------------------------- Mach-O
_FAT_MAGICS = {b"\xca\xfe\xba\xbe": (">", False), b"\xbe\xba\xfe\xca": ("<", False),
               b"\xca\xfe\xba\xbf": (">", True), b"\xbf\xba\xfe\xca": ("<", True)}


def parse_macho(data: bytes, _depth: int = 0) -> dict:
    """Parse a Mach-O file; truncated or malformed input (including a
    fat slice too small for its header) returns an ``error`` dict
    instead of raising."""
    data = _as_bytes(data)
    if data is None:
        return _error("macho", ValueError("expected bytes-like input"))
    try:
        return _parse_macho(data, _depth)
    except (struct.error, IndexError, OverflowError, ValueError,
            RecursionError) as exc:
        return _error("macho", exc)


def _parse_macho(data: bytes, _depth: int = 0) -> dict:
    magic = data[:4]
    if magic in _FAT_MAGICS:  # fat / fat64
        e_fat, fat64 = _FAT_MAGICS[magic]
        if _depth >= 2:
            # A fat slice pointing at another fat header (or at itself)
            # must not recurse without bound.
            return {"format": "macho", "fat": True,
                    "error": "nested fat Mach-O header",
                    "sections": [], "imports": [], "exports": []}
        n = struct.unpack_from(e_fat + "I", data, 4)[0]
        entry_size = 32 if fat64 else 20
        archs = []
        for i in range(min(n, 32)):
            off = 8 + i * entry_size
            if off + entry_size > len(data):
                break
            if fat64:
                cpu, _sub, offset, size = struct.unpack_from(e_fat + "IIQQ", data, off)
            else:
                cpu, _sub, offset, size, _align = \
                    struct.unpack_from(e_fat + "IIIII", data, off)
            size = min(size, len(data) - offset) if offset < len(data) else 0
            sub = parse_macho(data[offset:offset + size], _depth + 1) if size else {}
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
    cmds_end = min(len(data), off + sizeofcmds) if sizeofcmds else len(data)
    sections, imports, segments = [], [], []
    entry = None
    for _ in range(min(ncmds, 512)):
        if off + 8 > cmds_end:
            break
        cmd, cmdsize = struct.unpack_from(e + "II", data, off)
        if cmdsize < 8:
            break
        avail = min(cmdsize, cmds_end - off)
        base = cmd & ~0x80000000
        if base in (0x1, 0x19) and avail >= (72 if base == 0x19 else 56):
            # LC_SEGMENT / LC_SEGMENT_64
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
                if so + ssize > off + avail or len(sections) >= 8192:
                    break
                sname = data[so:so + 16].split(b"\x00")[0].decode("utf-8", "replace")
                if base == 0x19:
                    addr, size = struct.unpack_from(e + "QQ", data, so + 32)
                    offset = struct.unpack_from(e + "I", data, so + 48)[0]
                else:
                    addr, size, offset = struct.unpack_from(e + "III", data, so + 32)
                sections.append({"name": f"{segname},{sname}", "offset": offset,
                                 "size": size, "vaddr": addr, "flags": ""})
        elif base in (0xC, 0xD, 0x18, 0x1F, 0x20, 0x23) and avail >= 12:
            # LC_LOAD_DYLIB / ID / LOAD_WEAK / REEXPORT / LAZY_LOAD /
            # LOAD_UPWARD (0x21 is LC_ENCRYPTION_INFO, not a dylib).
            name_off = struct.unpack_from(e + "I", data, off + 8)[0]
            lib = _cstr(data, off + name_off, avail - name_off) \
                if name_off < avail else ""
            if lib and len(imports) < 512:
                imports.append({"library": lib, "functions": []})
        elif base == 0x28 and avail >= 16:  # LC_MAIN
            entry = struct.unpack_from(e + "Q", data, off + 8)[0]
        off += cmdsize
    return {"format": "macho", "fat": False, "arch": CPU_MACHO.get(cpu, hex(cpu)),
            "bits": 64 if is64 else 32, "endian": endian,
            "type": {1: "object", 2: "executable", 6: "dylib", 8: "bundle"}.get(filetype, filetype),
            "entry_point": entry, "pie": bool(flags & 0x200000),
            "segments": segments, "sections": sections, "imports": imports, "exports": []}
