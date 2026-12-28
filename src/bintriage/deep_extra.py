"""Deep-dive PE / ELF details beyond :mod:`bintriage.formats`.

Two entry points, both pure functions over ``bytes`` returning plain
JSON-serialisable dicts in the house style:

- :func:`pe_deep` -- Authenticode certificate-table inventory, debug
  directory (incl. CodeView PDB path/GUID/age), bound imports, load
  config (CFG/SEH/security cookie/...), exception directory (.pdata)
  summary, and full header detail (machine, subsystem + version,
  linker version, DLL characteristics decoded).
- :func:`elf_deep` -- dynamic tags in detail (NEEDED/SONAME/RPATH/
  RUNPATH/FLAGS/FLAGS_1 decoded, INIT/FINI + arrays, hash style,
  RELRO/BIND_NOW), version needs (VERNEED) and version definitions
  (VERDEF), program-header summary, TLS segment, and ET_CORE core-dump
  note summary (NT_PRSTATUS/NT_FILE/NT_PRPSINFO/NT_AUXV/...).

Every public function degrades gracefully on truncated or malformed
input instead of raising, and every walk is capped so a hostile header
cannot make us loop or allocate without bound.  Counts that come from
the file are reported as claimed where that is useful, alongside how
much was actually scanned.

Honesty notes: the Authenticode support is an *inventory* of the
certificate table only -- no PKCS#7 parsing, no chain/signature
validation, and ``signed`` merely means a certificate table with at
least one well-formed entry is present.  Core-dump register state is
counted, not decoded.

PE optional-header layout: this module parses the standard layout
(data directories at optional-header offset 112 for PE32+ / 96 for
PE32).  Older bintriage synthetic samples (``examples/make_samples.py``
and the builders in ``tests/test_pe_extra.py``) write subsystem/DLL
characteristics where NumberOfRvaAndSizes belongs and shift the
directories by 4 bytes; that "legacy-shifted" layout is detected
heuristically and reported as ``header["layout"]`` so both real files
and the synthetic samples parse correctly.
"""
from __future__ import annotations

import mmap
import struct
import uuid
from datetime import datetime, timezone

from .formats import MACHINE_ELF, MACHINE_PE, SUBSYSTEM, _cstr

__all__ = ["pe_deep", "elf_deep"]

# Caps: hostile headers must not make us walk forever.
_MAX_CERTS = 64
_MAX_DEBUG_ENTRIES = 256
_MAX_BOUND_MODULES = 512
_MAX_BOUND_FORWARDERS = 256        # per module
_MAX_EXCEPTION_SCAN = 262144
_MAX_EXCEPTION_SAMPLES = 16
_MAX_DYNAMIC_TAGS = 1024
_MAX_DYNAMIC_LISTED = 512
_MAX_NEEDED = 512
_MAX_VERSION_FILES = 256
_MAX_VERSIONS_PER_FILE = 1024
_MAX_VERSIONS_TOTAL = 8192
_MAX_SEGMENTS = 1024
_MAX_SEGMENTS_LISTED = 256
_MAX_SECTIONS = 4096
_MAX_CORE_NOTES = 4096
_MAX_CORE_FILES_LISTED = 32
_MAX_STR = 1024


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


def _iso(ts: int) -> str | None:
    """Unix timestamp -> ISO-8601 UTC, or None when implausible."""
    if not (0 < ts < 4102444800):  # 1970..2100
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _flags(value: int, table: dict[int, str]) -> list[str]:
    return [name for bit, name in sorted(table.items()) if value & bit]


# ===================================================================== PE
_DIR_NAMES = ["export", "import", "resource", "exception", "certificate",
              "relocation", "debug", "architecture", "global_ptr", "tls",
              "load_config", "bound_import", "iat", "delay_import", "clr",
              "reserved"]
_DIR_EXCEPTION, _DIR_CERTIFICATE, _DIR_DEBUG = 3, 4, 6
_DIR_LOAD_CONFIG, _DIR_BOUND_IMPORT = 10, 11

_MACHINE_PE_EXTRA = {
    0x0000: "unknown", 0x01C4: "ARMNT", 0x01F1: "PowerPCFP",
    0x0166: "MIPS", 0x0266: "MIPS16", 0x0366: "MIPSFPU",
    0x0466: "MIPSFPU16", 0x01A2: "SH3", 0x01A6: "SH4", 0x01D3: "AM33",
    0x0EBC: "EBC", 0x9041: "M32R", 0x6232: "LoongArch32",
    0x6264: "LoongArch64", 0xA641: "ARM64EC",
}
_SUBSYSTEM_EXTRA = {
    0: "unknown", 5: "os2-console", 7: "posix-console",
    8: "native-windows", 11: "efi-boot-service-driver",
    12: "efi-runtime-driver", 13: "efi-rom",
    16: "windows-boot-application",
}
_COFF_CHARACTERISTICS = {
    0x0001: "RELOCS_STRIPPED", 0x0002: "EXECUTABLE_IMAGE",
    0x0004: "LINE_NUMS_STRIPPED", 0x0008: "LOCAL_SYMS_STRIPPED",
    0x0010: "AGGRESSIVE_WS_TRIM", 0x0020: "LARGE_ADDRESS_AWARE",
    0x0080: "BYTES_REVERSED_LO", 0x0100: "32BIT_MACHINE",
    0x0200: "DEBUG_STRIPPED", 0x0400: "REMOVABLE_RUN_FROM_SWAP",
    0x0800: "NET_RUN_FROM_SWAP", 0x1000: "SYSTEM", 0x2000: "DLL",
    0x4000: "UP_SYSTEM_ONLY", 0x8000: "BYTES_REVERSED_HI",
}
_DLL_CHARACTERISTICS = {
    0x0001: "PROCESS_INIT", 0x0002: "PROCESS_TERM",
    0x0004: "THREAD_INIT", 0x0008: "THREAD_TERM",
    0x0020: "HIGH_ENTROPY_VA", 0x0040: "DYNAMIC_BASE",
    0x0080: "FORCE_INTEGRITY", 0x0100: "NX_COMPAT",
    0x0200: "NO_ISOLATION", 0x0400: "NO_SEH", 0x0800: "NO_BIND",
    0x1000: "APPCONTAINER", 0x2000: "WDM_DRIVER", 0x4000: "GUARD_CF",
    0x8000: "TERMINAL_SERVER_AWARE",
}
_CERT_TYPES = {
    0x0001: "WIN_CERT_TYPE_X509",
    0x0002: "WIN_CERT_TYPE_PKCS_SIGNED_DATA",
    0x0003: "WIN_CERT_TYPE_RESERVED",
    0x0004: "WIN_CERT_TYPE_TS_STACK_SIGNED",
    0x0EF0: "WIN_CERT_TYPE_EF_PKCS7",
    0x0EF1: "WIN_CERT_TYPE_EF_1",
}
_CERT_REVISIONS = {0x0100: "WIN_CERT_REVISION_1_0",
                   0x0200: "WIN_CERT_REVISION_2_0"}
_DEBUG_TYPES = {
    0: "UNKNOWN", 1: "COFF", 2: "CODEVIEW", 3: "FPO", 4: "MISC",
    5: "EXCEPTION", 6: "FIXUP", 7: "OMAP_TO_SRC", 8: "OMAP_FROM_SRC",
    9: "BORLAND", 10: "RESERVED10", 11: "CLSID", 12: "VC_FEATURE",
    13: "POGO", 14: "ILTCG", 15: "MPX", 16: "REPRO",
    17: "EMBEDDED_PORTABLE_PDB", 20: "EX_DLLCHARACTERISTICS",
}
_GUARD_FLAGS = {
    0x00000100: "CF_INSTRUMENTED", 0x00000200: "CFW_INSTRUMENTED",
    0x00000400: "CF_FUNCTION_TABLE_PRESENT",
    0x00000800: "SECURITY_COOKIE_UNUSED",
    0x00001000: "PROTECT_DELAYLOAD_IAT",
    0x00002000: "DELAYLOAD_IAT_IN_ITS_OWN_SECTION",
    0x00004000: "CF_EXPORT_SUPPRESSION_INFO_PRESENT",
    0x00008000: "CF_ENABLE_EXPORT_SUPPRESSION",
    0x00010000: "CF_LONGJUMP_TABLE_PRESENT",
    0x00020000: "RF_INSTRUMENTED", 0x00040000: "RF_ENABLE",
    0x00080000: "RF_STRICT", 0x00100000: "RETPOLINE_PRESENT",
    0x00200000: "EH_CONTINUATION_TABLE_PRESENT",
    0x00400000: "XFG_ENABLED", 0x00800000: "CASTGUARD_PRESENT",
    0x01000000: "MEMCPY_PRESENT",
}
_DEPENDENT_LOAD_FLAGS = {
    0x0100: "LOAD_LIBRARY_SEARCH_APPLICATION_DIR",
    0x0200: "LOAD_LIBRARY_SEARCH_SYSTEM32",
    0x0400: "LOAD_LIBRARY_SEARCH_USER_DIRS",
    0x0800: "LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR",
    0x1000: "LOAD_LIBRARY_SEARCH_DEFAULT_DIRS",
    0x2000: "LOAD_LIBRARY_SAFE_CURRENT_DIRS",
}


def _pe_context(data: bytes) -> dict | None:
    """Header context for the PE helpers, or None if not a plausible PE."""
    try:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return None
        coff = pe_off + 4
        machine, nsect, timestamp, sym_ptr, nsym, opt_size, characteristics = \
            struct.unpack_from("<HHIIIHH", data, coff)
        opt = coff + 20
        if opt_size < 2 or opt + 2 > len(data):
            return None
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic == 0x20B:
            is64 = True
        elif magic == 0x10B:
            is64 = False
        else:
            return None
        opt_end = min(opt + opt_size, len(data))

        def opt_int(off: int, fmt: str) -> int:
            width = struct.calcsize(fmt)
            if opt + off + width <= opt_end:
                return struct.unpack_from(fmt, data, opt + off)[0]
            return 0

        # Standard layout: NumberOfRvaAndSizes at 108 (PE32+) / 92 (PE32),
        # directories right after.  Legacy bintriage samples put
        # subsystem|dll_chars<<16 there and NumberOfRvaAndSizes where the
        # first directory belongs (see module docstring).
        dirs_rel = 112 if is64 else 96
        numdirs_rel = dirs_rel - 4
        std_num = opt_int(numdirs_rel, "<I")
        legacy_num = opt_int(dirs_rel, "<I")
        legacy = 1 <= legacy_num <= 16 and (
            std_num > 16 or std_num == 0
            or (legacy_num == 16 and std_num < 16))
        if legacy:
            n_dirs = legacy_num
            dirs_off = opt + dirs_rel + 4
            subsystem_rel = numdirs_rel
        else:
            n_dirs = std_num
            dirs_off = opt + dirs_rel
            subsystem_rel = 68
        dirs = [(0, 0)] * 16
        for i in range(min(n_dirs, 16)):
            off = dirs_off + i * 8
            if off + 8 > opt_end:
                break
            dirs[i] = struct.unpack_from("<II", data, off)

        sections = []
        sect_off = opt + opt_size
        for i in range(min(nsect, 96)):
            off = sect_off + i * 40
            if off + 40 > len(data):
                break
            name = data[off:off + 8].split(b"\x00")[0].decode("utf-8", "replace")
            vsize, vaddr, raw_size, raw_ptr = \
                struct.unpack_from("<IIII", data, off + 8)
            sections.append({"name": name, "vaddr": vaddr, "vsize": vsize,
                             "offset": raw_ptr, "size": raw_size})
        word = "<Q" if is64 else "<I"
        stack_rel = 72 if is64 else 72
        step = 8 if is64 else 4
        header = {
            "machine": _MACHINE_PE_EXTRA.get(
                machine, MACHINE_PE.get(machine, hex(machine))),
            "machine_id": machine,
            "bits": 64 if is64 else 32,
            "layout": "legacy-shifted" if legacy else "standard",
            "timestamp": timestamp,
            "timestamp_iso": _iso(timestamp),
            "characteristics": characteristics,
            "characteristic_flags": _flags(characteristics,
                                           _COFF_CHARACTERISTICS),
            "is_dll": bool(characteristics & 0x2000),
            "number_of_sections": nsect,
            "symbol_table_offset": sym_ptr,
            "number_of_symbols": nsym,
            "optional_header_size": opt_size,
            "linker_version": f"{opt_int(2, '<B')}.{opt_int(3, '<B')}",
            "linker_major": opt_int(2, "<B"),
            "linker_minor": opt_int(3, "<B"),
            "size_of_code": opt_int(4, "<I"),
            "size_of_initialized_data": opt_int(8, "<I"),
            "size_of_uninitialized_data": opt_int(12, "<I"),
            "entry_point_rva": opt_int(16, "<I"),
            "base_of_code": opt_int(20, "<I"),
            "image_base": opt_int(24 if is64 else 28, word),
            "section_alignment": opt_int(32, "<I"),
            "file_alignment": opt_int(36, "<I"),
            "os_version": f"{opt_int(40, '<H')}.{opt_int(42, '<H')}",
            "image_version": f"{opt_int(44, '<H')}.{opt_int(46, '<H')}",
            "subsystem_version": f"{opt_int(48, '<H')}.{opt_int(50, '<H')}",
            "subsystem_major": opt_int(48, "<H"),
            "subsystem_minor": opt_int(50, "<H"),
            "size_of_image": opt_int(56, "<I"),
            "size_of_headers": opt_int(60, "<I"),
            "checksum": opt_int(64, "<I"),
            "subsystem": _SUBSYSTEM_EXTRA.get(
                opt_int(subsystem_rel, "<H"),
                SUBSYSTEM.get(opt_int(subsystem_rel, "<H"),
                              opt_int(subsystem_rel, "<H"))),
            "subsystem_id": opt_int(subsystem_rel, "<H"),
            "number_of_rva_and_sizes": n_dirs,
            "stack_reserve": opt_int(stack_rel, word),
            "stack_commit": opt_int(stack_rel + step, word),
            "heap_reserve": opt_int(stack_rel + 2 * step, word),
            "heap_commit": opt_int(stack_rel + 3 * step, word),
        }
        dll_chars = opt_int(subsystem_rel + 2, "<H")
        header["dll_characteristics"] = {
            "value": dll_chars,
            "flags": _flags(dll_chars, _DLL_CHARACTERISTICS),
            "high_entropy_va": bool(dll_chars & 0x0020),
            "dynamic_base": bool(dll_chars & 0x0040),
            "force_integrity": bool(dll_chars & 0x0080),
            "nx_compat": bool(dll_chars & 0x0100),
            "no_isolation": bool(dll_chars & 0x0200),
            "no_seh": bool(dll_chars & 0x0400),
            "no_bind": bool(dll_chars & 0x0800),
            "app_container": bool(dll_chars & 0x1000),
            "wdm_driver": bool(dll_chars & 0x2000),
            "guard_cf": bool(dll_chars & 0x4000),
            "terminal_server_aware": bool(dll_chars & 0x8000),
        }
        return {"is64": is64, "pe_off": pe_off, "dirs": dirs,
                "sections": sections, "header": header}
    except (struct.error, IndexError, OverflowError):
        return None


def _pe_rva_to_off(ctx: dict, data: bytes, rva: int) -> int | None:
    for s in ctx["sections"]:
        span = max(s["vsize"], s["size"])
        if s["vaddr"] <= rva < s["vaddr"] + span:
            return s["offset"] + (rva - s["vaddr"])
    return rva if 0 <= rva < len(data) else None


def _pe_authenticode(ctx: dict, data: bytes) -> dict:
    """Certificate-table inventory (directory 4; address is a file offset).

    Inventory only: no PKCS#7 parsing and no chain validation.
    """
    result = {"present": False, "signed": False, "pkcs7_present": False,
              "offset": None, "size": 0, "certificate_count": 0,
              "certificates": [], "trailing_bytes": 0,
              "malformed_entries": 0, "truncated": False,
              "chain_validation": "not performed (inventory only)",
              "note": "presence of a certificate table does not prove a "
                      "valid Authenticode signature"}
    cert_off, cert_size = ctx["dirs"][_DIR_CERTIFICATE]
    if not cert_off or not cert_size:
        return result
    result.update(present=True, offset=cert_off, size=cert_size)
    if cert_off >= len(data):
        result["malformed_entries"] = 1
        return result
    end = min(cert_off + cert_size, len(data))
    pos = cert_off
    while pos + 8 <= end:
        if len(result["certificates"]) >= _MAX_CERTS:
            result["truncated"] = True
            break
        length, revision, cert_type = struct.unpack_from("<IHH", data, pos)
        if length < 8 or pos + length > end:
            result["malformed_entries"] += 1
            break
        result["certificates"].append({
            "index": len(result["certificates"]),
            "offset": pos,
            "length": length,
            "payload_size": length - 8,
            "revision": _CERT_REVISIONS.get(revision, hex(revision)),
            "revision_id": revision,
            "type": _CERT_TYPES.get(cert_type, f"WIN_CERT_TYPE_{cert_type:#x}"),
            "type_id": cert_type,
        })
        # Entries are quadword-aligned.
        pos += (length + 7) & ~7
    result["certificate_count"] = len(result["certificates"])
    result["signed"] = result["certificate_count"] > 0
    result["pkcs7_present"] = any(
        c["type_id"] in (0x0002, 0x0EF0) for c in result["certificates"])
    consumed = min(pos, end)
    result["trailing_bytes"] = max(0, end - consumed) \
        if not result["malformed_entries"] else max(0, end - pos)
    return result


def _codeview(data: bytes, off: int, size: int) -> dict | None:
    if off is None or off + 4 > len(data):
        return None
    limit = min(len(data), off + max(size, 0)) if size else len(data)
    sig = data[off:off + 4]
    if sig == b"RSDS" and off + 24 <= limit:
        guid = str(uuid.UUID(bytes_le=data[off + 4:off + 20]))
        age = struct.unpack_from("<I", data, off + 20)[0]
        path = _cstr(data, off + 24, min(_MAX_STR, max(0, limit - off - 24)))
        return {"signature": "RSDS", "guid": guid, "age": age,
                "pdb_path": path}
    if sig == b"NB10" and off + 16 <= limit:
        _offset, timestamp, age = struct.unpack_from("<III", data, off + 4)
        path = _cstr(data, off + 16, min(_MAX_STR, max(0, limit - off - 16)))
        return {"signature": "NB10", "guid": None, "age": age,
                "timestamp": timestamp, "pdb_path": path}
    return None


def _pe_debug(ctx: dict, data: bytes) -> dict:
    result = {"present": False, "count": 0, "entries": [],
              "pdb_path": None, "guid": None, "age": None,
              "truncated": False}
    dir_rva, dir_size = ctx["dirs"][_DIR_DEBUG]
    if not dir_rva:
        return result
    base = _pe_rva_to_off(ctx, data, dir_rva)
    if base is None:
        return result
    result["present"] = True
    claimed = dir_size // 28 if dir_size else 0
    result["count"] = claimed
    for i in range(min(claimed, _MAX_DEBUG_ENTRIES)):
        off = base + i * 28
        if off + 28 > len(data):
            result["truncated"] = True
            break
        chars, timestamp, major, minor, dtype, size_of_data, \
            addr_raw, ptr_raw = struct.unpack_from("<IIHHIIII", data, off)
        entry = {"index": i, "characteristics": chars,
                 "timestamp": timestamp, "timestamp_iso": _iso(timestamp),
                 "major_version": major, "minor_version": minor,
                 "type": _DEBUG_TYPES.get(dtype, f"DEBUG_TYPE_{dtype}"),
                 "type_id": dtype, "size_of_data": size_of_data,
                 "address_of_raw_data": addr_raw,
                 "pointer_to_raw_data": ptr_raw, "codeview": None}
        data_off = ptr_raw if 0 < ptr_raw < len(data) else \
            _pe_rva_to_off(ctx, data, addr_raw)
        if data_off is not None and size_of_data:
            sig = data[data_off:data_off + 4]
            if len(sig) == 4 and all(32 <= b < 127 for b in sig):
                entry["data_signature"] = sig.decode("ascii")
            if dtype == 2:  # CODEVIEW
                entry["codeview"] = _codeview(data, data_off, size_of_data)
                if entry["codeview"] and result["pdb_path"] is None:
                    result["pdb_path"] = entry["codeview"]["pdb_path"]
                    result["guid"] = entry["codeview"]["guid"]
                    result["age"] = entry["codeview"]["age"]
            elif dtype == 4 and size_of_data > 12:  # MISC: text payload
                text = _cstr(data, data_off + 12,
                             min(_MAX_STR, size_of_data - 12))
                if text:
                    entry["misc_text"] = text
            elif dtype == 16:  # REPRO: build hash
                entry["repro_hash_hex"] = \
                    data[data_off:data_off + min(size_of_data, 64)].hex()
        result["entries"].append(entry)
    if claimed > _MAX_DEBUG_ENTRIES:
        result["truncated"] = True
    return result


def _pe_bound_imports(ctx: dict, data: bytes) -> dict:
    result = {"present": False, "count": 0, "modules": [],
              "truncated": False}
    dir_rva, dir_size = ctx["dirs"][_DIR_BOUND_IMPORT]
    if not dir_rva:
        return result
    base = _pe_rva_to_off(ctx, data, dir_rva)
    if base is None:
        return result
    result["present"] = True
    end = min(len(data), base + dir_size) if dir_size else len(data)

    def name_at(name_off: int) -> str:
        pos = base + name_off
        if not (base <= pos < end):
            return ""
        return _cstr(data, pos, min(_MAX_STR, end - pos))

    pos = base
    while pos + 8 <= end and len(result["modules"]) < _MAX_BOUND_MODULES:
        timestamp, name_off, n_forwarders = \
            struct.unpack_from("<IHH", data, pos)
        if timestamp == 0 and name_off == 0 and n_forwarders == 0:
            break
        pos += 8
        forwarders = []
        for _ in range(min(n_forwarders, _MAX_BOUND_FORWARDERS)):
            if pos + 8 > end:
                break
            f_ts, f_name_off, _reserved = struct.unpack_from("<IHH", data, pos)
            forwarders.append({"name": name_at(f_name_off),
                               "timestamp": f_ts,
                               "timestamp_iso": _iso(f_ts)})
            pos += 8
        if n_forwarders > _MAX_BOUND_FORWARDERS:
            # Skip the unlisted forwarders to stay in sync.
            pos += (n_forwarders - _MAX_BOUND_FORWARDERS) * 8
            result["truncated"] = True
        result["modules"].append({
            "name": name_at(name_off), "timestamp": timestamp,
            "timestamp_iso": _iso(timestamp),
            "forwarder_count": n_forwarders, "forwarders": forwarders})
    if len(result["modules"]) >= _MAX_BOUND_MODULES:
        result["truncated"] = True
    result["count"] = len(result["modules"])
    return result


def _pe_load_config(ctx: dict, data: bytes) -> dict:
    header = ctx["header"]
    result = {"present": False, "size": 0, "directory_size": 0,
              "stack_reserve": header["stack_reserve"],
              "stack_commit": header["stack_commit"],
              "heap_reserve": header["heap_reserve"],
              "heap_commit": header["heap_commit"]}
    dir_rva, dir_size = ctx["dirs"][_DIR_LOAD_CONFIG]
    if not dir_rva:
        return result
    base = _pe_rva_to_off(ctx, data, dir_rva)
    if base is None or base + 4 > len(data):
        return result
    declared = struct.unpack_from("<I", data, base)[0]
    result.update(present=True, size=declared, directory_size=dir_size)
    # Only fields covered by the declared size (and the directory/file)
    # are read; older linkers emit shorter structures.
    effective = declared or dir_size
    if dir_size:
        effective = min(effective, dir_size)
    effective = min(effective, len(data) - base)
    is64 = ctx["is64"]
    word = "<Q" if is64 else "<I"

    def get(off: int, fmt: str):
        width = struct.calcsize(fmt)
        if off + width <= effective:
            return struct.unpack_from(fmt, data, base + off)[0]
        return None

    # Field offsets differ between the 32- and 64-bit structures.
    f = {
        "security_cookie": (88, 60), "seh_table": (96, 64),
        "seh_count": (104, 68), "cfg_check": (112, 72),
        "cfg_dispatch": (120, 76), "cfg_table": (128, 80),
        "cfg_count": (136, 84), "guard_flags": (144, 88),
        "code_integrity": (148, 92),
        "addr_taken_iat_table": (160, 104), "addr_taken_iat_count": (168, 108),
        "longjump_table": (176, 112), "longjump_count": (184, 116),
        "dynamic_reloc_table": (192, 120), "chpe_metadata": (200, 124),
        "rf_failure_routine": (208, 128),
        "rf_failure_routine_ptr": (216, 132),
        "dynamic_reloc_offset": (224, 136), "dynamic_reloc_section": (226, 140),
        "rf_verify_stack_ptr": (232, 144), "hot_patch_offset": (240, 148),
        "enclave_config": (248, 152), "volatile_metadata": (256, 156),
        "eh_continuation_table": (264, 160),
        "eh_continuation_count": (272, 164),
        "xfg_check": (280, 168), "xfg_dispatch": (288, 172),
        "xfg_table_dispatch": (296, 176), "cast_guard": (304, 180),
        "memcpy_guard": (312, 184),
    }

    def field(name: str, fmt: str | None = None):
        off = f[name][0 if is64 else 1]
        return get(off, fmt or word)

    timestamp = get(4, "<I")
    result.update({
        "timestamp": timestamp,
        "timestamp_iso": _iso(timestamp) if timestamp else None,
        "major_version": get(8, "<H"), "minor_version": get(10, "<H"),
        "global_flags_clear": get(12, "<I"),
        "global_flags_set": get(16, "<I"),
        "process_heap_flags": get(72 if is64 else 48, "<I"),
        "csd_version": get(76 if is64 else 52, "<H"),
        "dependent_load_flags": get(78 if is64 else 54, "<H"),
        "security_cookie": field("security_cookie"),
        "seh_table": field("seh_table"),
        "seh_count": field("seh_count"),
        "cfg_check_function": field("cfg_check"),
        "cfg_dispatch_function": field("cfg_dispatch"),
        "cfg_function_table": field("cfg_table"),
        "cfg_function_count": field("cfg_count"),
        "guard_flags": field("guard_flags", "<I"),
        "guard_address_taken_iat_table": field("addr_taken_iat_table"),
        "guard_address_taken_iat_count": field("addr_taken_iat_count"),
        "guard_longjump_table": field("longjump_table"),
        "guard_longjump_count": field("longjump_count"),
        "dynamic_value_reloc_table": field("dynamic_reloc_table"),
        "chpe_metadata_pointer": field("chpe_metadata"),
        "guard_rf_failure_routine": field("rf_failure_routine"),
        "dynamic_value_reloc_table_offset":
            field("dynamic_reloc_offset", "<I"),
        "dynamic_value_reloc_table_section":
            field("dynamic_reloc_section", "<H"),
        "hot_patch_table_offset": field("hot_patch_offset", "<I"),
        "enclave_configuration_pointer": field("enclave_config"),
        "volatile_metadata_pointer": field("volatile_metadata"),
        "guard_eh_continuation_table": field("eh_continuation_table"),
        "guard_eh_continuation_count": field("eh_continuation_count"),
        "guard_xfg_check_function": field("xfg_check"),
        "guard_xfg_dispatch_function": field("xfg_dispatch"),
        "guard_xfg_table_dispatch_function": field("xfg_table_dispatch"),
        "cast_guard_os_determined_failure_mode": field("cast_guard"),
        "guard_memcpy_function": field("memcpy_guard"),
    })
    dep = result["dependent_load_flags"] or 0
    result["dependent_load_flag_names"] = _flags(dep, _DEPENDENT_LOAD_FLAGS)
    result["security_cookie_present"] = bool(result["security_cookie"])
    guard = result["guard_flags"] or 0
    stride = (guard >> 28) & 0xF
    result["guard_flag_names"] = _flags(guard, _GUARD_FLAGS)
    result["cfg_instrumented"] = bool(guard & 0x100)
    result["cfg_function_table_present"] = bool(guard & 0x400)
    result["cfg_function_entry_size"] = 4 + stride if guard else None
    ci_off = f["code_integrity"][0 if is64 else 1]
    if ci_off + 12 <= effective:
        ci_flags, ci_catalog, ci_offset, _res = \
            struct.unpack_from("<HHII", data, base + ci_off)
        result["code_integrity"] = {"flags": ci_flags,
                                    "catalog": ci_catalog,
                                    "catalog_offset": ci_offset}
    else:
        result["code_integrity"] = None
    return result


def _pe_exception(ctx: dict, data: bytes) -> dict:
    """Exception directory (.pdata): 12-byte RUNTIME_FUNCTION entries."""
    result = {"present": False, "count": 0, "scanned": 0,
              "entry_size": 12, "valid_count": 0, "invalid_count": 0,
              "min_begin_rva": None, "max_end_rva": None,
              "total_covered_bytes": 0, "sorted_by_begin": True,
              "samples": [], "truncated": False}
    dir_rva, dir_size = ctx["dirs"][_DIR_EXCEPTION]
    if not dir_rva or not dir_size:
        return result
    base = _pe_rva_to_off(ctx, data, dir_rva)
    if base is None:
        return result
    result["present"] = True
    result["count"] = dir_size // 12
    scan = min(result["count"], _MAX_EXCEPTION_SCAN,
               max(0, (len(data) - base) // 12))
    result["truncated"] = scan < result["count"]
    prev_begin = None
    for i in range(scan):
        begin, end, unwind = struct.unpack_from("<III", data, base + i * 12)
        if len(result["samples"]) < _MAX_EXCEPTION_SAMPLES:
            result["samples"].append({"begin_rva": begin, "end_rva": end,
                                      "unwind_info_rva": unwind})
        if prev_begin is not None and begin < prev_begin:
            result["sorted_by_begin"] = False
        prev_begin = begin
        if end > begin:
            result["valid_count"] += 1
            result["total_covered_bytes"] += end - begin
            if result["min_begin_rva"] is None or begin < result["min_begin_rva"]:
                result["min_begin_rva"] = begin
            if result["max_end_rva"] is None or end > result["max_end_rva"]:
                result["max_end_rva"] = end
        else:
            result["invalid_count"] += 1
    result["scanned"] = scan
    return result


def _pe_skeleton() -> dict:
    return {"format": "unknown", "arch": None, "bits": None,
            "endian": "little", "header": None, "directories": [],
            "authenticode": _pe_authenticode_empty(),
            "debug": {"present": False, "count": 0, "entries": [],
                      "pdb_path": None, "guid": None, "age": None,
                      "truncated": False},
            "bound_imports": {"present": False, "count": 0, "modules": [],
                              "truncated": False},
            "load_config": {"present": False, "size": 0},
            "exception": {"present": False, "count": 0, "scanned": 0,
                          "entry_size": 12, "valid_count": 0,
                          "invalid_count": 0, "min_begin_rva": None,
                          "max_end_rva": None, "total_covered_bytes": 0,
                          "sorted_by_begin": True, "samples": [],
                          "truncated": False}}


def _pe_authenticode_empty() -> dict:
    return {"present": False, "signed": False, "pkcs7_present": False,
            "offset": None, "size": 0, "certificate_count": 0,
            "certificates": [], "trailing_bytes": 0,
            "malformed_entries": 0, "truncated": False,
            "chain_validation": "not performed (inventory only)",
            "note": "presence of a certificate table does not prove a "
                    "valid Authenticode signature"}


def pe_deep(data: bytes) -> dict:
    """Deep PE detail: header, Authenticode inventory, debug directory,
    bound imports, load config and exception directory.

    Returns a JSON-serialisable dict; non-PE / malformed input returns
    the same skeleton with ``format == "unknown"``.  Never raises.
    See the module docstring for the Authenticode honesty note and the
    legacy-shifted optional-header layout shim.
    """
    result = _pe_skeleton()
    try:
        data = _as_bytes(data)
        ctx = _pe_context(data)
        if ctx is None:
            return result
        result["format"] = "pe"
        result["arch"] = ctx["header"]["machine"]
        result["bits"] = ctx["header"]["bits"]
        result["header"] = ctx["header"]
        result["directories"] = [
            {"index": i, "name": _DIR_NAMES[i], "rva": rva, "size": size,
             "present": bool(rva)}
            for i, (rva, size) in enumerate(ctx["dirs"])]
        # The certificate directory's address is a file offset, not an RVA.
        result["directories"][_DIR_CERTIFICATE]["address_is_file_offset"] = True
        result["authenticode"] = _pe_authenticode(ctx, data)
        result["debug"] = _pe_debug(ctx, data)
        result["bound_imports"] = _pe_bound_imports(ctx, data)
        result["load_config"] = _pe_load_config(ctx, data)
        result["exception"] = _pe_exception(ctx, data)
        return result
    except Exception as exc:  # never raise on malformed input
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result


# ===================================================================== ELF
_ELF_TYPES = {0: "none", 1: "relocatable", 2: "executable",
              3: "shared-object", 4: "core"}
_ELF_OSABI = {0: "System V", 1: "HP-UX", 2: "NetBSD", 3: "Linux",
              6: "Solaris", 7: "AIX", 8: "IRIX", 9: "FreeBSD",
              10: "Tru64", 11: "Modesto", 12: "OpenBSD", 13: "OpenVMS",
              14: "NSK", 15: "AROS", 16: "Fenix OS", 17: "CloudABI",
              64: "ARM EABI", 97: "ARM", 255: "standalone"}
_PT_NAMES = {
    0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP",
    4: "PT_NOTE", 5: "PT_SHLIB", 6: "PT_PHDR", 7: "PT_TLS",
    0x6474E550: "PT_GNU_EH_FRAME", 0x6474E551: "PT_GNU_STACK",
    0x6474E552: "PT_GNU_RELRO", 0x6474E553: "PT_GNU_PROPERTY",
    0x6474E554: "PT_GNU_SFRAME", 0x6474E555: "PT_GNU_STACK_FLAGS",
    0x70000001: "PT_ARM_EXIDX", 0x70000002: "PT_ARM_PREEMPTMAP",
    0x70000003: "PT_ARM_ATTRIBUTES", 0x70000004: "PT_ARM_DEBUGOVERLAY",
    0x70000005: "PT_ARM_OVERLAYSECTION",
    0x6474E56F: "PT_GNU_HASH", 0x6FFFFFFA: "PT_SUNWBSS",
    0x6FFFFFFB: "PT_SUNWSTACK", 0x6FFFFFFC: "PT_SUNWDTRACE",
    0x6FFFFFFD: "PT_SUNWCAP", 0x6FFFFFFE: "PT_SUNW_EH_FRAME",
}
_DT_NAMES = {
    0: "DT_NULL", 1: "DT_NEEDED", 2: "DT_PLTRELSZ", 3: "DT_PLTGOT",
    4: "DT_HASH", 5: "DT_STRTAB", 6: "DT_SYMTAB", 7: "DT_RELA",
    8: "DT_RELASZ", 9: "DT_RELAENT", 10: "DT_STRSZ", 11: "DT_SYMENT",
    12: "DT_INIT", 13: "DT_FINI", 14: "DT_SONAME", 15: "DT_RPATH",
    16: "DT_SYMBOLIC", 17: "DT_REL", 18: "DT_RELSZ", 19: "DT_RELENT",
    20: "DT_PLTREL", 21: "DT_DEBUG", 22: "DT_TEXTREL", 23: "DT_JMPREL",
    24: "DT_BIND_NOW", 25: "DT_INIT_ARRAY", 26: "DT_FINI_ARRAY",
    27: "DT_INIT_ARRAYSZ", 28: "DT_FINI_ARRAYSZ", 29: "DT_RUNPATH",
    30: "DT_FLAGS", 32: "DT_PREINIT_ARRAY", 33: "DT_PREINIT_ARRAYSZ",
    34: "DT_SYMTAB_SHNDX", 0x6FFFFDF8: "DT_CHECKSUM",
    0x6FFFFDF9: "DT_PLTPADSZ", 0x6FFFFDFA: "DT_MOVEENT",
    0x6FFFFDFB: "DT_MOVESZ", 0x6FFFFDFC: "DT_FEATURE",
    0x6FFFFDFD: "DT_POSFLAG_1", 0x6FFFFDFE: "DT_SYMINSZ",
    0x6FFFFDFF: "DT_SYMINENT", 0x6FFFFE00: "DT_ADDRRNGLO",
    0x6FFFFEF5: "DT_GNU_HASH", 0x6FFFFEF6: "DT_TLSDESC_PLT",
    0x6FFFFEF7: "DT_TLSDESC_GOT", 0x6FFFFEF8: "DT_GNU_CONFLICT",
    0x6FFFFEF9: "DT_GNU_LIBLIST", 0x6FFFFEFA: "DT_CONFIG",
    0x6FFFFEFB: "DT_DEPAUDIT", 0x6FFFFEFC: "DT_AUDIT",
    0x6FFFFEFD: "DT_PLTPAD", 0x6FFFFEFE: "DT_MOVETAB",
    0x6FFFFEFF: "DT_SYMINFO", 0x6FFFFFF0: "DT_VERSYM",
    0x6FFFFFF9: "DT_RELACOUNT", 0x6FFFFFFA: "DT_RELCOUNT",
    0x6FFFFFFB: "DT_FLAGS_1", 0x6FFFFFFC: "DT_VERDEF",
    0x6FFFFFFD: "DT_VERDEFNUM", 0x6FFFFFFE: "DT_VERNEED",
    0x6FFFFFFF: "DT_VERNEEDNUM", 0x7FFFFFFD: "DT_AUXILIARY",
    0x7FFFFFFE: "DT_USED", 0x7FFFFFFF: "DT_FILTER",
}
_DT_FLAG_NAMES = {0x1: "ORIGIN", 0x2: "SYMBOLIC", 0x4: "TEXTREL",
             0x8: "BIND_NOW", 0x10: "STATIC_TLS"}
_DT_FLAGS_1_NAMES = {
    0x00000001: "NOW", 0x00000002: "GLOBAL", 0x00000004: "GROUP",
    0x00000008: "NODELETE", 0x00000010: "LOADFLTR",
    0x00000020: "INITFIRST", 0x00000040: "NOOPEN",
    0x00000080: "ORIGIN", 0x00000100: "DIRECT", 0x00000200: "TRANS",
    0x00000400: "INTERPOSE", 0x00000800: "NODEFLIB",
    0x00001000: "NODUMP", 0x00002000: "CONFALT",
    0x00004000: "ENDFILTEE", 0x00008000: "DISPRELDNE",
    0x00010000: "DISPRELPND", 0x00020000: "NODIRECT",
    0x00040000: "IGNMULDEF", 0x00080000: "NOKSYMS",
    0x00100000: "NOHDR", 0x00200000: "EDITED",
    0x00400000: "NORELOC", 0x00800000: "SYMINTPOSE",
    0x01000000: "GLOBAUDIT", 0x02000000: "SINGLETON",
    0x04000000: "STUB", 0x08000000: "PIE",
}
# Section types for version structures (distinct namespace from DT_*,
# despite the overlapping numeric values).
_SHT_DYNAMIC = 6
_SHT_GNU_VERDEF = 0x6FFFFFFD
_SHT_GNU_VERNEED = 0x6FFFFFFE
_VER_FLAGS = {0x1: "BASE", 0x2: "WEAK"}
_PT_LOAD, _PT_DYNAMIC, _PT_INTERP, _PT_NOTE, _PT_TLS = 1, 2, 3, 4, 7
_PT_GNU_RELRO = 0x6474E552
_DT_NEEDED, _DT_HASH, _DT_STRTAB, _DT_STRSZ = 1, 4, 5, 10
_DT_INIT, _DT_FINI, _DT_SONAME, _DT_RPATH = 12, 13, 14, 15
_DT_SYMBOLIC, _DT_PLTREL, _DT_TEXTREL, _DT_BIND_NOW = 16, 20, 22, 24
_DT_INIT_ARRAY, _DT_FINI_ARRAY = 25, 26
_DT_INIT_ARRAYSZ, _DT_FINI_ARRAYSZ, _DT_RUNPATH, _DT_FLAGS = 27, 28, 29, 30
_DT_PREINIT_ARRAY, _DT_PREINIT_ARRAYSZ = 32, 33
_DT_GNU_HASH = 0x6FFFFEF5
_DT_FLAGS_1, _DT_VERDEF, _DT_VERDEFNUM = 0x6FFFFFFB, 0x6FFFFFFC, 0x6FFFFFFD
_DT_VERNEED, _DT_VERNEEDNUM = 0x6FFFFFFE, 0x6FFFFFFF


def _elf_context(data: bytes) -> dict | None:
    """Header + sections + segments, or None if not a plausible ELF."""
    try:
        if len(data) < 16 or data[:4] != b"\x7fELF":
            return None
        if data[4] not in (1, 2) or data[5] not in (1, 2):
            return None
        is64 = data[4] == 2
        endian = "little" if data[5] == 1 else "big"
        e = "<" if endian == "little" else ">"
        if len(data) < (64 if is64 else 52):
            return None
        etype, machine, version = struct.unpack_from(e + "HHI", data, 16)
        if is64:
            entry, phoff, shoff = struct.unpack_from(e + "QQQ", data, 24)
            eflags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx = \
                struct.unpack_from(e + "IHHHHHH", data, 48)
        else:
            entry, phoff, shoff = struct.unpack_from(e + "III", data, 24)
            eflags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx = \
                struct.unpack_from(e + "IHHHHHH", data, 36)
        header = {
            "type": _ELF_TYPES.get(etype, etype), "type_id": etype,
            "is_core": etype == 4,
            "machine": MACHINE_ELF.get(machine, machine),
            "machine_id": machine,
            "version": version,
            "osabi": _ELF_OSABI.get(data[7], data[7]),
            "osabi_id": data[7], "abi_version": data[8],
            "bits": 64 if is64 else 32, "endian": endian,
            "entry_point": entry, "flags": eflags,
            "header_size": ehsize,
            "program_header_offset": phoff,
            "section_header_offset": shoff,
            "interpreter": None,
        }
        ctx = {"is64": is64, "e": e, "header": header,
               "phoff": phoff, "phentsize": phentsize, "phnum": phnum,
               "shoff": shoff, "shentsize": shentsize,
               "sections": [], "segments": []}

        def section_at(index: int) -> dict | None:
            if not shoff or shentsize < (64 if is64 else 40):
                return None
            off = shoff + index * shentsize
            if off < 0 or off + (64 if is64 else 40) > len(data):
                return None
            if is64:
                name_i, stype, sflags, addr, offset, size, link, info, \
                    _align, entsize = struct.unpack_from(
                        e + "IIQQQQIIQQ", data, off)
            else:
                name_i, stype, sflags, addr, offset, size, link, info, \
                    _align, entsize = struct.unpack_from(
                        e + "IIIIIIIIII", data, off)
            return {"index": index, "name_i": name_i, "name": "",
                    "type": stype, "flags": sflags, "vaddr": addr,
                    "offset": offset, "size": size, "link": link,
                    "info": info, "entsize": entsize}

        first = section_at(0) if shoff else None
        if first is not None:  # extended numbering in section header 0
            if shnum == 0:
                shnum = first["size"]
            if shstrndx == 0xFFFF:
                shstrndx = first["link"]
            if phnum == 0xFFFF:  # PN_XNUM
                phnum = first["info"]
        sections = []
        for i in range(min(shnum, _MAX_SECTIONS)):
            sect = section_at(i)
            if sect is None:
                break
            sections.append(sect)
        if 0 <= shstrndx < len(sections):
            tab = sections[shstrndx]
            for sect in sections:
                sect["name"] = _elf_strtab_str(data, tab, sect["name_i"])
        ctx["sections"] = sections

        segments = []
        if phoff and phentsize >= (56 if is64 else 32):
            for i in range(min(phnum, _MAX_SEGMENTS)):
                off = phoff + i * phentsize
                if off + (56 if is64 else 32) > len(data):
                    break
                if is64:
                    ptype, pflags, poff, vaddr, paddr, filesz, memsz, \
                        align = struct.unpack_from(e + "IIQQQQQQ", data, off)
                else:
                    ptype, poff, vaddr, paddr, filesz, memsz, pflags, \
                        align = struct.unpack_from(e + "IIIIIIII", data, off)
                segments.append({"index": i, "type": ptype,
                                 "flags": pflags, "offset": poff,
                                 "vaddr": vaddr, "paddr": paddr,
                                 "size": filesz, "memsz": memsz,
                                 "align": align})
                if ptype == _PT_INTERP and header["interpreter"] is None:
                    header["interpreter"] = _cstr(
                        data, poff, min(_MAX_STR, filesz) if filesz
                        else _MAX_STR) or None
        ctx["segments"] = segments
        return ctx
    except (struct.error, IndexError, OverflowError):
        return None


def _elf_strtab_str(data: bytes, tab: dict | None, name_i: int) -> str:
    if not tab or name_i < 0 or name_i >= tab["size"]:
        return ""
    start = tab["offset"] + name_i
    if start >= len(data):
        return ""
    return _cstr(data, start,
                 min(512, tab["size"] - name_i, len(data) - start))


def _elf_vaddr_to_off(ctx: dict, data: bytes, addr: int) -> int | None:
    for seg in ctx["segments"]:
        if seg["type"] == _PT_LOAD and seg["size"] and \
                seg["vaddr"] <= addr < seg["vaddr"] + seg["size"]:
            return seg["offset"] + (addr - seg["vaddr"])
    # Best effort for synthetic files that store file offsets as vaddrs.
    return addr if 0 <= addr < len(data) else None


def _elf_dynamic(ctx: dict, data: bytes) -> tuple[dict, dict]:
    """(dynamic summary, raw tag -> [values]) from PT_DYNAMIC/.dynamic."""
    result = {"present": False, "source": None, "tag_count": 0,
              "tags": [], "needed": [], "soname": None,
              "rpath": None, "rpath_list": [], "runpath": None,
              "runpath_list": [], "flags": {"value": None, "names": []},
              "flags_1": {"value": None, "names": []},
              "init": None, "fini": None,
              "init_array": None, "fini_array": None,
              "preinit_array": None, "hash_style": "none",
              "bind_now": False, "bind_now_sources": [],
              "relro": {"present": False, "level": "none"},
              "textrel": False, "symbolic": False, "plt_rel": None,
              "truncated": False}
    raw: dict[int, list[int]] = {}
    is64, e = ctx["is64"], ctx["e"]
    entry_size = 16 if is64 else 8
    fmt = e + ("qQ" if is64 else "iI")

    seg = next((s for s in ctx["segments"] if s["type"] == _PT_DYNAMIC),
               None)
    sect = next((s for s in ctx["sections"] if s["type"] == _SHT_DYNAMIC),
                None)
    if seg is not None and seg["size"]:
        base, size, source = seg["offset"], seg["size"], "segment"
    elif sect is not None and sect["size"]:
        base, size, source = sect["offset"], sect["size"], "section"
    else:
        # RELRO can still be reported from program headers alone.
        relro = any(s["type"] == _PT_GNU_RELRO for s in ctx["segments"])
        result["relro"] = {"present": relro,
                           "level": "partial" if relro else "none"}
        return result, raw
    result.update(present=True, source=source)
    count = min(size // entry_size, _MAX_DYNAMIC_TAGS,
                max(0, (len(data) - base) // entry_size)
                if base < len(data) else 0)
    for i in range(count):
        tag, value = struct.unpack_from(fmt, data, base + i * entry_size)
        tag &= (1 << 64) - 1 if is64 else (1 << 32) - 1
        raw.setdefault(tag, []).append(value)
        result["tag_count"] += 1
        if len(result["tags"]) < _MAX_DYNAMIC_LISTED:
            result["tags"].append({
                "tag": tag, "name": _DT_NAMES.get(tag, f"DT_{tag:#x}"),
                "value": value})
        if tag == 0:  # DT_NULL terminates
            break
    if size // entry_size > count:
        result["truncated"] = True

    def first(tag: int):
        values = raw.get(tag)
        return values[0] if values else None

    # String table: DT_STRTAB (a vaddr) + DT_STRSZ, else linked .dynstr.
    strtab_off = None
    strtab_size = first(_DT_STRSZ)
    if first(_DT_STRTAB) is not None:
        strtab_off = _elf_vaddr_to_off(ctx, data, first(_DT_STRTAB))
    if strtab_off is None:
        dynstr = None
        if sect is not None and 0 <= sect["link"] < len(ctx["sections"]):
            dynstr = ctx["sections"][sect["link"]]
        if dynstr is None:
            dynstr = next((s for s in ctx["sections"]
                           if s["name"] == ".dynstr"), None)
        if dynstr is not None:
            strtab_off, strtab_size = dynstr["offset"], dynstr["size"]
    ctx["_dynstr"] = (strtab_off, strtab_size)

    def dynstr(offset: int) -> str:
        if strtab_off is None or offset < 0:
            return ""
        if strtab_size is not None and offset >= strtab_size:
            return ""
        start = strtab_off + offset
        if start >= len(data):
            return ""
        limit = _MAX_STR
        if strtab_size is not None:
            limit = min(limit, strtab_size - offset)
        return _cstr(data, start, limit)

    ctx["_dynstr_fn"] = dynstr
    result["needed"] = [dynstr(v) for v in
                        raw.get(_DT_NEEDED, [])[:_MAX_NEEDED]]
    if first(_DT_SONAME) is not None:
        result["soname"] = dynstr(first(_DT_SONAME)) or None
    for key, tag in (("rpath", _DT_RPATH), ("runpath", _DT_RUNPATH)):
        if first(tag) is not None:
            text = dynstr(first(tag))
            result[key] = text or None
            result[key + "_list"] = [p for p in text.split(":") if p] \
                if text else []
    if first(_DT_FLAGS) is not None:
        value = first(_DT_FLAGS)
        result["flags"] = {"value": value,
                           "names": _flags(value, _DT_FLAG_NAMES)}
    if first(_DT_FLAGS_1) is not None:
        value = first(_DT_FLAGS_1)
        result["flags_1"] = {"value": value,
                             "names": _flags(value, _DT_FLAGS_1_NAMES)}
    result["init"] = first(_DT_INIT)
    result["fini"] = first(_DT_FINI)
    ptr_size = 8 if is64 else 4
    for key, addr_tag, size_tag in (
            ("init_array", _DT_INIT_ARRAY, _DT_INIT_ARRAYSZ),
            ("fini_array", _DT_FINI_ARRAY, _DT_FINI_ARRAYSZ),
            ("preinit_array", _DT_PREINIT_ARRAY, _DT_PREINIT_ARRAYSZ)):
        if first(addr_tag) is not None:
            size = first(size_tag) or 0
            result[key] = {"address": first(addr_tag), "size": size,
                           "count": size // ptr_size}
    has_sysv, has_gnu = _DT_HASH in raw, _DT_GNU_HASH in raw
    result["hash_style"] = ("both" if has_sysv and has_gnu else
                            "gnu" if has_gnu else
                            "sysv" if has_sysv else "none")
    sources = []
    if _DT_BIND_NOW in raw:
        sources.append("DT_BIND_NOW")
    if (first(_DT_FLAGS) or 0) & 0x8:
        sources.append("DT_FLAGS BIND_NOW")
    if (first(_DT_FLAGS_1) or 0) & 0x1:
        sources.append("DT_FLAGS_1 NOW")
    result["bind_now"] = bool(sources)
    result["bind_now_sources"] = sources
    relro = any(s["type"] == _PT_GNU_RELRO for s in ctx["segments"])
    result["relro"] = {
        "present": relro,
        "level": ("full" if relro and sources else
                  "partial" if relro else "none")}
    result["textrel"] = _DT_TEXTREL in raw or \
        bool((first(_DT_FLAGS) or 0) & 0x4)
    result["symbolic"] = _DT_SYMBOLIC in raw or \
        bool((first(_DT_FLAGS) or 0) & 0x2)
    plt_rel = first(_DT_PLTREL)
    result["plt_rel"] = {7: "RELA", 17: "REL"}.get(plt_rel, plt_rel)
    return result, raw


def _elf_version_needs(ctx: dict, data: bytes, raw: dict) -> dict:
    result = {"present": False, "count": 0, "files": [],
              "truncated": False}
    e = ctx["e"]
    dynstr = ctx.get("_dynstr_fn") or (lambda _off: "")
    base = None
    claimed = None
    if raw.get(_DT_VERNEED):
        base = _elf_vaddr_to_off(ctx, data, raw[_DT_VERNEED][0])
        claimed = raw.get(_DT_VERNEEDNUM, [None])[0]
    if base is None:
        sect = next((s for s in ctx["sections"]
                     if s["type"] == _SHT_GNU_VERNEED), None)
        if sect is not None and sect["size"]:
            base = sect["offset"]
            claimed = sect["info"] or None
            if 0 <= sect["link"] < len(ctx["sections"]):
                tab = ctx["sections"][sect["link"]]
                dynstr = lambda off, tab=tab: _elf_strtab_str(data, tab, off)
    if base is None or base + 16 > len(data):
        return result
    result["present"] = True
    total_versions = 0
    pos, seen = base, set()
    while pos is not None and pos + 16 <= len(data) \
            and pos not in seen \
            and len(result["files"]) < _MAX_VERSION_FILES:
        seen.add(pos)
        version, cnt, file_off, aux_off, next_off = \
            struct.unpack_from(e + "HHIII", data, pos)
        versions = []
        aux_pos = pos + aux_off if aux_off else None
        aux_seen = set()
        while aux_pos is not None and aux_pos + 16 <= len(data) \
                and aux_pos not in aux_seen \
                and len(versions) < _MAX_VERSIONS_PER_FILE \
                and total_versions < _MAX_VERSIONS_TOTAL:
            aux_seen.add(aux_pos)
            vhash, vflags, other, name_off, vnext = \
                struct.unpack_from(e + "IHHII", data, aux_pos)
            versions.append({"name": dynstr(name_off), "hash": vhash,
                             "flags": vflags,
                             "flag_names": _flags(vflags, _VER_FLAGS),
                             "weak": bool(vflags & 0x2), "other": other})
            total_versions += 1
            aux_pos = aux_pos + vnext if vnext else None
        if cnt > len(versions):
            result["truncated"] = True
        result["files"].append({"file": dynstr(file_off),
                                "version": version, "count": cnt,
                                "versions": versions})
        pos = pos + next_off if next_off else None
    result["count"] = claimed if claimed is not None \
        else len(result["files"])
    if claimed is not None and claimed > len(result["files"]):
        result["truncated"] = True
    return result


def _elf_version_defs(ctx: dict, data: bytes, raw: dict) -> dict:
    result = {"present": False, "count": 0, "definitions": [],
              "truncated": False}
    e = ctx["e"]
    dynstr = ctx.get("_dynstr_fn") or (lambda _off: "")
    base = None
    claimed = None
    if raw.get(_DT_VERDEF):
        base = _elf_vaddr_to_off(ctx, data, raw[_DT_VERDEF][0])
        claimed = raw.get(_DT_VERDEFNUM, [None])[0]
    if base is None:
        sect = next((s for s in ctx["sections"]
                     if s["type"] == _SHT_GNU_VERDEF), None)
        if sect is not None and sect["size"]:
            base = sect["offset"]
            claimed = sect["info"] or None
            if 0 <= sect["link"] < len(ctx["sections"]):
                tab = ctx["sections"][sect["link"]]
                dynstr = lambda off, tab=tab: _elf_strtab_str(data, tab, off)
    if base is None or base + 20 > len(data):
        return result
    result["present"] = True
    pos, seen = base, set()
    while pos is not None and pos + 20 <= len(data) \
            and pos not in seen \
            and len(result["definitions"]) < _MAX_VERSION_FILES:
        seen.add(pos)
        version, vflags, ndx, cnt, vhash, aux_off, next_off = \
            struct.unpack_from(e + "HHHHIII", data, pos)
        names = []
        aux_pos = pos + aux_off if aux_off else None
        aux_seen = set()
        while aux_pos is not None and aux_pos + 8 <= len(data) \
                and aux_pos not in aux_seen \
                and len(names) < _MAX_VERSIONS_PER_FILE:
            aux_seen.add(aux_pos)
            name_off, vnext = struct.unpack_from(e + "II", data, aux_pos)
            names.append(dynstr(name_off))
            aux_pos = aux_pos + vnext if vnext else None
        result["definitions"].append({
            "name": names[0] if names else "",
            "aux_names": names[1:], "version": version,
            "flags": vflags, "flag_names": _flags(vflags, _VER_FLAGS),
            "base": bool(vflags & 0x1), "weak": bool(vflags & 0x2),
            "index": ndx, "count": cnt, "hash": vhash})
        pos = pos + next_off if next_off else None
    result["count"] = claimed if claimed is not None \
        else len(result["definitions"])
    if claimed is not None and claimed > len(result["definitions"]):
        result["truncated"] = True
    return result


def _elf_program_headers(ctx: dict) -> dict:
    by_type: dict[str, int] = {}
    segments = []
    for seg in ctx["segments"]:
        name = _PT_NAMES.get(seg["type"], f"PT_{seg['type']:#x}")
        by_type[name] = by_type.get(name, 0) + 1
        if len(segments) < _MAX_SEGMENTS_LISTED:
            flags = ("r" if seg["flags"] & 4 else "-") + \
                    ("w" if seg["flags"] & 2 else "-") + \
                    ("x" if seg["flags"] & 1 else "-")
            segments.append({
                "index": seg["index"], "type": name,
                "type_id": seg["type"], "flags": flags,
                "flags_value": seg["flags"], "offset": seg["offset"],
                "vaddr": seg["vaddr"], "paddr": seg["paddr"],
                "file_size": seg["size"], "mem_size": seg["memsz"],
                "align": seg["align"]})
    return {"count": len(ctx["segments"]), "by_type": by_type,
            "segments": segments,
            "truncated": len(ctx["segments"]) > _MAX_SEGMENTS_LISTED}


def _elf_tls(ctx: dict) -> dict:
    result = {"present": False, "vaddr": None, "offset": None,
              "file_size": 0, "mem_size": 0, "align": None,
              "flags": None, "sections": {}}
    seg = next((s for s in ctx["segments"] if s["type"] == _PT_TLS), None)
    if seg is not None:
        result.update(present=True, vaddr=seg["vaddr"],
                      offset=seg["offset"], file_size=seg["size"],
                      mem_size=seg["memsz"], align=seg["align"],
                      flags=seg["flags"])
    for sect in ctx["sections"]:
        if sect["name"] in (".tdata", ".tbss", ".tcommon"):
            result["sections"][sect["name"]] = sect["size"]
    return result


# Core-dump notes (name "CORE").  Register state is counted, not decoded.
_NT_CORE = {
    1: "NT_PRSTATUS", 2: "NT_FPREGSET", 3: "NT_PRPSINFO",
    4: "NT_TASKSTRUCT", 5: "NT_PLATFORM", 6: "NT_AUXV",
    0x46494C45: "NT_FILE", 0x53494749: "NT_SIGINFO",
    0x46E62B7F: "NT_PRXFPREG", 0x200: "NT_386_TLS",
    0x201: "NT_386_IOPERM", 0x202: "NT_X86_XSTATE",
    0x100: "NT_PPC_VMX", 0x101: "NT_PPC_SPE", 0x102: "NT_PPC_VSX",
    0x103: "NT_PPC_TAR", 0x104: "NT_PPC_PPR", 0x105: "NT_PPC_DSCR",
    0x106: "NT_PPC_EBB", 0x107: "NT_PPC_PMU", 0x108: "NT_PPC_TM_CGPR",
    0x109: "NT_PPC_TM_CFPR", 0x10A: "NT_PPC_TM_CVMX",
    0x10B: "NT_PPC_TM_CVSX", 0x10C: "NT_PPC_TM_SPR",
    0x10D: "NT_PPC_TM_CTAR", 0x10E: "NT_PPC_TM_CPPR",
    0x10F: "NT_PPC_TM_CDSCR", 0x400: "NT_ARM_VFP",
    0x401: "NT_ARM_TLS", 0x402: "NT_ARM_HW_BREAK",
    0x403: "NT_ARM_HW_WATCH", 0x404: "NT_ARM_SYSTEM_CALL",
    0x405: "NT_ARM_SVE", 0x406: "NT_ARM_PAC_MASK",
    0x407: "NT_ARM_PACA_KEYS", 0x408: "NT_ARM_PACG_KEYS",
    0x409: "NT_ARM_TAGGED_ADDR_CTRL", 0x40A: "NT_ARM_PAC_ENABLED_KEYS",
    0x900: "NT_S390_HIGH_GPRS", 0x901: "NT_S390_TIMER",
    0x902: "NT_S390_TODCMP", 0x903: "NT_S390_TODPREG",
    0x904: "NT_S390_CTRS", 0x905: "NT_S390_PREFIX",
    0x906: "NT_S390_LAST_BREAK", 0x907: "NT_S390_SYSTEM_CALL",
    0x908: "NT_S390_TDB", 0x909: "NT_S390_VXRS_LOW",
    0x90A: "NT_S390_VXRS_HIGH", 0x90B: "NT_S390_GS_CB",
    0x90C: "NT_S390_GS_BC", 0x90D: "NT_S390_RI_CB",
    0x90E: "NT_S390_PV_CPU_DATA",
}
_AT_NAMES = {0: "AT_NULL", 1: "AT_IGNORE", 2: "AT_EXECFD",
             3: "AT_PHDR", 4: "AT_PHENT", 5: "AT_PHNUM",
             6: "AT_PAGESZ", 7: "AT_BASE", 8: "AT_FLAGS",
             9: "AT_ENTRY", 11: "AT_UID", 12: "AT_EUID",
             13: "AT_GID", 14: "AT_EGID", 15: "AT_PLATFORM",
             16: "AT_HWCAP", 17: "AT_CLKTCK", 18: "AT_FPUCW",
             23: "AT_SECURE", 25: "AT_RANDOM", 26: "AT_HWCAP2",
             31: "AT_EXECFN", 32: "AT_SYSINFO",
             33: "AT_SYSINFO_EHDR", 51: "AT_MINSIGSTKSZ"}


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _core_nt_file(data: bytes, desc_off: int, desc_size: int,
                  ctx: dict) -> dict:
    """NT_FILE: count, page_size, (start, end) pairs, then file names.

    ``count``/``page_size``/addresses are C ``long`` sized (8 bytes in
    ELF64 cores, 4 in ELF32 cores).
    """
    result = {"count": 0, "page_size": None, "files": [],
              "truncated": False, "malformed": False}
    e = ctx["e"]
    word = 8 if ctx["is64"] else 4
    fmt = e + ("Q" if ctx["is64"] else "I")
    if desc_size < 2 * word:
        result["malformed"] = True
        return result
    count = struct.unpack_from(fmt, data, desc_off)[0]
    page_size = struct.unpack_from(fmt, data, desc_off + word)[0]
    result.update(count=count, page_size=page_size)
    pairs_off = desc_off + 2 * word
    if count > 1000000 or pairs_off + count * 2 * word > \
            desc_off + desc_size:
        result["malformed"] = True
        return result
    names_off = pairs_off + count * 2 * word
    names_end = desc_off + desc_size
    pos = names_off
    for i in range(count):
        start = struct.unpack_from(fmt, data, pairs_off + i * 2 * word)[0]
        end = struct.unpack_from(fmt, data,
                                 pairs_off + i * 2 * word + word)[0]
        name = _cstr(data, pos, min(_MAX_STR, max(0, names_end - pos))) \
            if pos < names_end else ""
        pos += len(name.encode("utf-8", "replace")) + 1
        if len(result["files"]) < _MAX_CORE_FILES_LISTED:
            result["files"].append({"start": start, "end": end,
                                    "name": name})
    result["truncated"] = count > _MAX_CORE_FILES_LISTED
    return result


def _core_prpsinfo(data: bytes, desc_off: int, desc_size: int,
                   ctx: dict) -> dict | None:
    """Best-effort elf_prpsinfo decode (layout differs 32/64-bit)."""
    e = ctx["e"]
    if ctx["is64"]:
        # state/sname/zomb/nice, pad, flag(8), uid, gid, pid, ppid,
        # pgrp, sid, fname[16], psargs[80]
        if desc_size < 56:
            return None
        uid, gid, pid, ppid, pgrp, sid = struct.unpack_from(
            e + "IIIIII", data, desc_off + 16)
        fname_off, psargs_off = desc_off + 40, desc_off + 56
    else:
        if desc_size < 44:
            return None
        uid, gid = struct.unpack_from(e + "HH", data, desc_off + 8)
        pid, ppid, pgrp, sid = struct.unpack_from(
            e + "IIII", data, desc_off + 12)
        fname_off, psargs_off = desc_off + 28, desc_off + 44
    end = desc_off + desc_size
    return {"state": chr(data[desc_off]) if 32 <= data[desc_off] < 127
            else data[desc_off],
            "uid": uid, "gid": gid, "pid": pid, "ppid": ppid,
            "pgrp": pgrp, "sid": sid,
            "fname": _cstr(data, fname_off,
                           min(16, max(0, end - fname_off))),
            "psargs": _cstr(data, psargs_off,
                            min(80, max(0, end - psargs_off)))}


def _elf_core(ctx: dict, data: bytes) -> dict:
    result = {"is_core": ctx["header"]["is_core"], "note_count": 0,
              "notes_by_type": {}, "thread_count": 0,
              "prstatus_count": 0, "fpregset_count": 0,
              "siginfo_present": False, "prpsinfo": None,
              "auxv": None, "mapped_files": None,
              "load_segment_count": 0, "load_file_bytes": 0,
              "load_mem_bytes": 0, "truncated": False}
    loads = [s for s in ctx["segments"] if s["type"] == _PT_LOAD]
    result["load_segment_count"] = len(loads)
    result["load_file_bytes"] = sum(s["size"] for s in loads)
    result["load_mem_bytes"] = sum(s["memsz"] for s in loads)
    if not result["is_core"]:
        return result
    e = ctx["e"]
    for seg in ctx["segments"]:
        if seg["type"] != _PT_NOTE or not seg["size"]:
            continue
        pos = seg["offset"]
        end = min(len(data), pos + seg["size"])
        while pos + 12 <= end:
            if result["note_count"] >= _MAX_CORE_NOTES:
                result["truncated"] = True
                return result
            namesz, descsz, ntype = struct.unpack_from(e + "III", data, pos)
            name_off = pos + 12
            desc_off = name_off + _align4(namesz)
            next_pos = desc_off + _align4(descsz)
            if namesz > 4096 or desc_off > end or \
                    desc_off + descsz > end or next_pos <= pos:
                break  # malformed note: stop this segment
            name = data[name_off:name_off + namesz].split(b"\x00")[0] \
                .decode("utf-8", "replace")
            type_name = _NT_CORE.get(ntype, f"NT_{ntype:#x}") \
                if name in ("CORE", "LINUX", "") else f"{name}:{ntype}"
            result["note_count"] += 1
            result["notes_by_type"][type_name] = \
                result["notes_by_type"].get(type_name, 0) + 1
            if ntype == 1:      # NT_PRSTATUS: one per thread
                result["prstatus_count"] += 1
            elif ntype == 2:    # NT_FPREGSET
                result["fpregset_count"] += 1
            elif ntype == 0x53494749:  # NT_SIGINFO
                result["siginfo_present"] = True
            elif ntype == 3 and result["prpsinfo"] is None:
                result["prpsinfo"] = _core_prpsinfo(
                    data, desc_off, descsz, ctx)
            elif ntype == 0x46494C45 and result["mapped_files"] is None:
                result["mapped_files"] = _core_nt_file(
                    data, desc_off, descsz, ctx)
            elif ntype == 6 and result["auxv"] is None:  # NT_AUXV
                word = 8 if ctx["is64"] else 4
                fmt = e + ("qQ" if ctx["is64"] else "iI")
                entries = []
                for i in range(min(descsz // (2 * word), 256)):
                    atype, avalue = struct.unpack_from(
                        fmt, data, desc_off + i * 2 * word)
                    entries.append({
                        "type": _AT_NAMES.get(atype, f"AT_{atype}"),
                        "type_id": atype, "value": avalue})
                    if atype == 0:
                        break
                result["auxv"] = {"count": len(entries),
                                  "entries": entries[:64]}
            pos = next_pos
    result["thread_count"] = result["prstatus_count"]
    return result


def _elf_skeleton() -> dict:
    return {"format": "unknown", "arch": None, "bits": None,
            "endian": None, "header": None,
            "dynamic": {"present": False, "source": None, "tag_count": 0,
                        "tags": [], "needed": [], "soname": None,
                        "rpath": None, "rpath_list": [], "runpath": None,
                        "runpath_list": [],
                        "flags": {"value": None, "names": []},
                        "flags_1": {"value": None, "names": []},
                        "init": None, "fini": None, "init_array": None,
                        "fini_array": None, "preinit_array": None,
                        "hash_style": "none", "bind_now": False,
                        "bind_now_sources": [],
                        "relro": {"present": False, "level": "none"},
                        "textrel": False, "symbolic": False,
                        "plt_rel": None, "truncated": False},
            "version_needs": {"present": False, "count": 0, "files": [],
                              "truncated": False},
            "version_defs": {"present": False, "count": 0,
                             "definitions": [], "truncated": False},
            "program_headers": {"count": 0, "by_type": {},
                                "segments": [], "truncated": False},
            "tls": {"present": False, "vaddr": None, "offset": None,
                    "file_size": 0, "mem_size": 0, "align": None,
                    "flags": None, "sections": {}},
            "core": {"is_core": False, "note_count": 0,
                     "notes_by_type": {}, "thread_count": 0,
                     "prstatus_count": 0, "fpregset_count": 0,
                     "siginfo_present": False, "prpsinfo": None,
                     "auxv": None, "mapped_files": None,
                     "load_segment_count": 0, "load_file_bytes": 0,
                     "load_mem_bytes": 0, "truncated": False}}


def elf_deep(data: bytes) -> dict:
    """Deep ELF detail: header, dynamic tags, version needs/defs,
    program headers, TLS segment and core-dump note summary.

    Returns a JSON-serialisable dict; non-ELF / malformed input returns
    the same skeleton with ``format == "unknown"``.  Never raises.
    Dynamic info comes from PT_DYNAMIC when present (so stripped
    binaries without section headers still work), falling back to the
    .dynamic section.
    """
    result = _elf_skeleton()
    try:
        data = _as_bytes(data)
        ctx = _elf_context(data)
        if ctx is None:
            return result
        result["format"] = "elf"
        result["arch"] = ctx["header"]["machine"]
        result["bits"] = ctx["header"]["bits"]
        result["endian"] = ctx["header"]["endian"]
        result["header"] = ctx["header"]
        dynamic, raw = _elf_dynamic(ctx, data)
        result["dynamic"] = dynamic
        result["version_needs"] = _elf_version_needs(ctx, data, raw)
        result["version_defs"] = _elf_version_defs(ctx, data, raw)
        result["program_headers"] = _elf_program_headers(ctx)
        result["tls"] = _elf_tls(ctx)
        result["core"] = _elf_core(ctx, data)
        return result
    except Exception as exc:  # never raise on malformed input
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
