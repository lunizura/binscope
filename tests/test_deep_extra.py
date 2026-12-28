"""Synthetic-fixture tests for bintriage.deep_extra (pe_deep / elf_deep).

Builders copy the patterns from examples/make_samples.py and
tests/test_pe_extra.py / test_elf_macho_extra.py, extended for the
directories and dynamic structures deep_extra parses.  The PE builder
writes the *standard* optional-header layout by default and can also
write the legacy-shifted layout used by the older synthetic samples.
One test cross-checks elf_deep against readelf on /usr/bin/python3.12
(skipped when either is unavailable).
"""
import json
import os
import re
import shutil
import struct
import subprocess
import uuid

import pytest

from bintriage.deep_extra import elf_deep, pe_deep

# ---------------------------------------------------------------- PE builder
SECTION_RVA = 0x1000
SECTION_OFF = 0x200
IMAGE_BASE64 = 0x140000000
IMAGE_BASE32 = 0x400000


class PEBuilder:
    """One-section PE32/PE32+ with room to plant directories."""

    def __init__(self, is64=True, section_size=0x2000, machine=None,
                 subsystem=3, subsystem_version=(6, 0), linker=(14, 39),
                 dll_chars=0x4160, characteristics=0x0022,
                 timestamp=0x66000000, legacy=False,
                 stack_reserve=0x100000, stack_commit=0x1000,
                 heap_reserve=0x100000, heap_commit=0x2000):
        self.is64 = is64
        self.section_size = section_size
        self.machine = machine if machine is not None else \
            (0x8664 if is64 else 0x14C)
        self.subsystem = subsystem
        self.subsystem_version = subsystem_version
        self.linker = linker
        self.dll_chars = dll_chars
        self.characteristics = characteristics
        self.timestamp = timestamp
        self.legacy = legacy
        self.stack_reserve = stack_reserve
        self.stack_commit = stack_commit
        self.heap_reserve = heap_reserve
        self.heap_commit = heap_commit
        self.image_base = IMAGE_BASE64 if is64 else IMAGE_BASE32
        self.blob = bytearray(section_size)
        self.cursor = 0
        self.dirs = {}

    @property
    def cert_offset(self):
        """File offset just past the section (where appended data lands)."""
        return SECTION_OFF + self.section_size

    def alloc(self, data=b"", align=4):
        self.cursor = (self.cursor + align - 1) // align * align
        off = self.cursor
        self.blob[off:off + len(data)] = data
        self.cursor += max(len(data), 1)
        return off, SECTION_RVA + off

    def put(self, off, fmt, *values):
        struct.pack_into(fmt, self.blob, off, *values)

    def set_dir(self, index, rva, size):
        self.dirs[index] = (rva, size)

    def finish(self, appended=b""):
        headers = bytearray(SECTION_OFF)
        headers[0:2] = b"MZ"
        struct.pack_into("<I", headers, 0x3C, 0x80)
        headers[0x80:0x84] = b"PE\x00\x00"
        coff = 0x84
        opt_size = 240 if self.is64 else 224
        struct.pack_into("<HHIIIHH", headers, coff, self.machine, 1,
                         self.timestamp, 0, 0, opt_size,
                         self.characteristics)
        opt = coff + 20
        struct.pack_into("<HBB", headers, opt,
                         0x20B if self.is64 else 0x10B,
                         self.linker[0], self.linker[1])
        struct.pack_into("<I", headers, opt + 4, 0x1000)    # size of code
        struct.pack_into("<I", headers, opt + 16, SECTION_RVA)  # entry
        struct.pack_into("<I", headers, opt + 20, SECTION_RVA)  # base of code
        if self.is64:
            struct.pack_into("<Q", headers, opt + 24, self.image_base)
        else:
            struct.pack_into("<I", headers, opt + 24, SECTION_RVA)
            struct.pack_into("<I", headers, opt + 28, self.image_base)
        struct.pack_into("<II", headers, opt + 32, 0x1000, 0x200)
        struct.pack_into("<HHHHHH", headers, opt + 40,
                         6, 0, 1, 2,
                         self.subsystem_version[0],
                         self.subsystem_version[1])
        struct.pack_into("<III", headers, opt + 56, 0x3000, SECTION_OFF,
                         0x1234)  # size of image/headers, checksum
        word = "<Q" if self.is64 else "<I"
        step = 8 if self.is64 else 4
        dirs_rel = 112 if self.is64 else 96
        if self.legacy:
            # Old bintriage synthetic layout: subsystem/DLL characteristics
            # where NumberOfRvaAndSizes belongs, directories shifted by 4.
            struct.pack_into("<HH", headers, opt + dirs_rel - 4,
                             self.subsystem, self.dll_chars)
            struct.pack_into("<I", headers, opt + dirs_rel, 16)
            dirs_off = opt + dirs_rel + 4
        else:
            struct.pack_into("<HH", headers, opt + 68,
                             self.subsystem, self.dll_chars)
            struct.pack_into(word, headers, opt + 72, self.stack_reserve)
            struct.pack_into(word, headers, opt + 72 + step,
                             self.stack_commit)
            struct.pack_into(word, headers, opt + 72 + 2 * step,
                             self.heap_reserve)
            struct.pack_into(word, headers, opt + 72 + 3 * step,
                             self.heap_commit)
            struct.pack_into("<I", headers, opt + dirs_rel - 4, 16)
            dirs_off = opt + dirs_rel
        for index, (rva, size) in self.dirs.items():
            struct.pack_into("<II", headers, dirs_off + index * 8, rva, size)
        sect = opt + opt_size
        headers[sect:sect + 8] = b".text\x00\x00\x00"
        struct.pack_into("<IIII", headers, sect + 8, self.section_size,
                         SECTION_RVA, self.section_size, SECTION_OFF)
        struct.pack_into("<I", headers, sect + 36, 0x60000020)
        return bytes(headers) + bytes(self.blob) + appended


def cert_blob(entries):
    """WIN_CERTIFICATE entries: [(revision, type, payload), ...]."""
    out = bytearray()
    for revision, cert_type, payload in entries:
        length = 8 + len(payload)
        out += struct.pack("<IHH", length, revision, cert_type) + payload
        out += b"\x00" * (-len(out) % 8)
    return bytes(out)


def debug_blob(builder, entries):
    """Plant debug data + directory; entries are dicts (see tests)."""
    planted = []
    for entry in entries:
        data = entry.get("data", b"")
        off, rva = builder.alloc(data, align=4)
        planted.append((entry, off, rva))
    desc = bytearray()
    for entry, off, rva in planted:
        desc += struct.pack(
            "<IIHHIIII", entry.get("characteristics", 0),
            entry.get("timestamp", 0x66000000),
            entry.get("major", 0), entry.get("minor", 0),
            entry["type"], len(entry.get("data", b"")),
            rva if entry.get("use_rva") else rva,
            0 if entry.get("use_rva") else SECTION_OFF + off)
    _off, desc_rva = builder.alloc(bytes(desc), align=4)
    builder.set_dir(6, desc_rva, len(desc))
    return builder


def codeview_rsds(pdb_path, guid="12345678-1234-5678-1234-567812345678",
                  age=3):
    return b"RSDS" + uuid.UUID(guid).bytes_le + struct.pack("<I", age) + \
        pdb_path.encode() + b"\x00"


def bound_import_blob(modules):
    """modules: [(name, timestamp, [(fwd_name, fwd_timestamp), ...]), ...]"""
    desc_size = sum(8 + 8 * len(fwds) for _n, _t, fwds in modules) + 8
    names = bytearray()
    offsets = {}

    def name_off(name):
        if name not in offsets:
            offsets[name] = desc_size + len(names)
            names.extend(name.encode() + b"\x00")
        return offsets[name]

    desc = bytearray()
    for name, timestamp, fwds in modules:
        desc += struct.pack("<IHH", timestamp, name_off(name), len(fwds))
        for fwd_name, fwd_ts in fwds:
            desc += struct.pack("<IHH", fwd_ts, name_off(fwd_name), 0)
    desc += b"\x00" * 8
    return bytes(desc) + bytes(names)


def load_config_blob(is64=True, size=None, fields=()):
    """fields: [(offset, fmt, value), ...] into a zeroed load config."""
    if size is None:
        size = 0x148 if is64 else 0xC0
    blob = bytearray(size)
    struct.pack_into("<I", blob, 0, size)
    struct.pack_into("<IHH", blob, 4, 0x66000000, 1, 0)
    for off, fmt, *values in fields:
        if off + struct.calcsize(fmt) <= size:
            struct.pack_into(fmt, blob, off, *values)
    return bytes(blob)


# ---------------------------------------------------------------- PE header
def test_pe_header_standard_layout():
    result = pe_deep(PEBuilder().finish())
    assert result["format"] == "pe"
    assert result["arch"] == "x86-64" and result["bits"] == 64
    header = result["header"]
    assert header["layout"] == "standard"
    assert header["machine"] == "x86-64" and header["machine_id"] == 0x8664
    assert header["linker_version"] == "14.39"
    assert header["subsystem"] == "windows-console"
    assert header["subsystem_version"] == "6.0"
    assert header["os_version"] == "6.0"
    assert header["image_version"] == "1.2"
    assert header["image_base"] == IMAGE_BASE64
    assert header["stack_reserve"] == 0x100000
    assert header["stack_commit"] == 0x1000
    assert header["heap_commit"] == 0x2000
    assert header["is_dll"] is False
    assert "EXECUTABLE_IMAGE" in header["characteristic_flags"]
    dll = header["dll_characteristics"]
    assert dll["value"] == 0x4160
    assert dll["flags"] == ["HIGH_ENTROPY_VA", "DYNAMIC_BASE",
                            "NX_COMPAT", "GUARD_CF"]
    assert dll["dynamic_base"] and dll["nx_compat"] and dll["guard_cf"]
    assert not dll["no_seh"]


def test_pe_header_legacy_shifted_layout():
    builder = PEBuilder(legacy=True)
    _off, rva = builder.alloc(b"\x00" * 60)
    builder.set_dir(1, rva, 60)  # import directory, as in make_samples
    result = pe_deep(builder.finish())
    header = result["header"]
    assert header["layout"] == "legacy-shifted"
    assert header["subsystem"] == "windows-console"
    assert header["dll_characteristics"]["guard_cf"] is True
    assert result["directories"][1]["rva"] == rva
    assert result["directories"][1]["present"] is True


def test_pe_header_32bit():
    result = pe_deep(PEBuilder(is64=False, subsystem=2,
                                dll_chars=0x8540).finish())
    header = result["header"]
    assert result["bits"] == 32 and header["machine"] == "x86"
    assert header["subsystem"] == "windows-gui"
    assert header["image_base"] == IMAGE_BASE32
    assert header["stack_commit"] == 0x1000
    assert header["heap_commit"] == 0x2000
    dll = header["dll_characteristics"]
    assert dll["dynamic_base"] and dll["no_seh"]
    assert dll["terminal_server_aware"]


def test_pe_header_unknown_machine_and_subsystem():
    result = pe_deep(PEBuilder(machine=0x9999, subsystem=99).finish())
    assert result["header"]["machine"] == hex(0x9999)
    assert result["header"]["subsystem"] == 99


def test_pe_header_arm64_dll():
    result = pe_deep(PEBuilder(machine=0xAA64,
                                characteristics=0x2022).finish())
    assert result["header"]["machine"] == "ARM64"
    assert result["header"]["is_dll"] is True
    assert "DLL" in result["header"]["characteristic_flags"]


def test_pe_timestamp_iso_and_zero():
    assert pe_deep(PEBuilder().finish())["header"]["timestamp_iso"] \
        .startswith("2024-")
    assert pe_deep(PEBuilder(timestamp=0).finish())["header"][
        "timestamp_iso"] is None


def test_pe_directories_inventory():
    builder = PEBuilder()
    _off, rva = builder.alloc(b"\x00" * 32)
    builder.set_dir(3, rva, 24)
    result = pe_deep(builder.finish())
    assert len(result["directories"]) == 16
    names = [d["name"] for d in result["directories"]]
    assert names[4] == "certificate" and names[10] == "load_config"
    assert result["directories"][3]["present"] is True
    assert result["directories"][4]["address_is_file_offset"] is True
    assert result["directories"][0]["present"] is False


# ------------------------------------------------------------ Authenticode
def test_authenticode_absent():
    auth = pe_deep(PEBuilder().finish())["authenticode"]
    assert auth["present"] is False and auth["signed"] is False
    assert auth["certificate_count"] == 0
    assert "not performed" in auth["chain_validation"]


def test_authenticode_pkcs7():
    builder = PEBuilder()
    blob = cert_blob([(0x0200, 0x0002, b"\x30\x82" + b"\x00" * 100)])
    builder.set_dir(4, builder.cert_offset, len(blob))
    auth = pe_deep(builder.finish(appended=blob))["authenticode"]
    assert auth["present"] and auth["signed"] and auth["pkcs7_present"]
    assert auth["certificate_count"] == 1
    cert = auth["certificates"][0]
    assert cert["type"] == "WIN_CERT_TYPE_PKCS_SIGNED_DATA"
    assert cert["revision"] == "WIN_CERT_REVISION_2_0"
    assert cert["payload_size"] == 102
    assert cert["offset"] == builder.cert_offset


def test_authenticode_multiple_entries_alignment():
    builder = PEBuilder()
    blob = cert_blob([(0x0200, 0x0001, b"cert!"),          # odd length
                      (0x0100, 0x0002, b"\x00" * 16),
                      (0x0200, 0x0EF0, b"\x00" * 8)])
    builder.set_dir(4, builder.cert_offset, len(blob))
    auth = pe_deep(builder.finish(appended=blob))["authenticode"]
    assert auth["certificate_count"] == 3
    assert [c["type_id"] for c in auth["certificates"]] == [1, 2, 0xEF0]
    assert auth["certificates"][1]["revision"] == "WIN_CERT_REVISION_1_0"
    assert auth["pkcs7_present"] is True
    offsets = [c["offset"] for c in auth["certificates"]]
    assert all(o % 8 == 0 for o in offsets)


def test_authenticode_x509_only_not_pkcs7():
    builder = PEBuilder()
    blob = cert_blob([(0x0200, 0x0001, b"\x00" * 32)])
    builder.set_dir(4, builder.cert_offset, len(blob))
    auth = pe_deep(builder.finish(appended=blob))["authenticode"]
    assert auth["signed"] is True and auth["pkcs7_present"] is False


def test_authenticode_malformed_length():
    builder = PEBuilder()
    blob = struct.pack("<IHH", 0xFFFFFFF0, 0x0200, 2) + b"\x00" * 24
    builder.set_dir(4, builder.cert_offset, len(blob))
    auth = pe_deep(builder.finish(appended=blob))["authenticode"]
    assert auth["present"] is True and auth["signed"] is False
    assert auth["malformed_entries"] == 1
    assert auth["certificate_count"] == 0


def test_authenticode_offset_beyond_eof():
    builder = PEBuilder()
    builder.set_dir(4, 0x7FFFFFFF, 512)
    auth = pe_deep(builder.finish())["authenticode"]
    assert auth["present"] is True and auth["signed"] is False
    assert auth["malformed_entries"] == 1


def test_authenticode_trailing_bytes():
    builder = PEBuilder()
    blob = cert_blob([(0x0200, 2, b"\x00" * 8)]) + b"\xAA" * 5
    builder.set_dir(4, builder.cert_offset, len(blob))
    auth = pe_deep(builder.finish(appended=blob))["authenticode"]
    assert auth["certificate_count"] == 1
    assert auth["trailing_bytes"] == 5


def test_authenticode_count_cap():
    builder = PEBuilder()
    blob = cert_blob([(0x0200, 2, b"")] * 100)
    builder.set_dir(4, builder.cert_offset, len(blob))
    auth = pe_deep(builder.finish(appended=blob))["authenticode"]
    assert auth["certificate_count"] == 64
    assert auth["truncated"] is True


# ------------------------------------------------------------------- debug
def test_debug_codeview_rsds():
    builder = PEBuilder()
    debug_blob(builder, [{"type": 2,
                          "data": codeview_rsds(r"C:\build\game.pdb")}])
    debug = pe_deep(builder.finish())["debug"]
    assert debug["present"] and debug["count"] == 1
    entry = debug["entries"][0]
    assert entry["type"] == "CODEVIEW"
    assert entry["codeview"]["signature"] == "RSDS"
    assert entry["codeview"]["guid"] == \
        "12345678-1234-5678-1234-567812345678"
    assert entry["codeview"]["age"] == 3
    assert debug["pdb_path"] == r"C:\build\game.pdb"
    assert debug["guid"] == "12345678-1234-5678-1234-567812345678"
    assert debug["age"] == 3


def test_debug_codeview_nb10():
    data = b"NB10" + struct.pack("<III", 0, 0x66000000, 7) + \
        b"old.pdb\x00"
    builder = PEBuilder()
    debug_blob(builder, [{"type": 2, "data": data}])
    debug = pe_deep(builder.finish())["debug"]
    assert debug["entries"][0]["codeview"]["signature"] == "NB10"
    assert debug["pdb_path"] == "old.pdb" and debug["age"] == 7
    assert debug["guid"] is None


def test_debug_codeview_via_rva():
    builder = PEBuilder()
    debug_blob(builder, [{"type": 2, "use_rva": True,
                          "data": codeview_rsds("x.pdb")}])
    debug = pe_deep(builder.finish())["debug"]
    assert debug["pdb_path"] == "x.pdb"


def test_debug_multiple_entry_types():
    misc = struct.pack("<IIB3s", 1, 20, 0, b"\x00" * 3) + b"misc text\x00"
    builder = PEBuilder()
    debug_blob(builder, [
        {"type": 2, "data": codeview_rsds("a.pdb")},
        {"type": 4, "data": misc},
        {"type": 12, "data": b"\x01\x00\x00\x00"},
        {"type": 16, "data": bytes(range(32))},
        {"type": 99, "data": b"ZZZZ"},
    ])
    debug = pe_deep(builder.finish())["debug"]
    assert debug["count"] == 5
    types = [e["type"] for e in debug["entries"]]
    assert types == ["CODEVIEW", "MISC", "VC_FEATURE", "REPRO",
                     "DEBUG_TYPE_99"]
    assert debug["entries"][1]["misc_text"] == "misc text"
    assert debug["entries"][3]["repro_hash_hex"] == bytes(range(32)).hex()


def test_debug_absent_and_claimed_count_cap():
    assert pe_deep(PEBuilder().finish())["debug"]["present"] is False
    builder = PEBuilder()
    _off, rva = builder.alloc(b"\x00" * 28)
    builder.set_dir(6, rva, 28 * 10000)  # claims far more than present
    debug = pe_deep(builder.finish())["debug"]
    assert debug["count"] == 10000
    assert len(debug["entries"]) <= 256
    assert debug["truncated"] is True


# ------------------------------------------------------------ bound imports
def test_bound_imports_modules_and_forwarders():
    builder = PEBuilder()
    blob = bound_import_blob([
        ("KERNEL32.dll", 0x66000000,
         [("NTDLL.dll", 0x65000000), ("KERNELBASE.dll", 0x64000000)]),
        ("USER32.dll", 0x63000000, []),
    ])
    _off, rva = builder.alloc(blob)
    builder.set_dir(11, rva, len(blob))
    bound = pe_deep(builder.finish())["bound_imports"]
    assert bound["present"] and bound["count"] == 2
    first, second = bound["modules"]
    assert first["name"] == "KERNEL32.dll"
    assert first["timestamp"] == 0x66000000
    assert first["forwarder_count"] == 2
    assert [f["name"] for f in first["forwarders"]] == \
        ["NTDLL.dll", "KERNELBASE.dll"]
    assert second["name"] == "USER32.dll" and second["forwarders"] == []


def test_bound_imports_absent_and_terminator_only():
    assert pe_deep(PEBuilder().finish())["bound_imports"]["present"] \
        is False
    builder = PEBuilder()
    _off, rva = builder.alloc(b"\x00" * 8)
    builder.set_dir(11, rva, 8)
    bound = pe_deep(builder.finish())["bound_imports"]
    assert bound["present"] is True and bound["count"] == 0


def test_bound_imports_bad_name_offset():
    builder = PEBuilder()
    blob = struct.pack("<IHH", 0x66000000, 0xFF00, 0) + b"\x00" * 8
    _off, rva = builder.alloc(blob)
    builder.set_dir(11, rva, len(blob))
    bound = pe_deep(builder.finish())["bound_imports"]
    assert bound["modules"][0]["name"] == ""


# -------------------------------------------------------------- load config
def test_load_config_64bit():
    guard = 0x100 | 0x400 | 0x20000 | 0x80000 | (2 << 28)
    blob = load_config_blob(True, fields=[
        (72, "<I", 0x100),                       # process heap flags
        (78, "<H", 0x0200 | 0x1000),             # dependent load flags
        (88, "<Q", 0x14000A000),                 # security cookie
        (96, "<Q", 0x140003000),                 # SEH table
        (104, "<Q", 5),                          # SEH count
        (112, "<Q", 0x140001000),                # CFG check
        (120, "<Q", 0x140001010),                # CFG dispatch
        (128, "<Q", 0x140004000),                # CFG table
        (136, "<Q", 42),                         # CFG count
        (144, "<I", guard),
        (148, "<HHII", 1, 2, 3, 0),              # code integrity
        (168, "<Q", 7),                          # addr-taken IAT count
        (184, "<Q", 2),                          # longjump count
        (272, "<Q", 9),                          # EH continuation count
    ])
    builder = PEBuilder()
    _off, rva = builder.alloc(blob)
    builder.set_dir(10, rva, len(blob))
    lc = pe_deep(builder.finish())["load_config"]
    assert lc["present"] and lc["size"] == 0x148
    assert lc["security_cookie_present"] is True
    assert lc["seh_count"] == 5
    assert lc["cfg_function_count"] == 42
    assert lc["cfg_instrumented"] is True
    assert lc["cfg_function_table_present"] is True
    assert lc["cfg_function_entry_size"] == 6  # 4 + stride 2
    assert "RF_INSTRUMENTED" in lc["guard_flag_names"]
    assert "RF_STRICT" in lc["guard_flag_names"]
    assert lc["dependent_load_flag_names"] == [
        "LOAD_LIBRARY_SEARCH_SYSTEM32",
        "LOAD_LIBRARY_SEARCH_DEFAULT_DIRS"]
    assert lc["code_integrity"] == {"flags": 1, "catalog": 2,
                                    "catalog_offset": 3}
    assert lc["guard_address_taken_iat_count"] == 7
    assert lc["guard_longjump_count"] == 2
    assert lc["guard_eh_continuation_count"] == 9
    # Stack/heap commit come from the optional header.
    assert lc["stack_commit"] == 0x1000 and lc["heap_commit"] == 0x2000


def test_load_config_32bit():
    blob = load_config_blob(False, fields=[
        (60, "<I", 0x40A000),      # security cookie
        (64, "<I", 0x403000),      # SEH table
        (68, "<I", 11),            # SEH count
        (80, "<I", 0x404000),      # CFG table
        (84, "<I", 13),            # CFG count
        (88, "<I", 0x100 | 0x400),
    ])
    builder = PEBuilder(is64=False)
    _off, rva = builder.alloc(blob)
    builder.set_dir(10, rva, len(blob))
    lc = pe_deep(builder.finish())["load_config"]
    assert lc["present"] and lc["seh_count"] == 11
    assert lc["cfg_function_count"] == 13
    assert lc["security_cookie"] == 0x40A000
    assert lc["cfg_function_entry_size"] == 4


def test_load_config_short_old_structure():
    # Pre-CFG linker: structure ends after the security cookie.
    blob = load_config_blob(True, size=96, fields=[(88, "<Q", 0x1234)])
    builder = PEBuilder()
    _off, rva = builder.alloc(blob)
    builder.set_dir(10, rva, len(blob))
    lc = pe_deep(builder.finish())["load_config"]
    assert lc["present"] and lc["size"] == 96
    assert lc["security_cookie"] == 0x1234
    assert lc["cfg_function_count"] is None
    assert lc["guard_flags"] is None
    assert lc["guard_flag_names"] == []
    assert lc["code_integrity"] is None


def test_load_config_absent_keeps_stack_heap():
    lc = pe_deep(PEBuilder().finish())["load_config"]
    assert lc["present"] is False
    assert lc["stack_commit"] == 0x1000 and lc["heap_commit"] == 0x2000


# --------------------------------------------------------------- exception
def exception_builder(entries, claimed_size=None):
    builder = PEBuilder()
    blob = b"".join(struct.pack("<III", *e) for e in entries)
    _off, rva = builder.alloc(blob)
    builder.set_dir(3, rva,
                    claimed_size if claimed_size is not None else len(blob))
    return builder


def test_exception_summary():
    builder = exception_builder([
        (0x1000, 0x1100, 0x5000), (0x1100, 0x1250, 0x5010),
        (0x2000, 0x2100, 0x5020)])
    exc = pe_deep(builder.finish())["exception"]
    assert exc["present"] and exc["count"] == 3 and exc["scanned"] == 3
    assert exc["valid_count"] == 3 and exc["invalid_count"] == 0
    assert exc["min_begin_rva"] == 0x1000
    assert exc["max_end_rva"] == 0x2100
    assert exc["total_covered_bytes"] == 0x100 + 0x150 + 0x100
    assert exc["sorted_by_begin"] is True
    assert exc["samples"][0] == {"begin_rva": 0x1000, "end_rva": 0x1100,
                                 "unwind_info_rva": 0x5000}


def test_exception_invalid_and_unsorted():
    builder = exception_builder([
        (0x2000, 0x2100, 0), (0x1000, 0x1000, 0), (0x3000, 0x2F00, 0)])
    exc = pe_deep(builder.finish())["exception"]
    assert exc["valid_count"] == 1 and exc["invalid_count"] == 2
    assert exc["sorted_by_begin"] is False


def test_exception_absent_and_oversized_claim():
    assert pe_deep(PEBuilder().finish())["exception"]["present"] is False
    builder = exception_builder([(0x1000, 0x1100, 0)],
                                claimed_size=12 * 10_000_000)
    exc = pe_deep(builder.finish())["exception"]
    assert exc["count"] == 10_000_000
    assert exc["scanned"] < exc["count"]
    assert exc["truncated"] is True


# ------------------------------------------------------------- PE robustness
@pytest.mark.parametrize("data", [b"", b"MZ", b"MZ" + b"\x00" * 10,
                                  b"not a pe at all........",
                                  b"\x7fELF" + b"\x00" * 60, None, 12345])
def test_pe_deep_malformed_never_raises(data):
    result = pe_deep(data)
    assert result["format"] == "unknown"
    assert result["authenticode"]["signed"] is False
    json.dumps(result)


def test_pe_deep_truncated_and_bytearray():
    full = PEBuilder().finish()
    for cut in (0x40, 0x84, 0x100, 0x200, len(full) // 2):
        json.dumps(pe_deep(full[:cut]))
    assert pe_deep(bytearray(full))["format"] == "pe"


def test_pe_deep_full_json_serialisable():
    builder = PEBuilder()
    debug_blob(builder, [{"type": 2, "data": codeview_rsds("g.pdb")}])
    blob = bound_import_blob([("KERNEL32.dll", 1, [])])
    _off, rva = builder.alloc(blob)
    builder.set_dir(11, rva, len(blob))
    lc = load_config_blob(True, fields=[(144, "<I", 0x500)])
    _off, rva = builder.alloc(lc)
    builder.set_dir(10, rva, len(lc))
    cert = cert_blob([(0x0200, 2, b"\x00" * 64)])
    builder.set_dir(4, builder.cert_offset, len(cert))
    result = pe_deep(builder.finish(appended=cert))
    json.dumps(result)
    assert result["authenticode"]["signed"] is True
    assert result["debug"]["pdb_path"] == "g.pdb"


# ---------------------------------------------------------------- ELF builder
def _strtab(names):
    blob, offsets = b"\x00", {"": 0}
    for name in names:
        if name and name not in offsets:
            offsets[name] = len(blob)
            blob += name.encode() + b"\x00"
    return blob, offsets


class ELFBuilder:
    """ELF32/64, either endian, with reserved program-header slots.

    ``alloc`` hands out space in the file body (vaddr = base + offset,
    covered by a PT_LOAD the caller plants); sections/phdrs are stamped
    around it in ``finish``.  Section ``link`` may name another section.
    """

    def __init__(self, bits=64, endian="<", etype=2, machine=62, osabi=0,
                 abi_version=0, entry=0x401000, base=0x400000, n_phdrs=0):
        self.bits = bits
        self.is64 = bits == 64
        self.e = endian
        self.etype = etype
        self.machine = machine
        self.osabi = osabi
        self.abi_version = abi_version
        self.entry = entry
        self.base = base
        self.ehsize = 64 if self.is64 else 52
        self.phentsize = 56 if self.is64 else 32
        self.shentsize = 64 if self.is64 else 40
        self.header_len = self.ehsize + self.phentsize * n_phdrs
        self.body = bytearray()
        self.phdrs = [None] * n_phdrs
        self.sections = []

    def alloc(self, data=b"", align=8):
        pad = (-(self.header_len + len(self.body))) % align
        self.body += b"\x00" * pad
        off = self.header_len + len(self.body)
        self.body += data
        return off, self.base + off

    def put(self, off, fmt, *values):
        struct.pack_into(fmt, self.body, off - self.header_len, *values)

    def add_phdr(self, ptype, flags=4, offset=0, vaddr=0, filesz=0,
                 memsz=None, align=0, paddr=None):
        slot = self.phdrs.index(None)
        self.phdrs[slot] = {
            "type": ptype, "flags": flags, "offset": offset,
            "vaddr": vaddr, "paddr": vaddr if paddr is None else paddr,
            "filesz": filesz, "memsz": filesz if memsz is None else memsz,
            "align": align}

    def add_section(self, name, stype, offset=0, size=0, link=0, entsize=0,
                    flags=0, addr=0, info=0):
        self.sections.append({"name": name, "type": stype, "offset": offset,
                              "size": size, "link": link, "entsize": entsize,
                              "flags": flags, "addr": addr, "info": info})

    def finish(self):
        e = self.e
        names = [s["name"] for s in self.sections] + [".shstrtab"]
        shstr, shstr_off = _strtab(names)
        shstr_file_off, _va = self.alloc(shstr, align=1)
        sects = [{"name": "", "type": 0, "offset": 0, "size": 0, "link": 0,
                  "entsize": 0, "flags": 0, "addr": 0, "info": 0}] + \
            self.sections + [
                {"name": ".shstrtab", "type": 3, "offset": shstr_file_off,
                 "size": len(shstr), "link": 0, "entsize": 0, "flags": 0,
                 "addr": 0, "info": 0}]
        index = {s["name"]: i for i, s in enumerate(sects)}
        shoff = self.header_len + len(self.body)
        ident = b"\x7fELF" + bytes([2 if self.is64 else 1,
                                    1 if e == "<" else 2, 1, self.osabi,
                                    self.abi_version]) + b"\x00" * 7
        if self.is64:
            header = ident + struct.pack(
                e + "HHIQQQIHHHHHH", self.etype, self.machine, 1,
                self.entry, self.ehsize, shoff, 0, self.ehsize,
                self.phentsize, len(self.phdrs), self.shentsize,
                len(sects), len(sects) - 1)
        else:
            header = ident + struct.pack(
                e + "HHIIIIIHHHHHH", self.etype, self.machine, 1,
                self.entry, self.ehsize, shoff, 0, self.ehsize,
                self.phentsize, len(self.phdrs), self.shentsize,
                len(sects), len(sects) - 1)
        out = bytearray(header)
        for phdr in self.phdrs:
            p = phdr or {"type": 0, "flags": 0, "offset": 0, "vaddr": 0,
                         "paddr": 0, "filesz": 0, "memsz": 0, "align": 0}
            if self.is64:
                out += struct.pack(e + "IIQQQQQQ", p["type"], p["flags"],
                                   p["offset"], p["vaddr"], p["paddr"],
                                   p["filesz"], p["memsz"], p["align"])
            else:
                out += struct.pack(e + "IIIIIIII", p["type"], p["offset"],
                                   p["vaddr"], p["paddr"], p["filesz"],
                                   p["memsz"], p["flags"], p["align"])
        out += self.body
        for sect in sects:
            link = sect["link"]
            if isinstance(link, str):
                link = index[link]
            if self.is64:
                out += struct.pack(
                    e + "IIQQQQIIQQ", shstr_off[sect["name"]], sect["type"],
                    sect["flags"], sect["addr"], sect["offset"],
                    sect["size"], link, sect["info"], 1, sect["entsize"])
            else:
                out += struct.pack(
                    e + "IIIIIIIIII", shstr_off[sect["name"]], sect["type"],
                    sect["flags"], sect["addr"], sect["offset"],
                    sect["size"], link, sect["info"], 1, sect["entsize"])
        return bytes(out)


def verneed_blob(e, offsets, files):
    """files: [(file, [(version_name, flags, other), ...]), ...]"""
    out = bytearray()
    for fi, (fname, versions) in enumerate(files):
        block = 16 + 16 * len(versions)
        out += struct.pack(e + "HHIII", 1, len(versions), offsets[fname],
                           16, block if fi < len(files) - 1 else 0)
        for vi, (vname, vflags, other) in enumerate(versions):
            out += struct.pack(e + "IHHII", 0x1234 + vi, vflags, other,
                               offsets[vname],
                               16 if vi < len(versions) - 1 else 0)
    return bytes(out)


def verdef_blob(e, offsets, defs):
    """defs: [(flags, index, [name, ...]), ...]"""
    out = bytearray()
    for di, (vflags, ndx, names) in enumerate(defs):
        block = 20 + 8 * len(names)
        out += struct.pack(e + "HHHHIII", 1, vflags, ndx, len(names),
                           0x5678 + di, 20,
                           block if di < len(defs) - 1 else 0)
        for ni, name in enumerate(names):
            out += struct.pack(e + "II", offsets[name],
                               8 if ni < len(names) - 1 else 0)
    return bytes(out)


PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE, PT_TLS = 1, 2, 3, 4, 7
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
SHT_DYNAMIC, SHT_GNU_VERDEF, SHT_GNU_VERNEED = 6, 0x6FFFFFFD, 0x6FFFFFFE


def make_dynamic_elf(bits=64, endian="<", machine=62, etype=3, osabi=0,
                     needed=("libc.so.6",), soname=None, rpath=None,
                     runpath=None, flags=None, flags_1=None,
                     hash_style="gnu", bind_now=False, relro=True,
                     dynamic_segment=True, verneed_files=(),
                     verdef_defs=(), extra_tags=(), textrel=False,
                     symbolic=False, with_tls=True, interp="/lib64/ld.so"):
    """Shared-object-ish ELF with a populated .dynamic / PT_DYNAMIC."""
    e = endian
    is64 = bits == 64
    names = list(needed) + [n for n in (soname, rpath, runpath) if n]
    for fname, versions in verneed_files:
        names += [fname] + [v[0] for v in versions]
    for _f, _i, def_names in verdef_defs:
        names += def_names
    dynstr, offsets = _strtab(names)
    n_phdrs = 3 + (1 if dynamic_segment else 0) + (1 if relro else 0) + \
        (1 if with_tls else 0)  # LOAD, INTERP, GNU_STACK + optionals
    builder = ELFBuilder(bits=bits, endian=endian, etype=etype,
                         machine=machine, osabi=osabi, n_phdrs=n_phdrs)
    dynstr_off, dynstr_va = builder.alloc(dynstr, align=1)
    verneed_off = verneed_va = None
    if verneed_files:
        blob = verneed_blob(e, offsets, verneed_files)
        verneed_off, verneed_va = builder.alloc(blob)
    verdef_off = verdef_va = None
    if verdef_defs:
        blob = verdef_blob(e, offsets, verdef_defs)
        verdef_off, verdef_va = builder.alloc(blob)
    interp_off, interp_va = builder.alloc(interp.encode() + b"\x00",
                                          align=1)
    tdata_off, tdata_va = builder.alloc(b"\x01" * 16)

    entries = [(1, offsets[n]) for n in needed]
    if soname:
        entries.append((14, offsets[soname]))
    if rpath:
        entries.append((15, offsets[rpath]))
    if runpath:
        entries.append((29, offsets[runpath]))
    entries += [(12, 0x401000), (13, 0x402000),
                (25, 0x403000), (27, 24), (26, 0x403018), (28, 16),
                (32, 0x403028), (33, 8),
                (5, dynstr_va), (10, len(dynstr)), (20, 7)]
    if hash_style in ("sysv", "both"):
        entries.append((4, dynstr_va))
    if hash_style in ("gnu", "both"):
        entries.append((0x6FFFFEF5, dynstr_va))
    if flags is not None:
        entries.append((30, flags))
    if flags_1 is not None:
        entries.append((0x6FFFFFFB, flags_1))
    if bind_now:
        entries.append((24, 0))
    if textrel:
        entries.append((22, 0))
    if symbolic:
        entries.append((16, 0))
    if verneed_files:
        entries += [(0x6FFFFFFE, verneed_va),
                    (0x6FFFFFFF, len(verneed_files))]
    if verdef_defs:
        entries += [(0x6FFFFFFC, verdef_va),
                    (0x6FFFFFFD, len(verdef_defs))]
    entries += list(extra_tags)
    entries.append((0, 0))
    fmt = e + ("qQ" if is64 else "iI")
    dynamic = b"".join(struct.pack(fmt, tag, value)
                       for tag, value in entries)
    dynamic_off, dynamic_va = builder.alloc(dynamic)

    builder.add_phdr(PT_LOAD, flags=5, offset=0, vaddr=builder.base,
                     filesz=0x20000, memsz=0x20000, align=0x1000)
    builder.add_phdr(PT_INTERP, flags=4, offset=interp_off,
                     vaddr=interp_va, filesz=len(interp) + 1)
    if dynamic_segment:
        builder.add_phdr(PT_DYNAMIC, flags=6, offset=dynamic_off,
                         vaddr=dynamic_va, filesz=len(dynamic), align=8)
    if relro:
        builder.add_phdr(PT_GNU_RELRO, flags=4, offset=dynamic_off,
                         vaddr=dynamic_va, filesz=len(dynamic))
    if with_tls:
        builder.add_phdr(PT_TLS, flags=4, offset=tdata_off,
                         vaddr=tdata_va, filesz=16, memsz=32, align=8)
    builder.add_phdr(PT_GNU_STACK, flags=6, align=0x10)

    builder.add_section(".dynstr", 3, offset=dynstr_off, size=len(dynstr),
                        flags=2, addr=dynstr_va)
    builder.add_section(".dynamic", SHT_DYNAMIC, offset=dynamic_off,
                        size=len(dynamic), link=".dynstr",
                        entsize=16 if is64 else 8, flags=3,
                        addr=dynamic_va)
    if verneed_files:
        builder.add_section(".gnu.version_r", SHT_GNU_VERNEED,
                            offset=verneed_off,
                            size=len(verneed_blob(e, offsets, verneed_files)),
                            link=".dynstr", flags=2, addr=verneed_va,
                            info=len(verneed_files))
    if verdef_defs:
        builder.add_section(".gnu.version_d", SHT_GNU_VERDEF,
                            offset=verdef_off,
                            size=len(verdef_blob(e, offsets, verdef_defs)),
                            link=".dynstr", flags=2, addr=verdef_va,
                            info=len(verdef_defs))
    builder.add_section(".tdata", 1, offset=tdata_off, size=16, flags=3,
                        addr=tdata_va)
    builder.add_section(".tbss", 8, offset=tdata_off + 16, size=16,
                        flags=3, addr=tdata_va + 16)
    return builder.finish()


# ---------------------------------------------------------------- ELF dynamic
def test_elf_dynamic_needed_soname_paths():
    data = make_dynamic_elf(
        needed=("libm.so.6", "libc.so.6"), soname="libfoo.so.1",
        rpath="/opt/old/lib:/usr/local/lib",
        runpath="$ORIGIN/../lib:/opt/new/lib")
    dyn = elf_deep(data)["dynamic"]
    assert dyn["present"] and dyn["source"] == "segment"
    assert dyn["needed"] == ["libm.so.6", "libc.so.6"]
    assert dyn["soname"] == "libfoo.so.1"
    assert dyn["rpath_list"] == ["/opt/old/lib", "/usr/local/lib"]
    assert dyn["runpath_list"] == ["$ORIGIN/../lib", "/opt/new/lib"]


def test_elf_dynamic_flags_decoded():
    data = make_dynamic_elf(flags=0x1 | 0x10,
                            flags_1=0x1 | 0x8 | 0x8000000)
    dyn = elf_deep(data)["dynamic"]
    assert dyn["flags"] == {"value": 0x11,
                            "names": ["ORIGIN", "STATIC_TLS"]}
    assert dyn["flags_1"]["names"] == ["NOW", "NODELETE", "PIE"]
    assert dyn["bind_now"] is True
    assert dyn["bind_now_sources"] == ["DT_FLAGS_1 NOW"]


def test_elf_dynamic_init_fini_arrays():
    dyn = elf_deep(make_dynamic_elf())["dynamic"]
    assert dyn["init"] == 0x401000 and dyn["fini"] == 0x402000
    assert dyn["init_array"] == {"address": 0x403000, "size": 24,
                                 "count": 3}
    assert dyn["fini_array"]["count"] == 2
    assert dyn["preinit_array"]["count"] == 1
    assert dyn["plt_rel"] == "RELA"


@pytest.mark.parametrize("style", ["sysv", "gnu", "both", "none"])
def test_elf_dynamic_hash_style(style):
    dyn = elf_deep(make_dynamic_elf(hash_style=style))["dynamic"]
    assert dyn["hash_style"] == style


def test_elf_relro_full_partial_none():
    full = elf_deep(make_dynamic_elf(bind_now=True))["dynamic"]
    assert full["relro"] == {"present": True, "level": "full"}
    assert full["bind_now_sources"] == ["DT_BIND_NOW"]
    partial = elf_deep(make_dynamic_elf())["dynamic"]
    assert partial["relro"] == {"present": True, "level": "partial"}
    assert partial["bind_now"] is False
    none = elf_deep(make_dynamic_elf(relro=False,
                                     bind_now=True))["dynamic"]
    assert none["relro"] == {"present": False, "level": "none"}
    assert none["bind_now"] is True


def test_elf_bind_now_via_dt_flags():
    dyn = elf_deep(make_dynamic_elf(flags=0x8))["dynamic"]
    assert dyn["bind_now"] is True
    assert dyn["bind_now_sources"] == ["DT_FLAGS BIND_NOW"]
    assert dyn["relro"]["level"] == "full"


def test_elf_textrel_symbolic():
    dyn = elf_deep(make_dynamic_elf(textrel=True,
                                    symbolic=True))["dynamic"]
    assert dyn["textrel"] is True and dyn["symbolic"] is True
    dyn2 = elf_deep(make_dynamic_elf(flags=0x4 | 0x2))["dynamic"]
    assert dyn2["textrel"] is True and dyn2["symbolic"] is True


def test_elf_dynamic_from_section_only():
    dyn = elf_deep(make_dynamic_elf(dynamic_segment=False))["dynamic"]
    assert dyn["present"] and dyn["source"] == "section"
    assert dyn["needed"] == ["libc.so.6"]


def test_elf_dynamic_absent_static():
    builder = ELFBuilder(etype=2, n_phdrs=2)
    builder.add_phdr(PT_LOAD, flags=5, offset=0, vaddr=builder.base,
                     filesz=0x1000)
    builder.add_phdr(PT_GNU_RELRO, flags=4, offset=0,
                     vaddr=builder.base, filesz=0x100)
    result = elf_deep(builder.finish())
    assert result["dynamic"]["present"] is False
    assert result["dynamic"]["relro"]["level"] == "partial"
    assert result["version_needs"]["present"] is False


def test_elf_dynamic_tag_list_and_unknown():
    dyn = elf_deep(make_dynamic_elf(
        extra_tags=[(0x6FFFFFF0, 0x403100), (0x1234567, 9)]))["dynamic"]
    names = [t["name"] for t in dyn["tags"]]
    assert "DT_NEEDED" in names and "DT_GNU_HASH" in names
    assert "DT_VERSYM" in names and "DT_0x1234567" in names
    assert dyn["tag_count"] == len(dyn["tags"])


def test_elf_dynamic_bad_string_offset():
    # NEEDED pointing past the end of DT_STRSZ resolves to "".
    data = make_dynamic_elf(extra_tags=[])
    builder_data = bytearray(data)
    result = elf_deep(bytes(builder_data))
    assert result["dynamic"]["needed"] == ["libc.so.6"]
    # Rebuild with a bogus extra NEEDED offset via extra_tags.
    dyn = elf_deep(make_dynamic_elf(
        extra_tags=[(1, 0xFFFFFF)]))["dynamic"]
    assert dyn["needed"] == ["libc.so.6", ""]


def test_elf32_dynamic():
    dyn = elf_deep(make_dynamic_elf(
        bits=32, machine=3, needed=("libc.so.6", "libdl.so.2"),
        flags_1=0x8))["dynamic"]
    assert dyn["needed"] == ["libc.so.6", "libdl.so.2"]
    assert dyn["flags_1"]["names"] == ["NODELETE"]
    assert dyn["init_array"]["count"] == 6  # 24 bytes / 4-byte pointers


def test_elf_big_endian_dynamic_and_versions():
    data = make_dynamic_elf(
        endian=">", machine=21, osabi=3,
        verneed_files=[("libc.so.6", [("GLIBC_2.17", 0, 2)])])
    result = elf_deep(data)
    assert result["endian"] == "big" and result["arch"] == "PowerPC64"
    assert result["header"]["osabi"] == "Linux"
    assert result["dynamic"]["needed"] == ["libc.so.6"]
    assert result["version_needs"]["files"][0]["versions"][0]["name"] == \
        "GLIBC_2.17"


# ------------------------------------------------------------ ELF versions
def test_elf_version_needs():
    data = make_dynamic_elf(verneed_files=[
        ("libz.so.1", [("ZLIB_1.2.0", 0, 2)]),
        ("libc.so.6", [("GLIBC_2.34", 0, 3), ("GLIBC_2.2.5", 0x2, 4)]),
    ])
    needs = elf_deep(data)["version_needs"]
    assert needs["present"] and needs["count"] == 2
    assert [f["file"] for f in needs["files"]] == ["libz.so.1",
                                                   "libc.so.6"]
    libc = needs["files"][1]
    assert libc["count"] == 2
    assert [v["name"] for v in libc["versions"]] == ["GLIBC_2.34",
                                                      "GLIBC_2.2.5"]
    assert libc["versions"][0]["other"] == 3
    assert libc["versions"][1]["weak"] is True
    assert libc["versions"][1]["flag_names"] == ["WEAK"]


def test_elf_version_defs():
    data = make_dynamic_elf(etype=3, soname="libfoo.so.1", verdef_defs=[
        (0x1, 1, ["libfoo.so.1"]),
        (0, 2, ["FOO_1.0", "FOO_1.0.1"]),
        (0x2, 3, ["FOO_2.0"]),
    ])
    defs = elf_deep(data)["version_defs"]
    assert defs["present"] and defs["count"] == 3
    first, second, third = defs["definitions"]
    assert first["name"] == "libfoo.so.1" and first["base"] is True
    assert first["flag_names"] == ["BASE"] and first["index"] == 1
    assert second["name"] == "FOO_1.0"
    assert second["aux_names"] == ["FOO_1.0.1"]
    assert third["weak"] is True and third["index"] == 3


def test_elf_version_needs_section_fallback():
    # No DT_VERNEED tag: the .gnu.version_r section alone must suffice.
    # (make_dynamic_elf always emits the tag, so strip it by rebuilding
    # a minimal file by hand.)
    dynstr, offsets = _strtab(["libc.so.6", "GLIBC_2.2.5"])
    blob = verneed_blob("<", offsets,
                        [("libc.so.6", [("GLIBC_2.2.5", 0, 2)])])
    builder = ELFBuilder(etype=3, n_phdrs=1)
    dynstr_off, dynstr_va = builder.alloc(dynstr, align=1)
    verneed_off, verneed_va = builder.alloc(blob)
    dynamic = struct.pack("<qQ", 1, offsets["libc.so.6"]) + \
        struct.pack("<qQ", 5, dynstr_va) + \
        struct.pack("<qQ", 10, len(dynstr)) + struct.pack("<qQ", 0, 0)
    dynamic_off, dynamic_va = builder.alloc(dynamic)
    builder.add_phdr(PT_LOAD, flags=5, offset=0, vaddr=builder.base,
                     filesz=0x20000, memsz=0x20000)
    builder.add_section(".dynstr", 3, offset=dynstr_off, size=len(dynstr),
                        addr=dynstr_va)
    builder.add_section(".dynamic", SHT_DYNAMIC, offset=dynamic_off,
                        size=len(dynamic), link=".dynstr", entsize=16,
                        addr=dynamic_va)
    builder.add_section(".gnu.version_r", SHT_GNU_VERNEED,
                        offset=verneed_off, size=len(blob), link=".dynstr",
                        addr=verneed_va, info=1)
    needs = elf_deep(builder.finish())["version_needs"]
    assert needs["present"] and needs["count"] == 1
    assert needs["files"][0]["versions"][0]["name"] == "GLIBC_2.2.5"


def test_elf_version_needs_cycle_terminates():
    dynstr, offsets = _strtab(["libc.so.6", "GLIBC_2.2.5"])
    blob = bytearray(verneed_blob(
        "<", offsets, [("libc.so.6", [("GLIBC_2.2.5", 0, 2)])]))
    # vn_next points back at itself; vna_next too.
    struct.pack_into("<I", blob, 12, 0)
    struct.pack_into("<I", blob, 16 + 12, 0)
    builder = ELFBuilder(etype=3, n_phdrs=1)
    dynstr_off, dynstr_va = builder.alloc(dynstr, align=1)
    _voff, verneed_va = builder.alloc(bytes(blob))
    dynamic = struct.pack("<qQ", 5, dynstr_va) + \
        struct.pack("<qQ", 10, len(dynstr)) + \
        struct.pack("<qQ", 0x6FFFFFFE, verneed_va) + \
        struct.pack("<qQ", 0x6FFFFFFF, 5) + struct.pack("<qQ", 0, 0)
    dynamic_off, dynamic_va = builder.alloc(dynamic)
    builder.add_phdr(PT_LOAD, flags=5, offset=0, vaddr=builder.base,
                     filesz=0x20000, memsz=0x20000)
    builder.add_section(".dynstr", 3, offset=dynstr_off, size=len(dynstr),
                        addr=dynstr_va)
    builder.add_section(".dynamic", SHT_DYNAMIC, offset=dynamic_off,
                        size=len(dynamic), link=".dynstr", entsize=16,
                        addr=dynamic_va)
    needs = elf_deep(builder.finish())["version_needs"]
    assert len(needs["files"]) == 1
    assert needs["truncated"] is True  # claimed 5, walked 1


# ------------------------------------------------- ELF phdrs / TLS / header
def test_elf_program_headers_summary():
    result = elf_deep(make_dynamic_elf())
    ph = result["program_headers"]
    assert ph["count"] == 6
    assert ph["by_type"]["PT_LOAD"] == 1
    assert ph["by_type"]["PT_DYNAMIC"] == 1
    assert ph["by_type"]["PT_GNU_RELRO"] == 1
    assert ph["by_type"]["PT_TLS"] == 1
    load = next(s for s in ph["segments"] if s["type"] == "PT_LOAD")
    assert load["flags"] == "r-x" and load["align"] == 0x1000
    assert load["vaddr"] == 0x400000


def test_elf_tls_segment_and_sections():
    tls = elf_deep(make_dynamic_elf())["tls"]
    assert tls["present"] is True
    assert tls["file_size"] == 16 and tls["mem_size"] == 32
    assert tls["align"] == 8
    assert tls["sections"] == {".tdata": 16, ".tbss": 16}
    assert elf_deep(make_dynamic_elf(with_tls=False))["tls"]["present"] \
        is False


def test_elf_header_detail():
    result = elf_deep(make_dynamic_elf(etype=2, osabi=3))
    header = result["header"]
    assert result["format"] == "elf" and result["bits"] == 64
    assert header["type"] == "executable" and header["is_core"] is False
    assert header["machine"] == "x86-64" and header["osabi"] == "Linux"
    assert header["interpreter"] == "/lib64/ld.so"
    assert header["entry_point"] == 0x401000


# ---------------------------------------------------------------- ELF core
def _note(e, name, desc, ntype):
    raw = name.encode() + b"\x00"
    pad = lambda b: b + b"\x00" * (-len(b) % 4)  # noqa: E731
    return struct.pack(e + "III", len(raw), len(desc), ntype) + \
        pad(raw) + pad(desc)


def _prpsinfo64(fname="game", psargs="./game --level 3", pid=4242):
    desc = bytearray(136)
    desc[0:1] = b"R"
    struct.pack_into("<IIIIII", desc, 16, 1000, 1000, pid, 1, pid, pid)
    desc[40:40 + len(fname)] = fname.encode()
    desc[56:56 + len(psargs)] = psargs.encode()
    return bytes(desc)


def _nt_file64(files, page_size=4096):
    desc = struct.pack("<QQ", len(files), page_size)
    for start, end, _name in files:
        desc += struct.pack("<QQ", start, end)
    for _start, _end, name in files:
        desc += name.encode() + b"\x00"
    return desc


def make_core(bits=64, endian="<", notes=(), load_count=2):
    e = endian
    builder = ELFBuilder(bits=bits, endian=endian, etype=4, entry=0,
                         base=0, n_phdrs=1 + load_count)
    blob = b"".join(_note(e, name, desc, ntype)
                    for name, desc, ntype in notes)
    notes_off, _va = builder.alloc(blob)
    builder.add_phdr(PT_NOTE, flags=4, offset=notes_off, vaddr=0,
                     filesz=len(blob), align=4)
    for i in range(load_count):
        builder.add_phdr(PT_LOAD, flags=6, offset=notes_off,
                         vaddr=0x400000 + i * 0x10000, filesz=0x1000,
                         memsz=0x2000, align=0x1000)
    return builder.finish()


def test_elf_core_detection_and_thread_count():
    notes = [("CORE", b"\x00" * 336, 1)] * 3 + \
        [("CORE", b"\x00" * 512, 2), ("CORE", b"\x00" * 128, 0x53494749)]
    result = elf_deep(make_core(notes=notes))
    assert result["header"]["type"] == "core"
    core = result["core"]
    assert core["is_core"] is True
    assert core["note_count"] == 5
    assert core["prstatus_count"] == 3 and core["thread_count"] == 3
    assert core["fpregset_count"] == 1
    assert core["siginfo_present"] is True
    assert core["notes_by_type"]["NT_PRSTATUS"] == 3
    assert core["load_segment_count"] == 2
    assert core["load_file_bytes"] == 0x2000
    assert core["load_mem_bytes"] == 0x4000


def test_elf_core_nt_file():
    files = [(0x400000, 0x401000, "/usr/bin/game"),
             (0x7F0000000000, 0x7F0000210000, "/lib/libc.so.6"),
             (0x7FFC00000000, 0x7FFC00021000, "[stack]")]
    notes = [("CORE", b"\x00" * 336, 1),
             ("CORE", _nt_file64(files), 0x46494C45)]
    core = elf_deep(make_core(notes=notes))["core"]
    mapped = core["mapped_files"]
    assert mapped["count"] == 3 and mapped["page_size"] == 4096
    assert mapped["malformed"] is False
    assert [f["name"] for f in mapped["files"]] == \
        ["/usr/bin/game", "/lib/libc.so.6", "[stack]"]
    assert mapped["files"][1]["start"] == 0x7F0000000000


def test_elf_core_prpsinfo_and_auxv():
    auxv = struct.pack("<qQ", 6, 4096) + struct.pack("<qQ", 9, 0x401000) \
        + struct.pack("<qQ", 0, 0)
    notes = [("CORE", _prpsinfo64(), 3), ("CORE", auxv, 6)]
    core = elf_deep(make_core(notes=notes))["core"]
    info = core["prpsinfo"]
    assert info["fname"] == "game" and info["pid"] == 4242
    assert info["uid"] == 1000 and info["state"] == "R"
    assert info["psargs"] == "./game --level 3"
    assert core["auxv"]["count"] == 3
    assert core["auxv"]["entries"][0] == {"type": "AT_PAGESZ",
                                          "type_id": 6, "value": 4096}
    assert core["auxv"]["entries"][1]["type"] == "AT_ENTRY"


def test_elf_core_32bit_nt_file_and_prpsinfo():
    desc = bytearray(124)
    desc[0:1] = b"S"
    struct.pack_into("<HH", desc, 8, 1000, 1000)
    struct.pack_into("<IIII", desc, 12, 777, 1, 777, 777)
    desc[28:32] = b"tool"
    desc[44:50] = b"./tool"
    nt_file = struct.pack("<II", 1, 4096) + \
        struct.pack("<II", 0x8048000, 0x8049000) + b"/bin/tool\x00"
    notes = [("CORE", bytes(desc), 3), ("CORE", nt_file, 0x46494C45),
             ("CORE", b"\x00" * 144, 1)]
    core = elf_deep(make_core(bits=32, notes=notes))["core"]
    assert core["prpsinfo"]["fname"] == "tool"
    assert core["prpsinfo"]["pid"] == 777
    assert core["mapped_files"]["files"][0]["name"] == "/bin/tool"
    assert core["thread_count"] == 1


def test_elf_core_malformed_note_and_nt_file():
    good = _note("<", "CORE", b"\x00" * 336, 1)
    bad = struct.pack("<III", 5, 0xFFFFFFF0, 1) + b"CORE\x00\x00\x00\x00"
    builder = ELFBuilder(etype=4, entry=0, base=0, n_phdrs=1)
    off, _va = builder.alloc(good + bad)
    builder.add_phdr(PT_NOTE, flags=4, offset=off, filesz=len(good + bad))
    core = elf_deep(builder.finish())["core"]
    assert core["note_count"] == 1 and core["thread_count"] == 1

    huge = struct.pack("<QQ", 10 ** 9, 4096)
    core2 = elf_deep(make_core(
        notes=[("CORE", huge, 0x46494C45)]))["core"]
    assert core2["mapped_files"]["malformed"] is True
    assert core2["mapped_files"]["count"] == 10 ** 9


def test_elf_non_core_core_skeleton():
    core = elf_deep(make_dynamic_elf())["core"]
    assert core["is_core"] is False and core["note_count"] == 0
    assert core["load_segment_count"] == 1


# ------------------------------------------------------------ ELF robustness
@pytest.mark.parametrize("data", [b"", b"\x7fELF", b"\x7fELF" + b"\x09" * 60,
                                  b"MZ" + b"\x00" * 100, None, b"junk"])
def test_elf_deep_malformed_never_raises(data):
    result = elf_deep(data)
    assert result["format"] == "unknown"
    assert result["dynamic"]["needed"] == []
    json.dumps(result)


def test_elf_deep_truncated_and_json():
    full = make_dynamic_elf(
        verneed_files=[("libc.so.6", [("GLIBC_2.34", 0, 2)])],
        verdef_defs=[(1, 1, ["libfoo.so.1"])])
    for cut in (16, 52, 64, 128, len(full) // 2, len(full) - 1):
        json.dumps(elf_deep(full[:cut]))
    json.dumps(elf_deep(full))
    json.dumps(elf_deep(make_core(notes=[("CORE", _prpsinfo64(), 3)])))


# ------------------------------------------------- cross-check vs readelf
@pytest.mark.skipif(not os.path.exists("/usr/bin/python3.12")
                    or shutil.which("readelf") is None,
                    reason="needs /usr/bin/python3.12 and readelf")
def test_elf_deep_matches_readelf_on_python():
    path = "/usr/bin/python3.12"
    with open(path, "rb") as fh:
        result = elf_deep(fh.read())
    dyn_out = subprocess.run(["readelf", "-d", path], capture_output=True,
                             text=True, timeout=30, check=True).stdout
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[(.+?)\]", dyn_out)
    assert result["dynamic"]["needed"] == needed
    init = re.search(r"\(INIT\)\s+(0x[0-9a-f]+)", dyn_out)
    fini = re.search(r"\(FINI\)\s+(0x[0-9a-f]+)", dyn_out)
    assert result["dynamic"]["init"] == int(init.group(1), 16)
    assert result["dynamic"]["fini"] == int(fini.group(1), 16)
    has_gnu = "(GNU_HASH)" in dyn_out
    has_sysv = re.search(r"\(HASH\)", dyn_out) is not None
    expected_style = ("both" if has_gnu and has_sysv else
                      "gnu" if has_gnu else "sysv" if has_sysv else "none")
    assert result["dynamic"]["hash_style"] == expected_style
    runpath = re.search(r"\(RUNPATH\)\s+Library runpath: \[(.*?)\]",
                        dyn_out)
    if runpath:
        assert result["dynamic"]["runpath"] == runpath.group(1)
    else:
        assert result["dynamic"]["runpath"] is None

    ver_out = subprocess.run(["readelf", "-V", path], capture_output=True,
                             text=True, timeout=30, check=True).stdout
    files = re.findall(r"Version: 1\s+File: (\S+)\s+Cnt:", ver_out)
    assert [f["file"] for f in result["version_needs"]["files"]] == files
    assert result["version_needs"]["count"] == len(files)

    hdr_out = subprocess.run(["readelf", "-l", path], capture_output=True,
                             text=True, timeout=30, check=True).stdout
    count = re.search(r"There are (\d+) program headers", hdr_out)
    assert result["program_headers"]["count"] == int(count.group(1))
    assert result["tls"]["present"] is ("TLS" in hdr_out)
    assert result["dynamic"]["relro"]["present"] is \
        ("GNU_RELRO" in hdr_out)
