"""Tests for bintriage.formats_extra (wasm / java-class / dex / .NET / archives).

All fixtures are synthetic bytes built in this file: hand-assembled
wasm/class/dex/.NET-PE/zip64, stdlib-generated zip/tar/gzip/xz.
"""
import gzip
import io
import json
import lzma
import random
import struct
import tarfile
import zipfile
import zlib

import pytest

from bintriage.formats_extra import (
    MAX_ARCHIVE_MEMBERS,
    MAX_GZIP_PREVIEW,
    detect_dotnet,
    detect_format_extra,
    list_archive,
    parse_dex,
    parse_java_class,
    parse_wasm,
)

# --------------------------------------------------------------- builders

def leb(n):
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def wname(s):
    raw = s.encode()
    return leb(len(raw)) + raw


def wsection(sec_id, payload):
    return bytes([sec_id]) + leb(len(payload)) + payload


def wvec(items):
    return leb(len(items)) + b"".join(items)


def make_wasm():
    types = wsection(1, wvec([
        b"\x60\x02\x7f\x7f\x01\x7f",   # (i32, i32) -> i32
        b"\x60\x00\x00",               # () -> ()
    ]))
    imports = wsection(2, wvec([
        wname("env") + wname("log") + b"\x00" + leb(1),          # func
        wname("env") + wname("mem") + b"\x02\x01" + leb(1) + leb(2),  # memory
        wname("env") + wname("g") + b"\x03\x7f\x01",             # global
        wname("env") + wname("tab") + b"\x01\x70\x00" + leb(4),  # table
    ]))
    functions = wsection(3, wvec([leb(0)]))
    tables = wsection(4, wvec([b"\x70\x00" + leb(1)]))
    memories = wsection(5, wvec([b"\x01" + leb(1) + leb(10)]))
    globals_ = wsection(6, wvec([b"\x7f\x00\x41\x2a\x0b"]))  # i32 = 42
    exports = wsection(7, wvec([
        wname("main") + b"\x00" + leb(1),
        wname("memory") + b"\x02" + leb(0),
    ]))
    start = wsection(8, leb(0))  # imported log: () -> ()
    elements = wsection(9, wvec([b"\x00\x41\x00\x0b" + wvec([leb(1)])]))
    datacount = wsection(12, leb(1))
    body = b"\x00\x20\x00\x20\x01\x6a\x0b"  # locals=0, local.get 0/1, i32.add
    code = wsection(10, wvec([leb(len(body)) + body]))
    data = wsection(11, wvec([b"\x00\x41\x00\x0b" + wname("hi")]))
    name_sub = (
        b"\x00" + leb(len(wname("mymod"))) + wname("mymod")
        + b"\x01" + leb(len(wvec([leb(0) + wname("log"),
                                  leb(1) + wname("main")])))
        + wvec([leb(0) + wname("log"), leb(1) + wname("main")])
    )
    custom_name = wsection(0, wname("name") + name_sub)
    custom_prod = wsection(0, wname("producers") + b"\x01\x0cprocessed-by")
    return (b"\x00asm\x01\x00\x00\x00" + custom_prod + types + imports
            + functions + tables + memories + globals_ + exports + start
            + elements + datacount + code + data + custom_name)


class CpBuilder:
    def __init__(self):
        self.entries = []
        self.next_index = 1

    def add(self, raw, slots=1):
        index = self.next_index
        self.entries.append(raw)
        self.next_index += slots
        return index

    def utf8(self, s):
        raw = s.encode()
        return self.add(b"\x01" + struct.pack(">H", len(raw)) + raw)

    def class_(self, name):
        return self.add(b"\x07" + struct.pack(">H", self.utf8(name)))

    def nat(self, name, desc):
        return self.add(b"\x0c" + struct.pack(
            ">HH", self.utf8(name), self.utf8(desc)))

    def build(self):
        return struct.pack(">H", self.next_index) + b"".join(self.entries)


def make_class(major=61, minor=0):
    cp = CpBuilder()
    this_class = cp.class_("Hello")
    super_class = cp.class_("java/lang/Object")
    runnable = cp.class_("java/lang/Runnable")
    cp.add(b"\x08" + struct.pack(">H", cp.utf8("hi there")))      # String
    cp.add(b"\x03" + struct.pack(">i", 42))                       # Integer
    cp.add(b"\x04" + struct.pack(">f", 1.5))                      # Float
    cp.add(b"\x05" + struct.pack(">q", 1234567890123), slots=2)   # Long
    cp.add(b"\x06" + struct.pack(">d", 2.5), slots=2)             # Double
    obj_init = cp.add(b"\x0a" + struct.pack(                      # Methodref
        ">HH", super_class, cp.nat("<init>", "()V")))
    cp.add(b"\x09" + struct.pack(                                 # Fieldref
        ">HH", this_class, cp.nat("count", "I")))
    cp.add(b"\x0b" + struct.pack(                                 # IfaceMethodref
        ">HH", runnable, cp.nat("run", "()V")))
    cp.add(b"\x0f\x06" + struct.pack(">H", obj_init))             # MethodHandle
    cp.add(b"\x10" + struct.pack(">H", cp.utf8("()V")))           # MethodType
    cp.add(b"\x12" + struct.pack(                                 # InvokeDynamic
        ">HH", 0, cp.nat("call", "()V")))
    cp.add(b"\x13" + struct.pack(">H", cp.utf8("my.module")))     # Module
    cp.add(b"\x14" + struct.pack(">H", cp.utf8("com/example")))   # Package
    field_name, field_desc = cp.utf8("count"), cp.utf8("I")
    name_name, name_desc = cp.utf8("name"), cp.utf8("Ljava/lang/String;")
    init_name, init_desc = cp.utf8("<init>"), cp.utf8("()V")
    main_name = cp.utf8("main")
    main_desc = cp.utf8("([Ljava/lang/String;)V")
    code_attr = cp.utf8("Code")
    source_attr = cp.utf8("SourceFile")
    source_file = cp.utf8("Hello.java")
    constant_attr = cp.utf8("ConstantValue")

    def member(flags, name_i, desc_i, attrs):
        out = struct.pack(">HHHH", flags, name_i, desc_i, len(attrs))
        for attr_name, payload in attrs:
            out += struct.pack(">HI", attr_name, len(payload)) + payload
        return out

    fields = struct.pack(">H", 2) + member(
        0x0019, field_name, field_desc,          # public static final
        [(constant_attr, struct.pack(">H", 5))]) + member(
        0x0002, name_name, name_desc, [])        # private
    methods = struct.pack(">H", 2) + member(
        0x0001, init_name, init_desc, [(code_attr, b"\x00\x01\x00\x01")]) \
        + member(0x0009, main_name, main_desc, [(code_attr, b"\xb1")])
    class_attrs = struct.pack(">H", 1) + struct.pack(
        ">HIH", source_attr, 2, source_file)
    return (b"\xca\xfe\xba\xbe" + struct.pack(">HH", minor, major)
            + cp.build()
            + struct.pack(">HHH", 0x0021, this_class, super_class)
            + struct.pack(">HH", 1, runnable)
            + fields + methods + class_attrs)


def make_dex(endian="<", version=b"035"):
    strings = [b"Hello", b"Ljava/lang/String;", b"main", b"V"]
    header_size = 112
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(strings)
    map_off = type_ids_off + 8
    data_off = map_off + 4 + 4 * 12
    string_offsets = []
    blob = bytearray()
    for s in strings:
        string_offsets.append(data_off + len(blob))
        blob += leb(len(s)) + s + b"\x00"
    file_size = data_off + len(blob)
    header = bytearray(header_size)
    header[0:8] = b"dex\n" + version + b"\x00"
    struct.pack_into(endian + "I", header, 8, 0xDEADBEEF)     # checksum
    header[12:32] = bytes(range(20))                          # signature
    fields = {
        32: file_size, 36: header_size,
        40: 0x12345678,  # endian tag constant, stored in file endian
        44: 0, 48: 0, 52: map_off,
        56: len(strings), 60: string_ids_off,
        64: 2, 68: type_ids_off,
        72: 1, 76: type_ids_off,      # proto_ids (count only matter here)
        80: 3, 84: type_ids_off,      # field_ids
        88: 4, 92: type_ids_off,      # method_ids
        96: 1, 100: type_ids_off,     # class_defs
        104: len(blob), 108: data_off,
    }
    for off, value in fields.items():
        struct.pack_into(endian + "I", header, off, value)
    map_entries = b"".join(
        struct.pack(endian + "HHII", code, 0, count, off)
        for code, count, off in [(0x0000, 1, 0), (0x0001, len(strings),
                                 string_ids_off), (0x0002, 2, type_ids_off),
                                 (0x1000, 1, map_off)])
    return (bytes(header)
            + b"".join(struct.pack(endian + "I", o) for o in string_offsets)
            + struct.pack(endian + "II", 1, 3)   # type_ids -> string idx
            + struct.pack(endian + "I", 4) + map_entries
            + bytes(blob))


def make_pe(clr=True, is64=False):
    """Minimal PE with one .text section; optional CLR + metadata."""
    section_rva, section_ptr = 0x1000, 0x200
    # --- metadata root with #~, #Strings, #US, #GUID, #Blob streams
    strings_blob = b"\x00Hello\x00World\x00Main\x00"
    rows = {0: 1, 1: 5, 2: 3, 4: 7, 6: 9, 8: 4, 10: 11, 32: 1, 35: 2}
    valid = 0
    for table_id in rows:
        valid |= 1 << table_id
    tilde = struct.pack("<IBBBBQQ", 0, 2, 0, 0x07, 0, valid, valid)
    tilde += b"".join(struct.pack("<I", rows[t]) for t in sorted(rows))
    stream_data = [("#~", tilde), ("#Strings", strings_blob),
                   ("#US", b"\x00\x03hi\x00"), ("#GUID", bytes(16)),
                   ("#Blob", b"\x00\x02\x08")]
    version = b"v4.0.30319\x00\x00"
    root_size = 16 + len(version) + 4
    headers_size = sum(8 + ((len(name) + 1 + 3) & ~3)
                       for name, _ in stream_data)
    stream_off = root_size + headers_size
    headers, blobs = b"", b""
    for name, blob in stream_data:
        name_raw = name.encode() + b"\x00"
        name_raw += b"\x00" * ((-len(name_raw)) % 4)
        headers += struct.pack("<II", stream_off + len(blobs), len(blob))
        headers += name_raw
        blobs += blob
    metadata = (struct.pack("<IHHII", 0x424A5342, 1, 1, 0, len(version))
                + version + struct.pack("<HH", 0, len(stream_data))
                + headers + blobs)
    clr_header = struct.pack(
        "<IHHIIII", 72, 2, 5, section_rva + 72, len(metadata),
        0x00000001 | 0x00000008, 0x06000001) + bytes(72 - 24)
    section = clr_header + metadata
    section = section.ljust(0x200, b"\x00")

    opt_size = 240 if is64 else 224
    dirs_off_in_opt = 112 if is64 else 96
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", 0x8664 if is64 else 0x14C, 1, 0, 0, 0,
                       opt_size, 0x2102)
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B if is64 else 0x10B)
    struct.pack_into("<I", opt, dirs_off_in_opt - 4, 16)  # NumberOfRvaAndSizes
    if clr:
        struct.pack_into("<II", opt, dirs_off_in_opt + 14 * 8,
                         section_rva, 72)
    sect = b".text\x00\x00\x00" + struct.pack(
        "<IIIIIIHHI", len(section), section_rva, len(section), section_ptr,
        0, 0, 0, 0, 0x60000020)
    pe = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sect
    return pe.ljust(section_ptr, b"\x00") + section


def make_zip(members=(("a.txt", b"hello" * 100), ("dir/b.txt", b"x")),
             method=zipfile.ZIP_DEFLATED, comment=b""):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as zf:
        for name, payload in members:
            zf.writestr(name, payload)
        zf.comment = comment
    return buf.getvalue()


def make_tar(members=(("a.txt", b"hello"), ("dir/b.txt", b"world!")),
             fmt=tarfile.USTAR_FORMAT):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as tf:
        for name, payload in members:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mtime = 1700000000
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def make_gzip(payload=b"hello world" * 10, name="hello.txt"):
    buf = io.BytesIO()
    with gzip.GzipFile(filename=name, mode="wb", fileobj=buf,
                       mtime=1700000000) as gz:
        gz.write(payload)
    return buf.getvalue()


# ------------------------------------------------------------------- wasm

def test_wasm_full_module():
    result = parse_wasm(make_wasm())
    assert result["format"] == "wasm" and result["version"] == 1
    assert result["counts"] == {
        "types": 2, "imports": 4, "functions": 1, "tables": 1,
        "memories": 1, "globals": 1, "exports": 2, "elements": 1,
        "code_bodies": 1, "data_segments": 1}
    assert result["types"][0] == {"params": ["i32", "i32"],
                                  "results": ["i32"]}
    assert result["start_function"] == 0
    json.dumps(result)


def test_wasm_imports_detail():
    imports = parse_wasm(make_wasm())["imports"]
    assert imports[0] == {"module": "env", "name": "log",
                          "kind": "function", "type_index": 1}
    assert imports[1]["kind"] == "memory"
    assert imports[1]["limits"] == {"min": 1, "max": 2, "shared": False,
                                    "memory64": False}
    assert imports[2] == {"module": "env", "name": "g", "kind": "global",
                          "value_type": "i32", "mutable": True}
    assert imports[3]["kind"] == "table"
    assert imports[3]["element_type"] == "funcref"


def test_wasm_exports_and_sections():
    result = parse_wasm(make_wasm())
    assert result["exports"] == [
        {"name": "main", "kind": "function", "index": 1},
        {"name": "memory", "kind": "memory", "index": 0}]
    names = [s["name"] for s in result["sections"]]
    assert names[0] == "custom" and "code" in names and "datacount" in names
    assert result["function_type_indices"] == [0]
    assert result["memories"][0]["max"] == 10
    assert result["globals"][0]["value_type"] == "i32"
    assert len(result["code_body_sizes"]) == 1


def test_wasm_custom_and_name_section():
    result = parse_wasm(make_wasm())
    assert [c["name"] for c in result["custom_sections"]] == [
        "producers", "name"]
    assert result["module_name"] == "mymod"
    assert result["function_names"] == [
        {"index": 0, "name": "log"}, {"index": 1, "name": "main"}]
    assert result["function_name_count"] == 2


def test_wasm_empty_module():
    result = parse_wasm(b"\x00asm\x01\x00\x00\x00")
    assert result["sections"] == [] and result["counts"]["imports"] == 0
    assert "error" not in result


def test_wasm_bad_magic_and_short():
    assert "error" in parse_wasm(b"\x7fELF" + bytes(20))
    assert "error" in parse_wasm(b"\x00as")
    assert "error" in parse_wasm(b"")
    assert "error" in parse_wasm(None)
    assert "error" in parse_wasm("not bytes")


def test_wasm_truncated_section_partial():
    data = make_wasm()
    imports_off = parse_wasm(data)["sections"][2]["offset"]
    result = parse_wasm(data[:imports_off + 2])  # cut inside imports
    assert result["format"] == "wasm"
    assert result["warnings"]  # partial, not a crash
    assert result["counts"]["types"] == 2


def test_wasm_oversized_section_size_clamped():
    data = b"\x00asm\x01\x00\x00\x00" + b"\x01" + leb(10 ** 6) + b"\x00"
    result = parse_wasm(data)
    assert any("exceeds file" in w for w in result["warnings"])


def test_wasm_huge_count_capped():
    # import section declaring 10^9 imports with no payload behind it
    payload = leb(10 ** 9)
    data = b"\x00asm\x01\x00\x00\x00" + wsection(2, payload)
    result = parse_wasm(data)
    assert result["counts"]["imports"] == 10 ** 9
    assert result["imports"] == []
    assert result["warnings"]


def test_wasm_unknown_section_id():
    data = b"\x00asm\x01\x00\x00\x00" + wsection(99, b"\x01\x02")
    result = parse_wasm(data)
    assert result["sections"][0]["name"] == "unknown-99"


def test_wasm_wrong_version_warns():
    result = parse_wasm(b"\x00asm\x0d\x00\x00\x00")
    assert result["version"] == 13 and result["warnings"]


def test_wasm_bytearray_input():
    assert parse_wasm(bytearray(make_wasm()))["counts"]["exports"] == 2


# ------------------------------------------------------------- java class

def test_class_header_and_version():
    result = parse_java_class(make_class())
    assert result["format"] == "java-class"
    assert result["major_version"] == 61 and result["java_version"] == "17"
    assert result["this_class"] == "Hello"
    assert result["super_class"] == "java/lang/Object"
    assert result["flags"] == ["public", "super"]
    assert result["interfaces"] == ["java/lang/Runnable"]
    json.dumps(result)


@pytest.mark.parametrize("major,minor,label", [
    (45, 3, "1.1"), (49, 0, "5"), (52, 0, "8"), (65, 0, "21"),
    (61, 0xFFFF, "17 (preview)"),
])
def test_class_java_versions(major, minor, label):
    assert parse_java_class(make_class(major, minor))["java_version"] == label


def test_class_constant_pool_counts():
    pool = parse_java_class(make_class())["constant_pool"]
    counts = pool["counts_by_type"]
    assert counts["Class"] == 3 and counts["String"] == 1
    assert counts["Methodref"] == 1 and counts["Fieldref"] == 1
    assert counts["InterfaceMethodref"] == 1
    assert counts["Long"] == 1 and counts["Double"] == 1
    assert counts["MethodHandle"] == 1 and counts["InvokeDynamic"] == 1
    assert counts["Module"] == 1 and counts["Package"] == 1
    assert pool["count"] > sum(counts.values())  # two-slot entries


def test_class_constant_pool_resolution():
    pool = parse_java_class(make_class())["constant_pool"]
    assert pool["strings"] == ["hi there"]
    assert "Hello" in pool["classes"]
    assert pool["method_refs"] == [{
        "class": "java/lang/Object", "name": "<init>", "descriptor": "()V"}]
    assert pool["field_refs"][0]["name"] == "count"
    assert pool["interface_method_refs"][0] == {
        "class": "java/lang/Runnable", "name": "run", "descriptor": "()V"}


def test_class_fields_and_methods():
    result = parse_java_class(make_class())
    assert result["field_count"] == 2 and result["method_count"] == 2
    count_field, name_field = result["fields"]
    assert count_field["name"] == "count"
    assert count_field["flags"] == ["public", "static", "final"]
    assert count_field["attributes"] == ["ConstantValue"]
    assert name_field["descriptor"] == "Ljava/lang/String;"
    assert name_field["flags"] == ["private"]
    init, main = result["methods"]
    assert init["name"] == "<init>" and init["attributes"] == ["Code"]
    assert main["flags"] == ["public", "static"]
    assert main["descriptor"] == "([Ljava/lang/String;)V"
    assert result["attributes"] == ["SourceFile"]


def test_class_bad_magic():
    assert "error" in parse_java_class(b"\x00asm\x01\x00\x00\x00")
    assert "error" in parse_java_class(b"")
    assert "error" in parse_java_class(None)


def test_class_truncated_constant_pool():
    result = parse_java_class(make_class()[:30])
    assert result["format"] == "java-class" and result["warnings"]


def test_class_unknown_cp_tag():
    data = (b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 61, 2)
            + b"\x63\x00\x00")  # tag 99
    result = parse_java_class(data)
    assert any("unknown constant pool tag 99" in w
               for w in result["warnings"])


def test_class_no_superclass():
    cp = CpBuilder()
    this_class = cp.class_("java/lang/Object")
    data = (b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 61) + cp.build()
            + struct.pack(">HHH", 0x0021, this_class, 0)
            + struct.pack(">H", 0) * 4)  # ifaces, fields, methods, attrs
    result = parse_java_class(data)
    assert result["super_class"] is None
    assert result["field_count"] == 0 and result["method_count"] == 0


# -------------------------------------------------------------------- dex

def test_dex_header_and_counts():
    result = parse_dex(make_dex())
    assert result["format"] == "dex" and result["version"] == "035"
    assert result["endian"] == "little"
    assert result["file_size"] == len(make_dex())
    assert result["header_size"] == 112
    assert result["checksum"] == 0xDEADBEEF
    assert result["counts"] == {"string_ids": 4, "type_ids": 2,
                                 "proto_ids": 1, "field_ids": 3,
                                 "method_ids": 4, "class_defs": 1}
    json.dumps(result)


def test_dex_strings_and_types_sample():
    result = parse_dex(make_dex())
    assert result["strings_sample"] == [
        "Hello", "Ljava/lang/String;", "main", "V"]
    assert result["types_sample"] == ["Ljava/lang/String;", "V"]


def test_dex_map_list():
    result = parse_dex(make_dex())
    assert result["map_entry_count"] == 4
    types = [entry["type"] for entry in result["map_list"]]
    assert types == ["header_item", "string_id_item", "type_id_item",
                     "map_list"]
    assert result["map_list"][1]["count"] == 4


def test_dex_big_endian():
    result = parse_dex(make_dex(endian=">"))
    assert result["endian"] == "big"
    assert result["counts"]["string_ids"] == 4
    assert result["strings_sample"][0] == "Hello"


def test_dex_versions():
    assert parse_dex(make_dex(version=b"039"))["version"] == "039"
    assert parse_dex(make_dex(version=b"041"))["version"] == "041"


def test_dex_bad_magic_and_endian():
    assert "error" in parse_dex(b"PK\x03\x04" + bytes(200))
    assert "error" in parse_dex(b"dex\n035\x00" + bytes(50))  # too short
    data = bytearray(make_dex())
    struct.pack_into("<I", data, 40, 0x11111111)
    assert "endian" in parse_dex(bytes(data))["error"]
    assert "error" in parse_dex(None)


def test_dex_file_size_mismatch_warns():
    result = parse_dex(make_dex() + b"junk")
    assert any("file_size" in w for w in result["warnings"])


def test_dex_string_offset_past_eof():
    data = bytearray(make_dex())
    struct.pack_into("<I", data, 112, 10 ** 9)  # string_ids[0]
    result = parse_dex(bytes(data))
    assert "Hello" not in result["strings_sample"]
    assert len(result["strings_sample"]) == 3


# ------------------------------------------------------------------- .NET

def test_dotnet_detected_pe32():
    result = detect_dotnet(make_pe())
    assert result["is_dotnet"] is True
    assert result["clr_directory"]["rva"] == 0x1000
    assert result["clr_header"]["runtime_version"] == "2.5"
    assert result["clr_header"]["flag_names"] == [
        "il_only", "strong_name_signed"]
    assert result["clr_header"]["entry_point_token"] == 0x06000001
    json.dumps(result)


def test_dotnet_metadata_and_streams():
    result = detect_dotnet(make_pe())
    assert result["metadata"]["version"] == "v4.0.30319"
    assert set(result["streams"]) == {"#~", "#Strings", "#US", "#GUID",
                                       "#Blob"}
    assert result["streams"]["#GUID"]["size"] == 16
    assert result["streams"]["#Strings"]["size"] > 0


def test_dotnet_table_row_counts():
    result = detect_dotnet(make_pe())
    assert result["counts"] == {"TypeDef": 3, "MethodDef": 9, "Field": 7}
    assert result["tables"]["TypeRef"] == 5
    assert result["tables"]["AssemblyRef"] == 2
    assert result["tables"]["MemberRef"] == 11
    assert "Event" not in result["tables"]  # bit not set in valid mask
    assert result["strings_sample"] == ["Hello", "World", "Main"]


def test_dotnet_pe32_plus():
    result = detect_dotnet(make_pe(is64=True))
    assert result["is_dotnet"] is True
    assert result["counts"]["MethodDef"] == 9


def test_dotnet_native_pe():
    result = detect_dotnet(make_pe(clr=False))
    assert result["is_dotnet"] is False
    assert "no CLR" in result["note"]


def test_dotnet_not_pe():
    assert detect_dotnet(b"hello world")["is_dotnet"] is False
    assert "error" in detect_dotnet(b"hello world")
    assert detect_dotnet(None)["is_dotnet"] is False
    assert detect_dotnet(12345)["is_dotnet"] is False


def test_dotnet_from_parsed_dict():
    assert detect_dotnet({"format": "pe",
                          "directories": ["import", "clr"]})["is_dotnet"]
    limited = detect_dotnet({"format": "pe", "directories": ["import"]})
    assert limited["is_dotnet"] is False and limited["limited"] is True
    assert detect_dotnet({"directories": {"clr": (0x1000, 72)}})["is_dotnet"]


def test_dotnet_from_dict_with_raw_bytes():
    result = detect_dotnet({"format": "pe", "data": make_pe()})
    assert result["is_dotnet"] is True and result["counts"]["Field"] == 7


def test_dotnet_bad_metadata_signature():
    data = bytearray(make_pe())
    at = data.find(b"BSJB")
    data[at:at + 4] = b"XXXX"
    result = detect_dotnet(bytes(data))
    assert result["is_dotnet"] is True  # CLR dir still present
    assert any("BSJB" in w for w in result["warnings"])


def test_dotnet_truncated_pe():
    result = detect_dotnet(make_pe()[:0x210])
    assert result["is_dotnet"] is True and result["warnings"]


# --------------------------------------------------------------- archives

def test_zip_listing():
    result = list_archive(make_zip())
    assert result["format"] == "zip" and result["member_count"] == 2
    first, second = result["members"]
    assert first["name"] == "a.txt" and first["size"] == 500
    assert first["method"] == "deflate" and first["encrypted"] is False
    assert first["is_dir"] is False and first["modified"]
    assert second["name"] == "dir/b.txt"
    assert result["total_uncompressed_size"] == 501
    assert result["possible_zip_bomb"] is False
    json.dumps(result)


def test_zip_stored_and_comment_and_dir():
    data = make_zip((("dir/", b""), ("dir/x.bin", bytes(10))),
                    method=zipfile.ZIP_STORED, comment=b"my comment")
    result = list_archive(data)
    assert result["comment"] == "my comment"
    assert result["members"][0]["is_dir"] is True
    assert result["members"][1]["method"] == "stored"
    assert result["members"][1]["compressed_size"] == 10


def test_zip_empty():
    assert list_archive(make_zip(()))["member_count"] == 0
    assert detect_format_extra(make_zip(())) == "zip"


def test_zip_encrypted_flag():
    data = bytearray(make_zip())
    central = data.find(b"PK\x01\x02")
    struct.pack_into("<H", data, central + 8, 0x01)  # flags: encrypted
    result = list_archive(bytes(data))
    assert result["members"][0]["encrypted"] is True
    assert result["members"][1]["encrypted"] is False


def _handmade_zip(uncomp, comp, name=b"big.bin", zip64=False):
    """One-member zip with caller-chosen declared sizes (bomb/zip64)."""
    name_len = len(name)
    extra = b""
    cd_uncomp, cd_comp = uncomp, comp
    if zip64:
        extra = struct.pack("<HHQQ", 0x0001, 16, uncomp, comp)
        cd_uncomp = cd_comp = 0xFFFFFFFF
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 45, 0, 8, 0, 0, 0,
                        comp if not zip64 else 0xFFFFFFFF,
                        uncomp if not zip64 else 0xFFFFFFFF,
                        name_len, len(extra)) + name + extra + bytes(comp)
    central = struct.pack(
        "<IHHHHHHIIIHHHHHII", 0x02014B50, 45, 45, 0, 8, 0, 0, 0,
        cd_comp, cd_uncomp, name_len, len(extra), 0, 0, 0, 0, 0) \
        + name + extra
    cd_off = len(local)
    if not zip64:
        eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1,
                           len(central), cd_off, 0)
        return local + central + eocd
    z64_off = cd_off + len(central)
    z64 = struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0,
                      1, 1, len(central), cd_off)
    locator = struct.pack("<IIQI", 0x07064B50, 0, z64_off, 1)
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF, 0xFFFF,
                       0xFFFFFFFF, 0xFFFFFFFF, 0)
    return local + central + z64 + locator + eocd


def test_zip_bomb_flagged_not_extracted():
    result = list_archive(_handmade_zip(uncomp=50 * 1024 * 1024, comp=1000))
    assert result["possible_zip_bomb"] is True
    assert result["members"][0]["size"] == 50 * 1024 * 1024
    assert result["compression_ratio"] > 1000


def test_zip64_sizes_and_eocd():
    result = list_archive(_handmade_zip(uncomp=123456, comp=100, zip64=True))
    assert result["zip64"] is True
    assert result["member_count"] == 1
    assert result["members"][0]["size"] == 123456
    assert result["members"][0]["compressed_size"] == 100


def test_zip_truncated_falls_back_to_local_scan():
    data = make_zip(method=zipfile.ZIP_STORED)
    result = list_archive(data[:60])  # EOCD gone, first local header intact
    assert result["format"] == "zip"
    assert result["members"][0]["name"] == "a.txt"
    assert result["warnings"]


def test_zip_member_cap():
    members = tuple((f"f{i}.txt", b"x") for i in range(50))
    result = list_archive(make_zip(members, method=zipfile.ZIP_STORED))
    assert result["member_count"] == 50
    assert len(result["members"]) == 50
    assert MAX_ARCHIVE_MEMBERS >= 50


def test_tar_listing():
    result = list_archive(make_tar())
    assert result["format"] == "tar" and result["member_count"] == 2
    first = result["members"][0]
    assert first["name"] == "a.txt" and first["size"] == 5
    assert first["type"] == "file" and first["mode"] == 0o644
    assert first["mtime"] == 1700000000
    assert result["total_uncompressed_size"] == 11
    json.dumps(result)


def test_tar_directory_and_symlink():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        directory = tarfile.TarInfo("mydir/")
        directory.type = tarfile.DIRTYPE
        tf.addfile(directory)
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "mydir"
        tf.addfile(link)
    members = list_archive(buf.getvalue())["members"]
    assert members[0]["type"] == "directory" and members[0]["is_dir"]
    assert members[1]["type"] == "symlink"
    assert members[1]["link_name"] == "mydir"


def test_tar_pax_long_name():
    long_name = "deep/" + "x" * 150 + ".txt"
    result = list_archive(make_tar(((long_name, b"data"),),
                                   fmt=tarfile.PAX_FORMAT))
    assert result["members"][0]["name"] == long_name
    assert result["members"][0]["size"] == 4


def test_tar_gnu_long_name():
    long_name = "y" * 150 + ".txt"
    result = list_archive(make_tar(((long_name, b"data"),),
                                   fmt=tarfile.GNU_FORMAT))
    assert result["members"][0]["name"] == long_name


def test_tar_checksum_mismatch_warns():
    data = bytearray(make_tar())
    data[10] ^= 0xFF  # corrupt a name byte; listing still works
    result = list_archive(bytes(data))
    assert any("checksum" in w for w in result["warnings"])
    assert result["member_count"] == 2


def test_gzip_header_and_preview():
    result = list_archive(make_gzip())
    assert result["format"] == "gzip"
    assert result["original_name"] == "hello.txt"
    assert result["mtime"] == 1700000000
    assert result["isize"] == 110
    assert result["preview"] == "hello world" * 10
    assert result["member_count"] == 1
    assert result["members"][0]["name"] == "hello.txt"
    json.dumps(result)


def test_gzip_comment_and_extra():
    payload = b"abc" * 100
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    body = comp.compress(payload) + comp.flush()
    extra = struct.pack("<HH", 0x1234, 3) + b"xyz"
    header = (b"\x1f\x8b\x08" + bytes([0x04 | 0x08 | 0x10])
              + struct.pack("<I", 42) + b"\x00\x03"
              + struct.pack("<H", len(extra)) + extra
              + b"orig.bin\x00a comment\x00")
    trailer = struct.pack("<II", zlib.crc32(payload), len(payload))
    result = list_archive(header + body + trailer)
    assert result["original_name"] == "orig.bin"
    assert result["comment"] == "a comment"
    assert result["extra"] == extra.hex()
    assert result["os"] == "unix"
    assert result["preview"] == payload.decode()


def test_gzip_multi_member():
    result = list_archive(make_gzip(b"first", "a") + make_gzip(b"second", "b"))
    assert result["member_count"] == 2
    assert result["preview"] == "firstsecond"


def test_gzip_preview_capped_on_bomb():
    bomb = gzip.compress(bytes(1024 * 1024), mtime=0)
    result = list_archive(bomb)
    assert result["preview_size"] == MAX_GZIP_PREVIEW
    assert result["isize"] == 1024 * 1024
    assert result["member_count"] == 1
    assert result["scan_truncated"] is False  # under the discard budget


def test_gzip_scan_budget_caps_huge_stream():
    bomb = gzip.compress(bytes(16 * 1024 * 1024), mtime=0)
    result = list_archive(bomb)
    assert result["preview_size"] == MAX_GZIP_PREVIEW
    assert result["scan_truncated"] is True
    assert result["warnings"]


def test_gzip_truncated():
    data = make_gzip()
    result = list_archive(data[:len(data) - 5])  # cut inside deflate body
    assert result["format"] == "gzip"
    assert result["scan_truncated"] is True


@pytest.mark.parametrize("blob,fmt", [
    (lzma.compress(b"hello"), "xz"),
    (b"7z\xbc\xaf\x27\x1c\x00\x04" + bytes(50), "7z"),
    (b"Rar!\x1a\x07\x00" + bytes(50), "rar"),
    (b"Rar!\x1a\x07\x01\x00" + bytes(50), "rar"),
])
def test_magic_only_archives(blob, fmt):
    result = list_archive(blob)
    assert result["format"] == fmt
    assert result["members"] == [] and result["member_count"] is None
    assert "magic only" in result["note"]


def test_archive_unknown_and_bad_input():
    assert list_archive(b"just some text")["format"] == "unknown"
    assert "error" in list_archive(b"")
    assert "error" in list_archive(None)


# --------------------------------------------------------- detect + fuzz

@pytest.mark.parametrize("blob,expected", [
    (make_wasm(), "wasm"),
    (make_class(), "java-class"),
    (make_dex(), "dex"),
    (make_zip(), "zip"),
    (make_tar(), "tar"),
    (make_gzip(), "gzip"),
    (lzma.compress(b"x"), "xz"),
    (make_pe(), None),          # PE stays with formats.detect
    (b"\x7fELF" + bytes(60), None),
    (b"", None),
    (None, None),
    (b"\xca\xfe\xba\xbe" + struct.pack(">HHII", 2, 0, 0, 0), None),  # fat macho-ish
])
def test_detect_format_extra(blob, expected):
    assert detect_format_extra(blob) == expected


ALL_FIXTURES = [make_wasm(), make_class(), make_dex(), make_pe(),
                make_zip(), make_tar(), make_gzip()]
ALL_PARSERS = [parse_wasm, parse_java_class, parse_dex, detect_dotnet,
               list_archive]


@pytest.mark.parametrize("parser", ALL_PARSERS)
def test_parsers_never_raise_on_fixtures_and_prefixes(parser):
    for fixture in ALL_FIXTURES:
        for cut in (0, 1, 4, 8, 16, 64, len(fixture) // 2, len(fixture) - 1):
            result = parser(fixture[:cut])
            assert isinstance(result, dict)
            json.dumps(result)


@pytest.mark.parametrize("parser", ALL_PARSERS)
def test_parsers_never_raise_on_garbage(parser):
    rng = random.Random(1234)
    for _ in range(60):
        blob = bytes(rng.randrange(256) for _ in range(rng.randrange(600)))
        assert isinstance(parser(blob), dict)
    # Garbage wearing each format's magic: deeper paths, still no raise.
    for magic in (b"\x00asm\x01\x00\x00\x00", b"\xca\xfe\xba\xbe\x00\x00\x00\x3d",
                  b"dex\n035\x00", b"PK\x03\x04", b"\x1f\x8b\x08",
                  b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40)):
        for _ in range(40):
            blob = magic + bytes(rng.randrange(256)
                                 for _ in range(rng.randrange(400)))
            result = parser(blob)
            assert isinstance(result, dict)
            json.dumps(result)
