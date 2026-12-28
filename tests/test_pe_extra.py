"""Synthetic-PE tests for bintriage.pe_extra (no real binaries)."""
import struct

from bintriage.pe_extra import (
    parse_delay_imports,
    parse_pe_resources,
    parse_rich_header,
    parse_tls_callbacks,
    pe_overlay,
)

IMAGE_BASE64 = 0x140000000
IMAGE_BASE32 = 0x400000
SECTION_RVA = 0x1000
SECTION_OFF = 0x200


class PEBuilder:
    """One-section PE32/PE32+ with room to plant directories in the section.

    ``alloc`` hands out space inside the section; ``finish`` stamps the
    headers (plus optional Rich header / appended overlay) around it.
    """

    def __init__(self, is64=True, section_size=0x1000):
        self.is64 = is64
        self.image_base = IMAGE_BASE64 if is64 else IMAGE_BASE32
        self.blob = bytearray(section_size)
        self.cursor = 0
        self.dirs = {}  # index -> (rva_or_file_offset, size)

    def alloc(self, data=b"", align=4):
        self.cursor = (self.cursor + align - 1) // align * align
        off = self.cursor
        self.blob[off:off + len(data)] = data
        self.cursor += max(len(data), 1)
        return off, SECTION_RVA + off

    def alloc_str(self, text):
        return self.alloc(text.encode() + b"\x00", align=2)

    def put(self, off, fmt, *values):
        struct.pack_into(fmt, self.blob, off, *values)

    def finish(self, rich=None, appended=b""):
        headers = bytearray(SECTION_OFF)
        headers[0:2] = b"MZ"
        struct.pack_into("<I", headers, 0x3C, 0x80)
        if rich is not None:
            entries, key = rich
            pos = 0x40
            struct.pack_into("<I", headers, pos,
                             struct.unpack("<I", b"DanS")[0] ^ key)
            for i in range(3):
                struct.pack_into("<I", headers, pos + 4 + i * 4, key)
            pos += 16
            for prod_id, build_id, count in entries:
                struct.pack_into("<II", headers, pos,
                                 ((prod_id << 16) | build_id) ^ key, count ^ key)
                pos += 8
            headers[pos:pos + 4] = b"Rich"
            struct.pack_into("<I", headers, pos + 4, key)
        headers[0x80:0x84] = b"PE\x00\x00"
        coff = 0x84
        opt_size = 240 if self.is64 else 224
        struct.pack_into("<HHIIIHH", headers, coff,
                         0x8664 if self.is64 else 0x14C, 1, 0x66000000,
                         0, 0, opt_size, 0x0022)
        opt = coff + 20
        struct.pack_into("<H", headers, opt, 0x20B if self.is64 else 0x10B)
        struct.pack_into("<I", headers, opt + 16, SECTION_RVA)
        if self.is64:
            struct.pack_into("<Q", headers, opt + 24, self.image_base)
            n_dirs_off = opt + 108  # NumberOfRvaAndSizes (PE32+)
        else:
            struct.pack_into("<I", headers, opt + 28, self.image_base)
            n_dirs_off = opt + 92   # NumberOfRvaAndSizes (PE32)
        struct.pack_into("<I", headers, n_dirs_off, 16)
        for index, (rva, size) in self.dirs.items():
            struct.pack_into("<II", headers, n_dirs_off + 4 + index * 8, rva, size)
        sect = opt + opt_size
        headers[sect:sect + 8] = b".rdata\x00\x00"
        struct.pack_into("<IIII", headers, sect + 8,
                         len(self.blob), SECTION_RVA, len(self.blob), SECTION_OFF)
        struct.pack_into("<I", headers, sect + 36, 0x40000040)
        return bytes(headers) + bytes(self.blob) + appended


# ------------------------------------------------------------- version info
def _ver_node(key, value=b"", children=(), wtype=0, value_len=None):
    if value_len is None:
        value_len = len(value)
    out = bytearray(struct.pack("<HHH", 0, value_len, wtype))
    out += key.encode("utf-16-le") + b"\x00\x00"
    out += b"\x00" * (-len(out) % 4)
    out += value
    out += b"\x00" * (-len(out) % 4)
    for child in children:
        out += child
        out += b"\x00" * (-len(out) % 4)
    struct.pack_into("<H", out, 0, len(out))
    return bytes(out)


def make_version_info(strings):
    fixed = struct.pack("<13I", 0xFEEF04BD, 0x00010000,
                        (1 << 16) | 2, (3 << 16) | 4,
                        (5 << 16) | 6, (7 << 16) | 8, 0, 0, 0, 0, 0, 0, 0)
    string_nodes = [
        _ver_node(k, v.encode("utf-16-le") + b"\x00\x00",
                  wtype=1, value_len=len(v) + 1)
        for k, v in strings.items()
    ]
    table = _ver_node("040904b0", children=string_nodes)
    sfi = _ver_node("StringFileInfo", children=[table])
    return _ver_node("VS_VERSION_INFO", fixed, children=[sfi])


# ---------------------------------------------------------------- resources
def build_resource_pe():
    """PE32+ whose resource tree holds manifest/version/rcdata/custom."""
    b = PEBuilder()
    manifest = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<assembly><trustInfo><security><requestedPrivileges>'
                '<requestedExecutionLevel level="requireAdministrator"/>'
                '</requestedPrivileges></security></trustInfo></assembly>')
    version = make_version_info({
        "CompanyName": "Binscope Labs",
        "FileVersion": "1.2.3.4",
        "ProductName": "Binscope Sample",
        "OriginalFilename": "sample.exe",
    })
    blobs = {
        "manifest": b.alloc(manifest.encode()),
        "version": b.alloc(version),
        "rcdata": b.alloc(b"\xde\xad\xbe\xef" * 4),
        "custom": b.alloc(b"custom payload"),
    }
    # type -> name -> language -> (blob key, codepage); str key = named entry
    tree = {
        24: {1: {0x0409: ("manifest", 0)}},
        16: {1: {0x0409: ("version", 1200)}},
        10: {"PAYLOAD": {0: ("rcdata", 0)}},
        "CUSTOMTYPE": {7: {0x0407: ("custom", 0)}},
    }
    # The root is allocated first, so its offset is the base every
    # resource-relative offset is measured from.
    base = []

    def build_dir(node):
        off, _rva = b.alloc(b"\x00" * (16 + 8 * len(node)))
        if not base:
            base.append(off)
        root_off = base[0]
        named = sum(1 for k in node if isinstance(k, str))
        b.put(off + 12, "<HH", named, len(node) - named)
        for i, (key, child) in enumerate(node.items()):
            if isinstance(key, str):
                name_off, _ = b.alloc(
                    struct.pack("<H", len(key)) + key.encode("utf-16-le"), align=2)
                name_field = 0x80000000 | (name_off - root_off)
            else:
                name_field = key
            if isinstance(child, dict):
                child_off = build_dir(child)
                target = 0x80000000 | (child_off - root_off)
            else:
                blob_key, codepage = child
                _boff, blob_rva = blobs[blob_key]
                size = {"manifest": len(manifest), "version": len(version),
                        "rcdata": 16, "custom": 14}[blob_key]
                entry_off, _ = b.alloc(struct.pack("<IIII", blob_rva, size, codepage, 0))
                target = entry_off - root_off
            b.put(off + 16 + i * 8, "<II", name_field, target)
        return off

    real_root_off = build_dir(tree)
    b.dirs[2] = (SECTION_RVA + real_root_off, b.cursor - real_root_off)
    return b.finish(), manifest


def test_resources_entries():
    data, _manifest = build_resource_pe()
    res = parse_pe_resources(data)
    by_type = {e["type"]: e for e in res["entries"]}
    assert set(by_type) == {"RT_MANIFEST", "RT_VERSION", "RT_RCDATA", "CUSTOMTYPE"}
    assert by_type["RT_MANIFEST"]["type_id"] == 24
    assert by_type["RT_MANIFEST"]["name_id"] == 1
    assert by_type["RT_MANIFEST"]["language_id"] == 0x0409
    assert by_type["RT_RCDATA"]["name"] == "PAYLOAD"
    assert by_type["RT_RCDATA"]["name_id"] is None
    assert by_type["RT_RCDATA"]["size"] == 16
    assert by_type["CUSTOMTYPE"]["type_id"] is None
    assert by_type["CUSTOMTYPE"]["language_id"] == 0x0407
    for entry in res["entries"]:
        assert entry["offset"] is not None
        assert entry["rva"] == SECTION_RVA + (entry["offset"] - SECTION_OFF)


def test_resources_manifest():
    data, manifest = build_resource_pe()
    assert parse_pe_resources(data)["manifest"] == manifest
    assert "requireAdministrator" in parse_pe_resources(data)["manifest"]


def test_resources_version_info():
    data, _ = build_resource_pe()
    res = parse_pe_resources(data)
    assert res["version_info"]["CompanyName"] == "Binscope Labs"
    assert res["version_info"]["FileVersion"] == "1.2.3.4"
    assert res["version_info"]["ProductName"] == "Binscope Sample"
    assert res["version_info"]["OriginalFilename"] == "sample.exe"
    assert res["version_fixed"] == {"file_version": "1.2.3.4",
                                     "product_version": "5.6.7.8"}


def test_resources_absent(pe_bytes):
    res = parse_pe_resources(pe_bytes)
    assert res == {"entries": [], "manifest": None,
                   "version_info": {}, "version_fixed": None}


def test_resources_cyclic_directory():
    b = PEBuilder()
    root_off, root_rva = b.alloc(b"\x00" * 24)
    b.put(root_off + 12, "<HH", 0, 1)
    # Entry points back at the root directory itself.
    b.put(root_off + 16, "<II", 10, 0x80000000 | 0)
    b.dirs[2] = (root_rva, 24)
    res = parse_pe_resources(b.finish())
    assert res["entries"] == []  # terminates, no infinite recursion


def test_resources_bogus_directory_rva():
    b = PEBuilder()
    b.dirs[2] = (0x7FFF0000, 0x100)
    assert parse_pe_resources(b.finish())["entries"] == []


# -------------------------------------------------------------- Rich header
def test_rich_header():
    b = PEBuilder()
    key = 0x1A2B3C4D
    data = b.finish(rich=([(0x0102, 0x7F00, 3), (0x00FF, 0x1234, 1)], key))
    rich = parse_rich_header(data)
    assert rich["entries"] == [
        {"prod_id": 0x0102, "build_id": 0x7F00, "count": 3},
        {"prod_id": 0x00FF, "build_id": 0x1234, "count": 1},
    ]
    assert rich["xor_key"] == key and rich["checksum"] == key
    assert rich["offset"] == 0x40


def test_rich_header_absent(pe_bytes):
    assert parse_rich_header(pe_bytes) is None


def test_rich_header_fake_rich_string():
    b = PEBuilder()
    data = bytearray(b.finish())
    data[0x40:0x48] = b"Rich\x01\x02\x03\x04"  # no matching DanS
    assert parse_rich_header(bytes(data)) is None


# ---------------------------------------------------------------------- TLS
def build_tls_pe(is64):
    b = PEBuilder(is64=is64)
    callback_rvas = [SECTION_RVA + 0x300, SECTION_RVA + 0x340]
    fmt = "<Q" if is64 else "<I"
    array = b"".join(struct.pack(fmt, b.image_base + rva) for rva in callback_rvas)
    array += struct.pack(fmt, 0)
    _arr_off, arr_rva = b.alloc(array, align=8)
    if is64:
        tls = struct.pack("<QQQQII", b.image_base + SECTION_RVA,
                          b.image_base + SECTION_RVA + 0x10,
                          b.image_base + SECTION_RVA + 0x20,
                          b.image_base + arr_rva, 0, 0)
    else:
        tls = struct.pack("<IIIIII", b.image_base + SECTION_RVA,
                          b.image_base + SECTION_RVA + 0x10,
                          b.image_base + SECTION_RVA + 0x20,
                          b.image_base + arr_rva, 0, 0)
    _tls_off, tls_rva = b.alloc(tls, align=8)
    b.dirs[9] = (tls_rva, len(tls))
    return b.finish(), callback_rvas


def test_tls_callbacks_pe32plus():
    data, rvas = build_tls_pe(is64=True)
    callbacks = parse_tls_callbacks(data)
    assert [c["rva"] for c in callbacks] == rvas
    assert [c["va"] for c in callbacks] == [IMAGE_BASE64 + r for r in rvas]


def test_tls_callbacks_pe32():
    data, rvas = build_tls_pe(is64=False)
    callbacks = parse_tls_callbacks(data)
    assert [c["rva"] for c in callbacks] == rvas
    assert [c["va"] for c in callbacks] == [IMAGE_BASE32 + r for r in rvas]


def test_tls_absent(pe_bytes):
    assert parse_tls_callbacks(pe_bytes) == []


def test_tls_null_callback_array():
    b = PEBuilder()
    tls = struct.pack("<QQQQII", 0, 0, 0, 0, 0, 0)
    _off, tls_rva = b.alloc(tls, align=8)
    b.dirs[9] = (tls_rva, len(tls))
    assert parse_tls_callbacks(b.finish()) == []


# ------------------------------------------------------------ delay imports
def build_delay_pe(attrs=1, is64=True):
    """attrs bit 0 set -> descriptor fields are RVAs; clear -> VAs.

    Descriptor fields are 32-bit, so the VA form only exists on PE32.
    """
    b = PEBuilder(is64=is64)
    _o, dll_rva = b.alloc_str("DELAYED.dll")
    func_rvas = []
    for name in (b"DelayedFunc", b"OtherFunc"):
        _o, rva = b.alloc(b"\x00\x00" + name + b"\x00", align=2)
        func_rvas.append(rva)
    fmt = "<Q" if is64 else "<I"
    int_entries = b"".join(struct.pack(fmt, r) for r in func_rvas)
    int_entries += struct.pack(fmt, (1 << (63 if is64 else 31)) | 42)  # ordinal
    int_entries += struct.pack(fmt, 0)
    _o, int_rva = b.alloc(int_entries, align=8)
    _o, dll2_rva = b.alloc_str("SECOND.dll")

    def field(rva):
        return rva if attrs & 1 else b.image_base + rva

    desc = struct.pack("<IIIIIIII", attrs, field(dll_rva), 0,
                       field(int_rva), field(int_rva), 0, 0, 0)
    desc += struct.pack("<IIIIIIII", attrs, field(dll2_rva), 0, 0, 0, 0, 0, 0)
    desc += b"\x00" * 32
    _o, desc_rva = b.alloc(desc, align=8)
    b.dirs[13] = (desc_rva, len(desc))
    return b.finish()


def test_delay_imports_rva_fields():
    imports = parse_delay_imports(build_delay_pe(attrs=1))
    assert imports[0]["library"] == "DELAYED.dll"
    assert imports[0]["functions"] == ["DelayedFunc", "OtherFunc", "ord42"]
    assert imports[1] == {"library": "SECOND.dll", "functions": []}
    assert len(imports) == 2


def test_delay_imports_va_fields():
    imports = parse_delay_imports(build_delay_pe(attrs=0, is64=False))
    assert imports[0]["library"] == "DELAYED.dll"
    assert imports[0]["functions"] == ["DelayedFunc", "OtherFunc", "ord42"]


def test_delay_imports_absent(pe_bytes):
    assert parse_delay_imports(pe_bytes) == []


# ------------------------------------------------------------------ overlay
def test_overlay_present():
    b = PEBuilder()
    payload = bytes(range(256)) * 2
    overlay = pe_overlay(b.finish(appended=payload))
    assert overlay["offset"] == SECTION_OFF + 0x1000
    assert overlay["size"] == len(payload)
    assert overlay["entropy"] == 8.0  # uniform byte distribution
    assert overlay["segments"] == [{"offset": SECTION_OFF + 0x1000,
                                     "size": len(payload)}]


def test_overlay_absent(pe_bytes):
    assert pe_overlay(pe_bytes) is None
    assert pe_overlay(PEBuilder().finish()) is None


def test_overlay_excludes_certificate():
    b = PEBuilder()
    payload = b"OVERLAY!" * 8
    cert = struct.pack("<IHH", 16, 0x0200, 0x0002) + b"\x00" * 8
    cert_off = SECTION_OFF + 0x1000 + len(payload)
    b.dirs[4] = (cert_off, len(cert))  # certificate "RVA" is a file offset
    overlay = pe_overlay(b.finish(appended=payload + cert))
    assert overlay["size"] == len(payload)
    assert overlay["offset"] == SECTION_OFF + 0x1000


def test_overlay_certificate_only():
    b = PEBuilder()
    cert = struct.pack("<IHH", 16, 0x0200, 0x0002) + b"\x00" * 8
    b.dirs[4] = (SECTION_OFF + 0x1000, len(cert))
    assert pe_overlay(b.finish(appended=cert)) is None


def test_overlay_after_certificate():
    b = PEBuilder()
    cert = struct.pack("<IHH", 16, 0x0200, 0x0002) + b"\x00" * 8
    trailer = b"trailing junk"
    b.dirs[4] = (SECTION_OFF + 0x1000, len(cert))
    overlay = pe_overlay(b.finish(appended=cert + trailer))
    assert overlay["offset"] == SECTION_OFF + 0x1000 + len(cert)
    assert overlay["size"] == len(trailer)


def test_overlay_low_entropy():
    overlay = pe_overlay(PEBuilder().finish(appended=b"\x00" * 512))
    assert overlay["entropy"] == 0.0 and overlay["size"] == 512


# --------------------------------------------------------------- malformed
MALFORMED = [
    b"",
    b"MZ",
    b"MZ" + b"\x00" * 10,
    b"not a binary at all" * 8,
    b"\x7fELF" + b"\x00" * 200,
    bytes(range(256)),
]


def test_malformed_inputs_never_raise():
    for data in MALFORMED:
        assert parse_pe_resources(data)["entries"] == []
        assert parse_pe_resources(data)["manifest"] is None
        assert parse_rich_header(data) is None
        assert parse_tls_callbacks(data) == []
        assert parse_delay_imports(data) == []
        assert pe_overlay(data) is None


def test_truncated_pe_never_raises():
    data, _ = build_resource_pe()
    for cut in (0x40, 0x80, 0x90, 0x100, 0x200, 0x400, len(data) - 1):
        chunk = data[:cut]
        parse_pe_resources(chunk)
        parse_rich_header(chunk)
        parse_tls_callbacks(chunk)
        parse_delay_imports(chunk)
        pe_overlay(chunk)


def test_huge_directory_counts_capped():
    b = PEBuilder()
    root_off, root_rva = b.alloc(b"\x00" * 64)
    b.put(root_off + 12, "<HH", 0xFFFF, 0xFFFF)
    b.dirs[2] = (root_rva, 64)
    # Entries are zeros -> data entries at the root; must terminate.
    res = parse_pe_resources(b.finish())
    assert len(res["entries"]) <= 4096
