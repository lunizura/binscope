"""Extra format parsers: WebAssembly, Java .class, Android DEX, .NET, archives.

Pure-stdlib (``struct``/``zlib`` only), in the same plain-dict /
JSON-serialisable style as :mod:`bintriage.formats`.  This module is
*additive*: nothing here is wired into the CLI/report yet, the coordinator
integrates it later through this API:

    parse_wasm(data)        -> dict
    parse_java_class(data)  -> dict
    parse_dex(data)         -> dict
    detect_dotnet(data_or_parsed_pe) -> dict
    list_archive(data)      -> dict
    detect_format_extra(data) -> str | None

Safety contract (inputs are untrusted):

* No public function raises on malformed input.  Bad magic / truncation
  returns ``{"format": ..., "error": ...}`` or a partial result with a
  ``"warnings"`` list.
* Every count read from the file is capped before it drives a loop or a
  list (see the ``MAX_*`` constants); declared counts are still reported
  truthfully next to a ``"truncated"`` flag when listing was capped.
* Archives are *listed only*: nothing is extracted to disk and zip/tar
  members are never decompressed.  The single exception is gzip, where a
  preview of at most :data:`MAX_GZIP_PREVIEW` bytes is inflated and the
  scan for concatenated members discards at most
  :data:`MAX_GZIP_SCAN` inflated bytes, so a gzip bomb cannot expand
  unboundedly in memory.
"""
from __future__ import annotations

import mmap
import struct
import zlib

__all__ = [
    "parse_wasm", "parse_java_class", "parse_dex", "detect_dotnet",
    "list_archive", "detect_format_extra",
    "MAX_WASM_ITEMS", "MAX_CLASS_ITEMS", "MAX_DEX_STRINGS",
    "MAX_ARCHIVE_MEMBERS", "MAX_GZIP_PREVIEW",
]

# ------------------------------------------------------------------ caps
MAX_WASM_ITEMS = 1024          # imports/exports/types/function-names listed
MAX_WASM_SECTIONS = 4096
MAX_CLASS_ITEMS = 1024         # fields/methods/refs/strings listed
MAX_CLASS_CP = 65535           # format limit (u16 count)
MAX_DEX_STRINGS = 64           # sample strings resolved
MAX_DEX_MAP_ENTRIES = 1024
MAX_DOTNET_STREAMS = 64
MAX_DOTNET_STRINGS = 32        # #Strings sample
MAX_ARCHIVE_MEMBERS = 5000     # members listed per archive
MAX_MEMBER_NAME = 1024         # chars kept per member/section name
MAX_GZIP_PREVIEW = 1024        # inflated preview bytes kept
MAX_GZIP_SCAN = 8 * 1024 * 1024  # inflated bytes discarded while scanning
MAX_GZIP_MEMBERS = 64          # concatenated members walked
# A declared uncompressed/compressed ratio above this (with a meaningful
# absolute size) is flagged as a possible zip bomb.  Listing-only parsing
# is safe either way; the flag is for whoever extracts later.
_BOMB_RATIO = 100
_BOMB_MIN_SIZE = 10 * 1024 * 1024


def _as_bytes(data):
    """Accept any bytes-like object, including ``mmap.mmap``.

    ``bytes``/``mmap`` are returned unchanged (zero-copy; every use
    below only slices, indexes, ``find`` or ``struct.unpack_from`` on
    the value, all of which mmap supports).  Other buffer-protocol
    objects are materialised once.  Non-bytes-like input -> ``None``.
    """
    if isinstance(data, (bytes, mmap.mmap)):
        return data
    try:
        return memoryview(data).cast("B").tobytes()
    except (TypeError, ValueError):
        return None


def _clip(text: str, limit: int = MAX_MEMBER_NAME) -> str:
    return text if len(text) <= limit else text[:limit] + "…"


class _Reader:
    """Bounds-checked cursor; every failed read raises ``ValueError``."""

    __slots__ = ("data", "pos", "end")

    def __init__(self, data: bytes, pos: int = 0, end: int | None = None):
        self.data = data
        self.pos = pos
        self.end = len(data) if end is None else min(end, len(data))

    def remaining(self) -> int:
        return max(0, self.end - self.pos)

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > self.end:
            raise ValueError(f"truncated: need {n} bytes at {self.pos}")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16be(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32be(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def uleb(self, max_bytes: int = 5) -> int:
        """Unsigned LEB128 (wasm/dex).  Overlong encodings are rejected."""
        result = 0
        for i in range(max_bytes):
            byte = self.u8()
            result |= (byte & 0x7F) << (7 * i)
            if not byte & 0x80:
                return result
        raise ValueError("LEB128 value too long")

    def wasm_name(self) -> str:
        n = self.uleb()
        if n > self.remaining():
            raise ValueError("name length exceeds section")
        return _clip(self.take(n).decode("utf-8", "replace"))


# ================================================================== WASM
_WASM_SECTIONS = {
    0: "custom", 1: "type", 2: "import", 3: "function", 4: "table",
    5: "memory", 6: "global", 7: "export", 8: "start", 9: "element",
    10: "code", 11: "data", 12: "datacount",
}
_WASM_KINDS = {0: "function", 1: "table", 2: "memory", 3: "global", 4: "tag"}
_WASM_VALTYPES = {
    0x7F: "i32", 0x7E: "i64", 0x7D: "f32", 0x7C: "f64", 0x7B: "v128",
    0x70: "funcref", 0x6F: "externref", 0x6E: "anyref", 0x6D: "eqref",
    0x6C: "i31ref", 0x6B: "structref", 0x6A: "arrayref", 0x69: "noneref",
    0x68: "nofuncref", 0x67: "noexternref", 0x64: "exnref",
}


def _wasm_valtype(r: _Reader) -> str:
    byte = r.u8()
    if byte in _WASM_VALTYPES:
        return _WASM_VALTYPES[byte]
    if byte in (0x64, 0x63):  # (ref null? ht) heap-type forms
        return "ref"
    return f"0x{byte:02x}"


def _wasm_limits(r: _Reader) -> dict:
    flags = r.uleb()
    out: dict = {"min": r.uleb(), "shared": bool(flags & 0x02),
                 "memory64": bool(flags & 0x04)}
    if flags & 0x01:
        out["max"] = r.uleb()
    return out


def _wasm_name_section(payload: bytes, out: dict, warnings: list) -> None:
    """Parse the ``name`` custom section (module + function names)."""
    r = _Reader(payload)
    try:
        while r.remaining() > 0:
            sub_id = r.u8()
            sub_size = r.uleb()
            sub_end = min(r.end, r.pos + sub_size)
            sub = _Reader(payload, r.pos, sub_end)
            if sub_id == 0:
                out["module_name"] = sub.wasm_name()
            elif sub_id == 1:
                count = sub.uleb()
                names = []
                for _ in range(min(count, MAX_WASM_ITEMS)):
                    index = sub.uleb()
                    names.append({"index": index, "name": sub.wasm_name()})
                out["function_names"] = names
                out["function_name_count"] = count
                if count > MAX_WASM_ITEMS:
                    out["function_names_truncated"] = True
            # 2 = locals, 3+ = labels/types/... : skipped by size.
            r.pos = sub_end
    except ValueError as exc:
        warnings.append(f"name section truncated: {exc}")


def parse_wasm(data) -> dict:
    """Parse a WebAssembly module header, sections, imports and exports."""
    raw = _as_bytes(data)
    if raw is None:
        return {"format": "wasm", "error": "expected bytes"}
    try:
        return _parse_wasm(raw)
    except Exception as exc:  # never raise on untrusted input
        return {"format": "wasm", "error": f"malformed: {exc}"}


def _parse_wasm(data: bytes) -> dict:
    if len(data) < 8 or data[:4] != b"\x00asm":
        return {"format": "wasm", "error": "bad magic (not a WebAssembly module)"}
    version = struct.unpack_from("<I", data, 4)[0]
    result: dict = {
        "format": "wasm", "version": version, "size": len(data),
        "sections": [], "counts": {}, "types": [], "imports": [],
        "exports": [], "custom_sections": [], "warnings": [],
    }
    if version != 1:
        result["warnings"].append(f"unusual wasm version {version} (expected 1)")
    counts = result["counts"]
    r = _Reader(data, 8)
    seen_ids: list[int] = []
    while r.remaining() > 0:
        if len(result["sections"]) >= MAX_WASM_SECTIONS:
            result["warnings"].append("section list capped")
            result["truncated"] = True
            break
        try:
            sec_id = r.u8()
            sec_size = r.uleb()
        except ValueError as exc:
            result["warnings"].append(f"truncated section header: {exc}")
            break
        sec_start = r.pos
        sec_end = sec_start + sec_size
        name = _WASM_SECTIONS.get(sec_id, f"unknown-{sec_id}")
        section = {"id": sec_id, "name": name, "offset": sec_start,
                   "size": sec_size}
        result["sections"].append(section)
        if sec_end > len(data):
            result["warnings"].append(
                f"{name} section size {sec_size} exceeds file; clamped")
            sec_end = len(data)
            section["size"] = sec_end - sec_start
        payload = data[sec_start:sec_end]
        if sec_id != 0:
            if sec_id in seen_ids:
                result["warnings"].append(f"duplicate {name} section")
            seen_ids.append(sec_id)
        try:
            _wasm_section(sec_id, payload, result, section)
        except ValueError as exc:
            result["warnings"].append(f"{name} section malformed: {exc}")
        r.pos = sec_end
    # Stable count keys even when a section is absent.
    for key in ("types", "imports", "functions", "tables", "memories",
                "globals", "exports", "elements", "code_bodies",
                "data_segments"):
        counts.setdefault(key, 0)
    if not result["warnings"]:
        del result["warnings"]
    return result


def _wasm_section(sec_id: int, payload: bytes, result: dict,
                  section: dict) -> None:
    counts = result["counts"]
    r = _Reader(payload)
    if sec_id == 0:  # custom
        cname = r.wasm_name()
        section["custom_name"] = cname
        result["custom_sections"].append(
            {"name": cname, "offset": section["offset"],
             "size": section["size"]})
        if cname == "name":
            warnings = result.setdefault("warnings", [])
            _wasm_name_section(payload[r.pos:], result, warnings)
        return
    if sec_id == 8:  # start
        result["start_function"] = r.uleb()
        section["count"] = 1
        return
    if sec_id == 12:  # datacount
        counts["data_segments"] = r.uleb()
        section["count"] = counts["data_segments"]
        return
    count = r.uleb()
    section["count"] = count
    capped = min(count, MAX_WASM_ITEMS)
    if sec_id == 1:  # type
        counts["types"] = count
        for _ in range(capped):
            form = r.u8()
            if form != 0x60:  # GC struct/array forms: stop detailing
                result["types"].append({"form": f"0x{form:02x}"})
                break
            params = [_wasm_valtype(r) for _ in range(min(r.uleb(), 4096))]
            results = [_wasm_valtype(r) for _ in range(min(r.uleb(), 4096))]
            result["types"].append({"params": params, "results": results})
    elif sec_id == 2:  # import
        counts["imports"] = count
        for _ in range(capped):
            module, iname = r.wasm_name(), r.wasm_name()
            kind = r.u8()
            entry = {"module": module, "name": iname,
                     "kind": _WASM_KINDS.get(kind, f"unknown-{kind}")}
            if kind == 0:
                entry["type_index"] = r.uleb()
            elif kind == 1:
                entry["element_type"] = _wasm_valtype(r)
                entry["limits"] = _wasm_limits(r)
            elif kind == 2:
                entry["limits"] = _wasm_limits(r)
            elif kind == 3:
                entry["value_type"] = _wasm_valtype(r)
                entry["mutable"] = bool(r.u8())
            elif kind == 4:
                r.u8()  # attribute byte
                entry["type_index"] = r.uleb()
            result["imports"].append(entry)
    elif sec_id == 3:  # function: vec of type indices
        counts["functions"] = count
        result["function_type_indices"] = [r.uleb() for _ in range(capped)]
    elif sec_id == 4:  # table
        counts["tables"] = count
        tables = []
        for _ in range(capped):
            tables.append({"element_type": _wasm_valtype(r),
                           "limits": _wasm_limits(r)})
        result["tables"] = tables
    elif sec_id == 5:  # memory
        counts["memories"] = count
        result["memories"] = [_wasm_limits(r) for _ in range(capped)]
    elif sec_id == 6:  # global
        counts["globals"] = count
        globals_ = []
        for _ in range(capped):
            vtype = _wasm_valtype(r)
            mutable = bool(r.u8())
            # Skip the init expression: bytes up to the 0x0B terminator.
            # (A constant expr cannot contain a bare 0x0B except as its
            # terminator in the MVP; extended-const exprs are rare and a
            # mis-skip only loses later globals, never crashes.)
            start = r.pos
            while r.remaining() and r.data[r.pos] != 0x0B:
                r.pos += 1
            init_size = r.pos - start
            if r.remaining():
                r.pos += 1
            globals_.append({"value_type": vtype, "mutable": mutable,
                             "init_expr_size": init_size})
        result["globals"] = globals_
    elif sec_id == 7:  # export
        counts["exports"] = count
        for _ in range(capped):
            ename = r.wasm_name()
            kind = r.u8()
            result["exports"].append(
                {"name": ename,
                 "kind": _WASM_KINDS.get(kind, f"unknown-{kind}"),
                 "index": r.uleb()})
    elif sec_id == 9:  # element
        counts["elements"] = count
    elif sec_id == 10:  # code
        counts["code_bodies"] = count
        sizes = []
        for _ in range(capped):
            body_size = r.uleb()
            sizes.append(body_size)
            r.take(min(body_size, r.remaining()))
        result["code_body_sizes"] = sizes
    elif sec_id == 11:  # data
        counts["data_segments"] = count


# ============================================================ Java .class
_CP_TAGS = {
    1: "Utf8", 3: "Integer", 4: "Float", 5: "Long", 6: "Double",
    7: "Class", 8: "String", 9: "Fieldref", 10: "Methodref",
    11: "InterfaceMethodref", 12: "NameAndType", 15: "MethodHandle",
    16: "MethodType", 17: "Dynamic", 18: "InvokeDynamic",
    19: "Module", 20: "Package",
}
_CLASS_FLAGS = {
    0x0001: "public", 0x0010: "final", 0x0020: "super",
    0x0200: "interface", 0x0400: "abstract", 0x1000: "synthetic",
    0x2000: "annotation", 0x4000: "enum", 0x8000: "module",
}
_FIELD_FLAGS = {
    0x0001: "public", 0x0002: "private", 0x0004: "protected",
    0x0008: "static", 0x0010: "final", 0x0040: "volatile",
    0x0080: "transient", 0x1000: "synthetic", 0x4000: "enum",
}
_METHOD_FLAGS = {
    0x0001: "public", 0x0002: "private", 0x0004: "protected",
    0x0008: "static", 0x0010: "final", 0x0020: "synchronized",
    0x0040: "bridge", 0x0080: "varargs", 0x0100: "native",
    0x0400: "abstract", 0x0800: "strictfp", 0x1000: "synthetic",
}


def _flag_names(flags: int, table: dict) -> list:
    return [name for bit, name in sorted(table.items()) if flags & bit]


def parse_java_class(data) -> dict:
    """Parse a JVM .class file: constant pool, members, attributes."""
    raw = _as_bytes(data)
    if raw is None:
        return {"format": "java-class", "error": "expected bytes"}
    try:
        return _parse_java_class(raw)
    except Exception as exc:
        return {"format": "java-class", "error": f"malformed: {exc}"}


def _parse_java_class(data: bytes) -> dict:
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        return {"format": "java-class",
                "error": "bad magic (not a Java .class file)"}
    r = _Reader(data, 4)
    minor, major = r.u16be(), r.u16be()
    result: dict = {
        "format": "java-class", "size": len(data),
        "minor_version": minor, "major_version": major,
        "java_version": _java_version(major, minor),
        "warnings": [],
    }
    cp_count = r.u16be()
    # cp[i] is a tuple (tag_name, *fields); index 0 unused, Long/Double
    # occupy two slots exactly as in the file.
    cp: list = [None] * max(cp_count, 1)
    counts_by_type: dict = {}
    i = 1
    while i < cp_count:
        try:
            tag = r.u8()
            entry, slots = _cp_entry(r, tag)
        except ValueError as exc:
            result["warnings"].append(
                f"constant pool truncated at #{i}: {exc}")
            break
        if entry is None:
            result["warnings"].append(
                f"unknown constant pool tag {tag} at #{i}; stopping")
            break
        cp[i] = entry
        counts_by_type[entry[0]] = counts_by_type.get(entry[0], 0) + 1
        i += slots

    def utf8(index: int) -> str:
        if 0 < index < len(cp) and cp[index] and cp[index][0] == "Utf8":
            return cp[index][1]
        return f"#{index}"

    def class_name(index: int) -> str:
        if 0 < index < len(cp) and cp[index] and cp[index][0] == "Class":
            return utf8(cp[index][1])
        return f"#{index}"

    result["constant_pool"] = {
        "count": cp_count,
        "counts_by_type": counts_by_type,
        "strings": [utf8(e[1]) for e in cp
                    if e and e[0] == "String"][:MAX_CLASS_ITEMS],
        "classes": [utf8(e[1]) for e in cp
                    if e and e[0] == "Class"][:MAX_CLASS_ITEMS],
        "utf8_count": counts_by_type.get("Utf8", 0),
    }
    for ref_tag, key in (("Methodref", "method_refs"),
                         ("Fieldref", "field_refs"),
                         ("InterfaceMethodref", "interface_method_refs")):
        refs = []
        for e in cp:
            if e and e[0] == ref_tag and len(refs) < MAX_CLASS_ITEMS:
                nat = cp[e[2]] if 0 < e[2] < len(cp) else None
                refs.append({
                    "class": class_name(e[1]),
                    "name": utf8(nat[1]) if nat else f"#{e[2]}",
                    "descriptor": utf8(nat[2]) if nat else "",
                })
        result["constant_pool"][key] = refs

    try:
        access = r.u16be()
        this_class, super_class = r.u16be(), r.u16be()
        result["access_flags"] = access
        result["flags"] = _flag_names(access, _CLASS_FLAGS)
        result["this_class"] = class_name(this_class)
        result["super_class"] = (class_name(super_class)
                                 if super_class else None)
        n_iface = r.u16be()
        result["interfaces"] = [class_name(r.u16be())
                                for _ in range(min(n_iface, MAX_CLASS_ITEMS))]
        result["interface_count"] = n_iface
        for _ in range(max(0, n_iface - MAX_CLASS_ITEMS)):
            r.u16be()
        result["fields"], result["field_count"] = _class_members(
            r, utf8, _FIELD_FLAGS)
        result["methods"], result["method_count"] = _class_members(
            r, utf8, _METHOD_FLAGS)
        result["attributes"] = _class_attributes(r, utf8)
    except ValueError as exc:
        result["warnings"].append(f"class body truncated: {exc}")
    if not result["warnings"]:
        del result["warnings"]
    return result


def _java_version(major: int, minor: int) -> str:
    if major < 45:
        return f"unknown (major {major})"
    if major <= 48:  # 45=1.1 .. 48=1.4
        label = f"1.{major - 44}"
    else:            # 49=5 .. 65=21, 66=22, ...
        label = str(major - 44)
    return label + (" (preview)" if minor == 0xFFFF else "")


def _cp_entry(r: _Reader, tag: int):
    """One constant-pool entry -> ((tag_name, *fields), slots) or (None, 1)."""
    name = _CP_TAGS.get(tag)
    if name is None:
        return None, 1
    if tag == 1:
        raw = r.take(r.u16be())
        # Modified UTF-8: NUL is C0 80 and astral chars are surrogate
        # pairs; plain utf-8/replace is close enough for triage strings.
        return (name, _clip(raw.decode("utf-8", "replace"))), 1
    if tag == 3:
        return (name, struct.unpack(">i", r.take(4))[0]), 1
    if tag == 4:
        return (name, struct.unpack(">f", r.take(4))[0]), 1
    if tag == 5:
        return (name, struct.unpack(">q", r.take(8))[0]), 2
    if tag == 6:
        return (name, struct.unpack(">d", r.take(8))[0]), 2
    if tag in (7, 8, 16, 19, 20):
        return (name, r.u16be()), 1
    if tag in (9, 10, 11, 12, 17, 18):
        return (name, r.u16be(), r.u16be()), 1
    if tag == 15:
        return (name, r.u8(), r.u16be()), 1
    return None, 1


def _class_attributes(r: _Reader, utf8) -> list:
    count = r.u16be()
    names = []
    for idx in range(count):
        name_index, length = r.u16be(), r.u32be()
        if idx < MAX_CLASS_ITEMS:
            names.append(utf8(name_index))
        r.take(length)  # raises if the attribute runs past EOF
    return names


def _class_members(r: _Reader, utf8, flag_table: dict):
    count = r.u16be()
    members = []
    for idx in range(count):
        access, name_i, desc_i = r.u16be(), r.u16be(), r.u16be()
        attributes = _class_attributes(r, utf8)
        if idx < MAX_CLASS_ITEMS:
            members.append({
                "name": utf8(name_i), "descriptor": utf8(desc_i),
                "access_flags": access,
                "flags": _flag_names(access, flag_table),
                "attributes": attributes,
            })
    return members, count


# ==================================================================== DEX
_DEX_MAP_TYPES = {
    0x0000: "header_item", 0x0001: "string_id_item", 0x0002: "type_id_item",
    0x0003: "proto_id_item", 0x0004: "field_id_item", 0x0005: "method_id_item",
    0x0006: "class_def_item", 0x0007: "call_site_id_item",
    0x0008: "method_handle_item", 0x1000: "map_list", 0x1001: "type_list",
    0x1002: "annotation_set_ref_list", 0x1003: "annotation_set_item",
    0x2000: "class_data_item", 0x2001: "code_item",
    0x2002: "string_data_item", 0x2003: "debug_info_item",
    0x2004: "annotation_item", 0x2005: "encoded_array_item",
    0x2006: "annotations_directory_item",
}


def parse_dex(data) -> dict:
    """Parse an Android DEX header, map list and a sample of strings."""
    raw = _as_bytes(data)
    if raw is None:
        return {"format": "dex", "error": "expected bytes"}
    try:
        return _parse_dex(raw)
    except Exception as exc:
        return {"format": "dex", "error": f"malformed: {exc}"}


def _parse_dex(data: bytes) -> dict:
    if len(data) < 112 or data[:4] != b"dex\n" or data[7] != 0:
        return {"format": "dex", "error": "bad magic (not an Android DEX file)"}
    version = data[4:7].decode("ascii", "replace")
    endian_tag = struct.unpack_from("<I", data, 40)[0]
    if endian_tag == 0x12345678:
        e, endian = "<", "little"
    elif endian_tag == 0x78563412:
        e, endian = ">", "big"
    else:
        return {"format": "dex", "version": version,
                "error": f"bad endian tag 0x{endian_tag:08x}"}

    def u32(off: int) -> int:
        return struct.unpack_from(e + "I", data, off)[0]

    result: dict = {
        "format": "dex", "version": version, "size": len(data),
        "checksum": u32(8), "signature": data[12:32].hex(),
        "file_size": u32(32), "header_size": u32(36), "endian": endian,
        "link_size": u32(44), "link_offset": u32(48),
        "map_offset": u32(52), "data_size": u32(104), "data_offset": u32(108),
        "warnings": [],
    }
    if result["file_size"] != len(data):
        result["warnings"].append(
            f"header file_size {result['file_size']} != actual {len(data)}")
    sections = {}
    counts = {}
    for name, off in (("string_ids", 56), ("type_ids", 64),
                      ("proto_ids", 72), ("field_ids", 80),
                      ("method_ids", 88), ("class_defs", 96)):
        size, offset = u32(off), u32(off + 4)
        sections[name] = {"count": size, "offset": offset}
        counts[name] = size
        if size and offset >= len(data):
            result["warnings"].append(f"{name} offset {offset} past EOF")
    result["sections"] = sections
    result["counts"] = counts

    def dex_string(index: int) -> str | None:
        """Resolve string_ids[index] (MUTF-8), capped, or None."""
        base = sections["string_ids"]["offset"]
        if index >= counts["string_ids"] or base + index * 4 + 4 > len(data):
            return None
        str_off = u32(base + index * 4)
        if str_off >= len(data):
            return None
        r = _Reader(data, str_off, min(len(data), str_off + 4096))
        try:
            r.uleb(max_bytes=5)  # utf16 length; bytes follow, NUL-ended
        except ValueError:
            return None
        end = data.find(b"\x00", r.pos, r.end)
        raw = data[r.pos:end if end >= 0 else r.end]
        return _clip(raw.decode("utf-8", "replace"), 256)

    result["strings_sample"] = [
        s for s in (dex_string(i)
                    for i in range(min(counts["string_ids"], MAX_DEX_STRINGS)))
        if s is not None
    ]
    # type_ids entries are descriptor string indices: resolve a sample.
    types = []
    type_base = sections["type_ids"]["offset"]
    for i in range(min(counts["type_ids"], MAX_DEX_STRINGS)):
        if type_base + i * 4 + 4 > len(data):
            break
        desc = dex_string(u32(type_base + i * 4))
        if desc is not None:
            types.append(desc)
    result["types_sample"] = types

    result["map_list"] = []
    map_off = result["map_offset"]
    if map_off and map_off + 4 <= len(data):
        n = u32(map_off)
        result["map_entry_count"] = n
        for i in range(min(n, MAX_DEX_MAP_ENTRIES)):
            off = map_off + 4 + i * 12
            if off + 12 > len(data):
                result["warnings"].append("map list truncated")
                break
            type_code, _unused, size, offset = struct.unpack_from(
                e + "HHII", data, off)
            result["map_list"].append({
                "type": _DEX_MAP_TYPES.get(type_code, f"0x{type_code:04x}"),
                "type_code": type_code, "count": size, "offset": offset,
            })
    if not result["warnings"]:
        del result["warnings"]
    return result


# ================================================================== .NET
_CLR_FLAGS = {
    0x00000001: "il_only", 0x00000002: "32bit_required",
    0x00000004: "il_library", 0x00000008: "strong_name_signed",
    0x00000010: "native_entry_point", 0x00010000: "track_debug_data",
    0x00020000: "32bit_preferred",
}
# ECMA-335 metadata table ids (only the assigned ones are named).
_DOTNET_TABLES = [
    "Module", "TypeRef", "TypeDef", "FieldPtr", "Field", "MethodPtr",
    "MethodDef", "ParamPtr", "Param", "InterfaceImpl", "MemberRef",
    "Constant", "CustomAttribute", "FieldMarshal", "DeclSecurity",
    "ClassLayout", "FieldLayout", "StandAloneSig", "EventMap", "EventPtr",
    "Event", "PropertyMap", "PropertyPtr", "Property", "MethodSemantics",
    "MethodImpl", "ModuleRef", "TypeSpec", "ImplMap", "FieldRVA",
    "ENCLog", "ENCMap", "Assembly", "AssemblyProcessor", "AssemblyOS",
    "AssemblyRef", "AssemblyRefProcessor", "AssemblyRefOS", "File",
    "ExportedType", "ManifestResource", "NestedClass", "GenericParam",
    "MethodSpec", "GenericParamConstraint",
]


def detect_dotnet(pe_data_or_parsed) -> dict:
    """Detect a .NET (CLR) assembly inside a PE.

    Accepts raw PE ``bytes`` (full metadata walk) or a parsed-PE dict as
    returned by :func:`bintriage.formats.parse_pe` (only its
    ``directories`` list is available then, so the result is limited to
    ``is_dotnet``).  A dict carrying raw bytes under ``"data"``/``"_data"``
    gets the full walk.
    """
    if isinstance(pe_data_or_parsed, dict):
        for key in ("data", "_data", "raw"):
            raw = _as_bytes(pe_data_or_parsed.get(key))
            if raw is not None:
                return _detect_dotnet_bytes(raw)
        dirs = pe_data_or_parsed.get("directories") or []
        if isinstance(dirs, dict):
            present = bool(dirs.get("clr") or dirs.get("com_descriptor"))
        elif isinstance(dirs, (list, tuple)):
            present = "clr" in dirs
        elif isinstance(dirs, str):
            present = dirs == "clr"
        else:  # malformed hand-edited dict: no usable directory list
            present = False
        return {"format": "pe", "is_dotnet": present, "limited": True,
                "note": "parsed dict only; pass raw PE bytes for "
                        "CLR/metadata detail"}
    raw = _as_bytes(pe_data_or_parsed)
    if raw is None:
        return {"format": "pe", "is_dotnet": False,
                "error": "expected PE bytes or parsed PE dict"}
    try:
        return _detect_dotnet_bytes(raw)
    except Exception as exc:
        return {"format": "pe", "is_dotnet": False,
                "error": f"malformed: {exc}"}


def _pe_dirs_sections(data: bytes):
    """(dirs[16] of (rva,size), sections) or (None, error_str)."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None, "not a PE file (no MZ header)"
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return None, "MZ stub without PE signature"
    coff = pe_off + 4
    _machine, nsect, _ts, _sym, _nsym, opt_size, _chars = \
        struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    if opt_size < 2 or opt + opt_size > len(data):
        return None, "truncated optional header"
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic not in (0x10B, 0x20B):
        return None, f"unknown optional-header magic 0x{magic:x}"
    # NumberOfRvaAndSizes at 108 (PE32+) / 92 (PE32); directories follow.
    n_dirs_off = opt + (108 if magic == 0x20B else 92)
    dirs = [(0, 0)] * 16
    if n_dirs_off + 4 <= opt + opt_size:
        n_dirs = struct.unpack_from("<I", data, n_dirs_off)[0]
        for i in range(min(n_dirs, 16)):
            off = n_dirs_off + 4 + i * 8
            if off + 8 <= opt + opt_size:
                dirs[i] = struct.unpack_from("<II", data, off)
    sections = []
    sect_off = opt + opt_size
    for i in range(min(nsect, 96)):
        off = sect_off + i * 40
        if off + 40 > len(data):
            break
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", data, off + 8)
        sections.append({"vaddr": vaddr, "vsize": vsize,
                         "offset": raw_ptr, "size": raw_size})
    return (dirs, sections), None


def _detect_dotnet_bytes(data: bytes) -> dict:
    ctx, error = _pe_dirs_sections(data)
    if ctx is None:
        return {"format": "pe", "is_dotnet": False, "error": error}
    dirs, sections = ctx

    def rva_to_off(rva: int) -> int | None:
        for s in sections:
            span = max(s["vsize"], s["size"])
            if s["vaddr"] <= rva < s["vaddr"] + span:
                return s["offset"] + (rva - s["vaddr"])
        return rva if rva < len(data) else None

    clr_rva, clr_size = dirs[14]
    if not clr_rva:
        return {"format": "pe", "is_dotnet": False,
                "note": "no CLR runtime header (data directory 14 empty)"}
    result: dict = {"format": "pe", "is_dotnet": True,
                    "clr_directory": {"rva": clr_rva, "size": clr_size},
                    "warnings": []}
    clr_off = rva_to_off(clr_rva)
    if clr_off is None or clr_off + 72 > len(data):
        result["warnings"].append("CLR header RVA does not map into file")
        return result
    (cb, rt_major, rt_minor, meta_rva, meta_size, flags, entry_token) = \
        struct.unpack_from("<IHHIIII", data, clr_off)
    result["clr_header"] = {
        "size": cb, "runtime_version": f"{rt_major}.{rt_minor}",
        "metadata_rva": meta_rva, "metadata_size": meta_size,
        "flags": flags,
        "flag_names": [n for bit, n in sorted(_CLR_FLAGS.items())
                       if flags & bit],
        "entry_point_token": entry_token,
    }
    meta_off = rva_to_off(meta_rva)
    if meta_off is None or meta_off + 16 > len(data):
        result["warnings"].append("metadata RVA does not map into file")
        return result
    if data[meta_off:meta_off + 4] != b"BSJB":
        result["warnings"].append("metadata root signature is not BSJB")
        return result
    _sig, m_major, m_minor, _reserved, ver_len = struct.unpack_from(
        "<IHHII", data, meta_off)
    ver_start = meta_off + 16
    version = data[ver_start:ver_start + ver_len].split(b"\x00")[0]
    result["metadata"] = {
        "version": version.decode("utf-8", "replace"),
        "major_version": m_major, "minor_version": m_minor,
        "offset": meta_off, "size": meta_size,
    }
    # Stream headers follow the 4-byte-aligned version string.
    pos = ver_start + ((ver_len + 3) & ~3)
    if pos + 4 > len(data):
        result["warnings"].append("metadata root truncated before streams")
        return result
    _flags, n_streams = struct.unpack_from("<HH", data, pos)
    pos += 4
    streams: dict = {}
    for _ in range(min(n_streams, MAX_DOTNET_STREAMS)):
        if pos + 8 > len(data):
            result["warnings"].append("stream header truncated")
            break
        s_off, s_size = struct.unpack_from("<II", data, pos)
        pos += 8
        end = data.find(b"\x00", pos, min(len(data), pos + 64))
        if end < 0:
            result["warnings"].append("stream name not NUL-terminated")
            break
        s_name = data[pos:end].decode("utf-8", "replace")
        pos += ((end - pos + 1 + 3) & ~3)
        streams[s_name] = {"offset": meta_off + s_off, "size": s_size,
                           "relative_offset": s_off}
    result["streams"] = streams
    tables_stream = streams.get("#~") or streams.get("#-")
    if tables_stream:
        result["tables"] = _dotnet_table_rows(data, tables_stream, result)
        tables = result["tables"]
        result["counts"] = {
            "TypeDef": tables.get("TypeDef", 0),
            "MethodDef": tables.get("MethodDef", 0),
            "Field": tables.get("Field", 0),
        }
    if "#Strings" in streams:
        result["strings_sample"] = _dotnet_strings(data, streams["#Strings"])
    if not result["warnings"]:
        del result["warnings"]
    return result


def _dotnet_table_rows(data: bytes, stream: dict, result: dict) -> dict:
    """Row counts from the #~ header (rows themselves are not decoded)."""
    off = stream["offset"]
    if off + 24 > len(data):
        result["warnings"].append("#~ stream truncated")
        return {}
    _reserved, major, minor, heap_sizes, _res2, valid, _sorted = \
        struct.unpack_from("<IBBBBQQ", data, off)
    result["tables_header"] = {
        "major_version": major, "minor_version": minor,
        "heap_sizes": heap_sizes, "valid_mask": valid,
    }
    rows: dict = {}
    pos = off + 24
    for table_id in range(64):
        if not (valid >> table_id) & 1:
            continue
        if pos + 4 > len(data) or pos + 4 > off + stream["size"]:
            result["warnings"].append("#~ row counts truncated")
            break
        name = (_DOTNET_TABLES[table_id]
                if table_id < len(_DOTNET_TABLES) else f"table_{table_id}")
        rows[name] = struct.unpack_from("<I", data, pos)[0]
        pos += 4
    return rows


def _dotnet_strings(data: bytes, stream: dict) -> list:
    start = stream["offset"]
    blob = data[start:min(len(data), start + stream["size"], start + 65536)]
    out = []
    for part in blob.split(b"\x00"):
        if part and len(out) < MAX_DOTNET_STRINGS:
            out.append(_clip(part.decode("utf-8", "replace"), 256))
    return out


# =============================================================== archives
_ZIP_METHODS = {
    0: "stored", 1: "shrunk", 6: "imploded", 8: "deflate", 9: "deflate64",
    12: "bzip2", 14: "lzma", 93: "zstd", 95: "xz", 98: "ppmd",
    99: "aes-encrypted",
}
_TAR_TYPES = {
    "0": "file", "\x00": "file", "1": "hardlink", "2": "symlink",
    "3": "char-device", "4": "block-device", "5": "directory",
    "6": "fifo", "7": "contiguous", "x": "pax-header", "g": "pax-global",
    "L": "gnu-longname", "K": "gnu-longlink",
}
_GZIP_OS = {0: "fat", 3: "unix", 7: "macintosh", 10: "ntfs", 11: "os/2"}


def detect_format_extra(data) -> str | None:
    """Name one of the extra formats, or ``None``.

    Returns ``"wasm"``, ``"java-class"``, ``"dex"``, ``"zip"``, ``"tar"``,
    ``"gzip"``, ``"xz"``, ``"7z"`` or ``"rar"``.  PE/ELF/Mach-O stay with
    :func:`bintriage.formats.detect` (a .NET assembly is still a PE; use
    :func:`detect_dotnet` for that).
    """
    raw = _as_bytes(data)
    if raw is None or len(raw) < 4:
        return None
    if raw[:4] == b"\x00asm":
        return "wasm"
    if raw[:4] == b"\xca\xfe\xba\xbe":
        # Also Mach-O fat magic: a class file has a plausible major
        # version (45..~70) and minor (0 or 0xFFFF preview) after it.
        if len(raw) >= 8:
            minor, major = struct.unpack_from(">HH", raw, 4)
            if 45 <= major <= 99 and (minor < 100 or minor == 0xFFFF):
                return "java-class"
        return None
    if raw[:4] == b"dex\n" and len(raw) > 7 and raw[7] == 0:
        return "dex"
    if raw[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if raw[:3] == b"\x1f\x8b\x08":
        return "gzip"
    if raw[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if raw[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if raw[:7] == b"Rar!\x1a\x07\x00" or raw[:8] == b"Rar!\x1a\x07\x01\x00":
        return "rar"
    if len(raw) > 265 and raw[257:262] == b"ustar":
        return "tar"
    return None


def list_archive(data) -> dict:
    """List archive members without extracting or decompressing them.

    Zip and tar get full member listings (capped); gzip gets header
    fields plus a small capped preview; xz/7z/rar are magic-detected
    only (``members`` is empty and ``note`` says so honestly).
    """
    raw = _as_bytes(data)
    if raw is None:
        return {"format": "archive", "error": "expected bytes", "members": []}
    fmt = detect_format_extra(raw)
    try:
        if fmt == "zip":
            return _list_zip(raw)
        if fmt == "tar":
            return _list_tar(raw)
        if fmt == "gzip":
            return _list_gzip(raw)
        if fmt in ("xz", "7z", "rar"):
            return {"format": fmt, "size": len(raw), "members": [],
                    "member_count": None,
                    "note": f"{fmt} detected by magic only; member "
                            "listing not implemented"}
    except Exception as exc:
        return {"format": fmt or "archive", "members": [],
                "error": f"malformed: {exc}"}
    return {"format": "unknown", "members": [],
            "error": "not a recognised archive (zip/tar/gzip/xz/7z/rar)"}


def _archive_totals(result: dict) -> dict:
    members = result["members"]
    total_comp = sum(m.get("compressed_size") or 0 for m in members)
    total_uncomp = sum(m.get("size") or 0 for m in members)
    result["total_compressed_size"] = total_comp
    result["total_uncompressed_size"] = total_uncomp
    ratio = (total_uncomp / total_comp) if total_comp else None
    result["compression_ratio"] = round(ratio, 2) if ratio else None
    result["possible_zip_bomb"] = bool(
        ratio and ratio > _BOMB_RATIO and total_uncomp > _BOMB_MIN_SIZE)
    return result


def _dos_datetime(date: int, time_: int) -> str | None:
    if not date:
        return None
    day, month, year = date & 0x1F, (date >> 5) & 0xF, 1980 + (date >> 9)
    sec, minute, hour = (time_ & 0x1F) * 2, (time_ >> 5) & 0x3F, time_ >> 11
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return None
    return (f"{year:04d}-{month:02d}-{day:02d}T"
            f"{hour:02d}:{minute:02d}:{sec:02d}")


# -------------------------------------------------------------------- zip
def _list_zip(data: bytes) -> dict:
    result: dict = {"format": "zip", "size": len(data), "members": [],
                    "warnings": []}
    eocd = _find_eocd(data)
    if eocd is None:
        result["warnings"].append(
            "no end-of-central-directory; scanning local headers")
        _zip_local_scan(data, result)
        result["member_count"] = len(result["members"])
        return _finish_archive(result)
    (disk, cd_disk, _entries_disk, entries, cd_size, cd_off,
     comment_len) = eocd
    result["comment"] = ""
    if comment_len:
        start = len(data) - comment_len
        result["comment"] = _clip(
            data[start:].decode("utf-8", "replace"), 512)
    result["multi_disk"] = bool(disk or cd_disk)
    if entries == 0xFFFF or cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF:
        z64 = _zip64_eocd(data)
        if z64:
            entries, cd_size, cd_off = z64
            result["zip64"] = True
        else:
            result["warnings"].append("ZIP64 sentinel values but no "
                                      "ZIP64 end record found")
    result["member_count"] = entries
    result["central_directory"] = {"offset": cd_off, "size": cd_size}
    pos = cd_off
    for _ in range(min(entries, MAX_ARCHIVE_MEMBERS)):
        if pos + 46 > len(data) or data[pos:pos + 4] != b"PK\x01\x02":
            result["warnings"].append(
                f"central directory truncated at member "
                f"{len(result['members'])}")
            break
        fields = struct.unpack_from("<HHHHHHIIIHHHHHII", data, pos + 4)
        (_made, _needed, flags, method, mtime, mdate, crc, comp, uncomp,
         name_len, extra_len, comment_len_m, _disk_start, _internal,
         external, local_off) = fields
        name_start = pos + 46
        name_raw = data[name_start:name_start + name_len]
        encoding = "utf-8" if flags & 0x800 else "cp437"
        name = _clip(name_raw.decode(encoding, "replace"))
        # ZIP64 extra field (0x0001) carries real sizes when sentinel.
        if uncomp == 0xFFFFFFFF or comp == 0xFFFFFFFF or \
                local_off == 0xFFFFFFFF:
            uncomp, comp, local_off = _zip64_extra(
                data[name_start + name_len:
                     name_start + name_len + extra_len],
                uncomp, comp, local_off)
        result["members"].append({
            "name": name, "size": uncomp, "compressed_size": comp,
            "method": _ZIP_METHODS.get(method, f"method-{method}"),
            "method_id": method, "crc32": crc,
            "encrypted": bool(flags & 0x1),
            "is_dir": name.endswith("/"),
            "modified": _dos_datetime(mdate, mtime),
            "local_header_offset": local_off,
            "unix_mode": (external >> 16) or None,
            "ratio": round(uncomp / comp, 2) if comp else None,
        })
        pos = name_start + name_len + extra_len + comment_len_m
    if entries > MAX_ARCHIVE_MEMBERS:
        result["truncated"] = True
    return _finish_archive(result)


def _finish_archive(result: dict) -> dict:
    _archive_totals(result)
    if not result.get("warnings"):
        result.pop("warnings", None)
    return result


def _find_eocd(data: bytes):
    """Locate the End Of Central Directory record, or ``None``."""
    window_start = max(0, len(data) - (65536 + 22))
    pos = len(data)
    while True:
        pos = data.rfind(b"PK\x05\x06", window_start, pos)
        if pos < 0 or pos + 22 > len(data):
            return None
        fields = struct.unpack_from("<HHHHIIH", data, pos + 4)
        if pos + 22 + fields[6] == len(data):
            return fields
        if pos == window_start:
            return None


def _zip64_eocd(data: bytes):
    """(entries, cd_size, cd_off) from the ZIP64 EOCD via its locator."""
    window_start = max(0, len(data) - (65536 + 22 + 20))
    loc = data.rfind(b"PK\x06\x07", window_start)
    if loc < 0 or loc + 20 > len(data):
        return None
    z64_off = struct.unpack_from("<Q", data, loc + 8)[0]
    if z64_off + 56 > len(data) or data[z64_off:z64_off + 4] != b"PK\x06\x06":
        return None
    # size(8) made(2) needed(2) disk(4) cd_disk(4) entries_disk(8)
    # entries(8) cd_size(8) cd_off(8)
    entries, cd_size, cd_off = struct.unpack_from("<QQQ", data, z64_off + 32)
    return entries, cd_size, cd_off


def _zip64_extra(extra: bytes, uncomp: int, comp: int, local_off: int):
    pos = 0
    while pos + 4 <= len(extra):
        tag, size = struct.unpack_from("<HH", extra, pos)
        body = extra[pos + 4:pos + 4 + size]
        if tag == 0x0001:
            off = 0
            for current in ("uncomp", "comp", "local_off"):
                value = {"uncomp": uncomp, "comp": comp,
                         "local_off": local_off}[current]
                if value == 0xFFFFFFFF and off + 8 <= len(body):
                    value = struct.unpack_from("<Q", body, off)[0]
                    off += 8
                    if current == "uncomp":
                        uncomp = value
                    elif current == "comp":
                        comp = value
                    else:
                        local_off = value
            break
        pos += 4 + size
    return uncomp, comp, local_off


def _zip_local_scan(data: bytes, result: dict) -> None:
    """Fallback: walk local file headers (sizes may be in descriptors)."""
    pos = 0
    while len(result["members"]) < MAX_ARCHIVE_MEMBERS:
        if pos + 30 > len(data) or data[pos:pos + 4] != b"PK\x03\x04":
            break
        (_ver, flags, method, mtime, mdate, crc, comp, uncomp,
         name_len, extra_len) = struct.unpack_from("<HHHHHIIIHH", data, pos + 4)
        name_raw = data[pos + 30:pos + 30 + name_len]
        encoding = "utf-8" if flags & 0x800 else "cp437"
        name = _clip(name_raw.decode(encoding, "replace"))
        result["members"].append({
            "name": name, "size": uncomp, "compressed_size": comp,
            "method": _ZIP_METHODS.get(method, f"method-{method}"),
            "method_id": method, "crc32": crc,
            "encrypted": bool(flags & 0x1), "is_dir": name.endswith("/"),
            "modified": _dos_datetime(mdate, mtime),
            "local_header_offset": pos, "unix_mode": None,
            "ratio": round(uncomp / comp, 2) if comp else None,
        })
        if flags & 0x8:
            # Data descriptor follows the data: sizes unknown here, so
            # the next header cannot be located reliably.  Stop honestly.
            result["warnings"].append(
                "data-descriptor flag set; local scan stopped")
            break
        pos += 30 + name_len + extra_len + comp


# -------------------------------------------------------------------- tar
def _tar_number(field: bytes) -> int:
    """Octal tar numeric field, with GNU base-256 support."""
    if field and field[0] & 0x80:  # base-256 (binary), big-endian
        value = field[0] & 0x7F
        for byte in field[1:]:
            value = (value << 8) | byte
        return value
    text = field.split(b"\x00")[0].strip()
    if not text:
        return 0
    try:
        return int(text, 8)
    except ValueError:
        return 0


def _tar_text(field: bytes) -> str:
    return _clip(field.split(b"\x00")[0].decode("utf-8", "replace"))


def _list_tar(data: bytes) -> dict:
    result: dict = {"format": "tar", "size": len(data), "members": [],
                    "warnings": []}
    pos = 0
    pending_name = None       # GNU longname / pax path for next member
    pending_link = None
    pending_size = None       # pax size override
    checksum_failures = 0
    while pos + 512 <= len(data):
        block = data[pos:pos + 512]
        if block == b"\x00" * 512:
            break  # end-of-archive marker
        name = _tar_text(block[0:100])
        size = _tar_number(block[124:136])
        typeflag = chr(block[156]) if block[156] else "\x00"
        prefix = _tar_text(block[345:500]) if block[257:262] == b"ustar" \
            else ""
        if prefix:
            name = f"{prefix}/{name}"
        # Header checksum: sum with the checksum field treated as spaces.
        stored = _tar_number(block[148:156])
        computed = sum(block[:148]) + 8 * 0x20 + sum(block[156:])
        if stored and stored != computed:
            checksum_failures += 1
        data_start = pos + 512
        padded = ((size + 511) // 512) * 512
        if typeflag in ("L", "K", "x", "g"):
            payload = data[data_start:data_start + min(size, 65536)]
            if typeflag == "L":
                pending_name = _tar_text(payload)
            elif typeflag == "K":
                pending_link = _tar_text(payload)
            elif typeflag == "x":
                pending_name, pending_size = _pax_overrides(
                    payload, pending_name, pending_size)
            pos = data_start + padded
            continue
        if len(result["members"]) < MAX_ARCHIVE_MEMBERS:
            result["members"].append({
                "name": pending_name or name,
                "size": pending_size if pending_size is not None else size,
                "compressed_size": None,
                "type": _TAR_TYPES.get(typeflag, f"type-{typeflag!r}"),
                "mode": _tar_number(block[100:108]),
                "uid": _tar_number(block[108:116]),
                "gid": _tar_number(block[116:124]),
                "mtime": _tar_number(block[136:148]),
                "link_name": pending_link or _tar_text(block[157:257])
                             or None,
                "is_dir": typeflag == "5" or name.endswith("/"),
                "header_offset": pos,
            })
        pending_name = pending_link = pending_size = None
        pos = data_start + padded
        if pos > len(data):
            result["warnings"].append("tar member data runs past EOF")
            break
    result["member_count"] = len(result["members"])
    if len(result["members"]) >= MAX_ARCHIVE_MEMBERS:
        result["truncated"] = True
        result["member_count"] = None  # unknown, listing was capped
    if checksum_failures:
        result["warnings"].append(
            f"{checksum_failures} tar header checksum(s) mismatch")
    return _finish_archive(result)


def _pax_overrides(payload: bytes, name, size):
    """Parse pax extended-header records (``<len> key=value\\n``)."""
    pos = 0
    while pos < len(payload):
        space = payload.find(b" ", pos)
        if space < 0:
            break
        try:
            length = int(payload[pos:space])
        except ValueError:
            break
        record = payload[space + 1:pos + length].rstrip(b"\n")
        if b"=" in record:
            key, value = record.split(b"=", 1)
            if key == b"path":
                name = _clip(value.decode("utf-8", "replace"))
            elif key == b"size":
                try:
                    size = int(value)
                except ValueError:
                    pass
        if length <= 0:
            break
        pos += length
    return name, size


# ------------------------------------------------------------------- gzip
def _gzip_header(data: bytes, pos: int):
    """(header_dict, header_end) or (None, error)."""
    if pos + 10 > len(data) or data[pos:pos + 3] != b"\x1f\x8b\x08":
        return None, "bad gzip magic/method"
    flags, mtime, xfl, os_id = data[pos + 3], \
        struct.unpack_from("<I", data, pos + 4)[0], data[pos + 8], data[pos + 9]
    header = {
        "flags": flags, "mtime": mtime, "xfl": xfl,
        "os": _GZIP_OS.get(os_id, f"os-{os_id}"), "os_id": os_id,
        "is_text": bool(flags & 0x01), "has_crc16": bool(flags & 0x02),
        "original_name": None, "comment": None, "extra": None,
    }
    p = pos + 10
    try:
        if flags & 0x04:  # FEXTRA
            if p + 2 > len(data):
                raise ValueError("truncated FEXTRA")
            xlen = struct.unpack_from("<H", data, p)[0]
            header["extra"] = data[p + 2:p + 2 + xlen].hex()
            p += 2 + xlen
        for bit, key in ((0x08, "original_name"), (0x10, "comment")):
            if flags & bit:
                end = data.find(b"\x00", p, min(len(data), p + 4096))
                if end < 0:
                    raise ValueError(f"unterminated gzip {key}")
                header[key] = _clip(data[p:end].decode("latin-1", "replace"))
                p = end + 1
        if flags & 0x02:  # FHCRC
            p += 2
    except ValueError as exc:
        return None, str(exc)
    if p > len(data):
        return None, "gzip header runs past EOF"
    header["header_size"] = p - pos
    return header, p


def _list_gzip(data: bytes) -> dict:
    header, header_end = _gzip_header(data, 0)
    if header is None:
        return {"format": "gzip", "size": len(data), "members": [],
                "error": header_end}
    result: dict = {"format": "gzip", "size": len(data), "members": [],
                    "warnings": []}
    result.update(header)
    # Trailer of the *last* member: CRC32 + ISIZE (uncompressed size
    # modulo 2**32).  Only trustworthy for a single-member stream, which
    # the capped scan below verifies.
    if len(data) >= header_end + 8:
        crc, isize = struct.unpack_from("<II", data, len(data) - 8)
        result["trailer_crc32"] = crc
        result["isize"] = isize
    preview, members, scan_truncated = _gzip_scan(data)
    result["preview"] = preview.decode("utf-8", "replace")
    result["preview_size"] = len(preview)
    result["member_count"] = members
    result["scan_truncated"] = scan_truncated
    name = header["original_name"] or "(gzip stream)"
    result["members"] = [{
        "name": name, "size": result.get("isize"),
        "compressed_size": len(data), "method": "deflate",
        "is_dir": False,
    }]
    if scan_truncated:
        result["warnings"].append(
            "gzip scan capped; member_count/isize may be incomplete")
    return _finish_archive(result)


def _gzip_scan(data: bytes):
    """Inflate with hard caps: keep a small preview, count members.

    Returns ``(preview_bytes, member_count, truncated)``.  Inflated data
    beyond the preview is discarded in chunks and the total discarded is
    capped, so a gzip bomb costs bounded memory and bounded work.
    """
    preview = b""
    members = 0
    remaining = data
    budget = MAX_GZIP_SCAN
    while remaining[:3] == b"\x1f\x8b\x08" and members < MAX_GZIP_MEMBERS:
        decomp = zlib.decompressobj(31)  # gzip wrapper
        try:
            chunk = decomp.decompress(
                remaining, MAX_GZIP_PREVIEW - len(preview)
                if len(preview) < MAX_GZIP_PREVIEW else 1)
            if len(preview) < MAX_GZIP_PREVIEW:
                preview += chunk[:MAX_GZIP_PREVIEW - len(preview)]
            while decomp.unconsumed_tail:
                if budget <= 0:
                    return preview, members + 1, True
                piece = decomp.decompress(decomp.unconsumed_tail,
                                          min(65536, budget))
                budget -= len(piece)
                if not piece and not decomp.eof:
                    break
        except zlib.error:
            return preview, members, True
        members += 1
        if not decomp.eof:
            return preview, members, True
        remaining = decomp.unused_data
    return preview, members, bool(remaining)
