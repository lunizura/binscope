"""Advanced PE parsing: resources, Rich header, TLS, delay imports, overlay.

Pure functions over ``bytes``, in the same plain-dict / JSON-serialisable
style as :mod:`bintriage.formats`.  Every public function degrades
gracefully on truncated or malformed input (empty result / ``None``)
instead of raising, so callers can run them blindly on untrusted files.
"""
from __future__ import annotations

import struct

from .analysis import entropy
from .formats import _cstr

__all__ = ["parse_pe_resources", "parse_rich_header", "parse_tls_callbacks",
           "parse_delay_imports", "pe_overlay", "RT_NAMES"]

# Resource type ids (winuser.h).  Ids not listed here are reported as
# "RT_<id>"; string-named types keep their name.
RT_NAMES = {
    1: "RT_CURSOR", 2: "RT_BITMAP", 3: "RT_ICON", 4: "RT_MENU",
    5: "RT_DIALOG", 6: "RT_STRING", 7: "RT_FONTDIR", 8: "RT_FONT",
    9: "RT_ACCELERATOR", 10: "RT_RCDATA", 11: "RT_MESSAGETABLE",
    12: "RT_GROUP_CURSOR", 14: "RT_GROUP_ICON", 16: "RT_VERSION",
    17: "RT_DLGINCLUDE", 19: "RT_PLUGPLAY", 20: "RT_VXD",
    21: "RT_ANICURSOR", 22: "RT_ANIICON", 23: "RT_HTML",
    24: "RT_MANIFEST",
}

_DIR_RESOURCE = 2
_DIR_CERTIFICATE = 4
_DIR_TLS = 9
_DIR_DELAY_IMPORT = 13

_MAX_RESOURCE_ENTRIES = 4096
_MAX_RESOURCE_DEPTH = 8
_MAX_CALLBACKS = 1024
_MAX_DELAY_DLLS = 512
_MAX_DELAY_FUNCS = 4096


# ------------------------------------------------------------------ context
def _pe_context(data: bytes) -> dict | None:
    """Parse just enough PE header for the helpers below, or ``None``.

    Returns a dict with ``is64``, ``image_base``, ``pe_off``, ``dirs``
    (16 ``(rva, size)`` pairs, zero-padded) and ``sections`` (dicts with
    ``name``/``vaddr``/``vsize``/``offset``/``size``).  The certificate
    directory is the odd one out: its "rva" field is a file offset.
    """
    try:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return None
        coff = pe_off + 4
        _machine, nsect, _ts, _sym, _nsym, opt_size, _chars = \
            struct.unpack_from("<HHIIIHH", data, coff)
        opt = coff + 20
        if opt_size < 2 or opt + opt_size > len(data):
            return None
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic == 0x20B:
            is64 = True
        elif magic == 0x10B:
            is64 = False
        else:  # ROM image / unknown optional-header magic
            return None
        # NumberOfRvaAndSizes offset within the optional header
        # (directories follow it), mirroring formats.parse_pe.
        n_dirs_off = opt + (108 if is64 else 92)
        image_base = 0
        base_off = opt + (24 if is64 else 28)
        if base_off + (8 if is64 else 4) <= opt + opt_size:
            image_base = struct.unpack_from("<Q" if is64 else "<I", data, base_off)[0]
        dirs = [(0, 0)] * 16
        if n_dirs_off + 4 <= opt + opt_size:
            n_dirs = struct.unpack_from("<I", data, n_dirs_off)[0]
            for i in range(min(n_dirs, 16)):
                off = n_dirs_off + 4 + i * 8
                if off + 8 > opt + opt_size:
                    break
                dirs[i] = struct.unpack_from("<II", data, off)
        sections = []
        sect_off = opt + opt_size
        for i in range(min(nsect, 96)):
            off = sect_off + i * 40
            if off + 40 > len(data):
                break
            name = data[off:off + 8].split(b"\x00")[0].decode("utf-8", "replace")
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            sections.append({"name": name, "vaddr": vaddr, "vsize": vsize,
                             "offset": raw_ptr, "size": raw_size})
        return {"is64": is64, "image_base": image_base, "pe_off": pe_off,
                "dirs": dirs, "sections": sections}
    except (struct.error, IndexError, OverflowError):
        return None


def _rva_to_off(ctx: dict, data: bytes, rva: int) -> int | None:
    for s in ctx["sections"]:
        # Raw size only: the virtual-size tail is zero-fill, not file data.
        if s["vaddr"] <= rva < s["vaddr"] + s["size"]:
            return s["offset"] + (rva - s["vaddr"])
    # Headers are mapped 1:1, so an RVA inside the file but outside any
    # section can still be read directly (same fallback as formats.py).
    return rva if 0 <= rva < len(data) else None


def _va_to_rva(ctx: dict, va: int) -> int:
    """VA -> RVA; values already below the image base are taken as RVAs
    (some linkers / malformed files store RVAs where VAs belong)."""
    base = ctx["image_base"]
    return va - base if base and va >= base else va


def _u16(data: bytes, off: int) -> int | None:
    if 0 <= off and off + 2 <= len(data):
        return struct.unpack_from("<H", data, off)[0]
    return None


def _u32(data: bytes, off: int) -> int | None:
    if 0 <= off and off + 4 <= len(data):
        return struct.unpack_from("<I", data, off)[0]
    return None


# ---------------------------------------------------------------- resources
def _resource_name(data: bytes, base_off: int, name_field: int) -> str | None:
    """Length-prefixed UTF-16LE string at base_off + (name_field & 0x7fffffff)."""
    off = base_off + (name_field & 0x7FFFFFFF)
    length = _u16(data, off)
    if length is None:
        return None
    length = min(length, 1024)
    raw = data[off + 2:off + 2 + length * 2]
    return raw.decode("utf-16-le", "replace")


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _version_strings(blob: bytes) -> tuple[dict, dict | None]:
    """Best-effort VS_VERSIONINFO walk -> (StringFileInfo strings, fixed info).

    Node layout: wLength/wValueLength/wType (u16 each), UTF-16LE key,
    padding to a 4-byte boundary (relative to the blob start), value,
    padding, then child nodes.  StringFileInfo -> StringTable -> String
    nodes carry the familiar CompanyName/FileVersion/... pairs.
    """
    strings: dict[str, str] = {}
    fixed: dict | None = None
    budget = [512]  # node cap, guards against cyclic lengths

    def read_key(off: int, end: int) -> tuple[str, int]:
        chars = []
        pos = off
        while pos + 2 <= end and len(chars) < 256:
            code = struct.unpack_from("<H", blob, pos)[0]
            pos += 2
            if code == 0:
                break
            chars.append(code)
        return bytes().join(struct.pack("<H", c) for c in chars).decode(
            "utf-16-le", "replace"), pos

    def walk(off: int, end: int, depth: int, parents: tuple[str, ...]) -> None:
        nonlocal fixed
        if depth > 6 or budget[0] <= 0 or off + 6 > end or off + 6 > len(blob):
            return
        budget[0] -= 1
        wlen, vlen, wtype = struct.unpack_from("<HHH", blob, off)
        if wlen < 6:
            return
        node_end = min(off + wlen, end, len(blob))
        key, pos = read_key(off + 6, node_end)
        value_off = _align4(pos)
        value_bytes = vlen * 2 if wtype == 1 else vlen
        value_end = min(value_off + value_bytes, node_end)
        if key == "VS_VERSION_INFO" and value_end - value_off >= 52:
            vals = struct.unpack_from("<13I", blob, value_off)
            if vals[0] == 0xFEEF04BD:  # VS_FIXEDFILEINFO signature
                def ver(ms: int, ls: int) -> str:
                    return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
                fixed = {"file_version": ver(vals[2], vals[3]),
                         "product_version": ver(vals[4], vals[5])}
        if len(parents) >= 2 and parents[-2] == "StringFileInfo":
            # String node inside a StringTable inside StringFileInfo.
            if key:
                raw = blob[value_off:value_end]
                strings[key] = raw.decode("utf-16-le", "replace").rstrip("\x00")
        child = _align4(value_end)
        while child + 6 <= node_end:
            child_len = struct.unpack_from("<H", blob, child)[0]
            if child_len < 6:
                break
            walk(child, node_end, depth + 1, parents + (key,))
            child = _align4(child + child_len)

    try:
        walk(0, len(blob), 0, ())
    except (struct.error, IndexError, OverflowError):
        pass
    if not strings:
        strings = _version_strings_fallback(blob)
    return strings, fixed


_KNOWN_VERSION_KEYS = (
    "CompanyName", "FileDescription", "FileVersion", "InternalName",
    "LegalCopyright", "OriginalFilename", "ProductName", "ProductVersion",
    "Comments", "LegalTrademarks", "PrivateBuild", "SpecialBuild",
)


def _version_strings_fallback(blob: bytes) -> dict:
    """Scan for known StringFileInfo keys when the node walk found nothing
    (truncated lengths etc.): key, NUL/padding, then a UTF-16LE value."""
    out: dict[str, str] = {}
    for key in _KNOWN_VERSION_KEYS:
        needle = key.encode("utf-16-le") + b"\x00\x00"
        start = blob.find(needle)
        if start < 0:
            continue
        pos = start + len(needle)
        # Skip alignment padding (zero words) before the value.
        while pos + 2 <= len(blob) and blob[pos:pos + 2] == b"\x00\x00":
            pos += 2
        chars = []
        while pos + 2 <= len(blob) and len(chars) < 512:
            code = struct.unpack_from("<H", blob, pos)[0]
            if code == 0 or not (code in (9, 10, 13) or 0x20 <= code < 0xFFFE):
                break
            chars.append(code)
            pos += 2
        if chars:
            out[key] = bytes().join(
                struct.pack("<H", c) for c in chars).decode("utf-16-le", "replace")
    return out


def parse_pe_resources(data: bytes) -> dict:
    """Walk the resource directory tree (data directory 2).

    Returns ``{"entries": [...], "manifest": str | None,
    "version_info": {key: value}, "version_fixed": {...} | None}``.
    Each entry is ``{"type": "RT_MANIFEST"/name, "type_id": int | None,
    "name": str | None, "name_id": int | None, "language_id": int | None,
    "codepage": int, "rva": int, "offset": int | None, "size": int}``
    (``offset`` is ``None`` when the data RVA falls outside the file).
    Non-PE / no resources -> empty entries, ``None`` manifest.
    """
    result: dict = {"entries": [], "manifest": None,
                    "version_info": {}, "version_fixed": None}
    try:
        ctx = _pe_context(data)
        if ctx is None:
            return result
        dir_rva, _dir_size = ctx["dirs"][_DIR_RESOURCE]
        if not dir_rva:
            return result
        base_off = _rva_to_off(ctx, data, dir_rva)
        if base_off is None:
            return result

        entries: list[dict] = []
        visited: set[int] = set()

        def walk(dir_off: int, path: list[tuple[int | None, str | None]],
                 depth: int) -> None:
            if depth > _MAX_RESOURCE_DEPTH or dir_off in visited:
                return
            if dir_off < 0 or dir_off + 16 > len(data):
                return
            if len(entries) >= _MAX_RESOURCE_ENTRIES:
                return
            visited.add(dir_off)
            named, ids = struct.unpack_from("<HH", data, dir_off + 12)
            count = min(named + ids, 2048)
            for i in range(count):
                eoff = dir_off + 16 + i * 8
                if eoff + 8 > len(data) or len(entries) >= _MAX_RESOURCE_ENTRIES:
                    return
                name_field, target = struct.unpack_from("<II", data, eoff)
                if name_field & 0x80000000:
                    ident: tuple[int | None, str | None] = (
                        None, _resource_name(data, base_off, name_field))
                else:
                    ident = (name_field & 0xFFFF, None)
                if target & 0x80000000:
                    walk(base_off + (target & 0x7FFFFFFF), path + [ident], depth + 1)
                else:
                    doff = base_off + target
                    if doff + 16 > len(data):
                        continue
                    rva, size, codepage, _res = struct.unpack_from("<IIII", data, doff)
                    off = _rva_to_off(ctx, data, rva)
                    if off is not None and not (0 <= off < len(data)):
                        off = None
                    levels = path + [ident]
                    type_id, type_name = levels[0] if levels else (None, None)
                    name_id, name = levels[1] if len(levels) > 1 else (None, None)
                    lang_id = levels[2][0] if len(levels) > 2 else None
                    entries.append({
                        "type": type_name or RT_NAMES.get(type_id, f"RT_{type_id}"),
                        "type_id": type_id,
                        "name": name, "name_id": name_id,
                        "language_id": lang_id,
                        "codepage": codepage,
                        "rva": rva, "offset": off, "size": size,
                    })

        walk(base_off, [], 0)
        result["entries"] = entries

        for entry in entries:
            off, size = entry["offset"], entry["size"]
            if off is None or size <= 0:
                continue
            if entry["type_id"] not in (16, 24):
                continue  # don't copy blobs we never look at
            if entry["type_id"] == 24 and result["manifest"] is not None:
                continue
            if entry["type_id"] == 16 and result["version_info"]:
                continue
            blob = data[off:off + size]
            if entry["type_id"] == 24 and result["manifest"] is None:
                text = blob.decode("utf-8-sig", "replace").strip("\x00 \t\r\n")
                result["manifest"] = text or None
            elif entry["type_id"] == 16 and not result["version_info"]:
                strings, fixed = _version_strings(blob)
                result["version_info"] = strings
                result["version_fixed"] = fixed
        return result
    except Exception:  # never raise on malformed input
        return result


# --------------------------------------------------------------- Rich header
def parse_rich_header(data: bytes) -> dict | None:
    """Parse the MSVC Rich header between the DOS stub and the PE header.

    Returns ``{"entries": [{"prod_id", "build_id", "count"}...],
    "xor_key": int, "checksum": int, "offset": int}`` or ``None``.
    The stored dword after ``Rich`` is both the XOR key and the header
    checksum, so both keys carry that value.  Entries are in file order;
    all-zero (padding) entries are dropped.
    """
    try:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if not (0 < pe_off <= len(data)):
            return None
        region = data[:pe_off]
        # The Rich header sits in the DOS stub just before the PE header;
        # only scan a bounded window before it.  Indexing every dword in
        # the window keeps the DanS search linear even when the stub is
        # stuffed with decoy "Rich" markers (a rescan per marker is
        # quadratic on crafted files).
        window_start = max(0, len(region) - 262144)
        dword_offsets: dict[int, list[int]] = {}
        for off in range(window_start, len(region) - 3):
            value = struct.unpack_from("<I", region, off)[0]
            dword_offsets.setdefault(value, []).append(off)
        # Try each "Rich" from last to first; a real one is followed by
        # the XOR key and preceded (dword-aligned) by "DanS" ^ key.
        pos = len(region)
        while True:
            rich = region.rfind(b"Rich", window_start, pos)
            if rich < 0:
                return None
            if rich + 8 > len(region) or rich < 16:
                pos = rich  # truncated decoy; keep looking earlier
                continue
            key = struct.unpack_from("<I", region, rich + 4)[0]
            dans_marker = struct.unpack("<I", b"DanS")[0] ^ key
            dans = None
            for off in reversed(dword_offsets.get(dans_marker, [])):
                if off <= rich - 16 and (rich - off) % 4 == 0:
                    dans = off
                    break
            if dans is not None and (rich - (dans + 16)) % 8 == 0:
                entries = []
                for off in range(dans + 16, rich, 8):
                    comp, count = struct.unpack_from("<II", region, off)
                    comp ^= key
                    count ^= key
                    if comp == 0 and count == 0:
                        continue
                    entries.append({"prod_id": comp >> 16,
                                    "build_id": comp & 0xFFFF,
                                    "count": count})
                return {"entries": entries, "xor_key": key,
                        "checksum": key, "offset": dans}
            pos = rich
    except Exception:
        return None


# ---------------------------------------------------------------------- TLS
def parse_tls_callbacks(data: bytes) -> list[dict]:
    """TLS callback addresses from the TLS directory (index 9).

    Returns ``[{"va": int, "rva": int}, ...]`` in array order for both
    PE32 and PE32+; ``[]`` when there is no TLS directory / callback array.
    """
    try:
        ctx = _pe_context(data)
        if ctx is None:
            return []
        dir_rva, _size = ctx["dirs"][_DIR_TLS]
        if not dir_rva:
            return []
        off = _rva_to_off(ctx, data, dir_rva)
        if off is None:
            return []
        # IMAGE_TLS_DIRECTORY: raw-data start/end VA, index VA,
        # AddressOfCallBacks VA, then SizeOfZeroFill/Characteristics.
        if ctx["is64"]:
            if off + 40 > len(data):
                return []
            callbacks_va = struct.unpack_from("<Q", data, off + 24)[0]
            step, fmt = 8, "<Q"
        else:
            if off + 24 > len(data):
                return []
            callbacks_va = struct.unpack_from("<I", data, off + 12)[0]
            step, fmt = 4, "<I"
        if not callbacks_va:
            return []
        arr = _rva_to_off(ctx, data, _va_to_rva(ctx, callbacks_va))
        if arr is None:
            return []
        out = []
        while arr + step <= len(data) and len(out) < _MAX_CALLBACKS:
            va = struct.unpack_from(fmt, data, arr)[0]
            if va == 0:
                break
            out.append({"va": va, "rva": _va_to_rva(ctx, va)})
            arr += step
        return out
    except Exception:
        return []


# ------------------------------------------------------------ delay imports
def _thunk_functions(ctx: dict, data: bytes, table_rva: int,
                     limit: int = _MAX_DELAY_FUNCS) -> list[str]:
    """Function names / ``ord<N>`` from an INT/IAT-style thunk array."""
    funcs: list[str] = []
    thunk = _rva_to_off(ctx, data, table_rva)
    step = 8 if ctx["is64"] else 4
    fmt = "<Q" if ctx["is64"] else "<I"
    ordinal_flag = 1 << (63 if ctx["is64"] else 31)
    while thunk is not None and thunk + step <= len(data):
        val = struct.unpack_from(fmt, data, thunk)[0]
        if val == 0:
            break
        if val & ordinal_flag:
            funcs.append(f"ord{val & 0xFFFF}")
        else:
            noff = _rva_to_off(ctx, data, val & 0x7FFFFFFF)
            funcs.append(_cstr(data, noff + 2) if noff is not None else "")
        thunk += step
        if len(funcs) >= min(limit, _MAX_DELAY_FUNCS):
            break
    return funcs


def parse_delay_imports(data: bytes) -> list[dict]:
    """Delay-load imports from directory 13, shaped like ``formats`` imports:
    ``[{"library": name, "functions": [...]}, ...]``; ``[]`` if none.

    Descriptor fields are RVAs when attribute bit 0 (dlattrRva) is set,
    VAs in old-style descriptors; both are handled.  Function names come
    from the delay INT, falling back to the delay IAT.
    """
    try:
        ctx = _pe_context(data)
        if ctx is None:
            return []
        dir_rva, _size = ctx["dirs"][_DIR_DELAY_IMPORT]
        if not dir_rva:
            return []
        desc = _rva_to_off(ctx, data, dir_rva)
        out: list[dict] = []
        total_funcs = 0
        while desc is not None and desc + 32 <= len(data) \
                and len(out) < _MAX_DELAY_DLLS and total_funcs < 65536:
            attrs, name_f, _handle, iat_f, int_f, _bound, _unload, _ts = \
                struct.unpack_from("<IIIIIIII", data, desc)
            if not any((attrs, name_f, iat_f, int_f)):
                break

            def field_rva(value: int) -> int:
                return value if attrs & 1 else _va_to_rva(ctx, value)

            name_off = _rva_to_off(ctx, data, field_rva(name_f)) if name_f else None
            library = _cstr(data, name_off) if name_off is not None else ""
            table = int_f or iat_f
            functions = _thunk_functions(ctx, data, field_rva(table),
                                         65536 - total_funcs) if table else []
            total_funcs += len(functions)
            out.append({"library": library, "functions": functions})
            desc += 32
        return out
    except Exception:
        return []


# ------------------------------------------------------------------ overlay
def pe_overlay(data: bytes) -> dict | None:
    """Data appended beyond the last section's raw end, certificate excluded.

    Returns ``{"offset", "size", "entropy", "segments"}`` or ``None`` when
    there is no overlay.  ``offset``/``size``/``entropy`` describe all
    overlay bytes together (entropy over their concatenation, rounded to
    4 places like ``analysis.entropy_windows``); ``segments`` lists the
    individual ``{"offset", "size"}`` runs, which is more than one only
    when bytes sit on both sides of the Authenticode certificate table
    (directory 4, whose address field is a file offset, not an RVA).
    """
    try:
        ctx = _pe_context(data)
        if ctx is None or not ctx["sections"]:
            return None
        sect_end = max((s["offset"] + s["size"] for s in ctx["sections"]
                        if s["size"] and s["offset"]), default=0)
        if sect_end <= 0 or sect_end >= len(data):
            return None
        segments = [(sect_end, len(data))]
        cert_off, cert_size = ctx["dirs"][_DIR_CERTIFICATE]
        if cert_off and cert_size >= 8 and sect_end <= cert_off < len(data):
            cert_end = min(cert_off + cert_size, len(data))
            segments = [(sect_end, cert_off), (cert_end, len(data))]
        segments = [(a, b) for a, b in segments if b > a]
        if not segments:
            return None
        blob = b"".join(data[a:b] for a, b in segments)
        return {"offset": segments[0][0], "size": len(blob),
                "entropy": round(entropy(blob), 4),
                "segments": [{"offset": a, "size": b - a} for a, b in segments]}
    except Exception:
        return None
