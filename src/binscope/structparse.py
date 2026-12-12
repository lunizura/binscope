"""Struct overlay: parse a binary struct at an offset from a JSON/DSL definition.

Definition format (JSON file or dict):
    {"name": "SaveHeader", "endian": "little",
     "fields": [{"name": "magic", "type": "char[4]"},
                {"name": "version", "type": "u32"},
                {"name": "gold", "type": "i64"},
                {"name": "pos", "type": "f32[3]"}]}
Types: u8/u16/u32/u64, i8..i64, f32/f64, char[N], bytes[N], any scalar with [N].
"""
from __future__ import annotations

import json
import struct

_SCALARS = {"u8": "B", "u16": "H", "u32": "I", "u64": "Q",
            "i8": "b", "i16": "h", "i32": "i", "i64": "q",
            "f32": "f", "f64": "d"}


def _parse_type(type_str: str) -> tuple[str, int]:
    type_str = type_str.strip().lower()
    count = 1
    if "[" in type_str:
        base, _, rest = type_str.partition("[")
        count = int(rest.rstrip("]"))
        type_str = base
    return type_str, count


def struct_size(definition: dict) -> int:
    total = 0
    for field in definition["fields"]:
        base, count = _parse_type(field["type"])
        if base in ("char", "bytes"):
            total += count
        elif base in _SCALARS:
            total += struct.calcsize(_SCALARS[base]) * count
        else:
            raise ValueError(f"unknown field type: {field['type']!r}")
    return total


def parse_struct(data: bytes, definition: dict, offset: int = 0) -> dict:
    endian = "<" if definition.get("endian", "little") == "little" else ">"
    size = struct_size(definition)
    if offset < 0 or offset + size > len(data):
        raise ValueError(f"struct of {size} bytes at offset {offset} exceeds "
                         f"file size {len(data)}")
    fields = []
    pos = offset
    for field in definition["fields"]:
        base, count = _parse_type(field["type"])
        if base == "char":
            raw = data[pos:pos + count]
            value = raw.split(b"\x00")[0].decode("utf-8", "replace")
            width = count
        elif base == "bytes":
            raw = data[pos:pos + count]
            value = raw.hex(" ")
            width = count
        elif base in _SCALARS:
            fmt = endian + _SCALARS[base] * count
            width = struct.calcsize(fmt)
            values = struct.unpack_from(fmt, data, pos)
            value = values[0] if count == 1 else list(values)
            raw = data[pos:pos + width]
        else:
            raise ValueError(f"unknown field type: {field['type']!r}")
        fields.append({"name": field["name"], "type": field["type"],
                       "offset": pos, "value": value, "hex": raw.hex(" ")})
        pos += width
    return {"name": definition.get("name", "struct"), "offset": offset,
            "size": size, "endian": definition.get("endian", "little"),
            "fields": fields}


def load_definition(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        definition = json.load(fh)
    if "fields" not in definition:
        raise ValueError("struct definition needs a 'fields' list")
    struct_size(definition)  # validate types early
    return definition
