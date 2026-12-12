"""Byte-level and structural binary diffing (patch-diff friendly)."""
from __future__ import annotations

from .analysis import extract_strings
from .formats import parse


def diff_bytes(a: bytes, b: bytes, coalesce_gap: int = 16) -> dict:
    n = min(len(a), len(b))
    regions: list[list[int]] = []
    changed = 0
    start = None
    last = None
    for i in range(n):
        if a[i] != b[i]:
            changed += 1
            if start is None:
                start = last = i
            elif i - last <= coalesce_gap:
                last = i
            else:
                regions.append([start, last + 1])
                start = last = i
    if start is not None:
        regions.append([start, last + 1])
    tail = abs(len(a) - len(b))
    total = max(len(a), len(b)) or 1
    similarity = round(100.0 * (1 - (changed + tail) / total), 4)
    return {
        "size_a": len(a), "size_b": len(b), "size_delta": len(b) - len(a),
        "changed_bytes": changed, "tail_bytes": tail,
        "similarity_percent": similarity,
        "regions": [{"start": s, "end": e, "length": e - s} for s, e in regions],
        "identical": a == b,
    }


def diff_binaries(a: bytes, b: bytes) -> dict:
    result = diff_bytes(a, b)
    info_a, info_b = parse(a), parse(b)
    result["format_a"] = info_a.get("format")
    result["format_b"] = info_b.get("format")
    sect_a = {s["name"]: s for s in info_a.get("sections", []) if s["name"]}
    sect_b = {s["name"]: s for s in info_b.get("sections", []) if s["name"]}
    section_diff = []
    for name in sorted(set(sect_a) | set(sect_b)):
        sa, sb = sect_a.get(name), sect_b.get(name)
        if sa and sb:
            chunk_a = a[sa["offset"]:sa["offset"] + sa["size"]]
            chunk_b = b[sb["offset"]:sb["offset"] + sb["size"]]
            d = diff_bytes(chunk_a, chunk_b)
            section_diff.append({"name": name, "status": "changed" if not d["identical"] else "same",
                                 "size_a": sa["size"], "size_b": sb["size"],
                                 "similarity_percent": d["similarity_percent"]})
        elif sa:
            section_diff.append({"name": name, "status": "removed", "size_a": sa["size"], "size_b": 0})
        else:
            section_diff.append({"name": name, "status": "added", "size_a": 0, "size_b": sb["size"]})
    result["sections"] = section_diff
    strings_a = {s["value"] for s in extract_strings(a, 5)}
    strings_b = {s["value"] for s in extract_strings(b, 5)}
    result["strings_added"] = sorted(strings_b - strings_a)[:200]
    result["strings_removed"] = sorted(strings_a - strings_b)[:200]
    imports_a = {f for i in info_a.get("imports", []) for f in i.get("functions", [])}
    imports_b = {f for i in info_b.get("imports", []) for f in i.get("functions", [])}
    result["imports_added"] = sorted(imports_b - imports_a)
    result["imports_removed"] = sorted(imports_a - imports_b)
    return result
