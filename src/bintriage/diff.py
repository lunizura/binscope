"""Byte-level and structural binary diffing (patch-diff friendly).

Performance notes (v0.3): ``diff_bytes`` compares recursively over blocks
(1 MiB -> 64 KiB -> 4 KiB leaves), skipping equal blocks with a C memcmp
and examining only differing leaves via a big-int XOR whose non-zero runs
are found by a C regex.  Identical inputs cost one memcmp pass; auxiliary
memory is O(leaf size), independent of file size (no whole-file XOR copy).
See BENCHMARKS.md.
"""
from __future__ import annotations

import hashlib
import re
from functools import lru_cache
from heapq import nsmallest

from .analysis import _string_values
from .formats import parse

MAX_DIFF_REGIONS = 100_000
_BLOCK = 1 << 20        # top-level comparison block
_LEAF = 1 << 12         # smallest block examined byte-wise (via XOR)
_FANOUT = 16            # sub-blocks per differing block


@lru_cache(maxsize=64)
def _region_re(coalesce_gap: int) -> re.Pattern:
    """Regex matching maximal runs of differing bytes in an XOR buffer.

    Two differing bytes at p<q coalesce iff q-p <= coalesce_gap, i.e. the
    run of equal (zero) bytes between them is at most coalesce_gap-1 long.
    """
    if coalesce_gap <= 1:
        # gap 0 and 1 both mean "only contiguous differing bytes merge".
        return re.compile(rb"[^\x00]+")
    return re.compile(rb"[^\x00]+(?:\x00{1,%d}[^\x00]+)*" % (coalesce_gap - 1))


class _DiffState:
    __slots__ = ("regions", "changed", "open_start", "open_last", "gap",
                 "region_re", "max_regions", "truncated")

    def __init__(self, coalesce_gap: int, max_regions: int):
        self.regions: list[list[int]] = []
        self.changed = 0
        self.open_start: int | None = None
        self.open_last = -1
        self.gap = coalesce_gap
        self.region_re = _region_re(coalesce_gap)
        self.max_regions = max_regions
        self.truncated = False

    def _flush(self) -> None:
        if self.open_start is None:
            return
        if len(self.regions) < self.max_regions:
            self.regions.append([self.open_start, self.open_last + 1])
        else:
            # Region list capped (see MAX_DIFF_REGIONS); changed_bytes
            # counting continues so the summary stays exact.
            self.truncated = True
        self.open_start = None

    def add_segment(self, start: int, end: int) -> None:
        """Merge a [start, end) run of differing bytes into the regions."""
        if self.truncated:
            return
        if self.open_start is not None and start - self.open_last <= max(self.gap, 1):
            self.open_last = end - 1
            return
        self._flush()
        if not self.truncated:
            self.open_start = start
            self.open_last = end - 1

    def finish(self) -> list[list[int]]:
        self._flush()
        return self.regions


def _diff_leaf(av: memoryview, bv: memoryview, start: int, end: int,
               state: _DiffState) -> None:
    """Examine one differing leaf block via XOR + regex run detection."""
    length = end - start
    xor = (int.from_bytes(av[start:end], "little")
           ^ int.from_bytes(bv[start:end], "little")).to_bytes(length, "little")
    state.changed += length - xor.count(0)
    if not state.truncated:
        for m in state.region_re.finditer(xor):
            state.add_segment(start + m.start(), start + m.end())
            if state.truncated:
                break


def _diff_range(av: memoryview, bv: memoryview, start: int, end: int,
                state: _DiffState) -> None:
    """Compare av[start:end] with bv[start:end], recording differing regions.

    Equal blocks are skipped with a single C memcmp; differing blocks are
    split _FANOUT ways until leaf size.  Typical patch diffs (few changed
    bytes in a huge file) therefore cost ~one memcmp pass, and completely
    different files cost one XOR pass over leaves.
    """
    if av[start:end] == bv[start:end]:
        return
    if end - start <= _LEAF:
        _diff_leaf(av, bv, start, end, state)
        return
    step = max(_LEAF, (end - start + _FANOUT - 1) // _FANOUT)
    for sub in range(start, end, step):
        _diff_range(av, bv, sub, min(sub + step, end), state)


def diff_bytes(a, b, coalesce_gap: int = 16, *,
               max_regions: int | None = None) -> dict:
    """Byte-level diff of two bytes-like objects (bytes/mmap/memoryview).

    The region list is capped at ``max_regions`` (default
    ``MAX_DIFF_REGIONS``) with ``regions_truncated`` set when the cap is
    hit; ``changed_bytes``/``similarity_percent`` stay exact either way.
    Pass a larger ``max_regions`` explicitly if you need every region.
    """
    if not isinstance(coalesce_gap, int) or coalesce_gap < 0:
        raise ValueError(f"coalesce_gap must be a non-negative int, "
                         f"got {coalesce_gap!r}")
    len_a, len_b = len(a), len(b)
    n = min(len_a, len_b)
    state = _DiffState(coalesce_gap,
                       MAX_DIFF_REGIONS if max_regions is None else max_regions)
    if n:
        av, bv = memoryview(a), memoryview(b)
        for start in range(0, n, _BLOCK):
            _diff_range(av, bv, start, min(start + _BLOCK, n), state)
    regions = state.finish()
    changed = state.changed
    tail = abs(len_a - len_b)
    total = max(len_a, len_b) or 1
    similarity = round(100.0 * (1 - (changed + tail) / total), 4)
    return {
        "size_a": len_a, "size_b": len_b, "size_delta": len_b - len_a,
        "changed_bytes": changed, "tail_bytes": tail,
        "similarity_percent": similarity,
        "regions": [{"start": s, "end": e, "length": e - s} for s, e in regions],
        "regions_truncated": state.truncated,
        "identical": changed == 0 and len_a == len_b,
    }


def diff_binaries(a, b) -> dict:
    result = diff_bytes(a, b)
    info_a, info_b = parse(a), parse(b)
    result["format_a"] = info_a.get("format")
    result["format_b"] = info_b.get("format")
    sect_a = {s["name"]: s for s in info_a.get("sections", []) if s["name"]}
    sect_b = {s["name"]: s for s in info_b.get("sections", []) if s["name"]}
    section_diff = []
    # Bound total per-section diff work (crafted overlapping sections
    # could each claim the whole file); past the budget, status is
    # still exact via hashing, similarity is reported as None.
    budget = 64 * 1024 * 1024
    for name in sorted(set(sect_a) | set(sect_b)):
        sa, sb = sect_a.get(name), sect_b.get(name)
        if sa and sb:
            # memoryview slices: section diffs copy nothing.
            view_a = memoryview(a)[sa["offset"]:sa["offset"] + sa["size"]]
            view_b = memoryview(b)[sb["offset"]:sb["offset"] + sb["size"]]
            if budget >= len(view_a) + len(view_b):
                budget -= len(view_a) + len(view_b)
                d = diff_bytes(view_a, view_b)
                status = "changed" if not d["identical"] else "same"
                similarity = d["similarity_percent"]
            else:
                status = "same" if len(view_a) == len(view_b) and \
                    hashlib.sha256(view_a).digest() == \
                    hashlib.sha256(view_b).digest() else "changed"
                similarity = None
            section_diff.append({"name": name, "status": status,
                                 "size_a": sa["size"], "size_b": sb["size"],
                                 "similarity_percent": similarity})
        elif sa:
            section_diff.append({"name": name, "status": "removed", "size_a": sa["size"], "size_b": 0})
        else:
            section_diff.append({"name": name, "status": "added", "size_a": 0, "size_b": sb["size"]})
    result["sections"] = section_diff
    if result["identical"]:
        # Identical inputs have identical string sets; skip both extractions.
        result["strings_added"] = []
        result["strings_removed"] = []
    else:
        # Value sets only: no categorised dicts, and nsmallest(200) instead
        # of sorting what may be a million-string difference.
        strings_a = _string_values(a, 5)
        strings_b = _string_values(b, 5)
        result["strings_added"] = nsmallest(200, strings_b - strings_a)
        result["strings_removed"] = nsmallest(200, strings_a - strings_b)
    imports_a = {f for i in info_a.get("imports", []) for f in i.get("functions", [])}
    imports_b = {f for i in info_b.get("imports", []) for f in i.get("functions", [])}
    result["imports_added"] = sorted(imports_b - imports_a)
    result["imports_removed"] = sorted(imports_a - imports_b)
    return result
