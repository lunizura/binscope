"""Hex signature scanning with ?? and nibble wildcards (e.g. '4D 5A ?? ?F F?').

Performance notes (v0.3): patterns are parsed/compiled once and cached.
Exact patterns scan with ``bytes.find`` (C memmem) instead of regex;
wildcard patterns anchor on their longest literal run and verify candidates
with a masked integer compare.  Only patterns with no usable literal anchor
(e.g. all wildcards/nibbles) fall back to the regex engine.  Match semantics
are unchanged: leftmost, non-overlapping, per signature, hits capped at
``MAX_SCAN_HITS``.  See BENCHMARKS.md.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache

BUILTIN_SIGNATURES = [
    {"name": "pe-mz-header", "pattern": "4D 5A", "description": "DOS/PE executable header"},
    {"name": "elf-header", "pattern": "7F 45 4C 46", "description": "ELF executable header"},
    {"name": "zip-local-header", "pattern": "50 4B 03 04", "description": "ZIP local file header"},
    {"name": "gzip-header", "pattern": "1F 8B 08", "description": "gzip stream"},
    {"name": "png-header", "pattern": "89 50 4E 47 0D 0A 1A 0A", "description": "PNG image"},
    {"name": "zlib-header", "pattern": "78 9C", "description": "zlib deflate stream (default)"},
    {"name": "sqlite-header", "pattern": "53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00",
     "description": "SQLite database"},
    {"name": "aes-sbox-start", "pattern": "63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76",
     "description": "AES S-box (crypto constant)"},
    {"name": "sha256-iv", "pattern": "6A 09 E6 67 BB 67 AE 85 3C 6E F3 72 A5 4F F5 3A",
     "description": "SHA-256 initial values (big-endian)"},
    {"name": "md5-iv", "pattern": "01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10",
     "description": "MD5 initial values"},
    {"name": "unity-il2cpp-marker", "pattern": "69 6C 32 63 70 70",
     "description": "'il2cpp' string marker (Unity)"},
    {"name": "upx-marker", "pattern": "55 50 58 21", "description": "'UPX!' packer marker"},
    {"name": "base64-alphabet", "pattern": "41 42 43 44 45 46 47 48 49 4A 4B 4C 4D 4E 4F 50",
     "description": "Base64 alphabet start"},
    {"name": "x86-int3-sled", "pattern": "CC CC CC CC CC CC CC CC", "description": "int3 padding sled"},
    {"name": "pe-rich-header", "pattern": "52 69 63 68", "description": "'Rich' PE compiler marker"},
]

MAX_PATTERN_TOKENS = 4096
MAX_SCAN_HITS = 10_000


def _parse_tokens(pattern: str) -> list[tuple[int, int]]:
    """Pattern -> [(value, mask)] per byte; mask 0xFF exact, 0x00 wildcard."""
    if not isinstance(pattern, str):
        raise ValueError(f"pattern must be a string, got {type(pattern).__name__}")
    tokens = pattern.replace(",", " ").split()
    if not tokens:
        raise ValueError("empty pattern")
    if len(tokens) > MAX_PATTERN_TOKENS:
        # A huge wildcard pattern makes the regex engine try every
        # position against thousands of bytes (quadratic scan).
        raise ValueError(f"pattern too long: {len(tokens)} tokens "
                         f"(max {MAX_PATTERN_TOKENS})")
    parsed = []
    for tok in tokens:
        tok = tok.upper()
        if tok in ("??", "?"):
            parsed.append((0, 0x00))
        elif len(tok) == 2 and all(c in "0123456789ABCDEF?" for c in tok):
            if "?" not in tok:
                parsed.append((int(tok, 16), 0xFF))
            elif tok[0] == "?":
                parsed.append((int(tok[1], 16), 0x0F))
            else:
                parsed.append((int(tok[0], 16) * 16, 0xF0))
        else:
            raise ValueError(f"invalid pattern token: {tok!r} (want hex byte or ??)")
    return parsed


@lru_cache(maxsize=512)
def _compile_pattern_cached(pattern: str) -> re.Pattern:
    parts = []
    for value, mask in _parse_tokens(pattern):
        if mask == 0x00:
            parts.append(b".")
        elif mask == 0xFF:
            parts.append(re.escape(bytes([value])))
        elif mask == 0x0F:
            parts.append(b"[" + re.escape(bytes([value + 16 * i for i in range(16)])) + b"]")
        else:
            parts.append(b"[" + re.escape(bytes(range(value, value + 16))) + b"]")
    return re.compile(b"".join(parts), re.DOTALL)


def compile_pattern(pattern: str) -> re.Pattern:
    if not isinstance(pattern, str):
        raise ValueError(f"pattern must be a string, got {type(pattern).__name__}")
    return _compile_pattern_cached(pattern)


class _Compiled:
    """Precomputed scan plan for one pattern."""

    __slots__ = ("length", "exact", "anchor", "anchor_off", "mask_int",
                 "value_int", "regex")

    def __init__(self, pattern: str):
        tokens = _parse_tokens(pattern)
        self.length = len(tokens)
        self.exact = bytes(v for v, _ in tokens) \
            if all(mask == 0xFF for _, mask in tokens) else None
        # Longest run of exact bytes = anchor for bytes.find candidate search.
        best_start = best_len = run_start = run_len = 0
        for i, (_, mask) in enumerate(tokens):
            if mask == 0xFF:
                if run_len == 0:
                    run_start = i
                run_len += 1
                if run_len > best_len:
                    best_start, best_len = run_start, run_len
            else:
                run_len = 0
        # A 1-byte anchor yields ~len/256 candidates on random data; the
        # regex engine handles those patterns faster in C.  Anchor only
        # when the literal run is at least 2 bytes (or the pattern is exact).
        if self.exact is None and best_len >= 2:
            self.anchor = bytes(v for v, _ in tokens[best_start:best_start + best_len])
            self.anchor_off = best_start
            self.mask_int = int.from_bytes(bytes(m for _, m in tokens), "little")
            self.value_int = int.from_bytes(bytes(v for v, _ in tokens), "little")
            self.regex = None
        elif self.exact is None:
            self.anchor = None
            self.anchor_off = 0
            self.mask_int = self.value_int = 0
            self.regex = compile_pattern(pattern)


@lru_cache(maxsize=512)
def _compiled(pattern: str) -> _Compiled:
    return _Compiled(pattern)


def _offsets(data, plan: _Compiled):
    """Yield match offsets, leftmost non-overlapping (regex finditer order)."""
    n = len(data)
    plen = plan.length
    if plen > n:
        return
    if plan.exact is not None:
        find = data.find
        pos = find(plan.exact)
        while pos != -1:
            yield pos
            pos = find(plan.exact, pos + plen)
    elif plan.anchor is not None:
        find = data.find
        anchor, anchor_off = plan.anchor, plan.anchor_off
        mask_int, value_int = plan.mask_int, plan.value_int
        pos = 0
        last_start = n - plen
        while pos <= last_start:
            found = find(anchor, pos + anchor_off)
            if found == -1:
                return
            start = found - anchor_off
            if start > last_start:
                return
            chunk = data[start:start + plen]
            if int.from_bytes(chunk, "little") & mask_int == value_int:
                yield start
                pos = start + plen
            else:
                pos = start + 1
    else:
        for m in plan.regex.finditer(data):
            yield m.start()


def scan(data, signatures: list[dict], context: int = 16, *,
         max_hits: int | None = None) -> list[dict]:
    """Scan ``data`` (bytes/bytearray/mmap/memoryview) for each signature.

    Hits are sorted by (offset, name).  At most ``max_hits`` hits are
    returned (default ``MAX_SCAN_HITS``): a 2-byte signature over a crafted
    file matches at ~every offset and unbounded hit dicts exhaust memory,
    so scanning stops once the cap is reached.  Pass a larger ``max_hits``
    explicitly if you really need more.
    """
    # Clamp context: a huge value would hex-dump the whole file per hit.
    context = max(0, min(int(context), 1024))
    cap = MAX_SCAN_HITS if max_hits is None else max_hits
    if isinstance(data, memoryview):
        data = data.tobytes()
    # Group signatures sharing a pattern so the data is scanned once per
    # distinct pattern, not once per signature.  Group order is first
    # occurrence, matching signature order for distinct patterns (which
    # also preserves which hits survive the cap).
    by_pattern: dict[str, list[dict]] = {}
    for sig in signatures:
        if not isinstance(sig, dict) or "name" not in sig or "pattern" not in sig:
            raise ValueError("each signature needs 'name' and 'pattern'")
        if not isinstance(sig["pattern"], str):
            raise ValueError(
                f"pattern must be a string, got {type(sig['pattern']).__name__}")
        by_pattern.setdefault(sig["pattern"], []).append(sig)
    hits = []
    for pattern, sigs in by_pattern.items():
        plan = _compiled(pattern)
        for start in _offsets(data, plan):
            end = start + plan.length
            match_hex = data[start:end].hex(" ")
            context_hex = data[max(0, start - context):end + context].hex(" ")
            for sig in sigs:
                hits.append({
                    "name": sig["name"], "description": sig.get("description", ""),
                    "offset": start, "length": plan.length,
                    "match_hex": match_hex, "context_hex": context_hex,
                })
                if len(hits) >= cap:
                    hits.sort(key=lambda h: (h["offset"], str(h["name"])))
                    return hits
    hits.sort(key=lambda h: (h["offset"], str(h["name"])))
    return hits


def load_signatures(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    sigs = raw.get("signatures") if isinstance(raw, dict) else raw
    if not isinstance(sigs, list):
        raise ValueError("signature file must be a list or {'signatures': [...]}")
    for sig in sigs:
        if not isinstance(sig, dict) or "name" not in sig or "pattern" not in sig:
            raise ValueError("each signature needs 'name' and 'pattern'")
        if not isinstance(sig["name"], str):
            raise ValueError("signature 'name' must be a string")
        compile_pattern(sig["pattern"])  # validate early (also type-checks)
    return sigs
