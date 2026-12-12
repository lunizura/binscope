"""Hex signature scanning with ?? and nibble wildcards (e.g. '4D 5A ?? ?F F?')."""
from __future__ import annotations

import json
import re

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


def compile_pattern(pattern: str) -> re.Pattern:
    tokens = pattern.replace(",", " ").split()
    if not tokens:
        raise ValueError("empty pattern")
    parts = []
    for tok in tokens:
        tok = tok.upper()
        if tok in ("??", "?"):
            parts.append(b".")
        elif len(tok) == 2 and all(c in "0123456789ABCDEF?" for c in tok):
            if "?" not in tok:
                parts.append(re.escape(bytes([int(tok, 16)])))
            elif tok[0] == "?":
                lo = int(tok[1], 16)
                parts.append(b"[" + re.escape(bytes([lo + 16 * i for i in range(16)])) + b"]")
            else:
                hi = int(tok[0], 16) * 16
                parts.append(b"[" + re.escape(bytes(range(hi, hi + 16))) + b"]")
        else:
            raise ValueError(f"invalid pattern token: {tok!r} (want hex byte or ??)")
    return re.compile(b"".join(parts), re.DOTALL)


def scan(data: bytes, signatures: list[dict], context: int = 16) -> list[dict]:
    hits = []
    for sig in signatures:
        rx = compile_pattern(sig["pattern"])
        for m in rx.finditer(data):
            start, end = m.start(), m.end()
            hits.append({
                "name": sig["name"], "description": sig.get("description", ""),
                "offset": start, "length": end - start,
                "match_hex": data[start:end].hex(" "),
                "context_hex": data[max(0, start - context):end + context].hex(" "),
            })
    hits.sort(key=lambda h: (h["offset"], h["name"]))
    return hits


def load_signatures(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    sigs = raw["signatures"] if isinstance(raw, dict) else raw
    for sig in sigs:
        if "name" not in sig or "pattern" not in sig:
            raise ValueError("each signature needs 'name' and 'pattern'")
        compile_pattern(sig["pattern"])  # validate early
    return sigs
