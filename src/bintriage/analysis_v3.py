"""Binscope v0.3 analysis extras: function heuristics, fuzzy hashing,
import/export/section hash variants, encoded-string decoding, embedded
file carving and function-level fuzzy diffing.

Honesty notes
-------------
* :func:`find_functions` is a *prologue-pattern heuristic*, not a
  disassembler.  It will miss functions with unusual prologues (leaf
  functions, tail calls, hand-written asm, heavily optimised code) and
  it can false-positive on prologue-like byte sequences inside other
  functions or data.  Confidence values are rough rankings, not
  probabilities.  Results are labelled ``"heuristic": True``.
* :func:`ssdeep_hash` implements the ssdeep context-triggered piecewise
  hashing algorithm (rolling hash, FNV-style block hash, block-size
  selection, dual digest, base64 alphabet) aiming for compatibility
  with ssdeep's ``blocksize:digest1:digest2`` format.  It has not been
  verified byte-for-byte against libfuzzy in this repo's test suite, so
  treat cross-tool equality as "compatible-ish" until checked against a
  reference ssdeep.  :func:`ssdeep_compare` is an ssdeep-*style* scorer
  (sequence collapsing, common-substring gate, edit distance) with two
  documented deviations: the common-substring gate is skipped when a
  digest is shorter than 7 chars, and the small-blocksize score cap is
  not applied, so small inputs get intuitive 0-100 scores.
* TLSH is deliberately **not** implemented.  A compatible TLSH needs
  the 256-bucket Pearson hash, quartile/ratio encoding and the exact
  distance function; a half-right "TLSH-lite" would produce hashes
  that look like TLSH but compare incorrectly against real TLSH
  values, which is worse than not offering it.  ``TLSH_SUPPORTED`` is
  ``False`` so callers can check rather than guess.
* Carving validates magic + minimal structural fields; a "validated"
  hit is still only as trustworthy as those checks (see each type's
  ``details``).  Nothing is written to disk; extraction is an explicit
  in-memory slice via :func:`extract_carved`.

Every public function tolerates malformed input (``None``, wrong
types, truncated structures) by returning an empty/``None`` result
instead of raising, and every scan is capped.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import mmap
import re
import struct
import zlib
from collections import Counter

__all__ = [
    "TLSH_SUPPORTED",
    "find_functions", "find_functions_in_info",
    "ssdeep_hash", "fuzzy_hash", "parse_ssdeep", "ssdeep_compare",
    "fuzzy_compare",
    "impfuzzy", "impfuzzy_compare", "export_hash", "section_hashes",
    "section_hash", "hash_variants",
    "find_encoded_strings", "decode_string_blobs",
    "carve_embedded", "extract_carved",
    "fuzzy_diff", "analysis_v3_summary",
]

TLSH_SUPPORTED = False

MAX_SCAN_BYTES = 64 * 1024 * 1024
MAX_FUNCTIONS = 10000
MAX_CARVED = 256
MAX_ENCODED = 200


def _as_bytes(data):
    """Accept any bytes-like object, including ``mmap.mmap`` (returned
    unchanged, zero-copy; slicing it yields plain ``bytes`` where a
    copy is wanted).  Other buffers are materialised once."""
    if data is None:
        return b""
    if isinstance(data, (bytes, mmap.mmap)):
        return data
    if isinstance(data, str):
        return data.encode("utf-8", "replace")
    try:
        return memoryview(data).cast("B").tobytes()
    except (TypeError, ValueError):
        return b""


def _clamp(value, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError, OverflowError):
        return default


# --------------------------------------------------------------------------
# 1. x86/x64 function boundary heuristic
# --------------------------------------------------------------------------

_ARCH_ALIASES = {
    "x64": "x64", "x86-64": "x64", "x86_64": "x64", "amd64": "x64",
    "x86": "x86", "i386": "x86", "i486": "x86", "i586": "x86", "i686": "x86",
}

# push rbx/rsi/rdi/rbp (x86+x64); r12-r15 need a REX.B prefix (41 54-57).
_PUSH_1 = {0x53: "rbx", 0x55: "rbp", 0x56: "rsi", 0x57: "rdi"}
_PUSH_1_X86 = {0x53: "ebx", 0x55: "ebp", 0x56: "esi", 0x57: "edi"}


def _prologue_at(data: bytes, off: int, arch: str):
    """Try to parse a prologue sequence at *off*.

    Returns ``(end, pattern, score)`` or ``None``.  A sequence is some
    combination of endbr, register pushes, frame-pointer setup,
    callee-saved register spills to ``[rsp+disp]`` and a stack
    allocation; at least one strong element (or a plausible
    combination) is required.
    """
    n = len(data)
    i = off
    parts: list[str] = []
    score = 0.0
    strong = False
    pushes = 0
    push_rbp = False
    frame = False
    sub_rsp = False
    endbr = False
    spills = 0

    def byte(j):
        return data[j] if j < n else -1

    # Optional CET landing pad.
    if arch == "x64" and data[i:i + 4] in (b"\xf3\x0f\x1e\xfa",
                                            b"\xf3\x0f\x1e\xfb"):
        parts.append("endbr64" if data[i + 3] == 0xFA else "endbr32")
        endbr = True
        score += 0.45
        i += 4

    # Up to 8 prologue elements, in any of the usual compiler orders.
    for _ in range(8):
        b = byte(i)
        if b in _PUSH_1:
            reg = (_PUSH_1 if arch == "x64" else _PUSH_1_X86)[b]
            parts.append(f"push {reg}")
            pushes += 1
            push_rbp = push_rbp or b == 0x55
            score += 0.12
            i += 1
            continue
        if arch == "x64" and b == 0x41 and 0x54 <= byte(i + 1) <= 0x57:
            parts.append(f"push r{12 + byte(i + 1) - 0x54}")
            pushes += 1
            score += 0.12
            i += 2
            continue
        if arch == "x64" and data[i:i + 3] in (b"\x48\x89\xe5",
                                                b"\x48\x8b\xec"):
            parts.append("mov rbp, rsp")
            frame = True
            score += 0.35
            i += 3
            continue
        if arch == "x86" and data[i:i + 2] == b"\x8b\xec":
            parts.append("mov ebp, esp")
            frame = True
            score += 0.35
            i += 2
            continue
        # mov [rsp+disp8], reg  (MSVC callee-saved spill)
        if (arch == "x64" and b in (0x48, 0x4C)
                and byte(i + 1) == 0x89
                and byte(i + 2) in (0x5C, 0x74, 0x7C, 0x4C, 0x54, 0x64, 0x6C)
                and byte(i + 3) == 0x24):
            parts.append("mov [rsp+disp], reg")
            spills += 1
            score += 0.18
            i += 4  # disp8 follows; consumed below as part of element
            i += 1
            continue
        # lea rbp, [rsp+disp8]  (MSVC frame setup)
        if arch == "x64" and data[i:i + 4] == b"\x48\x8d\x6c\x24":
            parts.append("lea rbp, [rsp+disp]")
            frame = True
            score += 0.3
            i += 5
            continue
        # sub rsp/esp, imm
        imm = None
        width = 0
        if arch == "x64" and data[i:i + 3] == b"\x48\x83\xec":
            imm, width = byte(i + 3), 4
        elif arch == "x64" and data[i:i + 3] == b"\x48\x81\xec" and i + 7 <= n:
            imm = struct.unpack_from("<I", data, i + 3)[0]
            width = 7
        elif arch == "x86" and data[i:i + 2] == b"\x83\xec":
            imm, width = byte(i + 2), 3
        elif arch == "x86" and byte(i) == 0x81 and byte(i + 1) == 0xEC \
                and i + 6 <= n:
            imm = struct.unpack_from("<I", data, i + 2)[0]
            width = 6
        if imm is not None:
            if imm == 0 or imm > 0x100000:
                return None  # implausible stack allocation: not a prologue
            reg = "rsp" if arch == "x64" else "esp"
            parts.append(f"sub {reg}, 0x{imm:x}")
            sub_rsp = True
            score += 0.3 if imm % 8 == 0 else 0.18
            i += width
            continue
        break

    if not parts:
        return None
    if push_rbp and frame:
        strong = True
        score += 0.25
    if endbr and (pushes or frame or sub_rsp or spills):
        strong = True
    if sub_rsp and (pushes >= 1 or spills >= 1 or frame):
        strong = True
    if pushes >= 3 and sub_rsp:
        strong = True
    if not strong:
        # Weak candidates kept only with contextual support, handled by
        # the caller (padding/alignment before the offset).
        if endbr and not parts[1:]:
            score = max(score, 0.5)  # bare endbr64: likely a function
        elif sub_rsp and not (pushes or spills or frame):
            score = max(score, 0.35)
        elif push_rbp and sub_rsp:
            score = max(score, 0.6)
            strong = True
        else:
            return None
    return i, "; ".join(parts), min(score, 0.98), strong


def _context_boost(data: bytes, off: int) -> float:
    """Padding / ret / alignment immediately before *off* suggests a
    real function start rather than a mid-function byte pattern."""
    boost = 0.0
    if off == 0:
        boost += 0.05
    else:
        prev = data[off - 1]
        if prev == 0xCC:            # int3 padding
            boost += 0.12
        elif prev == 0xC3:          # ret
            boost += 0.08
        elif prev == 0x90:          # nop padding
            boost += 0.05
    if off % 16 == 0:
        boost += 0.05
    return boost


def find_functions(data, arch: str = "x64", sections=None,
                   max_results: int = MAX_FUNCTIONS,
                   min_confidence: float = 0.0) -> list[dict]:
    """Heuristically locate x86/x64 function starts by prologue scan.

    ``sections`` optionally restricts the scan to executable ranges:
    a list of dicts with ``offset``/``size`` and optionally ``flags``
    (only sections whose flags contain ``"x"`` are scanned when flags
    are present; if none are executable, nothing is scanned).
    Returns ``[{"offset", "pattern", "confidence", "arch",
    "prologue_length", "size_estimate", "heuristic": True}, ...]``
    sorted by offset.  ``size_estimate`` is the distance to the next
    candidate (or to the end of the scanned range) — an upper bound,
    not a real function size.  Unknown arch / malformed input -> ``[]``.
    """
    try:
        arch = _ARCH_ALIASES.get(str(arch).lower())
        if arch is None:
            return []
        data = _as_bytes(data)[:MAX_SCAN_BYTES]
        if not data:
            return []
        max_results = _clamp(max_results, MAX_FUNCTIONS, 0, MAX_FUNCTIONS)
        try:
            min_confidence = float(min_confidence)
        except (TypeError, ValueError, OverflowError):
            min_confidence = 0.0
        if min_confidence != min_confidence:  # NaN
            min_confidence = 0.0

        ranges = [(0, len(data))]
        if sections is not None:
            ranges = []
            for sect in sections if isinstance(sections, (list, tuple)) else []:
                if not isinstance(sect, dict):
                    continue
                flags = sect.get("flags")
                if flags is not None and "x" not in str(flags):
                    continue
                try:
                    start = max(0, int(sect.get("offset", 0)))
                    size = max(0, int(sect.get("size", 0)))
                except (TypeError, ValueError, OverflowError):
                    continue
                end = min(len(data), start + size)
                if end > start:
                    ranges.append((start, end))
            ranges.sort()
            # Merge overlapping ranges: a crafted info dict with many
            # sections over the same bytes must not rescan (or
            # re-report) the same range once per section.
            merged: list[tuple[int, int]] = []
            for start, end in ranges:
                if merged and start <= merged[-1][1]:
                    if end > merged[-1][1]:
                        merged[-1] = (merged[-1][0], end)
                else:
                    merged.append((start, end))
            ranges = merged

        found: list[dict] = []
        for start, end in ranges:
            off = start
            while off < end and len(found) < max_results:
                hit = _prologue_at(data, off, arch)
                if hit is None:
                    off += 1
                    continue
                pro_end, pattern, score, strong = hit
                confidence = min(0.99, score + _context_boost(data, off))
                if not strong and confidence < 0.55:
                    off += 1
                    continue
                if confidence >= min_confidence:
                    found.append({
                        "offset": off,
                        "pattern": pattern,
                        "confidence": round(confidence, 3),
                        "arch": arch,
                        "prologue_length": pro_end - off,
                        "heuristic": True,
                        "_range_end": end,
                    })
                # Skip past this prologue so its tail (e.g. the sub rsp
                # after push rbp; mov rbp,rsp) is not re-reported.
                off = max(off + 1, pro_end)
        for idx, fn in enumerate(found):
            nxt = (found[idx + 1]["offset"] if idx + 1 < len(found)
                   else fn["_range_end"])
            fn["size_estimate"] = max(0, nxt - fn["offset"])
            del fn["_range_end"]
        return found
    except Exception:
        return []


def find_functions_in_info(data, info, arch: str | None = None,
                           **kwargs) -> list[dict]:
    """``find_functions`` restricted to the executable sections of a
    parsed ``info`` dict (as produced by ``formats.parse``).  Arch is
    inferred from ``info["arch"]``/``info["bits"]`` when not given."""
    try:
        info = info if isinstance(info, dict) else {}
        if arch is None:
            arch = info.get("arch") or (
                "x86" if info.get("bits") == 32 else "x64")
        sections = info.get("sections") or None
        return find_functions(data, arch=arch, sections=sections, **kwargs)
    except Exception:
        return []


# --------------------------------------------------------------------------
# 2. ssdeep-style fuzzy hashing (from scratch)
# --------------------------------------------------------------------------

_SSDEEP_B64 = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
               "abcdefghijklmnopqrstuvwxyz0123456789+/")
_SSDEEP_MIN_BLOCK = 3
_SSDEEP_LENGTH = 64          # SPAMSUM_LENGTH
_HASH_PRIME = 0x01000193
_HASH_INIT = 0x28021967
_MASK32 = 0xFFFFFFFF


class _RollingHash:
    """ssdeep rolling hash over a 7-byte window."""

    __slots__ = ("window", "h1", "h2", "h3", "n")

    def __init__(self):
        self.window = bytearray(7)
        self.h1 = self.h2 = self.h3 = self.n = 0

    def update(self, c: int) -> int:
        self.h2 = (self.h2 - self.h1 + 7 * c) & _MASK32
        self.h1 = (self.h1 + c - self.window[self.n]) & _MASK32
        self.window[self.n] = c
        self.n = (self.n + 1) % 7
        self.h3 = ((self.h3 << 5) ^ c) & _MASK32
        return (self.h1 + self.h2 + self.h3) & _MASK32


def ssdeep_hash(data) -> str:
    """ssdeep-format fuzzy hash ``"blocksize:digest1:digest2"``.

    Block size starts at 3 and doubles while ``blocksize * 64`` is
    smaller than the input, as in ssdeep.  Empty input hashes to
    ``"3::"`` (as in ssdeep).  Never raises.
    """
    try:
        data = _as_bytes(data)
        blocksize = _SSDEEP_MIN_BLOCK
        while blocksize * _SSDEEP_LENGTH < len(data):
            blocksize *= 2
        # Rolling hash inlined with locals (this loop is per-byte;
        # _RollingHash.update as a method call measurably dominates).
        # Iterate a memoryview: iterating an mmap yields 1-byte
        # ``bytes`` objects, not ints, which would silently corrupt
        # the hash; a cast memoryview yields ints for every input.
        window = bytearray(7)
        rh1 = rh2 = rh3 = n = 0
        h1 = h2 = _HASH_INIT
        digest1: list[str] = []
        digest2: list[str] = []
        blocksize2 = blocksize * 2
        for c in memoryview(data).cast("B"):
            rh2 = (rh2 - rh1 + 7 * c) & _MASK32
            rh1 = (rh1 + c - window[n]) & _MASK32
            window[n] = c
            n = n + 1 if n < 6 else 0
            rh3 = ((rh3 << 5) ^ c) & _MASK32
            r = (rh1 + rh2 + rh3) & _MASK32
            h1 = ((h1 * _HASH_PRIME) ^ c) & _MASK32
            h2 = ((h2 * _HASH_PRIME) ^ c) & _MASK32
            if r % blocksize == blocksize - 1:
                if len(digest1) < _SSDEEP_LENGTH - 1:
                    digest1.append(_SSDEEP_B64[h1 & 63])
                    h1 = _HASH_INIT
            if r % blocksize2 == blocksize2 - 1:
                if len(digest2) < _SSDEEP_LENGTH // 2 - 1:
                    digest2.append(_SSDEEP_B64[h2 & 63])
                    h2 = _HASH_INIT
        r = (rh1 + rh2 + rh3) & _MASK32
        if r != 0:
            digest1.append(_SSDEEP_B64[h1 % 64])
            digest2.append(_SSDEEP_B64[h2 % 64])
        return f"{blocksize}:{''.join(digest1)}:{''.join(digest2)}"
    except Exception:
        return "3::"


fuzzy_hash = ssdeep_hash


def parse_ssdeep(value):
    """Parse ``"blocksize:digest1:digest2"`` -> ``(int, str, str)``
    or ``None`` if malformed.  An optional trailing ``,"filename"``
    (as ssdeep prints) is ignored."""
    try:
        if not isinstance(value, str):
            return None
        text = value.strip().split(",")[0].strip().strip('"')
        parts = text.split(":")
        if len(parts) != 3:
            return None
        blocksize = int(parts[0])
        if blocksize <= 0 or blocksize % _SSDEEP_MIN_BLOCK:
            return None
        for digest in parts[1:]:
            if len(digest) > _SSDEEP_LENGTH:
                return None
            if any(ch not in _SSDEEP_B64 for ch in digest):
                return None
        return blocksize, parts[1], parts[2]
    except (TypeError, ValueError):
        return None


def _collapse_sequences(s: str) -> str:
    """Collapse runs of >3 identical chars to 3 (as ssdeep does)."""
    out, run = [], 0
    for ch in s:
        run = run + 1 if out and out[-1] == ch else 1
        if run <= 3:
            out.append(ch)
    return "".join(out)


def _edit_distance(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _score_digests(s1: str, s2: str) -> int:
    if s1 == s2:
        return 100
    if not s1 or not s2:
        return 0
    s1, s2 = _collapse_sequences(s1), _collapse_sequences(s2)
    if s1 == s2:
        return 100
    # Common-substring gate (ssdeep): no shared 7-char substring -> 0.
    # Deviation: skipped when either digest is shorter than 7 chars,
    # where the gate would zero out every non-identical small hash.
    if len(s1) >= 7 and len(s2) >= 7:
        grams = {s1[i:i + 7] for i in range(len(s1) - 6)}
        if not any(s2[i:i + 7] in grams for i in range(len(s2) - 6)):
            return 0
    dist = _edit_distance(s1, s2)
    score = 100 - (100 * dist) // (len(s1) + len(s2))
    return max(0, min(100, score))


def ssdeep_compare(a, b) -> int:
    """Similarity 0-100 between two ssdeep-format hashes.

    Digests are only compared at equal block sizes (or the doubled
    block size against the other hash's second digest), as in ssdeep;
    incompatible block sizes score 0.  Malformed input scores 0.
    """
    try:
        pa, pb = parse_ssdeep(a), parse_ssdeep(b)
        if pa is None or pb is None:
            return 0
        bs1, d11, d12 = pa
        bs2, d21, d22 = pb
        if bs1 == bs2:
            return max(_score_digests(d11, d21), _score_digests(d12, d22))
        if bs1 == bs2 * 2:
            return _score_digests(d11, d22)
        if bs2 == bs1 * 2:
            return _score_digests(d12, d21)
        return 0
    except Exception:
        return 0


fuzzy_compare = ssdeep_compare


# --------------------------------------------------------------------------
# 3. Import / export / section hash variants
# --------------------------------------------------------------------------

def _normalised_imports(info) -> list[str]:
    """``dll.func`` strings normalised as in ``analysis.imphash``."""
    parts = []
    if not isinstance(info, dict):
        return parts
    imports = info.get("imports")
    for imp in imports if isinstance(imports, (list, tuple)) else []:
        if isinstance(imp, str):
            parts.append(imp.lower())
            continue
        if not isinstance(imp, dict):
            continue
        lib = str(imp.get("library", "")).lower()
        for ext in (".dll", ".ocx", ".sys"):
            if lib.endswith(ext):
                lib = lib[:-len(ext)]
        funcs = imp.get("functions")
        for fn in funcs if isinstance(funcs, (list, tuple)) else []:
            name = fn.get("name") if isinstance(fn, dict) else fn
            if name:
                parts.append(f"{lib}.{str(name).lower()}")
    return parts


def impfuzzy(info) -> str | None:
    """Impfuzzy-style hash: ssdeep of the normalised import list, so
    binaries with *similar* (not identical) imports score similarly
    under :func:`impfuzzy_compare`.  ``None`` when there are no imports."""
    try:
        parts = _normalised_imports(info)
        if not parts:
            return None
        return ssdeep_hash(",".join(parts).encode())
    except Exception:
        return None


def impfuzzy_compare(a, b) -> int:
    """0-100 similarity between two impfuzzy hashes (or info dicts)."""
    try:
        ha = impfuzzy(a) if isinstance(a, dict) else a
        hb = impfuzzy(b) if isinstance(b, dict) else b
        if not ha or not hb:
            return 0
        return ssdeep_compare(ha, hb)
    except Exception:
        return 0


def _export_names(info) -> list[str]:
    names = []
    if not isinstance(info, dict):
        return names
    exports = info.get("exports")
    for exp in exports if isinstance(exports, (list, tuple)) else []:
        name = exp.get("name") if isinstance(exp, dict) else exp
        if name:
            names.append(str(name))
    return names


def export_hash(info, algo: str = "md5") -> str | None:
    """Hash of the export-name list (lowercased, order preserved as
    parsed).  ``None`` when there are no exports or *algo* is unknown."""
    try:
        names = _export_names(info)
        if not names:
            return None
        return hashlib.new(str(algo).lower(),
                           ",".join(n.lower() for n in names).encode()
                           ).hexdigest()
    except Exception:
        return None


def section_hashes(data, info, max_sections: int = 128) -> list[dict]:
    """Per-section md5/sha256/ssdeep over the section's raw bytes
    (clamped to the file).  Malformed sections are skipped.

    ssdeep is a per-byte Python loop, so identical ranges are hashed
    once (cache) and the total bytes fed to ssdeep are budgeted
    relative to the file size: a crafted section table with many
    overlapping sections over the same bytes must not amplify into
    ``sections x file_size`` of Python-loop work.  Sections past the
    budget report ``"ssdeep": None`` (md5/sha256 are C-speed and are
    always computed)."""
    out = []
    try:
        data = _as_bytes(data)
        if not isinstance(info, dict):
            return out
        sections = info.get("sections")
        limit = _clamp(max_sections, 128, 0, 1024)
        budget = max(2 * 1024 * 1024,
                     min(16 * 1024 * 1024, 2 * len(data)))
        cache: dict[tuple[int, int], tuple[str, str, str | None]] = {}
        for sect in (sections if isinstance(sections, (list, tuple))
                     else [])[:limit]:
            if not isinstance(sect, dict):
                continue
            try:
                start = max(0, int(sect.get("offset", 0)))
                size = max(0, int(sect.get("size", 0)))
            except (TypeError, ValueError, OverflowError):
                continue
            chunk = data[start:start + size]
            key = (start, len(chunk))
            hashed = cache.get(key)
            if hashed is None:
                if len(chunk) <= budget:
                    budget -= len(chunk)
                    fuzzy = ssdeep_hash(chunk)
                else:
                    fuzzy = None
                hashed = (hashlib.md5(chunk).hexdigest(),
                          hashlib.sha256(chunk).hexdigest(), fuzzy)
                cache[key] = hashed
            out.append({
                "name": str(sect.get("name", "")),
                "offset": start,
                "size": size,
                "size_hashed": len(chunk),
                "md5": hashed[0],
                "sha256": hashed[1],
                "ssdeep": hashed[2],
            })
        return out
    except Exception:
        return out


def section_hash(data, info) -> str | None:
    """Combined md5 over ``name:md5`` lines for every section — changes
    when any section's name or content changes.  ``None`` if no sections."""
    try:
        rows = section_hashes(data, info)
        if not rows:
            return None
        blob = "\n".join(f"{r['name']}:{r['md5']}" for r in rows)
        return hashlib.md5(
            blob.encode("utf-8", "surrogatepass")).hexdigest()
    except Exception:
        return None


def hash_variants(data, info=None) -> dict:
    """Bundle for coordinators: ssdeep of the whole file plus, when an
    ``info`` dict is given, imphash/impfuzzy/export/section hashes."""
    try:
        data = _as_bytes(data)
        out = {"ssdeep": ssdeep_hash(data), "tlsh": None,
               "tlsh_supported": TLSH_SUPPORTED}
        if isinstance(info, dict):
            from .analysis import imphash
            out.update({
                "imphash": imphash(info),
                "impfuzzy": impfuzzy(info),
                "export_hash": export_hash(info),
                "section_hash": section_hash(data, info),
                "sections": section_hashes(data, info),
            })
        return out
    except Exception:
        return {"ssdeep": "3::", "tlsh": None,
                "tlsh_supported": TLSH_SUPPORTED}


# --------------------------------------------------------------------------
# 4. Base64 / hex string decoding (one level of recursion)
# --------------------------------------------------------------------------

_B64_TOKEN = re.compile(rb"[A-Za-z0-9+/]{12,}={0,2}")
_HEX_TOKEN = re.compile(rb"(?:0[xX])?[0-9A-Fa-f]{16,}")
_PRINTABLE = re.compile(rb"[\x20-\x7e\t]{4,}")


def _printable_strings(blob: bytes, limit: int = 32) -> list[str]:
    return [m.group().decode("ascii", "replace")
            for m in _PRINTABLE.finditer(blob)][:limit]


def _decoded_is_interesting(blob: bytes) -> bool:
    if len(blob) < 4:
        return False
    printable = sum(1 for b in blob if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    if printable / len(blob) >= 0.85:
        return True
    # Binary payloads (e.g. an embedded header) still count if they
    # contain a decent printable run.
    return bool(_PRINTABLE.search(blob)) and printable / len(blob) >= 0.5


def _try_base64(token: bytes) -> bytes | None:
    text = token.decode("ascii", "ignore").rstrip("=")
    if len(text) < 12 or len(text) % 4 == 1:
        return None
    # Plain words / identifiers decode to gibberish and are filtered by
    # the printable check; requiring some alphabet variety cuts noise.
    if not (any(c.isdigit() for c in text) or "+" in text or "/" in text
            or token.endswith(b"=") or len(text) >= 20):
        return None
    padded = text + "=" * (-len(text) % 4)
    try:
        blob = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    # Reject non-canonical encodings (e.g. random identifier text whose
    # re-encoding differs) — real base64 round-trips.
    if base64.b64encode(blob).decode().rstrip("=") != text:
        return None
    return blob if _decoded_is_interesting(blob) else None


def _try_hex(token: bytes) -> bytes | None:
    text = token.decode("ascii", "ignore")
    if text[:2].lower() == "0x":
        text = text[2:]
    if len(text) < 16 or len(text) % 2:
        return None
    # Require at least one a-f letter or a 0x prefix, so long decimal
    # numbers / timestamps are not "decoded".
    if not any(c in "abcdefABCDEF" for c in text) \
            and not token[:2].lower() == b"0x":
        return None
    try:
        blob = bytes.fromhex(text)
    except ValueError:
        return None
    return blob if _decoded_is_interesting(blob) else None


def _scan_encoded(blob: bytes, base_offset: int, depth: int,
                  out: list[dict], seen: set, caps: dict) -> None:
    if len(out) >= caps["max_results"] or depth > caps["max_depth"]:
        return
    candidates = []
    for m in _B64_TOKEN.finditer(blob):
        candidates.append((m.start(), "base64", m.group()))
    for m in _HEX_TOKEN.finditer(blob):
        candidates.append((m.start(), "hex", m.group()))
    candidates.sort()
    for rel, encoding, token in candidates:
        if len(out) >= caps["max_results"]:
            return
        if len(token) > caps["max_encoded_len"]:
            token = token[:caps["max_encoded_len"]]
        key = (base_offset + rel, encoding, token[:64])
        if key in seen:
            continue
        seen.add(key)
        decoded = (_try_base64(token) if encoding == "base64"
                   else _try_hex(token))
        if decoded is None:
            continue
        decoded = decoded[:caps["max_decoded_len"]]
        strings = _printable_strings(decoded)
        entry = {
            "offset": base_offset + rel,
            "encoding": encoding,
            "encoded": token.decode("ascii", "replace"),
            "decoded": strings[0] if len(strings) == 1 else "\n".join(strings),
            "decoded_strings": strings,
            "decoded_length": len(decoded),
            "depth": depth,
        }
        out.append(entry)
        # Recurse one level into the decoded payload.
        if depth < caps["max_depth"]:
            before = len(out)
            _scan_encoded(decoded, base_offset + rel, depth + 1,
                          out, seen, caps)
            for nested in out[before:]:
                nested.setdefault("parent_offset", base_offset + rel)


def find_encoded_strings(data, max_results: int = MAX_ENCODED,
                         max_depth: int = 2,
                         max_encoded_len: int = 8192,
                         max_decoded_len: int = 4096) -> list[dict]:
    """Find base64/hex blobs in *data*, decode them, and report the
    printable strings inside, recursing one level (``depth`` 1 =
    decoded from the file, 2 = decoded from a decoded payload).

    Each entry: ``{offset, encoding, encoded, decoded,
    decoded_strings, decoded_length, depth[, parent_offset]}``.
    Heuristic filtering (canonical base64, printable-ratio checks)
    keeps identifier/number noise down but cannot be perfect.
    """
    try:
        data = _as_bytes(data)[:MAX_SCAN_BYTES]
        caps = {
            "max_results": _clamp(max_results, MAX_ENCODED, 0, 5000),
            # depth 2 == original + one recursion level
            "max_depth": _clamp(max_depth, 2, 1, 2),
            "max_encoded_len": _clamp(max_encoded_len, 8192, 16, 65536),
            "max_decoded_len": _clamp(max_decoded_len, 4096, 16, 65536),
        }
        out: list[dict] = []
        _scan_encoded(data, 0, 1, out, set(), caps)
        return out
    except Exception:
        return []


def decode_string_blobs(strings, **kwargs) -> list[dict]:
    """Like :func:`find_encoded_strings` but over already-extracted
    strings: a list of ``{"offset", "value"}`` dicts (as from
    ``analysis.extract_strings``) or plain ``str`` items."""
    try:
        caps = {
            "max_results": _clamp(kwargs.get("max_results", MAX_ENCODED),
                                  MAX_ENCODED, 0, 5000),
            "max_depth": _clamp(kwargs.get("max_depth", 2), 2, 1, 2),
            "max_encoded_len": _clamp(kwargs.get("max_encoded_len", 8192),
                                      8192, 16, 65536),
            "max_decoded_len": _clamp(kwargs.get("max_decoded_len", 4096),
                                      4096, 16, 65536),
        }
        out: list[dict] = []
        seen: set = set()
        for item in strings if isinstance(strings, (list, tuple)) else []:
            if len(out) >= caps["max_results"]:
                break
            if isinstance(item, dict):
                value = item.get("value", "")
                try:
                    offset = int(item.get("offset", 0))
                except (TypeError, ValueError):
                    offset = 0
            else:
                value, offset = item, 0
            if not isinstance(value, str):
                continue
            _scan_encoded(value.encode("utf-8", "ignore")[:65536],
                          offset, 1, out, seen, caps)
        return out
    except Exception:
        return []


# --------------------------------------------------------------------------
# 5. Embedded file carving (listing only; no disk extraction)
# --------------------------------------------------------------------------

_KNOWN_MACHINES = {0x014C, 0x8664, 0x01C0, 0x01C4, 0xAA64, 0x0200,
                   0x01F0, 0x5032, 0x5064, 0x6232, 0x6264}


def _carve_pe(data: bytes, off: int):
    if off + 0x40 > len(data):
        return None
    pe_off = struct.unpack_from("<I", data, off + 0x3C)[0]
    if pe_off > 0x100000 or off + pe_off + 24 > len(data):
        return None
    if data[off + pe_off:off + pe_off + 4] != b"PE\x00\x00":
        return None
    coff = off + pe_off + 4
    machine, nsect = struct.unpack_from("<HH", data, coff)
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    if machine not in _KNOWN_MACHINES or not (1 <= nsect <= 96):
        return None
    if opt_size > 1024:
        return None
    sect_off = coff + 20 + opt_size
    end = sect_off + nsect * 40
    if end > len(data):
        return None
    size = end - off
    for i in range(nsect):
        raw_size, raw_ptr = struct.unpack_from(
            "<II", data, sect_off + i * 40 + 16)
        if raw_ptr and raw_size:
            size = max(size, raw_ptr + raw_size)
    size = min(size, len(data) - off)
    return size, 0.95, {"machine": hex(machine), "sections": nsect,
                        "pe_header_offset": pe_off}


def _carve_elf(data: bytes, off: int):
    if off + 16 > len(data):
        return None
    ei_class, ei_data, ei_version = data[off + 4], data[off + 5], data[off + 6]
    if ei_class not in (1, 2) or ei_data not in (1, 2) or ei_version != 1:
        return None
    endian = "<" if ei_data == 1 else ">"
    is64 = ei_class == 2
    hdr_size = 64 if is64 else 52
    if off + hdr_size > len(data):
        return None
    try:
        if is64:
            e_type, e_machine = struct.unpack_from(endian + "HH", data, off + 16)
            e_phoff, e_shoff = struct.unpack_from(endian + "QQ", data, off + 32)
            e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum = \
                struct.unpack_from(endian + "HHHHH", data, off + 52)
        else:
            e_type, e_machine = struct.unpack_from(endian + "HH", data, off + 16)
            e_phoff, e_shoff = struct.unpack_from(endian + "II", data, off + 28)
            e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum = \
                struct.unpack_from(endian + "HHHHH", data, off + 40)
    except struct.error:
        return None
    if e_type not in (1, 2, 3, 4) or e_machine == 0 or e_ehsize != hdr_size:
        return None
    if e_phnum > 1024 or e_shnum > 4096:
        return None
    size = hdr_size
    if e_phoff and e_phentsize:
        size = max(size, e_phoff + e_phentsize * e_phnum)
    if e_shoff and e_shentsize:
        size = max(size, e_shoff + e_shentsize * e_shnum)
        # Walk section headers for the furthest section end (capped).
        for i in range(min(e_shnum, 256)):
            soff = off + e_shoff + i * e_shentsize
            if soff + e_shentsize > len(data) or e_shentsize < 40:
                break
            try:
                if is64:
                    sh_offset, sh_size = struct.unpack_from(
                        endian + "QQ", data, soff + 24)
                else:
                    sh_offset, sh_size = struct.unpack_from(
                        endian + "II", data, soff + 16)
            except struct.error:
                break
            if sh_offset < len(data) and sh_size < len(data):
                size = max(size, sh_offset + sh_size)
    size = min(size, len(data) - off)
    return size, 0.95, {"class": 64 if is64 else 32,
                        "endian": "little" if ei_data == 1 else "big",
                        "type": e_type, "machine": e_machine,
                        "sections": e_shnum, "program_headers": e_phnum}


def _carve_zip(data: bytes, off: int):
    if off + 30 > len(data):
        return None
    try:
        (_ver, _flags, method, _mt, _md, _crc, comp, _uncomp,
         name_len, extra_len) = struct.unpack_from("<HHHHHIIIHH",
                                                   data, off + 4)
    except struct.error:
        return None
    if method not in (0, 8, 9, 12, 14, 95, 96, 97, 98, 99):
        return None
    if name_len == 0 or name_len > 4096 or extra_len > 65535:
        return None
    name = data[off + 30:off + 30 + name_len]
    if len(name) < name_len or b"\x00" in name:
        return None
    size = 30 + name_len + extra_len + comp
    details = {"method": method,
               "first_entry": name.decode("utf-8", "replace")[:128]}
    # Prefer the end-of-central-directory record for the true size.
    eocd = data.find(b"PK\x05\x06", off + 30,
                     min(len(data), off + 64 * 1024 * 1024))
    if eocd != -1 and eocd + 22 <= len(data):
        comment_len = struct.unpack_from("<H", data, eocd + 20)[0]
        size = eocd + 22 + comment_len - off
        details["has_eocd"] = True
    size = min(max(size, 30), len(data) - off)
    return size, 0.9 if details.get("has_eocd") else 0.75, details


def _carve_gzip(data: bytes, off: int):
    if off + 18 > len(data) or data[off + 2] != 8:
        return None
    flg = data[off + 3]
    if flg & 0xE0:  # reserved flag bits must be zero
        return None
    try:
        decomp = zlib.decompressobj(31)
        out = decomp.decompress(data[off:off + 16 * 1024 * 1024],
                                16 * 1024 * 1024)
        if not decomp.eof:
            return None
        consumed = (min(len(data), off + 16 * 1024 * 1024) - off
                    - len(decomp.unused_data))
    except zlib.error:
        return None
    return consumed, 0.95, {"decompressed_size_capped": len(out)}


def _carve_png(data: bytes, off: int):
    pos = off + 8
    chunks = 0
    saw_ihdr = False
    while pos + 12 <= len(data) and chunks < 4096:
        length = struct.unpack_from(">I", data, pos)[0]
        ctype = data[pos + 4:pos + 8]
        if length > 0x7FFFFFFF or pos + 12 + length > len(data):
            return None
        if not all(65 <= b <= 90 or 97 <= b <= 122 for b in ctype):
            return None
        if chunks == 0 and (ctype != b"IHDR" or length != 13):
            return None
        crc_stored = struct.unpack_from(">I", data, pos + 8 + length)[0]
        if binascii.crc32(data[pos + 4:pos + 8 + length]) & 0xFFFFFFFF \
                != crc_stored:
            return None
        saw_ihdr = saw_ihdr or ctype == b"IHDR"
        chunks += 1
        pos += 12 + length
        if ctype == b"IEND":
            if not saw_ihdr:
                return None
            return pos - off, 0.98, {"chunks": chunks}
    return None


def _carve_pdf(data: bytes, off: int):
    header = data[off:off + 8]
    if not re.fullmatch(rb"%PDF-\d\.\d", header):
        return None
    eof = data.find(b"%%EOF", off + 8, min(len(data), off + 64 * 1024 * 1024))
    if eof == -1:
        return None
    end = eof + 5
    return end - off, 0.85, {"version": header[5:].decode("ascii", "replace")}


_CARVERS = [
    ("pe", b"MZ", _carve_pe),
    ("elf", b"\x7fELF", _carve_elf),
    ("zip", b"PK\x03\x04", _carve_zip),
    ("gzip", b"\x1f\x8b", _carve_gzip),
    ("png", b"\x89PNG\r\n\x1a\n", _carve_png),
    ("pdf", b"%PDF-", _carve_pdf),
]


def carve_embedded(data, max_results: int = MAX_CARVED,
                   include_offset_zero: bool = False,
                   types=None) -> list[dict]:
    """Scan for embedded PE/ELF/ZIP/gzip/PNG/PDF files and validate
    each candidate structurally.  Returns a listing only — nothing is
    extracted to disk::

        {"type", "format", "offset", "size_estimate", "end_estimate",
         "validated": True, "confidence", "nested", "details"}

    Offset 0 (the file itself) is excluded unless
    ``include_offset_zero``.  ``types`` optionally restricts the
    formats searched.  Unvalidated magic hits are not reported.
    """
    try:
        data = _as_bytes(data)[:MAX_SCAN_BYTES]
        limit = _clamp(max_results, MAX_CARVED, 0, 4096)
        wanted = None
        if types is not None:
            wanted = {str(t).lower() for t in types} \
                if isinstance(types, (list, tuple, set)) else set()
        out: list[dict] = []
        for fmt, magic, validator in _CARVERS:
            if wanted is not None and fmt not in wanted:
                continue
            pos = 0
            per_type = 0
            while len(out) < limit and per_type < limit:
                idx = data.find(magic, pos)
                if idx == -1:
                    break
                pos = idx + 1
                if idx == 0 and not include_offset_zero:
                    continue
                try:
                    hit = validator(data, idx)
                except Exception:
                    hit = None
                if hit is None:
                    continue
                size, confidence, details = hit
                out.append({
                    "type": fmt,
                    "format": fmt,
                    "offset": idx,
                    "size_estimate": size,
                    "end_estimate": idx + size,
                    "validated": True,
                    "confidence": confidence,
                    "nested": idx > 0,
                    "details": details,
                })
                per_type += 1
                pos = idx + max(1, min(size, 4096)) \
                    if fmt in ("png", "gzip") else idx + 1
        out.sort(key=lambda e: (e["offset"], e["type"]))
        return out[:limit]
    except Exception:
        return []


def extract_carved(data, entry, max_size: int = 64 * 1024 * 1024) -> bytes:
    """Explicitly extract a carved entry's bytes in memory (never to
    disk).  Returns ``b""`` for malformed entries."""
    try:
        data = _as_bytes(data)
        if not isinstance(entry, dict):
            return b""
        off = max(0, int(entry.get("offset", 0)))
        size = max(0, int(entry.get("size_estimate", 0)))
        size = min(size, _clamp(max_size, 64 * 1024 * 1024, 0,
                                256 * 1024 * 1024))
        return data[off:off + size]
    except Exception:
        return b""


# --------------------------------------------------------------------------
# 6. Function-level fuzzy diff
# --------------------------------------------------------------------------

def _function_bodies(data: bytes, arch: str, max_functions: int):
    funcs = find_functions(data, arch=arch, max_results=max_functions)
    bodies = []
    for fn in funcs:
        start = fn["offset"]
        end = min(len(data), start + max(fn["size_estimate"], 1),
                  start + 256 * 1024)
        body = data[start:end]
        bodies.append({**fn, "body": body,
                       "sha256": hashlib.sha256(body).hexdigest()})
    return bodies


def _shingles(body: bytes, width: int = 4, cap: int = 8192) -> Counter:
    """Multiset of 4-byte shingles (counts matter: a body of repeated
    bytes must not look similar to another repeated-byte body just
    because both share the prologue shingles)."""
    if len(body) < width:
        return Counter({body: 1}) if body else Counter()
    step = max(1, (len(body) - width) // cap)
    return Counter(body[i:i + width]
                   for i in range(0, len(body) - width + 1, step))


def fuzzy_diff(a, b, arch: str = "x64", max_functions: int = 1000,
               match_threshold: float = 0.35) -> dict:
    """Function-level fuzzy diff of two binaries.

    Functions are located with the prologue heuristic, then matched
    greedily by exact hash first and by 4-byte-shingle Dice similarity
    after that.  Pairs scoring >= 0.95 (or byte-identical) are
    ``matched``; other pairs above ``match_threshold`` are
    ``changed``; unpaired functions are ``removed`` (only in *a*) /
    ``added`` (only in *b*).  Heuristic throughout: a heavily rewritten
    function will show as removed+added, and missed prologues are
    invisible.  When neither side yields functions, the summary falls
    back to whole-file ssdeep similarity.
    """
    empty = {"summary": {"a_functions": 0, "b_functions": 0, "matched": 0,
                         "changed": 0, "added": 0, "removed": 0,
                         "similarity": 0},
             "matched": [], "changed": [], "added": [], "removed": [],
             "heuristic": True}
    try:
        data_a, data_b = _as_bytes(a), _as_bytes(b)
        limit = _clamp(max_functions, 1000, 0, MAX_FUNCTIONS)
        try:
            threshold = max(0.05, min(0.99, float(match_threshold)))
        except (TypeError, ValueError):
            threshold = 0.35
        funcs_a = _function_bodies(data_a, arch, limit)
        funcs_b = _function_bodies(data_b, arch, limit)

        pairs = []          # (similarity, i, j)
        exact_b: dict[str, list[int]] = {}
        for j, fn in enumerate(funcs_b):
            exact_b.setdefault(fn["sha256"], []).append(j)
        used_a: set[int] = set()
        used_b: set[int] = set()
        for i, fn in enumerate(funcs_a):
            for j in exact_b.get(fn["sha256"], []):
                if j not in used_b:
                    used_a.add(i)
                    used_b.add(j)
                    pairs.append((1.0, i, j))
                    break

        # Candidate pairs via shingle inverted index (avoids O(n*m)
        # comparisons on large function counts).
        shingles_a = [_shingles(f["body"]) for f in funcs_a]
        shingles_b = [_shingles(f["body"]) for f in funcs_b]
        index: dict[bytes, list[int]] = {}
        for j, shingles in enumerate(shingles_b):
            if j in used_b:
                continue
            for shingle in shingles:
                index.setdefault(shingle, []).append(j)
        candidates = []
        for i, shingles in enumerate(shingles_a):
            if i in used_a or not shingles:
                continue
            overlap: dict[int, int] = {}
            for shingle in shingles:
                for j in index.get(shingle, ()):
                    overlap[j] = overlap.get(j, 0) + 1
            for j in overlap:
                other = shingles_b[j]
                common = sum(min(count, other.get(shingle, 0))
                             for shingle, count in shingles.items())
                denom = sum(shingles.values()) + sum(other.values())
                dice = 2 * common / denom if denom else 0.0
                if dice >= threshold:
                    candidates.append((dice, i, j))
        candidates.sort(reverse=True)
        for dice, i, j in candidates:
            if i in used_a or j in used_b:
                continue
            used_a.add(i)
            used_b.add(j)
            pairs.append((dice, i, j))

        matched, changed = [], []
        for similarity, i, j in sorted(pairs, key=lambda p: funcs_a[p[1]]["offset"]):
            fa, fb = funcs_a[i], funcs_b[j]
            entry = {
                "a_offset": fa["offset"], "b_offset": fb["offset"],
                "similarity": round(similarity * 100, 1),
                "identical": fa["sha256"] == fb["sha256"],
                "size_a": len(fa["body"]), "size_b": len(fb["body"]),
                "pattern_a": fa["pattern"], "pattern_b": fb["pattern"],
            }
            (matched if similarity >= 0.95 else changed).append(entry)
        removed = [{"offset": f["offset"], "size_estimate": len(f["body"]),
                    "pattern": f["pattern"], "confidence": f["confidence"]}
                   for i, f in enumerate(funcs_a) if i not in used_a]
        added = [{"offset": f["offset"], "size_estimate": len(f["body"]),
                  "pattern": f["pattern"], "confidence": f["confidence"]}
                 for j, f in enumerate(funcs_b) if j not in used_b]

        if funcs_a or funcs_b:
            denom = max(len(funcs_a), len(funcs_b))
            similarity = round(
                100 * sum(p[0] for p in pairs) / denom, 1) if denom else 100.0
        else:
            similarity = float(ssdeep_compare(ssdeep_hash(data_a),
                                              ssdeep_hash(data_b)))
        return {
            "summary": {
                "a_functions": len(funcs_a),
                "b_functions": len(funcs_b),
                "matched": len(matched),
                "changed": len(changed),
                "added": len(added),
                "removed": len(removed),
                "similarity": similarity,
                "ssdeep_a": ssdeep_hash(data_a),
                "ssdeep_b": ssdeep_hash(data_b),
                "ssdeep_similarity": ssdeep_compare(ssdeep_hash(data_a),
                                                    ssdeep_hash(data_b)),
            },
            "matched": matched,
            "changed": changed,
            "added": added,
            "removed": removed,
            "heuristic": True,
            "note": "prologue-heuristic function boundaries; "
                    "heavily rewritten functions appear as removed+added",
        }
    except Exception:
        return empty


# --------------------------------------------------------------------------
# Coordinator bundle
# --------------------------------------------------------------------------

def analysis_v3_summary(data, info=None, arch: str | None = None) -> dict:
    """One-call bundle of every v0.3 analysis feature for CLI/report
    integration.  All sub-results are capped; never raises."""
    try:
        data = _as_bytes(data)
        info = info if isinstance(info, dict) else None
        if arch is None and info:
            arch = info.get("arch") or ("x86" if info.get("bits") == 32
                                        else "x64")
        arch = arch or "x64"
        functions = (find_functions_in_info(data, info, arch=arch)
                     if info else find_functions(data, arch=arch))
        return {
            "hashes": hash_variants(data, info),
            "functions": functions[:512],
            "function_count": len(functions),
            "functions_heuristic": True,
            "encoded_strings": find_encoded_strings(data),
            "embedded": carve_embedded(data),
        }
    except Exception:
        return {"hashes": hash_variants(b""), "functions": [],
                "function_count": 0, "functions_heuristic": True,
                "encoded_strings": [], "embedded": []}
