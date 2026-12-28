"""Aggregate deep-dive parsing by format (v0.2 extras + v0.3 integration).

This is the one place the CLI and the HTML report ask for "everything
else we know about this file", so both render the same capped data:

- :func:`collect_extra` — v0.2 PE/ELF/Mach-O extras (resources, Rich
  header, symbols, load commands, ...).
- :func:`collect_deep` — v0.3 ``deep_extra`` (PE Authenticode/debug/
  bound imports/load config/exception; ELF dynamic/versions/program
  headers/TLS/core), size-capped for JSON/report embedding.
- :func:`parse_extra_format` — v0.3 ``formats_extra`` (WASM, Java
  .class, DEX, archives, .NET badge), size-capped.
- :func:`collect_analysis_summary` — v0.3 ``analysis_v3`` summary
  (fuzzy hashes, heuristic function count, encoded strings, carved
  embedded files) with explicit *work* caps: ssdeep is a per-byte
  Python loop and the function heuristic scans executable sections, so
  on large files those two are skipped with a note pointing at the
  dedicated ``fuzzy``/``functions`` commands instead of making every
  ``info``/``report`` crawl.  Caps are parameters so the config file
  can raise them.
"""
from __future__ import annotations

import hashlib
import mmap

from .analysis_v3 import (TLSH_SUPPORTED, carve_embedded, export_hash,
                          find_encoded_strings, find_functions_in_info,
                          impfuzzy, ssdeep_hash)
from .deep_extra import elf_deep, pe_deep
from .elf_macho_extra import (elf_gnu_property, elf_notes, elf_relocations,
                              elf_symbols, macho_code_signature,
                              macho_load_commands)
from .formats import detect
from .formats_extra import (detect_dotnet, detect_format_extra,
                            list_archive, parse_dex, parse_java_class,
                            parse_wasm)
from .pe_extra import (parse_delay_imports, parse_pe_resources,
                       parse_rich_header, parse_tls_callbacks, pe_overlay)

# Default work caps for the info/report summary (config-overridable).
SSDEEP_SUMMARY_LIMIT = 2 * 1024 * 1024        # bytes hashed for ssdeep
FUNCTION_SCAN_LIMIT = 2 * 1024 * 1024         # executable bytes scanned
ENCODED_SCAN_LIMIT = 16 * 1024 * 1024         # bytes scanned for b64/hex

_MAX_LIST = 100       # generic JSON/report list cap
_MAX_STR = 512        # generic string cap
_MAX_DEPTH = 8


def _as_bytes(data):
    """Bytes-like input as ``bytes``/``mmap``; anything else -> ``b""``."""
    if isinstance(data, (bytes, mmap.mmap)):
        return data
    try:
        return memoryview(data).cast("B").tobytes()
    except (TypeError, ValueError):
        return b""


def _safe_int(value) -> int:
    """``int(value)`` for section fields, 0 when not a finite number.

    Malformed ``info`` dicts (hand-edited JSON) can carry strings,
    dicts, inf/nan in offset/size; those sections are skipped/zero
    rather than crashing the summary, which promises never to raise.
    """
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return 0


def _sections(info) -> list:
    sections = info.get("sections") if isinstance(info, dict) else None
    return sections if isinstance(sections, (list, tuple)) else []


def cap_value(value, max_list: int = _MAX_LIST, max_str: int = _MAX_STR,
              _depth: int = 0, _state: dict | None = None):
    """Deep-copy ``value`` with lists/strings/depth capped.

    Sets ``_state["capped"] = True`` when anything was truncated so
    callers can label the result honestly instead of silently
    presenting a partial list as complete.
    """
    if isinstance(value, str):
        if len(value) > max_str:
            if _state is not None:
                _state["capped"] = True
            return value[:max_str] + "…"
        return value
    if isinstance(value, (list, tuple)):
        if _depth >= _MAX_DEPTH:
            return []
        if len(value) > max_list and _state is not None:
            _state["capped"] = True
        return [cap_value(v, max_list, max_str, _depth + 1, _state)
                for v in value[:max_list]]
    if isinstance(value, dict):
        if _depth >= _MAX_DEPTH:
            return {}
        return {k: cap_value(v, max_list, max_str, _depth + 1, _state)
                for k, v in value.items()}
    return value


def _capped(result: dict, max_list: int = _MAX_LIST) -> dict:
    state: dict = {}
    out = cap_value(result, max_list=max_list, _state=state)
    if state.get("capped"):
        out["_capped"] = True
    return out


def collect_extra(data, info: dict | None = None) -> dict:
    """Return format-specific deep-dive data; {} for unknown formats.

    Every underlying parser degrades gracefully, so this never raises on
    malformed input.  Accepts bytes-like input including ``mmap``.
    """
    data = _as_bytes(data)
    fmt = (info.get("format") if isinstance(info, dict) else None) \
        or detect(data)
    if fmt == "pe":
        return {
            "resources": parse_pe_resources(data),
            "rich_header": parse_rich_header(data),
            "tls_callbacks": parse_tls_callbacks(data),
            "delay_imports": parse_delay_imports(data),
            "overlay": pe_overlay(data),
        }
    if fmt == "elf":
        symbols = elf_symbols(data)
        # Keep info/report payloads bounded: counts + a sample of names.
        symbols = {**symbols, "symbols": symbols.get("symbols", [])[:200]}
        return {
            "symbols": symbols,
            "relocations": elf_relocations(data),
            "notes": elf_notes(data),
            "gnu_property": elf_gnu_property(data),
        }
    if fmt == "macho":
        return {
            "load_commands": macho_load_commands(data),
            "code_signature": macho_code_signature(data),
        }
    return {}


def collect_deep(data, info: dict | None = None) -> dict:
    """v0.3 deep dive (``deep_extra``), capped; {} when not PE/ELF."""
    data = _as_bytes(data)
    fmt = (info.get("format") if isinstance(info, dict) else None) \
        or detect(data)
    if fmt == "pe":
        return _capped(pe_deep(data))
    if fmt == "elf":
        return _capped(elf_deep(data))
    return {}


_ARCHIVE_FORMATS = ("zip", "tar", "gzip", "xz", "7z", "rar")


def parse_extra_format(data, info: dict | None = None) -> dict | None:
    """Parse a v0.3 extra format, or ``None`` when none applies.

    WASM/Java/DEX/archives return their parser dict (capped; archive
    members capped at 200).  A PE returns the .NET dict only when it
    actually is a .NET assembly (the "badge"); a plain PE returns
    ``None`` so callers don't render an empty .NET section.
    """
    data = _as_bytes(data)
    fmt = (info.get("format") if isinstance(info, dict) else None) \
        or detect(data)
    if fmt == "pe":
        dotnet = detect_dotnet(data)
        return _capped(dotnet) if dotnet.get("is_dotnet") else None
    extra_fmt = detect_format_extra(data)
    if extra_fmt is None:
        return None
    # Java .class and fat Mach-O share the CAFEBABE magic;
    # detect_format_extra only says "java-class" when the version
    # fields are plausible for a class file (a fat header's arch
    # count is not), so a java-class verdict wins over formats.detect.
    if extra_fmt == "wasm":
        return _capped(parse_wasm(data))
    if extra_fmt == "java-class":
        return _capped(parse_java_class(data))
    if extra_fmt == "dex":
        return _capped(parse_dex(data))
    if extra_fmt in _ARCHIVE_FORMATS:
        return _capped(list_archive(data), max_list=200)
    return None


def section_md5_hash(data, info: dict) -> str | None:
    """Combined section hash (md5 over ``name:md5`` lines).

    Same construction as ``analysis_v3.section_hash`` but without the
    per-section ssdeep pass, which would re-hash every section byte in
    Python on top of the whole-file ssdeep.
    """
    data = _as_bytes(data)
    sections = _sections(info)
    if not sections:
        return None
    lines = []
    budget = 64 * 1024 * 1024  # overlapping crafted sections
    for sect in sections[:128]:
        if not isinstance(sect, dict):
            continue
        start = max(0, _safe_int(sect.get("offset", 0)))
        size = max(0, _safe_int(sect.get("size", 0)))
        size = min(size, budget)
        budget -= size
        chunk = data[start:start + size]
        lines.append(f"{sect.get('name', '')}:"
                     f"{hashlib.md5(chunk).hexdigest()}")
    if not lines:
        return None
    # surrogatepass: a section name from hand-edited JSON may carry
    # lone surrogates; hash them deterministically instead of raising.
    return hashlib.md5(
        "\n".join(lines).encode("utf-8", "surrogatepass")).hexdigest()


def collect_analysis_summary(data, info: dict | None = None, *,
                             ssdeep_limit: int = SSDEEP_SUMMARY_LIMIT,
                             function_scan_limit: int = FUNCTION_SCAN_LIMIT,
                             max_rows: int = 50) -> dict:
    """Capped v0.3 analysis summary for ``info --json`` / HTML report.

    Always includes cheap hashes (impfuzzy/export/section), encoded
    strings and carved embedded files.  ssdeep and the function
    heuristic are work-capped (see module docstring): when skipped,
    the value is ``None``/``0`` and a ``*_note`` says why and which
    command does the full job.  Never raises.
    """
    info = info if isinstance(info, dict) else {}
    data = _as_bytes(data)
    max_rows = max(0, _safe_int(max_rows))
    size = len(data)
    notes: list[str] = []

    if size <= ssdeep_limit:
        ssdeep = ssdeep_hash(data)
    else:
        ssdeep = None
        notes.append(
            f"ssdeep skipped in summary for files over "
            f"{ssdeep_limit:,} bytes; run `bintriage fuzzy FILE`")
    hashes = {
        "ssdeep": ssdeep,
        "impfuzzy": impfuzzy(info),
        "export_hash": export_hash(info),
        "section_hash": section_md5_hash(data, info),
        "tlsh": None,
        "tlsh_supported": TLSH_SUPPORTED,
    }

    arch = str(info.get("arch") or "").lower()
    exec_bytes = sum(
        max(0, _safe_int(s.get("size", 0)))
        for s in _sections(info)
        if isinstance(s, dict) and "x" in str(s.get("flags", "")))
    functions: list[dict] = []
    function_count = 0
    functions_scanned = False
    if arch in ("x86", "x86-64", "x64", "amd64", "i386", "i686"):
        if exec_bytes <= function_scan_limit:
            found = find_functions_in_info(data, info)
            function_count = len(found)
            functions = found[:max_rows]
            functions_scanned = True
        else:
            notes.append(
                f"function heuristic skipped in summary "
                f"({exec_bytes:,} executable bytes over the "
                f"{function_scan_limit:,}-byte cap); run "
                f"`bintriage functions FILE`")

    encoded = find_encoded_strings(data[:ENCODED_SCAN_LIMIT],
                                   max_results=max_rows)
    encoded = _capped({"items": encoded}, max_list=max_rows)["items"]
    if size > ENCODED_SCAN_LIMIT:
        notes.append(
            f"encoded-string scan limited to the first "
            f"{ENCODED_SCAN_LIMIT:,} bytes in summary")

    embedded = carve_embedded(data, max_results=max_rows)
    if size > 64 * 1024 * 1024:
        notes.append("carving limited to the first 64 MiB in summary")

    return {
        "hashes": hashes,
        "functions": functions,
        "function_count": function_count,
        "functions_scanned": functions_scanned,
        "functions_heuristic": True,
        "encoded_strings": encoded,
        "embedded": _capped({"items": embedded},
                             max_list=max_rows)["items"],
        "notes": notes,
    }
