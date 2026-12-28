"""bintriage CLI.

Commands: info | strings | entropy | diff | scan | yara | xor | struct |
report | hash | hexdump | carve | fuzzy | functions | archive |
completions | man.

Global options (before or after the subcommand): ``--no-color``,
``--quiet``, ``--verbose``, ``--config PATH``.  Every command accepts
``--json``.  Defaults can come from a config file (see ``load_config``).
"""
from __future__ import annotations

import argparse
import json
import mmap
import os
import re
import sys

from . import __version__
from .analysis import (_iter_strings, capabilities, entropy, entropy_windows,
                       extract_strings, hashes, hexdump, imphash, packing_hints)
from .analysis_extra import detect_string_language, entropy_series, series_to_csv, xor_bruteforce
from .analysis_v3 import (carve_embedded, export_hash, find_encoded_strings,
                          find_functions, find_functions_in_info, fuzzy_diff,
                          impfuzzy, impfuzzy_compare, ssdeep_compare,
                          ssdeep_hash)
from .compare import compare_reports
from .diff import diff_binaries
from .extra import (FUNCTION_SCAN_LIMIT, SSDEEP_SUMMARY_LIMIT, cap_value,
                    collect_analysis_summary, collect_deep, collect_extra,
                    parse_extra_format, section_md5_hash)
from .formats import parse
from .formats_extra import detect_format_extra, list_archive
from .report import build_diff_report, build_report
from .scan import BUILTIN_SIGNATURES, SIGNATURES_VERSION, load_signatures, scan
from .structparse import load_definition, parse_struct, struct_size
from .yara_lite import YaraLiteError, match_rules, parse_yara_rules

_USE_COLOR = True
_QUIET = False
_VERBOSE = False
_LIMITS: dict = {}

# (name, synopsis, help) — single source for --help-adjacent surfaces:
# shell completions and the generated man page.
COMMANDS = [
    ("info", "info FILE", "format, sections, imports, mitigations, deep dive, hints"),
    ("strings", "strings FILE [-n N] [--category CAT] [--lang] [--encoded]",
     "extract ASCII + UTF-16LE strings"),
    ("entropy", "entropy FILE [--window N] [--csv]", "sliding-window Shannon entropy"),
    ("diff", "diff A B [--html out.html]", "diff two binaries (patch diffing)"),
    ("compare", "compare OLD.json NEW.json", "baseline-compare two info --json reports; exit 1 on regression"),
    ("scan", "scan FILE... [-p PATTERN] [-s sigs.json]", "hex signature scan (?? wildcards)"),
    ("yara", "yara RULES FILE...", "match YARA-lite rules (documented subset)"),
    ("xor", "xor FILE", "brute-force single-byte XOR key from strings"),
    ("struct", "struct FILE def.json [--offset 0x..]", "parse a struct definition at an offset"),
    ("report", "report FILE [-o out.html]", "write a self-contained HTML report"),
    ("hash", "hash FILE", "md5/sha1/sha256 + imphash/impfuzzy/ssdeep"),
    ("hexdump", "hexdump FILE [--offset] [--length]", "hex dump a region"),
    ("carve", "carve FILE [--types pe,elf,zip,...]",
     "list embedded files (PE/ELF/ZIP/gzip/PNG/PDF), listing only"),
    ("fuzzy", "fuzzy FILE [FILE2] [--diff]",
     "ssdeep fuzzy hash; compare two files (similarity 0-100)"),
    ("functions", "functions FILE [--arch x64|x86]",
     "heuristic x86/x64 function starts (prologue patterns, labelled)"),
    ("archive", "archive FILE", "list archive members (zip/tar/gzip; xz/7z/rar detected)"),
    ("completions", "completions {bash,zsh,fish}", "print shell completion script"),
    ("man", "man", "print the man page (roff)"),
]
_COMMAND_NAMES = [c[0] for c in COMMANDS]
_GLOBAL_OPTIONS = ["--json", "--no-color", "--quiet", "--verbose",
                   "--config", "--help", "--version"]


def _c(text: str, code: str) -> str:
    # Emit a private-use placeholder, not a raw ESC: _sanitize_terminal
    # strips every ESC sequence from the final text (untrusted names
    # may carry their own, including SGR) and only then expands these
    # placeholders back into bintriage's own colour codes.
    if not _USE_COLOR:
        return text
    return f"\ue000bintriage-sgr-{code}\ue001{text}\ue000bintriage-sgr-0\ue001"


_PLACEHOLDER_RE = re.compile(r"\ue000bintriage-sgr-([0-9;]+)\ue001")
_ESC_SEQ_RE = re.compile(
    r"\033(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\033]*(?:\x07|\033\\)|[@-Z\\-_])")


def _sanitize_terminal(text: str) -> str:
    """Strip terminal escape/control injection from untrusted text.

    Section/import/string names come from the analysed file and may
    carry ESC sequences (screen clearing, OSC hyperlinks/clipboard,
    title changes).  Everything control-like becomes U+FFFD, except
    bintriage's own colour placeholders (see _c).
    """
    text = _ESC_SEQ_RE.sub("\ufffd", text)
    text = "".join(
        ch if (ch in "\n\t" or 0x20 <= ord(ch) != 0x7F
               and not 0x80 <= ord(ch) <= 0x9F
               and ord(ch) not in (0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
                                   0x2066, 0x2067, 0x2068, 0x2069))
        else "\ufffd"
        for ch in text)
    return _PLACEHOLDER_RE.sub(lambda m: f"\033[{m.group(1)}m", text)


def _emit(payload, as_json: bool, text: str = "") -> None:
    if _QUIET:
        return
    # JSON output is safe as-is (json.dumps escapes control chars).
    print(json.dumps(payload, indent=2, default=str) if as_json
          else _sanitize_terminal(text))


def _verbose(message: str) -> None:
    if _VERBOSE:
        print(_sanitize_terminal(f"bintriage: {message}"), file=sys.stderr)


def _limit(name: str, default: int) -> int:
    value = _LIMITS.get(name, default)
    return value if isinstance(value, int) and value >= 0 else default


# ------------------------------------------------------------------ config
_CONFIG_BOOL_KEYS = ("json", "no_color", "quiet", "verbose")
_CONFIG_LIMIT_KEYS = ("ssdeep_bytes", "function_scan_bytes", "max_rows")


def _config_candidates(explicit: str | None) -> list[str]:
    if explicit:
        return [explicit]
    env = os.environ.get("BINTRIAGE_CONFIG") or os.environ.get("BINSCOPE_CONFIG")  # legacy name
    if env:
        return [env]
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return [os.path.join(os.getcwd(), ".bintriage.json"),
            os.path.join(xdg, "bintriage", "config.json"),
            # legacy pre-rename locations, read-only fallback
            os.path.join(os.getcwd(), ".binscope.json"),
            os.path.join(xdg, "binscope", "config.json")]


def load_config(explicit: str | None = None) -> tuple[dict, str | None]:
    """Load the first config file found; return ``(config, path|None)``.

    Search order: ``--config PATH``, ``$BINTRIAGE_CONFIG``
    (``$BINTRIAGE_NO_CONFIG=1`` disables discovery; an explicit
    ``--config`` still loads),
    ``./.bintriage.json``, ``$XDG_CONFIG_HOME/bintriage/config.json``
    (default ``~/.config/bintriage/config.json``).  An explicitly named
    file must exist.  Format (all keys optional)::

        {"json": false, "no_color": false, "quiet": false,
         "verbose": false,
         "limits": {"ssdeep_bytes": 2097152,
                    "function_scan_bytes": 2097152, "max_rows": 50}}

    ``limits`` caps the work/rows the info/report summary and the
    listing commands do by default.  Unknown keys are ignored;
    malformed JSON or wrong types raise ``ValueError`` (clean CLI
    error) rather than being silently half-applied.
    """
    if not explicit and (os.environ.get("BINTRIAGE_NO_CONFIG") or os.environ.get("BINSCOPE_NO_CONFIG")):
        return {}, None
    for path in _config_candidates(explicit):
        if not os.path.isfile(path):
            if explicit or os.environ.get("BINTRIAGE_CONFIG") or os.environ.get("BINSCOPE_CONFIG"):
                raise ValueError(f"config file not found: {path}")
            continue
        with open(path, encoding="utf-8") as fh:
            try:
                raw = json.load(fh)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid config {path}: {exc}") from None
        if not isinstance(raw, dict):
            raise ValueError(f"invalid config {path}: expected a JSON object")
        config: dict = {}
        for key in _CONFIG_BOOL_KEYS:
            value = raw.get(key, raw.get(key.replace("_", "-")))
            if value is not None:
                if not isinstance(value, bool):
                    raise ValueError(
                        f"invalid config {path}: {key!r} must be true/false")
                config[key] = value
        limits = raw.get("limits") or {}
        if not isinstance(limits, dict):
            raise ValueError(f"invalid config {path}: 'limits' must be an object")
        config["limits"] = {}
        for key in _CONFIG_LIMIT_KEYS:
            if key in limits:
                value = limits[key]
                if not isinstance(value, int) or isinstance(value, bool) \
                        or value < 0:
                    raise ValueError(
                        f"invalid config {path}: limits.{key} must be a "
                        f"non-negative integer")
                config["limits"][key] = value
        return config, path
    return {}, None


# Files at least this large are memory-mapped instead of read into RAM:
# peak memory then stays independent of file size (pages are evictable
# cache, not heap).  Every parser/analysis entry point accepts mmap
# (the v0.3 _as_bytes helpers return it unchanged; slicing yields
# bytes), so info/report/yara/carve/fuzzy/functions/archive mmap too.
# xor keeps a plain read: it copies the input per key anyway.
_MMAP_THRESHOLD = 1 << 20


def _read(path: str, *, mmap_ok: bool = False):
    if mmap_ok and os.path.getsize(path) >= _MMAP_THRESHOLD:
        with open(path, "rb") as fh:
            return mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
    with open(path, "rb") as fh:
        return fh.read()


def _read_window(path: str, offset: int, length: int) -> bytes:
    """Read only [offset, offset+length) of a file (hexdump/struct)."""
    with open(path, "rb") as fh:
        fh.seek(offset)
        return fh.read(length)


def _extra_lines(extra: dict) -> list[str]:
    """Human-readable summary of v0.2 deep-dive data for `info`."""
    lines = []
    if not extra:
        return lines
    res = extra.get("resources") or {}
    if res.get("entries"):
        types = sorted({str(e.get("type")) for e in res["entries"]})
        lines.append(f"  {_c('resources', '36')}   {len(res['entries'])} entries ({', '.join(types[:8])})")
    if res.get("version_info"):
        vi = res["version_info"]
        lines.append(f"  version     {vi.get('ProductName', '')} {vi.get('FileVersion', '')}".rstrip())
    if extra.get("rich_header"):
        lines.append(f"  rich header {len(extra['rich_header'].get('entries', []))} entries")
    if extra.get("tls_callbacks"):
        lines.append(f"  {_c('tls callbacks', '33')} {len(extra['tls_callbacks'])}")
    if extra.get("delay_imports"):
        libs = ", ".join(d["library"] for d in extra["delay_imports"][:8])
        lines.append(f"  delay imports {libs}")
    if extra.get("overlay"):
        ov = extra["overlay"]
        lines.append(f"  {_c('overlay', '33')}     {ov['size']:,} bytes at 0x{ov['offset']:x} "
                     f"(entropy {ov['entropy']:.2f})")
    notes = extra.get("notes") or {}
    if notes.get("build_id"):
        lines.append(f"  build-id    {notes['build_id']}")
    syms = extra.get("symbols") or {}
    if syms.get("total"):
        tables = ", ".join(str(t.get("name", t)) if isinstance(t, dict) else str(t)
                           for t in syms.get("tables", []))
        lines.append(f"  symbols     {syms['total']:,} ({tables})")
    rel = extra.get("relocations") or {}
    if rel.get("total"):
        lines.append(f"  relocations {rel['total']:,}")
    prop = extra.get("gnu_property") or {}
    if prop.get("features"):
        lines.append(f"  gnu property {', '.join(prop['features'][:6])}")
    lc = extra.get("load_commands") or {}
    cmds = lc.get("commands") or lc.get("load_commands") or []
    if cmds:
        lines.append(f"  load commands {len(cmds)}")
    sig = extra.get("code_signature") or {}
    if sig.get("present"):
        lines.append(f"  code signature present ({sig.get('size', 0):,} bytes)"
                     + (", entitlements" if sig.get("entitlements") else ""))
    return lines


def _deep_lines(deep: dict) -> list[str]:
    """Human-readable summary of v0.3 deep_extra data for `info`."""
    lines = []
    if not deep:
        return lines
    auth = deep.get("authenticode") or {}
    if auth.get("present"):
        lines.append(
            f"  authenticode certificate table present "
            f"({auth.get('certificate_count', 0)} cert(s), "
            f"{auth.get('size', 0):,} bytes; inventory only, "
            f"signature not validated)")
    debug = deep.get("debug") or {}
    if debug.get("present"):
        pdb = f" pdb={debug['pdb_path']}" if debug.get("pdb_path") else ""
        lines.append(f"  debug       {debug.get('count', 0)} entries{pdb}")
    bound = deep.get("bound_imports") or {}
    if bound.get("present"):
        mods = ", ".join(str(m.get("name", m)) if isinstance(m, dict) else str(m)
                         for m in bound.get("modules", [])[:8])
        lines.append(f"  bound imports {bound.get('count', 0)} ({mods})")
    load_cfg = deep.get("load_config") or {}
    if load_cfg.get("present"):
        flags = []
        if load_cfg.get("security_cookie_present"):
            flags.append("security-cookie")
        if load_cfg.get("cfg_instrumented"):
            flags.append("cfg")
        if load_cfg.get("seh_count"):
            flags.append(f"seh×{load_cfg['seh_count']}")
        flags.extend(load_cfg.get("guard_flag_names", [])[:4])
        lines.append(f"  load config {load_cfg.get('size', 0)} bytes"
                     + (f" ({', '.join(flags)})" if flags else ""))
    exc = deep.get("exception") or {}
    if exc.get("present"):
        lines.append(f"  exception   {exc.get('count', 0):,} .pdata entries")
    dyn = deep.get("dynamic") or {}
    if dyn.get("present"):
        needed = ", ".join(dyn.get("needed", [])[:8])
        if needed:
            lines.append(f"  needed      {needed}")
        if dyn.get("soname"):
            lines.append(f"  soname      {dyn['soname']}")
        for key in ("rpath", "runpath"):
            if dyn.get(key):
                lines.append(f"  {key:<11} {dyn[key]}")
        relro = (dyn.get("relro") or {}).get("level", "none")
        lines.append(f"  hardening   relro={relro} "
                     f"bind_now={'yes' if dyn.get('bind_now') else 'no'} "
                     f"hash={dyn.get('hash_style', 'none')}")
    vn = deep.get("version_needs") or {}
    if vn.get("present"):
        files = ", ".join(str(f.get("file", f)) if isinstance(f, dict) else str(f)
                          for f in vn.get("files", [])[:6])
        lines.append(f"  version needs {vn.get('count', 0)} ({files})")
    vd = deep.get("version_defs") or {}
    if vd.get("present"):
        lines.append(f"  version defs {vd.get('count', 0)}")
    ph = deep.get("program_headers") or {}
    if ph.get("count"):
        by = ", ".join(f"{k}×{v}" for k, v in list(ph.get("by_type", {}).items())[:6])
        lines.append(f"  program headers {ph['count']} ({by})")
    tls = deep.get("tls") or {}
    if tls.get("present"):
        lines.append(f"  tls segment {tls.get('file_size', 0):,} bytes "
                     f"(mem {tls.get('mem_size', 0):,})")
    core = deep.get("core") or {}
    if core.get("is_core"):
        lines.append(f"  core dump   {core.get('note_count', 0)} notes, "
                     f"{core.get('thread_count', 0)} thread(s)")
    return lines


def _format_extra_lines(fe: dict | None, dotnet: dict | None) -> list[str]:
    """Human-readable summary of v0.3 formats_extra data for `info`."""
    lines = []
    if dotnet and dotnet.get("is_dotnet"):
        meta = dotnet.get("metadata") or {}
        counts = dotnet.get("counts") or {}
        detail = meta.get("version", "")
        if counts:
            detail += (" " if detail else "") + ", ".join(
                f"{k}={v}" for k, v in counts.items())
        lines.append(f"  {_c('.NET assembly', '35')} (CLR{': ' + detail if detail else ''})")
    if not fe:
        return lines
    fmt = fe.get("format")
    if fe.get("error"):
        lines.append(f"  {_c('note', '33')}        {fe['error']}")
    if fmt == "wasm":
        counts = fe.get("counts") or {}
        lines.append("  wasm        " + " ".join(
            f"{k}={counts.get(k, 0)}" for k in
            ("types", "imports", "functions", "exports", "code_bodies")))
        for imp in fe.get("imports", [])[:10]:
            lines.append(f"    import {imp.get('module')}.{imp.get('name')} "
                         f"({imp.get('kind')})")
        for exp in fe.get("exports", [])[:10]:
            lines.append(f"    export {exp.get('name')} ({exp.get('kind')})")
    elif fmt == "java-class":
        lines.append(f"  class       {fe.get('this_class')} "
                     f"(Java {fe.get('java_version')}, "
                     f"super {fe.get('super_class')})")
        lines.append(f"  members     {fe.get('field_count', 0)} fields, "
                     f"{fe.get('method_count', 0)} methods")
    elif fmt == "dex":
        counts = fe.get("counts") or {}
        lines.append(f"  dex         version {fe.get('version')} " + " ".join(
            f"{k}={v}" for k, v in list(counts.items())[:6]))
    elif fmt in ("zip", "tar", "gzip", "xz", "7z", "rar"):
        if fe.get("member_count") is not None:
            lines.append(f"  archive     {fe['member_count']:,} member(s), "
                         f"{fe.get('total_uncompressed_size', 0):,} bytes "
                         f"uncompressed (listing only, nothing extracted)")
        for m in fe.get("members", [])[:10]:
            lines.append(f"    {m.get('name')} ({m.get('size', 0):,} bytes)")
        if fe.get("possible_zip_bomb"):
            lines.append(f"  {_c('warning', '33')}     compression ratio "
                         f"{fe.get('compression_ratio')} — possible zip bomb")
        if fe.get("note"):
            lines.append(f"  note        {fe['note']}")
    for warning in fe.get("warnings", [])[:5]:
        lines.append(f"  {_c('warning', '33')}     {warning}")
    return lines


def _analysis_lines(analysis: dict) -> list[str]:
    """Human-readable summary of v0.3 analysis data for `info`."""
    lines = []
    if not analysis:
        return lines
    hashes_ = analysis.get("hashes") or {}
    if hashes_.get("ssdeep"):
        lines.append(f"  ssdeep      {hashes_['ssdeep']}")
    if hashes_.get("impfuzzy"):
        lines.append(f"  impfuzzy    {hashes_['impfuzzy']}")
    if analysis.get("functions_scanned"):
        lines.append(f"  functions   {analysis.get('function_count', 0):,} "
                     f"candidate(s) (prologue heuristic, not a disassembler)")
    if analysis.get("encoded_strings"):
        lines.append(f"  encoded     {len(analysis['encoded_strings'])} "
                     f"base64/hex blob(s) decode to printable text "
                     f"(see `strings --encoded`)")
    embedded = analysis.get("embedded") or []
    if embedded:
        desc = ", ".join(f"{e['type']}@0x{e['offset']:x}" for e in embedded[:8])
        lines.append(f"  {_c('embedded', '33')}    {len(embedded)} carved "
                     f"candidate(s): {desc} (see `carve`)")
    for note in analysis.get("notes", []):
        lines.append(f"  note        {note}")
    return lines



_HINT_IDS = [
    ("imported functions", "few-imports-packed"), ("entropy", "high-entropy"),
    ("packed", "packing-heuristic"),
    ("UPX", "packer-marker"), ("writable", "writable-executable"),
    ("overlay", "overlay"), ("import", "import-anomaly"),
]
def _hint_details(hints):
    """Stable structured form of prose hints (schema 1.0 hint_details)."""
    out=[]
    for h in hints:
        hid=next((i for k,i in _HINT_IDS if k.lower() in h.lower()), "heuristic-note")
        out.append({"id": hid, "severity": "info", "message": h})
    return out

def _provenance():
    return {"tool": {"name": "bintriage", "version": __version__},
            "signatures_version": SIGNATURES_VERSION,
            "limits": {"max_rows": _limit("max_rows", 50)}}

def cmd_info(args) -> int:
    data = _read(args.file, mmap_ok=True)
    info = parse(data)
    # One overall-entropy pass, shared by hints/payload/summary line
    # (previously computed three times over the whole file).
    overall = entropy(data)
    fe = parse_extra_format(data, info)
    if fe and fe.get("format") == "java-class" \
            and info.get("format") == "macho":
        # CAFEBABE disambiguation (see extra.parse_extra_format).
        info = {**info, "format": "java-class", "arch": None,
                "bits": None, "sections": [], "imports": [],
                "exports": [], "mitigations": {}}
        info.pop("fat", None)
    hints = packing_hints(info, data, overall_entropy=overall)
    caps = capabilities(info)
    extra = collect_extra(data, info)
    deep = collect_deep(data, info)
    dotnet = fe if (fe and fe.get("is_dotnet")) else None
    format_extra = None if dotnet else fe
    analysis = collect_analysis_summary(
        data, info,
        ssdeep_limit=_limit("ssdeep_bytes", SSDEEP_SUMMARY_LIMIT),
        function_scan_limit=_limit("function_scan_bytes", FUNCTION_SCAN_LIMIT),
        max_rows=_limit("max_rows", 50))
    display_format = info.get("format", "unknown")
    if display_format == "unknown" and format_extra:
        display_format = format_extra.get("format", "unknown")
    payload = {"schema_version": "1.0", "kind": "info", **_provenance(), "hint_details": _hint_details(hints), "file": args.file, "size": len(data), "entropy": round(overall, 4),
               "hashes": hashes(data), "imphash": imphash(info),
               "hints": hints, "capabilities": caps, **info,
               "format": display_format,
               "extra": extra, "deep": deep,
               "format_extra": format_extra, "dotnet": dotnet,
               "analysis": analysis}
    lines = [f"{_c('bintriage', '35')} {args.file}",
             f"  format      {str(display_format).upper()}  arch={info.get('arch','-')}  "
             f"bits={info.get('bits','-')}  size={len(data):,}  entropy={overall:.2f}"]
    if info.get("error"):
        lines.append(f"  {_c('note', '33')}        {info['error']}")
    if info.get("mitigations"):
        mit = "  ".join(f"{k}={'yes' if v else 'no'}" for k, v in info["mitigations"].items()
                         if v is not None)
        lines.append(f"  mitigations {mit}")
    if info.get("sections"):
        lines.append(f"  {_c('sections', '36')}")
        for s in info["sections"]:
            e = s.get("entropy")
            lines.append(f"    {s['name']:<24} off=0x{s.get('offset',0):<8x} "
                         f"size={s.get('size',0):<9,} {s.get('flags',''):<4} "
                         f"{('entropy=' + format(e, '.2f')) if e is not None else ''}")
    elif format_extra and format_extra.get("format") == "wasm" \
            and format_extra.get("sections"):
        lines.append(f"  {_c('sections', '36')}")
        for s in format_extra["sections"]:
            lines.append(f"    {s.get('name',''):<24} off=0x{s.get('offset',0):<8x} "
                         f"size={s.get('size',0):<9,}")
    if info.get("imports"):
        lines.append(f"  {_c('imports', '36')}")
        for imp in info["imports"][:40]:
            lines.append(f"    {imp['library']} ({len(imp.get('functions', []))} functions)")
    if caps:
        lines.append(f"  {_c('capabilities', '36')}")
        for group, fns in caps.items():
            lines.append(f"    {group}: {', '.join(fns)}")
    lines.extend(_extra_lines(extra))
    lines.extend(_deep_lines(deep))
    lines.extend(_format_extra_lines(format_extra, dotnet))
    lines.extend(_analysis_lines(analysis))
    for hint in hints:
        lines.append(f"  {_c('hint', '33')} {hint}")
    lines.append(f"  sha256      {payload['hashes']['sha256']}")
    _emit(payload, args.json, "\n".join(lines))
    return 0


def _string_line(s: dict) -> str:
    return (f"0x{s['offset']:08x}  {s['encoding']:<7}  {s['value']}"
            + (f"   [{', '.join(s['categories'])}]" if s["categories"] else "")
            + (f"   <{s['language']['label']}>" if s.get("language") else ""))


def cmd_compare(args) -> int:
    with open(args.old, encoding="utf-8") as fh:
        old = json.load(fh)
    with open(args.new, encoding="utf-8") as fh:
        new = json.load(fh)
    result = compare_reports(old, new)
    payload = {"schema_version": "1.0", "kind": "compare", **_provenance(),
               "old": args.old, "new": args.new, **result}
    failed = result.get("verdict") == "fail"
    lines = [f"compare {args.old} -> {args.new}",
             f"  verdict {'FAIL' if failed else 'pass'}"]
    for reason in result.get("fail_reasons", []):
        lines.append(f"  fail    {reason}")
    for warning in result.get("warnings", []):
        lines.append(f"  warn    {warning}")
    _emit(payload, args.json, "\n".join(lines))
    return 1 if failed else 0


def cmd_strings(args) -> int:
    if args.limit < 0:
        raise ValueError("--limit must be non-negative")
    data = _read(args.file, mmap_ok=True)
    if args.encoded:
        results = find_encoded_strings(
            data, max_results=args.limit or _limit("max_rows", 50))
        lines = [f"0x{r['offset']:08x}  {r['encoding']:<7}  "
                 f"{'; '.join(r.get('decoded_strings', [])[:3])}"
                 for r in results]
        _emit(results, args.json, "\n".join(lines) or "no encoded strings found")
        return 0 if results else 1
    if args.json:
        # JSON needs the whole list; --limit still stops the scan early
        # when no category filter has to see every string first.
        strings = extract_strings(
            data, args.min,
            limit=args.limit if args.limit and not args.category else None)
        if args.lang:
            for st in strings:
                st["language"] = detect_string_language(st["value"])
        if args.category:
            strings = [s for s in strings
                       if any(args.category in c for c in s["categories"])]
        if args.limit:
            strings = strings[:args.limit]
        _emit(strings, True)
        return 0
    # Text mode streams: strings are printed as found, so memory is O(1)
    # in the number of strings and --limit stops the scan.  Each line is
    # sanitised exactly as _emit would sanitise the joined text.
    printed = 0
    for s in _iter_strings(data, args.min, True):
        if args.category and not any(args.category in c for c in s["categories"]):
            continue
        if args.lang:
            s["language"] = detect_string_language(s["value"])
        if not _QUIET:
            print(_sanitize_terminal(_string_line(s)))
        printed += 1
        if args.limit and printed >= args.limit:
            break
    if not printed and not _QUIET:
        print()
    return 0


def cmd_entropy(args) -> int:
    data = _read(args.file, mmap_ok=True)
    if args.csv:
        if not _QUIET:
            print(series_to_csv(entropy_series(data, args.window, args.step or None)), end="")
        return 0
    windows = entropy_windows(data, args.window)
    overall = entropy(data)
    payload = {"schema_version": "1.0", "kind": "entropy", **_provenance(), "file": args.file, "overall": round(overall, 4),
               "window": args.window, "windows": windows}
    lines = [f"overall entropy {overall:.4f} / 8.0  (window {args.window})"]
    for w in windows:
        bar = "#" * int(w["entropy"] / 8 * 40)
        lines.append(f"0x{w['offset']:08x}  {w['entropy']:.3f}  {_c(bar, '35')}")
    _emit(payload, args.json, "\n".join(lines))
    return 0


def _fuzzy_pair(data_a, info_a, data_b, info_b) -> dict | None:
    """ssdeep/impfuzzy similarity for diff, work-capped like info."""
    limit = _limit("ssdeep_bytes", SSDEEP_SUMMARY_LIMIT)
    if len(data_a) > limit or len(data_b) > limit:
        return None
    hash_a, hash_b = ssdeep_hash(data_a), ssdeep_hash(data_b)
    imp_a, imp_b = impfuzzy(info_a), impfuzzy(info_b)
    return {"ssdeep_a": hash_a, "ssdeep_b": hash_b,
            "ssdeep_similarity": ssdeep_compare(hash_a, hash_b),
            "impfuzzy_a": imp_a, "impfuzzy_b": imp_b,
            "impfuzzy_similarity": (impfuzzy_compare(imp_a, imp_b)
                                    if imp_a and imp_b else None)}


def cmd_diff(args) -> int:
    data_a = _read(args.file_a, mmap_ok=True)
    data_b = _read(args.file_b, mmap_ok=True)
    result = diff_binaries(data_a, data_b)
    result["fuzzy"] = _fuzzy_pair(data_a, parse(data_a),
                                  data_b, parse(data_b))
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(build_diff_report(
                data_a, os.path.basename(args.file_a),
                data_b, os.path.basename(args.file_b), result))
        result["html_report"] = args.html
    lines = [f"similarity  {result['similarity_percent']:.2f}%   "
             f"size {result['size_a']:,} -> {result['size_b']:,} ({result['size_delta']:+,})",
             f"changed     {result['changed_bytes']:,} bytes in {len(result['regions'])} region(s)"]
    if result["fuzzy"]:
        lines.append(f"fuzzy       ssdeep similarity "
                     f"{result['fuzzy']['ssdeep_similarity']}/100")
    for r in result["regions"][:50]:
        lines.append(f"  region 0x{r['start']:x}..0x{r['end']:x} ({r['length']} bytes)")
    for s in result["sections"]:
        if s["status"] != "same":
            lines.append(f"  section {s['name']}: {s['status']} "
                         f"{s['size_a']:,} -> {s['size_b']:,}")
    if result["strings_added"]:
        lines.append(f"  strings added ({len(result['strings_added'])}): "
                     + ", ".join(result["strings_added"][:10]))
    if result["strings_removed"]:
        lines.append(f"  strings removed ({len(result['strings_removed'])}): "
                     + ", ".join(result["strings_removed"][:10]))
    if result["imports_added"]:
        lines.append("  imports added: " + ", ".join(result["imports_added"]))
    if args.html:
        lines.append(f"html report written to {args.html}")
    _emit(result, args.json, "\n".join(lines))
    return 0 if result["identical"] else 1


def cmd_scan(args) -> int:
    sigs = load_signatures(args.signatures) if args.signatures else list(BUILTIN_SIGNATURES)
    if args.pattern:
        sigs = [{"name": "cli-pattern", "pattern": args.pattern}]
    all_hits = []
    lines = []
    for path in args.files:
        hits = scan(_read(path, mmap_ok=True), sigs, context=args.context)
        for h in hits:
            h["file"] = path
            lines.append(f"{path}  0x{h['offset']:08x}  {_c(h['name'], '36')}  {h['match_hex']}")
        all_hits.extend(hits)
    _emit(all_hits, args.json, "\n".join(lines) or "no matches")
    return 0 if all_hits else 1


def cmd_struct(args) -> int:
    definition = load_definition(args.definition)
    offset = int(args.offset, 0)
    if offset < 0:
        result = parse_struct(_read(args.file), definition, offset=offset)
    else:
        # Read only the struct's window, not the whole file.
        size = struct_size(definition)
        file_size = os.path.getsize(args.file)
        if offset + size > file_size:
            raise ValueError(f"struct of {size} bytes at offset {offset} "
                             f"exceeds file size {file_size}")
        result = parse_struct(_read_window(args.file, offset, size), definition)
        result["offset"] = offset
        for field in result["fields"]:
            field["offset"] += offset
    lines = [f"{result['name']} @ 0x{result['offset']:x} ({result['size']} bytes, {result['endian']})"]
    for f in result["fields"]:
        lines.append(f"  +0x{f['offset'] - result['offset']:<4x} {f['name']:<20} "
                     f"{f['type']:<12} {f['value']}")
    _emit(result, args.json, "\n".join(lines))
    return 0


def cmd_report(args) -> int:
    data = _read(args.file, mmap_ok=True)
    out = args.output or (os.path.splitext(os.path.basename(args.file))[0] + "-bintriage.html")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(build_report(
            data, os.path.basename(args.file),
            ssdeep_limit=_limit("ssdeep_bytes", SSDEEP_SUMMARY_LIMIT),
            function_scan_limit=_limit("function_scan_bytes",
                                       FUNCTION_SCAN_LIMIT),
            max_rows=_limit("max_rows", 50)))
    _emit({"report": out, "bytes": os.path.getsize(out)}, args.json,
          f"report written to {out}")
    return 0


def cmd_hash(args) -> int:
    data = _read(args.file, mmap_ok=True)
    info = parse(data)
    limit = _limit("ssdeep_bytes", SSDEEP_SUMMARY_LIMIT)
    payload = {"schema_version": "1.0", "kind": "hash", **_provenance(), "file": args.file, **hashes(data), "imphash": imphash(info),
               "impfuzzy": impfuzzy(info), "export_hash": export_hash(info),
               "section_hash": section_md5_hash(data, info),
               "ssdeep": ssdeep_hash(data) if len(data) <= limit else None}
    if payload["ssdeep"] is None:
        payload["ssdeep_note"] = (f"skipped over {limit:,} bytes in hash; "
                                  f"run `bintriage fuzzy FILE`")
    _emit(payload, args.json,
          "\n".join(f"{k:<12} {v}" for k, v in payload.items()
                    if k not in ("file", "schema_version", "kind", "tool", "signatures_version", "limits") and v))
    return 0


def cmd_hexdump(args) -> int:
    offset, length = int(args.offset, 0), int(args.length, 0)
    if offset < 0 or length < 0:
        raise ValueError(
            f"offset/length must be non-negative, got {offset}/{length}")
    # Read only the requested window, not the whole file.
    chunk = _read_window(args.file, offset, length)
    _emit({"offset": offset, "hex": chunk.hex(" ")},
          args.json, hexdump(chunk, 0, length, base_offset=offset))
    return 0


def cmd_yara(args) -> int:
    with open(args.rules, encoding="utf-8", errors="replace") as fh:
        rules = parse_yara_rules(fh.read())
    all_results, lines = [], []
    for path in args.files:
        for r in match_rules(rules, _read(path, mmap_ok=True)):
            r = {"file": path, **r}
            all_results.append(r)
            if r["matched"]:
                hits = ", ".join(f"{m['id']}@{','.join(hex(o) for o in m['offsets'][:5])}"
                                 for m in r["matched_strings"])
                lines.append(f"{path}  {_c('MATCH', '32')}  {r['name']}  {hits}")
    _emit(all_results, args.json, "\n".join(lines) or "no matches")
    return 0 if any(r["matched"] for r in all_results) else 1


def cmd_xor(args) -> int:
    results = xor_bruteforce(_read(args.file), min_len=args.min, top_n=args.top)
    lines = [f"key 0x{r['key']:02x} ({r['key']})  score={r['score']:.2f}  "
             f"strings={r['string_count']}  e.g. {'; '.join(r['sample_strings'][:3])}"
             for r in results]
    _emit(results, args.json, "\n".join(lines) or "no candidates")
    return 0


def cmd_carve(args) -> int:
    if args.limit < 0:
        raise ValueError("--limit must be non-negative")
    types = [t.strip().lower() for t in args.types.split(",") if t.strip()] \
        if args.types else None
    results = carve_embedded(
        _read(args.file, mmap_ok=True),
        max_results=args.limit or _limit("max_rows", 256),
        include_offset_zero=args.include_offset_zero, types=types)
    payload = {"schema_version": "1.0", "kind": "carve", **_provenance(), "file": args.file, "count": len(results),
               "embedded": results,
               "note": "listing only; nothing extracted to disk"}
    lines = [f"0x{r['offset']:08x}  {r['type']:<6}  "
             f"size~{r['size_estimate']:,}  confidence={r['confidence']}"
             for r in results]
    _emit(payload, args.json,
          "\n".join(lines) or "no embedded files found")
    return 0 if results else 1


def _fuzzy_one(path: str, data, info: dict) -> dict:
    fmt = info.get("format")
    if fmt in (None, "unknown"):
        fmt = detect_format_extra(data) or fmt
    return {"file": path, "size": len(data), "format": fmt,
            "ssdeep": ssdeep_hash(data), "impfuzzy": impfuzzy(info),
            "export_hash": export_hash(info),
            "section_hash": section_md5_hash(data, info),
            "tlsh": None, "tlsh_supported": False}


def cmd_fuzzy(args) -> int:
    if len(args.files) > 2:
        raise ValueError("fuzzy takes one file, or two files to compare")
    datas = [_read(p, mmap_ok=True) for p in args.files]
    infos = [parse(d) for d in datas]
    ones = [_fuzzy_one(p, d, i) for p, d, i in zip(args.files, datas, infos)]
    note = ("ssdeep-format hash (compatible-ish; not verified "
            "byte-for-byte against libfuzzy); TLSH not implemented")
    if len(ones) == 1:
        payload = {**ones[0], "note": note}
        lines = [f"{k:<12} {v}" for k, v in ones[0].items()
                 if k not in ("file", "tlsh") and v is not None]
        lines.append(f"note         {note}")
        _emit(payload, args.json, "\n".join(lines))
        return 0
    payload = {"a": ones[0], "b": ones[1],
               "ssdeep_similarity": ssdeep_compare(ones[0]["ssdeep"],
                                                   ones[1]["ssdeep"]),
               "impfuzzy_similarity": (
                   impfuzzy_compare(ones[0]["impfuzzy"], ones[1]["impfuzzy"])
                   if ones[0]["impfuzzy"] and ones[1]["impfuzzy"] else None),
               "note": note}
    lines = [f"a            {args.files[0]}",
             f"  ssdeep     {ones[0]['ssdeep']}",
             f"b            {args.files[1]}",
             f"  ssdeep     {ones[1]['ssdeep']}",
             f"similarity   {payload['ssdeep_similarity']}/100 (ssdeep)"]
    if payload["impfuzzy_similarity"] is not None:
        lines.append(f"impfuzzy     {payload['impfuzzy_similarity']}/100")
    if args.diff:
        arch = "x86" if infos[0].get("bits") == 32 else "x64"
        fd = fuzzy_diff(datas[0], datas[1], arch=arch)
        rows = _limit("max_rows", 50)
        payload["function_diff"] = cap_value(fd, max_list=rows)
        summary = fd["summary"]
        lines.append(
            f"functions    heuristic diff: {summary['matched']} matched, "
            f"{summary['changed']} changed, {summary['added']} added, "
            f"{summary['removed']} removed "
            f"(similarity {summary['similarity']})")
    _emit(payload, args.json, "\n".join(lines))
    return 0


def cmd_functions(args) -> int:
    if args.limit < 0:
        raise ValueError("--limit must be non-negative")
    data = _read(args.file, mmap_ok=True)
    info = parse(data)
    limit = args.limit or _limit("max_rows", 100)
    arch = args.arch
    if arch is None:
        arch = "x86" if info.get("bits") == 32 else "x64"
    if info.get("sections"):
        found = find_functions_in_info(
            data, info, arch=arch, max_results=max(limit, 10000),
            min_confidence=args.min_confidence)
        scope = "executable sections"
    else:
        found = find_functions(data, arch=arch,
                               max_results=max(limit, 10000),
                               min_confidence=args.min_confidence)
        scope = "whole file (no sections parsed)"
    payload = {"schema_version": "1.0", "kind": "functions", **_provenance(), "file": args.file, "arch": arch, "scope": scope,
               "heuristic": True,
               "note": "prologue-pattern heuristic, not a disassembler; "
                       "confidence is a rough ranking, size_estimate is "
                       "distance to the next candidate",
               "count": len(found), "functions": found[:limit]}
    lines = [f"{len(found):,} function candidate(s) in {scope} "
             f"(heuristic prologue scan, arch={arch})"]
    for fn in found[:limit]:
        lines.append(f"0x{fn['offset']:08x}  conf={fn['confidence']:.2f}  "
                     f"size~{fn['size_estimate']:,}  {fn['pattern']}")
    _emit(payload, args.json, "\n".join(lines))
    return 0 if found else 1


def cmd_archive(args) -> int:
    if args.limit < 0:
        raise ValueError("--limit must be non-negative")
    result = list_archive(_read(args.file, mmap_ok=True))
    limit = args.limit or _limit("max_rows", 500)
    payload = {"schema_version": "1.0", "kind": "archive", **_provenance(), "file": args.file, **cap_value(result, max_list=limit)}
    if result.get("error") and result.get("format") == "unknown":
        if args.json:
            _emit(payload, True)
            return 2
        raise ValueError(result["error"])
    lines = [f"{str(result.get('format')).upper()} archive {args.file}"]
    if result.get("member_count") is not None:
        lines.append(f"  {result['member_count']:,} member(s), "
                     f"{result.get('total_uncompressed_size', 0):,} bytes "
                     f"uncompressed (listing only, nothing extracted)")
    for m in result.get("members", [])[:limit]:
        lines.append(f"  {m.get('name')}  {m.get('size', 0):,} bytes"
                     + (f"  ({m['method']})" if m.get("method") else ""))
    if result.get("possible_zip_bomb"):
        lines.append(f"  {_c('warning', '33')} compression ratio "
                     f"{result.get('compression_ratio')} — possible zip bomb")
    if result.get("note"):
        lines.append(f"  note: {result['note']}")
    _emit(payload, args.json, "\n".join(lines))
    return 0


# ------------------------------------------------------- completions / man
def _completions(shell: str) -> str:
    commands = " ".join(_COMMAND_NAMES)
    options = " ".join(_GLOBAL_OPTIONS)
    if shell == "bash":
        return f"""# bintriage bash completion — generated by `bintriage completions bash`
_bintriage() {{
    local cur prev words cword
    _init_completion -n : 2>/dev/null || {{
        cur="${{COMP_WORDS[COMP_CWORD]}}"
        prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    }}
    if [[ $COMP_CWORD -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "{commands} {options}" -- "$cur") )
        return
    fi
    case "${{COMP_WORDS[1]}}" in
        completions) COMPREPLY=( $(compgen -W "bash zsh fish" -- "$cur") ) ;;
        functions)   COMPREPLY=( $(compgen -W "--arch --limit --min-confidence {options}" -- "$cur") )
                     [[ $prev == --arch ]] && COMPREPLY=( $(compgen -W "x64 x86" -- "$cur") ) ;;
        diff)        COMPREPLY=( $(compgen -W "--html {options}" -- "$cur") ) ;;
        strings)     COMPREPLY=( $(compgen -W "-n --min --category --limit --lang --encoded {options}" -- "$cur") ) ;;
        scan)        COMPREPLY=( $(compgen -W "-p --pattern -s --signatures --context {options}" -- "$cur") ) ;;
        carve)       COMPREPLY=( $(compgen -W "--types --limit --include-offset-zero {options}" -- "$cur") ) ;;
        fuzzy)       COMPREPLY=( $(compgen -W "--diff {options}" -- "$cur") ) ;;
        *)           COMPREPLY=( $(compgen -W "{options}" -- "$cur") ) ;;
    esac
    # Fall back to filename completion for file arguments.
    if [[ $cur != -* ]]; then
        COMPREPLY+=( $(compgen -f -- "$cur") )
    fi
}}
complete -F _bintriage bintriage
"""
    if shell == "zsh":
        cmd_lines = "\n".join(
            f"        '{name}:{help_text}'" for name, _syn, help_text in COMMANDS)
        return f"""#compdef bintriage
# bintriage zsh completion — generated by `bintriage completions zsh`
_bintriage() {{
    local -a commands
    commands=(
{cmd_lines}
    )
    _arguments -C \\
        '--json[JSON output]' \\
        '--no-color[disable coloured output]' \\
        '--quiet[suppress stdout summary]' \\
        '--verbose[diagnostics to stderr]' \\
        '--config[config file path]:file:_files' \\
        '--version[print version]' \\
        '1:command:->cmd' \\
        '*::arg:_files'
    case $state in
        cmd) _describe 'bintriage command' commands ;;
    esac
}}
_bintriage "$@"
"""
    # fish
    lines = ["# bintriage fish completion — generated by `bintriage completions fish`",
             "complete -c bintriage -f"]
    for name, _syn, help_text in COMMANDS:
        lines.append(f"complete -c bintriage -n '__fish_use_subcommand' "
                     f"-a {name} -d '{help_text}'")
    for opt, desc in [("json", "JSON output"), ("no-color", "disable colour"),
                      ("quiet", "suppress stdout summary"),
                      ("verbose", "diagnostics to stderr"),
                      ("config", "config file path"),
                      ("version", "print version"), ("help", "show help")]:
        lines.append(f"complete -c bintriage -l {opt} -d '{desc}'")
    lines.append("complete -c bintriage -n '__fish_seen_subcommand_from completions' "
                 "-a 'bash zsh fish'")
    lines.append("complete -c bintriage -n '__fish_seen_subcommand_from functions' "
                 "-l arch -a 'x64 x86' -d 'architecture'")
    lines.append("complete -c bintriage -n '__fish_seen_subcommand_from diff' "
                 "-l html -d 'write HTML diff report' -r")
    lines.append("complete -c bintriage -n '__fish_seen_subcommand_from strings' "
                 "-l encoded -d 'decoded base64/hex blobs'")
    lines.append("complete -c bintriage -n '__fish_seen_subcommand_from fuzzy' "
                 "-l diff -d 'function-level fuzzy diff'")
    return "\n".join(lines) + "\n"


def cmd_completions(args) -> int:
    script = _completions(args.shell)
    # The script is the product: --quiet and a config-file json default
    # must not suppress/wrap it; only an explicit --json wraps.
    if getattr(args, "_json_explicit", False):
        print(json.dumps({"shell": args.shell, "script": script}, indent=2))
    else:
        print(script, end="")
    return 0


def _man_page() -> str:
    def esc(text: str) -> str:
        return text.replace("\\", "\\e").replace("-", "\\-")
    synopsis = "\n".join(f".br\n.B bintriage {esc(syn)}"
                         for _n, syn, _h in COMMANDS)
    command_docs = "\n".join(
        f".TP\n.B {esc(syn)}\n{esc(help_text)}."
        for _n, syn, help_text in COMMANDS)
    return f""".TH BINTRIAGE 1 "" "bintriage {__version__}" "User Commands"
.SH NAME
bintriage \\- triage any binary in seconds (zero dependencies)
.SH SYNOPSIS
.B bintriage
[\\-\\-no\\-color] [\\-\\-quiet] [\\-\\-verbose] [\\-\\-config PATH]
.I command
[options]
{synopsis}
.SH DESCRIPTION
bintriage parses PE/ELF/Mach\\-O binaries, WebAssembly, Java .class,
Android DEX, .NET assemblies and archives (zip/tar/gzip listing;
xz/7z/rar detection) with pure\\-Python parsers, and reports entropy,
categorised strings, imports/capabilities, mitigations, deep\\-dive
details (PE Authenticode inventory/debug/bound imports/load config/
exception directory; ELF dynamic tags/version needs+defs/program
headers/TLS/core notes), fuzzy hashes, heuristic function starts,
embedded\\-file carving, signature/YARA\\-lite matching, binary diffing
and self\\-contained HTML reports.  Nothing is executed and archives
are listed, never extracted.
.PP
Honesty notes: function finding is a prologue\\-pattern heuristic, not
a disassembler.  The ssdeep\\-format hash is compatible\\-ish (not
verified byte\\-for\\-byte against libfuzzy); TLSH is not implemented.
Authenticode support is a certificate\\-table inventory only \\- no
signature or chain validation.  YARA\\-lite is a documented subset.
.SH COMMANDS
{command_docs}
.SH OPTIONS
.TP
.B \\-\\-json
JSON output (accepted by every command).
.TP
.B \\-\\-no\\-color
Disable coloured output (also honoured: NO_COLOR environment variable).
.TP
.B \\-\\-quiet
Suppress the stdout summary; the exit code still reports the result.
Does not suppress completions/man output or errors.
.TP
.B \\-\\-verbose
Print diagnostics (config file, limits) to stderr.
.TP
.B \\-\\-config PATH
Config file to load instead of searching (see CONFIGURATION).
.TP
.B \\-\\-version
Print version and exit.
.SH CONFIGURATION
The first file found wins: \\-\\-config PATH, $BINTRIAGE_CONFIG,
./.bintriage.json, then $XDG_CONFIG_HOME/bintriage/config.json
(default ~/.config/bintriage/config.json).  All keys are optional;
command\\-line flags override the file:
.PP
.nf
{{"json": false, "no_color": false, "quiet": false, "verbose": false,
 "limits": {{"ssdeep_bytes": 2097152,
            "function_scan_bytes": 2097152, "max_rows": 50}}}}
.fi
.PP
limits cap the summary work/rows in info/report and the default row
count of listing commands.  In particular, ssdeep and the function
heuristic are skipped in the info/report summary above their byte
caps (with a note); the fuzzy/functions commands always do full work.
.SH EXIT STATUS
.TP
.B 0
Success (diff: identical; scan/yara: at least one match;
carve/functions/strings \\-\\-encoded: at least one result).
.TP
.B 1
diff: files differ; scan/yara: no matches; carve/functions: nothing found.
.TP
.B 2
Usage, file or config errors.
.SH EXAMPLES
.nf
bintriage info game.exe
bintriage report game.exe            # game\\-bintriage.html
bintriage diff old.dll new.dll \\-\\-html diff.html
bintriage carve firmware.bin
bintriage fuzzy old.exe new.exe \\-\\-diff
bintriage archive bundle.zip
bintriage completions bash > ~/.local/share/bash\\-completion/completions/bintriage
.fi
.SH SEE ALSO
Full documentation ships in the repository: README.md, docs/usage.md,
docs/formats.md, docs/signatures.md.
"""


def cmd_man(args) -> int:
    page = _man_page()
    if getattr(args, "_json_explicit", False):
        print(json.dumps({"man": page}, indent=2))
    else:
        print(page, end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bintriage",
        description="Triage any binary in seconds — PE/ELF/Mach-O/WASM/Java/"
                    "DEX/.NET/archive parsing, entropy, strings, diffing, "
                    "signature scanning, carving, fuzzy hashing, HTML "
                    "reports. Zero dependencies.")
    p.add_argument("--version", action="version", version=f"bintriage {__version__}")
    p.add_argument("--no-color", action="store_true", help="disable coloured output")
    p.add_argument("--quiet", action="store_true",
                   help="suppress stdout summary (exit code still reports result)")
    p.add_argument("--verbose", action="store_true",
                   help="diagnostics to stderr")
    p.add_argument("--config", help="config file path (default: search "
                                     ".bintriage.json, ~/.config/bintriage/config.json)")
    sub = p.add_subparsers(dest="command", required=True)

    # Common per-command options.  default=SUPPRESS so a value given
    # before the subcommand is not overwritten by the subparser.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true",
                        default=argparse.SUPPRESS, help="JSON output")
    common.add_argument("--no-color", action="store_true",
                        default=argparse.SUPPRESS,
                        help="disable coloured output")
    common.add_argument("--quiet", action="store_true",
                        default=argparse.SUPPRESS, help="suppress stdout summary")
    common.add_argument("--verbose", action="store_true",
                        default=argparse.SUPPRESS, help="diagnostics to stderr")
    common.add_argument("--config", default=argparse.SUPPRESS,
                        help="config file path")

    def add(name, fn, help_text):
        sp = sub.add_parser(name, help=help_text, parents=[common])
        sp.set_defaults(fn=fn)
        return sp

    help_by_name = {name: h for name, _s, h in COMMANDS}
    add("info", cmd_info, help_by_name["info"]).add_argument("file")
    sp = add("strings", cmd_strings, help_by_name["strings"])
    sp.add_argument("file"); sp.add_argument("-n", "--min", type=int, default=4)
    sp.add_argument("--category", help="only strings in this category (url, ipv4, api, ...)")
    sp.add_argument("--limit", type=int, default=0)
    sp.add_argument("--lang", action="store_true", help="add language/script heuristic label")
    sp.add_argument("--encoded", action="store_true",
                    help="list base64/hex blobs that decode to printable text")
    sp = add("entropy", cmd_entropy, help_by_name["entropy"])
    sp.add_argument("file"); sp.add_argument("--window", type=int, default=1024)
    sp.add_argument("--step", type=int, default=0, help="step for --csv series (default: window)")
    sp.add_argument("--csv", action="store_true", help="export entropy series as CSV")
    sp = add("diff", cmd_diff, help_by_name["diff"])
    sp.add_argument("file_a"); sp.add_argument("file_b")
    sp.add_argument("--html", metavar="OUT.html",
                    help="also write a self-contained HTML diff report")
    sp = add("compare", cmd_compare, help_by_name["compare"])
    sp.add_argument("old"); sp.add_argument("new")
    sp = add("scan", cmd_scan, help_by_name["scan"])
    sp.add_argument("files", nargs="+")
    sp.add_argument("-s", "--signatures", help="JSON signature file (default: built-in set)")
    sp.add_argument("-p", "--pattern", help="single pattern, e.g. '4D 5A ?? ?F'")
    sp.add_argument("--context", type=int, default=16)
    sp = add("yara", cmd_yara, help_by_name["yara"])
    sp.add_argument("rules", help="YARA rule file"); sp.add_argument("files", nargs="+")
    sp = add("xor", cmd_xor, help_by_name["xor"])
    sp.add_argument("file"); sp.add_argument("-n", "--min", type=int, default=4)
    sp.add_argument("--top", type=int, default=10)
    sp = add("struct", cmd_struct, help_by_name["struct"])
    sp.add_argument("file"); sp.add_argument("definition")
    sp.add_argument("--offset", default="0", help="offset (decimal or 0x..)")
    sp = add("report", cmd_report, help_by_name["report"])
    sp.add_argument("file"); sp.add_argument("-o", "--output")
    add("hash", cmd_hash, help_by_name["hash"]).add_argument("file")
    sp = add("hexdump", cmd_hexdump, help_by_name["hexdump"])
    sp.add_argument("file"); sp.add_argument("--offset", default="0")
    sp.add_argument("--length", default="256")
    sp = add("carve", cmd_carve, help_by_name["carve"])
    sp.add_argument("file")
    sp.add_argument("--types", help="comma-separated subset: pe,elf,zip,gzip,png,pdf")
    sp.add_argument("--limit", type=int, default=0)
    sp.add_argument("--include-offset-zero", action="store_true",
                    help="include a validated file at offset 0 (the file itself)")
    sp = add("fuzzy", cmd_fuzzy, help_by_name["fuzzy"])
    sp.add_argument("files", nargs="+", metavar="FILE")
    sp.add_argument("--diff", action="store_true",
                    help="two files: add heuristic function-level fuzzy diff")
    sp = add("functions", cmd_functions, help_by_name["functions"])
    sp.add_argument("file")
    sp.add_argument("--arch", choices=["x64", "x86"],
                    help="default: from file header, else x64")
    sp.add_argument("--limit", type=int, default=0, help="rows shown (default: config max_rows or 100)")
    sp.add_argument("--min-confidence", type=float, default=0.0)
    sp = add("archive", cmd_archive, help_by_name["archive"])
    sp.add_argument("file")
    sp.add_argument("--limit", type=int, default=0, help="members shown (default: config max_rows or 500)")
    sp = add("completions", cmd_completions, help_by_name["completions"])
    sp.add_argument("shell", choices=["bash", "zsh", "fish"])
    add("man", cmd_man, help_by_name["man"])
    return p


def main(argv: list[str] | None = None) -> int:
    global _USE_COLOR, _QUIET, _VERBOSE, _LIMITS
    args = build_parser().parse_args(argv)
    args._json_explicit = bool(getattr(args, "json", False))
    try:
        config, config_path = load_config(getattr(args, "config", None))
    except (ValueError, OSError) as exc:
        print(_sanitize_terminal(f"bintriage: {exc}"), file=sys.stderr)
        return 2
    # Precedence: explicit CLI flag > config file > built-in default.
    args.json = args._json_explicit or bool(config.get("json"))
    no_color = bool(getattr(args, "no_color", False)) or bool(config.get("no_color"))
    _QUIET = bool(getattr(args, "quiet", False)) or bool(config.get("quiet"))
    _VERBOSE = bool(getattr(args, "verbose", False)) or bool(config.get("verbose"))
    _LIMITS = dict(config.get("limits") or {})
    _USE_COLOR = not no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    _verbose(f"command={args.command} config={config_path or 'none'} "
             f"limits={_LIMITS or 'defaults'}")
    try:
        return args.fn(args)
    except BrokenPipeError:
        return 1
    except FileNotFoundError as exc:
        print(_sanitize_terminal(f"bintriage: no such file: {exc.filename}"),
              file=sys.stderr)
        return 2
    except OSError as exc:  # directory, permission, ...
        print(_sanitize_terminal(
            f"bintriage: {exc.strerror or exc}: {exc.filename or ''}"),
            file=sys.stderr)
        return 2
    except (ValueError, KeyError, RecursionError) as exc:
        # includes YaraLiteError
        print(_sanitize_terminal(f"bintriage: {exc}"), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
