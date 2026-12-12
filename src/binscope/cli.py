"""binscope CLI: info | strings | entropy | diff | scan | struct | report | hash."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .analysis import (capabilities, entropy, entropy_windows, extract_strings,
                       hashes, hexdump, imphash, packing_hints)
from .diff import diff_binaries
from .formats import parse
from .report import build_report
from .scan import BUILTIN_SIGNATURES, load_signatures, scan
from .structparse import load_definition, parse_struct

_USE_COLOR = True


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


def _emit(payload, as_json: bool, text: str = "") -> None:
    print(json.dumps(payload, indent=2, default=str) if as_json else text)


def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def cmd_info(args) -> int:
    data = _read(args.file)
    info = parse(data)
    hints = packing_hints(info, data)
    caps = capabilities(info)
    payload = {"file": args.file, "size": len(data), "entropy": round(entropy(data), 4),
               "hashes": hashes(data), "imphash": imphash(info),
               "hints": hints, "capabilities": caps, **info}
    lines = [f"{_c('binscope', '35')} {args.file}",
             f"  format      {str(info.get('format')).upper()}  arch={info.get('arch','-')}  "
             f"bits={info.get('bits','-')}  size={len(data):,}  entropy={entropy(data):.2f}"]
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
    if info.get("imports"):
        lines.append(f"  {_c('imports', '36')}")
        for imp in info["imports"][:40]:
            lines.append(f"    {imp['library']} ({len(imp.get('functions', []))} functions)")
    if caps:
        lines.append(f"  {_c('capabilities', '36')}")
        for group, fns in caps.items():
            lines.append(f"    {group}: {', '.join(fns)}")
    for hint in hints:
        lines.append(f"  {_c('hint', '33')} {hint}")
    lines.append(f"  sha256      {payload['hashes']['sha256']}")
    _emit(payload, args.json, "\n".join(lines))
    return 0


def cmd_strings(args) -> int:
    data = _read(args.file)
    strings = extract_strings(data, args.min)
    if args.category:
        strings = [s for s in strings if any(args.category in c for c in s["categories"])]
    if args.limit:
        strings = strings[:args.limit]
    text = "\n".join(f"0x{s['offset']:08x}  {s['encoding']:<7}  {s['value']}"
                     + (f"   [{', '.join(s['categories'])}]" if s["categories"] else "")
                     for s in strings)
    _emit(strings, args.json, text)
    return 0


def cmd_entropy(args) -> int:
    data = _read(args.file)
    windows = entropy_windows(data, args.window)
    payload = {"file": args.file, "overall": round(entropy(data), 4),
               "window": args.window, "windows": windows}
    lines = [f"overall entropy {entropy(data):.4f} / 8.0  (window {args.window})"]
    for w in windows:
        bar = "#" * int(w["entropy"] / 8 * 40)
        lines.append(f"0x{w['offset']:08x}  {w['entropy']:.3f}  {_c(bar, '35')}")
    _emit(payload, args.json, "\n".join(lines))
    return 0


def cmd_diff(args) -> int:
    result = diff_binaries(_read(args.file_a), _read(args.file_b))
    lines = [f"similarity  {result['similarity_percent']:.2f}%   "
             f"size {result['size_a']:,} -> {result['size_b']:,} ({result['size_delta']:+,})",
             f"changed     {result['changed_bytes']:,} bytes in {len(result['regions'])} region(s)"]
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
    _emit(result, args.json, "\n".join(lines))
    return 0 if result["identical"] else 1


def cmd_scan(args) -> int:
    sigs = load_signatures(args.signatures) if args.signatures else list(BUILTIN_SIGNATURES)
    if args.pattern:
        sigs = [{"name": "cli-pattern", "pattern": args.pattern}]
    all_hits = []
    lines = []
    for path in args.files:
        hits = scan(_read(path), sigs, context=args.context)
        for h in hits:
            h["file"] = path
            lines.append(f"{path}  0x{h['offset']:08x}  {_c(h['name'], '36')}  {h['match_hex']}")
        all_hits.extend(hits)
    _emit(all_hits, args.json, "\n".join(lines) or "no matches")
    return 0 if all_hits else 1


def cmd_struct(args) -> int:
    definition = load_definition(args.definition)
    result = parse_struct(_read(args.file), definition, offset=int(args.offset, 0))
    lines = [f"{result['name']} @ 0x{result['offset']:x} ({result['size']} bytes, {result['endian']})"]
    for f in result["fields"]:
        lines.append(f"  +0x{f['offset'] - result['offset']:<4x} {f['name']:<20} "
                     f"{f['type']:<12} {f['value']}")
    _emit(result, args.json, "\n".join(lines))
    return 0


def cmd_report(args) -> int:
    data = _read(args.file)
    out = args.output or (os.path.splitext(os.path.basename(args.file))[0] + "-binscope.html")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(build_report(data, os.path.basename(args.file)))
    _emit({"report": out, "bytes": os.path.getsize(out)}, args.json,
          f"report written to {out}")
    return 0


def cmd_hash(args) -> int:
    data = _read(args.file)
    payload = {"file": args.file, **hashes(data), "imphash": imphash(parse(data))}
    _emit(payload, args.json,
          "\n".join(f"{k:<8} {v}" for k, v in payload.items() if k != "file" and v))
    return 0


def cmd_hexdump(args) -> int:
    data = _read(args.file)
    offset, length = int(args.offset, 0), int(args.length, 0)
    _emit({"offset": offset, "hex": data[offset:offset + length].hex(" ")},
          args.json, hexdump(data, offset, length))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="binscope",
        description="Triage any binary in seconds — PE/ELF/Mach-O parsing, entropy, "
                    "strings, diffing, signature scanning, HTML reports. Zero dependencies.")
    p.add_argument("--version", action="version", version=f"binscope {__version__}")
    p.add_argument("--no-color", action="store_true", help="disable coloured output")
    sub = p.add_subparsers(dest="command", required=True)

    def add(name, fn, help_text):
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument("--json", action="store_true", help="JSON output")
        sp.set_defaults(fn=fn)
        return sp

    add("info", cmd_info, "format, sections, imports, mitigations, hints").add_argument("file")
    sp = add("strings", cmd_strings, "extract ASCII + UTF-16LE strings")
    sp.add_argument("file"); sp.add_argument("-n", "--min", type=int, default=4)
    sp.add_argument("--category", help="only strings in this category (url, ipv4, api, ...)")
    sp.add_argument("--limit", type=int, default=0)
    sp = add("entropy", cmd_entropy, "sliding-window Shannon entropy")
    sp.add_argument("file"); sp.add_argument("--window", type=int, default=1024)
    sp = add("diff", cmd_diff, "diff two binaries (patch diffing)")
    sp.add_argument("file_a"); sp.add_argument("file_b")
    sp = add("scan", cmd_scan, "hex signature scan (?? wildcards)")
    sp.add_argument("files", nargs="+")
    sp.add_argument("-s", "--signatures", help="JSON signature file (default: built-in set)")
    sp.add_argument("-p", "--pattern", help="single pattern, e.g. '4D 5A ?? ?F'")
    sp.add_argument("--context", type=int, default=16)
    sp = add("struct", cmd_struct, "parse a struct definition at an offset")
    sp.add_argument("file"); sp.add_argument("definition")
    sp.add_argument("--offset", default="0", help="offset (decimal or 0x..)")
    sp = add("report", cmd_report, "write a self-contained HTML report")
    sp.add_argument("file"); sp.add_argument("-o", "--output")
    add("hash", cmd_hash, "md5/sha1/sha256 + imphash").add_argument("file")
    sp = add("hexdump", cmd_hexdump, "hex dump a region")
    sp.add_argument("file"); sp.add_argument("--offset", default="0")
    sp.add_argument("--length", default="256")
    return p


def main(argv: list[str] | None = None) -> int:
    global _USE_COLOR
    args = build_parser().parse_args(argv)
    _USE_COLOR = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    try:
        return args.fn(args)
    except FileNotFoundError as exc:
        print(f"binscope: no such file: {exc.filename}", file=sys.stderr)
        return 2
    except (ValueError, KeyError) as exc:
        print(f"binscope: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
