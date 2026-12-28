"""Self-contained dark-theme HTML report (inline CSS/SVG, zero external assets)."""
from __future__ import annotations

import html

from .analysis import capabilities, entropy, entropy_windows, extract_strings, hashes, imphash, packing_hints
from .extra import (FUNCTION_SCAN_LIMIT, SSDEEP_SUMMARY_LIMIT,
                    collect_analysis_summary, collect_deep,
                    collect_extra, parse_extra_format)
from .formats import parse

CSS = """
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;
--accent:#a371f7;--accent2:#3fb950;--warn:#d29922;--bad:#f85149}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.55 -apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif}
header{padding:28px 36px 8px}h1{margin:0;font-size:26px}h1 .scope{color:var(--accent)}
.sub{color:var(--muted);margin-top:4px}main{padding:16px 36px 40px;max-width:1180px;margin:auto}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;margin:14px 0}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.card .v{font-size:20px;font-weight:600;margin-top:2px;word-break:break-all}
.card .v.small{font-size:13px;font-family:ui-monospace,Consolas,monospace;font-weight:400}
section{background:var(--panel);border:1px solid var(--border);border-radius:10px;
padding:18px 20px;margin:16px 0}h2{margin:0 0 12px;font-size:18px}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th{text-align:left;color:var(--muted);font-weight:600;border-bottom:1px solid var(--border);padding:6px 8px}
td{border-bottom:1px solid #21262d;padding:6px 8px;vertical-align:top}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12.5px;word-break:break-all}
.badge{display:inline-block;padding:1px 8px;border-radius:20px;font-size:12px;
border:1px solid var(--border);margin:1px 2px}.badge.on{color:var(--accent2);border-color:var(--accent2)}
.badge.off{color:var(--bad);border-color:var(--bad)}
.hint{border-left:3px solid var(--warn);padding:6px 12px;margin:8px 0;background:#1c2128}
details{margin:6px 0}summary{cursor:pointer;color:var(--accent)}
.bar{height:8px;background:#21262d;border-radius:4px;min-width:90px}
.bar i{display:block;height:8px;border-radius:4px;background:linear-gradient(90deg,var(--accent2),var(--warn),var(--bad))}
footer{color:var(--muted);text-align:center;padding:20px;font-size:13px}
input{background:#0d1117;border:1px solid var(--border);color:var(--text);
border-radius:6px;padding:7px 10px;width:280px;margin-bottom:10px}
"""

JS = """
function filterStrings(q){document.querySelectorAll('#strings tbody tr').forEach(r=>{
r.style.display=r.textContent.toLowerCase().includes(q.toLowerCase())?'':'none'})}
"""


def _esc(v) -> str:
    # Escape HTML metacharacters and neutralise control / bidi-override
    # characters that crafted names/strings may carry.
    text = "".join(
        ch if (ch in "\t\n\r" or 0x20 <= ord(ch) != 0x7F
               and not 0x80 <= ord(ch) <= 0x9F
               and ord(ch) not in (0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
                                   0x2066, 0x2067, 0x2068, 0x2069))
        else "\ufffd"
        for ch in str(v))
    return html.escape(text)


def _entropy_svg(windows: list[dict], width: int = 1040, height: int = 180) -> str:
    if not windows:
        return ""
    max_off = max(w["offset"] for w in windows) or 1
    pts = []
    for w in windows:
        x = 8 + (w["offset"] / max_off) * (width - 16)
        y = height - 14 - (w["entropy"] / 8.0) * (height - 30)
        pts.append(f"{x:.1f},{y:.1f}")
    grid = "".join(
        f'<line x1="8" x2="{width-8}" y1="{height-14-(v/8)*(height-30):.0f}" '
        f'y2="{height-14-(v/8)*(height-30):.0f}" stroke="#21262d"/>'
        f'<text x="10" y="{height-18-(v/8)*(height-30):.0f}" fill="#8b949e" font-size="10">{v}</text>'
        for v in (2, 4, 6, 8))
    return (f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" '
            f'aria-label="entropy chart">{grid}'
            f'<polyline fill="none" stroke="#a371f7" stroke-width="2" points="{" ".join(pts)}"/>'
            f'<text x="{width-150}" y="16" fill="#8b949e" font-size="11">entropy per window</text></svg>')



def _extra_html(extra: dict) -> str:
    """v0.2 deep-dive sections; empty string when nothing to show."""
    if not extra:
        return ""
    out = []
    res = extra.get("resources") or {}
    if res.get("entries"):
        rows = "".join(
            f"<tr><td>{_esc(e.get('type'))}</td><td>{_esc(e.get('name', e.get('name_id', '')))}</td>"
            f"<td>{_esc(e.get('language_id', ''))}</td><td>{e.get('size', 0):,}</td></tr>"
            for e in res["entries"][:200])
        body = (f"<table><thead><tr><th>Type</th><th>Name</th><th>Lang</th><th>Size</th></tr></thead>"
                f"<tbody>{rows}</tbody></table>")
        if res.get("version_info"):
            vi = "".join(f"<tr><td>{_esc(k)}</td><td>{_esc(v)}</td></tr>"
                         for k, v in res["version_info"].items())
            body += f"<h3>Version info</h3><table>{vi}</table>"
        if res.get("manifest"):
            body += (f"<details><summary>Manifest</summary>"
                     f"<pre class='mono'>{_esc(res['manifest'][:4000])}</pre></details>")
        out.append(f"<section><h2>PE resources ({len(res['entries'])})</h2>{body}</section>")
    pe_bits = []
    if extra.get("rich_header"):
        pe_bits.append(f"<p>Rich header: {len(extra['rich_header'].get('entries', []))} entries</p>")
    if extra.get("tls_callbacks"):
        cbs = ", ".join(hex(c.get("rva", 0)) for c in extra["tls_callbacks"][:32])
        pe_bits.append(f"<p>TLS callbacks ({len(extra['tls_callbacks'])}): <span class='mono'>{_esc(cbs)}</span></p>")
    if extra.get("delay_imports"):
        libs = ", ".join(_esc(d["library"]) for d in extra["delay_imports"])
        pe_bits.append(f"<p>Delay imports: {libs}</p>")
    if extra.get("overlay"):
        ov = extra["overlay"]
        pe_bits.append(f"<p>Overlay: {ov['size']:,} bytes at 0x{ov['offset']:x} "
                       f"(entropy {ov['entropy']:.2f})</p>")
    if pe_bits:
        out.append(f"<section><h2>PE deep dive</h2>{''.join(pe_bits)}</section>")
    elf_bits = []
    notes = extra.get("notes") or {}
    if notes.get("build_id"):
        elf_bits.append(f"<p>Build-ID: <span class='mono'>{_esc(notes['build_id'])}</span></p>")
    prop = extra.get("gnu_property") or {}
    if prop.get("features"):
        elf_bits.append(f"<p>GNU property: {_esc(', '.join(prop['features']))}</p>")
    rel = extra.get("relocations") or {}
    if rel.get("total"):
        by = ", ".join(f"{_esc(k)}×{v}" for k, v in list(rel.get("by_type", {}).items())[:10])
        elf_bits.append(f"<p>Relocations: {rel['total']:,} ({by})</p>")
    syms = extra.get("symbols") or {}
    if syms.get("total"):
        names = ", ".join(_esc(x.get("name", "")) for x in syms.get("symbols", [])[:60])
        elf_bits.append(f"<details><summary>Symbols ({syms['total']:,})</summary>"
                        f"<p class='mono'>{names}</p></details>")
    if elf_bits:
        out.append(f"<section><h2>ELF deep dive</h2>{''.join(elf_bits)}</section>")
    lc = extra.get("load_commands") or {}
    if lc.get("commands"):
        rows = "".join(
            f"<tr><td class='mono'>{_esc(c.get('name'))}</td><td>{c.get('cmdsize', '')}</td>"
            f"<td class='mono'>{_esc(c.get('path') or c.get('segname') or c.get('uuid') or '')}</td></tr>"
            for c in lc["commands"][:128])
        out.append(f"<section><h2>Mach-O load commands ({len(lc['commands'])})</h2>"
                   f"<table><thead><tr><th>Command</th><th>Size</th><th>Detail</th></tr></thead>"
                   f"<tbody>{rows}</tbody></table></section>")
    sig = extra.get("code_signature") or {}
    if sig.get("present"):
        body = f"<p>Code signature: {sig.get('size', 0):,} bytes, {sig.get('blob_count', 0)} blobs</p>"
        if sig.get("entitlements"):
            body += (f"<details><summary>Entitlements</summary>"
                     f"<pre class='mono'>{_esc(sig['entitlements'][:4000])}</pre></details>")
        out.append(f"<section><h2>Code signature</h2>{body}</section>")
    return "".join(out)

def _kv_table(pairs) -> str:
    rows = "".join(f"<tr><td>{_esc(k)}</td><td class='mono'>{_esc(v)}</td></tr>"
                   for k, v in pairs if v is not None and v != "")
    return f"<table>{rows}</table>" if rows else ""


def _rows_table(headers, rows, cap: int = 100) -> str:
    rows = list(rows)
    body = "".join("<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in row) + "</tr>"
                   for row in rows[:cap])
    if len(rows) > cap:
        body += (f"<tr><td colspan='{len(headers)}'>… {len(rows) - cap:,} "
                 f"more not shown</td></tr>")
    head = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    return (f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"
            if rows else "")


def _format_extra_html(fe: dict | None, dotnet: dict | None) -> str:
    """v0.3 format-detail section (WASM/Java/DEX/archive/.NET)."""
    out = []
    if dotnet and dotnet.get("is_dotnet"):
        meta = dotnet.get("metadata") or {}
        clr = dotnet.get("clr_header") or {}
        body = _kv_table([
            ("Metadata version", meta.get("version")),
            ("CLR runtime", clr.get("runtime_version")),
            ("CLR flags", ", ".join(clr.get("flag_names", []))),
            ("Streams", ", ".join(sorted((dotnet.get("streams") or {}).keys()))),
            ("TypeDef / MethodDef / Field rows",
             " / ".join(str((dotnet.get("counts") or {}).get(k, 0))
                        for k in ("TypeDef", "MethodDef", "Field"))),
        ])
        sample = dotnet.get("strings_sample") or []
        if sample:
            body += (f"<details><summary>#Strings sample ({len(sample)})</summary>"
                     f"<p class='mono'>{_esc(', '.join(sample[:64]))}</p></details>")
        out.append(f"<section><h2>.NET assembly (CLR)</h2>{body}</section>")
    if not fe:
        return "".join(out)
    fmt = fe.get("format")
    body = ""
    if fe.get("error"):
        body += f"<div class='hint'>{_esc(fe['error'])}</div>"
    if fmt == "wasm":
        counts = fe.get("counts") or {}
        body += _kv_table([(k, counts.get(k, 0)) for k in
                           ("types", "imports", "functions", "tables",
                            "memories", "globals", "exports",
                            "code_bodies", "data_segments")])
        body += _rows_table(
            ["Import module", "Name", "Kind"],
            [(i.get("module"), i.get("name"), i.get("kind"))
             for i in fe.get("imports", [])])
        body += _rows_table(
            ["Export", "Kind", "Index"],
            [(e.get("name"), e.get("kind"), e.get("index"))
             for e in fe.get("exports", [])])
        body += _rows_table(
            ["Section", "Offset", "Size"],
            [(s.get("name"), f"0x{s.get('offset', 0):x}", f"{s.get('size', 0):,}")
             for s in fe.get("sections", [])])
        title = "WebAssembly module"
    elif fmt == "java-class":
        body += _kv_table([
            ("Class", fe.get("this_class")),
            ("Superclass", fe.get("super_class")),
            ("Java version", fe.get("java_version")),
            ("Interfaces", ", ".join(fe.get("interfaces", [])[:32])),
            ("Fields", fe.get("field_count")), ("Methods", fe.get("method_count")),
        ])
        body += _rows_table(
            ["Method", "Descriptor", "Flags"],
            [(m.get("name"), m.get("descriptor"),
              ", ".join(m.get("flags", []))) for m in fe.get("methods", [])])
        body += _rows_table(
            ["Field", "Descriptor", "Flags"],
            [(m.get("name"), m.get("descriptor"),
              ", ".join(m.get("flags", []))) for m in fe.get("fields", [])])
        title = "Java class"
    elif fmt == "dex":
        counts = fe.get("counts") or {}
        body += _kv_table([("DEX version", fe.get("version")),
                           ("Endian", fe.get("endian"))]
                          + [(k, v) for k, v in counts.items()])
        sample = fe.get("strings_sample") or []
        if sample:
            body += (f"<details><summary>Strings sample ({len(sample)})</summary>"
                     f"<p class='mono'>{_esc(', '.join(sample[:64]))}</p></details>")
        title = "Android DEX"
    elif fmt in ("zip", "tar", "gzip", "xz", "7z", "rar"):
        body += _kv_table([
            ("Members", fe.get("member_count")),
            ("Total uncompressed", fe.get("total_uncompressed_size")),
            ("Total compressed", fe.get("total_compressed_size")),
            ("Compression ratio", fe.get("compression_ratio")),
            ("Note", fe.get("note")),
        ])
        if fe.get("possible_zip_bomb"):
            body += ("<div class='hint'>Compression ratio suggests a "
                     "possible zip bomb — listing only, nothing was "
                     "extracted.</div>")
        body += _rows_table(
            ["Member", "Size", "Compressed", "Method"],
            [(m.get("name"), f"{m.get('size', 0):,}",
              f"{m.get('compressed_size', 0):,}" if m.get("compressed_size") is not None else "",
              m.get("method", m.get("type", "")))
             for m in fe.get("members", [])], cap=200)
        title = f"Archive ({str(fmt).upper()}) — listing only"
    else:
        title = f"Format detail ({fmt})"
    for warning in fe.get("warnings", [])[:10]:
        body += f"<div class='hint'>{_esc(warning)}</div>"
    if body:
        out.append(f"<section><h2>{_esc(title)}</h2>{body}</section>")
    return "".join(out)


def _deep_html(deep: dict) -> str:
    """v0.3 deep_extra section (PE/ELF)."""
    if not deep:
        return ""
    bits = []
    header = deep.get("header") or {}
    if header:
        bits.append(_kv_table([
            ("Machine", header.get("machine")),
            ("Type", header.get("type")),
            ("Subsystem", header.get("subsystem")),
            ("Linker version", header.get("linker_version")),
            ("Timestamp", header.get("timestamp_iso")),
            ("Interpreter", header.get("interpreter")),
            ("Entry point", (f"0x{header['entry_point']:x}"
                             if header.get("entry_point") else None)),
        ]))
    dirs = [d.get("name") for d in deep.get("directories", [])
            if isinstance(d, dict) and d.get("present")]
    if dirs:
        bits.append(f"<p>Data directories present: {_esc(', '.join(dirs))}</p>")
    auth = deep.get("authenticode") or {}
    if auth.get("present"):
        bits.append(
            f"<p>Authenticode certificate table: "
            f"{auth.get('certificate_count', 0)} certificate(s), "
            f"{auth.get('size', 0):,} bytes. Inventory only — signature "
            f"and chain are <em>not</em> validated.</p>")
    debug = deep.get("debug") or {}
    if debug.get("present"):
        bits.append(_kv_table([
            ("Debug entries", debug.get("count")),
            ("PDB path", debug.get("pdb_path")),
            ("PDB GUID", debug.get("guid")), ("PDB age", debug.get("age")),
        ]))
    bound = deep.get("bound_imports") or {}
    if bound.get("present"):
        bits.append("<p>Bound imports: " + _esc(", ".join(
            str(m.get("name", m)) if isinstance(m, dict) else str(m)
            for m in bound.get("modules", [])[:32])) + "</p>")
    load_cfg = deep.get("load_config") or {}
    if load_cfg.get("present"):
        bits.append(_kv_table([
            ("Load config size", load_cfg.get("size")),
            ("Security cookie", "present" if load_cfg.get("security_cookie_present") else "absent"),
            ("CFG instrumented", load_cfg.get("cfg_instrumented")),
            ("SEH table entries", load_cfg.get("seh_count")),
            ("Guard flags", ", ".join(load_cfg.get("guard_flag_names", [])[:12])),
        ]))
    exc = deep.get("exception") or {}
    if exc.get("present"):
        bits.append(f"<p>Exception directory (.pdata): "
                    f"{exc.get('count', 0):,} entries, "
                    f"{exc.get('total_covered_bytes', 0):,} covered bytes.</p>")
    dyn = deep.get("dynamic") or {}
    if dyn.get("present"):
        relro = (dyn.get("relro") or {}).get("level", "none")
        bits.append(_kv_table([
            ("Needed libraries", ", ".join(dyn.get("needed", [])[:32])),
            ("SONAME", dyn.get("soname")),
            ("RPATH", dyn.get("rpath")), ("RUNPATH", dyn.get("runpath")),
            ("RELRO", relro), ("BIND_NOW", dyn.get("bind_now")),
            ("Hash style", dyn.get("hash_style")),
            ("Dynamic tags", dyn.get("tag_count")),
        ]))
    vn = deep.get("version_needs") or {}
    if vn.get("present"):
        bits.append(_rows_table(
            ["Version needs (file)", "Versions"],
            [(f.get("file"), ", ".join(
                str(v.get("name", v)) if isinstance(v, dict) else str(v)
                for v in f.get("versions", [])[:16]))
             if isinstance(f, dict) else (f, "")
             for f in vn.get("files", [])], cap=50))
    vd = deep.get("version_defs") or {}
    if vd.get("present"):
        bits.append(f"<p>Version definitions: {vd.get('count', 0)}</p>")
    ph = deep.get("program_headers") or {}
    if ph.get("count"):
        bits.append("<p>Program headers: " + _esc(", ".join(
            f"{k}×{v}" for k, v in list(ph.get("by_type", {}).items())[:12]))
            + "</p>")
    tls = deep.get("tls") or {}
    if tls.get("present"):
        bits.append(f"<p>TLS segment: {tls.get('file_size', 0):,} file "
                    f"bytes, {tls.get('mem_size', 0):,} memory bytes.</p>")
    core = deep.get("core") or {}
    if core.get("is_core"):
        bits.append(f"<p>Core dump: {core.get('note_count', 0)} notes, "
                    f"{core.get('thread_count', 0)} thread(s), "
                    f"{core.get('load_segment_count', 0)} load segment(s). "
                    f"Register state is counted, not decoded.</p>")
    if not bits:
        return ""
    fmt = str(deep.get("format", "")).upper()
    return f"<section><h2>{_esc(fmt)} deep dive (v0.3)</h2>{''.join(bits)}</section>"


def _analysis_html(analysis: dict) -> str:
    """v0.3 analysis sections: fuzzy hashes, functions, encoded, carved."""
    if not analysis:
        return ""
    out = []
    hashes_ = analysis.get("hashes") or {}
    rows = [(k, hashes_.get(k)) for k in
            ("ssdeep", "impfuzzy", "export_hash", "section_hash")]
    body = _kv_table(rows)
    body += ("<p class='sub'>ssdeep-format hash is compatible-ish (not "
             "verified byte-for-byte against libfuzzy); TLSH is not "
             "implemented.</p>")
    for note in analysis.get("notes", []):
        body += f"<div class='hint'>{_esc(note)}</div>"
    out.append(f"<section><h2>Fuzzy hashes</h2>{body}</section>")

    if analysis.get("functions_scanned"):
        funcs = analysis.get("functions", [])
        body = (f"<p>{analysis.get('function_count', 0):,} candidate(s) "
                f"from a prologue-pattern <em>heuristic</em> — not a "
                f"disassembler; confidence is a rough ranking and "
                f"size is distance to the next candidate.</p>")
        body += _rows_table(
            ["Offset", "Confidence", "Size~", "Prologue"],
            [(f"0x{fn.get('offset', 0):x}", fn.get("confidence"),
              f"{fn.get('size_estimate', 0):,}", fn.get("pattern"))
             for fn in funcs], cap=50)
        out.append(f"<section><h2>Function candidates (heuristic)</h2>{body}</section>")

    encoded = analysis.get("encoded_strings") or []
    if encoded:
        body = _rows_table(
            ["Offset", "Encoding", "Decoded strings"],
            [(f"0x{r.get('offset', 0):x}", r.get("encoding"),
              "; ".join(r.get("decoded_strings", [])[:3])[:200])
             for r in encoded], cap=50)
        out.append(f"<section><h2>Encoded strings (base64/hex)</h2>{body}</section>")

    embedded = analysis.get("embedded") or []
    if embedded:
        body = _rows_table(
            ["Offset", "Type", "Size~", "Confidence"],
            [(f"0x{e.get('offset', 0):x}", e.get("type"),
              f"{e.get('size_estimate', 0):,}", e.get("confidence"))
             for e in embedded], cap=100)
        body += ("<p class='sub'>Structurally validated candidates; "
                 "listing only, nothing extracted.</p>")
        out.append(f"<section><h2>Embedded files (carved)</h2>{body}</section>")
    return "".join(out)


def build_diff_report(data_a, name_a: str, data_b, name_b: str,
                      result: dict) -> str:
    """Self-contained HTML diff report (``diff --html``)."""
    fuzzy = result.get("fuzzy") or {}
    cards = [("File A", name_a), ("File B", name_b),
             ("Similarity", f"{result.get('similarity_percent', 0):.2f}%"),
             ("Size", f"{result.get('size_a', 0):,} → {result.get('size_b', 0):,} bytes"),
             ("Changed bytes", f"{result.get('changed_bytes', 0):,}"),
             ("Regions", f"{len(result.get('regions', [])):,}")]
    if fuzzy.get("ssdeep_similarity") is not None:
        cards.append(("ssdeep similarity", f"{fuzzy['ssdeep_similarity']}/100"))
    cards_html = "".join(
        f'<div class="card"><div class="k">{_esc(k)}</div>'
        f'<div class="v">{_esc(v)}</div></div>' for k, v in cards)
    hash_rows = _kv_table([
        ("A sha256", hashes(data_a)["sha256"]),
        ("B sha256", hashes(data_b)["sha256"]),
        ("A ssdeep", fuzzy.get("ssdeep_a")), ("B ssdeep", fuzzy.get("ssdeep_b")),
        ("Imp fuzzy similarity", fuzzy.get("impfuzzy_similarity")),
    ])
    regions = _rows_table(
        ["Start", "End", "Length"],
        [(f"0x{r.get('start', 0):x}", f"0x{r.get('end', 0):x}",
          f"{r.get('length', 0):,}") for r in result.get("regions", [])],
        cap=200)
    if result.get("regions_truncated"):
        regions += "<div class='hint'>Region list was capped; changed-byte count stays exact.</div>"
    sections = _rows_table(
        ["Section", "Status", "Size A", "Size B", "Similarity"],
        [(s.get("name"), s.get("status"), f"{s.get('size_a', 0):,}",
          f"{s.get('size_b', 0):,}",
          f"{s['similarity_percent']:.2f}%" if s.get("similarity_percent") is not None else "—")
         for s in result.get("sections", [])], cap=200)

    def _list_section(title, items):
        if not items:
            return ""
        shown = ", ".join(str(i)[:160] for i in items[:200])
        more = f" … and {len(items) - 200:,} more" if len(items) > 200 else ""
        return (f"<section><h2>{_esc(title)} ({len(items):,})</h2>"
                f"<p class='mono'>{_esc(shown + more)}</p></section>")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>bintriage diff — {_esc(name_a)} vs {_esc(name_b)}</title><style>{CSS}</style></head>
<body>
<header><h1>bin<span class="scope">scope</span> diff</h1>
<div class="sub">{_esc(name_a)} → {_esc(name_b)} · generated locally, no data left this machine</div></header>
<main>
<div class="grid">{cards_html}</div>
<section><h2>Hashes</h2>{hash_rows}</section>
<section><h2>Changed regions</h2>{regions or '<p>identical</p>'}</section>
<section><h2>Sections</h2>{sections or '<p>no sections parsed</p>'}</section>
{_list_section("Strings added", result.get("strings_added", []))}
{_list_section("Strings removed", result.get("strings_removed", []))}
{_list_section("Imports added", result.get("imports_added", []))}
{_list_section("Imports removed", result.get("imports_removed", []))}
</main>
<footer>bintriage — triage any binary in seconds · zero dependencies</footer>
</body></html>"""


def build_report(data, filename: str, *,
                 ssdeep_limit: int = SSDEEP_SUMMARY_LIMIT,
                 function_scan_limit: int = FUNCTION_SCAN_LIMIT,
                 max_rows: int = 50) -> str:
    info = parse(data)
    fe = parse_extra_format(data, info)
    if fe and fe.get('format') == 'java-class' \
            and info.get('format') == 'macho':
        info = {**info, 'format': 'java-class', 'arch': None,
                'bits': None, 'sections': [], 'imports': [],
                'exports': [], 'mitigations': {}}
    dotnet = fe if (fe and fe.get('is_dotnet')) else None
    format_extra = None if dotnet else fe
    display_format = info.get('format', 'unknown')
    if display_format == 'unknown' and format_extra:
        display_format = format_extra.get('format', 'unknown')
    if dotnet:
        display_format = f"{display_format} (.NET)"
    hints = packing_hints(info, data)
    strings = extract_strings(data, 5)
    caps = capabilities(info)
    h = hashes(data)
    imp = imphash(info)
    overall = entropy(data)
    window = max(256, min(65536, len(data) // 128 or 256))
    windows = entropy_windows(data, window)

    cards = [("File", filename), ("Format", str(display_format).upper()),
             ("Architecture", info.get("arch", "—")), ("Size", f"{len(data):,} bytes"),
             ("Entropy", f"{overall:.2f} / 8.00"), ("Strings", f"{len(strings):,}")]
    cards_html = "".join(
        f'<div class="card"><div class="k">{_esc(k)}</div><div class="v">{_esc(v)}</div></div>'
        for k, v in cards)
    hash_rows = "".join(f"<tr><td>{_esc(k)}</td><td class='mono'>{_esc(v)}</td></tr>" for k, v in h.items())
    if imp:
        hash_rows += f"<tr><td>imphash</td><td class='mono'>{_esc(imp)}</td></tr>"

    mit = info.get("mitigations", {})
    mit_html = "".join(
        f'<span class="badge {"on" if v else "off"}">{_esc(k.upper())}: {"yes" if v else "no"}</span>'
        for k, v in mit.items() if v is not None)

    sect_rows = ""
    all_sections = info.get("sections", [])
    for s in all_sections[:512]:  # crafted headers can claim 65k sections
        e = s.get("entropy")
        bar = (f'<div class="bar"><i style="width:{min(e/8*100,100):.0f}%"></i></div>'
               if e is not None else "")
        sect_rows += (f"<tr><td class='mono'>{_esc(s.get('name',''))}</td><td>0x{s.get('offset',0):x}</td>"
                      f"<td>{s.get('size',0):,}</td><td>{_esc(s.get('flags',''))}</td>"
                      f"<td>{e if e is not None else '—'}</td><td>{bar}</td></tr>")
    if len(all_sections) > 512:
        sect_rows += (f"<tr><td colspan='6'>… {len(all_sections) - 512:,} "
                      "more sections not shown</td></tr>")

    imp_html = ""
    for imp_ in info.get("imports", [])[:128]:
        funcs = imp_.get("functions", [])
        body = ", ".join(_esc(f) for f in funcs[:200]) or "<em>no functions listed</em>"
        imp_html += (f"<details><summary>{_esc(imp_.get('library',''))} ({len(funcs)} functions)</summary>"
                     f"<p class='mono'>{body}</p></details>")
    caps_html = "".join(
        f"<tr><td>{_esc(g)}</td><td class='mono'>{_esc(', '.join(fns))}</td></tr>"
        for g, fns in caps.items()) or "<tr><td colspan='2'>none detected</td></tr>"

    interesting = [s for s in strings if s["categories"]][:300]
    shown = interesting or strings[:300]
    str_rows = "".join(
        f"<tr><td>0x{s['offset']:x}</td><td>{_esc(s['encoding'])}</td>"
        f"<td class='mono'>{_esc(s['value'][:160])}</td>"
        f"<td>{_esc(', '.join(s['categories']))}</td></tr>" for s in shown)

    hints_html = "".join(f'<div class="hint">{_esc(hint)}</div>' for hint in hints) \
        or "<p>No packing/obfuscation hints.</p>"
    exports = info.get("exports", [])
    exports_html = (f"<section><h2>Exports ({len(exports)})</h2>"
                    f"<p class='mono'>{_esc(', '.join(exports[:200]))}</p></section>") if exports else ""

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>bintriage report — {_esc(filename)}</title><style>{CSS}</style></head>
<body>
<header><h1>bin<span class="scope">scope</span> report</h1>
<div class="sub">{_esc(filename)} · generated locally, no data left this machine</div></header>
<main>
<div class="grid">{cards_html}</div>
<section><h2>Hashes</h2><table>{hash_rows}</table>
{f'<p style="margin-top:12px">{mit_html}</p>' if mit_html else ''}</section>
<section><h2>Entropy</h2>{_entropy_svg(windows)}{hints_html}</section>
<section><h2>Sections</h2><table><thead><tr><th>Name</th><th>Offset</th><th>Size</th>
<th>Flags</th><th>Entropy</th><th></th></tr></thead><tbody>{sect_rows or '<tr><td colspan="6">no sections parsed</td></tr>'}</tbody></table></section>
<section><h2>Capabilities (from imports)</h2><table>{caps_html}</table></section>
<section><h2>Imports</h2>{imp_html or '<p>none parsed</p>'}</section>
{exports_html}
{_extra_html(collect_extra(data, info))}
{_format_extra_html(format_extra, dotnet)}
{_deep_html(collect_deep(data, info))}
{_analysis_html(collect_analysis_summary(data, info, ssdeep_limit=ssdeep_limit, function_scan_limit=function_scan_limit, max_rows=max_rows))}
<section><h2>Strings ({len(shown)} shown of {len(strings)})</h2>
<input placeholder="filter strings…" oninput="filterStrings(this.value)">
<table id="strings"><thead><tr><th>Offset</th><th>Encoding</th><th>Value</th><th>Categories</th></tr></thead>
<tbody>{str_rows}</tbody></table></section>
</main>
<footer>bintriage — triage any binary in seconds · zero dependencies</footer>
<script>{JS}</script>
</body></html>"""
