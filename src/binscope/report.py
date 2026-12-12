"""Self-contained dark-theme HTML report (inline CSS/SVG, zero external assets)."""
from __future__ import annotations

import html

from .analysis import capabilities, entropy, entropy_windows, extract_strings, hashes, imphash, packing_hints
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
    return html.escape(str(v))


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


def build_report(data: bytes, filename: str) -> str:
    info = parse(data)
    hints = packing_hints(info, data)
    strings = extract_strings(data, 5)
    caps = capabilities(info)
    h = hashes(data)
    imp = imphash(info)
    overall = entropy(data)
    window = max(256, min(65536, len(data) // 128 or 256))
    windows = entropy_windows(data, window)

    cards = [("File", filename), ("Format", str(info.get("format", "unknown")).upper()),
             ("Architecture", info.get("arch", "—")), ("Size", f"{len(data):,} bytes"),
             ("Entropy", f"{overall:.2f} / 8.00"), ("Strings", f"{len(strings):,}")]
    cards_html = "".join(
        f'<div class="card"><div class="k">{_esc(k)}</div><div class="v">{_esc(v)}</div></div>'
        for k, v in cards)
    hash_rows = "".join(f"<tr><td>{k}</td><td class='mono'>{v}</td></tr>" for k, v in h.items())
    if imp:
        hash_rows += f"<tr><td>imphash</td><td class='mono'>{imp}</td></tr>"

    mit = info.get("mitigations", {})
    mit_html = "".join(
        f'<span class="badge {"on" if v else "off"}">{_esc(k.upper())}: {"yes" if v else "no"}</span>'
        for k, v in mit.items() if v is not None)

    sect_rows = ""
    for s in info.get("sections", []):
        e = s.get("entropy")
        bar = (f'<div class="bar"><i style="width:{min(e/8*100,100):.0f}%"></i></div>'
               if e is not None else "")
        sect_rows += (f"<tr><td class='mono'>{_esc(s['name'])}</td><td>0x{s.get('offset',0):x}</td>"
                      f"<td>{s.get('size',0):,}</td><td>{_esc(s.get('flags',''))}</td>"
                      f"<td>{e if e is not None else '—'}</td><td>{bar}</td></tr>")

    imp_html = ""
    for imp_ in info.get("imports", []):
        funcs = imp_.get("functions", [])
        body = ", ".join(_esc(f) for f in funcs[:200]) or "<em>no functions listed</em>"
        imp_html += (f"<details><summary>{_esc(imp_['library'])} ({len(funcs)} functions)</summary>"
                     f"<p class='mono'>{body}</p></details>")
    caps_html = "".join(
        f"<tr><td>{_esc(g)}</td><td class='mono'>{_esc(', '.join(fns))}</td></tr>"
        for g, fns in caps.items()) or "<tr><td colspan='2'>none detected</td></tr>"

    interesting = [s for s in strings if s["categories"]][:300]
    shown = interesting or strings[:300]
    str_rows = "".join(
        f"<tr><td>0x{s['offset']:x}</td><td>{s['encoding']}</td>"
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
<title>binscope report — {_esc(filename)}</title><style>{CSS}</style></head>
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
<section><h2>Strings ({len(shown)} shown of {len(strings)})</h2>
<input placeholder="filter strings…" oninput="filterStrings(this.value)">
<table id="strings"><thead><tr><th>Offset</th><th>Encoding</th><th>Value</th><th>Categories</th></tr></thead>
<tbody>{str_rows}</tbody></table></section>
</main>
<footer>binscope — triage any binary in seconds · zero dependencies</footer>
<script>{JS}</script>
</body></html>"""
