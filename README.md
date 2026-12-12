# binscope 🔭

**Triage any binary in seconds** — PE / ELF / Mach-O parsing, entropy, strings,
diffing, signature scanning, struct overlays, and beautiful HTML reports.
**Zero dependencies.** Pure Python 3.10+ standard library.

[![CI](https://github.com/lunizura/binscope/actions/workflows/ci.yml/badge.svg)](https://github.com/lunizura/binscope/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](pyproject.toml)

![binscope HTML report](docs/assets/report.png)

Built for reverse engineers and game modders who want the first five minutes
of analysis — *what is this file, is it packed, what does it import, what
changed in this patch?* — without installing a 200 MB toolchain.

## Features

- **Format parsers from scratch** (no pefile/LIEF): PE32/PE32+ (sections,
  imports, exports, directories, subsystem, ASLR/DEP/CFG), ELF 32/64 LE/BE
  (sections, segments, dynamic symbols, interpreter, PIE/NX/RELRO/canary),
  Mach-O 32/64 + fat binaries (segments, sections, dylibs). Unknown formats
  still get entropy/strings/hex.
- **Entropy analysis**: overall, per-section, and sliding-window Shannon
  entropy with packing/obfuscation heuristics (high-entropy executable
  sections, packer section names, suspiciously few imports…).
- **Strings with brains**: ASCII + UTF-16LE extraction, categorised —
  URLs, IPs, emails, file paths, registry keys, format strings, and
  known APIs grouped by capability (injection, network, crypto,
  persistence, anti-debug…).
- **Capability hints** from imports, **imphash**, md5/sha1/sha256.
- **Binary diffing** for patch analysis: similarity %, coalesced changed
  regions, section-level comparison, strings/imports added & removed.
- **Signature scanner**: hex patterns with `??` and nibble wildcards
  (`4D 5A ?? ?F`), JSON signature files, built-in set (crypto constants,
  archive headers, Unity IL2CPP / UPX markers…).
- **Struct overlay**: define a struct in JSON (`u32`, `i64`, `f32[3]`,
  `char[4]`…) and parse it at any offset — made for save files and
  proprietary game formats.
- **HTML reports**: one self-contained dark-theme file (inline CSS/SVG,
  zero external assets) with an entropy chart, sections, imports,
  capabilities and filterable strings. Share it anywhere.
- **Agent skills included**: `skills/` ships SKILL.md playbooks
  (binary-triage, patch-diff, signature-hunt) so AI coding agents can
  drive binscope correctly.
- **`--json` everywhere**, colourised terminal output, sensible exit codes.

## Quickstart

```bash
pip install git+https://github.com/lunizura/binscope   # or: pipx install .
binscope info game.exe
binscope report game.exe            # -> game-binscope.html
binscope strings game.dll --category url
binscope diff old.dll new.dll       # what did the patch change?
binscope scan game.exe -p "55 48 89 E5 ?? ??"
binscope struct save.dat examples/save-header.json
```

No install? It runs straight from a checkout:

```bash
PYTHONPATH=src python3 -m binscope info /usr/bin/python3
```

Try it on the synthetic samples (generated, no real binaries needed):

```bash
python3 examples/make_samples.py /tmp/samples
binscope info /tmp/samples/sample.exe
```

## Example output

```text
$ binscope info sample.exe
binscope sample.exe
  format      PE  arch=x86-64  bits=64  size=1,100  entropy=2.42
  mitigations aslr=yes  dep=yes  cfg=yes  seh=yes
  sections
    .text                    off=0x200      size=588       rx   entropy=3.44
  imports
    KERNEL32.dll (4 functions)
    WS2_32.dll (3 functions)
  capabilities
    process-injection: VirtualAllocEx, WriteProcessMemory, CreateRemoteThread
    network: WSAStartup, connect, send
    anti-debug: IsDebuggerPresent
  sha256      9bd033b3cd6f17da9344ba1ef1e71f37e90f68692ebb95e0a61111b516a42472
```

![binscope info in terminal](docs/assets/terminal.png)

## Commands

| Command | What it does |
|---|---|
| `binscope info FILE` | format, sections, imports, mitigations, hints, hashes |
| `binscope strings FILE [-n N] [--category CAT]` | categorised ASCII/UTF-16LE strings |
| `binscope entropy FILE [--window N]` | sliding-window entropy chart in terminal |
| `binscope diff A B` | similarity, changed regions, section/string/import diff |
| `binscope scan FILE... [-p PATTERN] [-s sigs.json]` | hex signature scanning |
| `binscope struct FILE def.json [--offset 0x..]` | parse a struct overlay |
| `binscope report FILE [-o out.html]` | self-contained HTML report |
| `binscope hash FILE` | md5/sha1/sha256 + imphash |
| `binscope hexdump FILE [--offset] [--length]` | hex dump a region |

Every command accepts `--json`. `diff`/`scan` exit `1` when files differ /
nothing matches, so they compose in scripts and CI.

## How is this different from pefile / LIEF / rabin2?

Honestly: those are deeper. pefile parses PE far more completely, LIEF can
*modify* binaries, rabin2 (radare2) is a full RE framework. binscope is the
opposite trade-off — **zero dependencies, one command, instant triage**,
cross-format (PE+ELF+Mach-O in one tool), with diffing, signature scanning,
struct overlays and shareable HTML reports built in. If you need to patch
imports or disassemble, reach for LIEF/radare2/Ghidra; if you need to know
what a file *is* in five seconds on any machine with Python, that's binscope.

## Library use

```python
import binscope
info = binscope.parse(open("game.exe", "rb").read())
print(info["format"], info["arch"], [s["name"] for s in info["sections"]])
print(binscope.capabilities(info))
```

## Agent skills

`skills/binary-triage`, `skills/patch-diff` and `skills/signature-hunt`
contain SKILL.md playbooks for AI coding agents (Claude Code, Codex, etc.).
Point your agent at them and it will triage binaries, diff patches and hunt
signatures using binscope's JSON output instead of guessing.

## Roadmap

- [ ] PE resources / TLS callbacks / debug directory detail
- [ ] ELF relocations and version symbols
- [ ] YARA-lite rule import for the scanner
- [ ] Overlay detection + appended-archive carving
- [ ] `binscope watch` — re-diff a file when a game updates

## Docs

- [Usage guide](docs/usage.md) · [Format coverage](docs/formats.md) ·
  [Signatures](docs/signatures.md) · [Changelog](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE). Built by
[@lunizura](https://github.com/lunizura) (UNS Informatika).
