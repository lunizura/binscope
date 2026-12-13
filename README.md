# binscope 🔭

**Triage any binary in seconds** — PE / ELF / Mach-O / WebAssembly / Java /
DEX / .NET / archive parsing, entropy, strings, diffing, signature
scanning, carving, fuzzy hashing, struct overlays, and beautiful HTML
reports. **Zero dependencies.** Pure Python 3.10+ standard library.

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
- **More formats (v0.3)**: WebAssembly modules (sections, imports, exports),
  Java `.class` (constant pool, fields/methods), Android DEX (header, map
  list, string/type samples), .NET assemblies inside PE (CLR header,
  metadata streams, table row counts), and archives — zip/tar/gzip member
  listing (nothing extracted, zip-bomb ratio warning), xz/7z/rar detected
  by magic.
- **Deep dive**: PE resources + manifest/version info, Rich header, TLS
  callbacks, delay imports, overlay, Authenticode certificate-table
  *inventory* (signature not validated), debug directory/PDB path, bound
  imports, load config (CFG/SEH/security cookie), exception directory;
  ELF symbols, relocations, build-id, GNU property, dynamic tags
  (NEEDED/SONAME/RPATH/RUNPATH/RELRO/BIND_NOW), version needs/defs,
  program headers, TLS segment, core-dump notes; Mach-O load commands,
  code-signature + entitlements.
- **Entropy analysis**: overall, per-section, and sliding-window Shannon
  entropy with packing/obfuscation heuristics (high-entropy executable
  sections, packer section names, suspiciously few imports…).
- **Strings with brains**: ASCII + UTF-16LE extraction, categorised —
  URLs, IPs, emails, file paths, registry keys, format strings, and known
  APIs grouped by capability (injection, network, crypto, persistence,
  anti-debug…). Plus base64/hex blobs that decode to printable text
  (`strings --encoded`), a language/script heuristic, and single-byte
  XOR key brute-force.
- **Fuzzy hashing**: ssdeep-format hash + comparison, impfuzzy
  (import-list fuzzy hash), export/section hashes. Honest caveat: the
  ssdeep implementation is *compatible-ish* — same format and algorithm,
  not verified byte-for-byte against libfuzzy. TLSH is deliberately not
  implemented (a half-right TLSH would be worse than none).
- **Function candidates (heuristic)**: x86/x64 prologue-pattern scan with
  confidence ranking — labelled heuristic everywhere, *not* a disassembler.
- **Carving**: list embedded PE/ELF/ZIP/gzip/PNG/PDF files inside a blob
  (structurally validated, listing only — nothing written to disk).
- **YARA-lite**: run YARA rules — text/hex/regex strings, ascii/wide/nocase,
  hex jumps `[0-4]`, `any/all/N of them`, `#a` counts, `$a at/in`, boolean
  + `filesize` conditions. Honest documented subset (no modules, no hex
  alternatives); unsupported constructs error clearly.
- **Binary diffing** for patch analysis: similarity %, coalesced changed
  regions, section-level comparison, strings/imports added & removed,
  ssdeep similarity, optional HTML diff report and heuristic
  function-level fuzzy diff (`fuzzy --diff`).
- **Signature scanner**: hex patterns with `??` and nibble wildcards
  (`4D 5A ?? ?F`), JSON signature files, built-in set (crypto constants,
  archive headers, Unity IL2CPP / UPX markers…).
- **Struct overlay**: define a struct in JSON (`u32`, `i64`, `f32[3]`,
  `char[4]`…) and parse it at any offset — made for save files and
  proprietary game formats.
- **HTML reports**: one self-contained dark-theme file (inline CSS/SVG,
  zero external assets) with an entropy chart, sections, imports,
  capabilities, deep-dive/format/fuzzy/carved sections and filterable
  strings. Share it anywhere.
- **Agent skills included**: `skills/` ships SKILL.md playbooks
  (binary-triage, patch-diff, signature-hunt) so AI coding agents can
  drive binscope correctly.
- **`--json` everywhere**, colourised terminal output, `--quiet`/`--verbose`,
  a config file for defaults/limits, shell completions, a man page, and
  sensible exit codes. Large files are memory-mapped where possible.

## Quickstart

```bash
pip install git+https://github.com/lunizura/binscope   # or: pipx install .
binscope info game.exe
binscope report game.exe            # -> game-binscope.html
binscope strings game.dll --category url
binscope diff old.dll new.dll --html diff.html   # what did the patch change?
binscope scan game.exe -p "55 48 89 E5 ?? ??"
binscope yara rules.yar game.exe     # YARA-lite subset
binscope carve firmware.bin          # embedded files, listing only
binscope fuzzy old.exe new.exe       # ssdeep similarity 0-100
binscope functions game.exe          # heuristic function candidates
binscope archive bundle.zip          # list members, extract nothing
binscope xor packed.bin              # find single-byte XOR key
binscope struct save.dat examples/save-header.json
binscope completions bash            # or zsh / fish
binscope man | man -l -              # generated man page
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
  ssdeep      24:OnE1DWNQRb2Xp2vRWpX3f:OnE1DWNQRb2IJq
  impfuzzy    3:siBJJZ20dFvAaHFAEBAtJagzFi1/0yX/IN21n:tD/H6EBR/0yPL1n
  functions   1 candidate(s) (prologue heuristic, not a disassembler)
  hint only 7 imported functions — typical of packed binaries
  sha256      4d3c2569832a81c3a02e13042811ca855a56e6d1f28e81dc607443adbadf82dc
```

![binscope info in terminal](docs/assets/terminal.png)

## Commands

| Command | What it does |
|---|---|
| `binscope info FILE` | format, sections, imports, mitigations, deep dive, fuzzy hashes, hints |
| `binscope strings FILE [-n N] [--category CAT] [--lang] [--encoded]` | categorised ASCII/UTF-16LE strings; decoded base64/hex blobs |
| `binscope entropy FILE [--window N] [--csv]` | sliding-window entropy chart / CSV series |
| `binscope diff A B [--html out.html]` | similarity, changed regions, section/string/import diff, HTML report |
| `binscope scan FILE... [-p PATTERN] [-s sigs.json]` | hex signature scanning |
| `binscope yara RULES FILE...` | YARA-lite rule matching (documented subset) |
| `binscope xor FILE` | ranked single-byte XOR keys |
| `binscope struct FILE def.json [--offset 0x..]` | parse a struct overlay |
| `binscope report FILE [-o out.html]` | self-contained HTML report |
| `binscope hash FILE` | md5/sha1/sha256 + imphash/impfuzzy/ssdeep |
| `binscope hexdump FILE [--offset] [--length]` | hex dump a region |
| `binscope carve FILE [--types pe,elf,zip,...]` | list embedded files (listing only) |
| `binscope fuzzy FILE [FILE2] [--diff]` | ssdeep hash; compare two files |
| `binscope functions FILE [--arch x64\|x86]` | heuristic function candidates |
| `binscope archive FILE` | list archive members (nothing extracted) |
| `binscope completions {bash,zsh,fish}` | shell completion script |
| `binscope man` | man page (roff) |

Every command accepts `--json`; global `--no-color`, `--quiet`,
`--verbose` and `--config PATH` work before or after the subcommand.
`diff` exits `1` when files differ, `scan`/`yara` when nothing matches,
`carve`/`functions` when nothing is found — so they compose in scripts
and CI. Defaults and summary work/row limits can live in
`./.binscope.json` or `~/.config/binscope/config.json`
(see [usage guide](docs/usage.md#configuration)).

## How is this different from pefile / LIEF / rabin2?

Honestly: those are deeper. pefile parses PE far more completely, LIEF can
*modify* binaries, rabin2 (radare2) is a full RE framework. binscope is the
opposite trade-off — **zero dependencies, one command, instant triage**,
cross-format (PE+ELF+Mach-O+WASM+Java+DEX+.NET+archives in one tool), with
diffing, signature scanning, carving, fuzzy hashing, struct overlays and
shareable HTML reports built in. If you need to patch imports or
disassemble, reach for LIEF/radare2/Ghidra; if you need to know what a
file *is* in five seconds on any machine with Python, that's binscope.

## Library use

```python
import binscope
info = binscope.parse(open("game.exe", "rb").read())
print(info["format"], info["arch"], [s["name"] for s in info["sections"]])
print(binscope.capabilities(info))
print(binscope.ssdeep_hash(open("game.exe", "rb").read()))
print(binscope.parse_wasm(open("mod.wasm", "rb").read())["counts"])
```

## Agent skills

`skills/binary-triage`, `skills/patch-diff` and `skills/signature-hunt`
contain SKILL.md playbooks for AI coding agents (Claude Code, Codex, etc.).
Point your agent at them and it will triage binaries, diff patches and hunt
signatures using binscope's JSON output instead of guessing.

## Roadmap

- [ ] `binscope watch` — re-diff a file when a game updates
- [ ] DWARF / PDB symbol detail
- [ ] xz/7z/rar member listing (currently magic detection only)
- [ ] Verify ssdeep output byte-for-byte against libfuzzy

## Docs

- [Usage guide](docs/usage.md) · [Format coverage](docs/formats.md) ·
  [Signatures](docs/signatures.md) · [Changelog](CHANGELOG.md) ·
  [Audit notes](AUDIT.md) · [Benchmarks](BENCHMARKS.md)

## Related tools by lunizura

Part of a small ecosystem of free, open-source tools — if this one helped, these might too:

| Tool | What it does | Demo |
| :--- | :--- | :---: |
| **binscope** | Zero-dependency binary triage: PE/ELF/Mach-O/Wasm/DEX parsing, entropy, strings, diffing, YARA-lite, HTML reports | — |
| [patchradar](https://github.com/lunizura/patchradar) | Semantic PE/ELF patch differ for spotting silent security fixes between builds | [Live](https://lunizura.github.io/patchradar/) |
| [sigforge](https://github.com/lunizura/sigforge) | Synthesises x86-64 AOB signatures that survive recompiles, with generated C++20 scanners | [Live](https://lunizura.github.io/sigforge/) |
| [structforge](https://github.com/lunizura/structforge) | Recovers C++ class/struct layouts from RTTI, vtables and heap dumps | [Live](https://lunizura.github.io/structforge/) |
| [codecforge](https://github.com/lunizura/codecforge) | Infers unknown binary formats from samples and generates round-trip-verified codecs | [Live](https://lunizura.github.io/codecforge/) |
| [wirespec](https://github.com/lunizura/wirespec) | Reverse-engineers wire protocols from pcap captures into Wireshark/Kaitai/C++ dissectors | [Live](https://lunizura.github.io/wirespec/) |
| [dllshim](https://github.com/lunizura/dllshim) | Generates proxy DLLs and live API tracers for x64 Windows binaries | [Live](https://lunizura.github.io/dllshim/) |
| [glbdiff](https://github.com/lunizura/glbdiff) | Semantic diff and CI budget gate for glTF/GLB 3D assets | [Live](https://lunizura.github.io/glbdiff/) |

Also by lunizura: [stardew-save-studio](https://github.com/lunizura/stardew-save-studio) (in-browser Stardew Valley save editor) and [gachaforge](https://github.com/lunizura/gachaforge) (gacha pity simulator, [live](https://lunizura.github.io/gachaforge/)).

## License

MIT — see [LICENSE](LICENSE). Built by
[@lunizura](https://github.com/lunizura) (UNS Informatika).
