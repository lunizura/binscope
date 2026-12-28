# bintriage 🔭

**Triage any binary in seconds** — PE / ELF / Mach-O / WebAssembly / Java /
DEX / .NET / archive parsing, entropy, strings, diffing, signature
scanning, carving, fuzzy hashing, struct overlays, and beautiful HTML
reports. **Zero dependencies.** Pure Python 3.10+ standard library.

[![CI](https://github.com/lunizura/bintriage/actions/workflows/ci.yml/badge.svg)](https://github.com/lunizura/bintriage/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/lunizura/bintriage/blob/main/LICENSE)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](https://github.com/lunizura/bintriage/blob/main/pyproject.toml)

![bintriage HTML report](https://raw.githubusercontent.com/lunizura/bintriage/main/docs/assets/report.png)

Formerly **binscope**; renamed 2026-12-28 to avoid confusion with
Microsoft BinScope/BinSkim. The `binscope` command remains as a
deprecated alias; legacy `.binscope.json` / `BINSCOPE_*` config still
loads. Not affiliated with Microsoft.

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
  drive bintriage correctly.
- **`--json` everywhere**, colourised terminal output, `--quiet`/`--verbose`,
  a config file for defaults/limits, shell completions, a man page, and
  sensible exit codes. Large files are memory-mapped where possible.

## One format, one job, proof

bintriage's contract is the **versioned JSON report**: `bintriage info --json`
emits `schema_version: "1.0"`, specified in
[docs/report-spec.md](https://github.com/lunizura/bintriage/blob/main/docs/report-spec.md)
with a machine-readable
[JSON Schema](https://lunizura.github.io/bintriage/schema/bintriage-report-v1.schema.json)
(canonical URL; same file as `docs/schema/bintriage-report-v1.schema.json` in-repo).
A deterministic [golden corpus](https://github.com/lunizura/bintriage/blob/main/docs/golden-corpus.md)
of synthetic PE/ELF/Mach-O/WASM samples pins the exact expected output in
tests, signatures are [editable data files](https://github.com/lunizura/bintriage/blob/main/docs/signatures.md),
CI triage is a ready-made
[GitHub Action](https://github.com/lunizura/bintriage/blob/main/docs/ci-triage.md),
and there is a [static demo](https://lunizura.github.io/bintriage/demo.html).
Proof: [cross-compiled PE/Mach-O/WASM/ELF corpus vs independent tools](docs/proof-corpus.md)
(244/244 decided checks agree, 0% packed-hint false positives) and
[bounded fuzzing](docs/fuzzing.md) (273k cases, 12 bug classes fixed)
with a generated sample report.

## Quickstart

```bash
pip install git+https://github.com/lunizura/bintriage   # or: pipx install .
bintriage info game.exe
bintriage report game.exe            # -> game-bintriage.html
bintriage strings game.dll --category url
bintriage compare old.json new.json  # CI regression gate: format/mitigation/RWX
bintriage diff old.dll new.dll --html diff.html   # what did the patch change?
bintriage scan game.exe -p "55 48 89 E5 ?? ??"
bintriage yara rules.yar game.exe     # YARA-lite subset
bintriage carve firmware.bin          # embedded files, listing only
bintriage fuzzy old.exe new.exe       # ssdeep similarity 0-100
bintriage functions game.exe          # heuristic function candidates
bintriage archive bundle.zip          # list members, extract nothing
bintriage xor packed.bin              # find single-byte XOR key
bintriage struct save.dat examples/save-header.json
bintriage completions bash            # or zsh / fish
bintriage man | man -l -              # generated man page
```

No install? It runs straight from a checkout:

```bash
PYTHONPATH=src python3 -m bintriage info /usr/bin/python3
```

Try it on the synthetic samples (generated, no real binaries needed):

```bash
python3 examples/make_samples.py /tmp/samples
bintriage info /tmp/samples/sample.exe
```

## Example output

```text
$ bintriage info sample.exe
bintriage sample.exe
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
  sha256      4d3c2569832a81c3a02e13042811ca855a56e6d1f28e81dc607443adbadf82dc
```

![bintriage info in terminal](https://raw.githubusercontent.com/lunizura/bintriage/main/docs/assets/terminal.png)

## Commands

| Command | What it does |
|---|---|
| `bintriage info FILE` | format, sections, imports, mitigations, deep dive, fuzzy hashes, hints |
| `bintriage strings FILE [-n N] [--category CAT] [--lang] [--encoded]` | categorised ASCII/UTF-16LE strings; decoded base64/hex blobs |
| `bintriage entropy FILE [--window N] [--csv]` | sliding-window entropy chart / CSV series |
| `bintriage diff A B [--html out.html]` | similarity, changed regions, section/string/import diff, HTML report |
| `bintriage scan FILE... [-p PATTERN] [-s sigs.json]` | hex signature scanning |
| `bintriage yara RULES FILE...` | YARA-lite rule matching (documented subset) |
| `bintriage xor FILE` | ranked single-byte XOR keys |
| `bintriage struct FILE def.json [--offset 0x..]` | parse a struct overlay |
| `bintriage report FILE [-o out.html]` | self-contained HTML report |
| `bintriage hash FILE` | md5/sha1/sha256 + imphash/impfuzzy/ssdeep |
| `bintriage hexdump FILE [--offset] [--length]` | hex dump a region |
| `bintriage carve FILE [--types pe,elf,zip,...]` | list embedded files (listing only) |
| `bintriage fuzzy FILE [FILE2] [--diff]` | ssdeep hash; compare two files |
| `bintriage functions FILE [--arch x64\|x86]` | heuristic function candidates |
| `bintriage archive FILE` | list archive members (nothing extracted) |
| `bintriage completions {bash,zsh,fish}` | shell completion script |
| `bintriage man` | man page (roff) |

Every command accepts `--json`; global `--no-color`, `--quiet`,
`--verbose` and `--config PATH` work before or after the subcommand.
`diff` exits `1` when files differ, `scan`/`yara` when nothing matches,
`carve`/`functions` when nothing is found — so they compose in scripts
and CI. Defaults and summary work/row limits can live in
`./.bintriage.json` or `~/.config/bintriage/config.json`
(see [usage guide](https://github.com/lunizura/bintriage/blob/main/docs/usage.md#configuration)).

## How is this different from pefile / LIEF / rabin2?

Honestly: those are deeper. pefile parses PE far more completely, LIEF can
*modify* binaries, rabin2 (radare2) is a full RE framework. bintriage is the
opposite trade-off — **zero dependencies, one command, instant triage**,
cross-format (PE+ELF+Mach-O+WASM+Java+DEX+.NET+archives in one tool), with
diffing, signature scanning, carving, fuzzy hashing, struct overlays and
shareable HTML reports built in. If you need to patch imports or
disassemble, reach for LIEF/radare2/Ghidra; if you need to know what a
file *is* in five seconds on any machine with Python, that's bintriage.

## Library use

```python
import bintriage
info = bintriage.parse(open("game.exe", "rb").read())
print(info["format"], info["arch"], [s["name"] for s in info["sections"]])
print(bintriage.capabilities(info))
print(bintriage.ssdeep_hash(open("game.exe", "rb").read()))
print(bintriage.parse_wasm(open("mod.wasm", "rb").read())["counts"])
```

## Agent skills

`skills/binary-triage`, `skills/patch-diff` and `skills/signature-hunt`
contain SKILL.md playbooks for AI coding agents (Claude Code, Codex, etc.).
Point your agent at them and it will triage binaries, diff patches and hunt
signatures using bintriage's JSON output instead of guessing.

## Roadmap

- [ ] `bintriage watch` — re-diff a file when a game updates
- [ ] DWARF / PDB symbol detail
- [ ] xz/7z/rar member listing (currently magic detection only)
- [ ] Verify ssdeep output byte-for-byte against libfuzzy

## Docs

- [Usage guide](https://github.com/lunizura/bintriage/blob/main/docs/usage.md) · [Format coverage](https://github.com/lunizura/bintriage/blob/main/docs/formats.md) ·
  [Signatures](https://github.com/lunizura/bintriage/blob/main/docs/signatures.md) · [Report spec](https://github.com/lunizura/bintriage/blob/main/docs/report-spec.md) · [Golden corpus](https://github.com/lunizura/bintriage/blob/main/docs/golden-corpus.md) · [CI triage Action](https://github.com/lunizura/bintriage/blob/main/docs/ci-triage.md) · [Demo](https://github.com/lunizura/bintriage/blob/main/docs/demo.html) · [Changelog](https://github.com/lunizura/bintriage/blob/main/CHANGELOG.md) ·
  [Audit notes](https://github.com/lunizura/bintriage/blob/main/AUDIT.md) · [Benchmarks](https://github.com/lunizura/bintriage/blob/main/BENCHMARKS.md)

## Related tools by lunizura

Part of a small ecosystem of free, open-source tools — if this one helped, these might too:

| Tool | What it does | Demo |
| :--- | :--- | :---: |
| **bintriage** | Zero-dependency binary triage: PE/ELF/Mach-O/Wasm/DEX parsing, entropy, strings, diffing, YARA-lite, HTML reports | — |
| [patchradar](https://github.com/lunizura/patchradar) | Semantic PE/ELF patch differ for spotting silent security fixes between builds | [Live](https://lunizura.github.io/patchradar/) |
| [sigforge](https://github.com/lunizura/sigforge) | Synthesises x86-64 AOB signatures that survive recompiles, with generated C++20 scanners | [Live](https://lunizura.github.io/sigforge/) |
| [structforge](https://github.com/lunizura/structforge) | Recovers C++ class/struct layouts from RTTI, vtables and heap dumps | [Live](https://lunizura.github.io/structforge/) |
| [codecforge](https://github.com/lunizura/codecforge) | Infers unknown binary formats from samples and generates round-trip-verified codecs | [Live](https://lunizura.github.io/codecforge/) |
| [wirespec](https://github.com/lunizura/wirespec) | Reverse-engineers wire protocols from pcap captures into Wireshark/Kaitai/C++ dissectors | [Live](https://lunizura.github.io/wirespec/) |
| [dllshim](https://github.com/lunizura/dllshim) | Generates proxy DLLs and live API tracers for x64 Windows binaries | [Live](https://lunizura.github.io/dllshim/) |
| [glbdiff](https://github.com/lunizura/glbdiff) | Semantic diff and CI budget gate for glTF/GLB 3D assets | [Live](https://lunizura.github.io/glbdiff/) |

Also by lunizura: [stardew-save-studio](https://github.com/lunizura/stardew-save-studio) (in-browser Stardew Valley save editor) and [gachaforge](https://github.com/lunizura/gachaforge) (gacha pity simulator, [live](https://lunizura.github.io/gachaforge/)).

## License

MIT — see [LICENSE](https://github.com/lunizura/bintriage/blob/main/LICENSE). Built by
[@lunizura](https://github.com/lunizura) (UNS Informatika).
