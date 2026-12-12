# Changelog

## 0.1.0 — 2026-12-11

Initial release.

- PE32/PE32+, ELF 32/64 (LE/BE) and Mach-O 32/64 + fat parsers, pure stdlib
- Entropy (overall/per-section/sliding-window) with packing heuristics
- Categorised ASCII + UTF-16LE strings; capability hints from imports
- md5/sha1/sha256 + imphash
- Binary diff: similarity, changed regions, section/string/import diff
- Hex signature scanner with `??`/nibble wildcards + built-in signature set
- Struct overlay parser (JSON definitions)
- Self-contained dark-theme HTML reports with entropy chart
- CLI with `--json` everywhere; agent skills pack in `skills/`
- 109 tests, synthetic sample generator in `examples/`
