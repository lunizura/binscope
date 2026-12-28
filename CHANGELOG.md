# Changelog

## 0.4.0 — 2026-12-28

Renamed from **binscope** to **bintriage** (Microsoft BinScope
collision); `binscope` CLI kept as deprecated alias, legacy config
fallback. Spec-first flagship pass:

- `info --json` and selected object payloads carry `schema_version: "1.0"`;
  documented in `docs/report-spec.md` with machine-readable
  `docs/schema/bintriage-report-v1.schema.json`, validated in tests.
- Golden corpus: deterministic synthetic PE/ELF/Mach-O/WASM samples with
  exact expected JSON in `tests/golden/` (`examples/make_golden.py`).
- Built-in signatures moved to editable `src/bintriage/data/signatures.json`
  (same format as user signature files; shipped in the wheel).
- GitHub Action `.github/actions/bintriage-triage` for CI triage of release
  binaries (JSON+HTML artifacts, optional per-file `max-hints` gate).
- Static demo page `docs/demo.html` with generated sample report.
- PyPI name check documented in `docs/pypi-name.md` (2026-12-28).
- Proof corpus: 23 cross-compiled PE/Mach-O/WASM/ELF files vs
  file/objdump/readelf/llvm tools, 244/244 decided checks agree,
  0% packed-hint false positives (`docs/proof-corpus.md`).
- Bounded fuzzing: 273k cases, 12 bug classes fixed incl. two
  ReDoS/backtracking hangs (`docs/fuzzing.md`).
- Stable `hint_details` ids/severities; Action warning-only gate +
  baseline compare input.
- GitHub Pages demo + canonical schema URL
  https://lunizura.github.io/bintriage/schema/bintriage-report-v1.schema.json

## 0.3.0 — 2026-12-12

Formats + analysis + audit release. Still zero dependencies.

- **Critical fix**: PE optional-header layout was wrong (subsystem/
  DllCharacteristics and data directories read 4 bytes late), so real PE
  files parsed with no imports/exports/resources and wrong mitigations.
  Fixed in both parsers and all fixture builders; cross-checked against
  `objdump`/`readelf` on real binaries. See AUDIT.md for the full audit
  (fuzzing, XSS/terminal-escape injection, regex DoS, caps everywhere).
- New formats: WebAssembly, Java .class, Android DEX, .NET assemblies
  (CLR/metadata/table counts), archives (zip/tar/gzip listing only with
  zip-bomb warning; xz/7z/rar magic detection). `info` auto-detects all
  of them; new `archive` subcommand.
- Deep dive v0.3: PE Authenticode certificate-table inventory (not
  validated), debug directory/PDB, bound imports, load config, exception
  directory; ELF dynamic tags in detail, version needs/defs, program
  headers, TLS segment, core-dump notes.
- Analysis v0.3: ssdeep-format fuzzy hash + compare (compatible-ish, not
  verified against libfuzzy; TLSH not implemented), impfuzzy,
  export/section hashes, encoded (base64/hex) string decoding, embedded
  file carving (listing only), x86/x64 prologue-heuristic function
  candidates, function-level fuzzy diff. New `carve`, `fuzzy` and
  `functions` subcommands; `strings --encoded`; `hash` gains
  ssdeep/impfuzzy.
- YARA-lite grows regex strings, hex jumps `[0-4]`, `#a` counts and
  `$a at/in` conditions (still a documented subset; modules and hex
  alternatives error clearly).
- CLI: `diff --html` report, shell `completions` (bash/zsh/fish),
  generated `man` page, global `--quiet`/`--verbose`, config file
  (`./.bintriage.json` or `~/.config/bintriage/config.json`) for
  json/no-color/quiet/verbose defaults and summary limits. `info --json`
  gains capped `deep`, `format_extra`/`dotnet` and `analysis` keys;
  ssdeep/function summary work is capped on large files with a note
  pointing at the dedicated commands.
- Performance: large-file hot paths 1.4–67× faster (see BENCHMARKS.md);
  `info`/`report`/listing commands memory-map large files (all parsers
  now accept mmap instead of silently returning empty results).
- HTML report: format-detail, deep-dive v0.3, fuzzy-hash, heuristic
  function, encoded-string and carved-embedded sections, all escaped
  and row-capped.

## 0.2.0 — 2026-12-12

Deep-dive release. Still zero dependencies.

- PE: resource tree (types/names/languages), manifest + version-info
  extraction, Rich header, TLS callbacks, delay imports, overlay detection
- ELF: symbol tables, relocations summary, notes (GNU build-id, ABI tag),
  GNU property features (IBT/SHSTK/ISA level)
- Mach-O: detailed load commands, code-signature superblob inventory,
  entitlements extraction
- YARA-lite: import simple YARA rules (text/hex strings, ascii/wide/nocase,
  any/all/N of them, boolean conditions, filesize) — documented subset,
  unsupported constructs error clearly
- Analysis: entropy series CSV/JSON export, string language/script
  heuristic (`strings --lang`), single-byte XOR key brute-force (`xor`)
- CLI: new `yara` and `xor` subcommands, `entropy --csv/--step`,
  `info` now includes the deep-dive data (`extra` in JSON)
- HTML report: PE resources/version/manifest, PE/ELF deep-dive and
  Mach-O load-command/code-signature sections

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
