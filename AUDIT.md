# Historical audit (v0.3 era; superseded by docs/proof-corpus.md and docs/fuzzing.md)

# bintriage audit — v0.3 workstream A (2026-12-12)

Scope: existing parsers/analysis (`formats`, `pe_extra`, `elf_macho_extra`,
`yara_lite`, `analysis`, `analysis_extra`, `diff`, `scan`, `structparse`,
`report`, `cli`, `extra`), plus the synthetic sample generator and two test
fixture builders that encoded a wrong PE layout. No new features; fixes are
surgical. The in-flight v0.3 modules from parallel workstreams
(`analysis_v3`, `deep_extra`, `formats_extra`) were **not** audited except
for one PE-offset bug in `formats_extra` (below).

## Method

- **Cross-check vs system tools**: 65 real ELF files sampled from
  `/usr/bin`, `/lib/x86_64-linux-gnu/*.so.*` and Python `.so` libs,
  comparing sections (name/offset/size), entry point, `DT_NEEDED`,
  interpreter, and dynamic symbols against `readelf -W`; synthetic
  PE/ELF/Mach-O samples against `file`, `objdump -x/-p`, `readelf`.
- **Fuzzing**: 6,017 mutated inputs (truncations at every length step,
  random byte flips, header-field overwrites with `0xFFFFFFFF` /
  `0x80000000` / `0xFFFF…`, random data behind each magic) × ~22 parser
  entry points with a 2 s per-call timeout, plus 600 mutated YARA rule
  texts. Final run: **zero uncaught exceptions, zero timeouts** (slowest:
  XOR brute force, ~1.7 s on a 27 KB binary — see residual risks).
- **Targeted probes** for XSS, terminal escapes, regex DoS, overlapping
  sections, huge counts/offsets, recursion, and integer/negative sizes.
- Regression tests: `tests/test_audit.py` (39 tests). Full suite after
  fixes: **560 passed, 5 failed** — all 5 failures pre-date this audit
  (see "Pre-existing failures").

## Cross-check results

- ELF sections/entry/`DT_NEEDED`/interpreter/dynamic imports matched
  `readelf` exactly on all 65 files (only difference: readelf displays
  the null section's name as `NULL`, bintriage as `""`).
- ELF exports did **not** match: only `STT_FUNC` symbols were reported,
  missing OBJECT/NOTYPE/IFUNC/TLS exports (32/65 files; e.g. libc
  version symbols, C++ vtables). Fixed; exports now match `readelf`
  exactly on spot-checked files including libc (3,136 exports).
- The synthetic PE sample disagreed with `objdump` (subsystem 0,
  "invalid NumberOfRvaAndSizes"), which exposed the critical bug below.
  GNU objdump does not recognise Mach-O here; the Mach-O sample was
  verified against `file` (arch/PIE agree) and the spec offsets.

## Findings and fixes

### Critical

1. **PE optional-header layout was wrong** (`formats.py`, `pe_extra.py`,
   `formats_extra.py`, `examples/make_samples.py`,
   `tests/test_pe_extra.py`, `tests/test_formats_extra.py`).
   Subsystem/DllCharacteristics were read at offsets 108/110 (PE32+) —
   that is `NumberOfRvaAndSizes` — and data directories were read
   4 bytes late. The synthetic sample and test builders wrote the same
   wrong layout, so tests passed while **real PE files parsed with no
   imports/exports/resources/TLS/delay-imports and wrong mitigations**
   (ASLR/DEP/CFG derived from the directory count). Fixed to the
   standard layout (Subsystem 68, DllCharacteristics 70,
   NumberOfRvaAndSizes 108/92, directories after it) in both parsers
   and all fixture builders; the sample now agrees with `objdump`.
   Note: `deep_extra` (parallel workstream) already detected this and
   supports the old "legacy-shifted" layout heuristically; that code is
   now unnecessary for the shipped samples but harmless.

### High (crash / hang / injection on hostile input)

2. **Fat Mach-O self-reference → `RecursionError`** (slice offset pointing
   at the fat header itself; nested fat headers branch exponentially).
   Depth-capped; fat64 (`CAFEBABF`) also now detected and parsed.
3. **Terminal escape injection in CLI output**: section/import/string
   names containing ESC sequences were printed raw (colour, OSC
   hyperlink/clipboard, title, screen-clear). All text output is now
   sanitised; bintriage's own colours go through placeholders so even
   SGR sequences from the file are stripped. JSON output was already
   safe. Error messages sanitised too.
4. **Regex DoS in string categorisation**: the email pattern
   `[\w.+-]+@…` backtracked quadratically over a long word-char string
   (20 KB ≈ 4.2 s, 200 KB ≈ minutes) — reachable via `strings`,
   `report`, and `diff` on any binary with a long printable run.
   Bounded quantifiers + scan capped at 16 KB. Similar quadratic
   shape-regexes in `detect_string_language` are now length-gated.
5. **YARA-lite crashes/hangs**: `not`×5000 or `(`×5000 →
   `RecursionError` (now a clean depth-cap error at 100); a 20 000-term
   `and` chain crashed validation/evaluation (both now iterative);
   hex-block comment stripping was quadratic over unterminated `/*`
   (60 KB ≈ 18 s; now a linear scan); a 5 000-char text string over
   200 KB of partial matches took ~5 s via regex (literal search now
   uses `bytes.find`); lexer sliced the remaining input per token
   (quadratic on large rule files) and accepted 5 000-digit numbers
   (`ValueError`/`OverflowError` from `int`/`float` — now capped).
   Text strings capped at 8 192 chars, hex strings at 4 096 bytes.
6. **Rich-header search quadratic** over decoy `Rich` markers
   (rescan per marker), and a truncated trailing `Rich` made it return
   `None` instead of the real header. Now a bounded window + dword
   index (linear), truncated decoys skipped.
7. **Overlapping-section work amplification**: `packing_hints`
   recomputed entropy per section (2 000 sections claiming the whole
   file = hang); `elf_relocations` rescanned overlapping relocation
   sections without a global cap (500 sections → 2 M entries, 6 s);
   PE resource parsing copied every entry blob even when unused;
   `diff_binaries` copied/diffed every claimed section. All now have
   caches/budgets/caps (relocations report `truncated: true`).
8. **Scan hit/context flood**: a 2-byte signature over a crafted file
   produced unbounded hit dicts, and `--context 1000000000` hex-dumped
   the whole file per hit. Hits capped at 10 000, context clamped to
   1 024, pattern length capped at 4 096 tokens.
9. **ELF `.dynsym`/`.dynamic` size fields trusted past EOF**: a huge
   `sh_size` raised `struct.error` and lost the whole parse; tiny
   `sh_entsize` looped over the file. Counts now bounded by file bytes,
   minimum entry sizes enforced, global scan budgets added.
10. **Struct overlay negative counts**: `char[-1]` produced a negative
    struct size and returned nearly the whole file as the field value.
    Counts, field shapes, and `endian` are now validated (`ValueError`).

### Medium (wrong results / unbounded output / tracebacks)

11. PE: bad import/export name RVAs fell back to offset 0 (library
    reported as `"MZ"`); section count uncapped (60 000 sections →
    5.4 MB HTML report); unknown optional-header magic treated as
    PE32; fields read past a short optional header. All fixed
    (sections capped at the spec maximum of 96; report rows capped
    at 512 with a "more sections" note; imports capped at 512 libs /
    65 536 functions total, same for delay imports).
12. Mach-O: `LC_ENCRYPTION_INFO` (0x21) was misread as a dylib import;
    `LC_LOAD_UPWARD_DYLIB` (0x23) was missing; segment/dylib fields
    were read past `cmdsize`; total sections per slice uncapped
    (512 cmds × 256). Fixed.
13. ELF: invalid class/encoding bytes were silently treated as
    32-bit/big-endian; extended section/program numbering
    (`e_shnum=0`, `SHN_XINDEX`, `PN_XNUM`) was ignored, yielding zero
    sections on very large objects; section/program entry sizes below
    the struct size were trusted. Fixed.
14. RVA→offset mapping used `max(vsize, raw_size)`, so RVAs in the
    zero-fill tail beyond raw data read unrelated file bytes. Now
    raw-size only (`formats.py`, `pe_extra.py`).
15. Parameter validation: `extract_strings(min_len<=0)` flooded empty
    strings / crashed on huge values; `entropy_windows(window<=0)`
    raised a bare `range()` error or returned `[]`; negative
    `hexdump` offset, negative diff `coalesce_gap` (region flood),
    negative CLI `--limit`, non-finite entropy in CSV/JSON export,
    malformed signature/struct JSON raising `TypeError`/
    `AttributeError`. All now clean `ValueError`s (CLI exit 2).
    Window/step sizes that would produce >1 M entropy windows are
    rejected. Diff regions capped at 100 000 (`regions_truncated`)
    and the byte diff itself is now big-int XOR instead of a per-byte
    Python loop.
16. CLI: a directory argument (or permission error) produced a
    traceback; now exit 2 with a clean message. `BrokenPipeError`
    handled.
17. HTML report: escaping was already correct everywhere (filename,
    section/import/string names, manifest, entitlements, version
    info — verified with `<script>`/`<svg onload>` payloads); added
    control/bidi-character neutralisation in `_esc` as defence in
    depth, and the section/import row caps above.

### Low

18. `collect_extra` crashed on a non-dict `info`; `_lc_str` and segment
    names in `elf_macho_extra` could read past the slice end into the
    next architecture; `parse()` now also catches `ValueError`/
    `RecursionError` as a safety net.

## Caps introduced (silent truncation unless noted)

PE sections 96 · PE imports 512 libs/65 536 funcs · ELF sections
65 536, dynsym scan 262 144, dynamic scan 65 536 · Mach-O sections
8 192/slice, fat archs 32 · relocations scan 1 000 000 (`truncated`
flag) · scan hits 10 000, pattern 4 096 tokens, context ≤1 024 ·
diff regions 100 000 (`regions_truncated` flag) · YARA text 8 192
chars, hex 4 096 bytes, condition depth 100, number literals 32 chars ·
entropy windows 1 000 000 · struct array count 1 000 000 · report
512 section rows (noted in output), 128 import libraries.

## Residual risks (honest)

- **Whole-file-in-memory design**: every entry point takes `bytes`;
  `extract_strings` returns an unbounded list (a 100 MB file of short
  strings → tens of millions of dicts). Bounded by input size, but
  large-file streaming is out of scope here.
- **XOR brute force** is ~1.5 s on a 27 KB binary (255 keys × scoring);
  sample-capped at 64 KB by default, so it does not grow with file
  size, but it is not fast.
- **YARA regex subset** ReDoS guard is heuristic (documented in the
  module); wide+nocase text strings still use the regex path.
  Rule files with very many rules/strings scale linearly in
  rules × file size with no global budget.
- **Report output path**: the default name is derived from the input
  basename in the CWD (no traversal — tested), but an explicit `-o`
  is honoured as given, and an existing file/symlink at the output
  path is overwritten without prompting, like most CLI tools.
- **Direct `parse_pe`/`parse_elf`/`parse_macho`** may still raise
  `struct.error` on truncated headers; `parse()` is the graceful
  entry point. Caps above truncate silently in a few places (scan
  hits, PE sections) where the return shape has no flag.
- **New v0.3 modules** (`analysis_v3`, `deep_extra`, `formats_extra`
  beyond the PE offset) were being written in parallel and were not
  fuzzed/audited in this pass.

## Pre-existing failures (not caused by this audit)

5 tests fail because the parallel YARA v0.3 workstream added regex
strings, hex jumps, `#a` counts, and `$a at …`, while
`tests/test_yara_lite.py` and `tests/test_v02_integration.py` still
assert those constructs are unsupported. The feature workstream (or
whoever integrates) should update those expectations; the constructs
themselves work and are covered by `tests/test_yara_v3.py`.
