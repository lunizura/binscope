# Fuzzing

bintriage parses untrusted binaries, rule text, signature/struct JSON
and report JSON, so its parsers are mutation-fuzzed with a bounded,
deterministic harness: [`examples/fuzz_smoke.py`](../examples/fuzz_smoke.py).
It is a smoke harness, not a coverage-guided fuzzer — no libFuzzer/AFL
instrumentation, just structured mutation of known-good seeds with a
strict oracle, sized to run in CI or before a release.

## Running it

```sh
python examples/fuzz_smoke.py                  # ~10 s, seed 1
python examples/fuzz_smoke.py --seconds 60 --seed 42
python examples/fuzz_smoke.py --iterations 500 # case cap instead
```

Exit code is 1 when any failure is found. A small seeded slice also
runs in the test suite (`tests/test_fuzz_regressions.py`), together
with a deterministic regression test per bug class below; the long
runs stay out of CI.

## Method

**Seeds.** The golden corpus (`tests/golden/`: PE/ELF/Mach-O/WASM),
the synthetic samples from `examples/make_samples.py`, stdlib-built
ZIP/TAR/gzip archives, header-shaped Java-class/DEX seeds, YARA rule
texts covering the supported subset, and the golden `info --json`
reports for dict-shaped inputs. The exploratory rounds additionally
used the richer synthetic builders from the test suite (PE resources/
TLS/delay imports/Rich header, deep PE directories, ELF
symbols/dynamic/core, Mach-O load commands/code signature, fat
Mach-O, .NET PE).

**Mutators.** Byte flips biased to the header; structured field
overwrites (1/2/4/8-byte fields set to extreme values such as 0,
2³¹, 2⁶⁴−1, in either endianness); truncation (including systematic
prefixes of every seed) and extension; splicing chunks between
seeds; region fills; chunk duplication/deletion; magic insertion;
field arithmetic; LEB128 continuation-byte runs; pure random bytes
with and without a magic prefix. Text/JSON inputs get token-level
mutation (YARA rules), random JSON values spliced into report/info
dicts (including `inf`/`nan`/huge ints), and malformed
signature/struct definitions and limits.

**Targets.** `formats` (`parse`/`detect`/`parse_pe`/`parse_elf`/
`parse_macho`), `formats_extra` (WASM/Java/DEX/.NET/archives),
`extra` (collectors + section hash), `pe_extra`, `elf_macho_extra`,
`deep_extra` (`pe_deep`/`elf_deep`), `analysis_v3` (summary, carve,
encoded strings, function heuristic, ssdeep, section hashes),
`yara_lite` (parse + match), `structparse`, `scan`, and `compare`.

**Oracle.** A case fails on an unexpected exception (only documented
errors are allowed: `YaraLiteError`, `ValueError` from
`scan`/`structparse` validation), a per-call timeout (2 s), a result
that is not strictly JSON-serialisable (`allow_nan=False`), or an
absurdly large result. Targeted hang probes (repetitive data against
regex/hex-jump/overlapping-section patterns) complement the random
rounds, since random mutation rarely builds those shapes.

## Recorded runs (2026-12-28)

Pre-fix exploratory rounds, ~4 minutes total:

| Round | Budget | Cases | Target calls | Result |
| --- | ---: | ---: | ---: | --- |
| Bytes, seed 1 | 90 s | 23,447 | 195,362 | direct sub-parser `struct.error` class |
| Bytes, richer seeds, seed 2 | 70 s | 26,623 | 221,575 | same class only |
| Text/JSON, seed 7 | 75 s | 75,112 | 206,867 | yara/extra/compare/scan classes below |
| Targeted hang probes | — | — | — | 3 hangs below |

Post-fix verification, ~2.5 minutes total, zero failures:

| Round | Budget | Cases | Target calls |
| --- | ---: | ---: | ---: |
| Bytes, seed 3 | 45 s | 20,861 | 173,655 |
| Text/JSON, seed 11 | 45 s | 57,597 | 158,705 |
| `fuzz_smoke.py --seed 1` | 15 s | 14,543 | 85,669 |
| `fuzz_smoke.py --seed 42` | 60 s | 55,108 | 321,559 |

The first `fuzz_smoke.py` run found one last bug (compare `sha256`
passthrough, in the list below) and was clean on re-run after the
fix. The seed-42 run initially flagged ~30 MB scan output; that is
bounded by the documented `max_hits` × (pattern + context) constants
and codified by an existing audit test (10,000 hits at clamped
context), so it is recorded as a limitation below, not a bug.
In total: ~125k cases / ~624k target calls pre-fix, ~148k cases /
~740k target calls post-fix. The byte parsers in `pe_extra`,
`deep_extra`, `elf_macho_extra` and `formats_extra` produced no
crashes or hangs in any round; every bug was in a direct-entry
wrapper, a text/JSON-input surface, or a work-amplification path.

## Bugs found and fixed

1. **`formats` direct sub-parsers raised on truncation.**
   `parse_pe`/`parse_elf`/`parse_macho` leaked `struct.error` for
   truncated headers (including a fat slice too small for its
   header), contradicting the module contract; only `parse()`
   degraded gracefully. They now return the same `error` dict as
   `parse()`, and non-bytes input degrades to `unknown`/`error`
   instead of `TypeError`.
2. **`yara_lite` lexer crashed on non-ASCII.** `str.isalpha()`/
   `isdigit()` accept `é`, `²`, Arabic-Indic digits, which the ASCII
   identifier/number regexes then failed to match (`AttributeError:
   'NoneType' object has no attribute 'end'`). The lexer now checks
   ASCII ranges and raises `YaraLiteError`.
3. **`yara_lite` regex lone surrogates** raised
   `UnicodeEncodeError` during translation instead of
   `YaraLiteError`.
4. **`yara_lite` regex adjacent overlapping quantifiers hung.**
   `a*a*a*a*b`, `.*.*b`, `[a-z]*[a-z]*b` etc. passed the ReDoS guard
   (no quantified group) and backtracked combinatorially (>35 s on
   2 KB of `a`). The translator now tracks each atom's possible
   first-byte set and rejects adjacent variable quantifiers over
   overlapping sets; disjoint ones (`[a-z]*[0-9]*`, `\d+\s+\w+`)
   still work.
5. **`yara_lite` hex jumps hung.** `{41 [0-10000] [0-10000] 42}` on
   20 KB of `A` partitioned the gap combinatorially in the regex
   engine (>40 s). Jump patterns are now matched with a reverse
   bitmask DP (byte segments AND shifted match masks; a jump is a
   range-shift OR computed by doubling), verified against brute
   force on random small patterns. The same case now takes ~1 ms.
6. **`yara_lite.match_rules`** raised `TypeError`/`AttributeError`
   for malformed rule arguments/objects instead of `YaraLiteError`.
7. **`scan` limits and output size.** `max_hits=0`/negative returned
   one hit; `context=nan`/`inf`/`None` and non-integer `max_hits`
   raised `TypeError`/`OverflowError` instead of `ValueError`;
   non-bytes data crashed in `bytes.find`.
8. **`compare` non-finite/malformed report fields.** `inf`/`nan`
   size/entropy/bits leaked into the diff (not JSON-serialisable)
   and `int(inf)` raised `OverflowError`; a non-list `libraries`
   raised `TypeError`; a non-string `sha256` (e.g. `NaN`) passed
   through verbatim; huge-int size deltas overflowed
   `delta_percent`. Non-finite numbers are now treated as missing,
   like non-numbers.
9. **`extra` malformed `info` dicts.** `collect_analysis_summary` /
   `section_md5_hash` promised never to raise but crashed on
   non-list `sections`, `inf`/`nan`/string section offsets/sizes,
   lone-surrogate section names, and non-bytes data.
10. **`formats_extra.detect_dotnet`** crashed on a parsed dict whose
    `directories` was an int/bool, and substring-matched `"clr"` in
    arbitrary strings.
11. **`structparse`** crashed on `memoryview` data, accepted `str`
    data into a `TypeError`, and accepted `offset=True`.
12. **Work amplification in `analysis_v3`.** `section_hashes`
    re-ran the per-byte ssdeep loop per section: 128 sections over
    the same 200 KB took 20 s. Identical ranges are now cached and
    total ssdeep bytes are budgeted relative to file size (rows past
    the budget report `"ssdeep": None`; md5/sha256 always compute).
    `find_functions` rescanned overlapping section ranges once per
    section; ranges are now merged. Non-finite limit arguments
    (`max_results=inf`, `elf_symbols(limit=inf)`) raised
    `OverflowError` in the clamp helpers.

## Limitations

- Mutation is unguided: no coverage feedback, so deep parser states
  reachable only through valid checksums/compressed payloads are
  under-explored. Seeds are small synthetic files, not a real-world
  corpus.
- The per-call timeout uses `SIGALRM` where available (Unix); on
  other platforms a hang would stall the harness instead of failing
  a case.
- The regex adjacent-quantifier guard is a heuristic (first-byte
  sets), like the existing nested-quantifier guard — it rejects the
  known catastrophic shapes, it is not a proof of linear time.
- `scan` output is bounded by `max_hits` × (pattern length +
  context) hex, which at the defaults with maximum context is tens
  of megabytes of JSON. That is the documented/tested contract;
  callers who need a smaller payload should pass a smaller
  `max_hits`/`context`.
- `section_hashes` ssdeep budget: sections past the budget report
  `"ssdeep": None` rather than a hash of a prefix, so consumers must
  already tolerate `None` there.
