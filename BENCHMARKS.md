# Benchmarks — v0.3 performance pass

Before/after timings for the large-file hot paths (`analysis.py`, `scan.py`,
`diff.py`, CLI), plus memory behaviour and the caps that keep pathological
inputs from exhausting RAM.

## Methodology

- **Datasets** (100 MiB each): `random` (seeded `random.randbytes`),
  `zeros`, `structured` (repeating 64 KiB block of random code-like bytes +
  ASCII/UTF-16 strings incl. URLs, paths, API names + zero padding), and
  `real-elf` (first 100 MiB of a real 146 MiB `libLLVM.so`).
- **Timing**: best of 2–3 reps per cell (`time.perf_counter`), same harness
  and datasets before and after. Results (string counts, hashes, hit counts,
  changed-byte counts) were identical before/after except where a cap noted
  below applies.
- **Machine**: AMD EPYC 9D64 host, Python 3.12.3, but the process was
  limited to ~1.5 shared CPUs with other work running concurrently, so
  absolute times are roughly 5× slower than a dedicated desktop core.
  Treat the **ratios** as the result, not the seconds.
- **Baseline**: v0.2.0 code as of the start of the v0.3 pass. Two
  comparability notes: the security pass that landed in parallel added a
  10,000-hit cap to `scan` (the `real-elf` builtin scan previously returned
  21,434 hits and now truncates at 10,000, which flatters that one cell)
  and a 64 MiB section-entropy budget in `packing_hints`; `report` numbers
  include `collect_extra` work outside this pass.

## Results (seconds, best of reps, 100 MiB inputs)

| Benchmark | Before | After | Speedup |
|---|---:|---:|---:|
| random: entropy | 9.21 | 6.36 | 1.4× |
| random: entropy_windows(1024) | 14.89 | 7.28 | 2.0× |
| random: hashes | 0.71 | 0.50 | 1.4× |
| random: extract_strings(4) | 29.09 | 10.82 | 2.7× |
| random: scan builtin (15 sigs) | 2.22 | 0.89 | 2.5× |
| random: scan wildcard `4D 5A ?? ?F` | 0.12 | 0.07 | 1.7× |
| random: packing_hints | 12.87 | 6.56 | 2.0× |
| zeros: entropy | 11.09 | 1.27 | 8.7× |
| zeros: entropy_windows(1024) | 11.62 | 0.17 | 67.5× |
| zeros: hashes | 0.70 | 0.50 | 1.4× |
| zeros: extract_strings(4) | 15.89 | 2.06 | 7.7× |
| zeros: scan builtin (15 sigs) | 2.18 | 0.63 | 3.5× |
| zeros: scan wildcard `4D 5A ?? ?F` | 0.11 | 0.04 | 2.9× |
| zeros: packing_hints | 14.59 | 1.31 | 11.2× |
| structured: entropy | 13.78 | 6.59 | 2.1× |
| structured: entropy_windows(1024) | 15.72 | 7.21 | 2.2× |
| structured: hashes | 0.70 | 0.51 | 1.4× |
| structured: extract_strings(4) | 58.89 | 9.16 | 6.4× |
| structured: scan builtin (15 sigs) | 1.28 | 0.70 | 1.8× |
| structured: scan wildcard `4D 5A ?? ?F` | 0.09 | 0.04 | 2.1× |
| structured: packing_hints | 8.98 | 6.34 | 1.4× |
| real-elf: entropy | 9.52 | 6.24 | 1.5× |
| real-elf: entropy_windows(1024) | 10.71 | 6.47 | 1.7× |
| real-elf: hashes | 0.67 | 0.51 | 1.3× |
| real-elf: extract_strings(4) | 45.22 | 6.14 | 7.4× |
| real-elf: scan builtin (15 sigs) | 2.17 | 0.81 | 2.7× |
| real-elf: scan wildcard `4D 5A ?? ?F` | 0.17 | 0.06 | 3.0× |
| real-elf: packing_hints | 12.87 | 6.66 | 1.9× |
| diff structured: identical | 17.54 | 0.37 | 47.5× |
| diff structured: ~1000 scattered bytes | 12.26 | 0.59 | 20.7× |
| diff structured: completely different | 26.33 | 0.88 | 29.8× |
| diff_binaries structured: scattered | 104.11 | 9.21 | 11.3× |
| diff random: identical | 11.41 | 0.36 | 31.5× |
| diff random: ~1000 scattered bytes | 9.21 | 0.57 | 16.2× |
| diff random: completely different | 23.56 | 0.75 | 31.4× |
| diff_binaries random: scattered | 53.78 | 11.63 | 4.6× |
| report: real-elf 100MiB | 56.23 | 25.39 | 2.2× |
| report: structured | 50.31 | 28.12 | 1.8× |

## What changed

- **diff** (`diff.py`): no more per-byte Python loop. Recursive block
  comparison (1 MiB → 64 KiB → 4 KiB leaves) skips equal blocks with C
  memcmp; differing leaves are XORed as big ints and differing runs found
  by a C regex. Identical files cost one memcmp pass. `diff_binaries`
  compares string *value sets* directly (no categorised dicts), uses
  `nsmallest(200)` instead of sorting the whole difference, skips string
  extraction entirely for identical inputs, and diffs sections via
  memoryview slices (no section copies).
- **strings** (`analysis.py`): the UTF-16 regex is reformulated
  `P(0P){min-1,}0` instead of `(P0){min,}` — identical matches, but the
  engine can charset-skip non-printable regions (~10× on zero padding).
  ASCII/UTF-16 streams are merged instead of collect-then-sort.
  `categorise` puts necessary-condition substring guards in front of each
  regex, resolves API names through a precomputed dict (was: lowercasing
  ~55 API names per string), and caches results in a bounded cache.
  `extract_strings(..., limit=N)` stops scanning once N strings are found.
- **entropy** (`analysis.py`): adaptive histogram — `set` + `bytes.count`
  per distinct value for low-distinct data (zero padding, sparse sections;
  several × faster), chunked `Counter` otherwise; entropy sum via a
  `c·log2(c)` table and C-level `map`+`sum`; constant windows short-circuit.
  High-distinct entropy remains `Counter`-bound (~1.5×); that is the
  zero-dependency floor without numpy. `packing_hints` accepts a
  precomputed `overall_entropy` so the CLI computes it once, not 3×.
- **scan** (`scan.py`): patterns parsed/compiled once and cached; exact
  patterns use `bytes.find`; wildcard patterns anchor on their longest
  literal run and verify candidates with a masked integer compare;
  signatures sharing a pattern scan the data once. Only anchorless
  patterns (all wildcards/nibbles) still use the regex engine.
- **hashes**: md5+sha1+sha256 fed from one chunked pass instead of three
  passes over the input.
- **CLI** (`cli.py`): files ≥ 1 MiB are memory-mapped for the commands
  whose whole path accepts mmap (`strings`, `entropy`, `scan`, `diff`,
  `hash`); `strings` text mode streams line-by-line and `--limit` stops
  the scan; `hexdump`/`struct` read only the requested window;
  `info`/`entropy` compute overall entropy once.

## Memory behaviour and caps

Peak RSS measured per CLI invocation (baseline interpreter ≈ 212 MiB in
this environment; mmap'd file pages count toward RSS but are evictable
page cache, not heap):

| Invocation | Peak RSS | Notes |
|---|---:|---|
| `hexdump` at end of 1 GiB sparse file | 212 MiB (= baseline) | windowed read |
| `strings --limit 10` on 100 MiB structured | 212 MiB | scan stops early |
| `strings` text on 100 MiB structured (1.46M strings) | 212 MiB | streaming |
| `strings --json` on 100 MiB structured | 1910 MiB | JSON needs the full list + dump |
| `diff` 100 MiB vs itself (mmap) | 363 MiB | mapped pages + baseline |
| `info` on 100 MiB structured (bytes read) | 363 MiB | one heap copy of the file |
| `report` on 100 MiB structured | 572 MiB | file copy + all extracted strings |
| `hash`/`scan`/`entropy` on 1 GiB sparse (mmap) | ~1040 MiB | faulted-in file pages (reclaimable) |

Behaviour at 1 GiB scale, by design:

- **Auxiliary memory is O(chunk), not O(file)**, for entropy, hashes,
  scan (plus hits), diff (plus regions), and streaming `strings` text
  mode. Inputs may be `mmap` objects throughout `analysis`/`scan`/`diff`.
- **Caps** (from the security pass, preserved): `scan` returns at most
  `MAX_SCAN_HITS = 10_000` hits (override with `max_hits=`), `diff_bytes`
  at most `MAX_DIFF_REGIONS = 100_000` regions with `regions_truncated`
  set and `changed_bytes` still exact (override with `max_regions=`),
  `entropy_windows` refuses > 1M windows, `packing_hints` bounds total
  section-entropy work to a 64 MiB budget.
- **Known remaining costs**: `info`/`report` read the file into heap bytes
  because `collect_extra`'s helpers reject `mmap` (fixing that is a
  one-line `_as_bytes` change in `elf_macho_extra.py`, outside this pass);
  `report` extracts *all* strings before displaying a subset and computes
  overall entropy twice (it can now pass `overall_entropy=` to
  `packing_hints`); `strings --json` materialises the list and the JSON
  text. For a 1 GiB random file (~12M strings) prefer text mode or
  `--limit`.

## Correctness

Optimisations are behaviour-preserving and were verified by an equivalence
fuzz against the pre-pass implementations (300+ sampled inputs across
entropy/windows/strings/hashes/hexdump/packing-hints/categorise, scan
including the hit cap, 400 diff trials × 5 coalesce gaps, `diff_binaries`)
with zero mismatches, plus `tests/test_perf.py` (large-input correctness
against naive references and loose timing sanity bounds).
