# Golden corpus

`tests/golden/` pins the exact `bintriage info <file> --json` payload
(`schema_version` 1.0) for one deterministic synthetic binary per supported
executable format. It exists so that any change to the emitted JSON — a
renamed key, a new field, a different value, a formatting change in a nested
structure — shows up as a reviewable diff instead of slipping out silently.

## Contents

| Binary | Format | Expected payload |
| --- | --- | --- |
| `tests/golden/golden-pe.exe` | PE32+ (x86-64) | `tests/golden/golden-pe.info.json` |
| `tests/golden/golden-elf.elf` | ELF64 little-endian (x86-64) | `tests/golden/golden-elf.info.json` |
| `tests/golden/golden-macho.macho` | Mach-O 64 (x86-64) | `tests/golden/golden-macho.info.json` |
| `tests/golden/golden-wasm.wasm` | WebAssembly module | `tests/golden/golden-wasm.info.json` |

The binaries are synthetic, built by `examples/make_samples.py`
(`make_pe` / `make_elf` / `make_macho` / `make_wasm`) from fixed constants
only: no clock, no randomness, no host data, and no real-world binaries.
Rebuilding them always produces byte-identical files, which the tests assert.

## Normalisation

Exactly one field is normalised before comparison: `file`, the path as passed
on the command line, is reduced to its basename (for example
`/home/you/bintriage/tests/golden/golden-pe.exe` becomes `golden-pe.exe`), so
the corpus does not depend on where the repository is checked out. Both `/`
and `\` separators are handled.

Everything else is compared exactly, including `schema_version`, hashes,
entropy, sections, imports, and the nested `extra` / `deep` / `analysis`
structures. Expected files are serialised canonically —
`json.dumps(payload, indent=2, sort_keys=True)` plus a trailing newline — so
regeneration diffs are minimal.

## Running the tests

```sh
python -m pytest tests/test_golden_corpus.py
```

For each case the test runs `info --json` on the checked-in binary, applies
the basename normalisation, and requires an exact match with the checked-in
expected JSON (both as parsed data and in canonical text form). It also
checks that each checked-in binary is byte-identical to a fresh build, that
the corpus directory contains exactly the expected files (no orphans), and
that the regeneration script's check mode reports no drift. A developer
config file cannot influence the result: the tests and the script both run
with `BINTRIAGE_NO_CONFIG=1`.

## Regenerating

```sh
python examples/make_golden.py           # rewrite tests/golden/
python examples/make_golden.py --check   # verify only; exit 1 on drift
```

`--check` rebuilds the binaries in a temporary directory and compares both
the binaries and the expected JSON against the checked-in corpus without
writing anything, so it is safe to run in CI or a pre-commit hook.

Regenerate only when a change is intentional — the `info --json` payload
changed on purpose, or a synthetic sample in `examples/make_samples.py` was
deliberately extended — and review the resulting diff field by field before
committing it. If a golden test fails unexpectedly, treat that as a signal
that output changed somewhere it should not have; do not regenerate just to
make the test green. If `schema_version` ever moves past `1.0`, update the
script's guard, these docs, and the corpus together, in the same change.
