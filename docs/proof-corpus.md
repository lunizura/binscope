# Proof corpus: real PE / Mach-O / WASM compiler output

The unit tests and the [golden corpus](golden-corpus.md) use synthetic,
hand-built samples, and [real-binary checks](real-binary-checks.md)
cross-check real *system ELF* binaries. This page covers the remaining
gap: **real compiler-produced PE, Mach-O and WebAssembly files** (plus an
ELF control), cross-checked against independent tools, with the
packed-hint false-positive rate measured on files known not to be packed.

## How the corpus is obtained (provenance & licence)

Nothing is downloaded, no third-party binary is checked in, and no
malware is involved. `examples/check_proof_corpus.py`:

1. generates its own small C sources deterministically (a ~160-function
   program with string/data tables, a two-function library, a caller, a
   `dyld_stub_binder` stub, and a WASM-import module) — own code, covered
   by this repository's MIT licence, so the corpus is legally
   redistributable and rebuildable anywhere;
2. cross-compiles them freestanding (`-nostdlib`) with clang/lld:
   PE32/PE32+ for x86, x86-64 and ARM64 (EXE, CodeView-debug EXE, DLL
   with exports, and an EXE importing that DLL), Mach-O x86-64/ARM64
   executables and dylibs (plus debug, an executable importing a dylib,
   and a fat/universal binary via `llvm-lipo`), WebAssembly
   wasm32/wasm64 (imports, debug/name sections, stripped, SIMD +
   bulk-memory), and hosted ELF as a control;
3. parses each file with bintriage and compares field by field against
   whichever of `file`, GNU `objdump`/`readelf`, `llvm-objdump`,
   `llvm-readobj` and `sha256sum` are installed.

On the recorded machine there was no mingw and no `wat2wasm`, and a
search of `/usr` found no `.exe`/`.wasm`/`.dylib` system samples to
reuse, so clang/lld cross-compilation is the source. Variants that
cannot be built (missing clang/lld/`llvm-lipo`) are recorded as build
failures in the report, never silently dropped. Corpus binaries are
**not** checked into the repository; rebuild them with:

```bash
python3 examples/check_proof_corpus.py                 # build + check
python3 examples/check_proof_corpus.py --md            # Markdown report
python3 examples/check_proof_corpus.py --json-out out.json --md-out out.md
python3 examples/check_proof_corpus.py --no-build a.exe b.wasm  # own files
```

Exit codes: `0` every decided check agreed, `1` at least one
disagreement, `2` nothing could be checked.

## What is compared

| Field | External tool(s) | Notes |
| --- | --- | --- |
| format | `file`, `llvm-objdump -h`, `llvm-readobj --file-headers` | pe / macho / wasm / elf |
| arch | `file`, `llvm-objdump`, `llvm-readobj` | set comparison (fat Mach-O has two) |
| bits | `file`, `llvm-readobj` | skipped for WASM and fat Mach-O (below) |
| sections | `llvm-objdump -h`, GNU `objdump -h`, `readelf -S` (ELF) | multiset; name normalisations below |
| import libraries | `llvm-readobj` (`--coff-imports` / `--needed-libs`), GNU `objdump -p` | |
| import functions, exports | `llvm-readobj --coff-imports/--coff-exports` | PE only |
| sha256 | `sha256sum` | whole-file digest |

Rules that keep the result honest:

- A missing tool, a tool failure, or a field a tool cannot answer for
  that format (GNU objdump on Mach-O/WASM/ARM64-PE, readelf on non-ELF)
  is a **`skipped`** check — never agreement. The agreement rate is over
  decided (agree + disagree) checks only.
- Known naming differences are normalised transparently and noted in
  each check's `detail`: Mach-O `__TEXT,__text` vs llvm's `__text`;
  WASM upper-case standard section names vs bintriage's lower-case
  (custom sections compared by their real name, e.g. `name`,
  `producers`); the empty-name ELF NULL section; GNU objdump not
  listing `.shstrtab`/`.symtab`/`.strtab`; a dylib's own install name
  (`LC_ID_DYLIB`) appearing in both bintriage's and llvm-readobj's
  needed-libraries list.
- **Packed-hint false positives:** every corpus file is unpacked by
  construction, so any hint that actually claims packing (contains
  packed/packer/compressed/encrypted) is a false positive. The
  any-hint rate is reported separately — the ">90% zeros —
  overlay/bss-like" hint is not a packing claim and must not inflate
  the FP rate.

## Recorded run — 2026-12-28 (machine-local)

> **Caveat:** one run on one machine, not a portability claim. Re-run
> the script for your numbers. Hashes below are provenance for this
> run, not pinned values: PE timestamps, build-ids and debug paths
> make rebuilt binaries differ byte-for-byte.

Machine: Linux x86_64, Python 3.12.3, Ubuntu clang/LLVM 23.1.8
(`llvm-objdump`/`llvm-readobj`/`llvm-lipo`), `file` 5.45, GNU
objdump/readelf (Binutils for Ubuntu) 2.42, GNU coreutils `sha256sum`
9.4. Command: `python3 examples/check_proof_corpus.py` (exit code 0,
~7 s including compilation).

**23 files (PE 6, Mach-O 8, WASM 6, ELF 3), 307 checks: 244 agree,
0 disagree, 63 skipped — 100.0% agreement on decided checks.**
Per format: PE 88/88, Mach-O 84/84, WASM 30/30, ELF 42/42 decided
checks agreed.

**Packed-hint false-positive rate: 0/23 files (0.0%), 0 packed hints.**
Any-hint rate: 9/23 (39.1%) — every one of those 13 hints is the
">90% zeros — overlay/bss-like" hint on a padded `.data`/`.reloc`/
`.pdata`/`__unwind_info` section of small compiler output. That is the
corpus's main qualitative finding: on small real binaries that hint is
routine noise, while the actual packing claims stayed silent.

### Corpus, hashes and per-file results

| File | Format | Size | SHA-256 | Entropy | Agree | Disagree | Skipped | Packed hints |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| `pe-x64.exe` | pe | 14,336 | `5725952762a3bb661202fe75187c7822f7be0e038369dde0ec6fc646108e2aef` | 4.96 | 15 | 0 | 1 | 0 |
| `pe-x86.exe` | pe | 15,360 | `eaaa98de6b6e4f48cd599d1dadfbf86a0a4a38c431f15c7973add6987667cb12` | 4.97 | 15 | 0 | 1 | 0 |
| `pe-arm64.exe` | pe | 14,336 | `6095ccea2924165959ddfdc812cdfd8373b85d3dc7240cff4b3980abb9c0cfd1` | 5.05 | 13 | 0 | 3 | 0 |
| `pe-x64-o0.exe` | pe | 29,696 | `338a450f132f05210e18ac3af5c104e2bb240e142edacadd6af0e8972966ce04` | 5.32 | 15 | 0 | 1 | 0 |
| `proof.dll` | pe | 2,048 | `a37e462d232792564548f44bf1e19e2c0741f215b31d436487c40a855c99b7cc` | 1.73 | 15 | 0 | 1 | 0 |
| `pe-use.exe` | pe | 2,560 | `f6c92ebde68fc066f91517cd66b6c8c7471e6d9f464016b795874fbab7c2dfda` | 1.66 | 15 | 0 | 1 | 0 |
| `macho-x64` | macho | 39,336 | `c323920dfdf0fc9c8fc3b0aa704c066f2ff6ee7d9d76561afada9cdcfaeb69e8` | 4.05 | 11 | 0 | 2 | 0 |
| `macho-arm64` | macho | 56,304 | `406fbf0c2badc1aec510d81d5e7e8cb24a8447b037d5649e7aa05544d32d63c9` | 2.43 | 11 | 0 | 2 | 0 |
| `macho-x64-o0` | macho | 58,848 | `385b4c981721767cc472db81ea8aa9339a905bd6e4aeb620c10d77da15cae610` | 4.59 | 11 | 0 | 2 | 0 |
| `libproof-x64.dylib` | macho | 8,304 | `c2fda1291d001b10aa4907d881cc1b5c2ada8ceaf08bb919c0b3ce3e94431c2d` | 0.56 | 11 | 0 | 2 | 0 |
| `libproof-arm64.dylib` | macho | 16,800 | `442ba3271b24bca42a1a9082f1b7c7c0a8e8f19a8257f67337d5b98567a9ae61` | 0.40 | 11 | 0 | 2 | 0 |
| `libSystem.B.dylib` | macho | 4,176 | `247829aedb480e536e3ace8dec3f5d93cc592e3ae73eba152066b2a88aa9ad42` | 0.52 | 11 | 0 | 2 | 0 |
| `macho-use` | macho | 12,680 | `9ec8e651b184f53067c38d1d6c083a6b2af728ea6b648c1f7cdfea6acf0e46aa` | 0.76 | 11 | 0 | 2 | 0 |
| `macho-fat` | macho | 105,456 | `5c86b39fac787e07eae7765526c8b7f8ebbd364d3aac92e2748da9e1b623442a` | 2.94 | 7 | 0 | 5 | 0 |
| `wasm32-o2.wasm` | wasm | 8,784 | `9c383ad251bf80a6af28e9a7e9141597d212514c05bd3ed8fb29a229ae0e7622` | 5.48 | 5 | 0 | 6 | 0 |
| `wasm32-o0-debug.wasm` | wasm | 33,027 | `3ff38da7b9132c5641f27193eb081e342f4daa643893e58b812ae74d686d130a` | 5.57 | 5 | 0 | 6 | 0 |
| `wasm32-stripped.wasm` | wasm | 8,471 | `293eef2dc3265e6a31d95674903f81c5b83ca47f69da02f47325ed6acb42619a` | 5.38 | 5 | 0 | 6 | 0 |
| `wasm64.wasm` | wasm | 8,801 | `1c522c133d788bee1fa34dd2020969c90b0ad211f35e225cebb35607dafa3609` | 5.48 | 5 | 0 | 6 | 0 |
| `wasm-import.wasm` | wasm | 391 | `833cb5d5510b1d6b6f87054b4e43af33fef7c77b289a2332ae719604fdada174` | 5.51 | 5 | 0 | 6 | 0 |
| `wasm32-simd.wasm` | wasm | 8,795 | `45d945b34fbb518acd76220566860a7610024448613a18bd295b86f4586db4b9` | 5.48 | 5 | 0 | 6 | 0 |
| `elf-x64` | elf | 34,160 | `7401d234237ff807e7e5c70fab96d75bc35a1266d9a511446427d56aaf9264ab` | 4.04 | 14 | 0 | 0 | 0 |
| `libproof.so` | elf | 15,328 | `c23cc295aa9740da0f049afd90f5ac25a211a7931537b516c5f028130447ea0a` | 1.26 | 14 | 0 | 0 | 0 |
| `elf-x64-o0` | elf | 75,112 | `cba941ac39b656aa7e5229364f10fc10721ec77f114825557a5d8f949c495c69` | 4.91 | 14 | 0 | 0 | 0 |

Provenance for every file above: generated C source written by
`examples/check_proof_corpus.py`, cross-compiled locally with
clang/lld, freestanding (`-nostdlib`) unless noted (the ELF control is
hosted and imports libc; `libSystem.B.dylib` is our own
`dyld_stub_binder` stub whose install name mimics the system library
so the linker records the usual load command — it is not Apple's
library). Licence: MIT (repository `LICENSE`); own generated source,
no third-party code, not downloaded, not packed.

## Known gaps this corpus does *not* cover

- **Freestanding, small, unsigned.** No CRT, no PE resources/manifest/
  Authenticode, no Mach-O code signature/entitlements, no real-world
  application size or import breadth (imports are our own DLL/dylib,
  plus libc for ELF). Agreement here does not prove agreement on
  signed, resource-heavy, or multi-megabyte binaries.
- **WASM is the weakest check (5 decided checks/file):** format,
  sections and sha256 only. bintriage's `parse_wasm` reports no
  arch/bits, so wasm32-vs-wasm64 is skipped rather than agreed, and
  with no `wasm-objdump` installed (and no WASM import/export dump in
  this `llvm-readobj`) WASM imports/exports are not cross-checked.
  No component-model or GC modules are in the corpus.
- **Fat Mach-O:** bintriage reports sections/imports from the first
  slice and no single `bits` value; the arch set is checked, bits is
  skipped, and `llvm-objdump -h` likewise shows only the first slice.
- **Mach-O exports are not compared:** bintriage currently reports
  `exports: []` for Mach-O (the dyld export trie is not parsed), and
  `llvm-nm`'s symbol table is not the same thing as the export trie,
  so comparing them would be apples-to-oranges. Recorded here as a
  gap, not as agreement.
- 32-bit Mach-O is absent: current lld refuses `-arch i386`.

## Tests

`tests/test_proof_corpus.py` runs offline on synthetic fixtures
(`make_samples`) with canned tool output injected through the runner:
parser units (fat `file`/`llvm-readobj` output, blank-name ELF section
rows, empty `NeededLibraries` blocks, COFF imports/exports), the
packed-hint classifier, synthetic PE/Mach-O/WASM agreement and
disagreement detection, FP-rate arithmetic, and build-failure /
provenance recording with a fake compiler. Building the real corpus
needs clang/lld and is deliberately not part of the test suite.
