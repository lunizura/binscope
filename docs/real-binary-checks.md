# Real-binary checks & baseline compare

bintriage's unit tests run on synthetic samples. This page covers the two
pieces that check it against reality and against its own past output:

1. `examples/check_real_binaries.py` — cross-checks bintriage's parse of real
   system binaries against independent system tools.
2. `bintriage.compare.compare_reports(old, new)` — a pure-function diff of two
   `info --json` reports, for use as a CI baseline gate.

## Real-binary cross-check

```bash
python3 examples/check_real_binaries.py                  # discovered set
python3 examples/check_real_binaries.py /bin/ls ./myapp  # explicit files
python3 examples/check_real_binaries.py --json           # JSON to stdout
python3 examples/check_real_binaries.py --md             # Markdown report
python3 examples/check_real_binaries.py --json-out out.json --md-out out.md
```

With no paths it probes well-known system binaries (`/bin/ls`, `/bin/cat`,
`/bin/bash`, `/usr/bin/python3`, `/usr/bin/file`, … plus the running Python
interpreter), keeps the ones that exist, and de-duplicates by resolved path
so `/usr/bin/python3` and `/usr/bin/python3.12` are checked once.

For each binary, bintriage's answer is compared field-by-field with whichever
of `file`, `readelf`, `objdump` and `sha256sum` are installed:

| Field | External tool(s) | Compared value |
| --- | --- | --- |
| format | `file`, `readelf -h`, `objdump -h` | `elf` / `pe` / `macho` |
| arch | `file`, `readelf -h`, `objdump -h` | normalised arch name (`x86-64`, `ARM64`, …) |
| bits | `file`, `readelf -h` | 32 / 64 |
| sections | `readelf -S`, `objdump -h` | section name set |
| import libraries | `readelf -d`, `objdump -p` | `DT_NEEDED` library set |
| sha256 | `sha256sum` | whole-file hex digest |

Rules that keep the result honest:

- A tool that is not installed, fails, or cannot answer for that file
  (e.g. `readelf` on a PE) produces a **`skipped`** check — never agreement.
  The agreement rate is computed over decided (agree + disagree) checks only.
- Known tool differences are normalised transparently and noted in the
  check's `detail`: readelf's empty-name NULL section header (index 0) is
  excluded, and objdump/BFD does not list `.shstrtab`, so that one name is
  excluded from the objdump section comparison only.
- No network, no shell: tools are invoked with argument lists and a
  15-second timeout.

Exit codes: `0` every decided check agreed (skips allowed), `1` at least one
disagreement, `2` nothing could be checked (no readable binaries, or no
external tool could decide any check).

`tests/test_real_binaries.py` covers this CI-safely: synthetic tests inject
canned tool output through the script's `runner` parameter, so they pass on
machines with none of the tools installed; one optional test checks a real
discovered binary and skips cleanly when no binary or no tool is available.

### Recorded run — 2026-12-28 (machine-local)

> **Caveat:** this is a single run on one machine, not a portability claim.
> It proves bintriage agreed with these tools on these binaries on this day;
> re-run the script on your own machine/CI for your numbers.

Machine: Linux x86_64, Python 3.12.3, `file` 5.45, GNU readelf/objdump
(Binutils for Ubuntu) 2.42, GNU coreutils `sha256sum` 9.4. All four tools
found. Command: `python3 examples/check_real_binaries.py` (exit code 0).

**13 binaries, 169 checks: 169 agree, 0 disagree, 0 skipped —
100.0% agreement on decided checks** (13 checks per binary).

| Binary | Resolved | Size (bytes) | Format | Arch | Sections | Import libs | Agree | Disagree | Skipped |
| --- | --- | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `/bin/ls` | `/usr/bin/ls` | 142,312 | elf | x86-64 | 30 | 2 | 13 | 0 | 0 |
| `/bin/cat` | `/usr/bin/cat` | 39,384 | elf | x86-64 | 30 | 1 | 13 | 0 | 0 |
| `/bin/echo` | `/usr/bin/echo` | 35,208 | elf | x86-64 | 30 | 1 | 13 | 0 | 0 |
| `/bin/bash` | `/usr/bin/bash` | 1,446,024 | elf | x86-64 | 29 | 2 | 13 | 0 | 0 |
| `/usr/bin/python3` | `/usr/bin/python3.12` | 8,020,928 | elf | x86-64 | 32 | 4 | 13 | 0 | 0 |
| `/usr/bin/file` | `/usr/bin/file` | 31,336 | elf | x86-64 | 29 | 2 | 13 | 0 | 0 |
| `/usr/bin/readelf` | `/usr/bin/x86_64-linux-gnu-readelf` | 789,280 | elf | x86-64 | 29 | 5 | 13 | 0 | 0 |
| `/usr/bin/objdump` | `/usr/bin/x86_64-linux-gnu-objdump` | 390,848 | elf | x86-64 | 29 | 5 | 13 | 0 | 0 |
| `/usr/bin/sha256sum` | `/usr/bin/sha256sum` | 39,336 | elf | x86-64 | 30 | 2 | 13 | 0 | 0 |
| `/usr/bin/env` | `/usr/bin/env` | 48,072 | elf | x86-64 | 30 | 1 | 13 | 0 | 0 |
| `/usr/bin/grep` | `/usr/bin/grep` | 186,824 | elf | x86-64 | 29 | 2 | 13 | 0 | 0 |
| `/usr/bin/head` | `/usr/bin/head` | 43,528 | elf | x86-64 | 30 | 1 | 13 | 0 | 0 |
| `/bin/sh` | `/usr/bin/dash` | 129,784 | elf | x86-64 | 29 | 1 | 13 | 0 | 0 |

Not covered by this run: PE and Mach-O binaries (none exist on this Linux
machine), 32-bit or non-x86 binaries, and stripped-vs-unstripped variety
beyond what the distro ships. The synthetic tests exercise the parsers for
those output shapes, but that is not the same as a real PE/Mach-O check.

## Baseline compare core

`src/bintriage/compare.py` provides one pure function (no I/O, inputs never
mutated, all lists sorted so output JSON is byte-stable):

```python
from bintriage.compare import compare_reports

diff = compare_reports(old_report, new_report)  # info --json payloads,
                                                # or bare parse() dicts
if diff["verdict"] == "fail":
    raise SystemExit(f"baseline regression: {diff['fail_reasons']}")
```

The diff reports format/arch/bits/endian changes, mitigations
lost/gained/became-unknown/became-known, sections added/removed (count-aware
for duplicate names) with flag and size changes and rwx sets, imports
added/removed (flat `libraries_*`/`functions_*` views plus qualified
`library:function` entries; ELF `imported_symbols` are bare names), exports,
hints, and entropy/size deltas (`None` when either side is missing).

The verdict fails **only** on regressions that should block a release
without a human looking, with machine-readable `fail_reasons`:

- `format_changed:<old>-><new>`
- `mitigation_lost:<name>` — `True -> False` only; `True -> None`/missing is
  "became unknown" (a warning), because `null` means *could not determine*,
  not *absent* (see `docs/report-spec.md`). Mach-O's top-level `pie` is
  folded into the mitigation comparison.
- `new_rwx_section:<name>` — a section readable+writable+executable in the
  new report that was not rwx (or did not exist) in the old one.

Arch/bits/endian changes and mitigations becoming unknown are `warnings`;
everything else is reported in the diff without failing. A stricter gate can
inspect those fields itself. Non-dict arguments raise `TypeError` — a
baseline gate must never silently pass on a malformed report.
