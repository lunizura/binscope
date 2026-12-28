# bintriage report spec (`info --json`, schema 1.x)

This document specifies the JSON payload printed by:

```bash
bintriage info FILE --json
```

The machine-readable contract is the JSON Schema (draft 2020-12) at
[`docs/schema/bintriage-report-v1.schema.json`](schema/bintriage-report-v1.schema.json),
published at its canonical URL (the schema's `$id`):
<https://lunizura.github.io/bintriage/schema/bintriage-report-v1.schema.json>.
Validators may fetch it from there or use the in-repo copy; they are the
same file, served from `docs/` via GitHub Pages.
Every payload carries `"schema_version": "1.0"` today; the schema accepts the
whole `1.x` series (see [Versioning](#versioning)).

Scope: this spec covers **only** the `info --json` payload. Other commands
have their own JSON shapes, even where they also emit a `schema_version`
field, and must not be validated against this schema.

## Stability tiers

Not every key is equally stable. Consumers should code against the tier they
need:

| Tier | What it covers | Promise within 1.x |
| --- | --- | --- |
| **Core** | The required top-level fields below | Always present, never renamed, retyped, or given a new meaning |
| **Conditional** | Format-specific fields (`arch`, `mitigations`, `directories`, …) | Present only when the format/parser applies; type and meaning stable when present |
| **Open-ended** | `extra`, `deep`, `format_extra`, `dotnet` internals; `capabilities` group names; `hints`/`notes`/`error` wording | May gain, lose, or reshape keys in a minor version; check for presence, never match on wording |

Unknown fields may appear at any level in a minor version. **Ignore fields
you do not recognise** — that is what makes additive minor versions safe.

## Core fields (always present)

These are present for every input, including unknown, truncated, and
malformed files:

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | string | `"MAJOR.MINOR"`, currently `"1.0"` |
| `kind` | string | Payload kind; this spec covers `"info"` |
| `tool` | object | `{name: "bintriage", version}` provenance |
| `signatures_version` | integer | Built-in signature data version |
| `limits` | object | Caps applied while producing the report |
| `hint_details` | object[] | Stable `{id, severity, message}` hints; gate on id/severity, not prose |
| `file` | string | Path exactly as passed on the command line; not canonicalised, may be relative, may not exist when read later. Treat as potentially sensitive (it can leak directory layout) before sharing a report |
| `size` | integer ≥ 0 | File size in bytes |
| `entropy` | number 0–8 | Whole-file Shannon entropy, bits per byte, rounded to 4 decimal places |
| `hashes` | object | `md5` / `sha1` / `sha256` of the whole file, lowercase hex |
| `imphash` | string \| null | pefile-style import hash (MD5 hex); `null` when there are no imported functions to hash |
| `hints` | string[] | Human-readable packing heuristics. Wording is not stable |
| `capabilities` | object | Capability group → imported function names that triggered it, spelled as in the file. Heuristic signal, not proof of use. Group names are open-ended |
| `format` | string | Detected format (see below) |
| `sections` | object[] | Top-level sections for PE/ELF/Mach-O; `[]` for other formats |
| `imports` | object[] | `{library, functions[]}` entries; see format notes |
| `exports` | string[] | Exported symbol names; see format notes |
| `extra` | object | Open-ended format deep dive; `{}` when not applicable |
| `deep` | object | Open-ended, capped PE/ELF deep dive; `{}` otherwise |
| `format_extra` | object \| null | WASM/Java/DEX/archive detail; `null` when none applies |
| `dotnet` | object \| null | .NET detail for PE assemblies; `null` otherwise |
| `analysis` | object | Capped analysis summary (below) |

`format` is one of `pe`, `elf`, `macho`, `wasm`, `java-class`, `dex`,
`zip`, `tar`, `gzip`, `xz`, `7z`, `rar`, `archive`, `unknown`. New values
may be added in a minor version, so tolerate values you do not recognise
rather than failing. `unknown` still returns the full core, with empty
`sections`/`imports`/`exports`, `extra`/`deep` as `{}`, and
`format_extra`/`dotnet` as `null`.

## Conditional fields

Present only when the parser for that format produced them. Use `.get()`
(or equivalent), never assume presence from `format` alone: a truncated or
malformed file of a recognised format returns `format` plus an `error`
string, empty `sections`/`imports`/`exports`, and possibly none of the
fields below.

| Field | Formats | Type / notes |
| --- | --- | --- |
| `error` | any recognised | string; truncated/malformed note, wording not stable |
| `arch` | PE/ELF/Mach-O | string name (e.g. `"x86-64"`); raw integer machine id for an unnamed ELF machine; comma-joined names for a fat Mach-O; `null` when explicitly unknown (e.g. Java class); absent for WASM/unknown/archives |
| `bits` | PE/ELF/Mach-O | `32` or `64`; `null` when explicitly unknown; absent when N/A |
| `endian` | PE/ELF/Mach-O | `"little"` or `"big"` |
| `entry_point` | PE/ELF/Mach-O | integer or `null`. **Meaning differs by format:** RVA for PE, virtual address for ELF, file offset (`LC_MAIN` entryoff) for Mach-O |
| `type` | ELF/Mach-O | string name (`"executable"`, `"shared-object"`, `"dylib"`, …) or raw integer type id |
| `image_base` | PE | integer preferred load address |
| `timestamp` | PE | integer COFF TimeDateStamp, Unix seconds. Often zero or forged — not a trustworthy build time |
| `subsystem` | PE | string name (`"windows-console"`, …) or raw integer id |
| `is_dll` | PE | boolean |
| `directories` | PE | string[] of present data-directory names (`"import"`, `"tls"`, `"clr"`, …). Per-directory RVA/size detail is `deep.directories`, a list of objects — do not confuse the two |
| `mitigations` | PE/ELF | object of boolean \| `null`. PE keys: `aslr`, `dep`, `cfg`, `seh`. ELF keys: `pie`, `nx`, `relro`, `canary`. `null` means "could not determine", which is **not** `false` |
| `interpreter` | ELF | string `PT_INTERP` path, or `null` |
| `libraries` | ELF | string[] of `DT_NEEDED` names |
| `imported_symbols` | ELF | string[] of undefined dynamic symbols |
| `segments` | ELF/Mach-O | ELF program headers `{type, offset, size, flags}` (raw numeric `type`/`flags`) or Mach-O segments `{name, offset, size}` |
| `fat` | Mach-O | boolean; true for universal binaries |
| `pie` | Mach-O | boolean (ELF reports this as `mitigations.pie`) |
| `architectures` | fat Mach-O | per-slice `{arch, offset, size, sections, imports}` |

### Sections

Each entry has `name` (string), `offset` and `size` (file bytes), plus
format-dependent `vaddr` (RVA for PE, virtual address otherwise), `vsize`
(PE; may exceed `size`, the tail being zero-fill), `type` (ELF `sh_type`
id), and `flags` (a subset of `"rwx"` in that order, `"-"` for a PE section
with no r/w/x flags, `""` for Mach-O).

`entropy` (0–8) is present **only when it was computed** — the in-file
chunk is at least 512 bytes and within the scan budget. Its absence does
not mean zero entropy.

### Imports and exports, per format

- **PE:** `imports` lists DLLs with their function names (ordinal imports
  appear as `"ord<N>"`); `exports` lists named exports.
- **ELF:** `imports` lists `DT_NEEDED` libraries with empty `functions`;
  the actual symbol names are in `imported_symbols`. `exports` lists
  defined global/weak symbols.
- **Mach-O:** `imports` lists dylib paths with empty `functions`;
  `exports` is `[]` (not extracted).
- **WASM/Java/DEX/archives:** top-level `sections`/`imports`/`exports` are
  empty; the real detail is in `format_extra` (e.g.
  `format_extra.sections`, `format_extra.imports`, `format_extra.exports`
  for WASM).

An empty `exports`/`imports` therefore does not prove a file has none —
check which format you are looking at first.

## `analysis`

Always present, with these keys:

| Field | Type | Notes |
| --- | --- | --- |
| `hashes.ssdeep` | string \| null | `null` when skipped for size in the summary (see `notes`); use the `fuzzy` command for the full hash |
| `hashes.impfuzzy` | string \| null | `null` when there are no imports |
| `hashes.export_hash` | string \| null | MD5 hex of the export list; `null` when no exports |
| `hashes.section_hash` | string \| null | MD5 hex over per-section name/hash lines; `null` when no sections |
| `hashes.tlsh` | string \| null | `null` in 1.x; TLSH is not implemented |
| `hashes.tlsh_supported` | boolean | `false` in 1.x |
| `functions` | object[] | Heuristic prologue candidates: `{offset, pattern, confidence, arch, prologue_length, heuristic: true, size_estimate}`. `confidence` is a rough ranking in (0, 1], not a probability; `size_estimate` is the distance to the next candidate, not a measured size. This is not a disassembler |
| `function_count` | integer | Total candidates found; may exceed `len(functions)` when capped |
| `functions_scanned` | boolean | `false` when the heuristic did not run (non-x86, or over the size cap) — then `function_count: 0` means "not looked", not "none exist" |
| `functions_heuristic` | boolean | Always `true` in 1.x |
| `encoded_strings` | object[] | Base64/hex blobs decoding to printable text (`offset`, `encoding`, `decoded_strings`, `depth`, …). Heuristic; some may be coincidental |
| `embedded` | object[] | Structurally validated carved-file candidates (`offset`, `type`, `format`, `confidence`, size/end estimates, …). Listing only; nothing is extracted |
| `notes` | string[] | Why parts of the summary were skipped or limited. Wording is not stable |

## Open-ended objects: `extra`, `deep`, `format_extra`, `dotnet`

- `extra` — format deep dive: PE `resources`/`rich_header`/`tls_callbacks`/
  `delay_imports`/`overlay`; ELF `symbols`/`relocations`/`notes`/
  `gnu_property`; Mach-O `load_commands`/`code_signature`. `{}` otherwise.
- `deep` — capped PE/ELF deep dive (headers, directories, dynamic tags,
  program headers, …). `{}` for other formats.
- `format_extra` — WASM/Java/DEX/archive parser output, with its own
  `format` key naming the sub-format; `null` for plain PE/ELF/Mach-O and
  unknown files.
- `dotnet` — CLR/.NET detail when a PE is a .NET assembly (`format` stays
  `"pe"` and `format_extra` stays `null`); `null` otherwise.

Keys and nested shapes inside these objects may change in a minor version.
Read them defensively (`.get()` chains), and do not build a hard dependency
on a nested key without a presence check.

## Caps and truncation

`info` is a summary, and its work is capped so it stays fast on large
files (caps are configurable, so exact limits are not part of this spec):

- `analysis` lists (`functions`, `encoded_strings`, `embedded`) are
  truncated to a row cap (50 by default). A list's length is a lower
  bound; `function_count` reports the uncapped total, and `notes` explain
  anything skipped for size.
- `deep`, `format_extra`, and `dotnet` are deep-capped (list length,
  string length, nesting depth). When anything was truncated, the object
  carries `"_capped": true`. Its absence means nothing was truncated.
- Some `extra` lists are sampled (for example ELF symbols).

Absence from a capped list is not evidence of absence from the file.

## Null vs absent vs empty

These are three different signals; do not collapse them:

- **Absent** — the field does not apply to this format (e.g. no `arch` for
  WASM), or the parser failed before producing it (see `error`).
- **`null`** — the field applies but the value is unknown or not
  applicable in this instance (`imphash` with no imports, `interpreter`
  with no `PT_INTERP`, a `mitigations` value that could not be
  determined, `format_extra`/`dotnet` when no such detail exists).
- **Empty** (`[]` / `{}`) — looked, and found none (or, for capped lists,
  none within the cap).

## Versioning

`schema_version` is `"MAJOR.MINOR"`.

- A **minor** bump (1.0 → 1.1) is additive only: new optional fields, new
  `format`/`capabilities` values, new keys inside open-ended objects. Core
  fields keep their names, types, and meanings. The v1 schema accepts any
  `1.x` payload; consumers that ignore unknown fields keep working.
- A **major** bump (1.x → 2.0) is required for anything breaking: removing
  or renaming a core field, changing a type or meaning (including units
  and the `entry_point` conventions), or tightening nullability. It ships
  as a new schema file (`bintriage-report-v2.schema.json`); the v1 schema
  stays available for old reports.
- The schema filename carries the major version only
  (`bintriage-report-v1.schema.json`), matching the series it accepts.

Consumer rule of thumb: check the major version, ignore the minor, ignore
unknown fields, and use presence checks for conditional/open-ended data.

## Validating a report

With any draft 2020-12 validator, e.g. Python's `jsonschema` if you have
it (bintriage itself stays zero-dependency; the test suite validates with a
small built-in subset validator in `tests/test_report_schema.py`):

```python
import json
from jsonschema import Draft202012Validator

schema = json.load(open("docs/schema/bintriage-report-v1.schema.json"))
report = json.load(open("report.json"))
errors = sorted(Draft202012Validator(schema).iter_errors(report),
                key=lambda e: list(e.path))
```

Validation checks shape, not truth: a report can validate and still
describe a malformed file (`error` present), heuristic guesses
(`hints`, `capabilities`, `analysis.functions`), or capped lists. Read the
fields, not just the verdict.

## Version history

| Version | Change |
| --- | --- |
| 1.0 | Initial versioned `info --json` payload and schema |


## Schema repair notes (pre-freeze, Opus review 2026-12-28)

- `format` is an **open string**, not a closed enum: new formats may appear
  in 1.x minors and consumers must not reject unknown values.
- Every object payload carries `kind` (`info`, `hash`, `entropy`, `carve`,
  `functions`, `archive`); this schema covers `kind: "info"` only. Bare-array
  commands (`scan`, `strings`, `yara`, `xor`) are labelled unstable.
- Provenance: `tool {name, version}`, `signatures_version`, and effective
  `limits` are emitted because config can change output for the same file.
- `hint_details[]` is the stable hint contract (`id`, `severity`, `message`);
  `hints[]` mirrors the messages for compatibility. Gate on ids, not prose. Hint ids in 1.0:
`high-entropy-overall` (info >6.8, warning >7.2),
`high-entropy-executable-section` (warning),
`high-entropy-section` (info), `mostly-zero-section` (info),
`packer-section-name` (warning), `few-imports-packed` (warning).
- Only the required core is stable within 1.x; `extra`/`deep`/`analysis`
  internals may change.
