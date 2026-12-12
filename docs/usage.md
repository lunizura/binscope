# binscope usage guide

## Install

```bash
pip install git+https://github.com/lunizura/binscope
# or from a checkout:
pip install .
# or no install at all:
PYTHONPATH=src python3 -m binscope --help
```

Requires Python 3.10+. No runtime dependencies, ever — that is the point.

## Triage workflow

```bash
binscope info suspicious.dll          # format, sections, imports, hints
binscope strings suspicious.dll --category url
binscope strings suspicious.dll --category api
binscope entropy suspicious.dll       # packed regions jump out
binscope report suspicious.dll        # shareable HTML
```

`info --json` gives the full structure for scripts/agents: sections with
per-section entropy, imports with functions, mitigations, capability groups,
packing hints, hashes and imphash.

## Patch diffing (game updates)

```bash
binscope diff GameAssembly_old.dll GameAssembly_new.dll
binscope diff old.exe new.exe --json | jq .sections
```

Exit code is `0` when identical, `1` when different — handy in CI to detect
whether an update actually touched the binary you mod.

## Signature scanning

```bash
binscope scan game.exe                          # built-in signature set
binscope scan game.exe -p "48 8B ?? ?? ?? ?? E8"  # ad-hoc pattern
binscope scan *.dll -s examples/signatures.json
```

Patterns are space-separated hex bytes; `??` matches any byte, `?F`/`F?`
match a nibble. See [signatures.md](signatures.md).

## Struct overlays (save files, custom formats)

Define the layout once, parse anywhere:

```json
{"name": "SaveHeader", "endian": "little", "fields": [
  {"name": "magic", "type": "char[4]"},
  {"name": "version", "type": "u32"},
  {"name": "gold", "type": "i64"},
  {"name": "pos", "type": "f32[3]"}]}
```

```bash
binscope struct save.dat save-header.json --offset 0x0
```

Types: `u8 u16 u32 u64 i8 i16 i32 i64 f32 f64`, `char[N]`, `bytes[N]`, and
any scalar array `f32[3]`. Endian: `little` (default) or `big`.

## Reports

`binscope report FILE` writes one HTML file with everything inline — no
external requests, safe to open offline or attach to an issue. Strings are
filterable in-page. Interesting (categorised) strings are shown first.

## Exit codes

- `0` success (diff: identical; scan: at least one match)
- `1` diff: files differ · scan: no matches
- `2` usage/file errors
