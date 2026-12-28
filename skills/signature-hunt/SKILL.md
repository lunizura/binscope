---
name: signature-hunt
description: Find byte patterns, crypto constants, embedded archives and engine markers in binaries with bintriage's wildcard hex scanner; author JSON signature files.
---

# Signature hunting with bintriage

Use when the user wants to locate a function/constant/marker in a binary,
check for embedded files, or build a reusable signature set.
Requires `bintriage` (see binary-triage skill for install).

## Scanning

```bash
bintriage scan <file> --json                      # built-in set
bintriage scan <file> -p "55 48 89 E5 ?? ??"      # ad-hoc pattern
bintriage scan *.dll -s my-signatures.json        # custom set, many files
```

Pattern syntax: hex bytes, `??` = any byte, `?F`/`F?` = nibble wildcards.
Hits include `offset`, `match_hex` and `context_hex` (±16 bytes default,
`--context N`). Exit code 1 = no matches.

## Authoring signatures

JSON file, list or `{"signatures": [...]}`:

```json
{"signatures": [
  {"name": "unity-il2cpp", "pattern": "69 6C 32 63 70 70",
   "description": "'il2cpp' marker"},
  {"name": "my-hook-site", "pattern": "48 8B 05 ?? ?? ?? ?? 48 85 C0",
   "description": "mov rax,[rip+disp]; test rax,rax"}
]}
```

Guidelines for durable signatures (survive game patches):
- Prefer instruction *shape* over exact bytes: wildcard displacements,
  immediates and relative offsets (`E8 ?? ?? ?? ??` for calls).
- 8–16 bytes is the sweet spot; shorter matches everywhere, longer breaks
  on recompiles.
- Verify uniqueness: scan the whole install directory, not just one file.
- Name signatures by purpose, describe what a hit means.

## Interpreting hits

- Crypto constants (AES S-box, SHA-256 IV) ⇒ crypto code present; the hit
  offset is usually in .rdata near the implementation.
- Archive headers (ZIP/gzip/PNG/SQLite) at non-zero offsets ⇒ embedded or
  appended data; check `bintriage entropy` around the offset.
- Engine markers (il2cpp, GDPC, Unreal pak) ⇒ identify the engine/format
  before choosing modding tools.

## YARA-lite + carving

```bash
bintriage yara rules.yar <file> --json   # text/hex/regex, jumps, #a, at/in
bintriage carve <file> --json            # embedded files, listing only
```

YARA-lite is a documented subset: modules/`import`, hex alternatives
and `fullword` error clearly — do not silently rewrite a user's rule to
fit; report the unsupported construct. Carved candidates are
structurally validated but still only candidates; nothing is extracted.

Report offsets in hex, note match counts, and flag ambiguous patterns
(many hits) with a suggestion to lengthen them.
