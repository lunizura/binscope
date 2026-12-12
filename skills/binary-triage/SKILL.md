---
name: binary-triage
description: Triage an unknown binary (PE/ELF/Mach-O/save file) with binscope — identify format, packing, imports, capabilities and interesting strings before deeper RE.
---

# Binary triage with binscope

Use when the user asks what a binary is, whether it is packed/obfuscated,
what it imports, or wants a first-look report. Requires `binscope`
(`pip install git+https://github.com/lunizura/binscope`, or run
`PYTHONPATH=src python3 -m binscope` from a checkout).

## Workflow

1. **Identify + overview** — always start here, JSON for reliable parsing:
   ```bash
   binscope info <file> --json
   ```
   Read: `format`, `arch`, `entropy`, `mitigations`, `sections[]` (watch
   per-section `entropy` and `flags`), `imports[]`, `capabilities`,
   `hints`, `hashes`, `imphash`.

2. **Judge packing**: overall entropy > 7.2, executable section entropy
   > 7.4, very few imports, or packer section names (UPX etc.) in `hints`
   ⇒ likely packed. Confirm the shape:
   ```bash
   binscope entropy <file> --window 4096
   ```

3. **Interesting strings** — categorised, so filter instead of dumping:
   ```bash
   binscope strings <file> --category url --json
   binscope strings <file> --category api --json
   binscope strings <file> --category registry --json
   ```

4. **Known markers**:
   ```bash
   binscope scan <file> --json
   ```

5. **Shareable report** when the user wants something visual:
   ```bash
   binscope report <file> -o report.html
   ```

## Reporting back

Summarise: format/arch, size, entropy verdict (packed or not, with the
evidence), notable imports/capabilities, mitigations, and the most
interesting strings. Quote offsets (`0x...`) for anything the user may want
to jump to in Ghidra/IDA. Never execute the binary. If `format` is
`unknown`, say so and rely on entropy/strings/scan results.
