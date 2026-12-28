---
name: binary-triage
description: Triage an unknown binary (PE/ELF/Mach-O/WASM/Java/DEX/.NET/archive/save file) with bintriage — identify format, packing, imports, capabilities and interesting strings before deeper RE.
---

# Binary triage with bintriage

Use when the user asks what a binary is, whether it is packed/obfuscated,
what it imports, or wants a first-look report. Requires `bintriage`
(`pip install git+https://github.com/lunizura/bintriage`, or run
`PYTHONPATH=src python3 -m bintriage` from a checkout).

## Workflow

1. **Identify + overview** — always start here, JSON for reliable parsing:
   ```bash
   bintriage info <file> --json
   ```
   Read: `format`, `arch`, `entropy`, `mitigations`, `sections[]` (watch
   per-section `entropy` and `flags`), `imports[]`, `capabilities`,
   `hints`, `hashes`, `imphash`, plus capped `deep` (Authenticode
   inventory/debug/load-config or ELF dynamic/versions),
   `format_extra`/`dotnet` (WASM/Java/DEX/archive/.NET detail) and
   `analysis` (ssdeep/impfuzzy, heuristic function count, encoded
   strings, carved embedded files). A `notes` entry in `analysis`
   means ssdeep/function summary work was capped for size — run
   `bintriage fuzzy <file>` / `bintriage functions <file>` for full work.

2. **Judge packing**: overall entropy > 7.2, executable section entropy
   > 7.4, very few imports, or packer section names (UPX etc.) in `hints`
   ⇒ likely packed. Confirm the shape:
   ```bash
   bintriage entropy <file> --window 4096
   ```

3. **Interesting strings** — categorised, so filter instead of dumping:
   ```bash
   bintriage strings <file> --category url --json
   bintriage strings <file> --category api --json
   bintriage strings <file> --category registry --json
   ```

4. **Embedded / encoded payloads** when packing is suspected:
   ```bash
   bintriage carve <file> --json        # embedded PE/ELF/ZIP/... (listing only)
   bintriage strings <file> --encoded --json
   bintriage archive <file> --json      # if it is zip/tar/gzip (listing only)
   ```

5. **Known markers**:
   ```bash
   bintriage scan <file> --json
   ```

6. **Shareable report** when the user wants something visual:
   ```bash
   bintriage report <file> -o report.html
   ```

## Reporting back

Summarise: format/arch, size, entropy verdict (packed or not, with the
evidence), notable imports/capabilities, mitigations, and the most
interesting strings. Quote offsets (`0x...`) for anything the user may want
to jump to in Ghidra/IDA. Never execute the binary. If `format` is
`unknown`, say so and rely on entropy/strings/scan/carve results. Label
heuristics as heuristics: function candidates are prologue-pattern
guesses, ssdeep is compatible-ish (not libfuzzy-verified), and an
Authenticode certificate table is an inventory, not a validated
signature.
