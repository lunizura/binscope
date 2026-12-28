# bintriage usage guide

## Install

```bash
pip install git+https://github.com/lunizura/bintriage
# or from a checkout:
pip install .
# or no install at all:
PYTHONPATH=src python3 -m bintriage --help
```

Requires Python 3.10+. No runtime dependencies, ever — that is the point.

## Triage workflow

```bash
bintriage info suspicious.dll          # format, sections, imports, hints
bintriage strings suspicious.dll --category url
bintriage strings suspicious.dll --category api
bintriage entropy suspicious.dll       # packed regions jump out
bintriage report suspicious.dll        # shareable HTML
```

`info --json` gives the full structure for scripts/agents: sections with
per-section entropy, imports with functions, mitigations, capability groups,
packing hints, hashes and imphash — plus capped `extra` (v0.2 deep dive),
`deep` (v0.3 deep dive), `format_extra`/`dotnet` (WASM/Java/DEX/archive/
.NET detail) and `analysis` (fuzzy hashes, heuristic function candidates,
encoded strings, carved embedded files) keys. `info` auto-detects WASM,
Java `.class`, DEX and archives, and badges .NET assemblies.

Summary work is capped so `info` stays fast on large files: ssdeep and
the function heuristic are skipped above 2 MiB (executable bytes for the
latter) with a note in the output; the `fuzzy`/`functions` commands
always do the full work. Raise the caps in the config file (below).

## Patch diffing (game updates)

```bash
bintriage diff GameAssembly_old.dll GameAssembly_new.dll
bintriage diff old.exe new.exe --json | jq .sections
bintriage diff old.exe new.exe --html diff.html   # shareable HTML diff
bintriage fuzzy old.exe new.exe                   # ssdeep similarity 0-100
bintriage fuzzy old.exe new.exe --diff            # + heuristic function diff
```

Exit code is `0` when identical, `1` when different — handy in CI to detect
whether an update actually touched the binary you mod.

## Signature scanning

```bash
bintriage scan game.exe                          # built-in signature set
bintriage scan game.exe -p "48 8B ?? ?? ?? ?? E8"  # ad-hoc pattern
bintriage scan *.dll -s examples/signatures.json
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
bintriage struct save.dat save-header.json --offset 0x0
```

Types: `u8 u16 u32 u64 i8 i16 i32 i64 f32 f64`, `char[N]`, `bytes[N]`, and
any scalar array `f32[3]`. Endian: `little` (default) or `big`.

## Reports

`bintriage report FILE` writes one HTML file with everything inline — no
external requests, safe to open offline or attach to an issue. Strings are
filterable in-page. Interesting (categorised) strings are shown first.

## Exit codes

- `0` success (diff: identical; scan/yara: at least one match;
  carve/functions/`strings --encoded`: at least one result)
- `1` diff: files differ · scan/yara: no matches · carve/functions: none found
- `2` usage/file/config errors

## Deep dive (v0.2)

`bintriage info` now includes format deep-dive data — PE resources/manifest/
version info, Rich header, TLS callbacks, delay imports and overlay; ELF
symbols, relocations, build-id and GNU property; Mach-O load commands and
code signature/entitlements. In `--json` it lives under the `extra` key.
The HTML report renders the same sections.

## YARA-lite

```bash
bintriage yara rules.yar game.exe other.dll   # exit 0 if any rule matches
```

Supported subset: text strings (`ascii`/`wide`/`nocase`), hex strings with
`??`/nibble wildcards and jumps (`{ 4D [0-4] 5A }`), regex strings
(documented subset with ReDoS guards), meta, tags, conditions with
`and`/`or`/`not`, `any/all/N of them`, `N of ($a, $b)`, `#a` match
counts, `$a at 0` / `$a in (0..100)` positions, and `filesize`
comparisons. Anything else (modules/`import`, hex alternatives
`( AA | BB )`, `fullword`, `for` loops…) raises a clear error naming the
construct — use real YARA for those rules.

## XOR + entropy export + string language

```bash
bintriage xor packed.bin                 # ranked single-byte XOR keys
bintriage entropy game.exe --csv > entropy.csv
bintriage strings game.exe --lang        # script/language heuristic labels
```

## New formats, carving, archives (v0.3)

```bash
bintriage info mod.wasm            # sections, imports, exports, counts
bintriage info Main.class          # class, superclass, fields/methods
bintriage info classes.dex         # DEX counts + string sample
bintriage info app.exe             # .NET badge + CLR/metadata detail
bintriage archive bundle.zip       # list members (zip/tar/gzip)
bintriage carve firmware.bin       # embedded PE/ELF/ZIP/gzip/PNG/PDF
bintriage carve blob.bin --types zip,png --json
```

Archives are **listed only** — nothing is extracted or decompressed
(gzip gets a small capped preview), and a suspicious compression ratio
is flagged as a possible zip bomb. xz/7z/rar are detected by magic;
member listing for them is not implemented. Carving validates magic +
minimal structure and lists candidates; it never writes to disk.

## Fuzzy hashing + function heuristic (v0.3)

```bash
bintriage fuzzy game.exe                 # ssdeep + impfuzzy + hashes
bintriage fuzzy old.exe new.exe          # similarity 0-100
bintriage functions game.exe             # heuristic function candidates
bintriage strings game.exe --encoded     # base64/hex blobs, decoded
```

Honesty labels: the ssdeep-format hash is *compatible-ish* (same
algorithm/format, not verified byte-for-byte against libfuzzy), TLSH is
not implemented, and `functions` is a prologue-pattern heuristic — not a
disassembler. Confidence is a rough ranking; `size_estimate` is the
distance to the next candidate.

## Configuration

First file found wins: `--config PATH`, `$BINTRIAGE_CONFIG`,
`./.bintriage.json`, then `$XDG_CONFIG_HOME/bintriage/config.json`
(default `~/.config/bintriage/config.json`). `$BINTRIAGE_NO_CONFIG=1`
disables discovery (an explicit `--config` still loads). All keys are
optional; command-line flags override the file:

```json
{"json": false, "no_color": false, "quiet": false, "verbose": false,
 "limits": {"ssdeep_bytes": 2097152,
            "function_scan_bytes": 2097152, "max_rows": 50}}
```

`limits` caps summary work/rows in `info`/`report` and the default row
count of listing commands (`carve`, `functions`, `archive`,
`strings --encoded`). Malformed config is a clean error (exit 2), never
silently half-applied. Global `--quiet` (suppress stdout summary; exit
code still reports the result), `--verbose` (diagnostics to stderr) and
`--no-color` work before or after the subcommand.

## Shell completions + man page

```bash
bintriage completions bash > ~/.local/share/bash-completion/completions/bintriage
bintriage completions zsh  > "${fpath[1]}/_bintriage"
bintriage completions fish > ~/.config/fish/completions/bintriage.fish
bintriage man | man -l -
```
