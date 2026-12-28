# Signatures

## Pattern syntax

Space-separated hex bytes with wildcards:

| Token | Meaning |
|---|---|
| `4D` | exact byte |
| `??` | any byte |
| `?F` | low nibble F, any high nibble |
| `F?` | high nibble F, any low nibble |

Example — x86-64 function prologue with a wildcarded displacement:
`55 48 89 E5 48 83 EC ??`

## Signature files

JSON, either a list or `{"signatures": [...]}`:

```json
{"signatures": [
  {"name": "unity-il2cpp", "pattern": "69 6C 32 63 70 70",
   "description": "'il2cpp' marker in Unity games"},
  {"name": "godot-pck", "pattern": "47 44 50 43",
   "description": "'GDPC' Godot pack header"}
]}
```

`name` and `pattern` are required; `description` is optional and is
reported with each hit. Extra top-level keys (such as the built-in file's
`signatures_version` and `description`) are ignored by the loader.

```bash
bintriage scan game.exe -s my-signatures.json --json
```

`-s FILE` **replaces** the built-in set for that run — it does not merge
with it. To scan with the built-ins plus your own rules, start from a copy
of the built-in file (below) and add your rules to the copy. Likewise,
`-p PATTERN` scans for that single pattern only.

Each hit reports name, offset, matched hex and ±16 bytes of context
(`--context N` to change).

## Built-in set

The 16 built-in signatures are not hard-coded. They live in an editable
JSON data file shipped inside the package:

- in a source checkout: `src/bintriage/data/signatures.json`
- in an installed package: `bintriage/data/signatures.json`

`bintriage.scan` loads it with `importlib.resources`, and `pyproject.toml`
declares it as package data (`bintriage = ["data/*.json"]`) so wheels
include it. The file uses exactly the user signature-file format above
(with a `signatures_version: 1` marker), so it can be copied, edited, and
passed straight back:

```bash
cp src/bintriage/data/signatures.json my-signatures.json
# edit my-signatures.json: add, remove or change rules
bintriage scan game.exe -s my-signatures.json
```

Copy rather than editing the installed file in place — reinstalling or
upgrading the package would overwrite your changes. (Editing the file in
a source checkout does change the built-in set for source/editable runs,
which is the intended way to change the defaults in-tree.)

Current built-ins:

| Name | Pattern | Description |
|---|---|---|
| `pe-mz-header` | `4D 5A` | DOS/PE executable header |
| `elf-header` | `7F 45 4C 46` | ELF executable header |
| `zip-local-header` | `50 4B 03 04` | ZIP local file header |
| `gzip-header` | `1F 8B 08` | gzip stream |
| `png-header` | `89 50 4E 47 0D 0A 1A 0A` | PNG image |
| `zlib-header` | `78 9C` | zlib deflate stream (default) |
| `sqlite-header` | `53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00` | SQLite database |
| `aes-sbox-start` | `63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76` | AES S-box (crypto constant) |
| `sha256-iv` | `6A 09 E6 67 BB 67 AE 85 3C 6E F3 72 A5 4F F5 3A` | SHA-256 initial values (big-endian) |
| `sha256-iv-le` | `67 E6 09 6A 85 AE 67 BB 72 F3 6E 3C 3A F5 4F A5` | SHA-256 initial values (little-endian) |
| `md5-iv` | `01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10` | MD5 initial values |
| `unity-il2cpp-marker` | `69 6C 32 63 70 70` | `'il2cpp'` string marker (Unity) |
| `upx-marker` | `55 50 58 21` | `'UPX!'` packer marker |
| `base64-alphabet` | `41 42 43 44 45 46 47 48 49 4A 4B 4C 4D 4E 4F 50` | Base64 alphabet start |
| `x86-int3-sled` | `CC CC CC CC CC CC CC CC` | int3 padding sled |
| `pe-rich-header` | `52 69 63 68` | `'Rich'` PE compiler marker |

Deliberately legitimate-RE oriented: format/crypto/packer markers, not
malware signatures. Bring your own file for anything specialised — see
`examples/signatures.json` for a small game-oriented example set.

`tests/test_signature_data.py` guards this arrangement: the data file's
format and 16 entries, that the loaded built-ins match the file, that an
edited copy round-trips through `load_signatures`, and that custom
wildcard/nibble rules scan correctly.
