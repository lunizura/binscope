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

```bash
binscope scan game.exe -s my-signatures.json --json
```

Each hit reports name, offset, matched hex and ±16 bytes of context
(`--context N` to change).

## Built-in set

MZ/ELF/ZIP/gzip/PNG/zlib/SQLite headers, AES S-box, SHA-256 and MD5 IVs,
Unity `il2cpp` marker, UPX marker, Base64 alphabet, int3 sleds, PE Rich
header. Deliberately legitimate-RE oriented: format/crypto/packer markers,
not malware signatures. Bring your own file for anything specialised.
