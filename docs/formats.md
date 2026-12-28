# Format coverage

All parsers are hand-written on `struct` — no third-party code. Truncated or
malformed files degrade gracefully (partial info + an `error` note) instead
of crashing.

## PE (Windows .exe/.dll/.sys)

- DOS stub + PE signature, COFF header, PE32 and PE32+ optional headers
- Machine/arch, entry point, image base, timestamp, subsystem, DLL flag
- Data directories present (export/import/resource/debug/TLS/certificate/CLR…)
- Sections with raw offset/size, virtual address/size, rwx flags
- Imports: DLLs + function names (incl. ordinal imports)
- Exports: named exports
- Mitigations from DllCharacteristics: ASLR, DEP, CFG, SEH
- imphash (pefile-style)

- Resources tree (types/names/languages) + manifest and version-info strings
- Rich header, TLS callbacks, delay imports, overlay detection
- Authenticode certificate-table inventory (count/sizes; signature and
  chain are **not** validated), debug directory incl. CodeView PDB
  path/GUID/age, bound imports, load config (CFG/SEH/security cookie/
  guard flags), exception directory (.pdata) summary
- .NET detection: CLR header, metadata streams, ECMA-335 table row
  counts, #Strings sample (rows themselves are not decoded)

Not yet: PDB symbol detail, PKCS#7/Authenticode validation.

## ELF (Linux/Android .so, executables)

- 32/64-bit, little/big endian
- Type (executable/shared-object/relocatable/core), arch, entry point
- Sections (names via shstrtab, flags, offsets) and program headers
- PT_INTERP interpreter, PT_GNU_STACK (NX), PT_GNU_RELRO
- `.dynamic` DT_NEEDED libraries
- `.dynsym` imported symbols + exported functions, stack-canary hint
- PIE detection

- Symbol tables (.symtab/.dynsym), relocations summary by type
- Notes: GNU build-id, ABI tag; GNU property features (IBT/SHSTK/ISA)
- Dynamic tags in detail (NEEDED/SONAME/RPATH/RUNPATH/FLAGS/FLAGS_1,
  INIT/FINI + arrays, hash style, RELRO level/BIND_NOW), version needs
  (VERNEED) and definitions (VERDEF), program-header summary, TLS
  segment, ET_CORE core-dump note summary (register state counted, not
  decoded)

Not yet: DWARF.

## Mach-O (macOS/iOS)

- 32/64-bit, little/big endian, fat (universal) binaries
- Load commands: segments + sections, dylib loads (LC_LOAD_DYLIB & friends),
  LC_MAIN entry, PIE flag

- Detailed load commands (dylibs, rpaths, UUID, encryption, entry point…)
- Code signature superblob inventory + entitlements extraction

Not yet: symbol table detail, chained fixups, CMS validation.

## WebAssembly (.wasm)

- Module version, section inventory (id/name/offset/size), counts
- Types, imports (module/name/kind), exports, custom sections, name
  section function names where present

## Java .class

- Class/superclass/interfaces, Java version from major/minor
- Constant-pool summary, fields/methods (name, descriptor, flags,
  attributes). Note: `.class` shares the `CAFEBABE` magic with fat
  Mach-O; bintriage disambiguates via the version fields.

## Android DEX

- Header (version, endian, checksum/signature), section counts
  (string/type/proto/field/method/class ids), map list, string and type
  descriptor samples. Bytecode is not decoded.

## Archives (zip / tar / gzip; xz / 7z / rar detected)

- Zip: central-directory member listing (name, sizes, method, CRC,
  timestamps, encryption flag), zip64, totals + compression ratio with
  a possible-zip-bomb flag. Tar: ustar/pax/GNU-longname member listing.
  Gzip: header fields + capped inflated preview, concatenated members.
- **Listing only**: members are never extracted; zip/tar payloads are
  never decompressed. xz/7z/rar are magic-detected only (no listing).

## Unknown formats

Anything else still gets: hashes (incl. ssdeep), overall/window entropy,
categorised + encoded strings, signature scanning, carving, struct
overlays, diffing and HTML reports. That makes bintriage useful on save
files, firmware blobs and proprietary game data too.
