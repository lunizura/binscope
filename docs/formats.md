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

Not yet: resources tree, TLS callbacks, debug symbols, bound imports detail.

## ELF (Linux/Android .so, executables)

- 32/64-bit, little/big endian
- Type (executable/shared-object/relocatable/core), arch, entry point
- Sections (names via shstrtab, flags, offsets) and program headers
- PT_INTERP interpreter, PT_GNU_STACK (NX), PT_GNU_RELRO
- `.dynamic` DT_NEEDED libraries
- `.dynsym` imported symbols + exported functions, stack-canary hint
- PIE detection

Not yet: relocations, version symbols, DWARF.

## Mach-O (macOS/iOS)

- 32/64-bit, little/big endian, fat (universal) binaries
- Load commands: segments + sections, dylib loads (LC_LOAD_DYLIB & friends),
  LC_MAIN entry, PIE flag

Not yet: symbol table, code signature parsing, chained fixups.

## Unknown formats

Anything else still gets: hashes, overall/window entropy, categorised
strings, signature scanning, struct overlays, diffing and HTML reports.
That makes binscope useful on save files, archives, firmware blobs and
proprietary game data too.
