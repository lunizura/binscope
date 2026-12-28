#!/usr/bin/env python3
"""Generate synthetic sample binaries for trying bintriage (no real malware, ever)."""
import os
import struct
import sys


def make_pe() -> bytes:
    """Minimal PE32+ with one .text section importing from KERNEL32/WS2_32."""
    # Layout: headers 0x200, .text at file 0x200 / RVA 0x1000
    text = bytearray(b"\x55\x48\x89\xe5" + b"\x90" * 60)
    text += b"Hello from bintriage sample\x00"
    text += "https://example.com/update\x00".encode()
    text += "C:\\Games\\Sample\\save.dat\x00".encode()
    text += b"\x00\x00" + "WideStringMarker".encode("utf-16-le") + b"\x00\x00"
    # import directory inside .text at offset 0x100 (RVA 0x1100)
    text += b"\x00" * (0x100 - len(text))
    # descriptors: 2 DLLs + null terminator (20 bytes each) at 0x100
    # thunks at 0x140, names after
    dll1, dll2 = b"KERNEL32.dll\x00", b"WS2_32.dll\x00"
    funcs1 = [b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread", b"IsDebuggerPresent"]
    funcs2 = [b"WSAStartup", b"connect", b"send"]
    blob = bytearray(text)
    blob += b"\x00" * (0x140 - len(blob))
    # build name strings, remember RVAs
    cursor = 0x1C0
    blob += b"\x00" * (cursor - len(blob))

    def put_str(s: bytes) -> int:
        nonlocal cursor
        rva = 0x1000 + cursor
        blob[cursor:cursor] = s + b"\x00"
        cursor += len(s) + 1
        if cursor % 2:
            blob[cursor:cursor] = b"\x00"
            cursor += 1
        return rva

    dll1_rva, dll2_rva = put_str(dll1.rstrip(b"\x00")), put_str(dll2.rstrip(b"\x00"))
    fn_rvas1 = [put_str(b"\x00\x00" + f) for f in funcs1]  # hint(2) + name; put_str adds NUL
    fn_rvas2 = [put_str(b"\x00\x00" + f) for f in funcs2]
    # fix: hint bytes consumed by put_str offset — name RVA points at hint, parser skips 2. OK.
    thunk1, thunk2 = 0x140, 0x140 + 8 * (len(funcs1) + 1)
    for i, rva in enumerate(fn_rvas1):
        struct.pack_into("<Q", blob, thunk1 + i * 8, rva)
    for i, rva in enumerate(fn_rvas2):
        struct.pack_into("<Q", blob, thunk2 + i * 8, rva)
    struct.pack_into("<IIIII", blob, 0x100, 0x1000 + thunk1, 0, 0, dll1_rva, 0x1000 + thunk1)
    struct.pack_into("<IIIII", blob, 0x114, 0x1000 + thunk2, 0, 0, dll2_rva, 0x1000 + thunk2)

    headers = bytearray(0x200)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\x00\x00"
    coff = 0x84
    struct.pack_into("<HHIIIHH", headers, coff, 0x8664, 1, 0x66000000, 0, 0, 240, 0x0022)
    opt = coff + 20
    struct.pack_into("<H", headers, opt, 0x20B)
    struct.pack_into("<I", headers, opt + 16, 0x1000)          # entry
    struct.pack_into("<Q", headers, opt + 24, 0x140000000)     # image base
    struct.pack_into("<H", headers, opt + 68, 3)               # subsystem console
    struct.pack_into("<H", headers, opt + 70, 0x4160)          # ASLR|DEP|CFG|...
    struct.pack_into("<I", headers, opt + 108, 16)             # NumberOfRvaAndSizes
    struct.pack_into("<II", headers, opt + 112 + 8, 0x1100, 60)  # import dir (index 1)
    sect = opt + 240
    headers[sect:sect + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", headers, sect + 8, len(blob), 0x1000, len(blob), 0x200)
    struct.pack_into("<I", headers, sect + 36, 0x60000020)
    return bytes(headers) + bytes(blob)


def make_elf() -> bytes:
    """Minimal ELF64 little-endian executable with .text/.dynsym/.dynamic."""
    shstr = b"\x00.text\x00.dynsym\x00.dynstr\x00.dynamic\x00.shstrtab\x00"
    dynstr = b"\x00libc.so.6\x00printf\x00__stack_chk_fail\x00main\x00"
    text = b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3" + b"elf sample string\x00"
    ehsize, phentsize = 64, 56
    off = ehsize + phentsize
    text_off = off; off += len(text)
    dynstr_off = off; off += len(dynstr)
    dynsym_off = off
    # symbols: null, printf(undef), __stack_chk_fail(undef), main(defined func)
    def sym(name_i, info, shndx):
        return struct.pack("<IBBHQQ", name_i, info, 0, shndx, 0, 0)
    dynsym = sym(0, 0, 0) + sym(dynstr.index(b"printf"), 0x12, 0) + \
        sym(dynstr.index(b"__stack_chk_fail"), 0x12, 0) + sym(dynstr.index(b"main"), 0x12, 1)
    off += len(dynsym)
    dynamic_off = off
    dynamic = struct.pack("<qQ", 1, 1) + struct.pack("<qQ", 0, 0)  # NEEDED libc.so.6
    off += len(dynamic)
    shstr_off = off; off += len(shstr)
    shoff = off
    sections = [
        (0, 0, 0, 0, 0, 0, 0, 0),
        (shstr.index(b".text"), 1, 0x6, 0x401000, text_off, len(text), 0, 0),
        (shstr.index(b".dynsym"), 11, 0x2, 0, dynsym_off, len(dynsym), 3, 24),
        (shstr.index(b".dynstr"), 3, 0x2, 0, dynstr_off, len(dynstr), 0, 0),
        (shstr.index(b".dynamic"), 6, 0x3, 0, dynamic_off, len(dynamic), 3, 16),
        (shstr.index(b".shstrtab"), 3, 0, 0, shstr_off, len(shstr), 0, 0),
    ]
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = ident + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x401000, ehsize,
                                 shoff, 0, ehsize, phentsize, 1, 64, len(sections), 5)
    phdr = struct.pack("<IIQQQQQQ", 3, 4, 0, 0, 0, 0, 0, 0)  # PT_INTERP placeholder size 0
    phdr = struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 0)  # GNU_STACK RW (NX)
    out = bytearray(header + phdr)
    out += text + dynstr + dynsym + dynamic + shstr
    for name_i, stype, flags, addr, offset, size, link, entsize in sections:
        out += struct.pack("<IIQQQQIIQQ", name_i, stype, flags, addr, offset, size,
                           link, 0, 1, entsize)
    return bytes(out)


def make_macho() -> bytes:
    """Minimal Mach-O 64 executable with __TEXT,__text and a dylib load command."""
    text = b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3" + b"macho sample\x00"
    dylib_path = b"/usr/lib/libSystem.B.dylib\x00"
    seg_cmd_size = 72 + 80
    dylib_cmd_size = 24 + ((len(dylib_path) + 7) // 8) * 8
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 2,
                         seg_cmd_size + dylib_cmd_size, 0x200000, 0)
    text_off = len(header) + seg_cmd_size + dylib_cmd_size
    seg = struct.pack("<II16sQQQQiiII", 0x19, seg_cmd_size, b"__TEXT\x00".ljust(16, b"\x00"),
                      0x100000000, 0x1000, text_off, len(text), 7, 5, 1, 0)
    sect = struct.pack("<16s16sQQIIIIIIII", b"__text\x00".ljust(16, b"\x00"),
                       b"__TEXT\x00".ljust(16, b"\x00"), 0x100000F00, len(text),
                       text_off, 4, 0, 0, 0x80000400, 0, 0, 0)
    dylib = struct.pack("<IIIIII", 0xC, dylib_cmd_size, 24, 0, 0, 0) + \
        dylib_path.ljust(dylib_cmd_size - 24, b"\x00")
    return header + seg + sect + dylib + text


def make_wasm() -> bytes:
    """Minimal WebAssembly module: one type, exported main, one code body."""
    def leb(n):
        out = bytearray()
        while True:
            byte = n & 0x7F
            n >>= 7
            if n:
                out.append(byte | 0x80)
            else:
                out.append(byte)
                return bytes(out)
    def name(text):
        raw = text.encode()
        return leb(len(raw)) + raw
    def section(sec_id, payload):
        return bytes([sec_id]) + leb(len(payload)) + payload
    def vec(items):
        return leb(len(items)) + b"".join(items)
    types = section(1, vec([b"\x60\x02\x7f\x7f\x01\x7f", b"\x60\x00\x00"]))
    imports = section(2, vec([name("env") + name("log") + b"\x00" + leb(1)]))
    functions = section(3, vec([leb(0)]))
    exports = section(7, vec([name("main") + b"\x00" + leb(1)]))
    body = b"\x00\x20\x00\x20\x01\x6a\x0b"  # locals=0; local.get 0/1; i32.add; end
    code = section(10, vec([leb(len(body)) + body]))
    return b"\x00asm\x01\x00\x00\x00" + types + imports + functions + exports + code


def make_save() -> bytes:
    """Fake game save matching examples/save-header.json."""
    return struct.pack("<4sIqfff", b"SV01", 3, 125000, 1.5, -2.25, 42.0) + b"\x00" * 32


def main(outdir: str = ".") -> None:
    os.makedirs(outdir, exist_ok=True)
    for name, blob in [("sample.exe", make_pe()), ("sample.elf", make_elf()),
                       ("sample.macho", make_macho()), ("sample.wasm", make_wasm()),
                       ("sample.save", make_save())]:
        path = os.path.join(outdir, name)
        with open(path, "wb") as fh:
            fh.write(blob)
        print(f"wrote {path} ({len(blob)} bytes)")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
