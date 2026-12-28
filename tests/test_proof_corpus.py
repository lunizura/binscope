"""Tests for examples/check_proof_corpus.py.

Offline and CI-safe: synthetic fixtures from make_samples plus canned
tool output injected through the runner parameter.  No compiler, no
network, no checked-in corpus binaries -- building the real corpus is
the script's job on a machine with clang/lld, not the test suite's.
"""
import hashlib
import importlib.util
import os

from make_samples import make_macho, make_pe, make_wasm

_SCRIPT = os.path.join(os.path.dirname(__file__), "..", "examples",
                       "check_proof_corpus.py")
_spec = importlib.util.spec_from_file_location("check_proof_corpus", _SCRIPT)
cpc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cpc)

FAKE_TOOLS = {name: f"/fake/{name}" for name in cpc.TOOL_NAMES}


def runner_from(table):
    """table: {(tool, first_arg_or_None): (rc, stdout)} fake runner."""
    def runner(cmd):
        tool = os.path.basename(cmd[0])
        for key in ((tool, cmd[1] if len(cmd) > 2 else None),
                    (tool, None)):
            if key in table:
                rc, stdout = table[key]
                return rc, stdout, "" if rc == 0 else "simulated failure"
        return 1, "", f"unexpected command {cmd}"
    return runner


def write(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    return {"name": name, "path": str(path),
            "packed_ground_truth": False}


# ------------------------------------------------------------- parsers
def test_parse_file_output_formats():
    pe = cpc.parse_file_output(
        "PE32+ executable (console) x86-64, for MS Windows, 4 sections")
    assert pe == {"format": "pe", "archs": {"x86-64"}, "bits": 64}
    assert cpc.parse_file_output(
        "PE32 executable (console) Intel 80386, for MS Windows")["bits"] == 32
    wasm = cpc.parse_file_output(
        "WebAssembly (wasm) binary module version 0x1 (MVP)")
    assert wasm["format"] == "wasm"
    fat = cpc.parse_file_output(
        "Mach-O universal binary with 2 architectures: "
        "[x86_64:Mach-O 64-bit x86_64 executable] "
        "[arm64:Mach-O 64-bit arm64 executable]")
    assert fat["format"] == "macho"
    assert fat["archs"] == {"x86-64", "ARM64"}


def test_parse_llvm_objdump_blank_elf_section_and_wasm_custom():
    elf = cpc.parse_llvm_objdump(
        "app:\tfile format elf64-x86-64\n\nSections:\n"
        "Idx Name Size VMA Type\n"
        "  0                    00000000 0000000000000000 \n"
        "  1 .text              00000010 0000000000001000 TEXT\n")
    assert elf["format"] == "elf"
    assert elf["sections"] == [".text"]  # blank-name NULL row dropped
    wasm = cpc.parse_llvm_objdump(
        "a.wasm:\tfile format wasm\n\nSections:\n"
        "  0 TYPE            00000007 0000000a \n"
        "  1 name            0000003c 00000095 \n"
        "  2 producers       0000005d 000000d8 \n")
    assert wasm["format"] == "wasm"
    assert wasm["sections"] == ["TYPE", "name", "producers"]


def test_parse_llvm_readobj_fat_headers_and_needed_libs():
    headers = cpc.parse_llvm_readobj_headers(
        "File: fat\nFormat: Mach-O 64-bit x86-64\nArch: x86_64\n"
        "AddressSize: 64bit\n\nFile: fat\nFormat: Mach-O arm64\n"
        "Arch: aarch64\nAddressSize: 64bit\n")
    assert headers == {"format": "macho", "archs": {"x86-64", "ARM64"},
                       "bits": 64}
    # Empty NeededLibraries blocks (one per fat slice) mean no libraries,
    # not a parse of the following File block.
    assert cpc.parse_needed_libs(
        "File: fat\nNeededLibraries [\n]\n\nFile: fat\n"
        "NeededLibraries [\n]\n") == []
    assert cpc.parse_needed_libs(
        "NeededLibraries [\n  /usr/lib/libSystem.B.dylib\n"
        "  libproof.dylib\n]\n") == ["/usr/lib/libSystem.B.dylib",
                                      "libproof.dylib"]
    assert cpc.parse_needed_libs("no libraries here") is None


def test_parse_coff_imports_and_exports():
    imports = cpc.parse_coff_imports(
        "File: a.exe\nFormat: COFF-x86-64\nImport {\n  Name: proof.dll\n"
        "  Symbol: proof_lib_add (0)\n  Symbol: proof_lib_mul (0)\n}\n")
    assert imports == {"proof.dll": ["proof_lib_add", "proof_lib_mul"]}
    exports = cpc.parse_coff_exports(
        "File: proof.dll\nFormat: COFF-x86-64\nExport {\n  Ordinal: 1\n"
        "  Name: proof_lib_add\n  RVA: 0x1000\n}\n")
    assert exports == ["proof_lib_add"]


def test_is_packed_hint_excludes_zero_section_hint():
    assert cpc.is_packed_hint(
        "very high overall entropy (7.90) — likely packed/compressed")
    assert cpc.is_packed_hint("section name suggests packer: upx")
    assert cpc.is_packed_hint(
        "only 2 imported functions, combined with high entropy — "
        "typical of packed binaries")
    # Not a packing claim: must not inflate the FP rate.
    assert not cpc.is_packed_hint(
        "section .data is >90% zeros — overlay/bss-like")


# ------------------------------------------------------- synthetic checks
def test_check_synthetic_pe_agrees(tmp_path):
    data = make_pe()
    digest = hashlib.sha256(data).hexdigest()
    runner = runner_from({
        ("file", "-b"): (0, "PE32+ executable (console) x86-64, "
                            "for MS Windows, 1 sections\n"),
        ("llvm-objdump", "-h"): (0, "a.exe:\tfile format coff-x86-64\n\n"
                                    "Sections:\n  0 .text 00000010 "
                                    "0000000140001000 TEXT\n"),
        ("llvm-readobj", "--file-headers"): (
            0, "File: a.exe\nFormat: COFF-x86-64\nArch: x86_64\n"
               "AddressSize: 64bit\n"),
        ("llvm-readobj", "--coff-imports"): (
            0, "File: a.exe\nFormat: COFF-x86-64\n"
               "Import {\n  Name: KERNEL32.dll\n"
               "  Symbol: CreateRemoteThread (0)\n"
               "  Symbol: IsDebuggerPresent (0)\n"
               "  Symbol: VirtualAllocEx (0)\n"
               "  Symbol: WriteProcessMemory (0)\n}\n"
               "Import {\n  Name: WS2_32.dll\n"
               "  Symbol: WSAStartup (0)\n  Symbol: connect (0)\n"
               "  Symbol: send (0)\n}\n"),
        ("llvm-readobj", "--coff-exports"): (
            0, "File: a.exe\nFormat: COFF-x86-64\n"),
        ("objdump", "-h"): (0, "a.exe: file format pei-x86-64\n\n"
                               "Sections:\n  0 .text 00000010 "
                               "0000000140001000\n"),
        ("objdump", "-p"): (0, "\tDLL Name: KERNEL32.dll\n"
                               "\tDLL Name: WS2_32.dll\n"),
        ("sha256sum", None): (0, f"{digest}  a.exe\n"),
    })
    result = cpc.check_entry(write(tmp_path, "a.exe", data),
                             tools=FAKE_TOOLS, runner=runner)
    assert result["summary"]["disagree"] == 0
    assert result["summary"]["agree"] >= 10
    # readelf cannot read PE: skipped, never agreement.
    assert any(c["tool"] == "readelf" and c["status"] == "skipped"
               for c in result["checks"])


def test_check_synthetic_macho_and_wasm(tmp_path):
    macho = make_macho()
    runner = runner_from({
        ("file", "-b"): (0, "Mach-O 64-bit x86_64 executable\n"),
        ("llvm-objdump", "-h"): (
            0, "a:\tfile format mach-o 64-bit x86-64\n\nSections:\n"
               "  0 __text 00000010 0000000100000000 TEXT\n"),
        ("llvm-readobj", "--file-headers"): (
            0, "File: a\nFormat: Mach-O 64-bit x86-64\nArch: x86_64\n"
               "AddressSize: 64bit\n"),
        ("llvm-readobj", "--needed-libs"): (
            0, "NeededLibraries [\n  /usr/lib/libSystem.B.dylib\n]\n"),
        ("sha256sum", None): (
            0, f"{hashlib.sha256(macho).hexdigest()}  a\n"),
    })
    result = cpc.check_entry(write(tmp_path, "a.macho", macho),
                             tools=FAKE_TOOLS, runner=runner)
    assert result["summary"]["disagree"] == 0
    assert result["bintriage"]["sections"] == ["__text"]

    wasm = make_wasm()
    runner = runner_from({
        ("file", "-b"): (0, "WebAssembly (wasm) binary module "
                            "version 0x1 (MVP)\n"),
        ("llvm-objdump", "-h"): (
            0, "a.wasm:\tfile format wasm\n\nSections:\n"
               "  0 TYPE 00000004 0000000a \n"
               "  1 IMPORT 00000008 00000010 \n"
               "  2 FUNCTION 00000002 0000001a \n"
               "  3 EXPORT 00000008 0000001e \n"
               "  4 CODE 00000004 00000028 TEXT\n"),
        ("llvm-readobj", "--file-headers"): (
            0, "File: a.wasm\nFormat: WASM\nArch: wasm32\n"
               "AddressSize: 32bit\nVersion: 0x1\n"),
        ("sha256sum", None): (
            0, f"{hashlib.sha256(wasm).hexdigest()}  a.wasm\n"),
    })
    result = cpc.check_entry(write(tmp_path, "a.wasm", wasm),
                             tools=FAKE_TOOLS, runner=runner)
    assert result["summary"]["disagree"] == 0
    # bintriage reports no WASM arch/bits: those checks are skipped.
    skipped = {(c["field"], c["tool"]) for c in result["checks"]
               if c["status"] == "skipped"}
    assert ("arch", "llvm-readobj") in skipped
    assert ("bits", "file") in skipped


def test_disagreement_is_reported_not_hidden(tmp_path):
    data = make_pe()
    runner = runner_from({
        ("file", "-b"): (0, "ELF 64-bit LSB executable, x86-64\n"),
        ("sha256sum", None): (0, "0" * 64 + "  a.exe\n"),
    })
    result = cpc.check_entry(write(tmp_path, "a.exe", data),
                             tools=FAKE_TOOLS, runner=runner)
    disagreed = {(c["field"], c["tool"]) for c in result["checks"]
                 if c["status"] == "disagree"}
    assert ("format", "file") in disagreed
    assert ("sha256", "sha256sum") in disagreed


def test_packed_fp_summary_math():
    def fake(name, hints):
        return {"name": name, "packed_ground_truth": False,
                "bintriage": {"format": "pe", "hints": hints,
                              "packed_hints":
                                  [h for h in hints
                                   if cpc.is_packed_hint(h)]},
                "summary": {"checks": 1, "agree": 1, "disagree": 0,
                            "skipped": 0, "decided": 1}}
    results = [fake("clean.exe", []),
               fake("zero.exe", ["section .data is >90% zeros — "
                                 "overlay/bss-like"]),
               fake("fp.exe", ["section name suggests packer: upx"])]
    summary = cpc.summarise(results, [])
    fp = summary["packed_fp"]
    assert fp["unpacked_files"] == 3
    assert fp["files_with_packed_hint"] == 1
    assert fp["rate"] == round(1 / 3, 4)
    assert fp["any_hint_files"] == 2  # zero-hint counted here only
    assert summary["by_format"]["pe"]["files"] == 3


# ------------------------------------------------------------------ build
def test_specs_cover_pe_macho_wasm():
    formats = {}
    for spec in cpc.SPECS:
        formats[spec["format"]] = formats.get(spec["format"], 0) + 1
    assert formats["pe"] >= 5
    assert formats["macho"] >= 7
    assert formats["wasm"] >= 5
    # Every spec builds from the generated sources or a prior corpus file.
    for spec in cpc.SPECS:
        assert spec["name"] and spec["argv"]


def test_build_corpus_missing_clang_records_failures(tmp_path):
    tools = {name: None for name in cpc.TOOL_NAMES}
    built = cpc.build_corpus(str(tmp_path), tools=tools,
                             runner=lambda cmd: (1, "", "nope"))
    assert built["entries"] == []
    assert len(built["failures"]) == len(cpc.SPECS)
    assert all("not installed" in f["error"] for f in built["failures"])
    # Sources are still written, so provenance is inspectable.
    assert (tmp_path / "src" / "big.c").is_file()


def test_build_corpus_records_provenance_and_license(tmp_path):
    def fake_compiler(cmd):
        out = cmd[cmd.index("-o") + 1] if "-o" in cmd else cmd[-1]
        with open(out, "wb") as fh:
            fh.write(b"MZ" + b"\x00" * 62)
        return 0, "", ""
    built = cpc.build_corpus(str(tmp_path), tools=FAKE_TOOLS,
                             runner=fake_compiler,
                             specs=cpc.SPECS[:2])
    assert len(built["entries"]) == 2
    for entry in built["entries"]:
        assert entry["license"].startswith("MIT")
        assert "generated" in entry["provenance"]
        assert entry["packed_ground_truth"] is False
        assert len(entry["sha256"]) == 64
        assert entry["build_command"]
