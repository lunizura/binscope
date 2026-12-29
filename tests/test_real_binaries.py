"""Tests for examples/check_real_binaries.py.

CI-safe by construction: the synthetic tests inject a fake tool runner with
canned ``file``/``readelf``/``objdump``/``sha256sum`` output, so they pass on
any machine (including Windows, where none of those tools may exist) and
never touch the network.  The one real-binary test at the bottom is optional
and skips cleanly when no system binary or no external tool is available.
"""
import hashlib
import importlib.util
import json
import os
import sys

import pytest

from make_samples import make_elf

_SCRIPT = os.path.join(os.path.dirname(__file__), "..", "examples",
                       "check_real_binaries.py")
_spec = importlib.util.spec_from_file_location("check_real_binaries", _SCRIPT)
crb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(crb)

FAKE_TOOLS = {name: f"/fake/{name}" for name in crb.TOOL_NAMES}
# make_elf(): ELF64 x86-64, these sections, DT_NEEDED libc.so.6.
ELF_SECTIONS = [".text", ".dynsym", ".dynstr", ".dynamic", ".shstrtab"]


def canned_runner(data: bytes, *, sections=None, libraries=None,
                  sha256=None, file_text=None, fail_tools=()):
    """A runner(cmd) -> (rc, stdout, stderr) impersonating the four tools
    answering consistently with the synthetic ELF, unless overridden."""
    sections = ELF_SECTIONS if sections is None else sections
    libraries = ["libc.so.6"] if libraries is None else libraries
    digest = sha256 or hashlib.sha256(data).hexdigest()

    def runner(cmd):
        tool = os.path.basename(cmd[0])
        if tool in fail_tools:
            return 1, "", f"{tool}: simulated failure"
        if tool == "file":
            return 0, (file_text or
                       "ELF 64-bit LSB executable, x86-64, version 1 "
                       "(SYSV), dynamically linked\n"), ""
        if tool == "readelf" and "-h" in cmd:
            return 0, ("ELF Header:\n  Class:                             "
                       "ELF64\n  Machine:                           Advanced "
                       "Micro Devices X86-64\n"), ""
        if tool == "readelf" and "-S" in cmd:
            lines = ["Section Headers:",
                     "  [Nr] Name Type Address Off Size ES Flg Lk Inf Al",
                     "  [ 0] NULL 0000000000000000 000000 000000 00 0 0 0"]
            lines += [f"  [{i + 1}] {name} PROGBITS 0000000000401000 "
                      f"001000 000010 00 AX 0 0 16"
                      for i, name in enumerate(sections)]
            return 0, "\n".join(lines) + "\n", ""
        if tool == "readelf" and "-d" in cmd:
            lines = ["Dynamic section at offset 0x100 contains 2 entries:"]
            lines += [f" 0x0000000000000001 (NEEDED) Shared library: [{lib}]"
                      for lib in libraries]
            return 0, "\n".join(lines) + "\n", ""
        if tool == "objdump" and "-h" in cmd:
            # objdump/BFD never lists .shstrtab (or the NULL header).
            shown = [s for s in sections if s != ".shstrtab"]
            lines = ["app:     file format elf64-x86-64", "", "Sections:",
                     "Idx Name Size VMA LMA File off Algn"]
            lines += [f"  {i} {name} 00000010 0000000000401000 "
                      f"0000000000401000 00001000 2**4"
                      for i, name in enumerate(shown)]
            return 0, "\n".join(lines) + "\n", ""
        if tool == "objdump" and "-p" in cmd:
            lines = ["Dynamic Section:"]
            lines += [f"  NEEDED               {lib}" for lib in libraries]
            return 0, "\n".join(lines) + "\n", ""
        if tool == "sha256sum":
            return 0, f"{digest}  {cmd[-1]}\n", ""
        return 1, "", f"unexpected command {cmd}"

    return runner


@pytest.fixture
def elf_path(tmp_path):
    path = tmp_path / "synthetic-elf"
    path.write_bytes(make_elf())
    return str(path)


# ---------------------------------------------------------- output parsers
def test_parse_file_output_variants():
    assert crb.parse_file_output(
        "ELF 64-bit LSB pie executable, ARM aarch64, version 1") == {
        "format": "elf", "arch": "ARM64", "bits": 64}
    assert crb.parse_file_output(
        "PE32+ executable (console) x86-64, for MS Windows")["format"] == "pe"
    assert crb.parse_file_output(
        "Mach-O 64-bit arm64 executable") == {
        "format": "macho", "arch": "ARM64", "bits": 64}
    assert crb.parse_file_output("ASCII text")["format"] is None
    assert crb.parse_file_output("")["format"] is None


def test_parse_readelf_outputs():
    header = crb.parse_readelf_header(
        "ELF Header:\n  Class: ELF32\n  Machine: Intel 80386\n")
    assert header == {"format": "elf", "arch": "x86", "bits": 32}
    assert crb.parse_readelf_header("not an elf")["format"] is None
    sections = crb.parse_readelf_sections(
        "Section Headers:\n"
        "  [ 0] NULL 0000 000000 000000 00 0 0 0\n"
        "  [ 1] .text PROGBITS 401000 001000 000010 00 AX 0 0 16\n"
        "  [ 2] .shstrtab STRTAB 0000 002000 000020 00 0 0 1\n")
    assert sections == [".text", ".shstrtab"]  # NULL header excluded
    assert crb.parse_readelf_sections("no table here") is None
    assert crb.parse_readelf_needed(
        "Dynamic section at offset 0x1 contains 1 entries:\n"
        " 0x1 (NEEDED) Shared library: [libc.so.6]\n") == ["libc.so.6"]
    assert crb.parse_readelf_needed("There is no dynamic section") is None


def test_parse_objdump_and_sha256sum_outputs():
    header, names = crb.parse_objdump_sections(
        "app:     file format elf64-x86-64\n\nSections:\n"
        "Idx Name Size VMA LMA File off Algn\n"
        "  0 .text 00000010 0000000000401000 0000000000401000 00001000 2**4\n")
    assert header == {"format": "elf", "arch": "x86-64"}
    assert names == [".text"]
    # Windows objdump PE header: arch must not collapse to "64".
    pe_header, _ = crb.parse_objdump_sections(
        "python.exe:     file format pei-x86-64\n\nSections:\n"
        "Idx Name Size VMA LMA File off Algn\n"
        "  0 .text 00000010 0000000000401000 0000000000401000 00001000 2**4\n")
    assert pe_header == {"format": "pe", "arch": "x86-64"}
    assert crb.parse_objdump_sections("garbage")[1] is None
    assert crb.parse_objdump_needed(
        "Dynamic Section:\n  NEEDED libc.so.6\n") == ["libc.so.6"]
    assert crb.parse_objdump_needed("no dynamic") is None
    assert crb.parse_sha256sum("AB" * 32 + "  /bin/ls\n") == "ab" * 32
    assert crb.parse_sha256sum("no digest") is None


def test_discover_binaries_dedupes_symlinks_and_skips_missing(tmp_path):
    real = tmp_path / "real-bin"
    real.write_bytes(make_elf())
    link = tmp_path / "link-bin"
    try:
        link.symlink_to(real)
    except OSError:
        pytest.skip("symlinks not available on this platform")
    found = crb.discover_binaries(
        [str(link), str(real), str(tmp_path / "missing")])
    assert found == [str(link)]  # first path kept, target not double-counted


def test_discover_tools_reports_missing_as_none():
    tools = crb.discover_tools(which=lambda name: None)
    assert tools == {name: None for name in crb.TOOL_NAMES}


# ------------------------------------------------------- synthetic checking
def test_synthetic_elf_agrees_with_all_fake_tools(elf_path):
    data = open(elf_path, "rb").read()
    result = crb.check_binary(elf_path, tools=FAKE_TOOLS,
                              runner=canned_runner(data))
    assert result["bintriage"]["format"] == "elf"
    assert result["bintriage"]["arch"] == "x86-64"
    assert result["bintriage"]["sections"] == ELF_SECTIONS
    assert result["bintriage"]["import_libraries"] == ["libc.so.6"]
    assert result["summary"]["disagree"] == 0
    assert result["summary"]["skipped"] == 0
    assert result["summary"]["agree"] == result["summary"]["checks"] == 13
    fields = {(c["field"], c["tool"]) for c in result["checks"]}
    assert ("sections", "readelf") in fields
    assert ("import_libraries", "objdump") in fields
    assert ("sha256", "sha256sum") in fields
    json.dumps(result)  # JSON-serialisable


def test_disagreement_is_reported_with_both_sides(elf_path):
    data = open(elf_path, "rb").read()
    runner = canned_runner(data, sections=[".text", ".dynsym"],
                           libraries=["libother.so.1"],
                           sha256="0" * 64)
    result = crb.check_binaries([elf_path], tools=FAKE_TOOLS, runner=runner)
    assert result["summary"]["disagree"] >= 3
    assert crb.exit_code(result) == 1
    section_check = next(c for c in result["binaries"][0]["checks"]
                         if c["field"] == "sections"
                         and c["tool"] == "readelf")
    assert section_check["status"] == "disagree"
    assert "only in bintriage" in section_check["detail"]
    assert ".shstrtab" in section_check["detail"]


def test_missing_tools_skip_never_agree(elf_path):
    no_tools = {name: None for name in crb.TOOL_NAMES}
    result = crb.check_binaries([elf_path], tools=no_tools,
                                runner=canned_runner(b""))
    assert result["summary"]["agree"] == 0
    assert result["summary"]["disagree"] == 0
    assert result["summary"]["skipped"] == result["summary"]["checks"] > 0
    assert crb.exit_code(result) == 2  # nothing could be checked


def test_failing_tool_is_skipped_with_reason(elf_path):
    data = open(elf_path, "rb").read()
    runner = canned_runner(data, fail_tools=("readelf",))
    result = crb.check_binary(elf_path, tools=FAKE_TOOLS, runner=runner)
    readelf_checks = [c for c in result["checks"] if c["tool"] == "readelf"]
    assert readelf_checks and all(c["status"] == "skipped"
                                  for c in readelf_checks)
    assert "exited 1" in readelf_checks[0]["detail"]
    assert result["summary"]["disagree"] == 0
    assert result["summary"]["agree"] > 0  # other tools still decided


def test_unreadable_path_is_error_and_exit_2(tmp_path):
    result = crb.check_binaries([str(tmp_path / "nope")], tools=FAKE_TOOLS,
                                runner=canned_runner(b""))
    assert result["summary"]["binaries"] == 0
    assert result["summary"]["errors"] == 1
    assert crb.exit_code(result) == 2


def test_main_exit_codes_and_json_md_output(elf_path, tmp_path, capsys):
    data = open(elf_path, "rb").read()
    json_out, md_out = tmp_path / "out.json", tmp_path / "out.md"
    rc = crb.main([elf_path, "--json-out", str(json_out),
                   "--md-out", str(md_out)],
                  tools=FAKE_TOOLS, runner=canned_runner(data))
    assert rc == 0
    assert "agreement 100.0%" in capsys.readouterr().out
    payload = json.loads(json_out.read_text())
    assert payload["summary"]["agreement_rate"] == 1.0
    markdown = md_out.read_text()
    assert "Real-binary cross-check" in markdown
    assert elf_path in markdown

    rc = crb.main([elf_path], tools=FAKE_TOOLS,
                  runner=canned_runner(data, sha256="f" * 64))
    assert rc == 1
    assert "DISAGREE sha256" in capsys.readouterr().out

    rc = crb.main([str(tmp_path / "missing")], tools=FAKE_TOOLS,
                  runner=canned_runner(data))
    assert rc == 2


def test_render_markdown_lists_disagreements(elf_path):
    data = open(elf_path, "rb").read()
    result = crb.check_binaries(
        [elf_path], tools=FAKE_TOOLS,
        runner=canned_runner(data, libraries=[]))
    markdown = crb.render_markdown(result)
    assert "## Disagreements" in markdown
    assert "import_libraries" in markdown


# ------------------------------------------------------------ real binary
def test_real_system_binary_agrees_where_tools_exist():
    """Optional: one discovered system binary vs whatever tools exist here.

    Skips (never fails) when the machine has no candidate binary or none of
    file/readelf/objdump/sha256sum -- e.g. a bare Windows CI runner.
    """
    candidates = crb.discover_binaries()
    tools = crb.discover_tools()
    if not candidates:
        pytest.skip("no system binary discovered on this machine")
    if not any(tools.values()):
        pytest.skip("none of file/readelf/objdump/sha256sum installed")
    result = crb.check_binary(candidates[0], tools=tools)
    if result["summary"]["decided"] == 0:
        pytest.skip("external tools could not decide any check here")
    disagreements = [c for c in result["checks"]
                     if c["status"] == "disagree"]
    assert disagreements == [], (
        f"{candidates[0]} disagreements: {disagreements} "
        f"(python={sys.executable})")
