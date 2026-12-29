#!/usr/bin/env python3
"""Cross-check bintriage against system tools on real binaries.

bintriage's own test-suite is built on synthetic samples, so this script is
the reality check: it parses real system binaries (``/bin/ls``,
``/usr/bin/python3``, ... -- whatever exists on this machine) with bintriage
and compares the fields an independent tool can also answer:

============  ============================  ================================
field         external tool(s)              compared value
============  ============================  ================================
format        ``file``, ``readelf -h``      elf / pe / macho
arch          ``file``, ``readelf -h``,     normalised arch name (x86-64, ...)
              ``objdump -h`` header
bits          ``file``, ``readelf -h``      32 / 64
sections      ``readelf -S``, ``objdump -h`` section name set
import libs   ``readelf -d``, ``objdump -p`` DT_NEEDED library set
sha256        ``sha256sum``                 hex digest
============  ============================  ================================

Tools that are not installed, and checks a tool cannot answer for a given
file (e.g. ``readelf`` on a PE), are reported as ``skipped`` -- never as
agreement.  Nothing here touches the network; the only subprocesses are the
four tools above, invoked with argument lists (no shell) and a timeout.

Known tool differences are normalised *transparently* and noted in the
check's ``detail``: readelf's empty-name NULL section header (index 0) is
excluded, and objdump/BFD does not list ``.shstrtab``, so that one name is
excluded from the objdump comparison only.

Usage::

    python3 examples/check_real_binaries.py                 # discovered set
    python3 examples/check_real_binaries.py /bin/ls ./app   # explicit files
    python3 examples/check_real_binaries.py --json          # JSON to stdout
    python3 examples/check_real_binaries.py --md            # Markdown report
    python3 examples/check_real_binaries.py --json-out out.json --md-out out.md

Exit codes: ``0`` every decided check agreed (skips allowed), ``1`` at least
one disagreement, ``2`` nothing could be checked (no binaries found/readable,
or no external tool available to decide any check).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys

try:
    from bintriage import hashes, parse
except ImportError:  # running from a source checkout without installing
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
    from bintriage import hashes, parse

__all__ = ["DEFAULT_CANDIDATES", "discover_binaries", "discover_tools",
           "check_binary", "check_binaries", "render_markdown", "main",
           "parse_file_output", "parse_readelf_header",
           "parse_readelf_sections", "parse_readelf_needed",
           "parse_objdump_sections", "parse_objdump_needed",
           "parse_sha256sum"]

#: Well-known system binaries probed when no paths are given.  Only the ones
#: that exist (and are regular files once symlinks are resolved) are used.
DEFAULT_CANDIDATES = [
    "/bin/ls", "/usr/bin/ls", "/bin/cat", "/usr/bin/cat",
    "/bin/echo", "/usr/bin/echo", "/bin/bash", "/usr/bin/bash",
    "/usr/bin/python3", "/usr/local/bin/python3",
    "/usr/bin/file", "/usr/bin/readelf", "/usr/bin/objdump",
    "/usr/bin/sha256sum", "/usr/bin/env", "/usr/bin/grep",
    "/usr/bin/head", "/bin/sh",
]

TOOL_NAMES = ("file", "readelf", "objdump", "sha256sum")
_TIMEOUT = 15  # seconds per tool invocation

# Arch spellings used by file/readelf/objdump -> bintriage's arch names.
_ARCH_ALIASES = {
    "x86-64": "x86-64", "x86_64": "x86-64", "amd64": "x86-64",
    "advanced micro devices x86-64": "x86-64",
    "intel 80386": "x86", "i386": "x86", "i486": "x86", "i586": "x86",
    "i686": "x86", "80386": "x86",
    "aarch64": "ARM64", "arm64": "ARM64", "arm aarch64": "ARM64",
    "arm": "ARM", "risc-v": "RISC-V", "riscv": "RISC-V",
    "powerpc64": "PowerPC64", "powerpc": "PowerPC", "ppc64": "PowerPC64",
    "mips": "MIPS", "sparc": "SPARC", "s390x": "s390x",
}


def _normalise_arch(value) -> str | None:
    if not value:
        return None
    text = str(value).strip().lower()
    return _ARCH_ALIASES.get(text, str(value).strip())


# ------------------------------------------------------------- discovery
def discover_tools(which=shutil.which) -> dict:
    """Map tool name -> absolute path, or None when not installed."""
    return {name: which(name) for name in TOOL_NAMES}


def discover_binaries(candidates=None) -> list[str]:
    """Existing candidate binaries, de-duplicated by resolved path.

    Symlinks are followed for de-duplication (``/usr/bin/python3`` and
    ``/usr/bin/python3.12`` are one binary), but the first candidate path is
    the one reported.  ``sys.executable`` is always considered last so the
    running interpreter is checked even on unusual layouts.
    """
    paths = list(DEFAULT_CANDIDATES if candidates is None else candidates)
    if candidates is None and sys.executable:
        paths.append(sys.executable)
    seen: set[str] = set()
    found = []
    for path in paths:
        try:
            resolved = os.path.realpath(path)
            if resolved in seen or not os.path.isfile(resolved):
                continue
        except OSError:
            continue
        seen.add(resolved)
        found.append(path)
    return found


# ------------------------------------------------------- output parsers
def parse_file_output(text: str) -> dict:
    """Parse ``file -b -L`` output into {format, arch, bits} (best effort).

    Unrecognised output yields ``format: None`` -- the caller treats that as
    "tool could not answer" (skipped), not as disagreement.
    """
    out: dict = {"format": None, "arch": None, "bits": None}
    if not text:
        return out
    low = text.lower()
    if "elf" in low:
        out["format"] = "elf"
    elif "pe32" in low or "ms-dos executable" in low or "ms windows" in low:
        out["format"] = "pe"
    elif "mach-o" in low:
        out["format"] = "macho"
    match = re.search(r"\b(32|64)-bit\b", low)
    if match:
        out["bits"] = int(match.group(1))
    elif "pe32+" in low:
        out["bits"] = 64
    elif "pe32" in low:
        out["bits"] = 32
    for token in ("x86-64", "x86_64", "aarch64", "arm64", "risc-v",
                  "powerpc64", "powerpc", "mips", "s390x", "intel 80386",
                  "i386", "arm"):
        if token in low:
            out["arch"] = _normalise_arch(token)
            break
    return out


def parse_readelf_header(text: str) -> dict:
    """Parse ``readelf -h`` into {format, arch, bits}."""
    out: dict = {"format": None, "arch": None, "bits": None}
    if not text or "ELF Header" not in text:
        return out
    out["format"] = "elf"
    match = re.search(r"Class:\s+ELF(32|64)", text)
    if match:
        out["bits"] = int(match.group(1))
    match = re.search(r"Machine:\s+(.+)", text)
    if match:
        out["arch"] = _normalise_arch(match.group(1))
    return out


# Section types readelf prints; needed to tell "[ 0]  NULL ..." (empty name)
# apart from "[ 1] .interp PROGBITS ...".
_READELF_SECTION_TYPES = {
    "NULL", "PROGBITS", "SYMTAB", "STRTAB", "RELA", "HASH", "DYNAMIC",
    "NOTE", "NOBITS", "REL", "SHLIB", "DYNSYM", "INIT_ARRAY", "FINI_ARRAY",
    "PREINIT_ARRAY", "GROUP", "SYMTAB_SHNDX", "GNU_HASH", "VERSYM",
    "VERNEED", "VERDEF", "RELACOUNT", "RELCOUNT", "GNU_ATTRIBUTES",
    "GNU_LIBLIST", "CHECKSUM", "TLSDESC", "MOVE", "COMDAT",
}


def parse_readelf_sections(text: str) -> list[str] | None:
    """Section names from ``readelf -S -W``; None if no section table found.

    The empty-name NULL header at index 0 is excluded (bintriage reports it
    with name ``""`` and it carries no information).
    """
    if not text or "Section Headers" not in text:
        return None
    names = []
    for line in text.splitlines():
        match = re.match(r"\s*\[\s*\d+\]\s+(\S+)", line)
        if not match:
            continue
        first = match.group(1)
        if first in _READELF_SECTION_TYPES:
            continue  # "[ 0]  NULL ..." -- empty name, type printed first
        names.append(first)
    return names


def parse_readelf_needed(text: str) -> list[str] | None:
    """DT_NEEDED libraries from ``readelf -d -W``; None if no dynamic section."""
    if not text or "Dynamic section" not in text:
        return None
    return re.findall(r"\(NEEDED\)\s+Shared library: \[(.+?)\]", text)


def parse_objdump_sections(text: str) -> tuple[dict, list[str] | None]:
    """({format, arch}, section names) from ``objdump -h``."""
    header: dict = {"format": None, "arch": None}
    match = re.search(r"file format (\S+)", text or "")
    if match:
        fmt = match.group(1).lower()  # e.g. elf64-x86-64, pei-x86-64
        if fmt.startswith("elf"):
            header["format"] = "elf"
            header["arch"] = _normalise_arch(fmt.split("-", 1)[1]
                                             if "-" in fmt else "")
        elif fmt.startswith(("pei-", "pe-")):
            header["format"] = "pe"
            # pei-x86-64 / pe-x86-64: arch is everything after the prefix,
            # not the trailing "-64" (rsplit would yield just "64").
            header["arch"] = _normalise_arch(fmt.split("-", 1)[1])
        elif "mach-o" in fmt:
            header["format"] = "macho"
    if not text or "Sections:" not in text:
        return header, None
    names = re.findall(r"^\s*\d+\s+(\S+)\s+[0-9a-fA-F]+\s", text, re.M)
    return header, names


def parse_objdump_needed(text: str) -> list[str] | None:
    """DT_NEEDED libraries from ``objdump -p``; None if not an ELF dynamic file."""
    if not text or "Dynamic Section" not in text:
        return None
    return re.findall(r"^\s*NEEDED\s+(\S+)", text, re.M)


def parse_sha256sum(text: str) -> str | None:
    """Digest from ``sha256sum FILE`` output."""
    match = re.match(r"\s*([0-9a-fA-F]{64})\b", text or "")
    return match.group(1).lower() if match else None


# ------------------------------------------------------------- checking
def _run(cmd: list[str]) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=_TIMEOUT)
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, "", str(exc)


def _check(field, tool, status, bintriage_value, external_value, detail=""):
    return {"field": field, "tool": tool, "status": status,
            "bintriage": bintriage_value, "external": external_value,
            "detail": detail}


def _scalar_check(field, tool, bintriage_value, external_value):
    if external_value is None:
        return _check(field, tool, "skipped", bintriage_value, None,
                      "tool did not report this field")
    if bintriage_value is None:
        return _check(field, tool, "disagree", None, external_value,
                      "bintriage did not report this field")
    # Fat/universal Mach-O: bintriage reports "x86-64, ARM64" while tools
    # report one slice; agreement if the external arch is among them.
    if field == "arch" and isinstance(bintriage_value, str) \
            and "," in bintriage_value:
        parts = [p.strip() for p in bintriage_value.split(",")]
        status = "agree" if external_value in parts else "disagree"
        return _check(field, tool, status, bintriage_value, external_value,
                      "universal binary, external arch is one slice"
                      if status == "agree" else "")
    status = "agree" if bintriage_value == external_value else "disagree"
    return _check(field, tool, status, bintriage_value, external_value)


def _set_check(field, tool, bintriage_values, external_values, detail=""):
    if external_values is None:
        return _check(field, tool, "skipped", sorted(bintriage_values), None,
                      "tool did not report this field")
    mine, theirs = set(bintriage_values), set(external_values)
    status = "agree" if mine == theirs else "disagree"
    notes = [detail] if detail else []
    if mine - theirs:
        notes.append(f"only in bintriage: {', '.join(sorted(mine - theirs))}")
    if theirs - mine:
        notes.append(f"only in {tool}: {', '.join(sorted(theirs - mine))}")
    return _check(field, tool, status, sorted(mine), sorted(theirs),
                  "; ".join(notes))


def check_binary(path: str, tools: dict | None = None, runner=_run) -> dict:
    """Check one binary; ``runner(cmd) -> (rc, stdout, stderr)`` is injectable
    so tests can run the full logic against canned tool output, offline."""
    tools = discover_tools() if tools is None else tools
    with open(path, "rb") as handle:
        data = handle.read()
    info = parse(data)
    digest = hashes(data)["sha256"]
    sections = [s["name"] for s in info.get("sections", []) if s.get("name")]
    libraries = list(info.get("libraries") or
                     [i["library"] for i in info.get("imports", [])
                      if i.get("library")])
    arch = _normalise_arch(info.get("arch")) if info.get("arch") else None
    if info.get("bits") is None and arch and all(
            a in ("x86-64", "ARM64") for a in
            (p.strip() for p in arch.split(","))):
        info = {**info, "bits": 64}  # universal 64-bit slices only
    checks: list[dict] = []

    def invoke(tool, args):
        """(stdout, skip_detail) -- stdout is None when the check is skipped."""
        exe = tools.get(tool)
        if not exe:
            return None, f"{tool} not installed"
        rc, stdout, stderr = runner([exe, *args, path])
        if rc != 0:
            reason = (stderr or stdout).strip().splitlines()
            return None, f"{tool} exited {rc}" + (
                f": {reason[0][:120]}" if reason else "")
        return stdout, ""

    # file: format / arch / bits (-L: follow symlinks, like the other tools)
    stdout, why = invoke("file", ["-b", "-L"])
    if stdout is None:
        checks.append(_check("format", "file", "skipped",
                             info.get("format"), None, why))
    else:
        seen = parse_file_output(stdout)
        checks.append(_scalar_check("format", "file",
                                    info.get("format"), seen["format"]))
        checks.append(_scalar_check("arch", "file", arch, seen["arch"]))
        checks.append(_scalar_check("bits", "file",
                                    info.get("bits"), seen["bits"]))

    # readelf: header (format/arch/bits), sections, needed libraries
    stdout, why = invoke("readelf", ["-h", "-W"])
    if stdout is None:
        checks.append(_check("format", "readelf", "skipped",
                             info.get("format"), None, why))
    else:
        seen = parse_readelf_header(stdout)
        checks.append(_scalar_check("format", "readelf",
                                    info.get("format"), seen["format"]))
        checks.append(_scalar_check("arch", "readelf", arch, seen["arch"]))
        checks.append(_scalar_check("bits", "readelf",
                                    info.get("bits"), seen["bits"]))
    stdout, why = invoke("readelf", ["-S", "-W"])
    if stdout is None:
        checks.append(_check("sections", "readelf", "skipped",
                             sorted(sections), None, why))
    else:
        checks.append(_set_check(
            "sections", "readelf", sections, parse_readelf_sections(stdout),
            "empty-name NULL section header excluded"))
    stdout, why = invoke("readelf", ["-d", "-W"])
    if stdout is None:
        checks.append(_check("import_libraries", "readelf", "skipped",
                             sorted(libraries), None, why))
    else:
        checks.append(_set_check("import_libraries", "readelf", libraries,
                                 parse_readelf_needed(stdout)))

    # objdump: header format/arch, sections, needed libraries
    stdout, why = invoke("objdump", ["-h"])
    if stdout is None:
        checks.append(_check("sections", "objdump", "skipped",
                             sorted(sections), None, why))
    else:
        header, names = parse_objdump_sections(stdout)
        checks.append(_scalar_check("format", "objdump",
                                    info.get("format"), header["format"]))
        checks.append(_scalar_check("arch", "objdump", arch, header["arch"]))
        # BFD does not list the section-header string table. For Mach-O,
        # bintriage names sections SEGMENT,section while objdump prints
        # just __section, and BFD invents __auth_* pseudo-sections for
        # chained-fixup data that are not real Mach-O sections.
        mine = [s for s in sections if s != ".shstrtab"]
        theirs = names
        note = ".shstrtab excluded (objdump does not list it)"
        if info.get("format") == "macho":
            mine = [s.split(",", 1)[-1] for s in mine]
            if theirs is not None:
                theirs = [s for s in theirs
                          if not s.startswith("__auth_")]
            note = ("Mach-O segment prefix stripped; objdump __auth_* "
                    "pseudo-sections excluded")
        checks.append(_set_check("sections", "objdump", mine, theirs, note))
    stdout, why = invoke("objdump", ["-p"])
    if stdout is None:
        checks.append(_check("import_libraries", "objdump", "skipped",
                             sorted(libraries), None, why))
    else:
        checks.append(_set_check("import_libraries", "objdump", libraries,
                                 parse_objdump_needed(stdout)))

    # sha256sum: whole-file digest
    stdout, why = invoke("sha256sum", [])
    if stdout is None:
        checks.append(_check("sha256", "sha256sum", "skipped",
                             digest, None, why))
    else:
        checks.append(_scalar_check("sha256", "sha256sum", digest,
                                    parse_sha256sum(stdout)))

    decided = [c for c in checks if c["status"] != "skipped"]
    return {
        "path": path,
        "resolved_path": os.path.realpath(path),
        "size": len(data),
        "bintriage": {"format": info.get("format"), "arch": info.get("arch"),
                     "bits": info.get("bits"),
                     "sections": sections, "import_libraries": libraries,
                     "sha256": digest},
        "checks": checks,
        "summary": {
            "checks": len(checks),
            "agree": sum(c["status"] == "agree" for c in checks),
            "disagree": sum(c["status"] == "disagree" for c in checks),
            "skipped": sum(c["status"] == "skipped" for c in checks),
            "decided": len(decided),
        },
    }


def check_binaries(paths, tools: dict | None = None, runner=_run) -> dict:
    """Check several binaries and aggregate; unreadable paths are errors,
    not disagreements."""
    tools = discover_tools() if tools is None else tools
    results, errors = [], []
    for path in paths:
        try:
            results.append(check_binary(path, tools=tools, runner=runner))
        except OSError as exc:
            errors.append({"path": path, "error": str(exc)})
    totals = {key: sum(r["summary"][key] for r in results)
              for key in ("checks", "agree", "disagree", "skipped", "decided")}
    totals["binaries"] = len(results)
    totals["errors"] = len(errors)
    totals["agreement_rate"] = (round(totals["agree"] / totals["decided"], 4)
                                if totals["decided"] else None)
    return {"tools": tools, "binaries": results, "errors": errors,
            "summary": totals}


def exit_code(result: dict) -> int:
    """0 agree / 1 disagree / 2 nothing could be checked (see docstring)."""
    summary = result["summary"]
    if summary["disagree"]:
        return 1
    if not summary["binaries"] or not summary["decided"]:
        return 2
    return 0


# -------------------------------------------------------------- rendering
def render_markdown(result: dict) -> str:
    summary = result["summary"]
    rate = (f"{summary['agreement_rate']:.1%}"
            if summary["agreement_rate"] is not None else "n/a")
    lines = [
        "# Real-binary cross-check (bintriage vs system tools)",
        "",
        f"- Binaries checked: {summary['binaries']}"
        + (f" ({summary['errors']} unreadable)" if summary["errors"] else ""),
        f"- Checks: {summary['checks']} total, {summary['agree']} agree, "
        f"{summary['disagree']} disagree, {summary['skipped']} skipped",
        f"- Agreement on decided checks: {rate} "
        f"({summary['agree']}/{summary['decided']})",
        "- Tools: " + ", ".join(
            f"{name}={'found' if path else 'missing'}"
            for name, path in sorted(result["tools"].items())),
        "",
        "| Binary | Format | Arch | Sections | Import libs | "
        "Agree | Disagree | Skipped |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for entry in result["binaries"]:
        info, counts = entry["bintriage"], entry["summary"]
        lines.append(
            f"| `{entry['path']}` | {info['format']} | {info['arch']} | "
            f"{len(info['sections'])} | {len(info['import_libraries'])} | "
            f"{counts['agree']} | {counts['disagree']} | {counts['skipped']} |")
    problems = [(entry["path"], check)
                for entry in result["binaries"] for check in entry["checks"]
                if check["status"] == "disagree"]
    if problems:
        lines += ["", "## Disagreements", ""]
        for path, check in problems:
            lines.append(
                f"- `{path}` {check['field']} vs {check['tool']}: "
                f"bintriage={check['bintriage']!r} "
                f"external={check['external']!r}"
                + (f" ({check['detail']})" if check["detail"] else ""))
    for error in result["errors"]:
        lines.append(f"- unreadable: `{error['path']}` ({error['error']})")
    lines.append("")
    return "\n".join(lines)


def _render_text(result: dict) -> str:
    summary = result["summary"]
    lines = []
    for entry in result["binaries"]:
        counts = entry["summary"]
        lines.append(
            f"{entry['path']}: {entry['bintriage']['format']}/"
            f"{entry['bintriage']['arch']} "
            f"agree={counts['agree']} disagree={counts['disagree']} "
            f"skipped={counts['skipped']}")
        for check in entry["checks"]:
            if check["status"] == "disagree":
                lines.append(
                    f"  DISAGREE {check['field']} vs {check['tool']}: "
                    f"bintriage={check['bintriage']!r} "
                    f"external={check['external']!r} {check['detail']}")
    for error in result["errors"]:
        lines.append(f"{error['path']}: unreadable ({error['error']})")
    rate = (f"{summary['agreement_rate']:.1%}"
            if summary["agreement_rate"] is not None else "n/a")
    lines.append(
        f"total: {summary['binaries']} binaries, {summary['agree']} agree, "
        f"{summary['disagree']} disagree, {summary['skipped']} skipped, "
        f"agreement {rate} on {summary['decided']} decided checks")
    return "\n".join(lines)


def main(argv=None, *, tools: dict | None = None, runner=_run) -> int:
    parser = argparse.ArgumentParser(
        description="Cross-check bintriage against file/readelf/objdump/"
                    "sha256sum on real system binaries.")
    parser.add_argument("paths", nargs="*",
                        help="binaries to check (default: discovered system "
                             "binaries such as /bin/ls, /usr/bin/python3)")
    parser.add_argument("--json", action="store_true",
                        help="print the full result as JSON")
    parser.add_argument("--md", action="store_true",
                        help="print a Markdown report")
    parser.add_argument("--json-out", metavar="PATH",
                        help="also write the JSON result to PATH")
    parser.add_argument("--md-out", metavar="PATH",
                        help="also write the Markdown report to PATH")
    args = parser.parse_args(argv)

    paths = args.paths if args.paths else discover_binaries()
    result = check_binaries(paths, tools=tools, runner=runner)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2, sort_keys=True)
            handle.write("\n")
    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as handle:
            handle.write(render_markdown(result))
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif args.md:
        print(render_markdown(result), end="")
    else:
        print(_render_text(result))
    return exit_code(result)


if __name__ == "__main__":
    raise SystemExit(main())
