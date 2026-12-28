#!/usr/bin/env python3
"""Regenerate (or check) the golden corpus in ``tests/golden/``.

The corpus is four deterministic synthetic binaries -- PE, ELF, Mach-O and
WASM, built by :mod:`make_samples` from fixed constants only (no clock, no
randomness, no host data) -- plus, for each one, the expected output of
``bintriage info <file> --json`` checked in next to it as
``<stem>.info.json``.

The only normalisation applied to the payload is ``file``: the path as
passed on the command line is reduced to its basename, so the expected JSON
does not depend on where the repository is checked out.  Everything else --
including ``schema_version`` -- is recorded exactly as emitted, serialised
canonically (``json.dumps(..., indent=2, sort_keys=True)`` plus a trailing
newline) so diffs stay minimal and reviewable.

Usage::

    python examples/make_golden.py            # rewrite tests/golden/
    python examples/make_golden.py --check    # verify only; exit 1 on drift
    python examples/make_golden.py --outdir DIR

Regenerate only when a change to the ``info --json`` payload (or to the
synthetic samples) is intentional, and review the resulting diff like any
other output-format change.  See ``docs/golden-corpus.md``.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
for _path in (str(_HERE), str(_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from make_samples import make_elf, make_macho, make_pe, make_wasm  # noqa: E402

DEFAULT_OUTDIR = _ROOT / "tests" / "golden"


@dataclass(frozen=True)
class GoldenCase:
    """One corpus entry: a synthetic binary and its expected info payload."""

    stem: str                 # e.g. "golden-pe"
    binary_name: str          # e.g. "golden-pe.exe"
    format: str               # expected payload["format"]
    builder: Callable[[], bytes]

    @property
    def expected_name(self) -> str:
        return f"{self.stem}.info.json"


CASES: tuple[GoldenCase, ...] = (
    GoldenCase("golden-pe", "golden-pe.exe", "pe", make_pe),
    GoldenCase("golden-elf", "golden-elf.elf", "elf", make_elf),
    GoldenCase("golden-macho", "golden-macho.macho", "macho", make_macho),
    GoldenCase("golden-wasm", "golden-wasm.wasm", "wasm", make_wasm),
)


def normalize_payload(payload: dict) -> dict:
    """Return *payload* with ``file`` reduced to its basename.

    This is the sole normalisation: every other field is compared exactly.
    Both ``/`` and ``\\`` separators are handled so a payload produced on
    Windows normalises identically.
    """
    normalized = dict(payload)
    file_value = normalized.get("file")
    if isinstance(file_value, str):
        normalized["file"] = file_value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return normalized


def render_expected(payload: dict) -> str:
    """Canonical text form of a normalized payload, as checked in."""
    return json.dumps(normalize_payload(payload), indent=2, sort_keys=True) + "\n"


def info_payload(path: Path) -> dict:
    """Run ``bintriage info <path> --json`` in-process and parse its stdout.

    A developer config file must not change the payload, so config
    discovery is disabled for the duration of the call (and restored after).
    """
    from bintriage.cli import main

    saved = {key: os.environ.get(key)
             for key in ("BINTRIAGE_NO_CONFIG", "BINTRIAGE_CONFIG")}
    os.environ["BINTRIAGE_NO_CONFIG"] = "1"
    os.environ.pop("BINTRIAGE_CONFIG", None)
    stdout = io.StringIO()
    try:
        with contextlib.redirect_stdout(stdout):
            exit_code = main(["info", str(path), "--json"])
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    if exit_code != 0:
        raise RuntimeError(f"bintriage info failed for {path} (exit {exit_code})")
    return json.loads(stdout.getvalue())


def _expected_text(case: GoldenCase, binary_path: Path) -> str:
    payload = info_payload(binary_path)
    if payload.get("schema_version") != "1.0":
        raise RuntimeError(
            f"{case.binary_name}: schema_version is "
            f"{payload.get('schema_version')!r}, expected '1.0'; "
            "update the golden corpus deliberately if the schema changed")
    if payload.get("format") != case.format:
        raise RuntimeError(
            f"{case.binary_name}: format is {payload.get('format')!r}, "
            f"expected {case.format!r}")
    return render_expected(payload)


def regenerate(outdir: Path = DEFAULT_OUTDIR) -> list[Path]:
    """Rewrite every corpus binary and expected JSON under *outdir*."""
    outdir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for case in CASES:
        binary_path = outdir / case.binary_name
        binary_path.write_bytes(case.builder())
        written.append(binary_path)
        expected_path = outdir / case.expected_name
        expected_path.write_text(_expected_text(case, binary_path),
                                 encoding="utf-8", newline="\n")
        written.append(expected_path)
    return written


def check(outdir: Path = DEFAULT_OUTDIR) -> list[str]:
    """Return a list of drift descriptions; empty means the corpus is exact.

    Binaries are rebuilt in a temporary directory (never in *outdir*), so
    checking is read-only with respect to the checked-in corpus.
    """
    problems: list[str] = []
    with tempfile.TemporaryDirectory(prefix="bintriage-golden-") as tmp:
        for case in CASES:
            blob = case.builder()
            checked_binary = outdir / case.binary_name
            if not checked_binary.is_file():
                problems.append(f"missing {checked_binary}")
            elif checked_binary.read_bytes() != blob:
                problems.append(f"{checked_binary} differs from regenerated bytes")

            probe = Path(tmp) / case.binary_name
            probe.write_bytes(blob)
            expected_text = _expected_text(case, probe)
            checked_expected = outdir / case.expected_name
            if not checked_expected.is_file():
                problems.append(f"missing {checked_expected}")
            elif checked_expected.read_text(encoding="utf-8") != expected_text:
                problems.append(
                    f"{checked_expected} differs from `info --json` output")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Regenerate or check the tests/golden corpus.")
    parser.add_argument("--check", action="store_true",
                        help="verify the corpus without writing; exit 1 on drift")
    parser.add_argument("--outdir", type=Path, default=DEFAULT_OUTDIR,
                        help=f"corpus directory (default: {DEFAULT_OUTDIR})")
    args = parser.parse_args(argv)

    if args.check:
        problems = check(args.outdir)
        for problem in problems:
            print(f"golden drift: {problem}", file=sys.stderr)
        if problems:
            print("regenerate with: python examples/make_golden.py",
                  file=sys.stderr)
            return 1
        print(f"golden corpus OK ({len(CASES)} cases in {args.outdir})")
        return 0

    for path in regenerate(args.outdir):
        print(f"wrote {path} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
