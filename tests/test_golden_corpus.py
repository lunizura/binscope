"""Golden corpus: exact ``info --json`` output for synthetic binaries.

Each case in ``tests/golden/`` pairs a deterministic synthetic binary
(PE/ELF/Mach-O/WASM, built by ``examples/make_samples.py``) with the exact
expected ``bintriage info <file> --json`` payload (schema_version 1.0),
normalised only by reducing ``file`` to its basename.

A failure here means the emitted payload changed.  If that change is
intentional, regenerate with ``python examples/make_golden.py`` and review
the diff; see ``docs/golden-corpus.md``.  Never regenerate just to make a
red test green without understanding which field moved and why.
"""
import json
from pathlib import Path

import pytest

from bintriage.cli import main
from make_golden import CASES, check, normalize_payload, render_expected

GOLDEN_DIR = Path(__file__).resolve().parent / "golden"


@pytest.fixture(autouse=True)
def _no_developer_config(monkeypatch):
    # A developer config file must not change the payload under test.
    monkeypatch.setenv("BINTRIAGE_NO_CONFIG", "1")
    monkeypatch.delenv("BINTRIAGE_CONFIG", raising=False)


@pytest.mark.parametrize("case", CASES, ids=[case.stem for case in CASES])
def test_golden_info_json_exact_match(case, capsys):
    binary = GOLDEN_DIR / case.binary_name
    expected_text = (GOLDEN_DIR / case.expected_name).read_text(encoding="utf-8")
    expected = json.loads(expected_text)

    assert main(["info", str(binary), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)

    assert payload["schema_version"] == "1.0"
    assert payload["format"] == case.format
    # Exact match after the one documented normalisation (file -> basename),
    # both as parsed data and in canonical checked-in text form.
    assert normalize_payload(payload) == expected
    assert render_expected(payload) == expected_text
    assert expected["file"] == case.binary_name
    assert expected["size"] == binary.stat().st_size


@pytest.mark.parametrize("case", CASES, ids=[case.stem for case in CASES])
def test_golden_binary_is_deterministic_regeneration(case):
    # The checked-in binary must be byte-identical to a fresh build from
    # make_samples: fixed constants only, no clock/random/host data.
    assert (GOLDEN_DIR / case.binary_name).read_bytes() == case.builder()
    assert case.builder() == case.builder()


def test_golden_corpus_manifest():
    # No missing cases and no orphan files that no test exercises.
    expected_names = {name for case in CASES
                      for name in (case.binary_name, case.expected_name)}
    assert {path.name for path in GOLDEN_DIR.iterdir()} == expected_names
    assert {case.format for case in CASES} == {"pe", "elf", "macho", "wasm"}


def test_make_golden_check_mode_reports_no_drift():
    assert check(GOLDEN_DIR) == []


def test_normalize_payload_only_reduces_file_to_basename():
    payload = {"file": "/some/checkout/tests/golden/golden-pe.exe",
               "schema_version": "1.0", "nested": {"file": "/keep/me"}}
    assert normalize_payload(payload) == {
        "file": "golden-pe.exe",
        "schema_version": "1.0",
        "nested": {"file": "/keep/me"},
    }
    # Windows separators normalise the same way; input is not mutated.
    windows = {"file": r"C:\checkout\tests\golden\golden-pe.exe"}
    assert normalize_payload(windows)["file"] == "golden-pe.exe"
    assert windows["file"].startswith("C:")
