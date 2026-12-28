"""Audit tests for the editable built-in signature data file.

The built-in set lives in ``src/bintriage/data/signatures.json`` and is
loaded by ``bintriage.scan`` via ``importlib.resources``.  It must stay in
exactly the user signature-file format documented in
``docs/signatures.md`` so a user can copy it, edit the copy, and pass it
back with ``bintriage scan -s``.
"""
import json
import re
from importlib.resources import files
from pathlib import Path

import pytest

from bintriage.scan import BUILTIN_SIGNATURES, compile_pattern, load_signatures, scan

EXPECTED_BUILTIN_NAMES = {
    "pe-mz-header",
    "elf-header",
    "zip-local-header",
    "gzip-header",
    "png-header",
    "zlib-header",
    "sqlite-header",
    "aes-sbox-start",
    "sha256-iv",
    "sha256-iv-le",
    "md5-iv",
    "unity-il2cpp-marker",
    "upx-marker",
    "base64-alphabet",
    "x86-int3-sled",
    "pe-rich-header",
}

_HEX_TOKEN = re.compile(r"^[0-9A-Fa-f]{2}$")


def _builtin_resource():
    return files("bintriage").joinpath("data/signatures.json")


def _builtin_document():
    return json.loads(_builtin_resource().read_text(encoding="utf-8"))


def test_builtin_data_file_is_packaged_resource():
    resource = _builtin_resource()
    assert resource.is_file()


def test_builtin_data_file_format():
    document = _builtin_document()
    assert isinstance(document, dict)
    assert document["signatures_version"] == 1
    signatures = document["signatures"]
    assert isinstance(signatures, list)
    assert len(signatures) == 16
    assert {sig["name"] for sig in signatures} == EXPECTED_BUILTIN_NAMES
    # Names are unique (the set comparison above would hide duplicates).
    assert len([sig["name"] for sig in signatures]) == len(signatures)
    for sig in signatures:
        assert set(sig) == {"name", "pattern", "description"}
        assert isinstance(sig["name"], str) and sig["name"]
        assert isinstance(sig["description"], str) and sig["description"]
        assert isinstance(sig["pattern"], str) and sig["pattern"]
        compile_pattern(sig["pattern"])  # every pattern must parse


def test_loaded_builtins_match_data_file():
    assert BUILTIN_SIGNATURES == _builtin_document()["signatures"]


def test_every_builtin_matches_its_own_bytes():
    # All current built-ins are exact hex (no wildcards), so each pattern's
    # literal bytes must be found by scanning for the built-in set.
    literals = []
    for sig in BUILTIN_SIGNATURES:
        tokens = sig["pattern"].split()
        assert all(_HEX_TOKEN.match(tok) for tok in tokens), sig["name"]
        literals.append(bytes.fromhex(sig["pattern"]))
    blob = b"\x00\x00".join(literals)
    found = {hit["name"] for hit in scan(blob, BUILTIN_SIGNATURES)}
    assert found == EXPECTED_BUILTIN_NAMES


def test_pyproject_ships_signature_data():
    # In an editable checkout the resource read above succeeds even without
    # package-data; this guards the declaration that puts the JSON in wheels.
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    if not pyproject.is_file():
        pytest.skip("pyproject.toml not present (installed-package test run)")
    text = pyproject.read_text(encoding="utf-8")
    assert "[tool.setuptools.package-data]" in text
    assert 'bintriage = ["data/*.json"]' in text


def test_editable_copy_round_trips_through_load_signatures(tmp_path):
    # The documented workflow: copy the built-in file, use it as a user
    # signature file unchanged, then edit the copy and use it again.
    copy = tmp_path / "my-signatures.json"
    copy.write_text(_builtin_resource().read_text(encoding="utf-8"),
                    encoding="utf-8")
    loaded = load_signatures(str(copy))
    assert loaded == BUILTIN_SIGNATURES
    hits = scan(b"\x00MZ\x7fELF", loaded)
    assert {hit["name"] for hit in hits} == {"pe-mz-header", "elf-header"}

    document = json.loads(copy.read_text(encoding="utf-8"))
    document["signatures"] = [
        sig for sig in document["signatures"] if sig["name"] != "elf-header"
    ]
    document["signatures"].append(
        {"name": "my-marker", "pattern": "DE AD ?? EF",
         "description": "custom marker added to the edited copy"})
    copy.write_text(json.dumps(document), encoding="utf-8")

    edited = load_signatures(str(copy))
    assert len(edited) == 16  # one removed, one added
    hits = scan(b"MZ\x7fELF\xde\xad\x42\xef", edited)
    names = {hit["name"] for hit in hits}
    assert "my-marker" in names
    assert "pe-mz-header" in names
    assert "elf-header" not in names  # the edit really took effect


def test_custom_rule_file(tmp_path):
    # A hand-written user file: wildcard + nibble-wildcard custom rules.
    path = tmp_path / "custom.json"
    path.write_text(json.dumps({"signatures": [
        {"name": "prologue", "pattern": "55 48 89 E5 48 83 EC ??",
         "description": "x86-64 prologue, wildcarded frame size"},
        {"name": "low-nibble-f", "pattern": "4D ?F",
         "description": "MZ-like, low nibble F"},
    ]}), encoding="utf-8")
    signatures = load_signatures(str(path))

    data = b"\x90\x55\x48\x89\xe5\x48\x83\xec\x28\x90MZ\x4d\x5f\x4d\x50"
    hits = scan(data, signatures)
    by_name = {hit["name"]: hit for hit in hits}
    assert by_name["prologue"]["offset"] == 1
    assert by_name["prologue"]["match_hex"] == "55 48 89 e5 48 83 ec 28"
    # 4D 5F matches ?F; the trailing 4D 50 must not.
    assert by_name["low-nibble-f"]["offset"] == 12
    assert len(hits) == 2
