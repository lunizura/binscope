"""Validate `bintriage info --json` payloads against the v1 report schema.

bintriage is zero-dependency, so this file carries a small validator for
exactly the JSON Schema (draft 2020-12) subset the shipped schema uses:
$ref (local #/$defs/...), type (incl. type lists), enum, const, required,
properties, additionalProperties (bool or schema), items, pattern,
minimum and maximum. A guard test fails if the schema ever grows a
keyword this validator would silently ignore, so the subset cannot drift
away from the schema unnoticed. Annotation keywords (title, description,
$schema, $id) carry no assertions and are allowed.
"""
import copy
import json
import math
import os
import re

import pytest

from bintriage.cli import main
from make_samples import make_elf, make_macho, make_pe, make_wasm

SCHEMA_PATH = os.path.join(
    os.path.dirname(__file__), "..", "docs", "schema",
    "bintriage-report-v1.schema.json")

SUPPORTED_KEYWORDS = {
    # assertions implemented below
    "$ref", "type", "enum", "const", "required", "properties",
    "additionalProperties", "items", "pattern", "minimum", "maximum",
    # annotations / structure, no assertion
    "$schema", "$id", "$defs", "title", "description",
}

CORE_REQUIRED = ["schema_version", "hint_details", "tool", "kind", "file", "size", "entropy", "hashes", "imphash", "hints", "capabilities", "format", "sections", "imports", "exports", "extra", "deep", "format_extra", "dotnet", "analysis", "signatures_version", "limits"]


# ------------------------------------------------------------- validator --

def _is_integer(value):
    # bool is a subclass of int in Python but not a JSON integer; 1.0 is
    # an integer in JSON Schema terms.
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and value.is_integer()


def _is_number(value):
    return (isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(value))


_TYPE_CHECKS = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
    "integer": _is_integer,
    "number": _is_number,
}


def _json_equal(a, b):
    """JSON equality: True != 1 even though Python says otherwise."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if _is_number(a) and _is_number(b):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(
            _json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(
            _json_equal(x, y) for x, y in zip(a, b))
    return a == b


def _resolve(ref, root):
    prefix = "#/$defs/"
    if not ref.startswith(prefix):
        raise ValueError(f"validator only supports local $defs refs: {ref!r}")
    return root["$defs"][ref[len(prefix):]]


def validate(instance, schema, root=None, path="$"):
    """Return a list of human-readable validation errors ([] == valid)."""
    if root is None:
        root = schema
    errors = []
    if "$ref" in schema:
        # Draft 2020-12: siblings of $ref still apply.
        errors += validate(instance, _resolve(schema["$ref"], root),
                           root, path)
        schema = {k: v for k, v in schema.items() if k != "$ref"}
        if not schema:
            return errors

    if "const" in schema and not _json_equal(instance, schema["const"]):
        errors.append(f"{path}: {instance!r} != const {schema['const']!r}")
    if "enum" in schema and not any(
            _json_equal(instance, option) for option in schema["enum"]):
        errors.append(f"{path}: {instance!r} not in enum {schema['enum']!r}")

    declared = schema.get("type")
    if declared is not None:
        types = declared if isinstance(declared, list) else [declared]
        if not any(_TYPE_CHECKS[t](instance) for t in types):
            errors.append(
                f"{path}: {instance!r} is not of type "
                f"{'/'.join(types)}")
            return errors  # further keywords would only add noise

    # Keyword applicability follows JSON Schema: pattern only constrains
    # strings, minimum/maximum only numbers, and so on. That is what
    # lets e.g. {"type": ["string", "null"], "pattern": ...} work.
    if isinstance(instance, str) and "pattern" in schema:
        if not re.search(schema["pattern"], instance):
            errors.append(
                f"{path}: {instance!r} does not match "
                f"pattern {schema['pattern']!r}")
    if _is_number(instance):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance!r} < minimum "
                          f"{schema['minimum']!r}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: {instance!r} > maximum "
                          f"{schema['maximum']!r}")
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}: missing required property {key!r}")
        properties = schema.get("properties", {})
        for key, subschema in properties.items():
            if key in instance:
                errors += validate(instance[key], subschema, root,
                                   f"{path}.{key}")
        additional = schema.get("additionalProperties", True)
        extras = [k for k in instance if k not in properties]
        if additional is False:
            for key in extras:
                errors.append(f"{path}: additional property {key!r} "
                              f"not allowed")
        elif isinstance(additional, dict):
            for key in extras:
                errors += validate(instance[key], additional, root,
                                   f"{path}.{key}")
    if isinstance(instance, list) and "items" in schema:
        for index, item in enumerate(instance):
            errors += validate(item, schema["items"], root,
                               f"{path}[{index}]")
    return errors


def _schema_keywords(schema):
    """Every keyword used anywhere in a schema document.

    Keys under properties/$defs are property/definition names, not
    keywords; enum/const values are data, not schemas.
    """
    found = set()
    if not isinstance(schema, dict):
        return found
    for key, value in schema.items():
        found.add(key)
        if key in ("properties", "$defs") and isinstance(value, dict):
            for subschema in value.values():
                found |= _schema_keywords(subschema)
        elif key in ("items", "additionalProperties") \
                and isinstance(value, dict):
            found |= _schema_keywords(value)
    return found


# ----------------------------------------------------------------- tests --

@pytest.fixture(scope="module")
def schema():
    with open(SCHEMA_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def _info_payload(tmp_path, capsys, name, blob):
    path = tmp_path / name
    path.write_bytes(blob)
    assert main(["info", str(path), "--json"]) == 0
    return json.loads(capsys.readouterr().out)


SAMPLES = [
    ("sample.exe", make_pe, "pe"),
    ("sample.elf", make_elf, "elf"),
    ("sample.macho", make_macho, "macho"),
    ("sample.wasm", make_wasm, "wasm"),
]


@pytest.mark.parametrize("name,make,expected_format", SAMPLES,
                         ids=[s[2] for s in SAMPLES])
def test_info_json_validates_against_v1_schema(
        name, make, expected_format, tmp_path, capsys, schema):
    payload = _info_payload(tmp_path, capsys, name, make())
    assert payload["schema_version"] == "1.0"
    assert payload["format"] == expected_format
    assert validate(payload, schema) == []


def test_schema_document_shape(schema):
    assert schema["$schema"] == \
        "https://json-schema.org/draft/2020-12/schema"
    assert schema["type"] == "object"
    assert schema["required"] == CORE_REQUIRED
    # The v1 schema covers the whole 1.x series, not just "1.0".
    assert schema["properties"]["schema_version"]["pattern"] == \
        r"^1\.[0-9]+$"
    # Forward compatibility within 1.x: unknown fields are allowed.
    assert schema["additionalProperties"] is True


def test_schema_uses_only_supported_keywords(schema):
    unsupported = _schema_keywords(schema) - SUPPORTED_KEYWORDS
    assert unsupported == set(), (
        f"schema uses keywords the test validator does not implement: "
        f"{sorted(unsupported)}; extend validate() and SUPPORTED_KEYWORDS")


@pytest.fixture
def pe_payload(tmp_path, capsys):
    return _info_payload(tmp_path, capsys, "sample.exe", make_pe())


def _mutated(payload, mutate):
    payload = copy.deepcopy(payload)
    mutate(payload)
    return payload


@pytest.mark.parametrize("mutate", [
    lambda p: p.pop("hashes"),                       # missing required
    lambda p: p.pop("analysis"),                     # missing required
    lambda p: p.update(schema_version="2.0"),        # wrong major
    lambda p: p.update(schema_version=1.0),          # not a string
    lambda p: p.update(size=-1),                     # below minimum
    lambda p: p.update(size=True),                   # bool is not integer
    lambda p: p.update(entropy=8.5),                 # above maximum
    lambda p: p.update(format="Plan 9!"),             # open string, bad pattern
    lambda p: p["hashes"].update(sha256="xyz"),      # pattern
    lambda p: p["hashes"].pop("md5"),                # nested required
    lambda p: p.update(imphash=12345),               # not string/null
    lambda p: p.update(capabilities={"network": "send"}),  # not an array
    lambda p: p.update(mitigations={"aslr": "yes"}),       # not bool/null
    lambda p: p["sections"][0].update(offset=-512),  # nested minimum
    lambda p: p["sections"][0].pop("name"),          # nested required
    lambda p: p["imports"][0].update(functions="send"),
    lambda p: p["analysis"].pop("notes"),
    lambda p: p["analysis"]["hashes"].update(export_hash="nope"),
    lambda p: p["analysis"].update(functions_heuristic=False),  # const
    lambda p: p.update(format_extra=[]),             # not object/null
], ids=[
    "missing-hashes", "missing-analysis", "schema-2.0", "schema-not-str",
    "negative-size", "bool-size", "entropy-too-high", "unknown-format",
    "bad-sha256", "missing-md5", "imphash-int", "capability-not-array",
    "mitigation-not-bool", "section-negative-offset", "section-no-name",
    "import-functions-not-array", "analysis-no-notes", "bad-export-hash",
    "heuristic-false", "format-extra-array",
])
def test_validator_rejects_broken_payloads(mutate, pe_payload, schema):
    assert validate(_mutated(pe_payload, mutate), schema) != []


def test_validator_allows_unknown_fields_for_minor_versions(
        pe_payload, schema):
    payload = _mutated(pe_payload, lambda p: (
        p.update(schema_version="1.1"),
        p.update(future_field={"anything": [1, 2, 3]}),
        p["extra"].update(future_nested=True),
        p["hashes"].update(sha512="ab" * 64),
    ))
    assert validate(payload, schema) == []


def test_validator_keyword_semantics():
    # bool is not an integer/number; 1.0 is an integer; pattern and
    # minimum do not constrain null; const True != 1.
    assert validate(True, {"type": "integer"}) != []
    assert validate(1.0, {"type": "integer"}) == []
    assert validate(None, {"type": ["string", "null"],
                           "pattern": "^[0-9a-f]+$"}) == []
    assert validate(1, {"const": True}) != []
    assert validate({"a": 1, "b": "x"},
                    {"type": "object",
                     "properties": {"a": {"type": "integer"}},
                     "additionalProperties": {"type": "string"}}) == []
    assert validate({"a": 1, "b": 2},
                    {"type": "object",
                     "properties": {"a": {"type": "integer"}},
                     "additionalProperties": False}) != []
