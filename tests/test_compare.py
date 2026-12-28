"""Pure-function tests for bintriage.compare.compare_reports.

No files, no subprocesses, no network: reports are plain dicts shaped like
``bintriage info --json`` payloads (plus bare ``parse()`` dicts where noted).
"""
import copy
import json

import pytest

from bintriage.compare import compare_reports


def report(**overrides):
    base = {
        "schema_version": "1.0",
        "file": "app",
        "format": "elf",
        "arch": "x86-64",
        "bits": 64,
        "endian": "little",
        "size": 100_000,
        "entropy": 5.5,
        "hashes": {"sha256": "a" * 64},
        "hints": ["high overall entropy (5.50) — possibly packed or media-heavy"],
        "mitigations": {"pie": True, "nx": True, "relro": True,
                        "canary": False},
        "sections": [
            {"name": ".text", "offset": 0x1000, "size": 5000, "flags": "rx"},
            {"name": ".rodata", "offset": 0x3000, "size": 1000, "flags": "r"},
            {"name": ".data", "offset": 0x4000, "size": 500, "flags": "rw"},
        ],
        "libraries": ["libc.so.6"],
        "imports": [{"library": "libc.so.6", "functions": []}],
        "imported_symbols": ["printf", "malloc"],
        "exports": ["main"],
    }
    base.update(overrides)
    return base


def test_identical_reports_pass_unchanged():
    result = compare_reports(report(), report())
    assert result["verdict"] == "pass"
    assert result["fail_reasons"] == []
    assert result["warnings"] == []
    assert result["changed"] is False
    assert result["format"] == {"old": "elf", "new": "elf", "changed": False}
    assert result["mitigations"]["lost"] == []
    assert result["sections"]["added"] == []
    assert result["imports"]["added"] == []
    assert result["entropy"] == {"old": 5.5, "new": 5.5, "delta": 0.0}
    assert result["size"]["delta"] == 0
    assert result["size"]["delta_percent"] == 0.0
    assert result["hashes"]["sha256_changed"] is False


def test_result_is_json_serialisable_and_inputs_not_mutated():
    old, new = report(), report(size=100_100, entropy=5.75)
    old_copy, new_copy = copy.deepcopy(old), copy.deepcopy(new)
    result = compare_reports(old, new)
    json.dumps(result)  # must not raise
    assert old == old_copy and new == new_copy


def test_output_is_stable_regardless_of_input_ordering():
    shuffled = report(
        sections=list(reversed(report()["sections"])),
        imported_symbols=["malloc", "printf"],
        hints=list(report()["hints"]))
    assert compare_reports(report(), shuffled)["changed"] is False
    a = compare_reports(report(), report(imported_symbols=["printf", "puts", "free"]))
    b = compare_reports(report(), report(imported_symbols=["free", "printf", "puts"]))
    assert a == b
    assert a["imports"]["functions_added"] == ["free", "puts"]


def test_format_change_fails():
    result = compare_reports(report(), report(format="pe"))
    assert result["verdict"] == "fail"
    assert result["fail_reasons"] == ["format_changed:elf->pe"]
    assert result["format"]["changed"] is True
    assert result["changed"] is True


def test_missing_format_is_reported_not_silently_passed():
    new = report()
    del new["format"]
    result = compare_reports(report(), new)
    assert result["verdict"] == "fail"
    assert result["fail_reasons"] == ["format_changed:elf->missing"]


def test_arch_bits_endian_change_warn_but_do_not_fail():
    result = compare_reports(
        report(), report(arch="ARM64", bits=32, endian="big"))
    assert result["verdict"] == "pass"
    assert result["warnings"] == ["arch_changed:x86-64->ARM64",
                                   "bits_changed:64->32",
                                   "endian_changed:little->big"]
    assert result["changed"] is True


def test_mitigation_lost_fails_and_gained_is_reported():
    new = report(mitigations={"pie": True, "nx": False, "relro": True,
                              "canary": True})
    result = compare_reports(report(), new)
    assert result["verdict"] == "fail"
    assert result["fail_reasons"] == ["mitigation_lost:nx"]
    assert result["mitigations"]["lost"] == ["nx"]
    assert result["mitigations"]["gained"] == ["canary"]


def test_mitigation_becoming_unknown_is_not_a_loss():
    # null means "could not determine" (report-spec), not False.
    new = report(mitigations={"pie": True, "nx": None, "relro": True,
                              "canary": False})
    result = compare_reports(report(), new)
    assert result["verdict"] == "pass"
    assert result["mitigations"]["lost"] == []
    assert result["mitigations"]["became_unknown"] == ["nx"]
    assert result["warnings"] == ["mitigation_became_unknown:nx"]


def test_mitigation_key_disappearing_is_unknown_not_lost():
    new = report(mitigations={"pie": True, "relro": True, "canary": False})
    result = compare_reports(report(), new)
    assert result["verdict"] == "pass"
    assert result["mitigations"]["became_unknown"] == ["nx"]


def test_macho_top_level_pie_counts_as_mitigation():
    old = {"format": "macho", "arch": "ARM64", "pie": True,
           "sections": [], "imports": [], "exports": []}
    new = dict(old, pie=False)
    result = compare_reports(old, new)
    assert result["verdict"] == "fail"
    assert result["fail_reasons"] == ["mitigation_lost:pie"]


def test_new_rwx_section_fails():
    new = report(sections=report()["sections"] + [
        {"name": ".packed", "offset": 0x5000, "size": 2048, "flags": "rwx"}])
    result = compare_reports(report(), new)
    assert result["verdict"] == "fail"
    assert result["fail_reasons"] == ["new_rwx_section:.packed"]
    assert result["sections"]["added"] == [".packed"]
    assert result["sections"]["rwx_added"] == [".packed"]
    assert result["sections"]["rwx_new"] == [".packed"]


def test_existing_section_becoming_rwx_fails():
    sections = [dict(s) for s in report()["sections"]]
    sections[0]["flags"] = "rwx"  # .text gains write
    result = compare_reports(report(), report(sections=sections))
    assert result["verdict"] == "fail"
    assert result["fail_reasons"] == ["new_rwx_section:.text"]
    assert result["sections"]["flags_changed"] == [
        {"name": ".text", "old": "rx", "new": "rwx"}]


def test_preexisting_rwx_section_does_not_fail():
    sections = report()["sections"] + [
        {"name": ".jit", "offset": 0x5000, "size": 64, "flags": "rwx"}]
    result = compare_reports(report(sections=sections),
                             report(sections=sections))
    assert result["verdict"] == "pass"
    assert result["sections"]["rwx_old"] == [".jit"]
    assert result["sections"]["rwx_added"] == []


def test_rwx_removed_is_reported():
    old = report(sections=report()["sections"] + [
        {"name": ".jit", "offset": 0x5000, "size": 64, "flags": "rwx"}])
    result = compare_reports(old, report())
    assert result["verdict"] == "pass"
    assert result["sections"]["rwx_removed"] == [".jit"]
    assert result["sections"]["removed"] == [".jit"]


def test_sections_added_removed_and_size_changed():
    new = report(sections=[
        {"name": ".text", "offset": 0x1000, "size": 6000, "flags": "rx"},
        {"name": ".rodata", "offset": 0x3000, "size": 1000, "flags": "r"},
        {"name": ".bss", "offset": 0x4000, "size": 500, "flags": "rw"},
    ])
    result = compare_reports(report(), new)
    assert result["sections"]["added"] == [".bss"]
    assert result["sections"]["removed"] == [".data"]
    assert result["sections"]["size_changed"] == [
        {"name": ".text", "old": 5000, "new": 6000, "delta": 1000}]
    assert result["verdict"] == "pass"


def test_duplicate_section_names_are_count_aware():
    dup = {"name": ".text", "offset": 0x9000, "size": 10, "flags": "rx"}
    new = report(sections=report()["sections"] + [dup])
    result = compare_reports(report(), new)
    assert result["sections"]["added"] == [".text"]
    assert result["sections"]["removed"] == []


def test_elf_imports_libraries_and_symbols():
    new = report(libraries=["libc.so.6", "libssl.so.3"],
                 imports=[{"library": "libc.so.6", "functions": []},
                          {"library": "libssl.so.3", "functions": []}],
                 imported_symbols=["printf", "SSL_new"])
    result = compare_reports(report(), new)
    assert result["imports"]["libraries_added"] == ["libssl.so.3"]
    assert result["imports"]["libraries_removed"] == []
    assert result["imports"]["functions_added"] == ["SSL_new"]
    assert result["imports"]["functions_removed"] == ["malloc"]
    # Library-only entries are not double-counted in added/removed.
    assert result["imports"]["added"] == ["SSL_new"]
    assert result["imports"]["removed"] == ["malloc"]
    assert result["verdict"] == "pass"  # new imports alone do not fail


def test_pe_imports_are_qualified_by_library():
    old = report(format="pe", libraries=[],
                 imports=[{"library": "KERNEL32.dll",
                           "functions": ["CreateFileW", "CloseHandle"]}],
                 imported_symbols=[])
    new = report(format="pe", libraries=[],
                 imports=[{"library": "KERNEL32.dll",
                           "functions": ["CreateFileW", "VirtualAllocEx"]},
                          {"library": "WS2_32.dll", "functions": ["connect"]}],
                 imported_symbols=[])
    result = compare_reports(old, new)
    assert result["imports"]["added"] == ["KERNEL32.dll:VirtualAllocEx",
                                           "WS2_32.dll:connect"]
    assert result["imports"]["removed"] == ["KERNEL32.dll:CloseHandle"]
    assert result["imports"]["libraries_added"] == ["WS2_32.dll"]
    assert result["imports"]["functions_added"] == ["VirtualAllocEx",
                                                     "connect"]


def test_hints_and_exports_added_removed():
    new = report(hints=["executable section .text entropy 7.90 — packed code?"],
                 exports=["main", "helper"])
    result = compare_reports(report(), new)
    assert result["hints"]["added"] == [
        "executable section .text entropy 7.90 — packed code?"]
    assert result["hints"]["removed"] == report()["hints"]
    assert result["exports"] == {"added": ["helper"], "removed": []}
    assert result["verdict"] == "pass"


def test_entropy_and_size_deltas():
    result = compare_reports(report(), report(entropy=6.25, size=110_000))
    assert result["entropy"] == {"old": 5.5, "new": 6.25, "delta": 0.75}
    assert result["size"] == {"old": 100_000, "new": 110_000,
                               "delta": 10_000, "delta_percent": 10.0}
    assert result["changed"] is True
    assert result["verdict"] == "pass"  # movement alone is not a failure


def test_missing_entropy_size_hashes_yield_none_deltas():
    bare = {"format": "unknown", "sections": [], "imports": [], "exports": []}
    result = compare_reports(bare, dict(bare))
    assert result["entropy"] == {"old": None, "new": None, "delta": None}
    assert result["size"]["delta"] is None
    assert result["size"]["delta_percent"] is None
    assert result["hashes"]["sha256_changed"] is None
    assert result["verdict"] == "pass"
    assert result["changed"] is False


def test_size_delta_percent_none_when_old_size_zero():
    result = compare_reports(report(size=0), report(size=10))
    assert result["size"]["delta"] == 10
    assert result["size"]["delta_percent"] is None


def test_multiple_fail_reasons_are_sorted_and_deduplicated():
    new = report(format="pe",
                 mitigations={"pie": False, "nx": False, "relro": True,
                              "canary": False},
                 sections=report()["sections"] + [
                     {"name": ".packed", "offset": 1, "size": 1,
                      "flags": "rwx"}])
    result = compare_reports(report(), new)
    assert result["verdict"] == "fail"
    assert result["fail_reasons"] == ["format_changed:elf->pe",
                                       "mitigation_lost:nx",
                                       "mitigation_lost:pie",
                                       "new_rwx_section:.packed"]


def test_malformed_subfields_do_not_crash():
    weird = {"format": "elf", "sections": "nope", "imports": [42, None],
             "mitigations": ["nx"], "hints": None, "entropy": "high",
             "size": True, "hashes": "abc"}
    result = compare_reports(weird, report())
    assert result["format"]["changed"] is False
    assert result["entropy"]["old"] is None
    assert result["size"]["old"] is None  # bool is not a size


@pytest.mark.parametrize("bad", [None, [], "report", 42])
def test_non_dict_reports_raise_type_error(bad):
    with pytest.raises(TypeError):
        compare_reports(bad, report())
    with pytest.raises(TypeError):
        compare_reports(report(), bad)
