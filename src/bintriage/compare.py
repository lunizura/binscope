"""Baseline comparison of two bintriage reports (pure, zero dependencies).

``compare_reports(old, new)`` takes two report dicts -- either full
``bintriage info --json`` payloads (schema 1.x, see ``docs/report-spec.md``)
or bare ``bintriage.parse()`` dicts -- and returns a stable, JSON-serialisable
diff dict.  It performs no I/O, never mutates its inputs, and every list it
returns is sorted, so the same pair of reports always produces byte-identical
JSON.  That makes it suitable as the core of a CI baseline gate: store a
report from a known-good build, compare each new build against it, and fail
the job when ``verdict`` is ``"fail"``.

Fail policy (``fail_reasons``) -- deliberately narrow, exactly the regressions
that should block a release without a human looking:

* ``format_changed:<old>-><new>``   -- e.g. ``elf`` became ``pe``/``unknown``.
* ``mitigation_lost:<name>``        -- a mitigation that was ``True`` is now
  explicitly ``False`` (``True -> None``/missing is *unknown*, not lost; see
  ``mitigations.became_unknown`` and ``warnings``).
* ``new_rwx_section:<name>``        -- a section that is readable+writable+
  executable in ``new`` but was not rwx (or did not exist) in ``old``.

Everything else -- architecture/bits/endian changes, added imports or hints,
entropy/size movement, sections or exports appearing/disappearing -- is
reported in the diff (and, for arch/bits/endian/unknown mitigations, in
``warnings``) but does not fail the verdict.  Callers that want a stricter
gate can inspect those fields themselves.

Field notes / normalisation:

* Mach-O reports carry ``pie`` at top level instead of inside
  ``mitigations``; it is folded into the mitigation comparison.
* ELF reports list ``DT_NEEDED`` libraries in ``imports`` with empty
  ``functions`` and the symbol names in ``imported_symbols``; PE reports list
  functions per DLL.  ``imports.added``/``removed`` therefore contain
  ``"library:function"`` entries where the library is known and bare symbol
  names where it is not, while ``libraries_*`` and ``functions_*`` give the
  two flat views.  Library-only entries (ELF ``DT_NEEDED``, Mach-O dylibs)
  appear in ``libraries_*`` only, never double-counted in ``added``.
* Names are compared exactly (case-sensitive).  Section names are compared
  count-aware: if a name occurs twice in ``new`` and once in ``old`` it
  appears once in ``sections.added``.
* A section is rwx when its ``flags`` contain all of ``r``, ``w`` and ``x``
  (string or list form).  Mach-O sections carry no flags, so they never
  count as rwx here.
* ``entropy``/``size`` deltas are ``None`` when either side is missing or
  not a number; ``size.delta_percent`` is also ``None`` when ``old`` is 0.
"""
from __future__ import annotations

import math
from collections import Counter

__all__ = ["compare_reports"]


# ---------------------------------------------------------------- helpers
def _is_number(value) -> bool:
    # Non-finite floats (inf/nan, which Python's json accepts) are not
    # usable measurements: deltas from them are not JSON-serialisable
    # and int(inf) raises.  Treat them as missing, like non-numbers.
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value)


def _scalar(report: dict, key: str):
    """Top-level scalar as a string, or None when absent/empty."""
    value = report.get(key)
    if value is None or value == "":
        return None
    return value if isinstance(value, str) else str(value)


def _pair(old, new) -> dict:
    return {"old": old, "new": new, "changed": old != new}


def _mitigations(report: dict) -> dict:
    mit = report.get("mitigations")
    out = dict(mit) if isinstance(mit, dict) else {}
    # Mach-O: top-level "pie" instead of mitigations.pie.
    if "pie" not in out and isinstance(report.get("pie"), bool):
        out["pie"] = report["pie"]
    # Keep only genuine booleans / None ("could not determine").
    return {str(k): (v if isinstance(v, bool) else None)
            for k, v in out.items()}


def _sections(report: dict) -> list[dict]:
    sections = report.get("sections")
    if not isinstance(sections, list):
        return []
    return [s for s in sections if isinstance(s, dict) and s.get("name")]


def _flags(section: dict) -> str:
    flags = section.get("flags") or ""
    if isinstance(flags, (list, tuple, set)):
        flags = "".join(str(f) for f in flags)
    return "".join(sorted({c for c in str(flags).lower() if c in "rwx"}))


def _is_rwx(section: dict) -> bool:
    return _flags(section) == "rwx"


def _count_diff(old: Counter, new: Counter) -> tuple[list, list]:
    """(added, removed) names, repeated per surplus occurrence, sorted."""
    added = sorted((new - old).elements())
    removed = sorted((old - new).elements())
    return added, removed


def _imports(report: dict) -> tuple[set, set, set]:
    """(libraries, functions, qualified) import views of one report."""
    libraries: set = set()
    functions: set = set()
    qualified: set = set()
    libraries_in = report.get("libraries")
    for lib in libraries_in if isinstance(libraries_in, (list, tuple)) else []:
        if lib:
            libraries.add(str(lib))
    imports = report.get("imports")
    for entry in imports if isinstance(imports, list) else []:
        if not isinstance(entry, dict):
            continue
        library = str(entry["library"]) if entry.get("library") else ""
        if library:
            libraries.add(library)
        funcs = entry.get("functions")
        for func in funcs if isinstance(funcs, list) else []:
            if not func:
                continue
            func = str(func)
            functions.add(func)
            qualified.add(f"{library}:{func}" if library else func)
    symbols = report.get("imported_symbols")
    for symbol in symbols if isinstance(symbols, list) else []:
        if symbol:
            functions.add(str(symbol))
            qualified.add(str(symbol))
    return libraries, functions, qualified


def _str_set(report: dict, key: str) -> set:
    value = report.get(key)
    if not isinstance(value, list):
        return set()
    return {str(v) for v in value if v}


def _delta(old, new, digits: int = 4) -> dict:
    if _is_number(old) and _is_number(new):
        try:
            delta = round(new - old, digits)
        except OverflowError:  # huge int mixed with a float
            delta = None
        if isinstance(delta, float) and not math.isfinite(delta):
            delta = None
        return {"old": old, "new": new, "delta": delta}
    return {"old": old if _is_number(old) else None,
            "new": new if _is_number(new) else None, "delta": None}


# ------------------------------------------------------------------- core
def compare_reports(old: dict, new: dict) -> dict:
    """Diff two bintriage reports; see module docstring for the contract.

    Raises ``TypeError`` if either argument is not a dict -- a baseline gate
    must never silently pass on a malformed report.
    """
    if not isinstance(old, dict) or not isinstance(new, dict):
        raise TypeError(
            "compare_reports expects two report dicts, got "
            f"{type(old).__name__} and {type(new).__name__}")

    fail_reasons: list[str] = []
    warnings: list[str] = []

    # --- format / arch / bits / endian -----------------------------------
    fmt = _pair(_scalar(old, "format"), _scalar(new, "format"))
    if fmt["changed"]:
        fail_reasons.append(
            f"format_changed:{fmt['old'] or 'missing'}->{fmt['new'] or 'missing'}")
    arch = _pair(_scalar(old, "arch"), _scalar(new, "arch"))
    bits = _pair(old.get("bits") if _is_number(old.get("bits")) else None,
                 new.get("bits") if _is_number(new.get("bits")) else None)
    endian = _pair(_scalar(old, "endian"), _scalar(new, "endian"))
    for label, pair in (("arch", arch), ("bits", bits), ("endian", endian)):
        if pair["changed"]:
            warnings.append(
                f"{label}_changed:{pair['old'] if pair['old'] is not None else 'missing'}"
                f"->{pair['new'] if pair['new'] is not None else 'missing'}")

    # --- mitigations ------------------------------------------------------
    mit_old, mit_new = _mitigations(old), _mitigations(new)
    lost, gained, became_unknown, became_known = [], [], [], []
    for name in sorted(set(mit_old) | set(mit_new)):
        before, after = mit_old.get(name), mit_new.get(name)
        if before is True and after is False:
            lost.append(name)
        elif before is False and after is True:
            gained.append(name)
        elif before is not None and after is None:
            became_unknown.append(name)
        elif before is None and after is not None:
            became_known.append(name)
    fail_reasons.extend(f"mitigation_lost:{name}" for name in lost)
    warnings.extend(f"mitigation_became_unknown:{name}"
                    for name in became_unknown)
    mitigations = {"old": mit_old, "new": mit_new, "lost": lost,
                   "gained": gained, "became_unknown": became_unknown,
                   "became_known": became_known}

    # --- sections ----------------------------------------------------------
    sect_old, sect_new = _sections(old), _sections(new)
    names_old = Counter(str(s["name"]) for s in sect_old)
    names_new = Counter(str(s["name"]) for s in sect_new)
    sect_added, sect_removed = _count_diff(names_old, names_new)
    rwx_old = Counter(str(s["name"]) for s in sect_old if _is_rwx(s))
    rwx_new = Counter(str(s["name"]) for s in sect_new if _is_rwx(s))
    rwx_added, rwx_removed = _count_diff(rwx_old, rwx_new)
    fail_reasons.extend(f"new_rwx_section:{name}" for name in rwx_added)

    # Per-name flags/size comparison, pairing same-name sections in a
    # deterministic order so duplicates diff stably.
    def _by_name(sections: list[dict]) -> dict:
        grouped: dict[str, list[dict]] = {}
        for section in sections:
            grouped.setdefault(str(section["name"]), []).append(section)
        for group in grouped.values():
            group.sort(key=lambda s: (_flags(s),
                                      s.get("size") if _is_number(s.get("size")) else -1,
                                      s.get("offset") if _is_number(s.get("offset")) else -1))
        return grouped

    grouped_old, grouped_new = _by_name(sect_old), _by_name(sect_new)
    flags_changed, size_changed = [], []
    for name in sorted(set(grouped_old) & set(grouped_new)):
        for before, after in zip(grouped_old[name], grouped_new[name]):
            if _flags(before) != _flags(after):
                flags_changed.append({"name": name, "old": _flags(before),
                                      "new": _flags(after)})
            size_before, size_after = before.get("size"), after.get("size")
            if (_is_number(size_before) and _is_number(size_after)
                    and size_before != size_after):
                size_changed.append({"name": name, "old": size_before,
                                     "new": size_after,
                                     "delta": size_after - size_before})
    sections = {"added": sect_added, "removed": sect_removed,
                "rwx_old": sorted(rwx_old.elements()),
                "rwx_new": sorted(rwx_new.elements()),
                "rwx_added": rwx_added, "rwx_removed": rwx_removed,
                "flags_changed": flags_changed, "size_changed": size_changed}

    # --- imports / exports / hints ----------------------------------------
    libs_old, funcs_old, qual_old = _imports(old)
    libs_new, funcs_new, qual_new = _imports(new)
    imports = {"added": sorted(qual_new - qual_old),
               "removed": sorted(qual_old - qual_new),
               "libraries_added": sorted(libs_new - libs_old),
               "libraries_removed": sorted(libs_old - libs_new),
               "functions_added": sorted(funcs_new - funcs_old),
               "functions_removed": sorted(funcs_old - funcs_new)}
    exports_old, exports_new = _str_set(old, "exports"), _str_set(new, "exports")
    exports = {"added": sorted(exports_new - exports_old),
               "removed": sorted(exports_old - exports_new)}
    def _hint_ids(report):
        details = report.get("hint_details")
        if isinstance(details, list):
            return {d["id"] for d in details
                    if isinstance(d, dict) and isinstance(d.get("id"), str)}
        return _str_set(report, "hints")
    hints_old, hints_new = _hint_ids(old), _hint_ids(new)
    hints = {"added": sorted(hints_new - hints_old),
             "removed": sorted(hints_old - hints_new)}

    # --- entropy / size / hashes -------------------------------------------
    entropy = _delta(old.get("entropy"), new.get("entropy"))
    size = _delta(old.get("size"), new.get("size"), digits=0)
    if size["delta"] is not None:
        size["delta"] = int(size["delta"])
    try:
        size["delta_percent"] = (
            round(100.0 * size["delta"] / size["old"], 2)
            if size["delta"] is not None and size["old"] else None)
    except OverflowError:  # delta too large to express as a float
        size["delta_percent"] = None
    if isinstance(size["delta_percent"], float) and \
            not math.isfinite(size["delta_percent"]):
        size["delta_percent"] = None
    hashes_old = old.get("hashes") if isinstance(old.get("hashes"), dict) else {}
    hashes_new = new.get("hashes") if isinstance(new.get("hashes"), dict) else {}
    # Only string hashes pass through: a hand-edited report carrying
    # e.g. NaN here would otherwise leak a non-JSON value verbatim.
    sha_old = hashes_old.get("sha256")
    sha_new = hashes_new.get("sha256")
    sha_old = sha_old if isinstance(sha_old, str) else None
    sha_new = sha_new if isinstance(sha_new, str) else None
    hashes = {"sha256_old": sha_old, "sha256_new": sha_new,
              "sha256_changed": (sha_old != sha_new
                                 if sha_old and sha_new else None)}

    changed = bool(
        fmt["changed"] or arch["changed"] or bits["changed"]
        or endian["changed"] or lost or gained or became_unknown
        or became_known or sect_added or sect_removed or flags_changed
        or size_changed or imports["added"] or imports["removed"]
        or imports["libraries_added"] or imports["libraries_removed"]
        or exports["added"] or exports["removed"]
        or hints["added"] or hints["removed"]
        or (entropy["delta"] not in (None, 0, 0.0))
        or (size["delta"] not in (None, 0)))

    fail_reasons = sorted(set(fail_reasons))
    return {
        "schema_version": "1.0",
        "changed": changed,
        "verdict": "fail" if fail_reasons else "pass",
        "fail_reasons": fail_reasons,
        "warnings": sorted(set(warnings)),
        "format": fmt,
        "arch": arch,
        "bits": bits,
        "endian": endian,
        "mitigations": mitigations,
        "sections": sections,
        "imports": imports,
        "exports": exports,
        "hints": hints,
        "entropy": entropy,
        "size": size,
        "hashes": hashes,
    }
