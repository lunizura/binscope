#!/usr/bin/env python3
"""Bounded mutation fuzzing smoke harness for bintriage parsers.

Mutates the golden corpus / synthetic samples (byte flips, structured
field overwrites with extreme values, truncations, splices, magic
insertion, random bytes) and feeds the results to every parser
surface: ``formats``, ``formats_extra``, ``extra``, ``pe_extra``,
``elf_macho_extra``, ``deep_extra``, ``analysis_v3``, ``yara_lite``
(rule text + matching), ``structparse``, ``scan`` and ``compare``
(mutated report dicts).  A case fails when a parser raises an
unexpected exception, times out, or returns a non-JSON-serialisable
or absurdly large result.

This is a smoke harness, not a coverage-guided fuzzer: it is
deterministic for a given ``--seed``, bounded by ``--seconds`` /
``--iterations``, and safe to run in CI with a small budget.  See
``docs/fuzzing.md`` for the method and recorded run results.

Usage::

    python examples/fuzz_smoke.py                 # ~10 s, seed 1
    python examples/fuzz_smoke.py --seconds 60 --seed 42
    python examples/fuzz_smoke.py --iterations 500
"""
from __future__ import annotations

import argparse
import copy
import gzip
import io
import json
import random
import signal
import sys
import tarfile
import time
import traceback
import zipfile
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
for _path in (str(_HERE), str(_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import importlib  # noqa: E402

from make_samples import make_elf, make_macho, make_pe, make_save, make_wasm  # noqa: E402

analysis_v3 = importlib.import_module("bintriage.analysis_v3")
compare = importlib.import_module("bintriage.compare")
deep_extra = importlib.import_module("bintriage.deep_extra")
elf_macho_extra = importlib.import_module("bintriage.elf_macho_extra")
extra = importlib.import_module("bintriage.extra")
formats = importlib.import_module("bintriage.formats")
formats_extra = importlib.import_module("bintriage.formats_extra")
pe_extra = importlib.import_module("bintriage.pe_extra")
scan = importlib.import_module("bintriage.scan")
structparse = importlib.import_module("bintriage.structparse")
yara_lite = importlib.import_module("bintriage.yara_lite")

MAGICS = [b"MZ", b"\x7fELF", b"\x00asm", b"\xca\xfe\xba\xbe",
          b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"PK\x03\x04",
          b"PK\x05\x06", b"\x1f\x8b", b"dex\n035\x00", b"\xca\xfe\xba\xbe",
          b"BSJB", b"Rich", b"%PDF-", b"\x89PNG\r\n\x1a\n"]
INTERESTING = [0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128,
               255, 256, 512, 1024, 4096, 65535, 65536, 0x7FFFFFFF,
               0x80000000, 0xFFFFFFFE, 0xFFFFFFFF, 0x40000000]
INTERESTING64 = INTERESTING + [0x7FFFFFFFFFFFFFFF, 0x8000000000000000,
                               0xFFFFFFFFFFFFFFFF]


def seed_corpus() -> list[tuple[str, bytes]]:
    seeds: list[tuple[str, bytes]] = []
    golden = _ROOT / "tests" / "golden"
    for name in ("golden-pe.exe", "golden-elf.elf", "golden-macho.macho",
                 "golden-wasm.wasm"):
        path = golden / name
        if path.is_file():
            seeds.append((name, path.read_bytes()))
    seeds += [("syn-pe", make_pe()), ("syn-elf", make_elf()),
              ("syn-macho", make_macho()), ("syn-wasm", make_wasm()),
              ("save", make_save())]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", b"hello" * 100)
        zf.writestr("dir/b.txt", b"x")
    seeds.append(("zip", buf.getvalue()))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, payload in (("a.txt", b"hello"), ("dir/b.txt", b"world!")):
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
    seeds.append(("tar", buf.getvalue()))
    seeds.append(("gzip", gzip.compress(b"hello world" * 10)))
    # Header-shaped seeds for the remaining format parsers; mutations
    # and splices do the rest.
    seeds.append(("java-class", b"\xca\xfe\xba\xbe\x00\x00\x00\x3d"
                  + bytes(200)))
    seeds.append(("dex", b"dex\n035\x00" + bytes(200)))
    return seeds


def mutate(rng: random.Random, data: bytes,
           seeds: list[tuple[str, bytes]]) -> bytes:
    blob = bytearray(data)
    for _ in range(rng.randint(1, 6)):
        if not blob:
            blob = bytearray(rng.randbytes(rng.randint(0, 64)))
            continue
        op = rng.randrange(9)
        if op == 0:  # byte flips, biased to the header
            for _ in range(rng.randint(1, 24)):
                i = (rng.randrange(min(len(blob), 512))
                     if rng.random() < 0.7 else rng.randrange(len(blob)))
                blob[i] = rng.randrange(256)
        elif op == 1:  # structured field overwrite, extreme values
            width = rng.choice([1, 2, 4, 4, 4, 8])
            if len(blob) >= width:
                i = rng.randrange(len(blob) - width + 1)
                value = rng.choice(
                    INTERESTING64 if width == 8 else INTERESTING)
                value &= (1 << (8 * width)) - 1
                blob[i:i + width] = value.to_bytes(
                    width, rng.choice(["little", "big"]))
        elif op == 2:  # truncate / extend
            if rng.random() < 0.7:
                blob = blob[:rng.randrange(len(blob) + 1)]
            else:
                blob += rng.randbytes(rng.randint(1, 512))
        elif op == 3:  # splice a chunk of another seed in
            other = rng.choice(seeds)[1]
            a = rng.randrange(len(blob) + 1)
            b = rng.randrange(len(other))
            blob = blob[:a] + other[b:b + rng.randint(1, 512)] + blob[a:]
        elif op == 4:  # fill a region with a hostile byte
            i = rng.randrange(len(blob))
            n = rng.randint(1, min(512, len(blob) - i))
            blob[i:i + n] = bytes([rng.choice([0, 0xFF, 0x7F, 0x80])]) * n
        elif op == 5:  # duplicate / delete a chunk
            i = rng.randrange(len(blob))
            n = rng.randint(1, min(512, len(blob) - i))
            if rng.random() < 0.5:
                blob = blob[:i] + blob[i:i + n] * rng.randint(2, 8) \
                    + blob[i + n:]
            else:
                del blob[i:i + n]
        elif op == 6:  # insert / overwrite a magic
            magic = rng.choice(MAGICS)
            i = rng.randrange(len(blob) + 1)
            if rng.random() < 0.5:
                blob[i:i] = magic + rng.randbytes(rng.randint(0, 64))
            else:
                blob[i:i + len(magic)] = magic
        elif op == 7:  # arithmetic on a field
            width = rng.choice([2, 4, 8])
            if len(blob) >= width:
                i = rng.randrange(len(blob) - width + 1)
                endian = rng.choice(["little", "big"])
                value = int.from_bytes(blob[i:i + width], endian)
                value = (value + rng.choice(
                    [-256, -2, -1, 1, 2, 16, 256, 0x10000])
                ) & ((1 << (8 * width)) - 1)
                blob[i:i + width] = value.to_bytes(width, endian)
        else:  # LEB128-ish run of continuation bytes
            i = rng.randrange(len(blob) + 1)
            blob[i:i] = bytes([rng.choice([0xFF, 0x80, 0xE5])]) \
                * rng.randint(1, 12)
    return bytes(blob[:200_000])


RULES = [
    'rule A { strings: $a="hello" $b={4D 5A ?? ?F [0-4] 90} '
    '$c=/ab+c[0-9]/i condition: $a or ($b and not $c) }',
    'private rule B : tag1 { meta: author="x" n=42 f=true strings: '
    '$a="MiXeD" ascii wide nocase $b="wide" wide condition: '
    'any of them and filesize < 100KB }',
    'rule C { strings: $a="aaa" $b={41 [2-] 42} condition: #a > 2 '
    'and $a at 0 and $b in (0..filesize) }',
    'rule D { strings: $a=/a{2,5}b[x-z]/s $b="x\\x41\\n" condition: '
    '2 of ($a,$b) or filesize >= 1MB }',
    'rule E { condition: true }',
    'rule F { strings: $a={4D5A} condition: all of them }',
]
TOKENS = ["rule", "strings:", "condition:", "meta:", "$a", "$b", "#a",
          "and", "or", "not", "(", ")", "{", "}", '"hello"',
          "{4D 5A ??}", "/a+/", "filesize", "<", "100KB", "any", "of",
          "them", "at", "in", "0", "..", "999999999999999999999",
          "[0-99999]", "wide", "nocase", "fullword", "=", "true",
          "/*", "*/", '"unterminated', "{41 [", "-]", "@a", "for",
          "import", "pe.", "==", "!=", "1MB", "\x00", "é", "²",
          "a" * 600, "9" * 5000, "(" * 50, ")" * 50, "not " * 50]


def mutate_text(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 6)):
        op = rng.randrange(5)
        if op == 0 and chars:
            chars[rng.randrange(len(chars))] = rng.choice(
                '{}()$#="\\/<>!.:,[]-?*+| \n\tabcxyz019é²')
        elif op == 1:
            i = rng.randrange(len(chars) + 1)
            chars[i:i] = list(rng.choice(TOKENS))
        elif op == 2 and chars:
            i = rng.randrange(len(chars))
            del chars[i:i + rng.randint(1, 20)]
        elif op == 3 and chars:
            i = rng.randrange(len(chars))
            chars[i:i] = chars[i:i + rng.randint(1, 30)] * rng.randint(2, 5)
        else:
            chars = chars[:rng.randrange(len(chars) + 1)]
    return "".join(chars)


def rand_json(rng: random.Random, depth: int = 0):
    kinds = ["none", "bool", "int", "float", "str"]
    if depth < 3:
        kinds += ["list", "dict"]
    kind = rng.choice(kinds)
    if kind == "none":
        return None
    if kind == "bool":
        return rng.choice([True, False])
    if kind == "int":
        return rng.choice([0, 1, -1, 64, 2**63, 2**100])
    if kind == "float":
        return rng.choice([0.0, 1.5, float("inf"), float("-inf"),
                           float("nan"), 1e308])
    if kind == "str":
        return rng.choice(["", "pe", "elf", "rwx", "hello", "x" * 100])
    if kind == "list":
        return [rand_json(rng, depth + 1) for _ in range(rng.randint(0, 5))]
    return {rng.choice(["name", "flags", "size", "library", "functions",
                        "format", "pie", "entropy"]):
            rand_json(rng, depth + 1) for _ in range(rng.randint(0, 5))}


def mutate_dict(rng: random.Random, obj):
    obj = copy.deepcopy(obj)
    paths: list[list] = []

    def walk(value, path):
        paths.append(path)
        if isinstance(value, dict):
            for key, item in value.items():
                walk(item, path + [key])
        elif isinstance(value, list):
            for i, item in enumerate(value[:20]):
                walk(item, path + [i])

    walk(obj, [])
    for _ in range(rng.randint(1, 5)):
        path = rng.choice(paths)
        if not path:
            continue
        parent = obj
        try:
            for key in path[:-1]:
                parent = parent[key]
            if rng.random() < 0.2 and isinstance(parent, dict):
                parent.pop(path[-1], None)
            else:
                parent[path[-1]] = rand_json(rng)
        except Exception:
            pass
    return obj


class _Timeout(Exception):
    pass


class Harness:
    def __init__(self, seed: int, timeout: float = 2.0):
        self.rng = random.Random(seed)
        self.timeout = timeout
        self.cases = 0
        self.calls = 0
        self.failures: list[dict] = []
        self._seen: set[tuple] = set()
        self._use_signal = hasattr(signal, "SIGALRM") and \
            hasattr(signal, "setitimer")
        if self._use_signal:
            signal.signal(signal.SIGALRM,
                          lambda *_: (_ for _ in ()).throw(_Timeout()))

    def call(self, name, fn, *args, allowed=(), check_json=True, **kwargs):
        self.calls += 1
        if self._use_signal:
            signal.setitimer(signal.ITIMER_REAL, self.timeout)
        try:
            result = fn(*args, **kwargs)
            if self._use_signal:
                signal.setitimer(signal.ITIMER_REAL, 0)
            if check_json and isinstance(result, (dict, list)):
                text = json.dumps(result, allow_nan=False)
                if len(text) > 100_000_000:
                    self._fail(name, "HugeOutput", f"{len(text)} bytes")
            return result
        except _Timeout:
            if self._use_signal:
                signal.setitimer(signal.ITIMER_REAL, 0)
            self._fail(name, "Timeout", f">{self.timeout}s")
        except allowed:
            if self._use_signal:
                signal.setitimer(signal.ITIMER_REAL, 0)
        except Exception as exc:  # noqa: BLE001 - that is the point
            if self._use_signal:
                signal.setitimer(signal.ITIMER_REAL, 0)
            tb = traceback.extract_tb(sys.exc_info()[2])
            where = " > ".join(
                f"{f.filename.split('/')[-1]}:{f.lineno}:{f.name}"
                for f in tb[-3:])
            self._fail(name, type(exc).__name__,
                       f"{str(exc)[:160]} @ {where}")
        return None

    def _fail(self, name, kind, detail):
        key = (name, kind, detail)
        if key in self._seen:
            return
        self._seen.add(key)
        self.failures.append({"case": self.cases, "target": name,
                              "kind": kind, "detail": detail})
        print(f"FAIL case={self.cases} {name}: {kind}: {detail}",
              flush=True)

    # -- target groups -------------------------------------------------
    def byte_case(self, data: bytes):
        rng = self.rng
        info = self.call("formats.parse", formats.parse, data)
        self.call("formats.detect", formats.detect, data)
        group = rng.randrange(6)
        info = info if isinstance(info, dict) else None
        if group == 0:
            self.call("formats.parse_pe", formats.parse_pe, data)
            self.call("formats.parse_elf", formats.parse_elf, data)
            self.call("formats.parse_macho", formats.parse_macho, data)
            self.call("extra.collect_extra", extra.collect_extra, data, info)
            self.call("extra.parse_extra_format",
                      extra.parse_extra_format, data, info)
        elif group == 1:
            for name in ("parse_wasm", "parse_java_class", "parse_dex",
                         "detect_dotnet", "detect_format_extra",
                         "list_archive"):
                self.call(f"formats_extra.{name}",
                          getattr(formats_extra, name), data)
        elif group == 2:
            for name in ("parse_pe_resources", "parse_rich_header",
                         "parse_tls_callbacks", "parse_delay_imports",
                         "pe_overlay"):
                self.call(f"pe_extra.{name}", getattr(pe_extra, name), data)
            self.call("deep_extra.pe_deep", deep_extra.pe_deep, data)
        elif group == 3:
            for name in ("elf_symbols", "elf_relocations", "elf_notes",
                         "elf_gnu_property", "macho_load_commands",
                         "macho_code_signature"):
                self.call(f"elf_macho_extra.{name}",
                          getattr(elf_macho_extra, name), data)
            self.call("deep_extra.elf_deep", deep_extra.elf_deep, data)
        elif group == 4:
            self.call("extra.collect_deep", extra.collect_deep, data, info)
            self.call("analysis_v3.summary",
                      analysis_v3.analysis_v3_summary, data, info)
            self.call("analysis_v3.carve", analysis_v3.carve_embedded, data)
            self.call("analysis_v3.encoded",
                      analysis_v3.find_encoded_strings, data)
            self.call("analysis_v3.find_functions",
                      analysis_v3.find_functions, data,
                      rng.choice(["x64", "x86", "arm64", "bogus", ""]))
            self.call("analysis_v3.ssdeep", analysis_v3.ssdeep_hash, data)
        else:
            self.call("extra.collect_analysis",
                      extra.collect_analysis_summary, data, info)
            if info is not None:
                self.call("extra.section_md5", extra.section_md5_hash,
                          data, info)
                self.call("analysis_v3.section_hashes",
                          analysis_v3.section_hashes, data, info)
                self.call("analysis_v3.hash_variants",
                          analysis_v3.hash_variants, data, info)
                self.call("analysis_v3.impfuzzy", analysis_v3.impfuzzy, info)
                self.call("analysis_v3.export_hash",
                          analysis_v3.export_hash, info)

    def text_case(self, seeds):
        rng = self.rng
        mode = rng.randrange(5)
        if mode == 0:  # yara rule text
            text = mutate_text(rng, rng.choice(RULES))
            rules = self.call("yara.parse", yara_lite.parse_yara_rules,
                              text, allowed=(yara_lite.YaraLiteError,),
                              check_json=False)
            if rules:
                data = rng.choice(seeds)[1]
                self.call("yara.match", yara_lite.match_rules, rules, data,
                          allowed=(yara_lite.YaraLiteError,))
        elif mode == 1:  # struct definitions
            types = ["u8", "u32", "i64", "f32", "char[4]", "bytes[8]",
                     "u32[3]", "char[0]", "u32[1000000]", "bogus",
                     "u32[]", "u32[-1]", "", None, 3]
            fields = [{"name": rng.choice(["a", "b", 1, None]),
                       "type": rng.choice(types)}
                      for _ in range(rng.randint(0, 6))]
            definition = {"name": "S",
                          "endian": rng.choice(["little", "big", None]),
                          "fields": fields}
            self.call("structparse.parse", structparse.parse_struct,
                      rng.choice(seeds)[1], definition,
                      rng.choice([0, 1, -1, 2**63, True]),
                      allowed=(ValueError,))
            self.call("structparse.size", structparse.struct_size,
                      definition, allowed=(ValueError,))
        elif mode == 2:  # scan signatures / limits
            patterns = ["4D 5A", "?? ??", "?F F?", "", "ZZ", "41 " * 100,
                        None, 3]
            sigs = [{"name": rng.choice(["a", 1, None]),
                     "pattern": rng.choice(patterns)}
                    for _ in range(rng.randint(0, 4))]
            self.call("scan.scan", scan.scan, rng.choice(seeds)[1], sigs,
                      rng.choice([0, 16, -1, 10**9, float("nan"),
                                  float("inf"), None]),
                      max_hits=rng.choice([None, 0, 1, -1, 10, "x"]),
                      allowed=(ValueError,))
        elif mode == 3:  # compare mutated report dicts
            golden = _ROOT / "tests" / "golden" / "golden-pe.info.json"
            base = json.loads(golden.read_text()) if golden.is_file() \
                else {"format": "pe", "sections": []}
            self.call("compare.compare_reports", compare.compare_reports,
                      mutate_dict(rng, base), mutate_dict(rng, base))
        else:  # malformed info dicts into extra / analysis_v3
            golden = _ROOT / "tests" / "golden" / "golden-pe.info.json"
            base = json.loads(golden.read_text()) if golden.is_file() \
                else {"format": "pe", "sections": []}
            info = mutate_dict(rng, base)
            data = rng.choice(seeds)[1]
            self.call("extra.collect_analysis-info",
                      extra.collect_analysis_summary, data, info)
            self.call("extra.section_md5-info", extra.section_md5_hash,
                      data, info)
            self.call("formats_extra.detect_dotnet-dict",
                      formats_extra.detect_dotnet, info)
            self.call("analysis_v3.section_hashes-info",
                      analysis_v3.section_hashes, data, info)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--seconds", type=float, default=10.0,
                        help="wall-clock budget (default 10)")
    parser.add_argument("--iterations", type=int, default=0,
                        help="case cap; 0 = bounded by --seconds only")
    parser.add_argument("--timeout", type=float, default=2.0,
                        help="per-call timeout in seconds")
    args = parser.parse_args(argv)

    seeds = seed_corpus()
    harness = Harness(args.seed, timeout=args.timeout)
    rng = harness.rng
    deadline = time.monotonic() + args.seconds
    # Systematic prefixes first: every truncation of every seed.
    for _name, blob in seeds:
        for cut in range(0, min(len(blob), 300), 7):
            harness.cases += 1
            harness.byte_case(blob[:cut])
    while time.monotonic() < deadline:
        if args.iterations and harness.cases >= args.iterations:
            break
        harness.cases += 1
        roll = rng.random()
        if roll < 0.65:
            _name, blob = rng.choice(seeds)
            if rng.random() < 0.12:
                data = rng.choice(MAGICS) + rng.randbytes(
                    rng.randint(0, 4096))
            elif rng.random() < 0.05:
                data = rng.randbytes(rng.randint(0, 4096))
            else:
                data = mutate(rng, blob, seeds)
            harness.byte_case(data)
        else:
            harness.text_case(seeds)
    print(f"cases={harness.cases} calls={harness.calls} "
          f"failures={len(harness.failures)} seed={args.seed}")
    return 1 if harness.failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
