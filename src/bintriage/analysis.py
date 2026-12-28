"""Entropy, strings, hashes and capability heuristics.

Performance notes (v0.3): hot paths are written for large inputs
(100 MiB+).  Entropy uses an adaptive histogram (``set`` + ``bytes.count``
for low-distinct data such as zero padding, chunked ``Counter`` otherwise),
string categorisation puts substring guards in front of the regexes plus a
bounded result cache, and string extraction merges the ASCII/UTF-16
streams instead of sorting.  Functions accept bytes-like objects
(``bytes``, ``bytearray``, ``mmap.mmap``, ``memoryview``) so callers can
memory-map large files instead of copying them into RAM.  See
BENCHMARKS.md for before/after numbers and memory behaviour.
"""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from functools import lru_cache

CAPABILITY_APIS = {
    "process-injection": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                          "NtQueueApcThread", "SetWindowsHookEx", "QueueUserAPC"],
    "dynamic-loading": ["LoadLibraryA", "LoadLibraryW", "GetProcAddress", "LdrLoadDll"],
    "network": ["WSAStartup", "connect", "send", "recv", "InternetOpenA", "InternetOpenW",
                "HttpSendRequestA", "WinHttpOpen", "URLDownloadToFileA", "curl_easy_perform"],
    "crypto": ["CryptEncrypt", "CryptDecrypt", "BCryptEncrypt", "CryptAcquireContextA",
               "EVP_EncryptInit", "AES_encrypt", "SHA256_Init"],
    "persistence": ["RegSetValueExA", "RegSetValueExW", "CreateServiceA", "CreateServiceW",
                    "schtasks", "RegCreateKeyExA"],
    "anti-debug": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                   "OutputDebugStringA", "ptrace"],
    "process-enumeration": ["CreateToolhelp32Snapshot", "Process32First", "Process32Next",
                            "EnumProcesses"],
    "file-operations": ["CreateFileA", "CreateFileW", "WriteFile", "DeleteFileA", "MoveFileA"],
    "input-capture": ["GetAsyncKeyState", "GetKeyboardState", "SetWindowsHookExA", "GetForegroundWindow"],
    "execution": ["CreateProcessA", "CreateProcessW", "ShellExecuteA", "WinExec", "system", "execve"],
}

_STRING_RES = {
    "url": re.compile(r"https?://[^\s\"'<>]+", re.I),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    # Bounded quantifiers: an unbounded [\w.+-]+@ backtracks quadratically
    # over a long word-char run with no '@' (a crafted string in a binary).
    "email": re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+"),
    "windows-path": re.compile(r"[A-Za-z]:\\[^\s\"'<>|]+"),
    "unix-path": re.compile(r"/(?:usr|etc|var|home|tmp|opt|bin|lib)/[^\s\"'<>]+"),
    "registry": re.compile(r"(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[^\s\"']+", re.I),
    "format-string": re.compile(r"%(?:\d+\$)?[-+ #0]*\d*(?:\.\d+)?[diouxXeEfFgGcs%]"),
}

# lower-cased API name -> capability groups, in CAPABILITY_APIS order.
_API_GROUPS: dict[str, tuple[str, ...]] = {}
for _group, _apis in CAPABILITY_APIS.items():
    for _api in _apis:
        _API_GROUPS.setdefault(_api.lower(), ())
        if f"api:{_group}" not in _API_GROUPS[_api.lower()]:
            _API_GROUPS[_api.lower()] += (f"api:{_group}",)
_MAX_API_LEN = max(len(api) for apis in CAPABILITY_APIS.values() for api in apis)
_CAPABILITY_LOOKUP = {group: [api.lower() for api in apis]
                      for group, apis in CAPABILITY_APIS.items()}

# ---------------------------------------------------------------- entropy --

# _C_LOG2_C[c] == c * log2(c), grown on demand up to a cap.  Entropy is
# log2(n) - sum(c*log2(c))/n, so with the table the sum is a C-level
# map+sum instead of a Python generator calling math.log2 per distinct byte.
_C_LOG2_C = [0.0, 0.0]
_C_LOG2_C_CAP = 1 << 20
_COUNT_CHUNK = 4 << 20


def _entropy_from_counts(counts, n: int) -> float:
    """Shannon entropy from a byte histogram (mapping byte -> count)."""
    if n == 0 or len(counts) <= 1:
        return 0.0
    values = counts.values()
    biggest = max(values)
    if biggest <= _C_LOG2_C_CAP:
        table = _C_LOG2_C
        if biggest >= len(table):
            table.extend(c * math.log2(c) for c in range(len(table), biggest + 1))
        total = sum(map(table.__getitem__, values))
    else:
        total = sum(c * math.log2(c) for c in values if c > 1)
    result = math.log2(n) - total / n
    # Clamp float noise at the mathematical bounds [0, 8].
    return 0.0 if result < 0.0 else 8.0 if result > 8.0 else result


def _slice_bytes(data, start: int, stop: int) -> bytes:
    """data[start:stop] as bytes (copying at most the requested range)."""
    chunk = data[start:stop]
    return chunk if type(chunk) is bytes else bytes(chunk)


def _counts(data, start: int = 0, stop: int | None = None) -> dict[int, int]:
    """Byte histogram of data[start:stop], auxiliary memory O(chunk).

    ``Counter`` over bytes costs a Python-level increment per byte.  For
    low-distinct data (zero padding, text, sparse sections) ``set`` +
    ``bytes.count`` per distinct value is several times faster, so a
    sample decides: if the first 256 KiB use <= 32 distinct bytes, the
    full distinct set is verified chunk-wise and counted with count();
    otherwise (or if the tail turns out high-distinct) it falls back to
    chunked Counter.  Chunking also keeps mmap/memoryview inputs from
    being copied wholesale.
    """
    if stop is None:
        stop = len(data)
    n = stop - start
    if n <= 0:
        return {}
    if n > (256 << 10):
        sample = _slice_bytes(data, start, start + (256 << 10))
        if len(set(sample)) <= 32:
            distinct: set[int] = set()
            for off in range(start, stop, _COUNT_CHUNK):
                distinct |= set(_slice_bytes(data, off, min(off + _COUNT_CHUNK, stop)))
                if len(distinct) > 32:
                    break
            if len(distinct) <= 32:
                counts = dict.fromkeys(distinct, 0)
                for off in range(start, stop, _COUNT_CHUNK):
                    chunk = _slice_bytes(data, off, min(off + _COUNT_CHUNK, stop))
                    for value in distinct:
                        counts[value] += chunk.count(value)
                return counts
    if n <= _COUNT_CHUNK:
        return Counter(_slice_bytes(data, start, stop))
    total: Counter = Counter()
    for off in range(start, stop, _COUNT_CHUNK):
        total.update(Counter(_slice_bytes(data, off, min(off + _COUNT_CHUNK, stop))))
    return total


def _count_zero(data, start: int, stop: int) -> int:
    """Count zero bytes in data[start:stop] without copying it all."""
    count = getattr(data, "count", None)  # bytes/bytearray; mmap has none
    if count is not None:
        return count(0, start, stop)
    return sum(_slice_bytes(data, off, min(off + _COUNT_CHUNK, stop)).count(0)
               for off in range(start, stop, _COUNT_CHUNK))


def entropy(data) -> float:
    """Overall Shannon entropy (0.0-8.0) of a bytes-like object.

    Auxiliary memory is O(1) (a 256-entry histogram plus one counting
    chunk), regardless of input size, so ``mmap`` objects are fine.
    """
    n = len(data)
    if not n:
        return 0.0
    return _entropy_from_counts(_counts(data), n)


def entropy_windows(data, window: int = 1024) -> list[dict]:
    """Entropy per non-overlapping ``window``-byte block."""
    if not isinstance(window, int) or isinstance(window, bool) or window <= 0:
        raise ValueError(f"window must be a positive int, got {window!r}")
    if len(data) // window > 1_000_000:
        raise ValueError("window too small for file size "
                         "(would produce over 1,000,000 windows)")
    out = []
    append = out.append
    for off in range(0, len(data), window):
        chunk = _slice_bytes(data, off, off + window)
        if chunk.count(chunk[0]) == len(chunk):
            # Constant window (padding/bss): entropy is exactly 0 and the
            # C memchr count is far cheaper than a histogram.
            append({"offset": off, "entropy": 0.0})
        else:
            append({"offset": off,
                    "entropy": round(
                        _entropy_from_counts(Counter(chunk), len(chunk)), 4)})
    return out


def _context_is_dotnet(context) -> bool | None:
    """Extract an ``is_dotnet`` verdict from a caller-supplied context.

    Accepts a bool, a ``detect_dotnet``-style dict (``{"is_dotnet": ...}``),
    or a wrapper dict carrying one under ``"dotnet"``/``"format_extra"``.
    Returns ``None`` when the context says nothing either way.
    """
    if isinstance(context, bool):
        return context
    if isinstance(context, dict):
        if isinstance(context.get("is_dotnet"), bool):
            return context["is_dotnet"]
        for key in ("dotnet", "format_extra"):
            nested = context.get(key)
            if isinstance(nested, dict) and isinstance(nested.get("is_dotnet"), bool):
                return nested["is_dotnet"]
    return None


def _looks_dotnet(info: dict, imports: list, total_funcs: int) -> bool:
    """Auto-detect a .NET assembly from the parsed PE ``info`` alone.

    True when the CLR data directory is present, ``info`` already carries
    ``is_dotnet``, or the sole imported function is the CLR stub entry
    point (``_CorExeMain``/``_CorDllMain``, normally from mscoree.dll) —
    the normal import table of a managed assembly, not a packing sign.
    """
    if info.get("is_dotnet") is True:
        return True
    dirs = info.get("directories")
    if isinstance(dirs, dict):
        if dirs.get("clr") or dirs.get("com_descriptor"):
            return True
    elif isinstance(dirs, (list, tuple, set, frozenset)):
        if "clr" in dirs or "com_descriptor" in dirs:
            return True
    if total_funcs == 1:
        for imp in imports:
            for fn in imp.get("functions", []):
                if isinstance(fn, str) and fn.lower() in ("_corexemain", "_cordllmain"):
                    return True
    return False


def packing_hint_details(info: dict, data, *, overall_entropy: float | None = None,
                  is_dotnet: bool | None = None, context=None) -> list[dict]:
    """Packing heuristics; also fills in per-section entropy in ``info``.

    ``overall_entropy`` lets callers that already computed ``entropy(data)``
    (e.g. the CLI) avoid a second full pass over a large file.

    A small import table (<10 functions) is *not* reported on its own:
    tiny/native-stub and synthetic binaries legitimately import almost
    nothing, so that hint requires a corroborating signal — high overall
    or section entropy, a packer-like section name, or a
    writable+executable section.  For .NET assemblies (``is_dotnet=True``,
    a ``context`` carrying that verdict, a CLR directory in ``info``, or a
    sole ``_CorExeMain``/``_CorDllMain`` import) the few-imports hint is
    suppressed entirely, since one mscoree import is their normal shape;
    entropy/packer-name hints still fire on their own evidence.
    ``is_dotnet=False``/a negative ``context`` only means "not known to
    be .NET": auto-detection from ``info`` still applies, so a caller
    passing a negative verdict cannot reintroduce the false positive
    for an assembly whose CLR directory or stub import is visible here.
    """
    hints = []
    def add(hid, severity, message):
        hints.append({"id": hid, "severity": severity, "message": message})
    overall = entropy(data) if overall_entropy is None else overall_entropy
    if overall > 7.2:
        add("high-entropy-overall", "warning", f"very high overall entropy ({overall:.2f}) — likely packed/compressed/encrypted")
    elif overall > 6.8:
        add("high-entropy-overall", "info", f"high overall entropy ({overall:.2f}) — possibly packed or media-heavy")
    # Bound total section-entropy work: overlapping sections in a crafted
    # header could otherwise each re-scan the whole file.  Identical
    # ranges are cached; past the byte budget, sections are skipped.
    entropy_cache: dict[tuple[int, int], float] = {}
    budget = 64 * 1024 * 1024
    for s in info.get("sections", []):
        offset, size = s.get("offset", 0), s.get("size", 0)
        if not isinstance(offset, int) or not isinstance(size, int) \
                or offset < 0 or size <= 0:
            continue
        chunk_len = max(0, min(size, len(data) - offset))
        if chunk_len >= 512:
            key = (offset, chunk_len)
            fresh = False
            if key in entropy_cache:
                e = entropy_cache[key]
            elif budget >= chunk_len:
                budget -= chunk_len
                e = _entropy_from_counts(
                    _counts(data, offset, offset + chunk_len), chunk_len)
                entropy_cache[key] = e
                fresh = True
            else:
                continue
            s["entropy"] = round(e, 4)
            if e > 7.4 and "x" in s.get("flags", ""):
                add("high-entropy-executable-section", "warning", f"executable section {s.get('name','')} entropy {e:.2f} — packed code?")
            elif e > 7.6:
                add("high-entropy-section", "info", f"section {s.get('name','')} entropy {e:.2f} — compressed/encrypted data?")
            if fresh and _count_zero(data, offset, offset + chunk_len) / chunk_len > 0.9:
                add("mostly-zero-section", "info", f"section {s.get('name','')} is >90% zeros — overlay/bss-like")
    # Corroborating signals for the few-imports hint (see docstring).
    # Section entropies read here include the ones computed above.
    corroborators: list[str] = []

    def corroborate(reason: str) -> None:
        if reason not in corroborators:
            corroborators.append(reason)

    if overall > 6.8:
        corroborate(f"high overall entropy ({overall:.2f})")
    packers_found = []
    for s in info.get("sections", []):
        name = str(s.get("name", ""))
        flags = str(s.get("flags", ""))
        for packer in ("upx", "aspack", "themida", "vmp", "enigma", "mpress", "petite"):
            if packer in name.lower() and packer not in packers_found:
                packers_found.append(packer)
                corroborate(f"packer-like section name ({packer})")
        if "w" in flags and "x" in flags:
            corroborate(f"writable+executable section {name or '(unnamed)'}")
        section_entropy = s.get("entropy")
        if isinstance(section_entropy, (int, float)) \
                and not isinstance(section_entropy, bool):
            threshold = 7.4 if "x" in flags else 7.6
            if section_entropy > threshold:
                corroborate(f"high-entropy section {name or '(unnamed)'} "
                            f"({section_entropy:.2f})")
    for packer in packers_found:
        add("packer-section-name", "warning", f"section name suggests packer: {packer}")
    imports = info.get("imports", [])
    total_funcs = sum(len(i.get("functions", [])) for i in imports)
    dotnet = bool(is_dotnet) or bool(_context_is_dotnet(context)) \
        or _looks_dotnet(info, imports, total_funcs)
    if info.get("format") == "pe" and total_funcs and total_funcs < 10 \
            and corroborators and not dotnet:
        add("few-imports-packed", "warning", f"only {total_funcs} imported functions, combined with "
                     f"{'; '.join(corroborators)} — typical of packed binaries")
    return hints


def packing_hints(info: dict, data, **kwargs) -> list[str]:
    """Prose form of packing_hint_details (messages only, same order)."""
    return [h["message"] for h in packing_hint_details(info, data, **kwargs)]


# ---------------------------------------------------------------- strings --

@lru_cache(maxsize=32)
def _string_res(min_len: int):
    # The UTF-16 pattern is written P(0P){min-1,}0 rather than (P0){min,}:
    # identical matches, but starting with a printable-char class lets the
    # regex engine skip non-printable regions with a charset search instead
    # of trying (and failing) at every offset — ~10x faster on zero padding.
    return (re.compile(rb"[\x20-\x7e]{%d,}" % min_len),
            re.compile(rb"[\x20-\x7e](?:\x00[\x20-\x7e]){%d,}\x00" % (min_len - 1)))


def _validate_min_len(min_len: int) -> None:
    if not isinstance(min_len, int) or isinstance(min_len, bool) \
            or not 1 <= min_len <= 1_000_000:
        raise ValueError(f"min_len must be an int in [1, 1000000], got {min_len!r}")


# Bounded categorise() cache: real binaries repeat the same strings many
# times.  Cleared wholesale when full, so memory stays bounded (~a few MiB)
# even on inputs with millions of distinct strings.
_CATEGORISE_CACHE: dict[str, tuple[str, ...]] = {}
_CATEGORISE_CACHE_CAP = 65536


def categorise(value: str) -> list[str]:
    cached = _CATEGORISE_CACHE.get(value)
    if cached is not None:
        return list(cached)
    # Category markers live near the start of any real string; bounding
    # the scan keeps every regex linear-ish on megabyte-long strings.
    # Each regex also has a cheap necessary-condition substring guard, so
    # most strings skip most regexes entirely.
    scanned = value[:16384]
    cats = []
    if "://" in scanned and _STRING_RES["url"].search(scanned):
        cats.append("url")
    if "." in scanned and _STRING_RES["ipv4"].search(scanned):
        cats.append("ipv4")
    if "@" in scanned and _STRING_RES["email"].search(scanned):
        cats.append("email")
    if ":\\" in scanned and _STRING_RES["windows-path"].search(scanned):
        cats.append("windows-path")
    if "/" in scanned and _STRING_RES["unix-path"].search(scanned):
        cats.append("unix-path")
    if "\\" in scanned and _STRING_RES["registry"].search(scanned):
        cats.append("registry")
    if "%" in scanned and _STRING_RES["format-string"].search(scanned):
        cats.append("format-string")
    if len(value) <= _MAX_API_LEN:
        cats.extend(_API_GROUPS.get(value.lower(), ()))
    if len(_CATEGORISE_CACHE) >= _CATEGORISE_CACHE_CAP:
        _CATEGORISE_CACHE.clear()
    _CATEGORISE_CACHE[value] = tuple(cats)
    return cats


def _iter_strings(data, min_len: int, with_categories: bool):
    """Yield string dicts in offset order, merging the ASCII/UTF-16 streams.

    Both regex streams are individually offset-ordered, so a merge replaces
    the old collect-then-sort.  Ties (same offset) yield ASCII first, exactly
    as the previous stable sort did.  Lazy: callers may stop early (``limit``)
    without scanning the rest of a large file.
    """
    _validate_min_len(min_len)
    ascii_rx, utf16_rx = _string_res(min_len)
    ascii_iter = ascii_rx.finditer(data)
    utf16_iter = utf16_rx.finditer(data)
    a = next(ascii_iter, None)
    u = next(utf16_iter, None)
    while a is not None or u is not None:
        if u is None or (a is not None and a.start() <= u.start()):
            value = a.group().decode("ascii")
            offset, encoding = a.start(), "ascii"
            a = next(ascii_iter, None)
        else:
            value = u.group().decode("utf-16-le", "replace")
            offset, encoding = u.start(), "utf16le"
            u = next(utf16_iter, None)
        yield {"offset": offset, "encoding": encoding, "value": value,
               "categories": categorise(value) if with_categories else []}


def extract_strings(data, min_len: int = 4, *, limit: int | None = None,
                    with_categories: bool = True) -> list[dict]:
    """Extract ASCII + UTF-16LE strings, offset-ordered, with categories.

    ``limit`` caps how many strings are returned *and* stops the scan once
    reached, so ``extract_strings(huge, limit=100)`` does not walk the whole
    file.  Without a limit the result list is necessarily O(number of
    strings) — a 1 GiB random file yields ~12M strings; pass ``limit`` (or
    stream via the CLI text mode) when that is too much.  ``with_categories``
    may be set False by callers that only need values/offsets.
    """
    _validate_min_len(min_len)
    if limit is not None and limit <= 0:
        return []
    results = []
    append = results.append
    for entry in _iter_strings(data, min_len, with_categories):
        append(entry)
        if limit is not None and len(results) >= limit:
            break
    return results


def _string_values(data, min_len: int) -> set[str]:
    """Set of extracted string values only (no dicts/categories/sort).

    Used by diffing, which compares value sets: much cheaper than building
    categorised dicts for both files.
    """
    ascii_rx, utf16_rx = _string_res(min_len)
    values = {m.group().decode("ascii") for m in ascii_rx.finditer(data)}
    values.update(m.group().decode("utf-16-le", "replace")
                  for m in utf16_rx.finditer(data))
    return values


# ----------------------------------------------------------------- hashes --

_HASH_CHUNK = 1 << 20


def hashes(data) -> dict:
    """md5/sha1/sha256 in a single chunked pass over the input.

    Feeding all three hashers from the same 1 MiB memoryview windows reads
    the input once instead of three times and keeps auxiliary memory O(1)
    for mmap/memoryview inputs.
    """
    hashers = [hashlib.new(name) for name in ("md5", "sha1", "sha256")]
    view = memoryview(data)
    for off in range(0, len(view), _HASH_CHUNK):
        chunk = view[off:off + _HASH_CHUNK]
        for hasher in hashers:
            hasher.update(chunk)
    return {name: hasher.hexdigest()
            for name, hasher in zip(("md5", "sha1", "sha256"), hashers)}


# Ordinal-only imports have no name in the import table; pefile resolves
# the well-known ws2_32/oleaut32 ordinals to names before hashing, so a
# bare "ord<N>" would hash differently from pefile for those DLLs.  This
# is a deliberately small table of the stable, documented ordinals
# (Winsock 1.1 compatibility ordinals in ws2_32; the Sys*/Variant* block
# in oleaut32).  Ordinals outside it keep the "ord<N>" form pefile also
# uses for unmapped ordinals — so this is pefile-*style* and matches
# pefile for named imports and the ordinals below, but is not a
# guarantee of pefile-identical output for every ordinal import.
_ORDINAL_NAMES: dict[str, dict[int, str]] = {
    "ws2_32": {
        1: "accept", 2: "bind", 3: "closesocket", 4: "connect",
        5: "getpeername", 6: "getsockname", 7: "getsockopt",
        8: "htonl", 9: "htons", 10: "inet_addr", 11: "inet_ntoa",
        12: "ioctlsocket", 13: "listen", 14: "ntohl", 15: "ntohs",
        16: "recv", 17: "recvfrom", 18: "select", 19: "send",
        20: "sendto", 21: "setsockopt", 22: "shutdown", 23: "socket",
        51: "gethostbyaddr", 52: "gethostbyname", 53: "getprotobyname",
        54: "getprotobynumber", 55: "getservbyname", 56: "getservbyport",
        57: "gethostname",
        101: "WSAAsyncSelect", 102: "WSAAsyncGetHostByAddr",
        103: "WSAAsyncGetHostByName", 104: "WSAAsyncGetProtoByName",
        105: "WSAAsyncGetProtoByNumber", 106: "WSAAsyncGetServByName",
        107: "WSAAsyncGetServByPort", 108: "WSACancelAsyncRequest",
        109: "WSASetBlockingHook", 110: "WSAUnhookBlockingHook",
        111: "WSAGetLastError", 112: "WSASetLastError",
        113: "WSACancelBlockingCall", 114: "WSAIsBlocking",
        115: "WSAStartup", 116: "WSACleanup",
        151: "__WSAFDIsSet",
    },
    "oleaut32": {
        2: "SysAllocString", 3: "SysReAllocString",
        4: "SysAllocStringLen", 5: "SysReAllocStringLen",
        6: "SysFreeString", 7: "SysStringLen",
        8: "VariantInit", 9: "VariantClear", 10: "VariantCopy",
        11: "VariantCopyInd", 12: "VariantChangeType",
    },
}
_ORDINAL_RE = re.compile(r"ord(\d+)\Z", re.I)


def normalised_imports(info: dict) -> list[str]:
    """``dll.func`` strings as hashed by :func:`imphash`.

    Library and function names are lowercased, a trailing
    ``.dll``/``.ocx``/``.sys`` is stripped from the library, and known
    ws2_32/oleaut32 ordinal imports (``ord<N>`` as produced by the PE
    parser, or a bare int) resolve to their function names; unmapped
    ordinals stay ``ord<N>``.  Shared so other import hashes
    (impfuzzy-style) normalise identically instead of drifting.
    """
    parts = []
    for imp in info.get("imports", []) if isinstance(info, dict) else []:
        if not isinstance(imp, dict):
            continue
        lib = str(imp.get("library", "")).lower()
        for ext in (".dll", ".ocx", ".sys"):
            if lib.endswith(ext):
                lib = lib[:-len(ext)]
                break
        # Ordinal lookup keys on the bare DLL name even if a path snuck in.
        lookup_lib = lib.replace("\\", "/").rsplit("/", 1)[-1]
        ordinal_names = _ORDINAL_NAMES.get(lookup_lib, {})
        for fn in imp.get("functions", []) or []:
            if isinstance(fn, dict):  # tolerate {"name": ...}/{"ordinal": N}
                fn = fn.get("name") or (
                    f"ord{fn['ordinal']}" if isinstance(fn.get("ordinal"), int)
                    else "")
            ordinal = fn if isinstance(fn, int) and not isinstance(fn, bool) else None
            if ordinal is None and isinstance(fn, str):
                match = _ORDINAL_RE.match(fn.strip())
                if match:
                    ordinal = int(match.group(1))
            if ordinal is not None:
                name = ordinal_names.get(ordinal, f"ord{ordinal}")
            elif isinstance(fn, str) and fn:
                name = fn
            else:
                continue  # empty/malformed entry: nothing to hash
            parts.append(f"{lib}.{name.lower()}")
    return parts


def imphash(info: dict) -> str | None:
    """pefile-style import hash: md5 of the ``dll.func`` list.

    See :func:`normalised_imports` for normalisation, including the
    small ws2_32/oleaut32 ordinal table; not guaranteed
    pefile-identical for ordinal imports outside that table.
    ``None`` when there are no imported functions to hash.
    """
    parts = normalised_imports(info)
    if not parts:
        return None
    return hashlib.md5(",".join(parts).encode()).hexdigest()


def capabilities(info: dict) -> dict[str, list[str]]:
    funcs = []
    for imp in info.get("imports", []):
        funcs.extend(imp.get("functions", []))
    funcs.extend(info.get("imported_symbols", []))
    found: dict[str, list[str]] = {}
    lower = {f.lower(): f for f in funcs}
    for group, apis in _CAPABILITY_LOOKUP.items():
        hits = [lower[api] for api in apis if api in lower]
        if hits:
            found[group] = hits
    return found


# --------------------------------------------------------------- hexdump --

_PRINTABLE = bytes(b if 32 <= b < 127 else 0x2E for b in range(256))


def hexdump(data, offset: int = 0, length: int = 256, *,
            base_offset: int | None = None) -> str:
    """Hex dump ``data[offset:offset+length]``.

    ``base_offset`` overrides the address shown for the first byte, so the
    CLI can dump a window read from a huge file without loading it whole:
    ``hexdump(window_bytes, 0, n, base_offset=file_offset)``.
    """
    if offset < 0 or length < 0:
        raise ValueError(f"offset/length must be non-negative, got {offset}/{length}")
    chunk = _slice_bytes(data, offset, offset + length)
    base = offset if base_offset is None else base_offset
    lines = []
    for i in range(0, len(chunk), 16):
        row = chunk[i:i + 16]
        text = row.translate(_PRINTABLE).decode("ascii")
        lines.append(f"{base + i:08x}  {row.hex(' '):<47}  |{text}|")
    return "\n".join(lines)
