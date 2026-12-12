"""Entropy, strings, hashes and capability heuristics."""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter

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
    "email": re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"),
    "windows-path": re.compile(r"[A-Za-z]:\\[^\s\"'<>|]+"),
    "unix-path": re.compile(r"/(?:usr|etc|var|home|tmp|opt|bin|lib)/[^\s\"'<>]+"),
    "registry": re.compile(r"(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[^\s\"']+", re.I),
    "format-string": re.compile(r"%(?:\d+\$)?[-+ #0]*\d*(?:\.\d+)?[diouxXeEfFgGcs%]"),
}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def entropy_windows(data: bytes, window: int = 1024) -> list[dict]:
    out = []
    for off in range(0, max(len(data), 1), window):
        chunk = data[off:off + window]
        if not chunk:
            break
        out.append({"offset": off, "entropy": round(entropy(chunk), 4)})
    return out


def packing_hints(info: dict, data: bytes) -> list[str]:
    hints = []
    overall = entropy(data)
    if overall > 7.2:
        hints.append(f"very high overall entropy ({overall:.2f}) — likely packed/compressed/encrypted")
    elif overall > 6.8:
        hints.append(f"high overall entropy ({overall:.2f}) — possibly packed or media-heavy")
    for s in info.get("sections", []):
        chunk = data[s["offset"]:s["offset"] + s["size"]] if s.get("size") else b""
        if len(chunk) >= 512:
            e = entropy(chunk)
            s["entropy"] = round(e, 4)
            if e > 7.4 and "x" in s.get("flags", ""):
                hints.append(f"executable section {s['name']} entropy {e:.2f} — packed code?")
            elif e > 7.6:
                hints.append(f"section {s['name']} entropy {e:.2f} — compressed/encrypted data?")
            if s["size"] and chunk.count(0) / len(chunk) > 0.9:
                hints.append(f"section {s['name']} is >90% zeros — overlay/bss-like")
    names = " ".join(s["name"].lower() for s in info.get("sections", []))
    for packer in ("upx", "aspack", "themida", "vmp", "enigma", "mpress", "petite"):
        if packer in names:
            hints.append(f"section name suggests packer: {packer}")
    imports = info.get("imports", [])
    total_funcs = sum(len(i.get("functions", [])) for i in imports)
    if info.get("format") == "pe" and total_funcs and total_funcs < 10:
        hints.append(f"only {total_funcs} imported functions — typical of packed binaries")
    return hints


def extract_strings(data: bytes, min_len: int = 4) -> list[dict]:
    results = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        results.append({"offset": m.start(), "encoding": "ascii",
                        "value": m.group().decode("ascii")})
    utf16 = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    for m in utf16.finditer(data):
        results.append({"offset": m.start(), "encoding": "utf16le",
                        "value": m.group().decode("utf-16-le", "replace")})
    results.sort(key=lambda r: r["offset"])
    for r in results:
        r["categories"] = categorise(r["value"])
    return results


def categorise(value: str) -> list[str]:
    cats = [name for name, rx in _STRING_RES.items() if rx.search(value)]
    lowered = value.lower()
    for group, apis in CAPABILITY_APIS.items():
        if any(api.lower() == lowered for api in apis):
            cats.append(f"api:{group}")
    return cats


def hashes(data: bytes) -> dict:
    return {name: hashlib.new(name, data).hexdigest()
            for name in ("md5", "sha1", "sha256")}


def imphash(info: dict) -> str | None:
    """pefile-style import hash: md5 of 'dll.func' list, lowercased, ext stripped."""
    parts = []
    for imp in info.get("imports", []):
        lib = imp.get("library", "").lower()
        for ext in (".dll", ".ocx", ".sys"):
            if lib.endswith(ext):
                lib = lib[:-len(ext)]
        for fn in imp.get("functions", []):
            parts.append(f"{lib}.{fn.lower()}")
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
    for group, apis in CAPABILITY_APIS.items():
        hits = [lower[a.lower()] for a in apis if a.lower() in lower]
        if hits:
            found[group] = hits
    return found


def hexdump(data: bytes, offset: int = 0, length: int = 256) -> str:
    lines = []
    chunk = data[offset:offset + length]
    for i in range(0, len(chunk), 16):
        row = chunk[i:i + 16]
        hexs = " ".join(f"{b:02x}" for b in row)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{offset + i:08x}  {hexs:<47}  |{text}|")
    return "\n".join(lines)
