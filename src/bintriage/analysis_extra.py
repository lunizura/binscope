"""Extra analysis helpers: entropy series, string language, XOR brute force.

Zero-dependency, like the rest of bintriage. Everything here is heuristic
and degrades gracefully on empty/malformed input rather than raising,
except for nonsensical parameters (``window <= 0`` and friends).
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter

from .analysis import entropy

# --------------------------------------------------------------------------
# Entropy series
# --------------------------------------------------------------------------

def entropy_series(data: bytes, window: int = 256,
                   step: int | None = None) -> list[dict]:
    """Shannon entropy over sliding windows: ``[{offset, entropy}, ...]``.

    ``step`` defaults to ``window`` (non-overlapping, like
    :func:`bintriage.analysis.entropy_windows`); a smaller step gives an
    overlapping series suitable for plotting. The final window may be
    short. Empty data returns ``[]``.
    """
    if not isinstance(window, int) or isinstance(window, bool) or window <= 0:
        raise ValueError(f"window must be a positive int, got {window!r}")
    if step is None:
        step = window
    if not isinstance(step, int) or isinstance(step, bool) or step <= 0:
        raise ValueError(f"step must be a positive int, got {step!r}")
    if not data:
        return []
    if len(data) // step > 1_000_000:
        raise ValueError("step too small for file size "
                         "(would produce over 1,000,000 windows)")
    data = bytes(data)
    return [{"offset": off,
             "entropy": round(entropy(data[off:off + window]), 4) + 0.0}
            for off in range(0, len(data), step)]


def _check_series(series) -> list[dict]:
    rows = []
    for i, row in enumerate(series or []):
        try:
            offset, value = int(row["offset"]), float(row["entropy"])
            if not math.isfinite(value):
                raise ValueError("entropy is not finite")
            rows.append({"offset": offset, "entropy": value})
        except (TypeError, KeyError, ValueError) as exc:
            raise ValueError(f"series row {i} is not an "
                             f"{{'offset', 'entropy'}} dict: {row!r}") from exc
    return rows


def series_to_csv(series) -> str:
    """Entropy series as CSV text (header ``offset,entropy``)."""
    lines = ["offset,entropy"]
    lines += [f"{row['offset']},{row['entropy']:.4f}"
              for row in _check_series(series)]
    return "\n".join(lines) + "\n"


def series_to_json(series) -> str:
    """Entropy series as a JSON string (list of offset/entropy objects)."""
    return json.dumps(_check_series(series), indent=2)


# Short aliases matching the "export helpers" naming.
to_csv = series_to_csv
to_json = series_to_json


# --------------------------------------------------------------------------
# String language / kind heuristic
# --------------------------------------------------------------------------

_URL_RE = re.compile(r"^(?:https?|ftp)://[^\s/$.?#]\S*$|^www\.\S+\.\S+$", re.I)
_WIN_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)[^\s\"'<>|]*$")
_UNIX_PATH_RE = re.compile(r"^/(?:[\w.\-]+/)+[\w.\-]*$")
_REL_PATH_RE = re.compile(r"^(?:\.{1,2}/|[\w.\-]+/)[\w.\-/]*\.[A-Za-z0-9]{1,8}$")
_HEX_RE = re.compile(r"^(?:0[xX])?[0-9A-Fa-f]+$")
_HEX_SPACED_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}[:\- ]){3,}[0-9A-Fa-f]{2}$")
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

_ENGLISH_STOP = {
    "the", "and", "for", "with", "this", "that", "from", "have", "not",
    "are", "was", "will", "can", "all", "file", "error", "failed",
    "please", "enter", "password", "user", "hello", "world", "welcome",
    "open", "close", "save", "load", "game", "player", "level", "score",
    "you", "your", "is", "in", "on", "to", "of", "a", "an", "or", "if",
    "no", "yes", "ok", "press", "key", "start", "exit", "new", "data",
}
_INDONESIAN_STOP = {
    "dan", "yang", "di", "ke", "dari", "untuk", "dengan", "tidak",
    "adalah", "ini", "itu", "pada", "akan", "atau", "juga", "sudah",
    "anda", "silakan", "masuk", "keluar", "simpan", "buka", "berkas",
    "selamat", "datang", "terima", "kasih", "nama", "kata", "sandi",
}

# (label, [(lo, hi), ...]) unicode codepoint ranges, checked in order.
_SCRIPTS = [
    ("cjk", [(0x4E00, 0x9FFF), (0x3400, 0x4DBF), (0x3040, 0x309F),
             (0x30A0, 0x30FF), (0xAC00, 0xD7AF), (0xF900, 0xFAFF)]),
    ("cyrillic", [(0x0400, 0x04FF), (0x0500, 0x052F)]),
    ("arabic", [(0x0600, 0x06FF), (0x0750, 0x077F), (0xFB50, 0xFDFF)]),
    ("hebrew", [(0x0590, 0x05FF)]),
    ("greek", [(0x0370, 0x03FF)]),
    ("devanagari", [(0x0900, 0x097F)]),
    ("thai", [(0x0E00, 0x0E7F)]),
]


def _result(label: str, confidence: float) -> dict:
    return {"label": label,
            "confidence": round(max(0.0, min(1.0, confidence)), 3)}


def detect_string_language(s) -> dict:
    """Heuristic label for one extracted string.

    Returns ``{"label": ..., "confidence": 0..1}`` where label is one of
    ``url``, ``path``, ``hex``, ``base64-like``, ``cjk``, ``cyrillic``,
    ``arabic`` (plus hebrew/greek/devanagari/thai), ``english``,
    ``indonesian``, ``ascii`` (printable ASCII that doesn't look like
    English prose — identifiers, API names, format strings), ``latin``
    (accented Latin script, language unclear) or ``unknown``.

    This is a cheap script-range + stopword heuristic, not a real
    language identifier: short strings are inherently ambiguous
    (``deadbeef`` could be a word or hex — it is reported as ascii
    unless it also contains a digit or is long).
    """
    if not isinstance(s, str):
        return _result("unknown", 0.0)
    text = s.strip()
    if not text:
        return _result("unknown", 0.0)
    # The anchored shape regexes backtrack badly on very long strings;
    # they only make sense for short ones anyway.  Longer strings fall
    # through to the script/stopword heuristics on a bounded prefix.
    shape = text if len(text) <= 8192 else ""
    compact = text.replace(" ", "")  # hex/base64 checks below are linear
    text = text[:8192]

    if shape and _URL_RE.match(shape):
        return _result("url", 0.95)
    if shape and (_WIN_PATH_RE.match(shape) or _UNIX_PATH_RE.match(shape)
                  or _REL_PATH_RE.match(shape)):
        return _result("path", 0.9)

    if shape and _HEX_SPACED_RE.match(shape):
        return _result("hex", 0.9)
    if _HEX_RE.match(compact) and len(compact) >= 8 and (
            any(c.isdigit() for c in compact) or len(compact) >= 16
            or compact.lower().startswith("0x")):
        return _result("hex", 0.85)
    if (len(compact) >= 12 and len(compact) % 4 == 0
            and _BASE64_RE.match(compact)
            and (compact.endswith("=") or "+" in compact or "/" in compact
                 or (any(c.islower() for c in compact)
                     and any(c.isupper() for c in compact)
                     and any(c.isdigit() for c in compact)))):
        return _result("base64-like", 0.8 if compact.endswith("=") else 0.65)

    letters = [c for c in text if c.isalpha()]
    if letters:
        counts: Counter = Counter()
        for ch in letters:
            cp = ord(ch)
            for label, ranges in _SCRIPTS:
                if any(lo <= cp <= hi for lo, hi in ranges):
                    counts[label] += 1
                    break
        if counts:
            label, count = counts.most_common(1)[0]
            share = count / len(letters)
            if share >= 0.5:
                return _result(label, 0.55 + 0.45 * share)
            return _result("unknown", 0.3)

    words = re.findall(r"[A-Za-zÀ-ÖØ-öø-ÿ']+", text.lower())
    if words:
        en = sum(w in _ENGLISH_STOP for w in words)
        idn = sum(w in _INDONESIAN_STOP for w in words)
        # Stopwords are strong evidence; also require them to be a
        # reasonable share so one coincidental hit in gibberish is weak.
        if en and en >= idn:
            return _result("english", min(0.95, 0.55 + 0.15 * en
                                          + 0.3 * en / len(words)))
        if idn:
            return _result("indonesian", min(0.95, 0.55 + 0.15 * idn
                                             + 0.3 * idn / len(words)))
        if any(ord(c) > 127 for c in text):
            return _result("latin", 0.5)
        # Vowel-bearing multi-word ASCII with spaces reads as prose even
        # without stopwords; a lone CamelCase identifier does not.
        if len(words) >= 3 and all(any(v in w for v in "aeiou")
                                   for w in words):
            return _result("english", 0.55)

    if all(32 <= ord(c) < 127 or c in "\t" for c in text):
        return _result("ascii", 0.6)
    return _result("unknown", 0.2)


# --------------------------------------------------------------------------
# Single-byte XOR brute force
# --------------------------------------------------------------------------

_XOR_TABLES = [bytes(b ^ key for b in range(256)) for key in range(256)]
_COMMON_WORDS = ("the", "and", "http", "www", "dll", "exe", "file",
                 "error", "function", "return", "password", "user",
                 "hello", "world", "this", "that", "with", "from",
                 "data", "system", "windows", "game", "player")
# At most this many bytes are decoded per key (see xor_bruteforce).
DEFAULT_SAMPLE_LIMIT = 64 * 1024
_MAX_STRINGS_PER_KEY = 2000


def _sample(data: bytes, limit: int) -> bytes:
    """Head + middle + tail slices totalling at most *limit* bytes."""
    if len(data) <= limit:
        return data
    third = max(1, limit // 3)
    mid = len(data) // 2 - third // 2
    return data[:third] + data[mid:mid + third] + data[-third:]


def _score_string(text: str) -> float:
    """Rank one candidate string for sample display (not the key score)."""
    stripped = text.strip()
    if len(stripped) < 3 or not any(c.isalnum() for c in stripped):
        return 0.0
    letters = sum(c.isalpha() for c in stripped)
    if letters / len(stripped) < 0.5 or len(set(stripped)) <= 2:
        return 0.0
    score = math.log2(len(stripped)) * 2.0
    lower = stripped.lower()
    if letters:
        vowel_ratio = sum(c in "aeiou" for c in lower) / letters
        score += max(0.0, 3.0 - abs(vowel_ratio - 0.4) * 10.0)
        # Real prose is mostly lowercase; a case-flipped decode is not.
        score += 3.0 * sum(c.islower() for c in stripped) / letters
    score += min(4.0, stripped.count(" ") * 1.5)
    score += min(12.0, 4.0 * sum(word in lower for word in _COMMON_WORDS))
    symbols = sum(not c.isalnum() and c != " " for c in stripped)
    score -= 10.0 * symbols / len(stripped)
    return max(0.0, score)


_MAX_SCORED_CHARS = 8192


def _key_quality(texts: list[str]) -> tuple[float, int]:
    """Length-weighted English-likeness (0..~100) of decoded strings.

    Aggregating over characters (capped) instead of summing per-string
    scores means one long real string beats many short printable
    fragments, and a case-flipped decode (spaces lost, case inverted)
    loses to the true key.
    """
    joined = "\n".join(texts)[:_MAX_SCORED_CHARS]
    n = len(joined)
    if n == 0:
        return 0.0, 0
    # Candidate texts are printable ASCII; regex counts (C loops) keep
    # this fast when it runs for all 255 keys.
    letters = len(re.findall(r"[A-Za-z]", joined))
    if letters == 0:
        return 0.0, n
    lower_text = joined.lower()
    vowel_ratio = len(re.findall(r"[aeiou]", lower_text)) / letters
    space_ratio = joined.count(" ") / n
    space_score = (max(0.0, 1.0 - abs(space_ratio - 0.15) / 0.15)
                   if space_ratio else 0.3)
    tokens = re.findall(r"[a-z]{2,}", lower_text)
    common_ratio = (sum(t in _COMMON_WORDS for t in tokens) / len(tokens)
                    if tokens else 0.0)
    quality = (
        30.0 * letters / n
        + 20.0 * max(0.0, 1.0 - abs(vowel_ratio - 0.4) / 0.4)
        + 20.0 * space_score
        + 10.0 * len(re.findall(r"[a-z]", joined)) / letters
        + 20.0 * min(1.0, common_ratio * 3.0)
    )
    symbols = len(re.findall(r"[^A-Za-z0-9 \n]", joined))
    quality -= 20.0 * symbols / n
    most_common_share = Counter(joined).most_common(1)[0][1] / n
    if most_common_share > 0.3:  # padding decoded to one repeated char
        quality -= 80.0 * (most_common_share - 0.3)
    return max(0.0, quality), n


def xor_bruteforce(data: bytes, min_len: int = 4, top_n: int = 10,
                   sample_limit: int = DEFAULT_SAMPLE_LIMIT) -> list[dict]:
    """Rank single-byte XOR keys by the English-like strings they reveal.

    Returns up to ``top_n`` dicts ``{key, score, sample_strings,
    string_count}`` sorted by score descending. Key 0 (identity) is
    excluded. Empty/short input returns ``[]``.

    Cost is bounded: at most ``sample_limit`` bytes (head+middle+tail
    slices of larger inputs) are decoded for each of the 255 keys using
    C-speed ``bytes.translate``, so multi-MB inputs stay fast — at the
    price of possibly missing strings outside the sampled slices.
    """
    if not isinstance(min_len, int) or isinstance(min_len, bool) \
            or not 1 <= min_len <= 1_000_000:
        raise ValueError(f"min_len must be an int in [1, 1000000], got {min_len!r}")
    if top_n is not None and not isinstance(top_n, int):
        raise ValueError(f"top_n must be an int or None, got {top_n!r}")
    if not isinstance(sample_limit, int) or sample_limit < 1:
        raise ValueError(f"sample_limit must be a positive int, got {sample_limit!r}")
    if top_n is not None and top_n <= 0:
        return []
    if not data or len(data) < min_len:
        return []
    sample = _sample(bytes(data),
                     min(max(sample_limit, min_len), 4 * 1024 * 1024))
    string_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)

    results = []
    for key in range(1, 256):
        decoded = sample.translate(_XOR_TABLES[key])
        texts: list[str] = []
        scored: list[tuple[float, str]] = []
        chars = 0
        for i, m in enumerate(string_re.finditer(decoded)):
            if i >= _MAX_STRINGS_PER_KEY or chars >= _MAX_SCORED_CHARS:
                break
            # Cap per-string work: one 64 KB printable run would
            # otherwise be rescored character-by-character for all
            # 255 keys.  Samples/quality only need a prefix.
            text = m.group()[:1024].decode("ascii")
            s = _score_string(text)
            if s <= 0 and len(text.strip()) < 8:
                continue
            texts.append(text)
            chars += len(text)
            if s > 0:
                scored.append((s, text.strip()))
        quality, n = _key_quality(texts)
        if quality <= 0 or n == 0:
            continue
        total = quality * math.log2(1 + n)
        scored.sort(reverse=True)
        samples, seen = [], set()
        for _, text in scored:
            if text not in seen:
                seen.add(text)
                samples.append(text[:80])
            if len(samples) >= 5:
                break
        results.append({"key": key, "score": round(total, 3),
                        "sample_strings": samples,
                        "string_count": len(texts)})
    results.sort(key=lambda r: (-r["score"], r["key"]))
    return results if top_n is None else results[:top_n]
