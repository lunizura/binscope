r"""A deliberately small, honest subset of YARA — pure Python, no libyara.

Supported subset
----------------
Rules::

    [private|global] rule Name [: tag1 tag2] {
        meta:
            author = "someone"
            version = 1
            flag = true
        strings:
            $a = "plain text"            // ascii by default
            $b = "wide text" wide        // UTF-16LE
            $c = "MiXeD" ascii wide nocase
            $d = { 4D 5A ?? ?F F? }      // hex, ?? and nibble wildcards
            $e = { 4D 5A [0-4] 90 }     // hex jump: 0-4 any bytes
            $f = /ab+c[0-9]/i           // regex subset (see below)
        condition:
            ($a or $b) and not $d and filesize < 100KB
            // also: #a > 2, $a at 0, $a in (0..100)
    }

* ``meta:`` values: strings, numbers, ``true``/``false``.
* Text strings: escapes ``\" \\ \n \r \t \xHH``; modifiers
  ``ascii``, ``wide``, ``nocase`` (ascii+wide searches both encodings).
  With neither ``ascii`` nor ``wide``, ascii is assumed (as in YARA).
* Hex strings: space-separated hex bytes with ``??``, ``?F`` and ``F?``
  wildcards (contiguous even-length runs such as ``{4D5A}`` also work),
  plus jumps ``[n]``, ``[n-m]``, ``[n-]`` and ``[-m]``.  Safety caps:
  each jump's upper bound is at most 10000 (an open ``[n-]`` jump is
  capped at 10000, unlike real YARA), at most 16 jumps per string, and
  the summed upper bounds are at most 20000.  At least one real byte
  token is required.
* Regex strings: a subset — literals, ``.``, ``*``, ``+``, ``?``,
  ``{n,m}`` (bounds <= 1000), character classes/ranges/negation,
  groups, alternation, escapes ``\d \D \w \W \s \S \xHH
  \n \r \t`` and escaped punctuation, and anchors ``^``/``$``
  meaning start/end of file.  Trailing flags ``i`` (nocase) and ``s``
  (dot matches newline) and the ``ascii``/``nocase`` modifiers are
  supported; ``wide`` regexes are not.  Safety caps (ReDoS guard):
  pattern length <= 512, patterns that can match the empty string are
  rejected, nested quantifiers (``(a+)+``) and quantified groups
  containing alternation (``(a|aa)+``) are rejected, and regex
  scanning is limited to the first 16 MiB of data.  This is a
  heuristic guard, not a proof of linear time.
* Conditions: ``$id`` references, ``and``/``or``/``not``, parentheses,
  ``any of them``, ``all of them``, ``N of them``, the same quantifiers
  over an explicit set (``2 of ($a, $b, $c)``), ``true``/``false``,
  ``filesize`` comparisons (``< <= > >= == !=``) against a byte count
  with an optional ``B``/``KB``/``MB`` suffix (1 KB = 1024 bytes),
  match counts (``#a > 2``; a bare ``#a`` means at least one match),
  and match positions (``$a at 0``, ``$a in (0..100)``,
  ``$a in (0..filesize)``).  Counts/positions are computed from the
  reported offsets, so the per-string match cap below also caps
  ``#a``.
* ``//`` and ``/* ... */`` comments.

NOT supported (raises :class:`YaraLiteError` naming the construct):
hex alternatives ``( AA | BB )`` and negation ``~``, regex lookaround/
backreferences/word-boundaries (``(?=…)``, ``\1``, ``\b``), string
modifiers other than the ones above (``fullword``, ``xor``,
``base64``, …), ``import``/modules (``pe.…``), offset values
(``@a``), ``for`` loops, ``matches``/``contains``, arithmetic, and
anonymous strings (``$ = "…"``).

Matching reports at most ``MAX_MATCHES_PER_STRING`` offsets per string
(overlapping matches included); the condition result is unaffected
except that ``#a`` counts are capped at that limit.
"""
from __future__ import annotations

import mmap
import re
from dataclasses import dataclass, field

from .scan import compile_pattern

MAX_MATCHES_PER_STRING = 1000
MAX_HEX_JUMP = 10000
MAX_HEX_JUMPS = 16
MAX_HEX_JUMP_TOTAL = 20000
MAX_REGEX_LENGTH = 512
MAX_REGEX_SCAN_BYTES = 16 * 1024 * 1024
MAX_TEXT_LENGTH = 8192
MAX_HEX_TOKENS = 4096
MAX_CONDITION_DEPTH = 100

_TEXT_MODIFIERS = ("ascii", "wide", "nocase")
_SECTIONS = ("meta", "strings", "condition")
_SIZE_SUFFIXES = {"B": 1, "KB": 1024, "MB": 1024 * 1024}


class YaraLiteError(ValueError):
    """Raised for malformed rules or constructs outside the subset."""


@dataclass
class StringDef:
    id: str                       # e.g. "$a"
    kind: str                     # "text", "hex" or "regex"
    value: str                    # decoded text, or normalised hex pattern
    modifiers: tuple = ()

    @property
    def nocase(self) -> bool:
        return "nocase" in self.modifiers

    def to_dict(self) -> dict:
        return {"id": self.id, "kind": self.kind, "value": self.value,
                "modifiers": list(self.modifiers)}


@dataclass
class Rule:
    name: str
    meta: dict = field(default_factory=dict)
    strings: dict = field(default_factory=dict)   # "$a" -> StringDef
    condition: str = ""                            # source text, best effort
    tags: tuple = ()
    private: bool = False
    global_: bool = False
    _ast: tuple | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict:
        return {"name": self.name, "meta": dict(self.meta),
                "tags": list(self.tags),
                "strings": {k: v.to_dict() for k, v in self.strings.items()},
                "condition": self.condition}



# --------------------------------------------------------------------------
# Regex-string subset: validation + translation to a Python bytes regex
# --------------------------------------------------------------------------

_REGEX_ESCAPES = set("dDwWsSnrt")


def _translate_regex(pattern: str, sid: str) -> bytes:
    """Validate the supported regex subset and translate to bytes-re.

    Raises YaraLiteError for anything outside the subset or past the
    safety caps described in the module docstring.
    """
    def err(msg):
        return YaraLiteError(f"regex string {sid}: {msg}")

    if not pattern:
        raise err("empty regex")
    if len(pattern) > MAX_REGEX_LENGTH:
        raise err(f"pattern longer than {MAX_REGEX_LENGTH} chars "
                  f"(safety cap)")
    out = bytearray()
    # Stack of [has_quantifier, has_alternation] per open group.
    groups: list[list[bool]] = []
    prev = "start"      # start | atom | quantifier | group_open | alternation
    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            nxt = pattern[i + 1:i + 2]
            if not nxt:
                raise err("trailing backslash")
            if nxt.isdigit():
                raise err(f"backreference \\{nxt} is not supported")
            if nxt in "bBAzZ":
                raise err(f"\\{nxt} is not supported in yara_lite regexes")
            if nxt == "x":
                digits = pattern[i + 2:i + 4]
                if len(digits) != 2 or not all(
                        c in "0123456789abcdefABCDEF" for c in digits):
                    raise err(r"invalid \x escape (want \xHH)")
                out += b"\\x" + digits.encode()
                i += 4
            elif nxt in _REGEX_ESCAPES:
                out += b"\\" + nxt.encode()
                i += 2
            elif not nxt.isalnum():
                out += b"\\" + nxt.encode("utf-8")
                i += 2
            else:
                raise err(f"unsupported escape \\{nxt}")
            prev = "atom"
            continue
        if ch == "[":
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                if pattern[j] == "\\":
                    esc = pattern[j + 1:j + 2]
                    if esc.isdigit() or esc in "bB":
                        raise err(f"unsupported escape \\{esc} in class")
                    j += 2
                else:
                    j += 1
            if j >= n:
                raise err("unterminated character class")
            body = pattern[i:j + 1]
            if body in ("[]", "[^]"):
                raise err("empty character class")
            for c in body:
                if ord(c) < 128:
                    out.append(ord(c))
                else:
                    out += "".join(f"\\x{b:02x}"
                                   for b in c.encode("utf-8")).encode()
            i = j + 1
            prev = "atom"
            continue
        if ch == "(":
            if pattern[i + 1:i + 2] == "?":
                raise err("group extensions (?...) / lookaround are not "
                          "supported")
            groups.append([False, False])
            out += b"(?:"
            i += 1
            prev = "group_open"
            continue
        if ch == ")":
            if not groups:
                raise err("unbalanced ')'")
            has_quant, has_alt = groups.pop()
            if groups:  # propagate so ((a+))+ is also caught
                groups[-1][0] = groups[-1][0] or has_quant
                groups[-1][1] = groups[-1][1] or has_alt
            out += b")"
            i += 1
            # Remember for a following quantifier.
            prev = ("group_quantified" if has_quant else
                    "group_alternation" if has_alt else "atom")
            continue
        if ch == "|":
            if groups:
                groups[-1][1] = True
            out += b"|"
            i += 1
            prev = "alternation"
            continue
        if ch in "*+?" or (ch == "{" and re.match(
                r"\{\d+(,\d*)?\}", pattern[i:])):
            if ch == "{":
                m = re.match(r"\{(\d+)(?:,(\d*))?\}", pattern[i:])
                lo = int(m.group(1))
                hi = lo if m.group(2) is None else (
                    int(m.group(2)) if m.group(2) else None)
                if hi is not None and hi < lo:
                    raise err(f"quantifier {{{lo},{hi}}} has max < min")
                if lo > 1000 or (hi is not None and hi > 1000):
                    raise err("quantifier bound over 1000 (safety cap)")
                token, width = m.group(), m.end()
            else:
                token, width = ch, 1
            if prev == "quantifier":
                if token == "?":
                    out += b"?"          # lazy marker, e.g. a+?
                    i += width
                    prev = "quantifier"
                    continue
                raise err("nested quantifiers are not supported "
                          "(ReDoS guard)")
            if prev in ("start", "group_open", "alternation"):
                raise err(f"quantifier {token!r} has nothing to repeat")
            if prev == "group_quantified":
                raise err("quantified group containing a quantifier, "
                          "e.g. (a+)+, is not supported (ReDoS guard)")
            if prev == "group_alternation":
                raise err("quantified group containing alternation, "
                          "e.g. (a|aa)+, is not supported (ReDoS guard)")
            if groups:
                groups[-1][0] = True
            out += token.encode()
            i += width
            prev = "quantifier"
            continue
        if ch == "^":
            out += b"\\A"
            i += 1
            prev = "atom"
            continue
        if ch == "$":
            out += b"\\Z"
            i += 1
            prev = "atom"
            continue
        if ch == ".":
            out += b"."
            i += 1
            prev = "atom"
            continue
        # Plain literal character.
        if ord(ch) < 128:
            out += re.escape(ch.encode())
        else:
            out += "".join(f"\\x{b:02x}"
                           for b in ch.encode("utf-8")).encode()
        i += 1
        prev = "atom"
    if groups:
        raise err("unbalanced '('")
    if prev == "alternation":
        raise err("trailing '|'")
    try:
        compiled = re.compile(bytes(out))
    except re.error as exc:
        raise err(f"invalid regex: {exc}") from exc
    if compiled.match(b""):
        raise err("regex can match the empty string; add a required "
                  "atom (safety cap)")
    return bytes(out)


# --------------------------------------------------------------------------
# Lexer
# --------------------------------------------------------------------------

@dataclass
class _Token:
    type: str    # IDENT STRING NUMBER REGEX STRING_ID COUNT_ID OFFSET_ID SYMBOL EOF
    value: object
    line: int
    start: int = 0
    end: int = 0


_ESCAPES = {'"': '"', "\\": "\\", "n": "\n", "r": "\r", "t": "\t"}
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NUMBER_RE = re.compile(r"0[xX][0-9A-Fa-f]+|\d+(?:\.\d+)?")
_HEX_JUMP_RE = re.compile(r"\[(\d*)-(\d*)\]|\[(\d+)\]")
_HEX_CHUNK_RE = re.compile(r"[0-9A-Fa-f?]+")


class _Lexer:
    def __init__(self, text: str):
        self.text = text
        self.pos = 0
        self.line = 1

    def _err(self, msg: str) -> YaraLiteError:
        return YaraLiteError(f"line {self.line}: {msg}")

    def _skip_space_and_comments(self) -> None:
        text, n = self.text, len(self.text)
        while self.pos < n:
            ch = text[self.pos]
            if ch in " \t\r":
                self.pos += 1
            elif ch == "\n":
                self.pos += 1
                self.line += 1
            elif text.startswith("//", self.pos):
                while self.pos < n and text[self.pos] != "\n":
                    self.pos += 1
            elif text.startswith("/*", self.pos):
                end = text.find("*/", self.pos + 2)
                if end == -1:
                    raise self._err("unterminated /* */ comment")
                self.line += text.count("\n", self.pos, end)
                self.pos = end + 2
            else:
                return

    def next_token(self) -> _Token:
        self._skip_space_and_comments()
        text, n, start, line = self.text, len(self.text), self.pos, self.line
        if self.pos >= n:
            return _Token("EOF", None, line, start, start)
        ch = text[self.pos]

        if ch == '"':
            return self._lex_string(start, line)
        if ch == "/":  # comments already skipped above -> regex literal
            self.pos += 1
            while self.pos < n and text[self.pos] != "/":
                if text[self.pos] == "\\":
                    self.pos += 1
                elif text[self.pos] == "\n":
                    raise self._err("unterminated regex string")
                self.pos += 1
            if self.pos >= n:
                raise self._err("unterminated regex string")
            self.pos += 1
            while self.pos < n and text[self.pos].isalpha():
                self.pos += 1
            return _Token("REGEX", text[start:self.pos], line, start, self.pos)
        if ch in "$#@":
            kind = {"$": "STRING_ID", "#": "COUNT_ID", "@": "OFFSET_ID"}[ch]
            self.pos += 1
            m = _IDENT_RE.match(text, self.pos)
            if not m:
                if ch == "$":
                    raise self._err("anonymous strings ($ = ...) are not "
                                    "supported; give the string an id like $a")
                raise self._err(f"expected an identifier after {ch!r}")
            self.pos = m.end()
            return _Token(kind, ch + m.group(), line, start, self.pos)
        if ch.isdigit():
            m = _NUMBER_RE.match(text, self.pos)
            raw = m.group()
            self.pos = m.end()
            if len(raw) > 32:
                raise self._err("number literal too long (safety cap)")
            value = int(raw, 16) if raw.lower().startswith("0x") else (
                float(raw) if "." in raw else int(raw))
            return _Token("NUMBER", value, line, start, self.pos)
        if ch.isalpha() or ch == "_":
            m = _IDENT_RE.match(text, self.pos)
            self.pos = m.end()
            return _Token("IDENT", m.group(), line, start, self.pos)
        two = text[self.pos:self.pos + 2]
        if two in ("<=", ">=", "==", "!="):
            self.pos += 2
            return _Token("SYMBOL", two, line, start, self.pos)
        self.pos += 1
        return _Token("SYMBOL", ch, line, start, self.pos)

    def _lex_string(self, start: int, line: int) -> _Token:
        text, n = self.text, len(self.text)
        self.pos += 1  # opening quote
        out = []
        while self.pos < n:
            ch = text[self.pos]
            if ch == '"':
                self.pos += 1
                return _Token("STRING", "".join(out), line, start, self.pos)
            if ch == "\n":
                raise self._err("unterminated string literal")
            if ch == "\\":
                nxt = text[self.pos + 1:self.pos + 2]
                if nxt in _ESCAPES:
                    out.append(_ESCAPES[nxt])
                    self.pos += 2
                elif nxt == "x":
                    digits = text[self.pos + 2:self.pos + 4]
                    if len(digits) != 2 or not all(
                            c in "0123456789abcdefABCDEF" for c in digits):
                        raise self._err(r"invalid \x escape (want \xHH)")
                    out.append(chr(int(digits, 16)))
                    self.pos += 4
                else:
                    raise self._err(f"unsupported escape \\{nxt} in string")
            else:
                out.append(ch)
                self.pos += 1
        raise self._err("unterminated string literal")

    def read_hex_block(self, rule_name: str, string_id: str) -> str:
        """Raw-read up to the closing '}' of a hex string (already past '{')."""
        end = self.text.find("}", self.pos)
        if end == -1:
            raise self._err(f"unterminated hex string {string_id} in rule "
                            f"{rule_name!r} (missing '}}')")
        raw = self.text[self.pos:end]
        self.line += raw.count("\n")
        self.pos = end + 1
        return raw


# --------------------------------------------------------------------------
# Parser
# --------------------------------------------------------------------------

class _Parser:
    def __init__(self, text: str):
        self.text = text
        self.lexer = _Lexer(text)
        self._buf: list[_Token] = []
        self._cond_depth = 0

    # -- token plumbing ----------------------------------------------------
    def _peek(self, ahead: int = 0) -> _Token:
        while len(self._buf) <= ahead:
            self._buf.append(self.lexer.next_token())
        return self._buf[ahead]

    def _next(self) -> _Token:
        tok = self._peek()
        del self._buf[0]
        return tok

    def _err(self, tok: _Token, msg: str) -> YaraLiteError:
        return YaraLiteError(f"line {tok.line}: {msg}")

    def _expect_symbol(self, sym: str, context: str) -> _Token:
        tok = self._next()
        if tok.type != "SYMBOL" or tok.value != sym:
            raise self._err(tok, f"expected {sym!r} {context}, got "
                                 f"{self._describe(tok)}")
        return tok

    @staticmethod
    def _describe(tok: _Token) -> str:
        return "end of input" if tok.type == "EOF" else repr(tok.value)

    # -- top level ---------------------------------------------------------
    def parse(self) -> list[Rule]:
        rules, seen = [], set()
        while self._peek().type != "EOF":
            rule = self._parse_rule()
            if rule.name in seen:
                raise YaraLiteError(f"duplicate rule name {rule.name!r}")
            seen.add(rule.name)
            rules.append(rule)
        return rules

    def _parse_rule(self) -> Rule:
        private = global_ = False
        tok = self._next()
        while tok.type == "IDENT" and tok.value in ("private", "global"):
            private = private or tok.value == "private"
            global_ = global_ or tok.value == "global"
            tok = self._next()
        if tok.type == "IDENT" and tok.value == "import":
            raise self._err(tok, "unsupported construct: 'import' / YARA "
                                 "modules are not supported by yara_lite")
        if tok.type != "IDENT" or tok.value != "rule":
            raise self._err(tok, f"expected 'rule', got {self._describe(tok)}")
        name_tok = self._next()
        if name_tok.type != "IDENT" or name_tok.value in _SECTIONS + (
                "rule", "and", "or", "not", "any", "all", "of", "them"):
            raise self._err(name_tok, f"expected a rule name, got "
                                      f"{self._describe(name_tok)}")
        rule = Rule(name=name_tok.value, private=private, global_=global_)
        if self._peek().type == "SYMBOL" and self._peek().value == ":":
            self._next()
            tags = []
            while self._peek().type == "IDENT":
                tags.append(self._next().value)
            if not tags:
                raise self._err(self._peek(), "expected at least one tag after ':'")
            rule.tags = tuple(tags)
        self._expect_symbol("{", f"to open rule {rule.name!r}")

        seen_sections: set[str] = set()
        section = None
        while True:
            tok = self._peek()
            if tok.type == "SYMBOL" and tok.value == "}":
                self._next()
                break
            if tok.type == "EOF":
                raise self._err(tok, f"unterminated rule {rule.name!r} (missing '}}')")
            if (tok.type == "IDENT" and tok.value in _SECTIONS
                    and self._peek(1).type == "SYMBOL"
                    and self._peek(1).value == ":"):
                if tok.value in seen_sections:
                    raise self._err(tok, f"duplicate {tok.value!r} section in "
                                         f"rule {rule.name!r}")
                seen_sections.add(tok.value)
                section = tok.value
                self._next()
                self._next()
                if section == "condition":
                    start = self._peek().start
                    rule._ast = self._parse_condition(rule)
                    end = self._peek().start
                    rule.condition = " ".join(self.text[start:end].split())
                continue
            if section is None:
                raise self._err(tok, f"expected a section (meta:/strings:/"
                                     f"condition:) in rule {rule.name!r}, got "
                                     f"{self._describe(tok)}")
            if section == "meta":
                self._parse_meta(rule)
            elif section == "strings":
                self._parse_string_def(rule)
            else:  # pragma: no cover - condition consumes up to '}'
                raise self._err(tok, f"unexpected {self._describe(tok)} after condition")

        if rule._ast is None:
            raise YaraLiteError(f"rule {rule.name!r} has no condition section")
        self._validate_condition(rule, rule._ast)
        return rule

    def _parse_meta(self, rule: Rule) -> None:
        key = self._next()
        if key.type != "IDENT":
            raise self._err(key, f"expected a meta key, got {self._describe(key)}")
        self._expect_symbol("=", f"after meta key {key.value!r}")
        val = self._next()
        if val.type == "STRING" or val.type == "NUMBER":
            rule.meta[key.value] = val.value
        elif val.type == "IDENT" and val.value in ("true", "false"):
            rule.meta[key.value] = val.value == "true"
        elif val.type == "SYMBOL" and val.value == "-":
            num = self._next()
            if num.type != "NUMBER":
                raise self._err(num, "expected a number after '-' in meta value")
            rule.meta[key.value] = -num.value
        else:
            raise self._err(val, f"unsupported meta value {self._describe(val)} "
                                 f"(want string, number, true or false)")

    def _parse_string_def(self, rule: Rule) -> None:
        id_tok = self._next()
        if id_tok.type != "STRING_ID":
            raise self._err(id_tok, f"expected a string id like $a, got "
                                    f"{self._describe(id_tok)}")
        sid = id_tok.value
        if sid in rule.strings:
            raise self._err(id_tok, f"duplicate string id {sid} in rule {rule.name!r}")
        self._expect_symbol("=", f"after {sid}")
        tok = self._next()
        if tok.type == "REGEX":
            raw = str(tok.value)
            close = raw.rfind("/")
            pattern, flags = raw[1:close], raw[close + 1:]
            mods = []
            for flag in flags:
                if flag == "i":
                    mods.append("nocase")
                elif flag == "s":
                    mods.append("dotall")
                else:
                    raise self._err(tok, f"unsupported regex flag {flag!r} "
                                         f"on {sid} (supported: i, s)")
            for mod in self._parse_modifiers(sid, ("ascii", "nocase")):
                if mod not in mods:
                    mods.append(mod)
            try:
                _translate_regex(pattern, sid)  # validate subset + caps
            except YaraLiteError as exc:
                raise self._err(tok, str(exc)) from exc
            rule.strings[sid] = StringDef(sid, "regex", pattern,
                                          tuple(mods))
            return
        if tok.type == "SYMBOL" and tok.value == "{":
            if self._buf:  # pragma: no cover - buffer holds only lookahead
                raise self._err(tok, "internal parser error")
            raw = self.lexer.read_hex_block(rule.name, sid)
            pattern = self._normalise_hex(raw, id_tok, sid)
            mods = self._parse_modifiers(sid)
            if mods:
                raise self._err(id_tok, f"modifiers {mods} are not supported "
                                        f"on hex string {sid}")
            rule.strings[sid] = StringDef(sid, "hex", pattern, ())
            return
        if tok.type != "STRING":
            raise self._err(tok, f"expected a text string or {{ hex }} for {sid}, "
                                 f"got {self._describe(tok)}")
        if tok.value == "":
            raise self._err(tok, f"empty text string for {sid}")
        if len(tok.value) > MAX_TEXT_LENGTH:
            raise self._err(tok, f"text string for {sid} longer than "
                                 f"{MAX_TEXT_LENGTH} chars (safety cap)")
        mods = self._parse_modifiers(sid)
        rule.strings[sid] = StringDef(sid, "text", tok.value, tuple(mods))

    def _parse_modifiers(self, sid: str,
                         allowed: tuple = _TEXT_MODIFIERS) -> list[str]:
        mods = []
        while self._peek().type == "IDENT":
            # A following section header (meta:/strings:/condition:) is not
            # a modifier.
            if (self._peek().value in _SECTIONS
                    and self._peek(1).type == "SYMBOL"
                    and self._peek(1).value == ":"):
                break
            tok = self._next()
            if tok.value not in allowed:
                raise self._err(tok, f"unsupported string modifier {tok.value!r} "
                                     f"on {sid} (supported: "
                                     f"{', '.join(allowed)})")
            if tok.value not in mods:
                mods.append(tok.value)
        return mods

    def _normalise_hex(self, raw: str, tok: _Token, sid: str) -> str:
        # Strip comments with a linear scan: the regex version
        # (/\*.*?\*/) backtracks quadratically over a block stuffed
        # with unterminated "/*" openers.
        out, i, n = [], 0, len(raw)
        while i < n:
            if raw.startswith("//", i):
                nl = raw.find("\n", i)
                i = n if nl < 0 else nl
                out.append(" ")
            elif raw.startswith("/*", i):
                end = raw.find("*/", i + 2)
                if end < 0:
                    raise self._err(tok, f"unterminated /* */ comment in {sid}")
                i = end + 2
                out.append(" ")
            else:
                out.append(raw[i])
                i += 1
        cleaned = "".join(out)
        for bad, what in (("(", "hex alternatives ( AA | BB )"),
                          ("|", "hex alternatives ( AA | BB )"),
                          ("~", "hex negation ~")):
            if bad in cleaned:
                raise self._err(tok, f"unsupported construct: {what} in {sid} "
                                     f"are not supported by yara_lite")
        tokens: list[str] = []
        jumps = jump_total = byte_tokens = 0
        i, n = 0, len(cleaned)
        while i < n:
            ch = cleaned[i]
            if ch.isspace():
                i += 1
                continue
            if ch == "[":
                m = _HEX_JUMP_RE.match(cleaned, i)
                if not m:
                    raise self._err(tok, f"invalid hex jump in {sid} "
                                         f"(want [n], [n-m], [n-] or [-m])")
                if any(len(g or "") > 6 for g in m.groups()):
                    raise self._err(tok, f"hex jump bound too large in {sid} "
                                         f"(cap {MAX_HEX_JUMP})")
                if m.group(3) is not None:
                    lo = hi = int(m.group(3))
                else:
                    lo = int(m.group(1)) if m.group(1) else 0
                    hi = int(m.group(2)) if m.group(2) else MAX_HEX_JUMP
                if hi < lo:
                    raise self._err(tok, f"hex jump [{lo}-{hi}] in {sid} "
                                         f"has max < min")
                if hi > MAX_HEX_JUMP:
                    raise self._err(tok, f"hex jump upper bound {hi} in "
                                         f"{sid} exceeds cap {MAX_HEX_JUMP}")
                jumps += 1
                jump_total += hi
                if jumps > MAX_HEX_JUMPS or jump_total > MAX_HEX_JUMP_TOTAL:
                    raise self._err(tok, f"too many/large hex jumps in "
                                         f"{sid} (caps: {MAX_HEX_JUMPS} "
                                         f"jumps, {MAX_HEX_JUMP_TOTAL} "
                                         f"total bytes)")
                tokens.append(f"[{lo}-{hi}]")
                i = m.end()
                continue
            m = _HEX_CHUNK_RE.match(cleaned, i)
            if not m:
                raise self._err(tok, f"invalid hex token {ch!r} in {sid} "
                                     f"(want hex bytes / ?? / ?F / F? / "
                                     f"[n-m] jumps)")
            chunk = m.group()
            if len(chunk) % 2:
                raise self._err(tok, f"invalid hex token {chunk!r} in {sid} "
                                     f"(want hex bytes / ?? / ?F / F?)")
            tokens.extend(chunk[j:j + 2].upper()
                          for j in range(0, len(chunk), 2))
            byte_tokens += len(chunk) // 2
            if byte_tokens > MAX_HEX_TOKENS:
                raise self._err(tok, f"hex string {sid} longer than "
                                     f"{MAX_HEX_TOKENS} bytes (safety cap)")
            i = m.end()
        if not tokens:
            raise self._err(tok, f"empty hex string for {sid}")
        if not byte_tokens:
            raise self._err(tok, f"hex string {sid} has only jumps; at "
                                 f"least one byte token is required")
        pattern = " ".join(tokens)
        try:
            _hex_regex(pattern)
        except (ValueError, re.error) as exc:  # pragma: no cover
            raise self._err(tok, str(exc)) from exc
        return pattern

    # -- condition ---------------------------------------------------------
    def _parse_condition(self, rule: Rule) -> tuple:
        return self._parse_or(rule)

    def _at_keyword(self, word: str) -> bool:
        tok = self._peek()
        return tok.type == "IDENT" and tok.value == word

    def _parse_or(self, rule: Rule) -> tuple:
        node = self._parse_and(rule)
        while self._at_keyword("or"):
            self._next()
            node = ("or", node, self._parse_and(rule))
        return node

    def _parse_and(self, rule: Rule) -> tuple:
        node = self._parse_unary(rule)
        while self._at_keyword("and"):
            self._next()
            node = ("and", node, self._parse_unary(rule))
        return node

    def _parse_unary(self, rule: Rule) -> tuple:
        if self._at_keyword("not"):
            tok = self._next()
            self._cond_depth += 1
            if self._cond_depth > MAX_CONDITION_DEPTH:
                raise self._err(tok, "condition nested too deeply "
                                     f"(max {MAX_CONDITION_DEPTH})")
            try:
                return ("not", self._parse_unary(rule))
            finally:
                self._cond_depth -= 1
        return self._parse_primary(rule)

    def _parse_primary(self, rule: Rule) -> tuple:
        tok = self._next()
        if tok.type == "SYMBOL" and tok.value == "(":
            self._cond_depth += 1
            if self._cond_depth > MAX_CONDITION_DEPTH:
                raise self._err(tok, "condition nested too deeply "
                                     f"(max {MAX_CONDITION_DEPTH})")
            try:
                node = self._parse_or(rule)
            finally:
                self._cond_depth -= 1
            self._expect_symbol(")", "to close parenthesised condition")
            return node
        if tok.type == "STRING_ID":
            nxt = self._peek()
            if nxt.type == "IDENT" and nxt.value == "at":
                self._next()
                return ("at", tok.value, self._parse_offset(tok))
            if nxt.type == "IDENT" and nxt.value == "in":
                self._next()
                return self._parse_in(tok)
            if nxt.type == "SYMBOL" and nxt.value == "*":
                raise self._err(nxt, "unsupported construct: wildcard string "
                                     "ids ($a*) are not supported by yara_lite")
            return ("str", tok.value)
        if tok.type == "COUNT_ID":
            sid = "$" + str(tok.value)[1:]
            nxt = self._peek()
            if nxt.type == "SYMBOL" and nxt.value in (
                    "<", "<=", ">", ">=", "==", "!="):
                self._next()
                num = self._next()
                if (num.type != "NUMBER"
                        or not isinstance(num.value, int)
                        or num.value < 0):
                    raise self._err(num, f"expected a non-negative integer "
                                         f"after '{tok.value} {nxt.value}', "
                                         f"got {self._describe(num)}")
                return ("count", sid, nxt.value, num.value)
            return ("count", sid, ">", 0)
        if tok.type == "OFFSET_ID":
            raise self._err(tok, f"unsupported construct: {tok.value} "
                                 f"(offset values) is not supported "
                                 f"by yara_lite")
        if tok.type == "NUMBER":
            if not isinstance(tok.value, int) or tok.value < 0:
                raise self._err(tok, "expected a non-negative integer before 'of'")
            return self._parse_of(rule, tok)
        if tok.type == "IDENT":
            if tok.value in ("true", "false"):
                return ("bool", tok.value == "true")
            if tok.value in ("any", "all"):
                return self._parse_of(rule, tok)
            if tok.value == "filesize":
                return self._parse_filesize(tok)
            if tok.value == "for":
                raise self._err(tok, "unsupported construct: 'for' loops are "
                                     "not supported by yara_lite")
            extra = ""
            if self._peek().type == "SYMBOL" and self._peek().value == ".":
                extra = " (module access)"
            raise self._err(tok, f"unsupported condition construct: "
                                 f"{tok.value!r}{extra} is not supported by "
                                 f"yara_lite")
        raise self._err(tok, f"unexpected {self._describe(tok)} in condition")

    def _parse_offset(self, id_tok: _Token) -> int:
        tok = self._next()
        if (tok.type != "NUMBER" or not isinstance(tok.value, int)
                or tok.value < 0):
            raise self._err(tok, f"expected a non-negative offset after "
                                 f"'{id_tok.value} at', got "
                                 f"{self._describe(tok)}")
        return tok.value

    def _parse_in(self, id_tok: _Token) -> tuple:
        paren = False
        if self._peek().type == "SYMBOL" and self._peek().value == "(":
            self._next()
            paren = True
        lo_tok = self._next()
        if (lo_tok.type != "NUMBER" or not isinstance(lo_tok.value, int)
                or lo_tok.value < 0):
            raise self._err(lo_tok, f"expected a range like (0..100) "
                                    f"after '{id_tok.value} in', got "
                                    f"{self._describe(lo_tok)}")
        for _ in range(2):
            dot = self._next()
            if dot.type != "SYMBOL" or dot.value != ".":
                raise self._err(dot, f"expected '..' in range after "
                                     f"'{id_tok.value} in', got "
                                     f"{self._describe(dot)}")
        hi_tok = self._next()
        if hi_tok.type == "IDENT" and hi_tok.value == "filesize":
            hi = None
        elif (hi_tok.type == "NUMBER"
              and isinstance(hi_tok.value, int) and hi_tok.value >= 0):
            hi = hi_tok.value
        else:
            raise self._err(hi_tok, f"expected an offset or 'filesize' "
                                    f"as range end after "
                                    f"'{id_tok.value} in', got "
                                    f"{self._describe(hi_tok)}")
        if hi is not None and hi < lo_tok.value:
            raise self._err(hi_tok, f"range ({lo_tok.value}..{hi}) after "
                                    f"'{id_tok.value} in' has end < start")
        if paren:
            self._expect_symbol(")", f"to close range after "
                                     f"'{id_tok.value} in'")
        return ("in", id_tok.value, lo_tok.value, hi)

    def _parse_of(self, rule: Rule, quant_tok: _Token) -> tuple:
        quant = quant_tok.value  # "any" | "all" | int
        if not self._at_keyword("of"):
            raise self._err(self._peek(), f"expected 'of' after "
                                          f"{quant_tok.value!r} in condition")
        self._next()
        if self._at_keyword("them"):
            self._next()
            return ("of", quant, None)
        tok = self._peek()
        if tok.type == "SYMBOL" and tok.value == "(":
            self._next()
            ids = []
            while True:
                id_tok = self._next()
                if id_tok.type != "STRING_ID":
                    raise self._err(id_tok, f"expected a string id in 'of (...)' "
                                            f"set, got {self._describe(id_tok)}")
                if (self._peek().type == "SYMBOL"
                        and self._peek().value == "*"):
                    raise self._err(self._peek(), "unsupported construct: "
                                                  "wildcard string ids ($a*) "
                                                  "are not supported by yara_lite")
                ids.append(id_tok.value)
                sep = self._next()
                if sep.type == "SYMBOL" and sep.value == ")":
                    break
                if not (sep.type == "SYMBOL" and sep.value == ","):
                    raise self._err(sep, f"expected ',' or ')' in 'of (...)' "
                                         f"set, got {self._describe(sep)}")
            return ("of", quant, tuple(ids))
        raise self._err(tok, f"expected 'them' or '($a, ...)' after "
                             f"'{quant} of', got {self._describe(tok)}")

    def _parse_filesize(self, tok: _Token) -> tuple:
        op = self._next()
        if op.type != "SYMBOL" or op.value not in ("<", "<=", ">", ">=", "==", "!="):
            raise self._err(op, f"expected a comparison after 'filesize', got "
                                f"{self._describe(op)}")
        num = self._next()
        if num.type != "NUMBER" or num.value < 0:
            raise self._err(num, f"expected a non-negative size after "
                                 f"'filesize {op.value}', got {self._describe(num)}")
        size = num.value
        nxt = self._peek()
        if nxt.type == "IDENT" and nxt.value.upper() in _SIZE_SUFFIXES:
            self._next()
            size = size * _SIZE_SUFFIXES[nxt.value.upper()]
        elif nxt.type == "IDENT" and nxt.value not in ("and", "or"):
            raise self._err(nxt, f"unsupported size suffix {nxt.value!r} "
                                 f"(supported: B, KB, MB)")
        return ("filesize", op.value, int(size))

    def _validate_condition(self, rule: Rule, node: tuple) -> None:
        # Iterative: a long and/or chain builds a deep left-leaning AST
        # that would overflow the recursion limit if walked recursively.
        stack = [node]
        while stack:
            node = stack.pop()
            kind = node[0]
            if kind in ("and", "or"):
                stack.extend((node[1], node[2]))
                continue
            if kind == "not":
                stack.append(node[1])
                continue
            self._validate_leaf(rule, node)

    def _validate_leaf(self, rule: Rule, node: tuple) -> None:
        kind = node[0]
        if kind in ("str", "at", "in", "count"):
            if node[1] not in rule.strings:
                raise YaraLiteError(f"rule {rule.name!r}: condition references "
                                    f"undefined string {node[1]}")
        elif kind == "of":
            ids = node[2]
            if ids is None:
                if not rule.strings:
                    raise YaraLiteError(f"rule {rule.name!r}: 'of them' but the "
                                        f"rule defines no strings")
            else:
                for sid in ids:
                    if sid not in rule.strings:
                        raise YaraLiteError(f"rule {rule.name!r}: condition "
                                            f"references undefined string {sid}")


def parse_yara_rules(text: str) -> list[Rule]:
    """Parse YARA-subset source text into a list of :class:`Rule`.

    Empty/whitespace/comment-only input returns ``[]``. Anything outside
    the documented subset raises :class:`YaraLiteError`.
    """
    if not isinstance(text, str):
        raise YaraLiteError(f"expected str rule text, got {type(text).__name__}")
    try:
        return _Parser(text).parse()
    except RecursionError as exc:  # defence in depth
        raise YaraLiteError("rule text nested too deeply") from exc


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------

def _text_regexes(sdef: StringDef) -> list[re.Pattern]:
    """Byte regexes (lookahead-wrapped for overlaps) for a text string."""
    mods = sdef.modifiers
    encodings = []
    if "ascii" in mods or "wide" not in mods:
        encodings.append("ascii")
    if "wide" in mods:
        encodings.append("wide")
    patterns = []
    for enc in encodings:
        if enc == "ascii":
            body = re.escape(sdef.value.encode("utf-8", "surrogatepass"))
            flags = re.IGNORECASE if sdef.nocase else 0
            patterns.append(re.compile(b"(?=(?:" + body + b"))",
                                       re.DOTALL | flags))
        else:
            parts = []
            for ch in sdef.value:
                variants = {ch}
                if sdef.nocase:
                    variants |= {ch.lower(), ch.upper()}
                alts = b"|".join(re.escape(v.encode("utf-16-le"))
                                  for v in sorted(variants))
                parts.append(b"(?:" + alts + b")" if len(variants) > 1 else alts)
            patterns.append(re.compile(b"(?=(?:" + b"".join(parts) + b"))",
                                       re.DOTALL))
    return patterns


def _hex_regex(pattern: str) -> re.Pattern:
    """Compile a normalised hex pattern (bytes/wildcards/jumps)."""
    parts = []
    for tok in pattern.split():
        m = re.fullmatch(r"\[(\d+)-(\d+)\]", tok)
        if m:
            parts.append(b".{%d,%d}" % (int(m.group(1)), int(m.group(2))))
        else:
            parts.append(compile_pattern(tok).pattern)
    if not parts:
        raise ValueError("empty hex pattern")
    return re.compile(b"".join(parts), re.DOTALL)


def _find_text_offsets(sdef: StringDef, data: bytes) -> list[int] | None:
    """Literal-search offsets, or None to fall back to regexes.

    A regex search for a long literal over partial-match data is
    quadratic; bytes.find is not.  Wide+nocase keeps the regex path
    (per-character case variants have no single needle).
    """
    mods = sdef.modifiers
    encodings = []
    if "ascii" in mods or "wide" not in mods:
        encodings.append("ascii")
    if "wide" in mods:
        encodings.append("wide")
    offsets: set[int] = set()
    for enc in encodings:
        if enc == "wide" and sdef.nocase:
            return None
        needle = sdef.value.encode(
            "utf-8" if enc == "ascii" else "utf-16-le", "surrogatepass")
        if not needle:
            return []
        haystack = data
        if sdef.nocase:  # ascii only here; bytes.lower is ASCII-only,
            needle = needle.lower()      # matching bytes-re IGNORECASE
            haystack = data.lower()
        start = 0
        while len(offsets) < MAX_MATCHES_PER_STRING:
            pos = haystack.find(needle, start)
            if pos < 0:
                break
            offsets.add(pos)
            start = pos + 1  # overlapping matches
    return sorted(offsets)[:MAX_MATCHES_PER_STRING]


def _find_offsets(sdef: StringDef, data: bytes) -> list[int]:
    if sdef.kind == "text":
        found = _find_text_offsets(sdef, data)
        if found is not None:
            return found
    if sdef.kind == "hex":
        if len(sdef.value.split()) > MAX_HEX_TOKENS + MAX_HEX_JUMPS:
            raise YaraLiteError(
                f"hex string {sdef.id} longer than {MAX_HEX_TOKENS} "
                "bytes (safety cap)")
        rx = _hex_regex(sdef.value)
        regexes = [re.compile(b"(?=(?:" + rx.pattern + b"))", re.DOTALL)]
    elif sdef.kind == "regex":
        flags = re.IGNORECASE if sdef.nocase else 0
        if "dotall" in sdef.modifiers:
            flags |= re.DOTALL
        body = _translate_regex(sdef.value, sdef.id)
        regexes = [re.compile(b"(?=(?:" + body + b"))", flags)]
        data = data[:MAX_REGEX_SCAN_BYTES]
    else:
        regexes = _text_regexes(sdef)
    offsets: set[int] = set()
    for rx in regexes:
        for m in rx.finditer(data):
            offsets.add(m.start())
            if len(offsets) >= MAX_MATCHES_PER_STRING:
                break
        if len(offsets) >= MAX_MATCHES_PER_STRING:
            break
    return sorted(offsets)[:MAX_MATCHES_PER_STRING]


def _eval(node: tuple, hits: dict, all_ids: list, filesize: int) -> bool:
    # Iterative post-order: long and/or chains build deep ASTs.
    stack: list[tuple[tuple, bool]] = [(node, False)]
    results: list[bool] = []
    while stack:
        node, expanded = stack.pop()
        kind = node[0]
        if kind in ("and", "or") and not expanded:
            stack.append((node, True))
            stack.append((node[1], False))
            stack.append((node[2], False))
            continue
        if kind == "not" and not expanded:
            stack.append((node, True))
            stack.append((node[1], False))
            continue
        if kind == "and":
            right, left = results.pop(), results.pop()
            results.append(left and right)
            continue
        if kind == "or":
            right, left = results.pop(), results.pop()
            results.append(left or right)
            continue
        if kind == "not":
            results.append(not results.pop())
            continue
        results.append(_eval_leaf(node, hits, all_ids, filesize))
    return results[0] if results else False


def _eval_leaf(node: tuple, hits: dict, all_ids: list, filesize: int) -> bool:
    kind = node[0]
    if kind == "bool":
        return bool(node[1])
    if kind == "str":
        return bool(hits.get(node[1]))
    if kind == "of":
        ids = all_ids if node[2] is None else list(node[2])
        count = sum(1 for sid in ids if hits.get(sid))
        quant = node[1]
        if quant == "any":
            return count >= 1
        if quant == "all":
            return count == len(ids) and len(ids) > 0
        return count >= quant
    if kind == "count":
        count = len(hits.get(node[1], []))
        op, num = node[2], node[3]
        return {"<": count < num, "<=": count <= num,
                ">": count > num, ">=": count >= num,
                "==": count == num, "!=": count != num}[op]
    if kind == "at":
        return node[2] in hits.get(node[1], [])
    if kind == "in":
        hi = filesize if node[3] is None else node[3]
        return any(node[2] <= off <= hi for off in hits.get(node[1], []))
    if kind == "filesize":
        op, size = node[1], node[2]
        return {"<": filesize < size, "<=": filesize <= size,
                ">": filesize > size, ">=": filesize >= size,
                "==": filesize == size, "!=": filesize != size}[op]
    raise YaraLiteError(f"unknown condition node {kind!r}")  # pragma: no cover


def match_rules(rules, data: bytes) -> list[dict]:
    """Match parsed *rules* (or raw rule text) against *data*.

    Returns one dict per rule::

        {"rule": name, "name": name, "matched": bool, "meta": {...},
         "tags": [...],
         "strings": {"$a": [offset, ...], ...},          # hits only
         "matched_strings": [{"id": "$a", "offsets": [...]}, ...]}
    """
    if isinstance(rules, str):
        rules = parse_yara_rules(rules)
    if data is None:
        data = b""
    if isinstance(data, (bytes, mmap.mmap)):
        pass  # bytes(data) below materialises an mmap exactly once
    else:
        try:
            data = memoryview(data).cast("B").tobytes()
        except (TypeError, ValueError):
            raise YaraLiteError(
                f"expected bytes data, got {type(data).__name__}") from None
    data = bytes(data)
    results = []
    for rule in rules or []:
        hits = {}
        for sid, sdef in rule.strings.items():
            offsets = _find_offsets(sdef, data)
            if offsets:
                hits[sid] = offsets
        if rule._ast is None:
            raise YaraLiteError(f"rule {rule.name!r} has no parsed condition; "
                                f"build rules with parse_yara_rules()")
        matched = _eval(rule._ast, hits, list(rule.strings), len(data))
        results.append({
            "rule": rule.name,
            "name": rule.name,
            "matched": matched,
            "meta": dict(rule.meta),
            "tags": list(rule.tags),
            "strings": hits,
            "matched_strings": [{"id": sid, "offsets": offsets}
                                for sid, offsets in hits.items()],
        })
    return results
