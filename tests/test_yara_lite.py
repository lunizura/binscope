import pytest

from bintriage.yara_lite import YaraLiteError, match_rules, parse_yara_rules

BASIC = """
rule Demo : tag1 tag2 {
    meta:
        author = "someone"
        version = 2
        flag = true
    strings:
        $a = "Hello"
        $b = "world"
    condition:
        $a and $b
}
"""


def one(text, data):
    return match_rules(parse_yara_rules(text), data)[0]


def test_parse_name_meta_tags_strings():
    rules = parse_yara_rules(BASIC)
    assert len(rules) == 1
    rule = rules[0]
    assert rule.name == "Demo"
    assert rule.tags == ("tag1", "tag2")
    assert rule.meta == {"author": "someone", "version": 2, "flag": True}
    assert rule.strings["$a"].kind == "text"
    assert rule.strings["$a"].value == "Hello"
    assert "and" in rule.condition


def test_parse_empty_and_comments_only():
    assert parse_yara_rules("") == []
    assert parse_yara_rules("// nothing\n/* here */\n") == []


def test_match_offsets():
    result = one(BASIC, b"xxHello yy world zz Hello")
    assert result["matched"] is True
    assert result["rule"] == "Demo"
    assert result["strings"]["$a"] == [2, 20]
    assert result["strings"]["$b"] == [11]
    assert {"id": "$a", "offsets": [2, 20]} in result["matched_strings"]


def test_no_match_still_reports_partial_hits():
    result = one(BASIC, b"only Hello here")
    assert result["matched"] is False
    assert result["strings"] == {"$a": [5]}


def test_overlapping_matches():
    result = one('rule R { strings: $a = "aa" condition: $a }', b"aaaa")
    assert result["strings"]["$a"] == [0, 1, 2]


def test_condition_or_not_parentheses():
    text = """
    rule R {
        strings:
            $a = "aaa"
            $b = "bbb"
            $c = "ccc"
        condition:
            ($a or $b) and not $c
    }"""
    assert one(text, b"bbb")["matched"]
    assert not one(text, b"aaa ccc")["matched"]
    assert not one(text, b"zzz")["matched"]


def test_condition_precedence_and_binds_tighter_than_or():
    text = """
    rule R {
        strings:
            $a = "aaa"
            $b = "bbb"
            $c = "ccc"
        condition:
            $a or $b and $c
    }"""
    assert one(text, b"aaa")["matched"]          # $a alone suffices
    assert not one(text, b"bbb")["matched"]      # $b needs $c too
    assert one(text, b"bbb ccc")["matched"]


def test_any_all_n_of_them():
    template = """
    rule R {
        strings:
            $a = "aaa"
            $b = "bbb"
            $c = "ccc"
        condition:
            %s
    }"""
    assert one(template % "any of them", b"bbb")["matched"]
    assert not one(template % "any of them", b"zzz")["matched"]
    assert one(template % "all of them", b"aaa bbb ccc")["matched"]
    assert not one(template % "all of them", b"aaa bbb")["matched"]
    assert one(template % "2 of them", b"aaa ccc")["matched"]
    assert not one(template % "2 of them", b"aaa")["matched"]
    assert one(template % "2 of ($a, $b)", b"aaa bbb")["matched"]
    assert not one(template % "2 of ($a, $b)", b"aaa ccc")["matched"]


def test_wide_and_nocase():
    text = """
    rule R {
        strings:
            $w = "Wide" wide
            $n = "MiXeD" nocase
            $wn = "Both" wide nocase
        condition:
            all of them
    }"""
    data = (b"Wide" + "Wide".encode("utf-16-le") + b" mixed "
            + "bOtH".encode("utf-16-le"))
    result = one(text, data)
    assert result["matched"]
    # wide must not match the plain ascii copy at offset 0
    assert result["strings"]["$w"] == [4]
    assert result["strings"]["$n"] == [13]


def test_ascii_and_wide_both_searched():
    text = 'rule R { strings: $a = "Hi" ascii wide condition: $a }'
    data = b"Hi" + "Hi".encode("utf-16-le")
    assert one(text, data)["strings"]["$a"] == [0, 2]


def test_hex_wildcards_and_nibbles():
    text = """
    rule R {
        strings:
            $mz = { 4D 5A ?? ?F F? }
        condition:
            $mz
    }"""
    result = one(text, b"\x00MZ\x90\x1f\xf3\x00MZ\x90\x1e\xf3")
    assert result["strings"]["$mz"] == [1]


def test_hex_contiguous_and_lowercase():
    text = "rule R { strings: $a = {4d5a} condition: $a }"
    assert one(text, b"MZ")["matched"]


def test_filesize_comparisons_and_suffixes():
    template = "rule R { condition: filesize %s }"
    assert one(template % "< 10", b"12345")["matched"]
    assert not one(template % "< 10", b"12345678901")["matched"]
    assert one(template % ">= 1KB", b"x" * 1024)["matched"]
    assert not one(template % "> 1KB", b"x" * 1024)["matched"]
    assert one(template % "< 2MB", b"x" * 2048)["matched"]
    assert one(template % "== 3", b"abc")["matched"]
    assert one(template % "!= 3", b"abcd")["matched"]


def test_filesize_combined_with_strings():
    text = """
    rule R {
        strings:
            $a = "marker"
        condition:
            $a and filesize < 100KB
    }"""
    assert one(text, b"marker")["matched"]
    assert not one(text, b"marker" + b"x" * (100 * 1024))["matched"]


def test_string_escapes():
    text = r'rule R { strings: $a = "a\"b\\c\x41\n" condition: $a }'
    assert one(text, b'a"b\\cA\n')["matched"]


def test_multiple_rules_and_match_from_raw_text():
    text = BASIC + '\nrule Other { strings: $x = "zzz" condition: $x }'
    results = match_rules(text, b"Hello world")
    assert [r["name"] for r in results] == ["Demo", "Other"]
    assert [r["matched"] for r in results] == [True, False]


def test_empty_data_and_no_rules():
    assert match_rules([], b"data") == []
    assert one(BASIC, b"")["matched"] is False
    assert one("rule R { condition: true }", b"")["matched"] is True


@pytest.mark.parametrize("text,fragment", [
    ('rule R { strings: $a = { ( 4D | 5A ) } condition: $a }', "alternatives"),
    ('import "hash"\nrule R { condition: true }', "import"),
    ('rule R { strings: $a = { 4D ~5A } condition: $a }', "negation"),
    ('rule R { strings: $a = "x" fullword condition: $a }', "fullword"),
    ('import "pe"\nrule R { condition: true }', "import"),
    ('rule R { strings: $a = "x" condition: for any i in (0..1) : ($a) }', "for"),
    ('rule R { condition: pe.number_of_sections > 1 }', "pe"),
    ('rule R { strings: $a = "x" condition: $a matches /x/ }', "matches"),
    ('rule R { strings: $ = "x" condition: true }', "anonymous"),
    ('rule R { strings: $a = "x" condition: $missing }', "undefined"),
    ('rule R { strings: $a = "x" $a = "y" condition: $a }', "duplicate"),
    ('rule R { strings: $a = "x" }', "no condition"),
    ('rule R { strings: $a = { ZZ } condition: $a }', "invalid hex"),
    ('rule R { condition: filesize < 10GB }', "suffix"),
    ('not a rule', "expected 'rule'"),
    ('rule R { strings: $a = "unterminated condition: $a }', "unterminated"),
])
def test_unsupported_and_malformed_raise_clear_error(text, fragment):
    with pytest.raises(YaraLiteError) as excinfo:
        parse_yara_rules(text)
    assert fragment in str(excinfo.value)
