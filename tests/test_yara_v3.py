import pytest

from bintriage.yara_lite import YaraLiteError, match_rules, parse_yara_rules


def one(text, data):
    return match_rules(parse_yara_rules(text), data)[0]


# --------------------------------------------------------------- hex jumps

def test_hex_jump_range():
    text = r"rule R { strings: $a = { 4D 5A [0-4] 90 } condition: $a }"
    result = one(text, b"MZ\x01\x02\x90 xx MZ\x90 yy MZ" + b"\x00" * 5 + b"\x90")
    assert result["matched"]
    assert result["strings"]["$a"] == [0, 9]


def test_hex_jump_exact_count():
    text = r"rule R { strings: $a = { 4D 5A [2] 90 } condition: $a }"
    assert one(text, b"MZ\x01\x02\x90")["matched"]
    assert not one(text, b"MZ\x01\x90")["matched"]
    assert not one(text, b"MZ\x01\x02\x03\x90")["matched"]


def test_hex_jump_open_ended():
    text = r"rule R { strings: $a = { 4D 5A [2-] 90 } condition: $a }"
    assert one(text, b"MZ" + b"\x00" * 50 + b"\x90")["matched"]
    assert not one(text, b"MZ\x00\x90")["matched"]


def test_hex_jump_no_lower_bound():
    text = r"rule R { strings: $a = { 4D 5A [-3] 90 } condition: $a }"
    assert one(text, b"MZ\x90")["matched"]
    assert one(text, b"MZ\x00\x00\x00\x90")["matched"]
    assert not one(text, b"MZ\x00\x00\x00\x00\x90")["matched"]


def test_hex_jump_contiguous_no_spaces():
    text = r"rule R { strings: $a = {4D5A[0-2]90} condition: $a }"
    assert one(text, b"MZ\x01\x90")["strings"]["$a"] == [0]
    rule = parse_yara_rules(text)[0]
    assert rule.strings["$a"].value == "4D 5A [0-2] 90"


def test_hex_jump_with_wildcards():
    text = r"rule R { strings: $a = { 4D ?? [1-2] ?F } condition: $a }"
    assert one(text, b"M\x00\x11\x2f")["matched"]


def test_hex_jump_normalised_exact():
    rule = parse_yara_rules(
        r"rule R { strings: $a = { 4D [3] 5A } condition: $a }")[0]
    assert rule.strings["$a"].value == "4D [3-3] 5A"


@pytest.mark.parametrize("text,fragment", [
    (r"rule R { strings: $a = { 4D [4-2] 5A } condition: $a }", "max < min"),
    (r"rule R { strings: $a = { 4D [0-99999] 5A } condition: $a }", "cap"),
    (r"rule R { strings: $a = { [0-4] } condition: $a }", "only jumps"),
    (r"rule R { strings: $a = { 4D [x] 5A } condition: $a }", "invalid hex jump"),
    (r"rule R { strings: $a = { 4D [] 5A } condition: $a }", "invalid hex jump"),
])
def test_hex_jump_errors(text, fragment):
    with pytest.raises(YaraLiteError) as excinfo:
        parse_yara_rules(text)
    assert fragment in str(excinfo.value)


def test_hex_jump_total_cap():
    jumps = " ".join("[0-2000]" for _ in range(11))
    text = r"rule R { strings: $a = { 4D " + jumps + r" 5A } condition: $a }"
    with pytest.raises(YaraLiteError, match="caps"):
        parse_yara_rules(text)


# ------------------------------------------------------------------ #count

@pytest.mark.parametrize("cond,data,expected", [
    ("#a > 2", b"aaaa", True),      # overlapping: 3 matches
    ("#a > 3", b"aaaa", False),
    ("#a == 3", b"aaaa", True),
    ("#a != 3", b"aaaa", False),
    ("#a >= 3", b"aaaa", True),
    ("#a < 3", b"aaaa", False),
    ("#a <= 3", b"aaaa", True),
    ("#a == 0", b"zzzz", True),
    ("#a", b"aa", True),
    ("#a", b"zz", False),
])
def test_count_conditions(cond, data, expected):
    text = 'rule R { strings: $a = "aa" condition: %s }' % cond
    assert one(text, data)["matched"] is expected


def test_count_combined_with_boolean():
    text = ('rule R { strings: $a = "aa" $b = "zz" '
            'condition: #a >= 2 and not $b }')
    assert one(text, b"aaa")["matched"]
    assert not one(text, b"aaa zz")["matched"]


def test_count_undefined_string():
    with pytest.raises(YaraLiteError, match="undefined"):
        parse_yara_rules('rule R { strings: $a = "x" condition: #b > 1 }')


def test_count_bad_rhs():
    with pytest.raises(YaraLiteError, match="non-negative"):
        parse_yara_rules('rule R { strings: $a = "x" condition: #a > -1 }')


# ------------------------------------------------------------------- at/in

def test_at_offset():
    text = 'rule R { strings: $a = "MZ" condition: $a at 0 }'
    assert one(text, b"MZ....")["matched"]
    assert not one(text, b"..MZ..")["matched"]


def test_at_hex_offset():
    text = 'rule R { strings: $a = "MZ" condition: $a at 0x10 }'
    assert one(text, b"\x00" * 16 + b"MZ")["matched"]


def test_in_range():
    text = 'rule R { strings: $a = "MZ" condition: $a in (2..10) }'
    assert one(text, b"..MZ")["matched"]
    assert one(text, b"\x00" * 10 + b"MZ")["matched"]   # inclusive end
    assert not one(text, b"MZ")["matched"]
    assert not one(text, b"\x00" * 11 + b"MZ")["matched"]


def test_in_range_filesize():
    text = 'rule R { strings: $a = "MZ" condition: $a in (2..filesize) }'
    assert one(text, b".." + b"x" * 100 + b"MZ")["matched"]
    assert not one(text, b"MZ")["matched"]


def test_at_in_combined():
    text = ('rule R { strings: $a = "MZ" $b = "PE" '
            'condition: $a at 0 and $b in (0..100) }')
    assert one(text, b"MZ" + b"\x00" * 50 + b"PE")["matched"]
    assert not one(text, b"MZ" + b"\x00" * 200 + b"PE")["matched"]


@pytest.mark.parametrize("cond", [
    "$a at -1", "$a at x", "$a in (10..2)", "$a in (0..)", "$a in x",
])
def test_at_in_errors(cond):
    with pytest.raises(YaraLiteError):
        parse_yara_rules(
            'rule R { strings: $a = "x" condition: %s }' % cond)


def test_at_undefined_string():
    with pytest.raises(YaraLiteError, match="undefined"):
        parse_yara_rules('rule R { strings: $a = "x" condition: $b at 0 }')


# -------------------------------------------------------------------- regex

def test_regex_basic_quantifiers_and_class():
    text = r"rule R { strings: $a = /ab+c[0-9]/ condition: $a }"
    result = one(text, b"xxabbbc7yy abc3")
    assert result["strings"]["$a"] == [2, 11]
    assert parse_yara_rules(text)[0].strings["$a"].kind == "regex"


def test_regex_dot_and_star():
    text = r"rule R { strings: $a = /a.*z/ condition: $a }"
    assert one(text, b"xa123z")["matched"]
    assert not one(text, b"xa123")["matched"]


def test_regex_dot_excludes_newline_unless_s_flag():
    assert not one(r"rule R { strings: $a = /a.c/ condition: $a }",
                   b"a\nc")["matched"]
    assert one(r"rule R { strings: $a = /a.c/s condition: $a }",
               b"a\nc")["matched"]


def test_regex_optional_and_braces():
    assert one(r"rule R { strings: $a = /https?:\/\// condition: $a }",
               b"see https://x")["matched"]
    text = r"rule R { strings: $a = /a{2,4}b/ condition: $a }"
    assert one(text, b"aab")["matched"]
    assert not one(text, b"ab")["matched"]
    assert not one(text, b"aaaaab")["strings"].get("$a") == [0]


def test_regex_anchors_are_file_bounds():
    assert one(r"rule R { strings: $a = /^MZ/ condition: $a }",
               b"MZxx")["matched"]
    assert not one(r"rule R { strings: $a = /^MZ/ condition: $a }",
                   b"xMZ")["matched"]
    assert one(r"rule R { strings: $a = /end$/ condition: $a }",
               b"the end")["matched"]
    assert not one(r"rule R { strings: $a = /end$/ condition: $a }",
                   b"end of line")["matched"]


def test_regex_classes_negation_and_escapes():
    text = r"rule R { strings: $a = /[^0-9]\d\d/ condition: $a }"
    assert one(text, b"x42")["matched"]
    text = r"rule R { strings: $a = /\x4d\x5a\s\w+/ condition: $a }"
    assert one(text, b"MZ hello")["matched"]


def test_regex_group_alternation_unquantified():
    text = r"rule R { strings: $a = /(foo|bar)baz/ condition: $a }"
    assert one(text, b"xxbarbaz")["strings"]["$a"] == [2]
    assert one(text, b"foobaz")["matched"]


def test_regex_nocase_flag_and_modifier():
    assert one(r"rule R { strings: $a = /HELLO/i condition: $a }",
               b"say hello")["matched"]
    assert one(r"rule R { strings: $a = /HELLO/ nocase condition: $a }",
               b"say hello")["matched"]
    assert one(r"rule R { strings: $a = /HELLO/ ascii condition: $a }",
               b"HELLO")["matched"]


def test_regex_overlapping_offsets():
    text = r"rule R { strings: $a = /aa/ condition: $a }"
    assert one(text, b"aaaa")["strings"]["$a"] == [0, 1, 2]


@pytest.mark.parametrize("text,fragment", [
    (r"rule R { strings: $a = /(a+)+/ condition: $a }", "ReDoS"),
    (r"rule R { strings: $a = /((a+))+/ condition: $a }", "ReDoS"),
    (r"rule R { strings: $a = /(a|aa)+/ condition: $a }", "ReDoS"),
    (r"rule R { strings: $a = /a**/ condition: $a }", "nested"),
    (r"rule R { strings: $a = /a*/ condition: $a }", "empty"),
    (r"rule R { strings: $a = /(?=x)a/ condition: $a }", "lookaround"),
    (r"rule R { strings: $a = /(a)\1/ condition: $a }", "backreference"),
    (r"rule R { strings: $a = /\bword/ condition: $a }", r"\b"),
    (r"rule R { strings: $a = /[abc/ condition: $a }", "unterminated"),
    (r"rule R { strings: $a = /a{5,2}/ condition: $a }", "max < min"),
    (r"rule R { strings: $a = /a{0,5000}/ condition: $a }", "cap"),
    (r"rule R { strings: $a = /abc/x condition: $a }", "flag"),
    (r"rule R { strings: $a = /abc/ wide condition: $a }", "wide"),
    (r"rule R { strings: $a = /abc/ fullword condition: $a }", "fullword"),
])
def test_regex_rejections(text, fragment):
    with pytest.raises(YaraLiteError) as excinfo:
        parse_yara_rules(text)
    assert fragment in str(excinfo.value)


def test_regex_length_cap():
    text = "rule R { strings: $a = /" + "a" * 600 + "/ condition: $a }"
    with pytest.raises(YaraLiteError, match="cap"):
        parse_yara_rules(text)


# ------------------------------------------------------------------- mixed

def test_all_v3_features_together():
    text = r"""
    rule Combo {
        strings:
            $mz = { 4D 5A [0-8] 50 45 }
            $url = /https?:\/\/[a-z0-9.]+\.com/
            $marker = "marker"
        condition:
            $mz at 0 and $url in (0..4096) and #marker >= 2
    }"""
    data = (b"MZ" + b"\x00" * 4 + b"PE" + b" https://example.com "
            b"marker marker")
    assert one(text, data)["matched"]
    assert not one(text, data.replace(b"marker marker", b"marker"))["matched"]
