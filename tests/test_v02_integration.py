"""v0.2 integration: extra aggregation, CLI yara/xor/entropy-csv/strings-lang, report sections."""
import json

from bintriage import __version__
from bintriage.cli import main
from bintriage.extra import collect_extra
from bintriage.report import build_report


def test_version_is_current():
    assert __version__ == "0.4.0"


def test_collect_extra_unknown_and_malformed():
    assert collect_extra(b"not a binary at all") == {}
    assert collect_extra(b"MZ" + b"\x00" * 10)  # PE-shaped garbage: dict, no raise
    assert collect_extra(b"\x7fELF" + b"\x00" * 10)
    assert collect_extra(b"\xcf\xfa\xed\xfe" + b"\x00" * 10)


def test_cli_yara_match_and_no_match(tmp_path, capsys):
    rules = tmp_path / "r.yar"
    rules.write_text('rule demo { strings: $a = "hello" condition: $a and filesize < 1KB }')
    target = tmp_path / "t.bin"
    target.write_bytes(b"xx hello yy")
    assert main(["--no-color", "yara", str(rules), str(target)]) == 0
    assert "MATCH" in capsys.readouterr().out
    target.write_bytes(b"nothing here")
    assert main(["--no-color", "yara", str(rules), str(target), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)[0]["matched"] is False


def test_cli_yara_unsupported_is_clean_error(tmp_path, capsys):
    rules = tmp_path / "r.yar"
    rules.write_text('import "pe"\nrule demo { condition: true }')
    target = tmp_path / "t.bin"
    target.write_bytes(b"hello")
    assert main(["--no-color", "yara", str(rules), str(target)]) == 2
    assert "bintriage:" in capsys.readouterr().err


def test_cli_xor_finds_key(tmp_path, capsys):
    plain = (b"the quick brown fox jumps over the lazy dog and "
             b"this is a secret message for testing purposes only")
    target = tmp_path / "x.bin"
    target.write_bytes(bytes(b ^ 0x42 for b in plain))
    assert main(["--no-color", "xor", str(target), "--json"]) == 0
    results = json.loads(capsys.readouterr().out)
    assert results and results[0]["key"] == 0x42


def test_cli_entropy_csv(tmp_path, capsys):
    target = tmp_path / "e.bin"
    target.write_bytes(b"\x00" * 512 + bytes(range(256)) * 2)
    assert main(["--no-color", "entropy", str(target), "--window", "256", "--csv"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[0].startswith("offset") and len(lines) >= 3


def test_cli_strings_lang(tmp_path, capsys):
    target = tmp_path / "s.bin"
    target.write_bytes(b"hello world this is english text\x00https://example.com/path\x00")
    assert main(["--no-color", "strings", str(target), "--lang", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows and all("language" in r for r in rows)


def test_cli_info_has_extra(tmp_path, capsys):
    target = tmp_path / "u.bin"
    target.write_bytes(b"plain data, no format")
    assert main(["--no-color", "info", str(target), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["extra"] == {}


def test_report_unknown_format_still_builds():
    html = build_report(b"plain data", "x.bin")
    assert "bintriage" in html and "deep dive" not in html


def test_cli_info_real_elf(capsys):
    import os
    import pytest
    if not os.path.exists("/usr/bin/python3.12"):
        pytest.skip("no system ELF")
    assert main(["--no-color", "info", "/usr/bin/python3.12"]) == 0
    out = capsys.readouterr().out
    assert "build-id" in out and "symbols" in out
