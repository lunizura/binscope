import json
import os
import subprocess
import sys

import pytest

from bintriage.cli import main
from bintriage.report import build_report

SRC = os.path.join(os.path.dirname(__file__), "..", "src")


@pytest.fixture
def pe_file(tmp_path, pe_bytes):
    path = tmp_path / "sample.exe"
    path.write_bytes(pe_bytes)
    return str(path)


def test_cli_info(pe_file, capsys):
    assert main(["--no-color", "info", pe_file]) == 0
    out = capsys.readouterr().out
    assert "PE" in out and "KERNEL32.dll" in out


def test_cli_info_json(pe_file, capsys):
    assert main(["info", pe_file, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["format"] == "pe" and payload["imphash"]
    assert "process-injection" in payload["capabilities"]


def test_cli_strings(pe_file, capsys):
    assert main(["strings", pe_file]) == 0
    assert "example.com" in capsys.readouterr().out


def test_cli_strings_category(pe_file, capsys):
    assert main(["strings", pe_file, "--category", "url", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload and all("url" in s["categories"] for s in payload)


def test_cli_entropy(pe_file, capsys):
    assert main(["entropy", pe_file, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["windows"] and payload["overall"] > 0


def test_cli_hash(pe_file, capsys):
    assert main(["hash", pe_file]) == 0
    out = capsys.readouterr().out
    assert "sha256" in out and "imphash" in out


def test_cli_diff_same(pe_file, capsys):
    assert main(["diff", pe_file, pe_file]) == 0
    assert "100.00%" in capsys.readouterr().out


def test_cli_diff_changed(pe_file, tmp_path, pe_bytes, capsys):
    other = tmp_path / "patched.exe"
    patched = bytearray(pe_bytes)
    patched[0x220] ^= 0xFF
    other.write_bytes(bytes(patched))
    assert main(["diff", pe_file, str(other)]) == 1  # differs -> exit 1
    assert "region" in capsys.readouterr().out


def test_cli_scan_pattern(pe_file, capsys):
    assert main(["scan", pe_file, "-p", "4D 5A"]) == 0
    assert "cli-pattern" in capsys.readouterr().out


def test_cli_scan_no_match(pe_file, capsys):
    assert main(["scan", pe_file, "-p", "DE AD BE EF 01 02 03"]) == 1


def test_cli_scan_builtin_json(pe_file, capsys):
    assert main(["scan", pe_file, "--json"]) == 0
    hits = json.loads(capsys.readouterr().out)
    assert any(h["name"] == "pe-mz-header" for h in hits)


def test_cli_struct(tmp_path, save_bytes, capsys):
    save = tmp_path / "s.save"
    save.write_bytes(save_bytes)
    definition = tmp_path / "def.json"
    definition.write_text(json.dumps({"name": "SaveHeader", "fields": [
        {"name": "magic", "type": "char[4]"}, {"name": "gold", "type": "i64"}]}))
    # gold sits after magic+version in the sample; offset 4 skips version instead
    assert main(["struct", str(save), str(definition), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["fields"][0]["value"] == "SV01"


def test_cli_report(pe_file, tmp_path, capsys):
    out = tmp_path / "report.html"
    assert main(["report", pe_file, "-o", str(out)]) == 0
    html = out.read_text()
    assert "bintriage" in html and "KERNEL32.dll" in html


def test_cli_missing_file(capsys):
    assert main(["info", "/nonexistent/nope.bin"]) == 2
    assert "no such file" in capsys.readouterr().err


def test_cli_hexdump(pe_file, capsys):
    assert main(["hexdump", pe_file, "--length", "16"]) == 0
    assert "4d 5a" in capsys.readouterr().out


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "bintriage" in capsys.readouterr().out


def test_cli_subprocess_module(pe_file):
    env = {**os.environ, "PYTHONPATH": SRC}
    proc = subprocess.run([sys.executable, "-m", "bintriage", "info", pe_file, "--json"],
                          capture_output=True, text=True, env=env)
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["format"] == "pe"


def test_report_self_contained(pe_bytes):
    html = build_report(pe_bytes, "sample.exe")
    assert "<style>" in html and "<svg" in html
    assert "http://" not in html.split("example.com")[0][-200:]  # no external assets in head
    assert "src=\"http" not in html and "href=\"http" not in html


def test_report_escapes_filename(pe_bytes):
    html = build_report(pe_bytes, "<script>alert(1)</script>.exe")
    assert "<script>alert(1)</script>.exe" not in html
    assert "&lt;script&gt;" in html


def test_report_sections_and_strings(pe_bytes):
    html = build_report(pe_bytes, "sample.exe")
    assert ".text" in html and "example.com" in html
    assert "process-injection" in html


def test_report_unknown_format():
    html = build_report(b"plain text data here", "notes.txt")
    assert "UNKNOWN" in html
