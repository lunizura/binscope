"""v0.3 integration: new formats/deep/analysis in info+report, new
subcommands (carve/fuzzy/functions/archive/completions/man), config
file, --quiet/--verbose, diff --html, mmap acceptance."""
import io
import json
import mmap
import zipfile

import pytest

from bintriage import __version__
from bintriage.analysis_v3 import ssdeep_hash
from bintriage.cli import load_config, main
from bintriage.extra import collect_deep, collect_extra, parse_extra_format
from bintriage.report import build_diff_report, build_report
from test_formats_extra import make_class, make_dex, make_pe as make_dotnet_pe
from test_formats_extra import make_wasm


@pytest.fixture(autouse=True)
def _isolated_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("BINTRIAGE_CONFIG", raising=False)
    # conftest disables config discovery; individual tests re-enable.
    monkeypatch.setenv("BINTRIAGE_NO_CONFIG", "1")


def _write(tmp_path, name, blob):
    path = tmp_path / name
    path.write_bytes(blob)
    return str(path)


def _zip_bytes(members=(("a.txt", b"hello world"), ("dir/b.bin", b"\x00" * 8))):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members:
            zf.writestr(name, data)
    return buf.getvalue()


def test_version_is_current():
    assert __version__ == "0.4.0"


# ------------------------------------------------------------------- info
def test_info_wasm_autodetect(tmp_path, capsys):
    path = _write(tmp_path, "mod.wasm", make_wasm())
    assert main(["--no-color", "info", path, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["format"] == "wasm"
    assert payload["format_extra"]["counts"]["exports"] >= 1
    assert payload["deep"] == {} and payload["dotnet"] is None
    assert payload["analysis"]["hashes"]["ssdeep"]
    assert main(["--no-color", "info", path]) == 0
    assert "WASM" in capsys.readouterr().out


def test_info_zip_and_java_and_dex(tmp_path, capsys):
    for name, blob, fmt in [("a.zip", _zip_bytes(), "zip"),
                            ("A.class", make_class(), "java-class"),
                            ("classes.dex", make_dex(), "dex")]:
        path = _write(tmp_path, name, blob)
        assert main(["info", path, "--json"]) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["format"] == fmt, name
        assert payload["format_extra"]["format"] == fmt


def test_info_dotnet_badge(tmp_path, capsys):
    path = _write(tmp_path, "app.exe", make_dotnet_pe(clr=True))
    assert main(["info", path, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["format"] == "pe"
    assert payload["dotnet"]["is_dotnet"] is True
    assert payload["format_extra"] is None
    assert main(["--no-color", "info", path]) == 0
    assert ".NET assembly" in capsys.readouterr().out


def test_info_pe_deep_and_analysis(tmp_path, pe_bytes, capsys):
    path = _write(tmp_path, "sample.exe", pe_bytes)
    assert main(["info", path, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["deep"]["format"] == "pe"
    assert "authenticode" in payload["deep"]
    assert payload["analysis"]["hashes"]["ssdeep"]
    assert payload["analysis"]["functions_heuristic"] is True
    assert payload["analysis"]["function_count"] >= 1


def test_info_elf_deep(tmp_path, elf_bytes, capsys):
    path = _write(tmp_path, "sample.elf", elf_bytes)
    assert main(["--no-color", "info", path]) == 0
    out = capsys.readouterr().out
    assert "ELF" in out and "ssdeep" in out


# ------------------------------------------------------------- subcommands
def test_archive_command(tmp_path, capsys):
    path = _write(tmp_path, "a.zip", _zip_bytes())
    assert main(["--no-color", "archive", path]) == 0
    out = capsys.readouterr().out
    assert "a.txt" in out and "listing only" in out
    assert main(["archive", path, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["member_count"] == 2
    plain = _write(tmp_path, "x.bin", b"not an archive")
    assert main(["archive", plain]) == 2
    assert "bintriage:" in capsys.readouterr().err


def test_carve_command(tmp_path, pe_bytes, capsys):
    blob = b"\x00" * 64 + _zip_bytes() + b"\xff" * 16 + pe_bytes
    path = _write(tmp_path, "fw.bin", blob)
    assert main(["carve", path, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    types = {e["type"] for e in payload["embedded"]}
    assert "zip" in types and "pe" in types
    plain = _write(tmp_path, "plain.bin", b"nothing embedded here")
    assert main(["carve", plain]) == 1


def test_fuzzy_one_and_two_files(tmp_path, pe_bytes, capsys):
    a = _write(tmp_path, "a.exe", pe_bytes)
    mutated = bytearray(pe_bytes)
    mutated[0x220] ^= 0xFF
    b = _write(tmp_path, "b.exe", bytes(mutated))
    assert main(["fuzzy", a, "--json"]) == 0
    one = json.loads(capsys.readouterr().out)
    assert one["ssdeep"] and one["tlsh_supported"] is False
    assert main(["--no-color", "fuzzy", a, b]) == 0
    assert "similarity" in capsys.readouterr().out
    assert main(["fuzzy", a, b, "--diff", "--json"]) == 0
    two = json.loads(capsys.readouterr().out)
    assert two["ssdeep_similarity"] >= 90
    assert two["function_diff"]["heuristic"] is True


def test_functions_command_labelled_heuristic(tmp_path, pe_bytes, capsys):
    path = _write(tmp_path, "sample.exe", pe_bytes)
    assert main(["--no-color", "functions", path]) == 0
    assert "heuristic" in capsys.readouterr().out
    assert main(["functions", path, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["heuristic"] is True and payload["count"] >= 1


def test_completions_and_man(capsys):
    for shell in ("bash", "zsh", "fish"):
        assert main(["completions", shell]) == 0
        out = capsys.readouterr().out
        assert "bintriage" in out and "carve" in out and "fuzzy" in out
    # --quiet must not suppress the script (it is the product).
    assert main(["--quiet", "completions", "bash"]) == 0
    assert "complete" in capsys.readouterr().out
    assert main(["completions", "bash", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["shell"] == "bash"
    assert main(["man"]) == 0
    page = capsys.readouterr().out
    assert ".TH BINTRIAGE 1" in page and "carve" in page
    assert "config.json" in page


def test_diff_html(tmp_path, pe_bytes, capsys):
    a = _write(tmp_path, "old.exe", pe_bytes)
    mutated = bytearray(pe_bytes)
    mutated[0x220] ^= 0xFF
    b = _write(tmp_path, "new.exe", bytes(mutated))
    out = tmp_path / "diff.html"
    assert main(["diff", a, b, "--html", str(out), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["html_report"] == str(out)
    assert payload["fuzzy"]["ssdeep_similarity"] >= 90
    html = out.read_text()
    assert "bintriage" in html and "Changed regions" in html
    assert "src=\"http" not in html and "href=\"http" not in html


def test_diff_report_escapes_names(pe_bytes):
    html = build_diff_report(pe_bytes, "<script>x</script>.exe",
                             pe_bytes, "b.exe",
                             {"similarity_percent": 100.0, "size_a": 1,
                              "size_b": 1, "changed_bytes": 0, "regions": [],
                              "sections": []})
    assert "<script>x</script>.exe" not in html
    assert "&lt;script&gt;" in html


def test_strings_encoded_and_hash_ssdeep(tmp_path, pe_bytes, capsys):
    import base64
    blob = b"prefix " + base64.b64encode(
        b"https://example.com/secret-path") + b" suffix"
    path = _write(tmp_path, "enc.bin", blob)
    assert main(["strings", path, "--encoded", "--json"]) == 0
    results = json.loads(capsys.readouterr().out)
    assert any("example.com" in s for r in results
               for s in r["decoded_strings"])
    exe = _write(tmp_path, "sample.exe", pe_bytes)
    assert main(["hash", exe, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ssdeep"] and payload["impfuzzy"]


def test_yara_v3_constructs_now_match(tmp_path, capsys):
    rules = tmp_path / "r.yar"
    rules.write_text(
        'rule demo { strings: $a = /h.llo/ $b = { 68 [0-4] 6F } '
        'condition: #a >= 1 and $b at 0 and $a in (0..100) }')
    target = _write(tmp_path, "t.bin", b"hello world hello")
    assert main(["yara", str(rules), target]) == 0
    assert "MATCH" in capsys.readouterr().out


# ---------------------------------------------------------- config / flags
def test_config_file_defaults(tmp_path, pe_bytes, capsys, monkeypatch):
    monkeypatch.delenv("BINTRIAGE_NO_CONFIG")
    cfg = tmp_path / ".bintriage.json"
    cfg.write_text(json.dumps(
        {"json": True, "limits": {"ssdeep_bytes": 10, "max_rows": 5}}))
    path = _write(tmp_path, "sample.exe", pe_bytes)
    assert main(["info", path]) == 0  # json comes from config
    payload = json.loads(capsys.readouterr().out)
    assert payload["analysis"]["hashes"]["ssdeep"] is None  # limit applied
    assert any("ssdeep skipped" in n for n in payload["analysis"]["notes"])


def test_config_explicit_and_invalid(tmp_path, pe_bytes, capsys):
    cfg = tmp_path / "cfg.json"
    cfg.write_text('{"quiet": true}')
    path = _write(tmp_path, "sample.exe", pe_bytes)
    assert main(["--config", str(cfg), "info", path]) == 0
    assert capsys.readouterr().out == ""
    cfg.write_text("{not json")
    assert main(["--config", str(cfg), "info", path]) == 2
    assert "invalid config" in capsys.readouterr().err
    with pytest.raises(ValueError):
        load_config(str(tmp_path / "missing.json"))


def test_quiet_and_verbose_positions(tmp_path, pe_bytes, capsys):
    path = _write(tmp_path, "sample.exe", pe_bytes)
    assert main(["info", path, "--quiet"]) == 0
    assert capsys.readouterr().out == ""
    assert main(["--verbose", "info", path]) == 0
    captured = capsys.readouterr()
    assert "command=info" in captured.err and "PE" in captured.out


# ------------------------------------------------------------------- report
def test_report_new_sections_wasm_zip(pe_bytes):
    html = build_report(make_wasm(), "mod.wasm")
    assert "WebAssembly module" in html and "Fuzzy hashes" in html
    evil = _zip_bytes((("<script>alert(1)</script>.txt", b"x"),))
    html = build_report(evil, "a.zip")
    assert "Archive (ZIP)" in html
    assert "<script>alert(1)</script>.txt" not in html
    assert "&lt;script&gt;" in html
    html = build_report(pe_bytes, "sample.exe")
    assert "deep dive (v0.3)" in html
    assert "Function candidates (heuristic)" in html


def test_report_dotnet_section():
    html = build_report(make_dotnet_pe(clr=True), "app.exe")
    assert ".NET assembly (CLR)" in html


# --------------------------------------------------------------------- mmap
def test_mmap_accepted_everywhere(tmp_path, pe_bytes, elf_bytes):
    for name, blob in [("a.exe", pe_bytes), ("a.elf", elf_bytes),
                       ("a.zip", _zip_bytes()), ("a.wasm", make_wasm())]:
        path = tmp_path / name
        path.write_bytes(blob)
        with open(path, "rb") as fh:
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            assert collect_extra(mm) == collect_extra(blob), name
            assert collect_deep(mm) == collect_deep(blob), name
            assert parse_extra_format(mm) == parse_extra_format(blob), name
            assert ssdeep_hash(mm) == ssdeep_hash(blob), name
            assert "bintriage" in build_report(mm, name), name
            mm.close()
