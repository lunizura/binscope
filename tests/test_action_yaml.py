"""Structural checks for the bintriage-triage composite action + demo pages.

bintriage has zero runtime dependencies and CI installs only pytest, so
these tests must not require PyYAML.  The always-on checks are
stdlib-only structural assertions on the YAML text; if PyYAML happens
to be installed, an extra test parses the file properly and checks the
decoded structure.
"""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ACTION = ROOT / ".github" / "actions" / "bintriage-triage" / "action.yml"
CI_DOCS = ROOT / "docs" / "ci-triage.md"
PYPI_DOCS = ROOT / "docs" / "pypi-name.md"
DEMO = ROOT / "docs" / "demo.html"
SAMPLE_REPORT = ROOT / "docs" / "assets" / "sample-report.html"


@pytest.fixture(scope="module")
def action_text():
    return ACTION.read_text(encoding="utf-8")


def _run_blocks(text):
    """Yield the dedented body of every `run: |` block scalar."""
    lines = text.splitlines()
    blocks, i = [], 0
    while i < len(lines):
        match = re.match(r"^(\s*)run:\s*\|-?\s*$", lines[i])
        if not match:
            i += 1
            continue
        indent = len(match.group(1))
        body, i = [], i + 1
        while i < len(lines) and (not lines[i].strip()
                                  or len(lines[i]) - len(lines[i].lstrip()) > indent):
            body.append(lines[i])
            i += 1
        blocks.append("\n".join(body))
    return blocks


def test_action_file_exists_with_top_level_keys(action_text):
    for key in ("name:", "description:", "inputs:", "outputs:", "runs:"):
        assert re.search(rf"^{key}", action_text, re.MULTILINE), key
    assert "using: composite" in action_text
    assert "\t" not in action_text  # YAML forbids tab indentation


def test_action_inputs_and_defaults(action_text):
    for name in ("files", "max-hints", "python-version",
                 "output-dir", "artifact-name"):
        assert re.search(rf"^  {re.escape(name)}:$", action_text, re.MULTILINE), name
    # files is the one required input; the gate is opt-in (empty default)
    # and python-version is quoted so 3.10-style values stay strings.
    assert re.search(r"^  files:\n(?:.*\n)*?    required: true$",
                     action_text, re.MULTILINE)
    assert 'default: ""' in action_text          # max-hints: report only
    assert 'default: "3.12"' in action_text      # python-version


def test_action_steps_cover_the_contract(action_text):
    assert "uses: actions/setup-python@v5" in action_text
    assert "uses: actions/upload-artifact@v4" in action_text
    assert "if: ${{ always() }}" in action_text          # artifact even on failure
    # Installs from the action's own repo checkout, not PyPI.
    assert "github.action_path" in action_text
    assert "pyproject.toml" in action_text
    assert "pip install" in action_text
    # Per-file JSON + HTML report, step summary, outputs, gate.
    assert '"info", "--json"' in action_text
    assert '"report"' in action_text
    assert "GITHUB_STEP_SUMMARY" in action_text
    assert "GITHUB_OUTPUT" in action_text
    assert "manifest.json" in action_text
    assert "hints-exceeded" in action_text
    assert "BINTRIAGE_NO_CONFIG" in action_text
    # Every run: step in a composite action must declare a shell.
    steps = re.findall(r"^    - name:.*$", action_text, re.MULTILINE)
    assert len(steps) >= 5
    assert action_text.count("shell: bash") == len(_run_blocks(action_text))


def test_inputs_are_not_interpolated_into_run_scripts(action_text):
    # Script-injection guard: inputs reach scripts via env:, never via
    # ${{ }} interpolation inside a run: block.
    for block in _run_blocks(action_text):
        assert "${{ inputs" not in block
        assert "${{ github.event" not in block
    assert "INPUT_FILES: ${{ inputs.files }}" in action_text
    assert "INPUT_MAX_HINTS: ${{ inputs.max-hints }}" in action_text


def test_every_python_invocation_is_isolated(action_text):
    # Import-shadowing guard: the consumer repo is the working
    # directory, so a bintriage.py / json.py in it must never be
    # importable by the action's own Python. Every invocation —
    # pip install, version check, triage script, and the per-file
    # bintriage subprocesses — must use `python -I` (isolated mode:
    # no cwd, PYTHONPATH/PYTHON*, or user site-packages on sys.path).
    run_text = "\n".join(_run_blocks(action_text))
    shell_pythons = re.findall(r"(?m)^\s*python\b.*$", run_text)
    assert len(shell_pythons) >= 3, shell_pythons
    for line in shell_pythons:
        assert line.strip().startswith("python -I "), line
    # No bare console-script call: it would bypass -I entirely.
    assert not re.search(r"(?m)^\s*bintriage\s", run_text)
    assert "python -I -m pip install" in run_text
    assert "python -I -m bintriage --version" in run_text
    # Both per-file subprocesses (info + report) are isolated too.
    subprocess_calls = re.findall(r"\[sys\.executable,([^\]]*)\]", run_text)
    assert len(subprocess_calls) == 2, subprocess_calls
    for args in subprocess_calls:
        assert args.strip().startswith('"-I", "-m", "bintriage"'), args


def test_no_baseline_input_until_compare_core_exists(action_text):
    # The baseline gate is designed in docs/ci-triage.md but must not
    # exist as a no-op input before bintriage has a compare core: an
    # accepted-but-ignored input would silently not gate.
    assert not re.search(r"^  baseline:$", action_text, re.MULTILINE)
    assert "INPUT_BASELINE" not in action_text
    assert "inputs.baseline" not in action_text
    text = CI_DOCS.read_text(encoding="utf-8")
    assert "no `baseline` input today" in text
    assert "not implemented yet" in text


def test_ci_docs_marketplace_upx_and_isolation_caveats():
    text = CI_DOCS.read_text(encoding="utf-8")
    # Nested action: usable by full path, not Marketplace-listed.
    assert "not listed on the GitHub Marketplace" in text
    assert "single `action.yml` at its root" in text
    # max-hints gate caveat with the intentional-UPX worked example.
    assert "UPX" in text
    assert "section name suggests packer: upx" in text
    # python -I hardening is documented, not just implemented.
    assert "python -I" in text
    assert "shadow" in text


def test_pypi_name_doc_records_microsoft_conflict_and_decision():
    text = PYPI_DOCS.read_text(encoding="utf-8")
    assert "2026-12-28" in text
    # Microsoft BinScope / BinSkim conflict, with citations.
    assert "Microsoft" in text and "BinScope" in text and "BinSkim" in text
    assert "BinSkim replaces the former BinScope" in text
    assert "learn.microsoft.com" in text
    # Rename candidates checked on PyPI the same day.
    for name in ("`bintriage`", "`bintriage-tool`", "`binscope`"):
        assert name in text, name
    # Recommendation is rename-vs-keep, and the call is the maintainer's.
    assert "rename" in text.lower() and "keep" in text.lower()
    assert "Decision (made 2026-12-28)" in text


def test_action_yaml_parses_when_pyyaml_available(action_text):
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(action_text)
    assert doc["runs"]["using"] == "composite"
    assert set(doc["inputs"]) == {"files", "max-hints", "python-version",
                                  "output-dir", "artifact-name"}
    assert doc["inputs"]["files"]["required"] is True
    assert doc["inputs"]["max-hints"]["default"] == ""
    assert doc["inputs"]["python-version"]["default"] == "3.12"
    assert set(doc["outputs"]) == {"report-dir", "file-count",
                                    "total-hints", "hints-exceeded"}
    for step in doc["runs"]["steps"]:
        assert "uses" in step or ("run" in step and "shell" in step), step
        if "run" in step:
            assert "${{ inputs" not in step["run"]


def test_ci_docs_have_example_workflow_and_inputs():
    text = CI_DOCS.read_text(encoding="utf-8")
    assert "uses: lunizura/bintriage/.github/actions/bintriage-triage@" in text
    assert "uses: actions/checkout@v4" in text
    for name in ("files", "max-hints", "python-version",
                 "output-dir", "artifact-name"):
        assert f"`{name}`" in text, name
    assert "permissions:" in text and "contents: read" in text


def test_demo_links_are_relative_and_targets_named():
    text = DEMO.read_text(encoding="utf-8")
    hrefs = re.findall(r'href="([^"]+)"', text)
    assert hrefs, "demo page must link somewhere"
    for href in hrefs:
        assert not href.startswith(("http://", "https://", "//", "/")), href
    for expected in ("assets/sample-report.html", "ci-triage.md",
                     "schema/bintriage-report-v1.schema.json",
                     "golden-corpus.md"):
        assert expected in hrefs, expected
    # Owned targets must exist; schema/golden pages are sibling deliverables.
    assert SAMPLE_REPORT.is_file()
    assert CI_DOCS.is_file()
    assert (DEMO.parent / "assets" / "terminal.png").is_file()


def test_sample_report_is_the_generated_synthetic_pe_report():
    text = SAMPLE_REPORT.read_text(encoding="utf-8")
    assert "bintriage report — sample.exe" in text
    assert "KERNEL32" in text
    assert "VirtualAllocEx" in text
    # Self-contained: no external scripts/stylesheets to fetch.
    assert not re.search(r'<script[^>]+src=', text)
    assert not re.search(r'<link[^>]+href="https?://', text)
