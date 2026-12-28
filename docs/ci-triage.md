# bintriage in CI — the `bintriage-triage` GitHub Action

A composite GitHub Action that triages the binaries your build produces:
for every matched file it runs `bintriage info --json` and
`bintriage report`, writes a summary table to the job's step summary,
uploads the JSON + HTML reports as an artifact, and — only if you ask —
fails the job when a binary looks too packed/obfuscated.

bintriage only *parses* the files. Nothing is executed, and archives are
listed, never extracted, so it is safe to point at untrusted build
output. The action installs bintriage from its own repository checkout
(the ref you pin is the bintriage version you get — there is no PyPI
install step), and it runs with `BINTRIAGE_NO_CONFIG=1` so a
`.bintriage.json` in your repo cannot change CI output.

This is a **nested action**, referenced by its full path
(`lunizura/bintriage/.github/actions/bintriage-triage@<ref>`). It is
**not listed on the GitHub Marketplace** and will not appear in
Marketplace search: GitHub only lists an action when a public
repository contains a single `action.yml` at its root — actions in
sub-folders are usable by path but are not listed
([GitHub docs](https://github.com/github/docs/blob/main/content/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace.md)).
Listing it would require a separate repository with the metadata file
at the root; the `branding:` block in `action.yml` alone does not list
anything.

## Example workflow

```yaml
name: Binary triage

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # ... build your binaries here, e.g. into dist/ ...

      - name: Triage built binaries
        id: bintriage
        uses: lunizura/bintriage/.github/actions/bintriage-triage@main
        with:
          files: |
            dist/**/*.exe
            dist/**/*.dll
          # Optional gate: fail if any single file has more than
          # 3 packing/obfuscation hints. Omit to report only.
          max-hints: "3"

      - name: Show triage totals
        if: always()
        run: |
          echo "triaged: ${{ steps.bintriage.outputs.file-count }} file(s)"
          echo "total hints: ${{ steps.bintriage.outputs.total-hints }}"
          echo "reports: ${{ steps.bintriage.outputs.report-dir }}"
```

Pin the action to a commit SHA (or a release tag, once one exists)
instead of `@main` if you want reproducible CI — the pinned ref also
pins the bintriage version, since the action installs from that checkout.

Working inside this repository itself, use the local path instead:
`uses: ./.github/actions/bintriage-triage`.

## Inputs

| Input | Required | Default | Meaning |
| --- | --- | --- | --- |
| `files` | yes | — | Paths or glob patterns, one per line (comma-separated also works). Globs are recursive: `dist/**/*.dll` matches at any depth, including directly in `dist/`. A pattern that matches nothing **fails the step** — a typo must not silently skip triage. If one extension is legitimately absent on some matrix leg, use a single broader glob or condition the step. |
| `max-hints` | no | *(empty)* | Per-file gate: fail the job if any single file's `hints` list (from `bintriage info --json` — high-entropy executable sections, packer section names, suspiciously few imports, …) is longer than this. Empty means report only, never fail on hints. Must be a non-negative integer. Read the UPX caveat below before picking a number. |
| `python-version` | no | `"3.12"` | Passed to `actions/setup-python`. bintriage needs Python 3.10+. Quote it in YAML so `3.10` is not read as `3.1`. |
| `output-dir` | no | `bintriage-triage-reports` | Directory the reports are written to (plain path, no glob characters). |
| `artifact-name` | no | `bintriage-triage` | Name of the uploaded artifact. Change it when using the action more than once in a job. |

## Outputs

| Output | Meaning |
| --- | --- |
| `report-dir` | Directory containing the reports (same as `output-dir`). |
| `file-count` | Number of files successfully triaged. |
| `total-hints` | Hints summed over all triaged files. |
| `hints-exceeded` | `'true'` if a file exceeded `max-hints`, else `'false'`. |

## What you get

- **Step summary** — a table (file, format, size, entropy, hint count,
  SHA-256 prefix), the hint text for every file that has hints, and the
  gate verdict.
- **Artifact** (`bintriage-triage` by default) containing, per file,
  `NNN-<name>.json` (the full `info --json` payload, `schema_version:
  "1.0"` — see the [JSON Schema](schema/bintriage-report-v1.schema.json))
  and `NNN-<name>.html` (the self-contained HTML report, same as
  [`assets/sample-report.html`](assets/sample-report.html)), plus a
  `manifest.json` mapping each source file to its reports, hint count,
  hashes, and any errors. The artifact is uploaded even when the
  max-hints gate or a file error fails the job.
- **Failure behaviour** — the job fails if a pattern matches nothing, if
  bintriage errors on a file, if `max-hints` is not a non-negative
  integer, or if the max-hints gate trips. The gate runs *after* the
  artifact upload, so the evidence is always available.

Hints are heuristics, not a verdict: a legitimately packed or
protector-wrapped binary will trip a low threshold, and a clean hint
list does not prove a binary is safe. Start report-only, look at the
hint counts your normal build produces, then set `max-hints` a little
above that so a *change* (a new packer, a stripped import table, an
entropy jump) is what fails the build.

### `max-hints` caveat: intentional UPX packing

One packer stacks several hints on the same file, because each hint is
an independent check. A PE binary you deliberately packed with UPX can
collect, all at once:

- very high overall entropy (the compressed payload),
- a high-entropy executable section,
- `section name suggests packer: upx` (the `UPX0`/`UPX1` sections),
- only a handful of imported functions (the unpacking stub's imports).

That is already four hints from a completely legitimate build step, so
the `max-hints: "3"` in the example above would fail an intentional
UPX build on every run — the gate cannot tell "we packed this on
purpose" from "something packed this". If your pipeline packs with
UPX (or ASPack, Themida, etc.), either stay report-only, or set
`max-hints` above the count your packed artifacts normally produce
and accept that the gate then only catches *additional* change. The
reverse also holds: an unpacked malicious binary can have zero hints,
so passing the gate is not a safety verdict.

## Planned: a `baseline` input (not implemented yet)

There is **no `baseline` input today** — do not pass one; GitHub will
warn about the unexpected input and nothing will be compared. It is
documented here so the design is settled before it is built, and it
will only be added once bintriage has a compare core to back it (a
no-op input that silently does not gate would be worse than none).

Planned shape, for when the compare core exists:

```yaml
with:
  files: |
    dist/**/*.exe
  baseline: .github/bintriage-baseline.json   # planned, not yet accepted
```

- The baseline is a committed copy of a previous run's `manifest.json`
  (per-file hint count, hint text, and hashes), produced by a
  report-only run on a known-good build.
- The gate then fails only on *new or increased* hints relative to
  that baseline, instead of an absolute `max-hints` number — which is
  what an intentionally UPX-packed build actually wants: its four
  standing hints are in the baseline, and only a fifth, new hint
  fails.
- Open questions to settle with the compare core before shipping:
  what identifies a file across runs (path vs SHA-256 — hashes change
  every build, paths can be renamed), how added/removed files are
  treated, how hint-text wording changes between bintriage versions
  are handled, and the baseline update flow (who regenerates it, and
  how a reviewer sees that the baseline itself was not tampered with
  to silence a real change).

Until then, calibrated `max-hints` or report-only (above) are the
supported options.

## Notes

- The example runs on `ubuntu-latest`; the action itself is plain
  Python + bash and is expected to work on macOS and Windows runners
  too, but only Linux is exercised by this repo's own CI.
- Installing bintriage from the action checkout uses pip build isolation,
  so the runner needs network access to fetch the setuptools build
  backend (bintriage itself has zero runtime dependencies).
- Inputs are passed to the triage script through environment variables,
  never interpolated into a `run:` script, so file names or patterns
  cannot inject shell code.
- Every Python invocation in the action runs as `python -I` (isolated
  mode), including the pip install, the triage script, and the
  per-file `bintriage info` / `bintriage report` subprocesses. Isolated
  mode keeps the caller's working directory, `PYTHONPATH` and other
  `PYTHON*` environment variables, and the user site-packages off
  `sys.path`, so a `bintriage.py`, `json.py`, or similar file in the
  repository being triaged cannot shadow the installed bintriage or
  the standard library and execute in its place.
- The action needs no token permissions beyond checking out your repo;
  `permissions: contents: read` is enough.
