---
name: patch-diff
description: Diff two versions of a binary (game patch, DLL update) with bintriage to find what changed — similarity, changed regions, section/string/import deltas.
---

# Patch diffing with bintriage

Use when the user has old/new versions of a game binary, DLL or save format
and asks what changed, whether a mod still applies, or where to look first.
Requires `bintriage` (see binary-triage skill for install).

## Workflow

1. **Structural diff**:
   ```bash
   bintriage diff <old> <new> --json
   ```
   Key fields: `similarity_percent`, `size_delta`, `regions[]`
   (coalesced changed byte ranges), `sections[]` (per-section status and
   similarity), `strings_added/removed`, `imports_added/removed`.
   Exit code 0 = identical, 1 = different. `fuzzy.ssdeep_similarity`
   (0-100) is included when both files are under the summary cap.
   `bintriage diff <old> <new> --html diff.html` writes a shareable
   HTML diff report.

2. **Interpret**:
   - Similarity > 99% with a few small regions ⇒ targeted patch; the region
     offsets are where to look in a disassembler.
   - One section changed, others same ⇒ focus there; check that section's
     strings/imports deltas for feature hints.
   - Everything changed + size jump ⇒ rebuild/repack; byte diff is noise,
     compare `bintriage info --json` on both instead (imports, sections,
     capabilities).

3. **Follow up on new strings** — they often name new features/content:
   ```bash
   bintriage strings <new> --category url
   ```

4. **Fuzzy/function-level view** when the rebuild is large:
   ```bash
   bintriage fuzzy <old> <new> --json          # ssdeep + impfuzzy similarity
   bintriage fuzzy <old> <new> --diff --json   # heuristic function diff
   ```
   Function boundaries are prologue-heuristic; a heavily rewritten
   function shows as removed+added. Say so when reporting.

5. **Check mod signatures still match** in the new build:
   ```bash
   bintriage scan <new> -s signatures.json
   ```
   A signature that matched the old build but not the new one marks code
   that moved or changed — report its old offset and the nearest changed
   region.

## Reporting back

Lead with similarity % and size delta, then changed sections, then the
most meaningful string/import deltas. Give concrete offsets for follow-up.
Do not claim semantic understanding of changed code from byte diffs alone.
