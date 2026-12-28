# PyPI distribution name — availability and name-conflict audit

Checked **2026-12-28**. Decision made 2026-12-28: renamed to
**bintriage** (package, CLI, repository); `binscope` kept only as a
deprecated CLI alias. This file records the evidence.

## Method

For each candidate, both machine-readable PyPI endpoints were queried:

- JSON API: `https://pypi.org/pypi/<name>/json`
- Simple API: `https://pypi.org/simple/<name>/`
  (with `Accept: application/vnd.pypi.simple.v1+json`)

As a control, the same checks returned `200` for the existing `requests`
package and `404` for a nonsense name, so a `404` here means "no project
by that name is currently registered", not a broken endpoint. The
human-facing project pages were not used as evidence. Name conflicts
outside PyPI were checked by web search on the same date; sources are
cited inline.

## PyPI results (2026-12-28)

| Candidate | JSON API | Simple API | Status |
|---|---|---|---|
| `binscope` | 404 | 404 | not registered |
| `bintriage` | 404 | 404 | not registered |
| `bintriage-tool` | 404 | 404 | not registered |
| `binscope-triage` | 404 | 404 | not registered |
| `pybinscope` | 404 | 404 | not registered |
| `binscope-re` | 404 | 404 | not registered |
| `lunizura-binscope` | 404 | 404 | not registered |

All seven candidates were unregistered at check time. In particular,
plain `binscope` returned 404 on both APIs, contrary to an earlier
assumption that the name was already taken on PyPI — that assumption
was not reproduced. The problem with `binscope` is not PyPI
availability; it is the pre-existing name conflict below.

## Name conflict: Microsoft BinScope / BinSkim

`binscope` is already the name of a Microsoft binary-security tool in
the same problem domain as this project:

- Microsoft introduced the **BinScope Binary Analyzer** in 2009 as part
  of its Security Development Lifecycle (SDL) tooling; it analyzes
  binaries to validate compiler/linker security settings (e.g. `/GS`,
  SafeSEH, NX, ASLR) and related SDL requirements
  ([InfoWorld, 2009-09-16](https://www.infoworld.com/article/2269357/microsoft-offers-tools-for-secure-app-development-2.html)).
  BinScope checks were also part of the Windows App Certification Kit
  tests ([Microsoft Learn](https://learn.microsoft.com/he-il/windows/uwp/debug-test-perf/windows-app-certification-kit-tests)).
- Microsoft's current tool is **BinSkim**, an open-source binary
  scanner that validates compiler/linker settings and other
  security-relevant binary characteristics and emits SARIF. Microsoft
  Learn states plainly: "BinSkim replaces the former BinScope tool"
  ([Microsoft Learn: Use BinSkim to check binaries](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/binskim-check-binaries)).

So the exact name `BinScope` is taken in-domain by Microsoft, and its
successor BinSkim is the actively maintained tool people in binary
security will find first. Publishing this project as plain `binscope`
invites three concrete problems, none of which a PyPI 404 fixes:

1. **Search/discoverability** — "binscope" searches are dominated by
   Microsoft's tool and BinSkim; this project would be hard to find
   and easy to confuse with them.
2. **Implied affiliation / wrong expectations** — users could
   reasonably assume an SDL-style mitigation checker from Microsoft,
   which this tool is not.
3. **A second same-name Python tool already exists** — an unrelated
   zero-dependency Python "BinScope" was written up in July 2026
   claiming `pip install binscope`
   ([dev.to](https://dev.to/aman_sachan_126d19c4a2773/binscope-verify-ai-generated-binaries-are-actually-what-they-claim-3mlk)),
   even though PyPI still showed no `binscope` project on 2026-12-28.
   Whoever uploads first claims the PyPI name, so that claim could
   become real at any time.

This audit is not legal advice and no trademark search was done; the
point is practical confusion in the same niche, not a legal ruling.

### The rename candidates are not collision-free either

- `bintriage` is free on PyPI but has smaller same-domain prior art on
  the web: a Go binary-triage project (`Binject/bintriage`, via
  [pkg.go.dev](https://pkg.go.dev/github.com/Binject/bintriage/bt))
  and CIRCL's BinTriage collection of binary-triage projects
  ([circl.lu](https://www.circl.lu/projects/)). These are much smaller
  than Microsoft's footprint and have no PyPI presence, but the name
  is not unique.
- `bintriage-tool` is free on PyPI and the most distinctive of the
  checked names in search, at the cost of a clunky `-tool` suffix if
  it ever becomes the CLI/import name too.

## Caveats

- A 404 is **not a guarantee** the name can be registered. PyPI can still
  reject a first upload (for example reserved/blocked names or names too
  similar to an existing project), and availability can change at any
  moment — there is no reservation step, the first successful upload
  claims the name. Re-run these checks immediately before publishing.
- PyPI normalises names (case-insensitive; `-`, `_` and `.` are
  equivalent), so spelling variants of a candidate are not distinct
  fallbacks.
- TestPyPI is a separate index with its own namespace; a name being free
  on PyPI says nothing about TestPyPI, and vice versa.

## Recommendation: rename before first publish

**Rename to `bintriage` before the first PyPI publish / wider launch,
if the maintainer is willing.** Reasoning:

- The Microsoft BinScope/BinSkim collision is exact-name, same-domain,
  and backed by a large vendor plus an active successor; `bintriage`'s
  prior art is smaller, non-PyPI, and descriptive of what this tool
  actually does (binary triage).
- The cost of renaming is lowest right now: nothing is on PyPI yet, so
  no install base, no claimed name, and no published docs point at
  `pip install binscope`. After publishing, the name is effectively
  permanent. A full rename still touches the repository name, import
  package, CLI command, docs, and the
  `.github/actions/bintriage-triage` path — that is real work, but it
  is a one-time, pre-launch cost.
- `bintriage-tool` is the fallback if a `bintriage` upload is rejected
  or if maximum search distinctness matters more than brevity; as a
  distribution-only name it is fine, as a CLI name it is clunky.

**Keeping `binscope` is defensible** — the PyPI name is free, it
matches the repository, CLI, and import package, and Microsoft's
BinScope itself is discontinued in favour of BinSkim. If kept, add an
explicit disambiguation line to the README and PyPI description
("not affiliated with Microsoft BinScope/BinSkim"), and accept the
search confusion and the risk that the other Python BinScope claims
the PyPI name first.

**Not recommended:** renaming only the distribution (e.g.
`pip install bintriage` providing a `binscope` command). That keeps
the Microsoft confusion in the CLI/docs/search surface while adding
an install/import mismatch — the costs of both options, the benefits
of neither. (`binscope-triage` as distribution-only has the same
problem in milder form.)

Remaining candidates, for completeness: `pybinscope` (workable `py-`
prefix, says less, easy to mistype), `binscope-re` (`re` is ambiguous:
reverse engineering vs regular expressions vs Python's `re` module),
and `lunizura-binscope` (last resort; personal-namespace names look
like forks and hurt discoverability).

## Decision (made 2026-12-28)

Option A taken: renamed to `bintriage` before first publish.
`binscope` remains a deprecated CLI alias only.
