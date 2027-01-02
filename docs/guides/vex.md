---
title: Publish a VEX document
description: Emit OpenVEX from a scan so consumers of your SBOM know which vulnerabilities actually affect your product.
section: Guides
order: 45
---

# Publish a VEX document

An SBOM says what you ship. A scanner says which CVEs touch it. Neither answers the question your
customers are actually asking, which is **whether any of it matters**, so they ask by email, one
customer at a time, and someone on your side answers the same question from memory.

**VEX**. Vulnerability Exploitability eXchange, is that answer written once, in a form their tooling
applies without a human reading it.

```bash
draugr scan draugr.saga.yaml -o out/ --report vex     # out/openvex.json
```

Video: [Saga: writing your own VEX, and keeping a supplier's claim theirs](https://youtu.be/Bu2rFd5gC7Q) (1:28).

## What comes out

```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://openvex.dev/docs/draugr/ba9c2b93…",
  "author": "Acme Ltd <security@acme.example>",
  "timestamp": "2026-08-05T10:00:00Z",
  "version": 1,
  "tooling": "draugr/0.68.0",
  "statements": [
    {
      "vulnerability": { "name": "CVE-2018-18074" },
      "products": [ { "@id": "pkg:oci/acme/api@2.4.0" } ],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "status_notes": "expires 2026-12-31"
    }
  ]
}
```

## Where the statements come from

**Your exclusions, mostly.** A suppression in Draugr is not a delete. It keeps the reason and when
the acceptance lapses, because those are what an auditor asks for. They are also most of a VEX
statement, so a project that has been suppressing findings properly already has the document. The
expiry is published as `status_notes`.

| The finding | Becomes | Carrying |
|---|---|---|
| Nobody has triaged it | `under_investigation` |, |
| Suppressed, no `vex:` block | `affected` | your `reason` as the action statement |
| `vex: {status: not_affected}` | `not_affected` | the vocabulary term, or your `reason` as prose |
| `vex: {status: affected}` | `affected` | your `reason` as the action statement |
| `vex: {status: fixed}` | `fixed` |, |
| Excused by a supplier's claim | `under_investigation` | whose claim it is, in `status_notes` ([below](#in-the-document-you-publish)) |

Only vulnerabilities appear. A hardcoded secret and an open security group are real findings with
no CVE to be unaffected by, and listing them here would describe them as something they are not.

The document makes one statement per vulnerability, about the whole product, and publishes the least
favorable status any of its findings has. So `not_affected` on an exclusion with `paths` is published
as `under_investigation` while the vulnerability still counts in another file.

### Why a suppression is not automatically `not_affected`

Because a suppression does not say *why* in a way a machine can read. "Not reachable" and "we are
living with this until Q3" are both perfectly good reasons and they are opposite VEX statuses,
and the only thing separating them is English prose nobody promised was about reachability.

So Draugr publishes `affected` unless you say otherwise. Overstating your exposure costs a consumer
some wasted triage. Understating it tells a customer they are safe when they are not, in a signed
document, over your name. The default goes in the direction where being wrong is survivable.

To claim `not_affected`, say so:

```yaml
config:
  exclude:
    - rules: ["CVE-2018-18074"]
      reason: "The redirect path that leaks the header is never taken; we pin the host."
      expires: "2026-12-31"
      vex:
        status: not_affected
        justification: vulnerable_code_not_in_execute_path
```

## Name yourself and your product

```yaml
project: acme-api                                 # what you call this internally
release:
  version: "2.4.0"

config:
  vex:
    author: "Acme Ltd <security@acme.example>"   # who is making the claim
    product: "pkg:oci/acme/api"                  # what a consumer matches on
```

Both are optional. Both are worth setting for a document you publish, because the defaults
produce something valid rather than something useful.

### These are two different names for one product

`release` is **what you call this internally**. It names what Draugr is qualifying and heads your
report. `config.vex` is **how the outside world refers to it**.

They are rarely the same string, and the difference matters because of how VEX is consumed. A
statement is applied by **matching the product identifier** against what the consumer's own SBOM
calls the thing they are scanning. Your release is `acme-api 2.4.0`; their SBOM says
`pkg:oci/acme/api@2.4.0`, or a digest, or a CPE. Only you know which.

- **`author`**. Draugr knows a project name. It does not know your legal entity or how to reach
  you, and a consumer with a question about a claim you made needs somebody to ask. Unset, this
  falls back to `project`, which is a project rather than a party.
- **`product`**. Unset, this becomes `pkg:generic/<project>@<release.version>`, or
  `pkg:generic/<project>` where the descriptor gives no version, synthesized from your descriptor. The `pkg:generic/` prefix says so plainly. A descriptor naming no project
  produces no identifier at all rather than `pkg:generic/@2.4.0`, which matches nothing.

**Get `product` wrong and nothing happens, which is the problem.** A consumer cannot tell that a
statement was meant for it, so a mismatched identifier produces no error anywhere. The document is
read, understood, and applied to nothing. Check it against an SBOM a consumer actually holds before
you publish.

### Let the version track your release

A VEX statement is about a *version* of a product. `not_affected` in 2.3 says nothing about 2.4,
which means a product identifier that has gone stale is making a claim about the wrong artifact.

**Leave the version out and Draugr appends `release.version`:**

```yaml
project: acme-api
release: { version: "2.4.0" }
config:
  vex:
    product: "pkg:oci/acme/api"      # → pkg:oci/acme/api@2.4.0
```

Ship 2.5.0 and the identifier follows. Nothing to remember.

A version you write yourself is left exactly as given, because pinning to something immutable is
often what you want:

```yaml
    product: "pkg:oci/acme/api@sha256:0123…"
```

The cost of that escape hatch is worth knowing: **a literal version does not follow the release.**
Write `pkg:oci/acme/api@2.4.0`, ship 2.5.0, and the document keeps claiming 2.4.0. Quietly, because
it is still a perfectly valid document. Prefer the version-less form unless you are pinning to a
digest.

## Check that it works

Trivy and Grype both consume OpenVEX, so you can confirm a real reader agrees with you rather than
trusting that the JSON looks right:

```bash
trivy image acme/api:2.4.0 --vex out/openvex.json
```

The vulnerabilities you marked `not_affected` drop out of the results. If nothing changes, the
product identifier is the first thing to check. A mismatch there is silent by design, since a tool
cannot know whether a statement was meant for it.

## Keep it in version control

The `@id` is a digest of the author and the statements. It stays the same on every scan until one of
them changes, so a consumer caching by identifier fetches a new copy only when they do.

`timestamp` is the time of the scan, so it changes every time. After a scan, check whether anything
else changed in your committed `out/openvex.json`:

```bash
git diff -I '"timestamp"' -- out/openvex.json
```

If this prints nothing, discard the new timestamp with `git restore out/openvex.json`. Otherwise,
commit the file. A Draugr upgrade shows as a change to `tooling`.

## Reading somebody else's VEX

The other direction. A supplier ships a component and a document saying which of its CVEs do not
affect it; point at the document and their analysis is applied to your findings.

Video: [Saga VEX: apply a supplier's analysis, and keep it theirs](https://youtu.be/dUt3dp3Wpj0) (1:40).

The value is not that findings disappear. `config.exclude` already does that, but that the analysis
stays **theirs**. Retyping a supplier's `not_affected` into your own descriptor makes it
indistinguishable from a decision you made and are answerable for; read as a claim, the report says
who asserted it and when, and an auditor can ask them rather than you.

```yaml
components:
  - name: payments-api
    images:
      - image: registry.example.com/acme/api:1.4.0
    vex:
      - path: vendor/acme-api.openvex.json
```

Three kinds of source, exactly one per entry:

| | |
|---|---|
| `path` | A file on disk, resolved **relative to where Draugr runs**, not to the descriptor, and not to the repository. The same rule every other path in a descriptor follows. |
| `url` | Fetched over HTTPS each run. The report records the URL, when it was fetched and the digest of what came back. |
| `repository` | A document inside a git repository: `url`, an optional `ref`, and the `path` inside it. |

A repository source clones with whatever credentials git already has on the machine, an SSH key, a
credential helper, the header a CI checkout configured. Draugr holds no credentials of its own,
which is why a private supplier repository works and why no token belongs in this file.

```yaml
    vex:
      - repository:
          url:  https://github.com/acme/security
          ref:  v2026.08          # optional; the default branch otherwise
          path: vex/api.openvex.json
```

Pin the `ref` for a claim you gate on. A branch moves, and a supplier revising their analysis
would change what your gate accepts with nothing in your descriptor having changed. Either way the
report records the commit actually read, so a run can be reproduced after the fact.

### One document for a whole project

Inside one organization the supplier is usually another team, and their document covers everything
they ship. Say it once:

```yaml
config:
  vexSources:
    - url: https://platform.internal/vex/current.openvex.json
```

Scoping is still done by the document. Where a statement names a package, it covers only that one, so
a project-wide source widens which findings are *considered*.

A [fragment](../reference/saga-schema.md#fragments) cannot hold `config.vexSources`. A team publishing
one declares the source under `vex:` on the component it ships, where it applies to that component's
findings, and every project pulling that fragment picks it up without knowing where the document
lives. Use `url` or `repository` there rather than `path`: a fragment travels between repositories,
and a relative path resolved against whoever ran the scan is one that works on a laptop and misses in
CI.

### What a statement covers

A statement covers a finding when both of these match:

- **The vulnerability**: its `name` or one of its `aliases` is the id the finding is reported under.
  The finding's other ids are not compared, so a statement that names only a CVE does not cover a
  finding reported under a GHSA id.
- **The package**: the package URL in `@id`, or in `identifiers.purl` where `@id` is absent or is not a
  package URL. Where a product lists subcomponents, theirs are read and the product's is not. A
  product with no subcomponents is read as the package itself, so a statement that names only the
  supplier's image or application covers none of the libraries inside it. Ask the supplier to list
  the library under `subcomponents`.

Qualifiers such as `?arch=amd64` and subpaths are ignored. The name and version are compared as
written, capitals included: `pkg:pypi/Urllib3` does not cover `urllib3`.

| Package URL in the statement | Covers |
|---|---|
| `pkg:pypi/urllib3@1.24.1` | That version |
| `pkg:pypi/urllib3` | Every version, including ones released after the statement was made |
| `pkg:pypi/urllib3`, status `fixed` | Nothing. `fixed` says which versions hold the fix, so it needs one |
| None, such as a product named only by CPE | Nothing |
| The statement lists no products | Every package in the components its source applies to |
| The statement lists no products, status `fixed` | Nothing. It names no version that holds the fix |

A finding excused by a package URL with no version says so: `everyVersion` in `report.json`, and `VEX
(covers every version)` in the HTML report. Under **Unmatched**, a `fixed` statement with no version
or no products reads `a fixed statement needs a version`, an `@id` that is not a package URL, with none in
`identifiers.purl`, reads `not a package URL`, and a product with neither field reads `names no
package URL`.

### What a claim can and cannot do

**Only `not_affected` and `fixed` suppress.** A supplier telling you that you *are* affected is
worth reporting and must never be the reason a finding stops counting.

**Your own decision wins.** Where `config.exclude` already covers a finding, the local reason
stands. A supplier's claim is additional evidence, not an override, and the reason whose author you
can ask about is the more useful one to keep.

**Contradictions resolve toward exposure.** If two statements disagree about one finding, the one
conceding *more* exposure wins, whether it names the exact version or every version, under any of the
vulnerability's names. A statement naming the package beats one that lists no products. Believing the
safer of two contradictory claims is how a tool talks somebody into shipping something.

**Nothing is silent.** The console names what was excused and by whom:

```console
ACCEPTED
  VEX  1 finding excused
```

Under `--evidence`, with who asserted it:

```console
ACCEPTED
  VEX  1 finding excused · 1 asserted by Platform Team <platform@example.internal>
```

A statement that matched nothing gets a block of its own, because a document doing nothing looks
exactly like one that is working, and it is named by the vulnerability and package that did not line
up rather than counted. Compare it with the package and version on the finding: usually the statement
names another version, or spells the package differently.

```console
UNMATCHED
  VEX  CVE-2023-45803 · pkg:pypi/urllib3@1.26.17
```

Run without `--controls` or `--components` to check every statement. **Unmatched** lists a
statement only when everything it could match was scanned:

- a statement from a component's own source: that component, with every control it enables
- a statement from `config.vexSources`: every component

### What you are accepting

Naming a source is the opt-in. There is no separate trust setting, because pointing at a document is
the decision. What Draugr does is make that decision visible afterwards: every finding a claim
excused carries the author, the document and the date the claim was asserted, with the statement's
id and the document's digest ([Suppressions](../reference/report-schema.md#suppressions)), so a
year-old `not_affected` about a package that has moved on reads as old rather than as current.

Draugr does not judge whether a claim is true. It records whose it was.

### In the document you publish

A supplier's claim excuses the finding in your run, and your gate honors it. The VEX document you
write with `--report vex` is published over your name, though, and a consumer's tooling acts on a
statement's `status` without reading its notes. Repeating the supplier's `not_affected` there would
make it your claim.

So the statement for that vulnerability is `under_investigation`, which is what your project itself
knows, and `status_notes` says whose claim excused it:

```json
{
  "vulnerability": {"name": "CVE-2016-2781"},
  "status": "under_investigation",
  "status_notes": "Example Base Images asserts not_affected (vulnerable_code_not_in_execute_path) in vendor/base-image.openvex.json, 2026-03-01; not this project's analysis"
}
```

A reader who wants the supplier's analysis goes to the document the note names. To publish
`not_affected` as your own, make the decision yourself with a `vex:` block on an exclusion, which
wins over the supplier's claim.

## What this does not do yet

**Statements are about the product as a whole, not individual packages.** OpenVEX can narrow a
statement to a subcomponent, *this product, specifically its copy of `requests` 2.19.1*, which makes
matching work in both directions. Draugr does not emit that yet, because the package URL is not in
the SARIF a scanner returns; recovering it means cross-referencing findings against the generated
SBOM.

**OpenVEX only.** CycloneDX VEX and CSAF are the other two dialects, in both directions. OpenVEX is
standalone, so it works whether or not you generate an SBOM, and it is the one most readily
consumed. Reading a supplier's document *does* understand subcomponents, since that is the shape
most real documents take. The limitation above is about what Draugr writes, not what it reads.

## Related

- [`config.exclude`](../reference/saga-schema.md#configexclude), the suppressions these
  statements come from
- [`config.vex`](../reference/saga-schema.md#vex-configvex), author and product
- [SBOM generation](../reference/saga-schema.md#sbom-generation), the document VEX accompanies
- [Reports and publishers](reports-and-publishers.md), delivering it somewhere
