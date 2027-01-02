---
title: Prioritization
description: How exposure, criticality, and severity combine into a P1–P4 priority band.
section: Core concepts
order: 30
---

# Prioritization

<!-- menu: Model · Matrices · Signals · Collisions · Context floor · Examples · Configuration · Components -->

## Model

A scan of a real project returns hundreds of findings, and their severity alone does not say which
to fix first. A **band**, P1 to P4, is the order in which to fix findings. Draugr reads it from two inputs: the
**tier** of the component a finding is in, from its declared `exposure` and `criticality`, and the
finding's **severity**. Severity starts as the scanner's rating, and **signals** from outside the
code move it before the band is read: KEV, EPSS and dependency health raise it, reachability lowers
it. The **context floor** moves the tier for a leaked credential.

Video: [Why Draugr ranks by priority, not severity alone](https://youtu.be/ggU66mT6FAY) (1:50).

This page follows one finding through each step, and so does
[Reducing the noise](reducing-the-noise.md). The **ledger CVE** is a CVSS 7.5 flaw in a Go module
that the `ledger` component depends on; `ledger` declares `exposure: internal` and
`criticality: critical`.

![The ledger CVE in four steps: rated high, raised to critical by KEV, tier C2 from ledger's declaration, band P1](../assets/prio-model.svg)

A finding's **ranked severity** is the scanner's rating held at the control's minimum severity and
then moved by every signal, the severity the report prints for the finding. The band is read from
it, the report prints it with the band and a mark naming the signal that moved it, and a severity
gate judges it, as [Verdict & gating](verdict-and-gating.md#verdict--exit-code) describes.
The scanner's rating is never rewritten; `report.json` and the SARIF carry it unchanged.

| band | act |
|---|---|
| <span class="dr-p1">P1</span> | now |
| <span class="dr-p2">P2</span> | this cycle |
| <span class="dr-p3">P3</span> | backlog |
| <span class="dr-p4">P4</span> | track |

The levers that act on a band, declaring a component, turning on a signal and `--min-priority`, are
in [Reducing the noise](reducing-the-noise.md#ranking). Which findings fail a build, and whether the
ledger CVE fails one, is the [Gate](reducing-the-noise.md#gate); how the verdict and exit code are
reached is in [Verdict & gating](verdict-and-gating.md).

## Matrices

The **tier**, C1 to C4, is how much a flaw on a component can matter, read from what the descriptor
declares about the component. Step 1 crosses `exposure` with `criticality` into the tier; step 2
crosses the tier with severity into the band. For the ledger CVE, `internal` and `critical` give C2,
and C2 with high gives P2.

![Exposure drawn as four rings from public to restricted, and criticality as three levels from critical to supporting](../assets/exposure-criticality.svg)

![The two matrices with the ledger CVE's cells ringed: C2 from internal and critical, then P2 at high or P1 at critical](../assets/prio-matrices.svg)

Both matrices are fixed in the code and read for every finding as it is ranked; nothing in them is
inferred at run time. Raising exposure, criticality or severity never lowers a band. P1 is kept
scarce: only a critical or high finding on one of the two most exposed tiers reaches it.

Declare the two fields in [`components`](../reference/saga-schema.md#components), or run
[`draugr classify`](../reference/cli.md#draugr-classify-sagayaml--directory) to be asked for them.

### Step 1, tier

| `exposure` | `critical` | `important` | `supporting` |
|---|---|---|---|
| `public` | C1 | C1 | C2 |
| `authenticated` | C1 | C2 | C3 |
| `internal` | C2 | C3 | C4 |
| `restricted` | C3 | C4 | C4 |

### Step 2, band

| tier | <span class="dr-crit">critical</span> | <span class="dr-high">high</span> | <span class="dr-med">medium</span> | <span class="dr-low">low</span> |
|---|---|---|---|---|
| C1 | <span class="dr-p1">P1</span> | <span class="dr-p1">P1</span> | <span class="dr-p2">P2</span> | <span class="dr-p3">P3</span> |
| C2 | <span class="dr-p1">P1</span> | <span class="dr-p2">P2</span> | <span class="dr-p2">P2</span> | <span class="dr-p3">P3</span> |
| C3 | <span class="dr-p2">P2</span> | <span class="dr-p3">P3</span> | <span class="dr-p3">P3</span> | <span class="dr-p4">P4</span> |
| C4 | <span class="dr-p2">P2</span> | <span class="dr-p3">P3</span> | <span class="dr-p4">P4</span> | <span class="dr-p4">P4</span> |

### Two meanings of critical

| field | describes | values | for the ledger CVE |
|---|---|---|---|
| `criticality` | the component: the business impact if it fails | `critical` · `important` · `supporting` | `ledger` is `critical` |
| `severity` | the flaw: the harm it could cause if exploited | `critical` · `high` · `medium` · `low` | the CVE is `high` |

Neither implies the other. A critical component carries low-severity findings, and a supporting one
can carry a critical flaw.

<a id="where-the-severity-in-step-2-comes-from"></a>

### Where severity comes from

The ledger CVE's high comes from its CVSS score, 7.5.

| the scanner reports | severity |
|---|---|
| CVSS 9.0 to 10.0 | <span class="dr-crit">critical</span> |
| CVSS 7.0 to 8.9 | <span class="dr-high">high</span> |
| CVSS 4.0 to 6.9 | <span class="dr-med">medium</span> |
| CVSS below 4.0 | <span class="dr-low">low</span> |
| a Semgrep rule's impact and likelihood | by the table in [`semgrep`](../../internal/scanners/semgrep.md#severity) |
| a value gosec's `G101` reports that is a path, a URL or a SQL statement | one level below gosec's rating, as [`gosec`](../../internal/scanners/gosec.md#values-that-are-not-credentials) lists |
| an imported file's own rating, from Bandit, gosec, CodeQL, Fortify, dependency-check or Snyk, or by the import's mapping | by the tables in [`sarif-import`](../../internal/scanners/sarif-import.md#each-tools-own-rating) |
| no score or rating: SARIF level `error` | <span class="dr-high">high</span> |
| SARIF level `warning` | <span class="dr-med">medium</span> |
| SARIF level `note` or `none` | <span class="dr-low">low</span> |

A Semgrep finding prints its rating beside it, `impact high · likelihood high`. A control may hold
its findings at a **minimum severity**: a `secrets` finding is never below `high`, whatever its
scanner called it. A severity the minimum raised is marked `↑ minimum`.

## Signals

A **signal** is a published statement about a flaw or a package that moves the finding's severity
one or more levels before the band is read. Each is off until it is turned on, and each names
itself on the finding it moved with a **mark**. On the ledger CVE, every raise reaches critical and
P1, and the lowering leaves P2 in place.

![The ledger CVE under each signal: four raise it to critical and P1, unreachable lowers it to medium with P2 held](../assets/prio-signals.svg)

Video: [The signals that move a finding up or down](https://youtu.be/Yh-AiEk5H8A) (1:49).

The table lists every mark a finding can carry, signals and other inputs alike.

| mark | means | moves severity | turned on by | applied |
|---|---|---|---|---|
| `↑ KEV` | the CVE is on CISA's Known Exploited Vulnerabilities catalog | to <span class="dr-crit">critical</span> | `config.exploitability.kev` | as the finding is ranked |
| `KEV listed` | the CVE is on the catalog, and the finding was critical already, as [Already critical](#already-critical) describes | nothing | `config.exploitability.kev` | as the finding is ranked |
| `↑ EPSS 0.62` | the EPSS score, printed to two places, is at or above `epssThreshold`, default 0.5 | up one level | `config.exploitability.epss` | as the finding is ranked |
| `↑ malicious` | the package is in the OSSF Malicious Packages Project | to <span class="dr-crit">critical</span> | `config.dependencyHealth.enabled` | after every scanner finishes |
| `↑ deprecated` | the publisher marked the version deprecated | up one level | `config.dependencyHealth.enabled` | after every scanner finishes |
| `↓ unreachable` | `govulncheck` found no call path to the flaw, or no program in the image containing it, Go only | down one level | `config.reachability.analyzers` | after every scanner finishes |
| `↓ not shipped` | no Go binary in the component's images, built from the finding's `go.mod`, installs its version | down one level | `ships: images` on the component | after every scanner finishes |
| `↓ pinned` | `.github/workflows/actions.lock` pins the action reference to a commit | holds the band at P3 | an `actions.lock` in the repository | as the finding is ranked |
| `↓ kernel headers` | a scanner matched a kernel advisory to a kernel headers package in an image, such as `linux-libc-dev`, through the kernel source it is built from | holds the band at P4 | always on, see [Kernel headers](#kernel-headers) | as the finding is ranked |
| `↓ unimportant to Debian` | Debian's security tracker rates the CVE unimportant for the image's Debian release, at the version of the source package installed | holds the band at P4 | `config.exploitability.debianTracker`, see [Flaws Debian rates unimportant](#flaws-debian-rates-unimportant) | as the finding is ranked |
| `↓ write access only` | a workflow shell injection whose step inserts only values people with write access to the repository set | holds the band at P4 | on by default, `config.controls.sast.semgrep.writeAccessInputs`, see [Write access only](#write-access-only) | as `semgrep` reports it |
| `↑ floor` | a leaked credential, ranked at C1 whatever its component declares | nothing; the tier moves | always on, see [Context floor](#context-floor) | as the finding is ranked |
| `↑ minimum` | a leaked credential, held at high whatever its scanner rated it | up to the control's minimum severity | always on, see [Where severity comes from](#where-severity-comes-from) | as the finding is ranked |
| `↩ history` | the finding describes a commit rather than the current tree, so its path may be gone | nothing | `history: true` under `config.secrets.gitleaks` | as `gitleaks` reports it |

A finding both floors moved is marked `↑ floor`. A finding a signal raised and an unreachable
verdict then lowered shows only the mark that decided its severity, `↓ unreachable`, and
`report.json` keeps the raise under `escalation`. A finding with no mark was ranked by exposure,
criticality and severity alone.

KEV and EPSS reach only findings that name a CVE, which is `sca`, `images` and an imported file that
names its findings by CVE or lists one beside the rule id, and **Signals** counts the imported
findings that name none. The CVE is read from the rule id, or, where the rule id holds none, from
the first CVE the finding lists as an alias, as Grype with `byCve: false` lists the CVE it relates
to a `GHSA-…` advisory. Such a row names the CVE beside its mark, `↑ KEV (CVE-2020-35669)`, and
`report.json` records it as the escalation's `cve`.

A finding that names no CVE at all, only a Go advisory id (`GO-…`) or a GitHub advisory id
(`GHSA-…`), is looked up in the Go vulnerability database, which lists each record's CVEs beside
its other ids. The lookup reads the copy `draugr feeds update govulndb` keeps in the feed cache,
and only when KEV or EPSS is read from the cache too. It gives the finding the CVEs of the one
record that names it. A finding whose ids lead to more than one record, to none, or to a record that
lists no CVE gets nothing. The
finding's `cveLookup` in `report.json` names the record, so a CVE Draugr looked up can be told from
one the scanner reported. With no current copy, nothing is looked up, and the Signals section
counts the findings KEV and EPSS could not check and names the command that fetches it.

Other ecosystems' advisories are read from OSV.dev, for each ecosystem a descriptor names in
[`config.exploitability.advisories`](../reference/saga-schema.md#configexploitability): a GitHub
advisory id on an npm package, a PyPI advisory, a RustSec advisory, and a Go flaw whose Go record
lists no CVE yet. The same rule applies, with one addition: a finding whose ids lead to two records
of the same flaw, as a RustSec advisory and its GitHub copy do, takes their CVE only where every
record that lists one agrees. The finding's `cveLookup` then names the record's source and license,
and Signals credits each source:

```text
CVE from OSV.dev for 2 findings: 1 from the GitHub Advisory Database (CC-BY-4.0), 1 from the RustSec Advisory Database (CC0-1.0)
```

Signals also counts the findings of an ecosystem left out, with the value that reads its
advisories, and the findings an ecosystem's advisories left without a CVE, whose records list none
or different ones:

```text
KEV and EPSS did not check 4 npm findings with an advisory id and no CVE. config.exploitability.advisories: [npm] looks up their CVEs.
```

The looked-up CVE also lets two scanners' copies of one flaw count once. A scanner that names a Go
flaw only by its GitHub advisory id, and another that names it only by its CVE, otherwise share no
id, and each copy counts. Where the record lists exactly one CVE, the copy keyed on it joins the
other, provided both are in the same component and repository or image, at the same package and
version. The flaw counts at the higher of the
two bands. Otherwise, correlation reads only the ids each scanner reported: a record listing two
CVEs, or listing one only as related, joins nothing.

Dependency health reaches only findings about a package. Absence never lowers a band: a CVE missing from KEV, a
low EPSS score and a package nobody has flagged rank as they would with no signal at all. Only
reachability lowers, and only from an analyzer that shows its method, as
[Reachability](#reachability) describes. Turning each signal on is the second lever in
[Reducing the noise](reducing-the-noise.md#ranking).

<a id="how-each-signal-is-produced"></a>

### Sources

| signal | produced by | refreshed | cannot tell you |
|---|---|---|---|
| KEV | CISA, on reliable evidence of exploitation in the wild | continuously | whether an attack will reach you |
| EPSS | FIRST, a model trained on observed exploitation | daily | whether a CVE with a low score is safe |
| malicious | the OSSF Malicious Packages Project, via deps.dev | as reports arrive | whether a package it has not seen is safe |
| deprecated | the package's publisher, via deps.dev | when the publisher acts | whether the flaw can fire in your code |
| unreachable | `govulncheck`'s call graph of your code and its dependencies | every scan | what the analysis could not see: reflection, dynamic dispatch, generated code |

How each source decides is on the learn pages: [EPSS & KEV](/learn/epss-and-kev/),
[dependency health](/learn/dependency-health/), [reachability](/learn/reachability/).

### Already critical

A signal that matches a finding already at critical raises nothing. CVE-2021-44228 scores 10.0 and
is on KEV; on `ledger` it is already critical and P1 before KEV is read. The listing still counts:

- the finding is marked `KEV listed` rather than `↑ KEV`, because its band did not move;
- `report.json` and the SARIF record the listing under `exploited`;
- the `SIGNALS` line counts it as listed and not raised, `2 findings listed · 1 raised`;
- it comes first in its band, as a finding and as the [action that clears it](what-to-fix-first.md#how-the-list-is-ordered);
- it still overrules an unreachable verdict.

EPSS, malicious and deprecated on a finding already at critical record nothing, and `SIGNALS`
counts only the findings they raised.

## Collisions

A **collision** is two signals matching one finding. Two rules settle it, both applied after every
scanner has finished, when the finding is ranked again.

![The ledger CVE with two signals at once: ties go to exploitability, KEV, EPSS and malicious overrule unreachable, deprecated yields](../assets/prio-collisions.svg)

**Two raises: the higher resulting severity wins.** Exploitability asks whether the flaw is being
used; dependency health asks whether the package should be depended on at all. Neither is the
stronger claim, so the result decides and the mark names the signal that produced it. A tie goes to
exploitability, the statement about this specific flaw. On the ledger CVE every raise ends at
critical, so every pair of raises is a tie.

**A raise against an unreachable verdict: it depends on what the raise claims.** An unreachable
verdict says analysis found no route today, on one revision; reflection, dynamic dispatch and code
generation defeat a call graph, and the route appears the day somebody writes the call. So the
verdict lowers severity one level and never removes the finding, and a signal saying the flaw is
dangerous now overrules it.

| signal | against `↓ unreachable` | because |
|---|---|---|
| KEV | ↑ overrules | somebody is exploiting it; a missed route is the expensive mistake |
| EPSS | ↑ overrules | the same question, answered by prediction |
| malicious | ↑ overrules | a hostile package is a problem whichever function anybody calls |
| deprecated | ↓ yields | it says who maintains the package, not whether this flaw can fire |

A deprecated package with a flaw nothing reaches still ranks down. The deprecation is an argument
for replacing the dependency, and `report.json` carries it either way. A KEV listing overrules even
where it raised nothing; EPSS and malicious overrule only where they raised the finding.

<a id="some-findings-are-not-bounded-by-the-component"></a>

## Context floor

The **context floor** is a tier a control ranks its findings at, whatever the component declares.
The `secrets` control declares C1, so a leaked credential ranks as it would on a public, critical
component. It is always on, has no key, applies as each finding is ranked, and leaves severity
unchanged. It does not touch the ledger CVE; a leaked token on `ledger` shows the difference.

![On ledger, the ledger CVE ranks at C2 and lands in P2, while a leaked token ranks at C1 under the context floor and lands in P1](../assets/prio-floor.svg)

Exposure and criticality bound a dependency CVE: a vulnerable library reachable from the internet is
a different problem from the same library in a batch job. They do not bound a credential. It is
valid wherever it is valid, a cloud account, a registry, an artifact store, and git history is
often readable by more people than the service is reachable by, so `internal` can understate who
can obtain it.

With the minimum severity at `high`, C1 puts every leaked credential in P1, the band the default
[gate](reducing-the-noise.md#gate) fails on. The floor sets a tier rather
than a band so severity stays the scanner's and the minimum severity's answer: a critical credential
and a high one keep separate rows.

The report states that the floor applied, with the reason rather than the mechanism, so a band that
does not follow from the component's classification can still be reconstructed:

```
  P1  high      github-pat · github-pat has detected secret for file cfg.txt.
      ↑ floor · scanner gitleaks · fix rotate the credential
      cfg.txt:1 · a leaked credential is high priority wherever it is found
```

A false positive goes in [`config.exclude`](reducing-the-noise.md#removal), where it stays in the
report marked accepted, with your reason. A control that declares no floor is ranked by the
matrices alone.

## Kernel headers

A **kernel headers package** in an image, such as Debian's `linux-libc-dev`, holds the Linux
kernel's header files, which programs are compiled against, and none of the kernel's code. It is
built from the kernel's source package, `linux`, and a distribution lists kernel advisories against
that source package, so a scanner that matches an installed package through its source matches the
headers package to every kernel advisory. A container runs on its host's kernel, not on one from
the image, so none of those flaws is in the image.

`images` ranks each such match P4, whichever scanner found it. It is always on, has no key, applies
as each finding is ranked, and holds the band whatever raised the severity, KEV included, since the
exploited code is the kernel's. The finding stays listed and counted, so the advisory is still there
to read:

```
  P4  high      CVE-2019-19449
      kernel: mounting a crafted f2fs filesystem image can lead to slab-out-of-bounds read access…
      ↓ kernel headers · scanner trivy · linux-libc-dev 6.12.122-1 · fix no upgrade published
      library/golang · kernel headers: no kernel code in this package
      linux-libc-dev matched through linux, the kernel source it is built from
```

The packages are the ones Grype's own rules for kernel headers name, `linux-libc-dev`,
`linux-headers-*` and `linux-kbuild-*` built from a `linux*` source, and RPM's `kernel-headers`
built from `kernel`. A match on the headers package's own name, rather than through the kernel
source, keeps its band.

- **Trivy** names the source package each installed package is built from, and a finding on a
  headers package built from the kernel's source is marked, on Debian, Ubuntu and Red Hat images
  alike.
- **Grype** ignores a match through the kernel by default and lists it as ignored in its JSON report.
  Draugr reports it counted, with the mark, as it reports Trivy's copy.

`SIGNALS` counts them, as `kernel headers  3 findings at P4`, and `report.json` marks each with
`aside: kernel-headers` and the `priorityCap` that held it. The upgrade that clears only these
findings is P4 work, ranked by the scanner's rating and never by KEV or EPSS.

## Flaws Debian rates unimportant

A distribution often builds a package without the part a CVE is about, or with a setting that keeps
the flaw out of reach. Debian's security tracker records that per release: an urgency of
`unimportant` means, in Debian's words, "the problem does not affect the Debian binary package(s)",
such as "a vulnerable source file, which is not built". Trivy reports the rating as low and Grype as
negligible, and Draugr ranks both by the CVE's score, so without the tracker the finding is ranked as
if the flaw were in the package.

With `config.exploitability.debianTracker` set, `images` holds such a finding at P4 when all of
these hold:

- the package comes from a Debian image, named `pkg:deb/debian/…`, and the image's release, such as
  Debian 13, is one the tracker covers;
- the tracker rates the finding's CVE `unimportant` for that release, against the source package the
  installed package is built from, such as `openssh` for `openssh-client`;
- the source version installed is one the tracker lists for that release, so a rating made for a
  different build never lowers this one;
- Debian's security-support list for the release does not mark the source package `limited` or
  `non-supported`, as it does `binutils` and every `golang-*` package in Debian 13. Debian may rate a
  flaw in such a package unimportant because it does not fix them at all, which says nothing about
  whether the flaw is there.

It holds the band whatever raised the severity, KEV and EPSS included, since both describe builds
that hold the flaw and Debian's statement is about its own. The finding stays listed and counted,
marked `↓ unimportant to Debian`, with `Debian rates it unimportant for trixie` under its row. The
HTML report links that line to the tracker's page for the CVE,
`https://security-tracker.debian.org/tracker/CVE-…`, where Debian's reasoning is kept, and
`report.json` and SARIF carry the rating and the page as `distroStatement`, beside the `priorityCap`
that held the band.

Ubuntu and every other distribution keep their bands, as does a Debian finding the tracker does not
rate unimportant for the release, or rates so for a different version.

The tracker is read the way KEV is, from a file, the cache or the network, and `draugr feeds update
debian-tracker` fetches it with the security-support list of each release it covers, from
`security-tracker.debian.org` and `salsa.debian.org`. A copy older than `maxAge`, none at all, or
one a run under `--offline` cannot fetch lowers nothing, and `SIGNALS` says the tracker was not
read and why. Doubt never lowers a finding.

## Write access only

Semgrep's `run-shell-injection` rule reports a GitHub Actions `run:` step that inserts a `${{ }}`
expression into its shell script, because a value such as a pull request's title can carry shell
commands. The rule matches the expression, not who sets its value. When only people with write
access to the repository set every value a step inserts, an injection through it needs that access,
and anyone with it can already change the workflow itself.

`sast` ranks such a finding P4 and marks it `↓ write access only`. Draugr reads the workflow from the
same checkout Semgrep scanned and lowers the finding only when all of these hold:

- Every expression in the flagged step's `run:` block is `github.event_name`, `github.ref_type`,
  `inputs.<name>` or `github.event.inputs.<name>`, or joins them to quoted strings, numbers,
  `true`, `false` or `null` with `||` and `&&`, as `inputs.channel || 'dev'` does. GitHub sets the
  first two from a fixed list of values, and its `||` and `&&` give one of their operands, so the
  step inserts one of those values or a value the workflow's author wrote. A function, a comparison
  or an index keeps the band.
- An input comes from a workflow dispatched by hand (`workflow_dispatch`), which needs write access,
  or from a reusable workflow (`workflow_call`) where every caller in the repository's
  `.github/workflows` passes a value that meets these same rules, read up to four callers deep.
  A reusable workflow with no caller in the repository keeps its band.
- No workflow in the repository dispatches workflows, through `gh workflow run`,
  `createWorkflowDispatch` or a `/dispatches` endpoint, and none is triggered by
  `repository_dispatch`. GitHub runs a dispatched workflow even when a run's `GITHUB_TOKEN` sent the
  dispatch, so a workflow a pull request starts could choose the inputs.

Any other expression, such as `github.head_ref`, `env.*` or `steps.*`, a workflow that does not
parse, a caller Draugr cannot account for, or a flagged line outside a `run:` block keeps the band
the severity gives.

```
  P4  high      yaml.github-actions.security.run-shell-injection.run-shell-injection
      Using variable interpolation `${{...}}` with `github` context data in a `run:` step could…
      ↓ write access only · scanner semgrep · fix change the code
      .github/workflows/release.yml:13 · values set only with write access
      only people with write access set github.event_name, inputs.version
```

`SIGNALS` counts them, as `write access only  1 finding at P4`. `report.json` marks each with
`aside: write-access`, the `priorityCap` that held it and the values under `writeAccess.values`, and
records why every other finding of the rule kept its band under `writeAccess.notLowered`. To keep
these findings at their band, set the scanner's `writeAccessInputs` to `report`:

```yaml
config:
  controls:
    sast:
      semgrep:
        writeAccessInputs: report
```

## Examples

Every step of a run acts on the ledger CVE at a fixed phase. With KEV on and the CVE listed, it ends
in P1 and fails the default gate.

![The ledger CVE through each phase of a run with KEV on, from the feeds being read to a later diff](../assets/prio-run.svg)

### The ledger CVE

Each row is the ledger CVE, rated high, on `ledger`, classified `internal` / `critical`, tier C2:

| signals | ranked severity | band |
|---|---|---|
| none | <span class="dr-high">high</span> | <span class="dr-p2">P2</span> |
| on KEV | <span class="dr-crit">critical</span> | <span class="dr-p1">P1</span> `↑ KEV` |
| EPSS 0.62, threshold 0.5 | <span class="dr-crit">critical</span> | <span class="dr-p1">P1</span> `↑ EPSS 0.62` |
| package flagged malicious | <span class="dr-crit">critical</span> | <span class="dr-p1">P1</span> `↑ malicious` |
| version deprecated | <span class="dr-crit">critical</span> | <span class="dr-p1">P1</span> `↑ deprecated` |
| unreachable | <span class="dr-med">medium</span> | <span class="dr-p2">P2</span> `↓ unreachable` |
| on KEV, unreachable | <span class="dr-crit">critical</span> | <span class="dr-p1">P1</span> `↑ KEV` |
| deprecated, unreachable | <span class="dr-med">medium</span> | <span class="dr-p2">P2</span> `↓ unreachable` |

An unreachable verdict lowers the ledger CVE a level and holds the band, because C2 puts high and
medium in the same band.

### Other findings

The cases the ledger CVE cannot show:

| finding | component, tier | rating | signals | ranked severity | band |
|---|---|---|---|---|---|
| ledger CVE | `ledger`, unclassified · C1 | <span class="dr-high">high</span> | none | <span class="dr-high">high</span> | <span class="dr-p1">P1</span> |
| ledger CVE | public, important · C1 | <span class="dr-high">high</span> | unreachable | <span class="dr-med">medium</span> | <span class="dr-p2">P2</span> `↓ unreachable` |
| `CVE-2021-44228`, CVSS 10.0 | public, critical · C1 | <span class="dr-crit">critical</span> | none | <span class="dr-crit">critical</span> | <span class="dr-p1">P1</span> |
| `CVE-2021-44228`, CVSS 10.0 | internal, important · C3 | <span class="dr-crit">critical</span> | none | <span class="dr-crit">critical</span> | <span class="dr-p2">P2</span> |
| `CVE-2021-44228`, CVSS 10.0 | `ledger` · C2 | <span class="dr-crit">critical</span> | on KEV | <span class="dr-crit">critical</span> | <span class="dr-p1">P1</span>, no mark |
| leaked token | `ledger` · C2 | <span class="dr-high">high</span>, minimum severity | context floor | <span class="dr-high">high</span> at C1 | <span class="dr-p1">P1</span> `↑ floor` |
| leaked token | `batch`: internal, supporting · C4 | <span class="dr-high">high</span>, minimum severity | context floor | <span class="dr-high">high</span> at C1 | <span class="dr-p1">P1</span> `↑ floor` |

On a public, important component the unreachable verdict moves the band from P1 to P2, where on
`ledger` it held. The `CVE-2021-44228` row on `ledger` is the case in
[Already critical](#already-critical).

## Configuration

Each signal is a decision about how findings are ranked, so it is set in the descriptor, where a
reviewer sees it and every pipeline reads it.

![The three descriptor blocks that turn signals on, when each applies, what each reads or sends, and what each can do to the ledger CVE](../assets/prio-config.svg)

<a id="exploitability-kev-and-epss"></a>

### Exploitability

KEV and EPSS, read from a local copy of each feed before the first scanner runs and applied as each
finding is ranked.

```yaml
config:
  exploitability:
    kev: cache          # path | cache | auto
    epss: cache
    epssThreshold: 0.5  # optional; the default
    maxAge: 24h         # optional; how old a cached feed may be
```

```bash
draugr feeds update                    # into ~/.draugr/feeds
draugr scan draugr.saga.yaml
```

| value | reads |
|---|---|
| a path | that file, with no cache and no network: the air-gapped route |
| `cache` | `~/.draugr/feeds`, and never fetches. An empty cache is an error |
| `auto` | the cache, fetching when it is missing or older than `maxAge` |

`cache` keeps the network out of the pipeline: nothing about what you scan leaves your environment,
and the same inputs give the same verdict. In CI, make the fetch its own step, so a feed outage fails
there instead of producing a scan that ranked everything as unexploited:

```yaml
- run: draugr feeds update
- run: draugr scan draugr.saga.yaml --kev cache --epss cache
```

With `auto`, a failed fetch falls back to a cached copy and says so; with nothing cached, the run
fails. `DRAUGR_OFFLINE=1` stops `auto` fetching. `draugr feeds status` lists each cached feed, its
age and its digest:

```
FEED       FETCHED                AGE            SIZE       DIGEST
kev        2026-09-23 22:05Z      6 hours        1.7 MiB    sha256:e4988831e6d3
epss       2026-09-21 04:05Z      3 days (stale) 11.0 MiB   sha256:38015ed64ff2
govulndb   2026-09-24 02:05Z      2 hours        3.2 MiB    sha256:f0645ee8b56c
```

`--kev`, `--epss` and `--epss-threshold` override the descriptor for one run, and only a flag you
type overrides it: `--epss-threshold 0.5` beats a descriptor saying `0.1`, and leaving the flag out
keeps `0.1`. The full block is [`config.exploitability`](../reference/saga-schema.md#configexploitability).

KEV wins where both match. A finding KEV raised keeps what EPSS said about the same CVE, as
`alsoMatched` on its escalation, so a count of what EPSS reached includes findings KEV decided. A
raise changes the ranked severity a severity gate judges as well as the band, so KEV can push a
finding past `--fail-on critical`.

#### Staleness

A stale feed ranks findings lower than today's data would and fails nothing. A scan reading a feed
older than `maxAge` logs a warning naming the feed, its fetch time and its age, and the report marks
the feed stale. A daily `draugr feeds update` keeps EPSS current. Raise `maxAge` on a
runner pinned to a known copy: reproducing last quarter's verdict needs last quarter's feed.

#### Bring your own file

```bash
curl -fsSL -o kev.json \
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
curl -fsSL \
  https://epss.empiricalsecurity.com/epss_scores-current.csv.gz \
  | gunzip > epss.csv

draugr scan draugr.saga.yaml --kev kev.json --epss epss.csv
```

`--kev` takes CISA's JSON as published; `--epss` takes FIRST's CSV, `cve,epss,percentile`, skipping
comment and header lines. Either works without the other.

#### EPSS threshold

The default, 0.5, is a coin-flip chance of exploitation within 30 days. Most CVEs score far below
0.01, so lowering the threshold widens the net faster than the number suggests. The ledger CVE's
0.62 raises it at the default and at every lower threshold.

| threshold | means | use when |
|---|---|---|
| `0.5` (default) | very likely to be exploited | you want few, high-confidence raises |
| `0.1` | notably elevated risk | a balanced setting for most teams |
| `0.01` | above the long tail | you would rather over-react than under-react |
| `0` | EPSS raises nothing; KEV still applies | you want KEV alone |

Keep it stable: a threshold that moves between runs makes two scans incomparable.

#### What the report shows

```
SIGNALS
  KEV           3 findings listed · 2 raised
  EPSS          1 finding raised
  reachability  govulncheck · 2 reachable, 2 unreachable
```

`SIGNALS` counts over the whole run, whatever `--top` and `--min-priority` list. A signal that moved
nothing prints `nothing raised`, and KEV prints `nothing listed`. A dataset the run did not read prints
`not read` and the flag that reads it, where the run has a CVE it could have raised; the compact view
keeps those rows and drops the rest. The HTML and markdown reports add
how each signal moves a finding and the EPSS threshold the run used. Under `--evidence`, the copy of
each feed and its fetch date:

```
EVIDENCE
  Exploitability: KEV 2026-08-01 · EPSS 2026-08-02
```

`--format json` and `--format sarif` carry the same under `escalation` on each finding and
`exploitability` on the run. Fields are in [`report-schema`](../reference/report-schema.md#what-each-finding-carries).

### Dependency health

Malicious and deprecated, from a lookup Draugr makes once every scanner has finished.

```yaml
config:
  dependencyHealth:
    enabled: true
```

Off by default. The lookup sends the name and version of every package the run found to
[deps.dev](https://deps.dev) during the scan, those `trivy-fs` or `grype-fs` listed without a finding included,
and nothing else: no source, no findings, no descriptor. It covers the ecosystems deps.dev indexes
(Cargo, Go, Maven, npm, NuGet, PyPI, RubyGems), so it reaches the ledger CVE's Go module, but not
operating-system packages in an image. Health scores never move a band. A package on the OSSF Malicious
Packages list that no scanner reported becomes a finding of its own, rule `malicious-package`,
ranked critical. The full block is
[Dependency health](../reference/saga-schema.md#dependency-health-configdependencyhealth).

<a id="shipped"></a>

### Shipped

A Go dependency finding is read from a `go.mod`, but what runs is the binary built from it. Where the
component declares `images`, Draugr compares the finding's version with the version each Go binary
built from that `go.mod` installs, and records the result as `shipped` in `report.json`. It lowers
the finding one level only where you also write `ships: images`, which says the images this
component declares are everything it ships:

```yaml
components:
  - name: api
    images:
      - image: registry.example.com/acme/api:1.4
    ships: images      # these images are everything api ships
```

A binary is built from a `go.mod` where the module its build information names is the one the
`go.mod`'s `module` line declares.

| the binaries built from the `go.mod` | the finding |
|---|---|
| at least one installs the finding's version | keeps its band |
| none installs it | with `ships: images`, down one level, `↓ not shipped`; without it, keeps its band |
| none installs it, but an image was not read | keeps its band; `report.json` names the image |

The comparison is per binary, never per image. An image often holds programs built from other
projects, and a `go.mod` that only declares a library, such as a client package that other programs
import, is the module of no binary. Neither is compared with that `go.mod`, so neither lowers its
findings. A binary whose build information names no module is compared with no `go.mod`. A
`package-lock.json`, `requirements.txt` or `Cargo.lock` keeps its band whatever the images install.

**Why the lowering needs `ships: images`.** A finding is compared only with the binaries in its
own component's images. If the component also ships a program that is not in any declared image, the
comparison cannot see it, and a finding on a package only that program uses would be lowered
although it ships. go-ethereum is an example: its `Dockerfile` builds only the `geth` command, while
its release archives also carry its other commands, so a component declaring only the `geth` image
would lower a finding on a package only those other commands use. If the program is in an image, declare that image too and then
`ships: images`; if it ships some other way, leave `ships` unset.

The line under a lowered finding names the version each binary installs, as
`app in app:1.4 installs v0.9.0`, ahead of any call path, and `report.json` carries it as `shipped`.
`SIGNALS` counts the findings it lowered, as `not shipped  1 finding lowered`. Where it lowered none
and a component without `ships` has findings no binary installs, the row names the component and how
many `ships: images` would lower, such as
`not shipped  off for api · 2 findings no image installs · ships: images lowers them if api's images are all it ships`.
A finding reachability already lowered, or one KEV, EPSS or a malicious package keeps where it is, is
not counted. With neither, there is no row. A finding reachability
already lowered is not lowered again. Exploitation (KEV, EPSS) and a malicious package keep a
finding from being lowered, as they do an unreachable one.

<a id="reachability-what-lowers-a-band"></a>

### Reachability

Unreachable, from govulncheck, which runs with the `sca` control and whose verdicts are folded onto
findings once every scanner has finished.

```yaml
config:
  reachability:
    analyzers: [govulncheck]   # Go only; needs a Go toolchain
```

Only a method that follows the code, or reads the built program, can lower severity, because a
verdict of no path is worth what the analysis could not see:

| method | did | an unreachable verdict |
|---|---|---|
| `call-graph` | followed calls from an entry point to the vulnerable symbol | lowers severity one level |
| `data-flow` | followed the data as well as the calls | lowers severity one level |
| `program-symbols` | listed the functions of each Go program in an image | lowers severity one level |
| `framework-heuristic` | read a framework's conventions about wired handlers | reported, nothing moves |
| `import-check` | saw whether the vulnerable package is referenced | reported, nothing moves |

govulncheck follows the call graph of source code, and lists the functions of a built program. A verdict from a weaker method travels in the report and says it
moved nothing. A SARIF import carries one only in Draugr's own `reachability` result property:

```
unreachable · framework-heuristic · band unchanged (dep-scan, 2026-08-21)
```

A call graph covers the build it compiled: the machine's own platform, and Linux, Windows or macOS
where the module's own code has files only that platform builds. The line under a lowered finding
names that build, as `govulncheck on linux/amd64, 2026-11-22`, and `report.json` carries it as
`reachability.build`, because a binary for a platform nobody analyzed may still make the call.
Analyzing every platform the module graph builds for is
https://github.com/draugr-dev/draugr/issues/2236. A govulncheck file imported from elsewhere does not
say which platform its run built for, so its verdict names no build.

A `go.mod` requirement missing from a build govulncheck loaded cleanly is marked `not built`, with
the platforms and build tags it read, and lowers nothing. It is evidence shown beside the finding,
not a verdict: the platforms analyzed may not be all the module ships for, and a module compiled only
for another is in that binary. Lowering on it waits until every platform the module graph builds for
is analyzed (https://github.com/draugr-dev/draugr/issues/2236).

An analyzer that does not state its method is read the same way. A lowered finding is judged at its
lowered ranked severity by a severity gate, so an unreachable critical passes `--fail-on critical`.
A Go module govulncheck could not load has no verdict: its findings keep their band, and its
`go.mod` is listed under **Caveats** as `unread-files`, which
[`config.gate.failOnCaveats`](../reference/saga-schema.md#configgate) can fail the run on.
Reachability never suppresses; excusing a finding needs an author, through
[`config.exclude` or VEX](reducing-the-noise.md#removal). The full block is
[Reachability for Go](../reference/saga-schema.md#reachability-for-go), and the causes of an unloaded
module are in [`govulncheck`](../../internal/scanners/govulncheck.md).

## Components

A finding records the component it came from, and its band comes from that component's `exposure`
and `criticality`. The same flaw in two components is two findings: if a public, critical service
also depended on the ledger CVE's module, that copy would be its own finding at C1, P1, beside the
one on `ledger` at C2, P2.

A component that declares neither field is ranked as `public` and `critical`, tier C1, so an
unclassified component surfaces rather than hides; an unclassified `ledger` puts the ledger CVE in
P1. One that declares a single field is ranked at the most concerning level of the other. The
Components table in the HTML and markdown reports shows the level each component was ranked with and
marks an undeclared one `assumed`. Declaring the missing field is the first lever in
[Reducing the noise](reducing-the-noise.md#ranking).

**Next:** the [quickstart](../getting-started/quickstart.md) runs a first scan and prints every
finding's band; declaring `exposure` and `criticality` and turning signals on are the
[levers](reducing-the-noise.md#ranking) that move those bands.

**Related:** [EPSS & KEV explained](/learn/epss-and-kev/) ·
[Vulnerability prioritization](/learn/vulnerability-prioritization/) ·
[CVE, CVSS and severity](/learn/cve-cvss-and-severity/) ·
[`scan` flags](../reference/cli.md#draugr-scan-sagayaml--dir)
