---
title: Gate PRs on new findings
description: Use draugr diff to gate a PR on the findings it introduces and post a sticky comment.
section: Guides
order: 30
---

# Gate PRs on new findings

`draugr diff` compares two scans and classifies every finding as **new**, **unaccepted**,
**accepted**, **fixed**, **moved**, **reranked** or **unchanged**, the security delta of a change, typically a PR's head vs its base
branch. This lets you gate a PR only on the findings it *introduces*, not the pre-existing backlog,
so the gate stays adoptable where a whole-backlog gate would block every PR.

Video: [Saga gate on new findings: judge a pull request on what it adds](https://youtu.be/oFM0fuN0egw) (1:37).

## How it works

**Draugr stores nothing.** There is no baseline kept on a server, no history of previous runs, no
"last known state of `main`". `draugr diff` takes two SARIF files that you hand it and compares
them:

```bash
draugr diff base/results.sarif head/results.sarif
```

So "the result from `main`" is a file **you produced by scanning `main`**. In the same pipeline run,
or stored as an artifact by the last build of `main`. Nothing is fetched.

That is deliberate. A CLI running in someone's pipeline should not be a service with memory of
previous runs, because then the answer depends on state you cannot see and cannot reproduce. Two
files in, one answer out, the same answer forever.

### What counts as "the same finding"

A finding in `base` and a finding in `head` are the same finding when one of these keys matches:

| Key | Made of | Survives |
|---|---|---|
| content | tool, rule, file, a hash of the lines around the finding, component, repository | the finding moving within the file, a scanner rewording its message |
| identity | tool, rule, file, message, component, repository | the finding moving within the file |
| package | tool, rule, file or image, package name and version, component, repository, for a finding about an installed package | the vulnerability feed rewording the advisory, or changing its fixed version or score |
| objects | tool, rule, location, component, repository, for a finding that lists the objects failing a check | an object joining or leaving the check |

The keys are tried in the order listed, and a finding has the content key only where it carries a
content hash. Any key matching pairs the two findings, so a finding whose surrounding lines were
edited still matches on its identity.

Findings pair one to one. A file can hold several findings with the same identity, one rule
reporting the same message on three lines, and each base finding pairs with at most one head
finding. Three in `head` against two in `base` is two unchanged and one new; one in `head` against
two in `base` is one unchanged and one fixed. Within one identity, findings pair in line order.

No key includes the line number or the severity. Code moves, and a finding that slid down
twelve lines is not a fix plus a new problem. A CVE that gets re-scored is still the same CVE.

The component and the repository are part of every key. The same flaw in two components, or the
same file in two repositories, is two findings. A repository is compared by its identity rather
than as written, so `https://…/api`, `https://…/api.git` and `git@…:api.git` are one repository.

A finding about an installed package, a dependency or an image's operating-system package, also has
the package key. Its message is the feed's text about the advisory: the description, the version
that fixes it and whether it has an exploit score yet. The feed changes those between two scans of
an unchanged package, and an image finding has no line to hash, so the package at its version pairs
it instead. Upgrading the package changes the version, and the finding is fixed.

A finding that lists the objects failing a check, such as a `kubernetes` check naming every pod
that runs privileged, also has the objects key, tried last. Its message is its list of objects, so it changes whenever one
object joins or leaves the list. A check that gained an object is **new**, which a gate on new
findings judges; one that only kept or lost objects is **unchanged**, as the `head` lists it. In
neither case is the check at `base` fixed, because it still fails. Both scans have to come from a
Draugr that records the objects on the finding (`objects` in
[the property bag](../reference/report-schema.md#what-each-finding-carries)); against an older
`base` the message is the key, as for any other finding.

A finding matched by none of the keys is then tried against the other side with the component left
out of each key. A pair found this way is **moved**: the same tool, rule, file and repository, now
reported under a different component, which is what splitting or renaming a component does to every
finding it held. A pair whose suppression differs is not a move, because an exclusion that stopped
covering the finding, or started to, is a decision to review; it is reported as unaccepted or
accepted.

The message is part of the identity key, which is why both sides have to come from the same
Draugr: a release that rewords what a scanner reported changes the key for any finding without a
content hash or a package. See [do not pay for the base scan twice](#do-not-pay-for-the-base-scan-twice).

What each kind of change does, from scans of one repository holding a leaked AWS key, each change a
commit scanned as `head` against the original as `base`:

| Change between `base` and `head` | `draugr diff` reports | Why |
|---|---|---|
| twelve lines added above the finding | unchanged | both keys still match |
| the line directly above the finding edited | unchanged | the content hash changed; the identity key matched |
| the file renamed | new and fixed | the file is part of both keys |
| the credential removed | fixed | |
| a second component scanning the same repository | new for the second component, unchanged for the first | the component is part of both keys |
| the component split in two, `paths` dividing the repository | moved | the tool, rule, file and repository match under another component |

A rename is the case to recognize, because nothing about the finding changed except where it
lives:

```console
$ draugr diff out-base/results.sarif out-renamed/results.sarif
DRAUGR DIFF  1 new  1 fixed  0 unchanged

 new  1 P1 0 P2 0 P3 0 P4

CHANGED  2, by priority
  Change   Priority  Severity  Rule              Scanner   Location
  + new    P1        high      aws-access-token  gitleaks  settings.go:8
           aws-access-token has detected secret for file settings.go.
  - fixed  P1        high      aws-access-token  gitleaks  config.go:8
           aws-access-token has detected secret for file config.go.

TRY
  --view compact     one line each, to see how much there is
  --view actions     the same findings as a list of things to do
  --fail-on-new P1   no gate was set; this makes the diff decide the exit code
  --format markdown  the comment a pull request gets
```

Both rows are one credential, moved from `config.go` to `settings.go`, and a gate on new findings
(`--fail-on-new`) fails on it, because at `head` the credential is still in the code.

Whatever is in `head` and not in `base` is **new**; in `base` and not in `head` is **fixed**; in
both at the same priority band is **unchanged**, and in both at another band is
[**reranked**](#reranked-findings). The exception is a
[higher-ranked copy in another file](#reranked-findings), which is new.

Three more, for the findings somebody decided about rather than changed:

- **accepted**, suppressed in `head` and not in `base`. Somebody added an exclusion, or a finding
  arrived that an existing rule already covers. **Accepting a risk is not fixing it**, and this is
  the line most worth a reviewer's attention: nothing was removed, somebody chose to live with it.
- **unaccepted**, suppressed in `base` and counting again in `head`. An exclusion was removed, or
  it reached its `expires` date. Nobody introduced this finding and nothing about it was ever
  fixed, which is why it is not called reopened: a decision about it ended, and that is the part
  that needs acting on.
- **still accepted**, suppressed in `base` and still suppressed in `head`. The acceptance predates
  the change and the change left it alone. It counts toward the headline's unchanged total and is
  never listed as a change.

A change that does all of it at once, in a repository holding leaked AWS keys: it adds
`billing.go` with a new key, deletes `old.go`, removes the exclusion covering `legacy.go` and adds
one covering `fixtures/`, and leaves `config.go` and the already excluded `vendor_client.go` as
they were. Everything the change touched is one table, ranked by priority, with what happened in
its own column:

```console
$ draugr diff out-base/results.sarif out-head/results.sarif --fail-on-new P1
DRAUGR DIFF  FAIL  1 new  1 unaccepted  1 accepted  1 fixed  2 unchanged

 new             1 P1 0 P2 0 P3 0 P4
 unaccepted      1 P1 0 P2 0 P3 0 P4
 accepted        1 P1 0 P2 0 P3 0 P4
 unchanged       1 P1 0 P2 0 P3 0 P4
 still accepted  1 P1 0 P2 0 P3 0 P4

Gate: fails on any P1 this change introduces.

CHANGED  4, by priority
  Change        Priority  Severity  Rule              Scanner   Location
  + new         P1        high      aws-access-token  gitleaks  billing.go:3
              aws-access-token has detected secret for file billing.go.
  ! unaccepted  P1        high      aws-access-token  gitleaks  legacy.go:3
              aws-access-token has detected secret for file legacy.go.
  ~ accepted    P1        high      aws-access-token  gitleaks  fixtures/seed.go:3
              aws-access-token has detected secret for file fixtures/seed.go.
  - fixed       P1        high      aws-access-token  gitleaks  old.go:3
              aws-access-token has detected secret for file old.go.

TRY
  --view compact     one line each, to see how much there is
  --view actions     the same findings as a list of things to do
  --format markdown  the comment a pull request gets
draugr: differential gate: 1 new finding at or above the threshold
```

The strips under the headline count the findings in `head` by band, one strip per state. Every
finding in `head` is in exactly one of them, so together they are the `head` scan; `fixed` has no
strip because a fixed finding is not in `head`. The `unchanged` strip is the work this change
inherited and the `still accepted` strip is the risk it inherited, and the gate asks about
neither. A state that did not happen is not named, in the headline, the strips or the table, so a
diff with nothing accepted does not make anybody read past a zero.

`--format markdown` on the same pair opens the pull-request comment with the same headline and the
same strips, in the same order:

```markdown
❌ **FAIL** · 🔺 1 new · ⚠️ 1 unaccepted · 🤝 1 accepted · ✅ 1 fixed · 2 unchanged

_new_ · **1 P1** · 0 P2 · 0 P3 · 0 P4<br>
_unaccepted_ · **1 P1** · 0 P2 · 0 P3 · 0 P4<br>
_accepted_ · **1 P1** · 0 P2 · 0 P3 · 0 P4<br>
_unchanged_ · **1 P1** · 0 P2 · 0 P3 · 0 P4<br>
_still accepted_ · **1 P1** · 0 P2 · 0 P3 · 0 P4

_Gate: fails on any P1 this change introduces._
```

`--view compact` is the same table one line each, and `--view actions` groups it into the things
somebody would do. `--top` caps the listing, and is `0` by default because a diff is already only
what one change did.

`--view verdict` leaves the table out: the comment is the verdict, the gate and the count of new,
fixed and unchanged findings in each band, and names no finding. Use it where people other than the
ones who fix the findings can read the pull request, as on a public repository, and upload the
SARIF to code scanning for the list. See
[the verdict view of a diff](../reference/cli.md#the-verdict-view-of-a-diff).

### Objects in a check

A check that lists the objects failing it, such as a `kubernetes` check naming every pod that runs
privileged, is one row in `CHANGED` however many objects it lists, and the row's message quotes all
of them, most of them there before the change. The `OBJECTS` block after the table names the ones
the change touched: every object that joined a check, then every object that left one, each with
the check's rule, component and cluster. A check that only lost objects is unchanged and has no row
in `CHANGED`, so this block is the only place it appears. Here a debug pod was started in `prod`
and an old one removed from `staging`:

```console
$ draugr diff base/results.sarif head/results.sarif --view compact
DRAUGR DIFF  5 new  12 unchanged

 new        0 P1 5 P2 0 P3 0 P4
 unchanged  0 P1 11 P2 1 P3 0 P4

CHANGED  5 from draugr-k8s-policies, by priority
  Change  Priority  Severity  Rule              Location
  + new   P2        high      draugr/cis/5.2.2  kubernetes/prod
  + new   P2        medium    draugr/cis/5.1.6  kubernetes/prod
  + new   P2        medium    draugr/cis/5.2.7  kubernetes/prod
  + new   P2        medium    draugr/cis/5.6.2  kubernetes/prod
  + new   P2        medium    draugr/cis/5.6.4  kubernetes/prod

OBJECTS  4 joined, 4 left
  + joined  default/debug-shell      draugr/cis/5.1.6  api · kubernetes/prod
  + joined  default/debug-shell/app  draugr/cis/5.2.2  api · kubernetes/prod
  + joined  default/debug-shell/app  draugr/cis/5.2.7  api · kubernetes/prod
  + joined  default/debug-shell      draugr/cis/5.6.2  api · kubernetes/prod
  - left    apps/old-debug           draugr/cis/5.1.6  web · kubernetes/staging
  - left    apps/old-debug/app       draugr/cis/5.2.2  web · kubernetes/staging
  - left    apps/old-debug/app       draugr/cis/5.2.7  web · kubernetes/staging
  - left    apps/old-debug           draugr/cis/5.6.2  web · kubernetes/staging

TRY
  --view actions     the same findings as a list of things to do
  --fail-on-new P1   no gate was set; this makes the diff decide the exit code
  --format markdown  the comment a pull request gets
```

`draugr/cis/5.1.6` in `prod` is a new row in `CHANGED` and a line in `OBJECTS`, because it is one
check that did both: `default/debug-shell` joined it, which makes it new, and it failed at `base`
too, for the pods it listed then. `draugr/cis/5.6.4` failed only at `head`, so it is new and has no
objects to name.

Without `--view compact`, each check's rule and place is a line of its own with its objects under
it, and a check that both gained and lost objects is named once over each. `--format markdown`
lists the same objects after the table, under `### Objects`.

When every row in `CHANGED` is a check listing objects and one scanner made them all, the heading
names that scanner and the table has no Scanner column, in the console and in the comment alike.

### Moved findings

A moved finding is one that changed component and nothing else. The gate does not read moved
findings, as it does not read accepted ones, so a pull request that only renames a component with
repositories passes a gate on new findings, whatever backlog they carry. Renaming a component that
declares no repository fails it until the pipeline trusts the change.

A pull request that splits a component with `paths` fails the gate until the pipeline
[trusts the change](#when-a-pull-request-changes-its-own-descriptor). A split can leave files that no
component reads, and Draugr does not work out whether the parts add up to what the old component
read. A component added to read the rest, with an `ignore` entry for each of the others, does not
change the verdict. The findings are still listed as moved.

A move lists one row per pair of components, with how many findings moved and how their priorities
changed. A finding whose priority changed is listed again on its own row, because the component it
now belongs to declares a different exposure or criticality, and that declaration is the part of
the pull request to check. Here one component, `shop`, is split into `api`, `checkout` and
`storefront` with `paths`, and no code changes:

```console
$ draugr diff out-base/results.sarif out-head/results.sarif --fail-on-new P1
DRAUGR DIFF  FAIL  1 control narrowed  37 moved  0 unchanged

 moved  21 P1 15 P2 1 P3 0 P4

Gate: fails on any P1 this change introduces.
This change alters what sca reads on shop (paths no longer reading all of the repository), so what it adds there may not have been looked for.
If this change is intended, add --trust-descriptor-change 7ee2bdf34405c219 to the pipeline file in this pull request; it trusts this change only, not a later edit.

Nothing is new where this change still scans.

MOVED  37
  From  To          Findings  Priority
  shop  api         30        unchanged
  shop  checkout    5         5 P1 → P2
  shop  storefront  2         unchanged

PRIORITY CHANGED  5, by priority
  Priority  Severity  Rule            Scanner  Component        Location
  P1 → P2   high      CVE-2020-14040  trivy    shop → checkout  checkout/go.mod:5
            possibility to trigger an infinite loop in encoding/unicode could lead to crash
  P1 → P2   high      CVE-2021-38561  trivy    shop → checkout  checkout/go.mod:5
            golang: out-of-bounds read in golang.org/x/text/language leads to DoS
  P1 → P2   high      CVE-2022-32149  trivy    shop → checkout  checkout/go.mod:5
            golang: golang.org/x/text/language: ParseAcceptLanguage takes a long time to parse complex tags
  P1 → P2   high      CVE-2026-56851  trivy    shop → checkout  checkout/go.mod:5
            Denial of Service via out-of-bounds slice error in Nickname profile
  P1 → P2   high      CVE-2026-56852  trivy    shop → checkout  checkout/go.mod:5
            Denial of Service via invalid UTF-8 input

TRY
  --view compact     one line each, to see how much there is
  --format markdown  the comment a pull request gets
draugr: differential gate: this change alters what sca reads on shop (paths no longer reading all of the repository)
```

`checkout` declares `exposure: internal`, so its findings rank lower than they did under `shop`,
which declared `public`. `--top` caps the priority-changed rows; the pairs are always listed.
`--format markdown` carries the same two tables under `### Moved` and `### Priority changed`, and
`--format json` lists each move under `moved` with the component and priority it had in `base`.

### Reranked findings

A reranked finding is one in both scans and excused in neither, in the same component, whose
priority band changed. Declaring a component's `exposure` and `criticality`, a new exploitation
signal and a reachability verdict all do it. Reranked findings are not counted as unchanged, and the
gate does not read them, since nobody introduced them.

A flaw that several scanners report, or that one package has in several files of a component, is one
finding, listed under the copy that ranks highest. When a change adds it to another file, at a higher
band or severity than every copy `base` counted, the finding is **new** and the gate reads it. A
second scanner's report in a file where `base` already had the flaw is never new: it is reranked if
the band changes, and unchanged otherwise.

The headline says how many were raised and how many lowered. The `RERANKED` table lists each finding
with the band it had and the band it has, raised ones first. Here the `worker` and `platform` components
declared their context between the two scans, and a line under the heading names what each declared:

```console
$ draugr diff out-base/results.sarif out-head/results.sarif --fail-on-new P1 --view compact
DRAUGR DIFF  pass  5 reranked (5 lowered)  2 unchanged

 reranked   0 P1 1 P2 1 P3 3 P4
 unchanged  1 P1 0 P2 1 P3 0 P4

Gate: fails on any P1 this change introduces.

Nothing is new or fixed. Only priorities changed.

RERANKED  5 · 5 lowered
  worker: exposure public (assumed) → internal, criticality critical (assumed) → supporting
  platform: exposure public (assumed) → internal, criticality critical (assumed) → supporting

  Priority  Severity  Rule            Scanner      Component  Location
  P1 → P2   critical  CVE-2026-4800   trivy        worker     worker/package-lock.json:73
  P1 → P3   high      KSV-0014        Trivy        platform   deploy/pod.yaml:8
  P2 → P4   medium    CVE-2020-28500  trivy        worker     worker/package-lock.json:73
  P2 → P4   medium    ↓               Semgrep OSS  worker     worker/reconcile.js:54
            javascript.lang.security.audit.dangerous-spawn-shell.dangerous-spawn-shell
  P3 → P4   low       KSV-0110        Trivy        platform   deploy/pod.yaml:4

TRY
  --format markdown  the comment a pull request gets
```

A component whose reranked rows all moved because it declared a new exposure or criticality gets
one line under the heading. `(assumed)` marks a value it had not declared, which Draugr ranks as
`public` and `critical`. What moved a single finding goes on a line under its row, after the rule id
when the id was too long for its column and moved there:

- `↑ KEV` or `↑ EPSS`: an exploitation signal raised the severity.
- `↓ unreachable`: reachability analysis found no path from the code to it, so the severity was
  lowered.
- `↓ pinned`: a lockfile pins the reference, which holds the band at P3.
- `↓ kernel headers`: a kernel advisory matched to a kernel headers package, which holds the band
  at P4.
- `↓ write access only`: a workflow shell injection whose step inserts only values people with write
  access set, which holds the band at P4.
- `↑ floor`: the control holds the band up whatever the component declares, or `↑ converter <name>`
  where a declared converter does.
- `↑ minimum severity high`: the control's minimum severity raised the scanner's rating.
- `severity medium → high`: the scanner rated the finding again.
- `no longer KEV`, `no longer unreachable` and the like: the base had the mark and the head does not.
- `(was EPSS)`: the head has a different value for the same mark.

`--view compact` drops the lines under the rows and keeps the component lines. A row with no line
under it moved only for its component's line, or had the same recorded inputs in both scans. A base written before 0.189.0 in which no
finding carries an exposure or criticality names no classification, because it cannot say what its
components declared.

A finding that changed component and band is moved rather than reranked, because the component it
moved to is why its band changed, and `PRIORITY CHANGED` lists it with both. `--top` caps the
reranked rows and `--min-priority` leaves them alone, as it leaves moved ones. `--format markdown`
carries the table under `### Reranked`, with the component lines as a list above it and a `Why`
column where a row has its own. `--format json` lists each finding under `reranked` with the band it
had in `base` (`fromPriority`), which way it went (`direction`) and what changed (`changed`, each
with its `input`, the `from` and `to` values the scans recorded and the console's `text`), counted
in the summary's `reranked`, `raised` and `lowered`.

### Known flaws in more files

A pull request can add a dependency with a known flaw to one lockfile while another in the same
component, such as an example app's, already holds it. Within a component that flaw is one finding
however many files hold it, so a second copy that ranks no higher is not new and passes the gate. The
`IN MORE FILES` table names the file it was added to:

```console
$ draugr diff out-base/results.sarif out-head/results.sarif --fail-on-new P3
DRAUGR DIFF  pass  2 unchanged

 unchanged  0 P1 2 P2 0 P3 0 P4

Gate: fails on any P3 this change introduces.

Nothing is new or fixed.

IN MORE FILES  2 findings, by priority
  The base already has each of these in another file, so none is new.

  Priority  Severity  Rule            Package       Added in
  P2        medium    CVE-2020-11022  jquery 3.4.1  package-lock.json
            already in examples/package-lock.json
  P2        medium    CVE-2020-11023  jquery 3.4.1  package-lock.json
            already in examples/package-lock.json

TRY
  --view compact     one line each, to see how much there is
  --format markdown  the comment a pull request gets
```

An added copy at a higher band or severity than every copy `base` counted is
[**new**](#reranked-findings) instead, and the gate reads it. Renaming a lockfile adds no row, since
the flaw is in as many files as before. Renaming the file a finding is listed under still reads as
[new and fixed](#what-counts-as-the-same-finding), and a gate on new findings reads it.

`--top` caps the rows, `--view compact` drops the line naming the files that already had the flaw,
and `--view verdict` leaves the table out. `--format markdown` carries the table under `### In more files`. `--format json` lists each
finding under `inMoreFiles`, with every file in `addedFiles` and `baseFiles`.

The [HTML and markdown reports](reports-and-publishers.md) of a scan judged on its change list these
flaws by package, under **Known flaws in more files**. They show the five most urgent rows and count
the rest, and a cell names three files and counts the others, as `+12`. `--format json` is where every
file is listed.

### Where the base comes from

| | How | What it costs |
|---|---|---|
| **The GitHub Action** | `mode: auto` scans both sides for you | nothing to wire; two scans per pull request |
| **The GitLab template** | [`gitlab-ci/draugr.yml`](gitlab-ci.md#gating-a-merge-request-on-new-findings) does it on every merge request | nothing to wire; two scans per merge request |
| **The Azure template** | [`azure-pipelines/draugr.yml`](azure-pipelines.md#gating-on-new-findings) with `mode: auto` | nothing to wire; two scans per pull request |
| **Scan both in one job** | check out the base, scan, check out head, scan, each with `-o` naming an empty folder outside the checkout | two scans, on any CI system |
| **A stored artifact** | the last build of `main` published its `results.sarif` | one scan, and a base that is not the merge base |

The three templates gate a merge request on new findings with nothing to set up, GitLab's at `P1`
by default. Scanning both sides by hand is where to start anywhere else. What to do about the second scan is
the next section, because the answer is usually not the artifact.

### Variables in the descriptor

A descriptor may refer to the commit or the branch a job runs for, such as `${{ GITHUB_SHA }}`. The
three templates give each scan the commit it reads in those variables, so the base's scan reads the
base. The branch variables hold that commit too, so a descriptor that uses a branch's name to tag an
image or to pick another repository's revision finds no such tag or revision in the base's scan. Name
those with a variable of your own.

A variable your pipeline sets itself, such as `IMAGE_TAG`, has one value for both scans. An image or a
repository `revision` named by it is then the same in both, and its findings read as already there. Scan
it in a job of its own with `config.gate.failOn`, or compare two reports you made with each value.

### When the base has no descriptor

The pull request that adds a repository's first descriptor has nothing at its base to scan. Given
the head report alone, `draugr diff` compares it against no findings, so every finding is new and
the gate applies to them:

```console
$ draugr diff head/results.sarif --fail-on-new P1 --view compact
DRAUGR DIFF  FAIL  4 new

 new  3 P1 0 P2 1 P3 0 P4

Gate: fails on any P1 this change introduces.

Base: none, so every finding is new.

CHANGED  4, by priority
  Change  Priority  Severity  Rule                 Scanner      Component  Location
  + new   P1        high      aws-access-token     gitleaks     api        services/api/deploy/aws.env:1
  + new   P1        high      aws-access-token     gitleaks     web        services/web/deploy/aws.env:1
  + new   P1        high      draugr-fixture-eval  Semgrep OSS  api        services/api/src/index.js:4
  + new   P3        high      draugr-fixture-eval  Semgrep OSS  web        services/web/src/index.js:4

TRY
  --view actions     the same findings as a list of things to do
  --format markdown  the comment a pull request gets
```

The three templates diff the head alone when the base commit has no descriptor. A pull request with
no descriptor at the head fails, because there is nothing to scan: the GitHub Action with a message
naming the missing descriptor, and the GitLab and Azure DevOps templates with the scan's own error,
`draugr.saga.yaml does not exist`.

### When the release refuses the base's descriptor

A release can refuse a descriptor an earlier release accepted, as 0.164.0 refuses
`config.exclude[].acceptedBy`. The three templates validate the base's descriptor before scanning
the base, and scan a refused one with the head's copy, with a warning that quotes the refusal. The
pull request that removes the key is gated like any other, and both trees are read with the head's
descriptor.

### When a pull request changes its own descriptor

A pull request is held to the descriptor its base declared until it merges, as the
[reference](../reference/cli.md#draugr-diff-basesarif-headsarif) describes. Sometimes a descriptor
change is the point: a control the team no longer wants, a component that really is less exposed
than declared, an `ignore` entry for generated files, a repository's `revision` moved to a new
release, or a control's settings changed, such as `sca` moved from `trivyFs` to another scanner or a
`semgrep` ruleset swapped. Each of the last three changes what a scan reads or looks for, as a
shorter `paths` does, so it fails the gate like a control turned off, until the pipeline trusts the
change. Turning on one more scanner, a block that sets only `enabled: true`, passes.

The same holds for a file outside the descriptor that can set a finding aside or change what a
scanner finds: a VEX document the descriptor names, a ruleset a setting names, edited in place, or one
of the [files recorded for each scanner](../reference/cli.md#files-recorded-for-each-scanner), such as
`.trivyignore`. A pull request that adds one or
edits one fails until the pipeline trusts it, and the run names it: `This change adds
.gitleaksignore, which can set findings aside or change what a scanner finds, so the gate fails
until the pipeline trusts this change.`, and its first line counts it, `1 file needs trust`. A
comment beside the line, such as `# nosemgrep`, is not held; the listing marks the finding `accepted
by this change` for a reviewer to read.

A `${{ NAME }}` reference is compared as written, not as the value it held in each scan, so
`revision: ${{ GITHUB_SHA }}` is not a moved revision although the base's commit and the head's
differ. A literal equal to the value of a variable the descriptor references is recorded as that
reference, so the two scans' records can show `${{ ROOT }}/rules.yml` where the descriptor says
`/work/rules.yml`. [Substitution](../reference/saga-schema.md#substitution) describes both.

The failing run prints a digest of the pull request's descriptor, which covers those files too:

```console
The base ran sca on api and this change does not, so nothing it adds there was looked for, and 1 finding from the base reads as not scanned rather than fixed.
If this change is intended, add --trust-descriptor-change 57a32d4c7cbd861d to the pipeline file in this pull request; it trusts this change only, not a later edit.
```

Add it to the pipeline in the same pull request, `trust-descriptor-change` in the GitHub Action,
`DRAUGR_TRUST_DESCRIPTOR_CHANGE` in the GitLab template, `trustDescriptorChange` in the Azure
DevOps one:

```yaml
- uses: draugr-dev/draugr@v0
  with:
    saga: draugr.saga.yaml
    fail-on-new: P1
    trust-descriptor-change: 57a32d4c7cbd861d   # turns off sca on api; remove once merged
```

The run is then judged by the pull request's own descriptor and still lists what the base's would
have decided. The digest names this descriptor only, so a later edit is held to its base again;
remove the line once the pull request merges.

The switch is as strong as the review your pipeline files get. Put the workflow or template file
under `CODEOWNERS` with a required review, as the descriptor should be.

## Do not pay for the base scan twice

Scanning the base on every pull request is the honest way to get a comparable pair, and it is also
half the pipeline's time. There are two ways to stop paying for it, and they are not equally safe.

### Cache the scan, which keeps the pair honest

`--cache-dir` keys each job on the scanner, its data version, the target's identity and the
effective config, so a base scan whose inputs have not moved is answered from the cache instead of
re-run. The base of one pull request is the base of every other pull request opened that day, so
the first one pays and the rest do not:

```yaml
- uses: actions/cache@v4
  with:
    path: .draugr/cache
    key: draugr-${{ github.sha }}
    restore-keys: draugr-
- uses: draugr-dev/draugr@v0
  with: { saga: draugr.saga.yaml, cache-dir: .draugr/cache, fail-on-new: P1 }
```

That snippet is GitHub's. [GitLab and Azure](caching-and-performance.md#on-gitlab-and-azure) cache
the same directories with a `cache:` key and a `Cache@2` task. None of the three templates wires
one for you, because where a cache is kept is a property of the runner rather than of the scan.

The scan still runs, so the base is still the actual merge base and both sides still come from the
same Draugr. Nothing about the comparison changes; only the work does. A cache that expired or was
never written costs time and cannot change the answer. Read [what a hit does and
does not promise](caching-and-performance.md#what-a-hit-does-and-does-not-promise) before sharing a
cache across a trust boundary: **an entry is a pass**, and anybody who can write one can hand you a
verdict nobody earned.

### Store the base scan as an artifact, and know what you traded

Publishing `results.sarif` from the default branch's build and fetching it on each pull request
removes the base scan entirely. It buys the most and costs two things worth stating plainly.

**The base is whatever last ran on the default branch**, not the merge base. A finding somebody
fixed on `main` after that build reads as fixed by your change, and one they introduced reads as
new in yours. On a busy repository that is a comment nobody believes by Wednesday.

**Both sides must come from the same Draugr.** Findings are matched on what the scanners said, and
a release that rewords a message rewords it on one side only when the stored base predates it:

```console
DRAUGR DIFF  FAIL  31 new  31 fixed  1 unchanged
```

That is the same tree on both sides, diffed across two Draugr versions. Every finding arrives as
fixed *and* new, `--fail-on-new` fails the pull request on findings nobody introduced, and nothing
in the output says why. **The tell is the symmetry**, the same count on both sides with the
unchanged number near zero.

Pin the version in both places if you take this route:

```yaml
- uses: draugr-dev/draugr@v0
  with: { saga: draugr.saga.yaml, version: v0.120.0 }   # the version that produced the stored base
```

and re-scan the base whenever you move it. The cache above avoids the whole question, which is why
it is the one to reach for first.

A stored base from 0.209.0 or earlier did not record every one of [those
files](../reference/cli.md#files-recorded-for-each-scanner), so the comparison reads a missing one at the
commit the base was scanned at. A file an image scan read from the working directory has no commit to read
it at, and is held until the base is scanned again. A shallow clone, which is what
`actions/checkout` makes by default, does not hold the commit, and the file is then
held as though the pull request added it. The run prints the command that fetches the one commit it
needs, `git fetch --no-tags --depth 1 origin <commit>`. Scanning the base again with the new release
settles it too. The action and the GitLab and Azure templates scan both sides with one release, so
they never compare against an older base.

## In CI: let the action do it

On GitHub, you don't wire this up by hand. The first-party action's default **`mode: auto`** runs a
diff on `pull_request` events. It scans the base and head for you and posts one sticky new/fixed
comment, and a full scan on a push to `main`. One workflow, and the Saga `draugr init` writes:

```yaml
name: Security
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
  pull-requests: write          # the pull-request comment
  security-events: write        # the Security tab, on a push
jobs:
  draugr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # the comparison needs the base commit
      - id: draugr
        uses: draugr-dev/draugr@v0   # pin @vX.Y.Z for reproducible CI
        with:
          saga: draugr.saga.yaml
          tools: true             # provision the scanners the controls need
          fail-on-new: P1         # fail a pull request on a new P1 finding
      - if: always() && github.event_name == 'push'   # even when the gate fails
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.draugr.outputs.sarif }}
```

This is [`examples/github-actions.yml`](../../examples/github-actions.yml). The push trigger names
`main` so that a pull request from a branch of this repository runs once, as a diff, rather than
once more as a full scan of the branch. `fail-on-new` is set in the workflow because `draugr init`
writes no `config.gate.failOnNew`, and a diff with no threshold fails on nothing.

`diff-view: actions` changes what the comment says, grouping the change into the things somebody
would do rather than listing every finding. GitLab's template takes `DRAUGR_DIFF_VIEW`, and Azure's
takes `diffView`. It belongs in the template because which shape a team wants is a property of how
they review rather than of the change.

The GitHub Action posts this comment on a public repository by default, and `log: findings` lists
the findings instead; see
[what a public repository's log shows](github-action.md#what-a-public-repositorys-log-shows).

See the [GitHub Action guide](github-action.md) for all inputs and modes. The rest of this page
covers running `draugr diff` directly, for other CI systems, or to understand what the action does
under the hood.

## Produce the two SARIF files

`diff` consumes the `results.sarif` files that [`draugr scan -o`](../reference/cli.md#draugr-scan-sagayaml--dir)
writes (SARIF is the complete, structured result set). A typical setup scans `main` on push and
stores `results.sarif` as an artifact, then scans the PR:

```bash
draugr scan draugr.saga.yaml --no-gate -o base/    # on the base branch
draugr scan draugr.saga.yaml --no-gate -o head/    # on the PR head
```

**`--no-gate` on both.** These two scans exist to produce reports; the diff is the gate. Without it
a `FAIL` verdict on the base, which any repository with a backlog will produce, exits non-zero and
takes the whole step with it under `set -e`. It suppresses the verdict's exit code only: a scan that
could not run still fails, so a missing report never reaches the diff disguised as "no new
findings".

For a complete pipeline, see [Azure Pipelines](azure-pipelines.md#gating-on-new-findings) or
[GitLab CI](gitlab-ci.md#gating-a-merge-request-on-new-findings); on GitHub the action's
`mode: auto` does all of this for you.

Each scan clones the repository before reading it, so a `results.sarif` always describes a
**committed revision**, which is what makes the two comparable, and what a reader needs in order to
reproduce either side. It also means the pair above only differs if the two scans ran against
different commits: iterating locally with `scan → edit → scan` compares `HEAD` with itself and
reports no change. Commit between the two, or set `revision` on the repository to name each revision
explicitly. See [URLs and
paths](../reference/saga-schema.md#where-a-repository-comes-from-urls-and-paths).

## Diff and gate

```bash
draugr diff base/results.sarif head/results.sarif                     # console delta
draugr diff base/results.sarif head/results.sarif --format markdown   # MR comment
draugr diff base/results.sarif head/results.sarif --fail-on-new P1
draugr diff base/results.sarif head/results.sarif --publish           # sticky PR comment (in CI)
draugr diff base/results.sarif head/results.sarif --format sarif      # only the new findings, for code scanning
draugr diff base/results.sarif head/results.sarif --format sarif --min-priority P1
```

`--format sarif` writes the **new** findings and only those, which is what a pull request's review
comments should carry: an upload of the whole repository annotates a reviewer with hundreds of
findings the branch did not cause. Fixed and unchanged are deliberately absent. A fixed finding is
no longer there to annotate, and an unchanged one is the pre-existing noise this removes. The GitHub
Action does this for you; see [`code-scanning`](github-action.md#what-code-scanning-receives).

`--min-priority` narrows the **new** findings it reports, in any format, leaving fixed and
unchanged counts alone. Narrow the diff rather than the scans it came from: a diff computed on
filtered inputs reads every finding the filter removed as fixed.

`--fail-on-new` fails the command (non-zero exit) only for **new**
findings at or above the given severity / priority, matched as described in [what counts as "the
same finding"](#what-counts-as-the-same-finding).

The same gate can be written in the descriptor as
[`config.gate.failOnNew`](../reference/saga-schema.md#configgate), where it is reviewed with the rest
of the policy, and `--fail-on-new` overrides it for one run.

`draugr scan --base main/results.sarif` applies it within the scan, by the comparison `draugr diff`
makes, and the scan is then judged as the diff judges a pair. Its verdict and exit code come from the
gate on new findings, its console prints the change in the layout `draugr diff` prints, and its last
line on a failure names the gate, the new findings that met it and the base's revision, as
`draugr: fails on <band>: <n> new findings since <revision>`. The whole run's outcome against
`--fail-on` decides nothing, and the `report.json` the scan writes and publishes records it as
`gate.wholeRun` beside the gate, the base and the verdict. Its JUnit report fails only the new
findings that met the gate, the ones the exit code failed on. See [gating on new
findings](../reference/cli.md#gating-on-new-findings).

## Post the delta as a PR comment

`--publish` posts the diff as a **sticky** pull-request comment, updated in place on each push,
and no-ops off a pull request:

```bash
draugr diff base/results.sarif head/results.sarif --publish
```

It picks the publisher from the CI system it is running on, `github-pr-comment` under GitHub Actions
with `$GITHUB_TOKEN`, `azure-pr-comment` under Azure Pipelines with `$SYSTEM_ACCESSTOKEN`,
`gitlab-mr-comment` under GitLab CI with `$GITLAB_TOKEN`. Azure needs that variable mapped into the
step; see [Azure Pipelines](azure-pipelines.md#a-sticky-comment). GitLab needs a token with `api`
scope, because the `CI_JOB_TOKEN` in every job cannot post notes; see [reports &
publishers](reports-and-publishers.md#gitlab).

GitHub gives a fork's pull request a read-only `GITHUB_TOKEN`, so the comment cannot be posted there,
and `--publish` then exits non-zero after reporting the gate. The [Action](github-action.md) leaves
`--publish` off for a fork and writes the diff to the job summary. A workflow that runs `draugr
diff` itself passes the flag only when `github.event.pull_request.head.repo.full_name` equals
`github.repository`. `head.repo.fork` is true for a pull request between two branches of a fork,
whose token can post.

The diff keeps its **own** sticky comment, separate from the one a Saga's PR-comment publisher
maintains. A pipeline can run both, the state of the branch, and what this pull request changed, and
get two comments rather than one overwriting the other.

## Severity in a diff

A diff reports the same **critical / high / medium / low** bands the scan report uses, because it
is read next to that report and the two have to agree.

Those bands are Draugr's own, normalized across every control so a dependency CVE, a leaked secret
and an IaC misconfiguration can share one ordered list, a CVSS-style score decides the band when a
scanner publishes one, and the SARIF level decides it when none is published. The `error` /
`warning` / `note` values you will see inside a `results.sarif` file are SARIF's wire vocabulary,
not a severity: SARIF has three of them, and they cannot express the difference between a 7.0 and a
9.8.

`--fail-on-new` takes either vocabulary, the same as the scan gate: a **priority band** (`P1`–`P4`)
or a **severity** (`critical` / `high` / `medium` / `low`). The SARIF levels `error`, `warning` and
`note` are still accepted and mean `high`, `medium` and `low`.

Which one you write decides the question. `P1`–`P4` fold in the component's declared exposure and
criticality, which is why a `high` on an internet-facing component outranks a `critical` on
something nothing can reach; a severity is what the scanner called the flaw on its own terms. A run
asks one of the two, so writing both is refused. See
[prioritization](../concepts/prioritization.md).

A finding a second scanner reported for a flaw the first already found does not trip this gate. It
arrives as a new result the day somebody enables a second matcher, and failing a pull request over
copies of vulnerabilities that were already there is failing it for improving coverage.

See the [CLI reference](../reference/cli.md#draugr-diff-basesarif-headsarif) for every `diff`
flag, and [reports & publishers](reports-and-publishers.md) for both publishers.
