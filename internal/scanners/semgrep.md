---
title: "semgrep"
description: "Polyglot static analysis with no build step. The default for the sast control."
section: Scanners
order: 150
---

# Scanner: `semgrep` (static analysis)

- **Control:** [`sast`](../controllers/sast.md)
- **Tool:** **Semgrep**, https://semgrep.dev (repo https://github.com/semgrep/semgrep)
- **Status:** ✅ implemented
- **Target:** source repository (`RepositoryTarget`), checked out at the scanned revision
- **License / terms:** **LGPL-2.1** (copyleft). **exec only, do not bundle or import**.
  Semgrep Pro and some registry rules are separate/commercial; Draugr uses the OSS CLI with
  OSS/user-provided rules.

## What it does

Checks out the component's repository, then runs
`semgrep scan --sarif --json-output <file> --verbose --time --disable-nosem --max-target-bytes 1000000 --timeout-threshold 3 --no-error --metrics=off --config p/default <dir>`
to analyze the project's **own source code** for security bugs (injection, unsafe APIs, etc.). See
the [SAST glossary entry](../../docs/reference/glossary.md#sast-static-application-security-testing).

- `--json-output` writes the same results as JSON to a temporary file, which Draugr reads for the
  rule metadata the SARIF leaves out (see [Severity](#severity)) and then removes. It needs
  Semgrep 1.70.0 or later; an earlier Semgrep refuses the option and the scan reports the error.
- `--verbose` makes the JSON report list the files Semgrep skipped, with the reason, which it
  leaves out otherwise. Draugr reads the list for [unread files](#unread).
- `--time` makes the JSON report list where Semgrep ran out of time tracing data through the code
  (see [Unread](#unread)). Draugr reads the list from the JSON report only.
- `--disable-nosem` makes the JSON report list the results a `nosemgrep` comment hid, which it leaves
  out otherwise, so Draugr can rate them. They stay hidden: the SARIF marks each one suppressed with
  the option or without it.
- `--max-target-bytes 1000000` skips files over 1 MB. `--timeout-threshold 3` stops running rules
  on a file after three timeouts.
- `--no-error` keeps the process successful when findings exist (findings live in the SARIF
  report, not the exit code; the [`sast`](../controllers/sast.md) controller judges severity).
- `--metrics=off` avoids sending scan telemetry to the Semgrep registry.
- `--config p/default` is the OSS default rule pack. Semgrep's `auto` config is not used: it
  refuses to run with metrics disabled.

## Links

- CLI reference: https://docs.semgrep.dev/cli-reference
- Rule registry: https://semgrep.dev/r

## Notes

- Integration mode: **exec** over a local checkout; Semgrep + `git` must be on `PATH`.
- Semgrep's SARIF puts each finding's level in the **rule's** `defaultConfiguration.level`
  (not on the result). Draugr's SARIF parser resolves a result's level from its rule, so
  ERROR/WARNING/INFO map through to error/warning/note correctly. The severity comes from the
  rule's rating where it states one (see [Severity](#severity)).
- **A `config` path on disk resolves against the directory Draugr runs in** and reaches Semgrep as
  an absolute path, so it names the same file for every repository, including one scoped by
  `paths`.
- **Rules on disk are reported under the id their file declares.** With `config` set to a rules
  file or directory, Semgrep prefixes each rule id with the directory it loaded the rule from, so
  `no-eval` in `/home/alice/rules/x.yaml` arrives as `home.alice.rules.no-eval`. Draugr removes the
  part that comes from the configured path, and the rule is `no-eval` on every machine. A rule in a
  subdirectory of a configured directory keeps the subdirectory (`nested.no-eval`). Exclusions and
  `draugr diff` match on this id.
- **Semgrep runs that share the machine share its CPUs.** Semgrep starts an analysis process for
  each CPU it can see, up to sixteen, and stops analyzing a function after a fixed wall-clock time,
  so several runs at once each finish less and report fewer findings, different ones from one scan
  to the next. Where a scan has several Semgrep runs going, each gets `--jobs` at the CPUs divided
  among them, never more than Semgrep's own default. A run with no other left takes Semgrep's
  default. Under `draugr scan --share-workers`, each run instead gets `--jobs` at its job's share of
  the [parallelism bound](../../docs/reference/cli.md#draugr-scan-sagayaml--dir), which the jobs
  running at once divide among them whatever their scanner.

## Unread

Semgrep finishes with exit 0 and reports findings only from the files it checked. Draugr reads three
gaps from the JSON report and lists each file as an `unread-files` caveat:

- **A file over 1 MB**, which Semgrep lists under `paths.skipped` with the reason
  `exceeded_size_limit` and does not scan: `over 1 MB, not scanned · split it if it is source, or
  add to ignore`. The limit is not a setting. Semgrep applies the limit
  before it matches files to rule languages, so Draugr lists the file only where a configured rule
  reads its language, by extension, file name or `#!` line. A ruleset Semgrep fetches is taken to
  read every file.
- **A rule that timed out on a file**, an entry in `errors` of type `Timeout`: `1 rule timed out,
  not checked: "x"`. When three rules time out on one file, Semgrep runs no further rule on it, and
  the reason reads `3 rules timed out, other rules not run`.
- **A file where taint analysis stopped at Semgrep's time limit for one function**, an entry under
  `time.fixpoint_timeouts`, which Semgrep writes when Draugr passes `--time`: `Semgrep ran out of
  time tracing data through the code, so findings may be missing`. The limit is wall-clock time and
  no flag sets it, so a busier machine gets through less before the limit, and two runs of one
  commit can list different files. A listed file may have lost nothing; a file not listed lost
  nothing to this limit in that run.

A file Semgrep was told to skip, by `.semgrepignore`, `.gitignore` or a component's `ignore:`, is
not listed. [`sast`](../controllers/sast.md#unread) has what to do about each and how to fail the
run on them. Semgrep reads a `.semgrepignore` at the root of the checkout and in every directory
below it. The run's ACCEPTED block names each one by its path, once per repository,
`src/.semgrepignore kept some files from semgrep; what it covered is not listed`, and `report.json`
lists each under `unlistedSetAsides`. A pull request that adds or edits one, or edits the ruleset `config` names on disk, is held to its base until
it merges, as [`draugr diff`](../../docs/reference/cli.md#draugr-diff-basesarif-headsarif)
describes.

Where no `.semgrepignore` applies, Semgrep falls back to a built-in list of paths to skip. Draugr
passes that list in its place, as Semgrep 1.187.0 has it, less `test/`, `tests/` and `*_test.go`:
those files are read, and the `sast` control's
[`nonShippingPaths`](../controllers/sast.md#non-shipping-paths) decides what their findings count for, as it does for
any other test file. The rest of the list still leaves out version-control folders, built and
vendored code (`build/`, `dist/`, `vendor/`, `*.min.js`), installed packages and virtual
environments (`node_modules/`, `.npm/`, `.yarn/`, `.venv/`, `.env/`, `.tox/`, `_opam/`, `_build/`,
`_cargo/`) and `testsuite/`. A repository that writes a `.semgrepignore`, even an empty
one, gets exactly what it writes: Semgrep reads the file, and Draugr passes no list.

A repository with a `.semgrepignore` below its root and none at it is the one case Draugr cannot
pass the list for. Semgrep still applies its built-in list there, and the flag that turns the list
off would drop the nested files too. Each test file the list left out is then listed unread,
`left out by Semgrep's built-in ignore list, which applies while the repository's root has no
.semgrepignore · a .semgrepignore at the root replaces it`, and counts toward
[`gate.failOnCaveats`](../../docs/reference/saga-schema.md#configgate) as any unread file does. A
file a nested `.semgrepignore` covers is not listed, since that file may be what left it out. To
have the test files read, add a `.semgrepignore` at the root holding the rest of the built-in list
above; an empty one would let in `node_modules/`, `vendor/` and the other paths it leaves out.

## Severity

A result's severity comes from its rule's `impact` and `likelihood`, each `LOW`, `MEDIUM` or
`HIGH`, by the table below. Semgrep publishes both in the rule's metadata, with a `confidence` and a
`subcategory` of `vuln`, `audit` or `secure default`. Its SARIF keeps only the confidence, as a tag,
and gives most of the default pack the level `error` or `warning` whatever the rule finds, so Draugr
reads the metadata from the JSON report the same run writes.

| impact \ likelihood | `LOW` | `MEDIUM` | `HIGH` |
|---|---|---|---|
| `HIGH` | medium | high | critical |
| `MEDIUM` | low | medium | high |
| `LOW` | low | low | medium |

- **One level lower**, never below low, for a rule with subcategory `audit`. Its author wrote it for
  code auditors, so it points at code to review rather than at a flaw.
- **No change** for subcategory `vuln` or `secure default`, or for any confidence. A `LOW` confidence
  rule is one Semgrep expects a fair amount of false positives from. That says the rule could not
  tell, and not that the finding is safe, so the finding keeps its severity and its evidence line
  shows the confidence.
- **The level** for a rule that does not state both impact and likelihood, which a rule written by
  hand usually does not, with `error` as high, `warning` as medium and `note` as low.

The cells are the overall-severity table of the
[OWASP Risk Rating Methodology](https://community.owasp.org/OWASP_Risk_Rating_Methodology), with
its lowest cell, Note, read as low. Semgrep says a registry rule's severity is assigned from its
likelihood and impact, and publishes no table for the combination.

The report prints the rating on the finding's evidence line, `impact high · likelihood high`, with
`confidence low` or `subcategory audit` added where either applies, so a line without `subcategory
audit` is the table's cell. `results.sarif` keeps the level Semgrep wrote and adds the result
property `draugr/rating`, which holds the severity, that line, and each of the four fields the rule
states, with Semgrep's value.

A result a `nosemgrep` comment suppressed takes its rule's rating as any other does, so what somebody
accepted reads at the severity it has without the comment.

## Counted once

Semgrep's default pack checks Dockerfiles too, and two of its rules,
`dockerfile.security.missing-user-entrypoint.missing-user-entrypoint` and
`dockerfile.security.missing-user.missing-user`, report what Trivy's `DS-0002` reports under the iac
control: an image with no `USER`, which runs as root. Where both run on one Dockerfile, the image is
one finding, though one tool reports under sast and the other under iac:

```
  P1  high      DS-0002
      Image user should not be 'root'
      Specify at least 1 USER command in Dockerfile with non-root user as argument
      scanner trivy · fix change the infrastructure
      Dockerfile:1 · also found by Semgrep OSS (low)
```

The stronger rating is counted, as it is for [KICS and Trivy](kics.md#counted-once), and Semgrep's
copies stay in `results.sarif` marked as counted under Trivy's. A Dockerfile with an `ENTRYPOINT`
and a `CMD` and no `USER` gets a copy from each rule, and all three are one finding. An exclusion
written against any copy covers the others.

They are matched only where the Dockerfile has no `USER` at all. That is where Trivy's finding is
about the whole file and Semgrep's falls inside it. Where the last `USER` is root, Trivy reports
that line and Semgrep's rules do not fire. Where a `USER` comes after the `ENTRYPOINT`, Semgrep fires
and Trivy does not, so each is a finding of its own. The match uses the rule ids the registry gives
these two rules, so a copy of them loaded from a file under other ids is counted on its own.

## Workflow shell injection

The rule `yaml.github-actions.security.run-shell-injection.run-shell-injection` reports a GitHub
Actions step whose `run:` script inserts a `${{ }}` expression, under any id ending in
`run-shell-injection`. For each such finding in a file directly under `.github/workflows`, or in an
`action.yml` or `action.yaml` under `.github/actions/`, Draugr reads the file from the checkout
Semgrep scanned and finds the step whose `run:` block holds the flagged line. It runs no `git` command in the repository.

The finding is ranked P4 and marked `↓ write access only` where all of these hold:

- Every expression in the step's `run:` block is `github.event_name`, `github.ref_type`,
  `inputs.<name>`, `github.event.inputs.<name>` or `matrix.<name>`, or joins them to literals (a quoted string, a
  number, `true`, `false` or `null`) with `||` and `&&`, in parentheses or not:
  `inputs.channel || 'dev'` qualifies. GitHub's runner evaluates `||` and `&&` to one of their
  operands, not to a boolean. A function such as `format()`, a comparison, `!` or an index keeps
  the band, as does an expression Draugr cannot parse.
- For a workflow's input, each trigger in the workflow's `on:` that can supply inputs is `workflow_dispatch`,
  or `workflow_call` where every job in the repository's workflows that calls this workflow, as
  `uses: ./.github/workflows/<file>`, passes in its `with:` a value for each input the step uses that
  meets these rules in turn. A value with no expression qualifies. An input a caller leaves out takes
  the default the workflow declares, which qualifies where its only expressions are
  `github.event_name` and `github.ref_type`. Callers are read up to four files deep, and files that
  call each other in a cycle keep the band. In a called workflow, `github.event.inputs.<name>` is
  read as `inputs.<name>` too.
- For an input of an action, the action is under `.github/actions/`, and every step in the
  repository's workflows and actions that uses it, as `uses: ./.github/actions/<name>`, passes a
  value that meets these rules, or leaves the input to a default that does. Every `action.yml` and
  `action.yaml` in the checkout is read for such a step. A use in another repository is not read.
- For `matrix.<name>`, the job's `strategy.matrix` lists the values under that key, or in its
  `include`, as literals. An expression in that key, anywhere in `include`, or in place of the matrix
  keeps the band, as do a value nested in another, `matrix.os.name`, and a matrix read inside an
  action. Another key of the matrix may be an expression.
- For a value that comes from a `workflow_dispatch` input, directly or through callers, no workflow or
  action in the repository contains `gh workflow run`, `createWorkflowDispatch` or `/dispatches`, and
  no workflow is triggered by `repository_dispatch`. GitHub's
  [Triggering a workflow](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)
  says events triggered by the `GITHUB_TOKEN` "will not create a new workflow run", with exceptions,
  among them "`workflow_dispatch` and `repository_dispatch` events always create workflow runs". A
  workflow a pull request starts could then dispatch another with inputs it chose.
- For such a value, every workflow in the repository parses, and each one that runs on an event
  outside this list cannot dispatch a workflow: `push`, `create`, `delete`, `release`,
  `merge_group`, `schedule`, `workflow_dispatch` and `workflow_call`. Somebody without write access
  can start a run on the others, such as `pull_request_target`, `issue_comment`, `workflow_run` or
  `pull_request`, which an organization's member may open between two branches of the repository. A
  dispatch takes a token with `actions: write`, so such a workflow qualifies where:
  - each job has `permissions`, its own or the workflow's, as `read-all`, as `{}`, or as a list that
    gives neither `actions` nor `id-token` more than `read`;
  - it reads no secret but `GITHUB_TOKEN`, since another may be a token that dispatches
    workflows. The word `secrets` in any other value counts, a step's name included;
  - it sets no `cache-mode`, which can let its run write a cache that another run restores.

Draugr reads the workflows in the checkout, and some of what decides who can dispatch is elsewhere. Set
`writeAccessInputs: report` where one of these applies:

- A private repository sends write tokens or secrets to workflows from fork pull requests, which are
  [settings of the repository](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository#enabling-workflows-for-forks-of-private-repositories).
- A self-hosted runner that runs other people's pull requests holds a credential, or keeps files from
  one run to the next.
- A scheduled workflow, or one started by a push, dispatches another with text other people wrote,
  such as an issue's title, through a script or an action.
- A GitHub App or a service outside GitHub dispatches workflows on other people's request.

Everything else keeps its band: another expression, such as `github.head_ref`,
`github.event.pull_request.title`, `env.*`, `steps.*`, `needs.*` or `vars.*`; a reusable workflow or
an action nothing in the repository calls; a caller passing a value Draugr cannot read, or one that
names a workflow or an action at the same path in another repository or folder, which may be this
one; a workflow that does not parse, or, for an action's input, any action that does not parse; a
flagged line outside a
`run:` block; and a file in a subdirectory of `.github/workflows`, or an action outside
`.github/actions/`, which is laid out for other repositories to use. `results.sarif` records the
values under `draugr/writeAccess.values` on a lowered finding, and on every other finding of the rule
the reason under `draugr/writeAccess.notLowered`, such as `the step inserts github.head_ref`.
`report.json` has them as `writeAccess` when `--min-priority` lists the finding. Where that reason is
a workflow somebody else can start, giving
its jobs `permissions: { contents: read }`, or what they need, is the change that lets the finding
rank lower, and limits that workflow's token whatever Draugr reports.

`writeAccessInputs: report` keeps every such finding at the band its severity gives, and records
that the setting kept it:

```yaml
config:
  controls:
    sast:
      semgrep:
        writeAccessInputs: report   # lower (the default) | report
```

[Write access only](../../docs/concepts/prioritization.md#write-access-only) shows the row.

## Data

The **rule pack**, from `semgrep.dev`. `p/default` is resolved on **every** invocation: there is
no local cache to warm, so a run contacts the registry once per job rather than once, and a
machine with no network cannot run this scanner on the default pack.

`--config` against rules on disk is the way to run it without the registry.

Under `--offline`, Semgrep does not run on a ruleset it would fetch, and the `sast` control reports
an error naming the setting:

```
  sast  ERROR  did not run
        semgrep: cannot run offline: config.controls.sast.semgrep.config is unset, and Semgrep fetches
          its default, p/default, from semgrep.dev; set it to a rules file or directory on disk
```

Semgrep fetches the ruleset when `config` is unset, a registry id (`p/…`, `r/…`, `s/…`), `auto`, a
product name such as `code`, or a URL. A rules file or directory on disk runs as normal.
