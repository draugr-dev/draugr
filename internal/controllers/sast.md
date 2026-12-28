# Controller: `sast` (Static Application Security Testing)

- **Industry term:** Static Application Security Testing
- **Scope:** component
- **Status:** ✅ implemented
- **Scanners:** [`semgrep`](../scanners/semgrep.md) (default), [`gosec`](../scanners/gosec.md)
  (opt-in, Go-only)
- **Resource:** a component's `repositories:`

## What it does

Plans one scan per repository × selected scanner (each repo is checked out and analyzed for
security bugs in the project's **own source code**, not its dependencies), then aggregates +
deduplicates findings into a per-control result with a severity summary.

Semgrep runs by default. Each scanner is configured under its own key in
`config.controls.sast.<scanner>`, with an optional `enabled` flag plus that scanner's options; a Go
component opts into gosec alongside Semgrep with `config.controls.sast.gosec.enabled: true`. Point
Semgrep at your own ruleset with `config.controls.sast.semgrep.config` (a registry ref such as
`p/owasp-top-ten`, a URL, or a rules file or directory resolved relative to where Draugr runs;
defaults to `p/default`).

The SAST scanners report per-rule severity, so findings are counted as reported (unlike
`secrets`, which escalates everything to error). Semgrep's severity comes from each rule's impact
and likelihood, by the table in [`semgrep.md`](../scanners/semgrep.md#severity).

## Non-shipping paths

`nonShippingPaths` decides whether a finding counts when its file sits under a directory of
documentation, examples or tests, such as `examples/` or `__tests__/`, or is a Go test file, such
as `handler_test.go`, which the Go toolchain never builds into the program. `report`, the default,
counts each, labeled `docs`, `example` or `test` beside its location and listed after the shipped
code's findings; `suppress` keeps each in the report suppressed with the reason `in docs, examples
or tests`. A component's setting replaces the project's.

[Non-shipping paths](../../docs/reference/saga-schema.md#non-shipping-paths) in the Saga reference
lists the directories.

## Generated code and pinned actions

Two kinds of finding are counted and listed after the rest, each labeled beside its location. No
setting changes either; `config.exclude` sets one aside. A third, below, has a setting of its own.

- **`generated`**: a finding in a Go file whose header holds the standard marker,
  `// Code generated … DO NOT EDIT.` (`go help generate`). Its fix reads `change the generator,
  then regenerate`: the check the rule asks for belongs in the generator, because its next run
  rewrites the file. Generated code is compiled into the program, so the finding still counts. A
  file without the marker is not labeled, whatever its name.
- **`pinned by actions.lock`**: a Semgrep `github-actions-mutable-action-tag` finding on a `uses:`
  reference that `.github/workflows/actions.lock`, the lockfile `gh actions-lock` writes, lists for
  the same workflow with a commit. It is held at P3, marked `↓ pinned`, so it does not fail the
  default gate: GitHub runs the locked commit for a workflow the lockfile covers, so the tag moving
  no longer changes what runs. Its fix reads `keep actions.lock verified in CI`, which
  `gh actions-lock --verify` does.

  A step in a composite action in the same repository, such as
  `.github/actions/setup/action.yml`, runs as part of each workflow that calls it with
  `uses: ./.github/actions/setup` or `uses: $/.github/actions/setup`, and the lockfile records its
  references under that workflow. The step is pinned when every workflow that calls the action
  lists the reference with a commit, because a workflow the lockfile does not cover runs the tag.
  A reference the lockfile does not list, a composite action no workflow calls, and a reusable
  workflow's call, which the lockfile does not pin, are reported as before.

The mutable-tag rule reports nothing on a `uses:` path to an action in the same repository, such as
`./.github/actions/setup` or `$/.github/actions/setup`. A path names no tag or branch, so there is
nothing to pin; the action's own steps are checked in its `action.yml`.

A Semgrep `run-shell-injection` finding whose workflow step inserts only values people with write
access set, such as the event's name or an input of a workflow dispatched by hand, perhaps with a
default the workflow writes (`inputs.channel || 'dev'`), is listed after
the rest too, held at P4 and marked `↓ write access only`, with the label
`values set only with write access`. `config.controls.sast.semgrep.writeAccessInputs: report` keeps
it at its band. [semgrep](../scanners/semgrep.md#workflow-shell-injection) says what is read.

## Unread

A source file is **unread** when Semgrep left it out of the scan or stopped checking it before
every rule had run, and a `go.mod` is unread when gosec found no Go package in its module. Semgrep
exits 0 either way and reports findings only from what it checked, so the report lists each such
file under **Caveats** as `unread-files`, with a reason:

```console
$ draugr scan --no-publish
…
CAVEATS  do not fail the run · config.gate.failOnCaveats lists the kinds that do
  unread-files · sast · app
    src/big.js   over 1 MB, not scanned · split it if it is source, or add to ignore
    src/slow.js  1 rule timed out, not checked: "slow-0"
```

Several files of one component with the same reason share one row, which counts them and names the
first three. `--top 0` gives each file its own row:

```console
  unread-files · sast · app
    5 files  over 1 MB, not scanned · split them if they are source, or add to ignore
             fuzz/corpus/seed-00.bin
             fuzz/corpus/seed-01.bin
             fuzz/corpus/seed-02.bin
             … and 2 more
  --top 0 lists every file
```

The console says `split them if they are source` where one row stands for several files. Each
file's own reason in `report.json` and SARIF is the singular one below.

| Reason | What happened | Fix |
|---|---|---|
| `over 1 MB, not scanned · split it if it is source, or add to ignore` | the file is over Semgrep's size limit, which is not a setting, and no rule ran on it | split a source file below the limit, or exclude a file that is not source, usually generated or minified, with `ignore:` |
| `1 rule timed out, not checked: "x"` | the rule ran out of time on the file; the other rules ran | split the file, or set `config` to a ruleset without the rule |
| `3 rules timed out, other rules not run: "x", "y", "z"` | three rules timed out, and Semgrep ran no further rule on the file | as above; the rules not run were not checked |
| `Semgrep ran out of time tracing data through the code, so findings may be missing` | Semgrep stopped tracing data through a function, or through the file's top-level code, after a fixed time. It kept the findings it had made and dropped the rest. The limit is wall-clock time, so a busier machine stops sooner and a second run can list different files | usually nothing: most listed files lost nothing, and a rerun lists different ones. For a file you rely on, split its longest function, or rerun with fewer jobs (`--jobs`) so Semgrep gets more time per function |
| `no Go packages` | a `go.mod` gosec found no Go package under, such as a documentation site built with Hugo; gosec analyzed the repository's other modules | expected for a module with no Go code; add its directory to `ignore:` to hide it |
| `gosec: not built for linux/amd64, windows/amd64, darwin/arm64` | a Go file that only another platform builds, such as one behind `//go:build plan9` or `//go:build !unix && !windows`; gosec analyzed the builds named | expected unless you ship on a platform other than the three named; [gosec](../scanners/gosec.md#code-for-other-platforms) says which builds are read |

A file over the limit is listed only where a configured rule reads its language. Draugr cannot read
a ruleset Semgrep fetches, such as `p/default`, and takes it to read every file, so with one every
file over the limit is listed. To fail the run on these, set
`config.gate.failOnCaveats: [unread-files]`, or pass `--fail-on-caveats unread-files` for one run.

A report an earlier run wrote is not listed here. Where a file over the limit has a name a run
gives a report, such as `report.html` or `sbom-project.cdx.json`, and its folder holds a
`report.json` or `results.sarif` whose content says Draugr wrote it, the file is Draugr's own output
rather than source, so nothing in it is yours to split or exclude. That is what a project that
commits `.draugr/out/` holds. Such a file is still recorded, under the reason `Draugr's own report
from an earlier run, over 1 MB, not scanned`, in `report.json` and in the HTML report's Evidence;
it is not a caveat, so `failOnCaveats` does not fail on it. The folder's report is read rather than
its name trusted: a `report.html` with no report Draugr wrote beside it is listed like any other
file. The rule covers the size limit only, and a rule that timed out on such a file is listed. A
file over 1 MB given a report's name and put beside a genuine Draugr report leaves this list too,
which it was never going to be read for.

`report.json` carries every unread file under `dependencyFiles`, see the
[report schema](../../docs/reference/report-schema.md).

## Links

- Glossary: [SAST](../../docs/reference/glossary.md#sast-static-application-security-testing)
- Saga reference: [`docs/reference/saga-schema.md`](../../docs/reference/saga-schema.md)

## Notes

- Distinct from [`sca`](sca.md) (third-party dependencies) and `images` (built containers),
  `sast` analyzes first-party source.
- Semgrep's ruleset is `--config p/default` today (see [`semgrep.md`](../scanners/semgrep.md));
  per-component custom rules are a natural follow-up.
