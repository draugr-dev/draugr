# Controller: `secrets` (Secret detection)

- **Industry term:** Secret detection
- **Scope:** component
- **Status:** ✅ implemented
- **Scanners:** [`gitleaks`](../scanners/gitleaks.md)
- **Resource:** a component's `repositories:`

## Scope

**The working tree at the scanned revision, and its history when you ask for it.**

By default repositories are cloned shallow and this control reports secrets present in the code as
it stands, the state that gets deployed, and the one a pull request changes. That is the fast
path, and it is the right default for a gate that runs on every change.

A credential that was committed and later removed stays in git history and stays fetchable by
anyone who can clone, so removing it from the tip is not remediation: it needs rotating. To find
those, ask for the history:

```yaml
config:
  controls:
    secrets:
      gitleaks:
        history: true
```

That adds a second pass over the commit history and switches the clone to a full one. The scan
takes several times as long as a tree scan and, on a repository that commits large data many times,
can need tens of GB of memory, which is why it is opt-in. [The Gitleaks page](../scanners/gitleaks.md#saga-options)
has the details. The clone and the pass are decided together on
purpose: `gitleaks git` over a shallow clone walks a single commit and reports clean, which reads
exactly like a repository whose history is genuinely empty.

**The tree is still scanned as well, and that is not redundant.** A history pass reports the path
a secret had in the commit that introduced it. If the file has since been renamed, that path no
longer exists, and the finding reads as something already cleaned up, which is exactly backwards
for a credential still sitting in the working tree. So the two passes answer two questions:

```
P1  high  github-pat  secrets  gitleaks  new/scripts/check.ps1:1
P1  high  github-pat  secrets  gitleaks  old/scripts/check.ps1:1
        ↩ found in commit history · this path is as it was then, and may have moved or gone
          since. Still needs rotating: removing it from the tip does not unpublish it.
```

Both are real, and they call for different work: fix the tree, and rotate plus purge the history.
A secret that has genuinely been removed from the tip still appears, marked, because removing it
is not remediation. It remains fetchable by anyone who can clone.

**A good split is history on a schedule, tree on a pull request.** History changes rarely, so a
nightly or weekly deep scan is a backstop rather than a gate, and the per-change scan stays fast.

With `paths:` scoping, the tree is narrowed but the history is not. Git history is not
sparse-checkoutable. Findings from outside the scoped subtree are real findings in that
repository; use [`config.exclude`](../../docs/reference/saga-schema.md) if they are not this
component's business, so they stay in the report marked suppressed rather than disappearing.

## Vendor identifiers that authenticate nothing

Product tokens, project tokens, tenant and workspace ids are commonly 64 hex characters, which is
also what an API key looks like. Gitleaks' `generic-api-key` rule reports them, and this control
holds every finding at a minimum severity of `high` and ranks it P1, so one of these in a
committed descriptor fails the gate.

**The answer is an exclusion, not relocation.** A Mend product token names which product a
component reports into, may differ per component, and grants no access. That is configuration, and
configuration belongs in the file that is committed and reviewed. Moving it somewhere the scanner
cannot see would let a false positive dictate the shape of the descriptor.

```yaml
config:
  exclude:
    - paths: ["draugr.saga.yaml"]
      rules: ["generic-api-key"]
      reason: >-
        The Mend product token identifies a product and authenticates nothing; the user key is
        the credential and never appears in a descriptor. Reported because it is 64 hex characters.
```

The finding stays in the report, marked with that reason. Which is the point: the question an
auditor asks is not "did the scanner run", it is "who decided this was acceptable, and when".

## Unread

A file is **unread** when Gitleaks skipped it without reading it. A secret in it was not looked
for, and the report lists it under **Caveats** as `unread-files`. Gitleaks judges by the name, not
the content, and skips a file whose name contains an archive extension anywhere, such as
`notes.zip.txt`. Draugr searches such a file at its own path when it is text, so what stays unread
is a file that is not text, such as a real archive;
[`gitleaks`](../scanners/gitleaks.md#skipped) has the rule. Here a component holds two
repositories, and each names its own archive:

```
CAVEATS  do not fail the run · config.gate.failOnCaveats lists the kinds that do
  unread-files · secrets · app
    ./api:bundle.zip  archive extension, not read · add to ignore to accept it unread
    ./web:bundle.zip  archive extension, not read · add to ignore to accept it unread
```

A repository of which Gitleaks read nothing, while it holds a file with content, is named at its
root `.` with `no files read`.

`.gitleaksignore` is named where entries that name a commit, as a history scan writes them, set
nothing aside in the tree, with how many and why; the findings they were written for are reported.
[`gitleaks`](../scanners/gitleaks.md#exclusions) says when such an entry applies to the tree. A
shallow clone of a repository on this machine fetches the history first, so the entry can apply; a
clone of a remote URL, or of a repository that is itself shallow, still has none to match it in.

If the archive cannot hold a secret you answer for, add it to the repository's `ignore` and the
caveat goes. To fail the run on a skipped file, set `config.gate.failOnCaveats: [unread-files]`, or pass
`--fail-on-caveats unread-files` for one run.
`report.json` carries every unread file under `dependencyFiles`, see the
[report schema](../../docs/reference/report-schema.md).

## What it does

Plans one scan per repository declared on a component (each is checked out and scanned for
leaked credentials), then aggregates + deduplicates findings into a per-control result.

**Every finding is reported at the SARIF level `error`, and held at a minimum severity of
`high`.** A leaked secret should fail the gate regardless of how the scanner rated it, as
[prioritization](../../docs/concepts/prioritization.md) describes. The level is what GitHub code
scanning reads as the alert's severity and what JUnit writes as the failure type, so a secret is an
error in both. The gate reads the severity and the band, which the minimum severity and the
control's context floor decide.

The scanner's own answer is kept. Gitleaks writes no level, which SARIF reads as `warning`, so a
Gitleaks finding reports `severity: medium`, `severityFloor: high` and a ranked severity of
`high`, and its `draugr/rating` holds that `warning`. A finding a scanner scored keeps its score as
its severity.

A finding under `docs/`, `examples/` or `tests/`, or in a Go test file such as `token_test.go`, is
labeled `docs`, `example` or `test` beside its location and listed after the credentials in shipped
code, and its fix reads `rotate the credential if it is real`, because a test fixture's key is often
a placeholder and no scanner here checks whether a key works. It is still counted at its priority
and in the gate. A real credential committed in a test fixture sits in the history and opens
whatever it opens, so `secrets` takes no
[`nonShippingPaths`](../../docs/reference/saga-schema.md#non-shipping-paths) setting to set these
aside.

## Links

- Glossary: [Secret detection](../../docs/reference/glossary.md#secret-detection)
- Saga reference: [`docs/reference/saga-schema.md`](../../docs/reference/saga-schema.md)

## Notes

- History scanning is per-scanner config rather than a control-level or Saga-level switch,
  because it is Gitleaks' clone depth and scan mode that change. A different secrets scanner
  would express the same intent its own way.
