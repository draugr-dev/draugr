---
title: "gitleaks"
description: "Finds credentials committed to a repository, in the tree at the scanned revision and optionally across its history."
section: Scanners
order: 40
---

# Scanner: `gitleaks` (secret detection)

- **Control:** [`secrets`](../controllers/secrets.md)
- **Tool:** **Gitleaks**, https://github.com/gitleaks/gitleaks
- **Status:** ✅ implemented
- **Target:** source repository (`RepositoryTarget`), checked out at the scanned revision
- **License / terms:** **MIT** (permissive). Run via **exec**.

## What it does

Checks out the component's repository, then runs `gitleaks dir <dir> --report-format sarif
--report-path <file> --exit-code 0 --no-banner --log-level trace` to find leaked credentials, API
keys, tokens, private keys, in the working tree. See the [secret-detection glossary
entry](../../docs/reference/glossary.md#secret-detection). A second run with
`--ignore-gitleaks-allow` records what `gitleaks:allow` comments set aside; see
[Exclusions](#exclusions). The trace level is what names the files Gitleaks skipped; see
[Skipped](#skipped).

`--exit-code 0` keeps the process successful even when secrets are found; findings live in
the SARIF report, not the exit code. The [`secrets`](../controllers/secrets.md) controller
decides severity.

## Saga options

```yaml
config:
  controls:
    secrets:
      gitleaks:
        config: security/gitleaks.toml   # relative to where Draugr runs
        history: true                    # the commit history as well as the tree
```

| Option | What it does |
|---|---|
| `config` | Path to a Gitleaks TOML rules file, for a ruleset shared across repositories. It replaces a repository's own `.gitleaks.toml`; Draugr's own rules are still added. See [Repository rules](#repository-rules). |
| `history` | Scan the commit history as well as the tree. Off by default. |

**What it costs.** A history scan clones the whole repository with every branch and tag, and takes
several times as long as a tree scan, more on a long history. On a repository that commits large
data many times, such as test fixtures re-committed across versions, it can need tens of GB of
memory. `paths` and `ignore` lower neither: Draugr drops a history finding outside the component's
scope only after Gitleaks has reported it. Leave `history` off where the machine lacks that memory
or the time.

The history pass runs `gitleaks git . --report-format csv`, and Draugr turns the CSV into the
SARIF Gitleaks would have written, one row at a time. Gitleaks builds a whole SARIF or JSON report
in memory before writing it, and writes CSV a row at a time, so on a long history the CSV run needs
a fraction of the memory. The commit's author, email, date and message, which the CSV carries, are
not kept.

When the history pass does not finish, the tree pass's findings are still reported and the `secrets`
control is in error, naming the repository. If the kernel kills Draugr itself rather than Gitleaks,
the run ends with no report.

`history: true` adds a second `gitleaks git` pass alongside the `gitleaks dir` pass, **and**
switches the checkout from a shallow clone to a full one. Both, together: `gitleaks git` over a
shallow clone walks a single commit and reports clean, which is indistinguishable from a repository
whose history holds nothing. It also turns off the sparse and partial-clone optimizations, because
those leave historical blobs unfetched, a scan that walks commits it cannot read finds nothing in
them.

The tree pass is kept rather than replaced. `gitleaks git` reports the path a secret had in the
commit that introduced it, so a file since renamed is reported under a directory that no longer
exists. Findings from the history pass are marked `historical` in the report, and the tree pass is
what names the path a live secret is at now. A history finding keeps the commit it was found at;
the commit's author, email, date and message, which Gitleaks reports beside it, are left out.

A secret still in the tree is found by both passes and reported once, as the tree finding. A
history finding is the same secret as a tree finding when both have the same rule, the same path
and the same secret value. The line is not compared, so a secret that has moved within the file
still matches. A secret at another path, or an older value replaced at the same path, is
still reported from history.

The history pass reads every commit in the repository, because git history cannot be checked out
by subtree. A history finding is kept only when the path it names would have been checked out
under the component's
[`paths` and `ignore`](../../docs/reference/saga-schema.md#scoping-a-repository). Two components
sharing a repository each see the secrets committed under their own paths, and a secret committed
under another component's paths is reported there.

## Repository rules

A `.gitleaks.toml` at the root of a scanned repository applies to that repository's tree and
history scans: its rules, its allowlist, and whether it extends Gitleaks' built-in rules
(`[extend] useDefault = true`). Without that setting the built-in rules are not used. The file
applies even when the component's `paths` do not include it. Each repository in a run is scanned
with its own file, or with the built-in rules where it has none.

`config` replaces the repository's file, as `--config` does when Gitleaks runs by hand. Use it for
an organization-wide ruleset that lives outside every repository.

Gitleaks drops what an allowlist matches before it writes its report, so nothing records what the
allowlist kept. Where the scan extends a `.gitleaks.toml` that holds one, the run's ACCEPTED block
names it once per repository, and `report.json` lists it under `unlistedSetAsides`. A pull request
that adds or edits `.gitleaks.toml`, `.gitleaksignore` or the ruleset `config` names is held to its
base until it merges, as [`draugr diff`](../../docs/reference/cli.md#draugr-diff-basesarif-headsarif)
describes.

A `.gitleaks.toml` that is a link is read only when it resolves to a file inside the repository. A
link that points outside it or to nothing, or a directory, is not read; the repository is scanned
with the built-in rules and the run logs a warning.

The same holds for a file it extends with `[extend] path`, which has to be a `.toml` file inside the
repository, named relative to its root. Where it is not, the repository's ruleset is not read. For
rules kept elsewhere, name the ruleset with `config`.

A `.gitleaks.toml` that is not valid TOML fails the scan.

## Draugr's own rules

Every scan runs a ruleset Draugr composes, which **extends** whatever the scan would otherwise have
used: the file `config` names, the repository's `.gitleaks.toml`, or Gitleaks' built-in rules.
Draugr's own rules are added to whichever it is.

Today that is one rule, for Draugr's ingest token: the credential a pipeline presents to publish a
run. A tool that scans for other people's leaked credentials while issuing unrecognizable ones of
its own is holding itself to the lower standard, so the token carries a fixed marker and this
recognizes it. A match is reported only above 3.5 bits of entropy per character, so one character
repeated after the marker is not reported.

**Extended rather than replaced, in both directions.** Replacing your ruleset would lose your
rules; skipping ours when you have one would leave the token undetected in exactly the
repositories that have been configured most carefully.

The composed file is written under `~/.draugr/data/gitleaks/`. If it cannot be written, a machine
with no writable home, the scan runs with the ruleset it would have extended. One rule is worth
losing; the secrets control is not.

## Exclusions

A secret on a line carrying a `gitleaks:allow` comment is reported suppressed with `origin: tool`.
Gitleaks leaves such a line out of every report format, so each pass runs a second time with
`--ignore-gitleaks-allow`, and a secret only the second run finds is the one the comment set aside.
On a Gitleaks older than 8.18.1, which has no such flag, each pass runs once and the comment leaves
no record.

A comment added to a line after its secret was committed covers the tree. The commit that
introduced the secret without it is still reported by the history pass.

A secret a `.gitleaksignore` entry covers is reported suppressed with `origin: scanner`. An entry is
the fingerprint Gitleaks prints run from the repository root: `<path>:<rule>:<line>` for the tree,
`<commit>:<path>:<rule>:<line>` for history. Both passes name the checkout as `.` from inside it, so
an entry recorded that way matches.

Gitleaks matches an entry that names a commit only in a scan of history, so in the tree pass Draugr
matches it instead, and only where the checkout holds the history. The tree finding at the entry's
path, rule and line is set aside when `git blame` shows the line last changed in exactly the commit
the entry names, written in full, since Gitleaks' history scan names the commit that added the line.
Its suppression's reason quotes the entry and names the commit, and the run's `scanner exclusions`
count includes it.

A repository on this machine, such as `draugr scan .` or a `url` that is a path, is cloned one
commit deep by default. Where an entry naming a commit is at a finding's path, rule and line, Draugr
first fetches that repository's history into the clone, so the entry can apply. Git runs in the
clone and reads the repository through `git-upload-pack`, as the clone itself did, which leaves out
the configuration and hooks git counts as dangerous in a repository it serves. A remote URL is never
fetched from, because that would download its whole history, a clone scoped with `paths`, which is
sparse, is left as it is, and a repository whose object store is over 2 GiB is not fetched from,
since the whole of it would be copied into the temporary directory.

Anything short of that leaves the finding reported: a clone with no history, which is the default
shallow clone of a remote, a clone scoped with `paths`, a clone of a repository that is itself
shallow, and a `--working-tree` copy; a line changed or moved since that commit; a commit that is
not in the history of the branch scanned, as when an entry was written on a branch later merged by
squash; a commit written short; a fetch that fails or a repository over 2 GiB, which the run's log
names; or a `git blame` that fails, as it does in a partial clone of a repository scoped with
`paths` and a `revision`. A full clone is made with `history: true`, and with a `revision` on a
repository not scoped with `paths`. The `.gitleaksignore` file then gets an `unread-files` caveat
saying how many entries set nothing aside and why, such as `1 entry names a commit and sets nothing
aside: the checkout holds no history to match it in · add it again without its commit,
<file>:<rule>:<line>, to match a tree scan`. Add the tree form beside an entry rather than in its
place: Gitleaks' own history scans match the form that names a commit. An entry for a line no tree
finding is on is not counted: it was written for a secret no longer in the tree, which the history
pass matches it against.

Gitleaks writes nothing about what the file set aside, and it reads the file from the directory it
scans as well as from `--gitleaks-ignore-path`. So where the checkout holds one, each pass runs once
more with the file out of reach: the tree pass given the checkout's absolute path, whose findings no
entry is written against, and the history pass given the repository's `.git` directory. In a
checkout whose `.git` is a file, as a linked worktree's is, the history pass applies the file and
leaves no record. [`config.exclude`](../../docs/reference/saga-schema.md#configexclude) keeps the
finding and the reason in every case.

A `generic-api-key` finding on a `hashed_secret` line of a `.secrets.baseline` file, the SHA-1
detect-secrets records, is suppressed by default and kept in the report.
[`detectSecretsBaselines`](../../docs/reference/saga-schema.md#detect-secrets-baselines) counts it
again.

## Skipped

Gitleaks judges by a file's name, not its content, whether the file is an archive, and its tree
pass skips every file so named without reading it. A name counts when it contains an archive
extension such as `.zip`, `.tar`, `.gz` or `.br` anywhere, so `notes.zip.txt` is skipped, and so is
`release.brief.md`, for `.br`. The rule is in
[Gitleaks' source](https://github.com/gitleaks/gitleaks/blob/v8.30.1/sources/file.go) at the version
Draugr installs.

The SARIF report does not list these files. Gitleaks names each one in its log at trace level, so
the tree pass runs with `--log-level trace` and Draugr reads the names from it.

A named file that is text, such as `notes.zip.txt`, is searched at its own path in a second pass,
with the tree pass's configuration and the checkout's `.gitleaksignore`. A finding in it is reported
at `notes.zip.txt`, and your path allowlists and ignore entries apply as they do elsewhere. For that
pass, Draugr copies the files to the system's temporary directory, readable only by the user running
the scan, and removes the copies when the pass ends. If the pass cannot run, the scan warns and the
text files are listed unread.

A file that is not text, such as `bundle.zip`, stays unread: Draugr does not have Gitleaks open
archives. A real archive whose name holds no archive extension is skipped as a binary file and is
not named. A named one gets an `unread-files` caveat with the reason
`archive extension, not read · add to ignore to accept it unread`. If the archive cannot hold a
secret you answer for, add it to the repository's
[`ignore`](../../docs/reference/saga-schema.md#scoping-a-repository) and the caveat goes. To fail the run on a skipped file, set `config.gate.failOnCaveats: [unread-files]`.

Where Gitleaks reports scanning 0 bytes of a tree that holds a file with content, and names no file
it skipped, the repository root `.` gets `no files read`. The
[`secrets`](../controllers/secrets.md#unread) control shows the caveat.

The history pass reads the text of each commit whatever the file is called, so with `history: true`
the commits of a text file such as `notes.zip.txt` are searched too. A binary file named as an
archive is skipped by both passes.

Draugr does not relay Gitleaks' trace or debug lines, which can hold candidate secret values.

## Links

- Gitleaks: https://github.com/gitleaks/gitleaks
- SARIF report format: https://github.com/gitleaks/gitleaks#sarif

## Notes

- Integration mode: **exec** over a local checkout; Gitleaks + `git` must be on `PATH`.
- Gitleaks' SARIF output omits `level` on results. Draugr's SARIF parser defaults an absent
  level to `warning` (per the SARIF 2.1.0 spec). The `secrets` controller reports every finding
  at `error` and keeps that `warning` as the finding's rating, so its severity reads `medium` and
  the control's minimum severity holds it at `high`. A leaked secret is always gate-failing.
- Module path caveat: install via `github.com/zricethezav/gitleaks/v8` (the module's declared
  path), not `github.com/gitleaks/gitleaks/v8`.

## Data

Nothing. Gitleaks' rules are compiled into its binary, so an upgrade of the tool is the only
thing that changes what it finds, and that is what the cache key records.
