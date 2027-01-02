# Contributing to Draugr

Thanks for your interest in Draugr, a developer-first, descriptor-driven security scanning
orchestration engine. Contributions of all kinds are welcome: bug reports, feature ideas, docs, new
scanner/controller integrations, and code.

## Ways to contribute

- **Report a bug or request a feature**, open an [issue](https://github.com/draugr-dev/draugr/issues).
  For bugs, include your OS/arch, the Draugr version (`draugr version`), the command you ran,
  and what happened vs. what you expected.
- **Improve the docs**. Docs live in [`docs/`](docs/) and alongside each integration
  (`internal/scanners/*.md`, `internal/controllers/*.md`). Docs are a first-class deliverable.
- **Add an integration**, a scanner, a control, a surveyor, a reporter, a publisher, or a tool
  Draugr can install. Each has a step-by-step guide under
  [`docs/contributing/extending/`](docs/contributing/extending/README.md), which starts with a
  table for picking the right one. The interfaces themselves are in
  [`docs/contributing/plugin-api.md`](docs/contributing/plugin-api.md).
- **Fix or build something**. See the workflow below.

## Development

Requires **Go 1.27.1+** and the external scanners for whatever controls you touch (or run
`draugr tools install` to fetch pinned, verified copies).

```bash
make build   # build ./bin/draugr
make test    # run tests
make gate    # full local gate: fmt, vet, golangci-lint, race tests + coverage, govulncheck
```

Please run `make gate` before opening a pull request. CI runs the same checks.

### Editing the changelog

Each change gets its own file under `changelog.d/`, and the release assembles them into
`CHANGELOG.md`. Write one with the helper rather than by hand:

```bash
printf -- '- **What you can now do.** And why it matters.\n' | ./scripts/changelog.sh add added
make changelog                      # check it (also part of `make gate` and CI)
make changelog-show                 # print what the next release would publish
```

`add` takes the section as its argument, one of `added`, `changed`, `deprecated`, `removed`,
`fixed` or `security`, and writes `changelog.d/<slug>.<section>.md`. A third argument sets the
file name, without the `.<section>.md` suffix. [`changelog.d/README.md`](changelog.d/README.md)
has the rules a fragment is held to, among them a user-first bullet of at most sixty words, not
counting link URLs.

**Do not edit `CHANGELOG.md`.** `make changelog` rejects an entry written into `[Unreleased]`, and
a released section is a record that release notes and the published site already quote.

**What `make changelog` catches**. It runs in `make gate` and in CI, so a heading nobody recognizes
never reaches `main`. Every one of these produces a file that looks right:

- **Two `### Fixed` blocks under one version.** The published notes contain whichever the
  extractor reaches first, and there is no way to tell from the release page that half is missing.
- **A heading that is not one of the six.** Entries under it are simply not published.
- **A fragment whose name ends in no section**, such as `fix.md` for `fixed.md`. It sits in
  `changelog.d/` looking queued and ships in no release.
- **An entry over sixty words.** The reasoning belongs in the pull request.
- **A released version with no link reference**, which renders as a bare `[0.58.0]`.
- **A released section that has changed since its tag**. The original guard, still run as part of
  this. The failure it exists for is aim rather than malice: an entry meant for `[Unreleased]`
  landing one section lower produces a perfectly valid CHANGELOG describing a fix in a release
  that does not contain it. It reports how many sections it checked, because a guard that
  silently checks nothing is worse than no guard.

Heading checks apply to `[Unreleased]` only. Released sections are held to what their tag said, and
the earliest history predates this convention. A check that can never pass is a check nobody reads.

**Releasing.** `./scripts/changelog.sh promote X.Y.Z`, which the `Release prepare` workflow runs,
assembles every fragment into a dated section, clears `changelog.d/` and updates the compare links,
then prints what the tag will publish. It **refuses to promote when there is nothing to release**.

#### On the file's size

It grows, and that is fine for now. Two things make it worth leaving alone:

- **The file ships inside every release archive**, next to the binary, and those archives are
  checksummed with the checksums file signed by cosign. Someone with only a verified tarball,
  air-gapped, or in a regulated environment. Has the whole history offline and tamper-evident.
  GitHub's release notes are editable after publication through the API, leave no trace in git,
  and are covered by no signature. Splitting the file trades that away unless the archive ships
  too.
- There is no industry standard to follow. Rust keeps one ~10,000-line file; Kubernetes splits
  per minor version; esbuild splits per year; Go and TypeScript keep none at all and rely on
  release pages. [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), which this file
  follows, prescribes one file and is silent on archives.

Revisit at roughly **3,000 lines**, or the first year boundary. When splitting, put older entries in
`CHANGELOG-ARCHIVE.md`, the guard already looks for that name, so archived sections keep being
checked rather than quietly dropping out of the check as they age, and add the archive to the
release archive so the signed artifact still carries the whole record.

### Cutting a release

Releases come from the CHANGELOG, and go out in two steps.

**Run the `Release prepare` workflow** (Actions → Release prepare → Run workflow). It derives the
version from what is under `[Unreleased]`, promotes that section to a dated one, and opens a pull
request whose body is the notes the release will publish:

| `[Unreleased]` contains | Bump |
|---|---|
| `Added`, `Changed`, `Deprecated` or `Removed` | minor |
| only `Fixed` and/or `Security` | patch |
|. | **major is never derived** |

Major takes the workflow's `version` input. Deciding an interface is now unsupportable is a
judgement about people, not one a heading should be able to reach.

**Merging that pull request tags the release.** A second workflow watches `main` and tags any
released section that has no tag yet, so the state is the file rather than a label or a commit
subject, and a hand-promoted CHANGELOG is tagged the same way. Running it twice is a no-op: the
second run finds the tag and stops.

The tag triggers the release workflow, which **refuses to publish** unless the self-scan and the
integration suite both pass on that exact tree.

Deliberately not on every merge. A version per trivial change is noise in the tag list and in
everyone's dependency updates, dispatch it when the accumulated notes are worth shipping. Check what
they say first:

```bash
make changelog-show      # exactly what a tag would publish
./scripts/changelog.sh next    # the version that implies
```

**Everything after the publish is a workflow of its own.** The release workflow calls
`Release post-publish`, which moves the `v0` tag, attaches the MCP Bundle, rebuilds the docs site,
renders the sample report and publishes to the MCP Registry. Each is a separate job, so one that
fails turns the run red and the others still run.

To finish a published release whose post-publish jobs failed, dispatch that workflow for the tag.
Re-running the release workflow instead publishes the release a second time.

```bash
gh workflow run "Release post-publish" -f tag=vX.Y.Z
```

It refuses a tag with no published release, builds and signs nothing, and moves `v0` only when the
tag is the newest release of its major version.

The release GitHub App holds these repository permissions, each read and write:

- **Contents**, to push the release tag, move `v0`, and push the branches behind the release,
  scanner bump and live-tier pull requests.
- **Pull requests**, to open those pull requests.
- **Workflows**, to move `v0`. Without it, GitHub refuses the move whenever no branch holds the
  tag's version of a workflow file, which is the case once `main` has changed one.

Each job that mints a token from the App names the permissions it uses, and the token holds those
and nothing else the App is granted. A token that names none receives every permission the App
holds, and one holding Workflows can rewrite `.github/workflows/`, which changes what every later
run executes. Only the job that moves `v0` asks for Workflows.
`TestEveryAppTokenNamesItsPermissions` in `internal/ciguard` fails on a token that names no
permission, and on a Workflows grant to any job missing from its allow-list, where each entry states
why that job needs it.

### Changing the Claude Code plugin

`contrib/claude-plugin` is the plugin Anthropic's plugin directory lists in Claude Code and Cowork.
The directory reads the folder from `main` on every push and publishes each new `version` in its
`plugin.json` once that version passes the directory's review, with no step on our side. A merge
into the folder is a change to a published listing, and the next version carries it to everybody
who installs the plugin.

The version comes from the release. `Release prepare` sets it with `scripts/set-plugin-version.sh`,
so merging the release pull request is what publishes a new plugin version. Leave it to the
release; a version set by hand publishes the folder as it stands on `main`, with no release behind
it.

A change that could alter what a tool returns or how a model uses it runs the affected cases of the
plugin's [eval suite](contrib/claude-plugin/evals/README.md) before it merges.

### Why the OpenSSF Scorecard says `SAST: 0`

It is not a gap and it is not going to be fixed by adding a tool.

Static analysis runs here twice, Semgrep and gosec through Draugr's own `sast` control, and gosec
again inside `golangci-lint`. Scorecard credits a fixed list of analyzers it recognizes, and ours
are not on it.

Adding CodeQL would move the number in an afternoon, and a third analyzer on a repository already
running two is a metric improved without the property behind it improving, the same thing as a test
that executes code without asserting anything. The score stays wrong on purpose.

Raise it in [#116](https://github.com/draugr-dev/draugr/issues/116) if you think that trade is the
wrong way round. The decision is deliberate, not an oversight, so it deserves an argument rather
than a pull request adding a scanner.

### Suppressing a gosec finding

Write **`#nosec`**, never `//nolint:gosec`:

```go
data, err := os.ReadFile(path) // #nosec G304 -- operator-provided config path
```

Both matter. gosec runs twice here, inside `golangci-lint` (fast, local, in `make gate`) and as
Draugr's own `sast` scanner (what a user would get). `#nosec` silences both; `//nolint:gosec`
silences only the first, so a codebase using it passes `make gate` and fails the self-scan on the
same line.

Name the rule, and give a reason after `--`. A bare `#nosec` silences every gosec rule on that
line, including one nobody has reviewed. `scripts/check-gosec-suppressions.sh`, in `make gate` and
CI, refuses `//nolint:gosec` and a `#nosec` without both.

### Writing the comment that explains a guard

Everything here is world-readable, code comments, test rationale, workflow comments, config, and a
comment saying *why* a check exists is one of the most useful things in the repository. Write it as
**the risk the guard protects against**, not the occasion that prompted it.

- No: *"the licenses control shipped without its docs and the gap reached the published site."*
- Yes: *"a plugin with no documentation still compiles and still passes its own tests; nothing
  looks wrong until someone goes looking for the docs."*

The engineering value is in the second half, and the second half survives the rewrite intact. The
first adds nothing a reader can act on, and a file of them reads as a defect log rather than as a
design. It also stays true after the specific occasion is forgotten, which the other form does
not.

`scripts/check-no-defect-recounts.sh` (in `make gate` and in CI) catches the phrasings with no
innocent reading. It cannot catch all of them, so this is a habit rather than a rule the tooling
enforces for you.

The **CHANGELOG is the exception**, and only its `### Fixed` section: users need to know what
changed in a release, described as the fix rather than as the blunder.

### Changing what `draugr scan` prints

The console layout is quoted in several documents under `docs/`, and captured verbatim into the
demo screenshot the README shows and the terminal fragment the website's home page carries.
None of those notice when it changes, so it is pinned by a golden test:

```bash
go test ./pkg/report -run TestConsoleGolden          # fails if the layout moved
go test ./pkg/report -update                         # accept the new layout
make examples                                        # real output from the demo sandbox
```

If the golden fails, the failure lists the documents to refresh; `make examples` prints a real
scan of [`draugr-demo`](https://github.com/draugr-dev/draugr-demo) to paste from (it clones the
sandbox and needs Trivy, Gitleaks and Semgrep on PATH). Paste it into the README's console block;
it is text, so a stale one shows up in a diff.

Two blog posts on the website quote console output as well. They live in a different repository,
so no test here can catch them; the golden's failure message names them so they don't get missed.

### Recording the tutorial

`docs/getting-started/tutorial.tape` records the terminal half of the
[tutorial](docs/getting-started/tutorial.md) with [VHS](https://github.com/charmbracelet/vhs),
which types each command the page shows and runs it. Render it from a fresh home with VHS, ttyd
and ffmpeg on `PATH`:

```bash
scripts/record-tutorial.sh <out>    # writes <out>/tutorial.mp4 and tutorial.ascii
```

The fresh home is `~/dev`, made anew on each render, because its path shows wherever a tool or a
feed is installed. The script refuses to start when `~/dev` holds a folder it did not make; set
`DRAUGR_TUTORIAL_HOME` to render from another path.

The tape types the version and demo commit the page pins, so a re-pin edits both.
`scripts/check-tutorial-tape.py`, in `make gate`, fails when the tape's commands differ from the
page's.

The exclusions in the demo's descriptor have dates, and the day after one passes, a reader sees
findings the page does not show. The `tutorial` job of the Integration workflow, nightly and on
demand, fails 30 days before the first date at the pinned commit. Renew that exclusion in
draugr-demo, then run the page again and pin the new commit. To read the dates here:

```bash
DRAUGR_TUTORIAL_EXPIRY=1 go test -tags integration -v -run '^TestTutorialExpiry$' ./test/integration/
```

### Adding a field to the Saga

The JSON schema is what an editor answers with before Draugr does, so any place it is looser than
the loader is a place somebody is told a descriptor is fine and finds out from CI that it is not.
It is **generated** from `pkg/saga`'s types and the registry (`internal/schemagen`), so the
authority is always the Go side rather than a list maintained by hand in the JSON. A new field
needs its description in `internal/schemagen/sagafields.go`, and generation fails until it has one
([docs/contributing/schema.md](docs/contributing/schema.md)):

```bash
go generate ./pkg/saga/...     # after adding a field, registering a plugin or changing a vocabulary
go test ./internal/schemagen/
```

Every string property has to be **closed, or listed as deliberately open with the reason**. There
is no third option that passes:

```
$defs.component.properties.nickname accepts any string.
    Close it — an `anyOf` of `const` for a scalar, `items.enum` for an array, generated from
    whatever in Go already knows the values — or add it to openStrings with the reason it
    cannot be closed.
```

The same holds for objects and `additionalProperties: false`, which is what makes an editor flag a
misspelled key where it is typed rather than leaving a block Draugr never reads.

A scalar is closed with an `anyOf` of `const`, each carrying its own `description`, because that is
what makes an editor show help beside every completion; an array uses `items.enum`. In
`sagafields.go` the first is a `vocab` call over the Go list the loader checks, as `exposure` and
`criticality` are written.

The reason is not a formality. *"It is a name"* and *"we have not got round to it"* look identical
in a list of paths, and only one of them should survive review.

### Renaming or deprecating a flag

A flag named in the documentation and absent from the binary is advice that fails the person who
follows it. `--fail-on-new-priority` survived in four documents after it was deprecated, taught as
the way to do the thing it is no longer the way to do, and nothing noticed.

`TestDocsNameFlagsThatExist` walks `docs/` and holds every long flag it finds to the flags the
binary actually defines. `TestDocsDoNotTeachADeprecatedFlag` is the other half: a deprecated flag
still works, so a document naming it is not wrong, it is teaching the older spelling forever. Those
are listed with the documents allowed to mention them, which is wherever the migration is explained.

Both lists carry a reason per entry, and `TestTheFlagExemptionsAreStillNeeded` refuses an entry
nothing mentions any more. "It belongs to a tool we quote" and "we have not got round to it" look
identical in a list of names, and only one of them should survive review.

### Integration tests

Heavier tests that exercise real external dependencies, a real Trivy binary and an ephemeral
[kind](https://kind.sigs.k8s.io/) cluster, live in `test/integration/`, gated behind the
`integration` build tag so the default `go test ./...` stays fast and hermetic. Run them locally
(needs `trivy` on PATH, a reachable cluster for the k8s test, and a built binary):

```bash
make build
DRAUGR_BIN="$PWD/bin/draugr" go test -tags integration ./test/integration/...
```

A test that cannot run skips and names what it was missing: a tool, a registry, or a fixture
whose advisories no longer show the difference the test measures. The workflow sets
`DRAUGR_INTEGRATION_STRICT=1`, which makes a missing tool or registry a failure on every run.
`DRAUGR_INTEGRATION_DRIFT_FAILS=1` does the same for a drifted fixture, and the workflow sets it
only on `main` and the nightly run, where a red suite raises an issue. Advisory data moves with no
change to the tree, so drift gates no pull request and no release.

The Notary Project signing test pushes to a registry on a loopback port, which the workflow starts.
To run it locally, start one and name it:

```bash
docker run -d --rm --name draugr-registry -p 127.0.0.1::5000 registry:2.8.3
export DRAUGR_INTEGRATION_REGISTRY="localhost:$(docker port draugr-registry 5000/tcp | cut -d: -f2)"
```

In CI they run in the dedicated **Integration** workflow, on every pull request, on `main`, nightly,
on demand, and against a release tag. It is a required check, so expect a pull request to spend
several minutes on a kind cluster before it can merge, unless its diff is nothing but prose,
pictures or release notes, which the job recognizes and reports in seconds.
[`scripts/integration-needed.sh`](scripts/integration-needed.sh) holds that list, and it names what
cannot reach the suite rather than what can: a path it has never heard of runs the suite.

### Sealed scenarios

`TestSealedScenarios` scans each directory under
[`test/integration/testdata/ecosystems/`](test/integration/testdata/ecosystems/README.md) in a
container started with `--network none`, against advisory databases generated from
`advisories.yaml`, and asserts exact results: what `draugr init` proposes, every finding, and a
normalized copy of `results.sarif` and `report.json`. In CI it is a required job of its own,
`Integration (sealed scenarios)`, which runs beside the kind job. Locally it needs Docker plus
the scanners `draugr tools install --all` provides:

```bash
make build
PATH="$HOME/.draugr/bin:$PATH" DRAUGR_BIN="$PWD/bin/draugr" \
  go test -tags integration -run TestSealedScenarios ./test/integration/
```

`-update-sealed` rewrites the golden reports after an intended change. It never rewrites
`expected.yaml`: that file states what the scan has to find, and changing it is a decision to make
in review.

A `diff-` scenario also compares this tree's scan with a base report an earlier release wrote, as a
pull request is compared on the day its pipeline upgrades. The base follows the releases: once it is
older than the two newest in `CHANGELOG.md`, `TestEachSealedBaseIsFromARecentRelease` fails until
`base.release` names the newest one and the base is written again by it:

```bash
DRAUGR_BIN=<that release's draugr> PATH="$HOME/.draugr/bin:$PATH" \
  go test -tags integration -run 'TestSealedScenarios/diff-' ./test/integration/ -write-sealed-base
```

### Live and air-gapped runs

The Integration workflow runs the same scenarios outside the pull request tier, in these jobs:

| Job | Runs | What it asserts |
|---|---|---|
| `live` | nightly, on demand | each scenario and draugr-demo, scanned with the network against the latest databases, match `live.yaml`: the packages and files found, and the scanners that found them |
| `airgapped` | nightly, on demand, every release tag | each scenario, scanned with `--offline` and no network from a home prepared as [`docs/guides/air-gapped.md`](docs/guides/air-gapped.md) says, finds what `expected.yaml` lists or its control reports an error, and every Trivy scan carries `--offline-scan` |

A difference in `live.yaml` is proposed as a pull request from the `live/expectations` branch. A
scenario that stops reporting an ecosystem or a control fails the job and is not recorded.

```bash
make build
export PATH="$HOME/.draugr/bin:$PATH" DRAUGR_BIN="$PWD/bin/draugr"
DRAUGR_LIVE=1 DRAUGR_LIVE_DEMO=../draugr-demo \
  go test -tags integration -run TestLive ./test/integration/ -update-live
DRAUGR_AIRGAPPED=1 go test -tags integration -run TestAirGapped ./test/integration/
```

## Pull requests

1. **Branch** from `main` and keep PRs focused.
2. **Add tests** for new behavior; keep coverage healthy for the packages you change.
3. **Update docs** in the same PR when behavior changes (the colocated `.md` for an
   integration, plus `docs/` and the `CHANGELOG.md` `[Unreleased]` section where user-facing).
   Registering a controller, scanner or surveyor without its colocated `.md` and a linking row
   in [`docs/reference/catalog.md`](docs/reference/catalog.md) fails
   `TestEveryPluginHasColocatedDocs`, a doc nothing links to is a doc nobody finds.
4. **Green CI**, build, lint, tests, and the vulnerability scan must pass.
5. Write clear commit messages describing the *why*, not just the *what*.

## Conduct & security

- This project follows its [Code of Conduct](CODE_OF_CONDUCT.md).
- Please report security issues privately per [SECURITY.md](SECURITY.md). Do **not** open a
  public issue for a vulnerability.

## License

By contributing, you agree that your contributions are licensed under the project's
[Apache License 2.0](LICENSE).
