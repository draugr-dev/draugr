---
title: CLI reference
description: Every Draugr command and flag, from scan and diff to survey, doctor, and tools.
section: Reference
order: 10
---

# CLI reference

All commands accept these **global flags**:

| Flag | Default | Description |
|------|---------|-------------|
| `--log-level` | `info` | `trace`, `debug`, `info`, `warn`, `error` (or `log.level` in [`draugr.config.yaml`](#draugr-config)) |
| `--log-format` | `console` | `console` (human-readable, colorized on a terminal), `json`, or `text` (or `log.format` in `draugr.config.yaml`) |
| `--log-file` | - | Also append every record to this file, at `trace` level and unclamped |
| `--offline` | `false` | Make no network calls (also `DRAUGR_OFFLINE=1`, or `offline: true` in `draugr.config.yaml`) |
| `--config` | - | Machine/organization settings file, used instead of the discovered ones (also `DRAUGR_CONFIG`) |

`draugr.config.yaml` is read when a command starts, before it reads a descriptor, so `log.level`,
`log.format` and `offline` hold for every record the command writes and every network call it
makes. See [precedence](../guides/configuration.md#flags-always-win) for what wins over the file.

**`--offline`** says once that this machine has no network, and every place Draugr would reach out
honors it. An offline scan reaches only the targets the descriptor names. Anything else the
descriptor or a flag names that is off this machine is not reached. Optional fetches are skipped
with a line saying so. A command whose whole purpose is to download (`feeds update`,
`tools install`, `self-update`) refuses and names what it would have fetched. `survey` refuses too,
naming the surveyors it would have asked. Three cases follow from the rule:

- **Delivery.** A publisher that delivers off this machine (an issue, a pull-request comment, a
  code-scanning upload, a Draugr server) is not run, and the run logs `not delivered: offline` naming
  each one. The `file` publisher still writes, so add one to keep the reports for later. The verdict and exit status are the same as online.
- **VEX.** A [VEX source](saga-schema.md#reading-a-suppliers-vex-componentsvex-configvexsources) at a `url`, or in a `repository` that is not on this
  machine, refuses the run, because without the supplier's statements the findings they cover read
  as if nobody had judged them. Download the document on a connected machine and name the copy with
  `path` on the entry.
- **Fragments.** A fragment in a remote repository refuses the run in the same way; scan the
  flattened descriptor from `draugr validate <saga> --resolved` instead.

A scan runs against whatever each tool already has on disk, and a tool with nothing on disk
reports an error rather than a clean result. A descriptor's
[dependency-health](saga-schema.md#dependency-health-configdependencyhealth) lookup is not made, and
`SIGNALS` says its two rows were not read. The
[provenance](../../internal/scanners/cosign.md#data) control checks signatures only against a trust
root on disk, `config.controls.provenance.trustRoot`, and without one it reports an error naming
that setting; a signature only the Sigstore transparency log could confirm is reported as not
checked.

`draugr doctor` lists every host a scan contacts besides its targets, per control, so a runner can
be prepared from that list rather than one failure at a time. See
[running air-gapped](../guides/air-gapped.md).

**Seeing what Draugr is doing.** `--log-level debug` narrates the run: what was planned, the
**exact command** handed to each scanner with its working directory, duration and exit code,
cache hits, findings per control, and aggregation.

```console
$ draugr scan . --controls iac --log-level debug
18:16:05 DEBUG  planned job control=iac scanner=trivy-config target=https://github.com/draugr-dev/draugr@ target_kind=repository
18:16:06 DEBUG  scanning control=iac scanner=trivy-config target_kind=repository
18:16:06 DEBUG  ran external tool tool=trivy argv="trivy fs --debug --scanners misconfig --format json … /tmp/draugr-repo-48213-964636929" duration=757ms stdout_bytes=105881 dir=/tmp/draugr-repo-48213-964636929
18:16:06 DEBUG  ran external tool tool=trivy argv="trivy convert --quiet --format sarif /tmp/draugr-trivy-config-431477641.json" duration=48ms stdout_bytes=37967 dir=/tmp/draugr-repo-48213-964636929
18:16:06 DEBUG  scan complete control=iac scanner=trivy-config findings=14 duration=903ms
```

**When a control fails.** A control whose scanner exits badly is reported as an error rather than
a pass, and the error carries the tool's own first line of output:

```
CONTROLS
  dast  ERROR  did not run
        nuclei: run nuclei: exit status 1: could not read templates: no such file or directory
```

That one line is usually enough. When it isn't, `--log-level trace` relays everything the
scanner printed, verbatim, along with the exact argv Draugr ran:

```bash
draugr scan . --log-level trace 2>trace.log
```

A relayed stream is printed as a block rather than escaped onto one line, so it reads the way the
tool wrote it:

```console
10:35:10 TRACE  tool stdout tool=trivy
  ┌ stdout
  │ {
  │   "version": "2.1.0",
  │   "runs": [
  …
  └
```

Trace is verbose, and is for when the summarized line has not answered the question. Logs go to
stderr, so `2>trace.log` keeps them out of a report on stdout.

**`--log-file`** writes every record to a file at trace level, with each relayed stream whole. The
terminal keeps the `--log-level` asked for, and clamps a relayed stream with a note saying how much
was left out:

```bash
draugr scan .                       # nothing on screen but the report
draugr scan . --log-file draugr.log # …and the whole run in a file
```

The file is **appended**, not truncated, so a second run that reproduces a problem adds to the
first. It is written `0600` and never colored. A `--log-file` that cannot be opened **fails the
run** rather than being skipped.

**Reading a dense log.** The `console` format gives each part of a record its own weight, so the
shape of a line is legible before its content: the **message** strongest, because it is what you
scan for; the level colored; timestamps and attribute keys dimmed; values plain. An `error`
attribute and a non-zero `exit_code` are colored as well.

Color changes the rendering and never the text, so records stay greppable. `NO_COLOR=1`, a pipe
or a redirect give the same output without the escapes, and `--log-format json` is unaffected by
all of it.

Telemetry is opt-in and a no-op until an endpoint is set. Draugr exports OpenTelemetry traces and
metrics over OTLP and reads the standard variables, so anything that already collects OTLP needs
no Draugr-specific configuration:

| | |
|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | both signals, e.g. `http://localhost:4318` |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | traces alone, where they go somewhere else |
| `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` | metrics alone |

Setting none of them disables both exporters. The rest of the specification's variables (headers,
TLS, sampling) are read by the SDK and behave as they do everywhere else. Span attributes never
carry secrets.

---

## Environment

Every variable Draugr reads that you would set yourself. Flags win over variables, and variables
win over a settings file.

**Behavior**

| | |
|---|---|
| `DRAUGR_CONFIG` | the machine or organization settings file to read, instead of the discovered ones |
| `DRAUGR_HOME` | where Draugr keeps what it downloads, in place of `~/.draugr`. [`tools install`](#draugr-tools-install-tool) writes to its `bin/`, the tools' data goes to its `data/` and the feeds to its `feeds/`. What the tools write as they run, such as Trivy's database and Semgrep's settings, goes under `data/` too, as [`tools install`](#draugr-tools-install-tool) lists. Every command looks in its `bin/` before `PATH`, and [`doctor`](#draugr-doctor-sagayaml) names it. Must be an absolute path, because a relative one stops every command. `~/.draugr/config.yaml` stays where it is |
| `DRAUGR_OFFLINE` | make no network calls. Equivalent to `--offline` |
| `DRAUGR_NO_UPDATE_CHECK` | skip the check for a newer release, without disabling the rest of the network |
| `DRAUGR_NO_TIPS` | suppress the console's contextual tips |
| `NO_COLOR` | render without color. Honored whatever the terminal reports |

**Credentials.** Each is read at the moment it is needed and never written to a report, a log line,
a span attribute or a cache key.

| | Used by |
|---|---|
| `GITHUB_TOKEN` | `draugr survey github repos`; the `github`, `github-pr-comment` and `github-issue` publishers; `draugr tools outdated`, against GitHub's rate limit |
| `GITLAB_TOKEN` | `draugr survey gitlab projects`; the `gitlab-mr-comment` and `gitlab-issue` publishers |
| `AZURE_DEVOPS_EXT_PAT`, else `AZURE_DEVOPS_TOKEN` | `draugr survey azure repos` |
| `SYSTEM_ACCESSTOKEN` | the `azure-pr-comment` and `azure-work-item` publishers |
| `URLHAUS_AUTH_KEY` | the `urlhaus` scanner, the `threats` default. Free from <https://auth.abuse.ch/> |
| `VIRUSTOTAL_API_KEY` | the `virustotal` scanner, opt-in under `threats` |
| `DRAUGR_API_TOKEN`, `DRAUGR_API_URL` | the `draugr-api` publisher. `DRAUGR_API_URL` is the server the token goes to |

A publisher's `tokenEnv` names a different variable in place of its default. A descriptor names the
variable holding a credential and never the credential, because a descriptor is committed and a
token in one is a leaked token.

**Where a credential may go.** A descriptor and its fragments change by pull request, and the job
that runs them holds secrets their authors may not. These variables are how the pipeline, never the
descriptor, decides which of the job's secrets a descriptor may use and which server a token may
reach. Each is comma-separated, and a name or origin it does not list is refused before anything is
sent.

| | |
|---|---|
| `DRAUGR_TOKEN_ENVS` | variables a descriptor's `tokenEnv` may name, besides each publisher's own. A dast `auth.tokenEnv` has no default, so every one must be listed |
| `DRAUGR_API_ORIGINS` | origins a `draugr-api` publisher's `url:` may name, besides the origin of `DRAUGR_API_URL`. An origin is a URL's scheme, host and port, `https://host[:port]`; two URLs on one origin reach the same server |
| `DRAUGR_SAGA_ENVS` | variables a descriptor or fragment may substitute with `${{ VAR }}`, besides the [built-in CI metadata](saga-schema.md#substitution). Any other name fails the load. List only variables that hold no secret |

**Self-hosted forges**

| | |
|---|---|
| `GITHUB_API_URL` | GitHub Enterprise Server's API, including `/api/v3`, for `survey github repos` and the GitHub publishers |
| `GITLAB_URL` | a self-managed GitLab, for `survey gitlab projects` |
| `AZURE_DEVOPS_URL` | Azure DevOps Server, without its collection, for `survey azure repos` |

**Observability**

`OTEL_EXPORTER_OTLP_ENDPOINT` and its per-signal variants, above.

In a pipeline Draugr also reads the CI platform's own variables to work out where it is running
and which change it is looking at. You do not set those; the platform does.

---

## `draugr init [dir]`

Scaffold a `draugr.saga.yaml` for a project (default: the current directory) from what its tree
holds. It writes the components and their repositories, and
[`config.detect: true`](saga-schema.md#configdetect) for the controls: every run turns on `sca`,
`secrets` and `sast` and what the files call for, so the file does not go stale when a Dockerfile or
a `go.mod` is added. `draugr doctor` lists what was turned on and why. The tree adds stubs and
comments to the file, and with nothing that serves, no host is written. Edit it, then `draugr scan`.

| Found in the tree | Turned on by `detect`, or written |
|---|---|
| `go.mod`, including one that requires nothing | `sast.gosec` · `config.reachability.analyzers: [govulncheck]` |
| Copied JavaScript: anything under `vendor/`, or `*.min.js` or a file named for its release, unless it is named as a test (`*.test.js`, `*.spec.js`) | `sca.retirejs` |
| `setup.py`, `pdm.lock` | `sca.grypeFs`, since Trivy reads neither |
| `Cargo.lock` | `sca.osvScanner`, which reads RustSec advisories Trivy misses |
| A requirements file named other than `requirements.txt`: `requirements-dev.txt`, `requirements/test.txt` | `sca.trivyFs.filePatterns` reaching it |
| Terraform or OpenTofu, a Terraform plan, Helm, Kubernetes, a Dockerfile, CloudFormation, an Azure Resource Manager template, an Ansible project | `iac` |
| A Dockerfile | a commented image entry, which the `images` control reads once `config.controls.images` turns it on |
| An OpenAPI or Swagger document, a Dockerfile with `EXPOSE`, a Kubernetes Service or Ingress, a Compose file with `ports:` | a commented host naming them, with `spec: path:` pointing at the OpenAPI document |
| A dependency file with no lockfile, or with no exact version | a comment on the component, and a row under `UNREAD` |
| A directory of docs, examples or tests, by the names [Non-shipping paths](saga-schema.md#non-shipping-paths) lists | an `ignore` line for it, with a comment |
| A `*.sarif` file, or a CI step that writes or uploads SARIF | a commented [`imports`](saga-schema.md#componentsimports) entry, with the control its findings go in |

The console lists what was found under `FOUND` and the dependency files no scanner can take
packages from under `UNREAD`. On a narrow terminal a `FOUND` row keeps the paths that fit whole and
counts the rest, `web/package-lock.json · +3`, or counts them all, `2 files`, where not even the
first fits. The HTML report's `Found` tab shows them whole.

The `ignore` lines are written commented out, one per line, so uncommenting one takes that directory
out of the scan. They stay commented because an ignored directory is read by no control, `secrets`
included, and a key committed to a test is still live. A name found once is written as that
directory, `docs/`. A name found in several places is written once for every depth,
`"**/testdata"`, with where it was found in the comment. A directory under `vendor/` is left out. A
zero-config scan of the same tree reads the same text, so it scans these directories and lists their
findings last, and says so under `FOUND`:

```yaml
components:
  - name: chart
    repositories:
      - url: .
        # ignore:
          # Documentation, examples and tests. Their findings are labeled and listed after
          # the shipped code's. Uncommenting a line stops every control reading it, secrets too.
          # - "**/testdata"   # tests · internal/render/testdata · internal/values/testdata
          # - docs/           # documentation
          # - tests/          # tests
```

An existing descriptor is not changed. Whether or not the lines are uncommented, the scan marks a
finding under one of these directories and lists it after the shipped code's, as
[Non-shipping paths](saga-schema.md#non-shipping-paths) describes.

A SARIF file another tool wrote is proposed as an [import](saga-schema.md#componentsimports),
commented out, because an import changes what a scan reads and what can fail it. init reads the
`*.sarif` files in the tree, and the steps of each workflow under `.github/workflows/` and of
`.gitlab-ci.yml` that write or upload SARIF:

- a step using an `upload-sarif` action, such as `github/codeql-action/upload-sarif`, which names
  the file in `sarif_file`
- CodeQL's `analyze` action
- a command with `--sarif`, or with a format flag such as `--format`, `-f`, `-o` or `--output` set
  to `sarif`
- an action input whose name holds `format` set to `sarif`, or that holds such a command

The file is the `.sarif` path the step names. Each entry names the control the tool's findings go in:

| Tool | Control |
|---|---|
| CodeQL, Semgrep, gosec, Bandit, Snyk Code | `sast` |
| Trivy, Grype, OSV-Scanner, Snyk Open Source, Snyk Container, dependency-check | `sca` |
| Trivy `config`, Checkov, KICS, Snyk IaC | `iac` |

A tool init does not know is proposed under `sast`, with a comment saying to check it. A file the tree
holds names its tool in its own `tool.driver.name`. A file a CI step writes and the tree does not
hold carries a comment to point `file:` at where the CI writes it, since an import reads a local
file. A step that names no file gets `file: ""`, which Draugr refuses until somebody fills it in.
The `FOUND` block lists the files under `SARIF` and the CI files under `SARIF from CI`.

```yaml
components:
  - name: shop
    repositories:
      - url: .
    # imports:          # SARIF another tool wrote. Uncommenting one changes what a scan reads
    #   - control: sast   # Semgrep · in the tree
    #     file: reports/semgrep.sarif
    #   - control: sca    # Trivy · .github/workflows/scan.yml
    #     file: trivy.sarif   # not in the tree · point it at where the CI writes it; an import reads a local file
```

Draugr's own output is not proposed: anything under `.draugr/`, and a file whose tool is Draugr,
wherever `-o` wrote it. Neither is a SARIF file under a directory of docs, examples or tests, which
holds a fixture rather than a report on this code. With `--per-directory`, an entry goes on the
component whose directory holds the file, or the directory the step runs in.

The descriptor is written to `[dir]/draugr.saga.yaml`, with `url: .`, and its `Next:` commands
`cd [dir]` first when it is not the working directory. With `-o` outside `[dir]`, or `-o -`, the
`url` is `[dir]` as given and the `Next:` commands run from the working directory.

A directory below the root that holds its own dependency file or `go.mod` is a part of the
repository. By default the descriptor has one component and names the parts in a comment;
`--per-directory` writes a component for each, scoped with `paths:`, and the root component
`ignore:`s them. A commented image entry goes on the component whose directory holds the
Dockerfile.

A JavaScript workspace member stays with its workspace root, whose lockfile resolves it. A member
is a directory the root `package.json` names under `workspaces` (npm, Yarn, Bun), as an array or as
`packages:` in an object, or one `pnpm-workspace.yaml` names under `packages:`. A member with a
lockfile of its own, or a dependency file of another ecosystem, is still a part.

`--per-deployable` gives a public website and an internal job built from one repository their own
exposure and criticality. It writes a component for each thing the tree builds or deploys, and
[`draugr classify`](#draugr-classify-sagayaml--directory) asks about each one separately. A
repository that builds one thing needs only plain `draugr init`. It reads three kinds of file:

- **Dockerfiles.** The build context is the directory that holds the Dockerfile.
- **Compose files** (`compose.yaml`, `docker-compose.yml` and their overrides). Each service with a
  `build:` uses that build's `context` and `dockerfile`, and its `image:` names the image. The
  Dockerfile a service builds belongs to that service and gets no component of its own. A service
  named again in a second Compose file in the same directory, such as an override, is the same
  service.
- **Kubernetes manifests** outside a Helm chart. Each Deployment, StatefulSet, DaemonSet, Job and
  CronJob contributes the images in its pod's `containers` and `initContainers`.

Each component is named after what deploys it: the Compose service, the Dockerfile's directory (with
`job` from `Dockerfile.job`), or the workload. Names that would collide gain the directory, `compose`
or the workload's kind. The comment beside the name says what deploys the component, and
`draugr classify` shows it when it asks; delete the comment and classify no longer shows it:

```yaml
components:
  - name: shop   # not deployed on its own · the source no Dockerfile, Compose service or workload builds from
    repositories:
      - url: .
        paths: [compose.yaml, deploy, tools]
  - name: web   # deployed by Dockerfile cmd/web/Dockerfile · Kubernetes Deployment web
    repositories:
      - url: .
        paths: [cmd/web, go.mod, internal]
    images:             # container CVEs, with config.controls.images: {enabled: true}
      - image: example/web:1.2
  - name: worker   # deployed by Compose service worker
    repositories:
      - url: .
        paths: [cmd/job, go.mod, internal]
    images:             # container CVEs, with config.controls.images: {enabled: true}
      - image: example/worker:2.0
  - name: cache   # deployed by Kubernetes StatefulSet cache
    images:             # container CVEs, with config.controls.images: {enabled: true}
      - image: redis:7   # no Dockerfile in this tree builds it · add builtBy: upstream to this image if somebody else publishes it
```

What each component carries:

- **`paths:`** is the build context. Where the context sits inside a module whose dependency files
  are above it, as one `go.mod` at the root behind two Dockerfiles is, those files are listed too, so
  each component reads the module's dependencies and ranks their findings by its own answers. A
  Compose `dockerfile` outside the context is listed as well. A context that is the whole tree gets
  no `paths:`.
- **Go code the module shares**, such as `internal/` above, is listed on every component built from
  that module, and a finding in it ranks by each component's own answers. A directory holding Go
  code is listed whole. A Dockerfile that shows no Go may still package a binary built from the
  module outside Docker, so the code stays listed. Where every stage of the Dockerfile starts from
  another language's runtime or a web server (`python`, `node`, `nginx`) and none runs `go`, a
  comment above `paths:` names the shared code and says to delete it if the image runs no Go.
- **`images:`** lists the image by name where the tree gives one: a Compose service's `image:`, or a
  workload's image that matches what a Dockerfile builds. An image matches a Compose service with the
  same repository, at any tag or digest, or a Dockerfile's component whose name is the last part of
  the image's repository. The workload then joins that component. With no name known, the image is
  left as a commented placeholder.
- **A workload whose image no Dockerfile in the tree builds** gets a component with that image and no
  `repositories:`.
- **A deployable that may not be deployed** keeps its component, and the comment beside its name says
  why and ends `delete this component if nothing deploys it`, for you to judge before classifying it.
  It is written for:
  - a Dockerfile or Compose file in a dot-directory such as `.oss-scanner/`;
  - a Dockerfile named as a base image, such as `Dockerfile.base`;
  - a Dockerfile in a directory named as a base image, such as `images/app_base/`, when another
    Dockerfile builds `FROM` an image named `app-base` and no Compose service builds this one;
  - a Compose service assigned `profiles:`, which a plain `docker compose up` does not start. The
    comment names the profiles that do.

The **root component** holds what no deployable builds from:

- **What it holds.** Its `paths:` name only that source: here the Compose file, the Kubernetes
  manifests and `tools/`. Directories of docs, examples and tests stay on it, Go code or not.
- **When none is written.** When nothing is left, or a deployable builds from the whole tree. When
  nothing in the tree is built, only run, it keeps the whole tree.
- **What git lists.** In a git repository init names only files git lists, so build output and files
  `.gitignore` names are left out. A new file no commit holds yet is named too: commit it before a
  scan, which reads commits.
- **What is skipped.** Descriptors and the `.draugr` directory are on no component. A Dockerfile,
  Compose file or Kubernetes manifest under docs, examples or tests is not read for deployables.
  Neither is a Dockerfile or Compose file under `.devcontainer`, which declares a development
  container, or one whose name holds `ci`, `test`, `tests`, `e2e`, `eval` or `evals` as a word, such
  as `docker-compose.ci.yml` or `Dockerfile.test`. What it builds from stays on the root component.

init prints a `--per-deployable:` line for each file it skipped or could not read or place, and for
a tree with nothing to deploy, where it writes the one component plain `draugr init` writes.
`--per-deployable` cannot be combined with `--per-directory` or `--fragment`.

| Flag | Default | Description |
|------|---------|-------------|
| `-o, --output` | `[dir]/draugr.saga.yaml` | Path to write, relative to the working directory rather than `[dir]` (`-` for stdout). With `--fragment`, the default is `[dir]/draugr.saga-fragment.yaml` |
| `-f, --force` | `false` | Overwrite an existing file |
| `--per-directory` | `false` | Write a component for each directory that holds its own dependency file |
| `--per-deployable` | `false` | Write a component for each Dockerfile, Compose service with `build:` and Kubernetes workload |
| `--fragment` | `false` | Write a Saga fragment: one component, no release and no policy |

```bash
draugr init                 # write draugr.saga.yaml for the current project
draugr init -o - | less     # preview without writing
draugr init --per-directory # one component per directory with its own dependency file
draugr init --per-deployable # one component per Dockerfile, Compose service and workload
draugr init services/api    # write services/api/draugr.saga.yaml
draugr init services/payments --fragment    # a Saga fragment, component named for the directory
```

For an instant scan with no file at all, use zero-config `draugr scan .` (below).

## `draugr scan [saga.yaml | dir]`

Load a descriptor, run the applicable controls, and produce a pass/fail verdict. Prints a
human-readable **console** summary to stdout by default (`--format` for other formats).
**Exits non-zero when the verdict is `fail`.**

**A descriptor in the directory wins.** Point `scan` at a directory, or omit the argument, and it
uses the descriptor there if one exists. Everything that file declares applies: the controls chosen,
the components, and the exposure and criticality that drive prioritization.

A descriptor is any file in that directory, not below it, whose name ends in `.saga.yaml` or
`.saga.yml`:

```
draugr.saga.yaml    web.saga.yaml    .saga.yaml    api.saga.yml
```

If the descriptor cannot be read, the scan **fails** rather than falling back to zero-config.

**More than one descriptor stops the scan.** On a terminal it asks which one to use; anywhere else
it lists them and exits non-zero. Name the file to skip the question:

```bash
draugr scan ./web.saga.yaml
```

**With more than one component, the report breaks the verdict down by component**, each judged by
the same policy as the run, so the parts cannot disagree with the whole. Components with nothing
against them are listed as passing, and findings from project-wide controls (which belong to no
component) are counted separately.

**A surface with no control enabled is called out.** A component that declares repositories,
images, hosts, clusters or cloud accounts with every control for that surface off gets a
`not-checked` row under `CAVEATS`, naming the controls that are off:

```
CAVEATS  do not fail the run · config.gate.failOnCaveats lists the kinds that do
  not-checked · worker
    hosts  controls off: dast, headers, tls
```

**So is a scanner the descriptor turns off.** The row names what went unchecked, the control or a
single image, and the scanner that is off:

```
CAVEATS  do not fail the run · config.gate.failOnCaveats lists the kinds that do
  not-checked · worker
    sca                   no scanner on · trivy-fs off
    ghcr.io/acme/job:1.4  provenance skips it · cosign off
```

An [import](saga-schema.md#componentsimports) for the control in that component counts as a scanner. A scan with
nothing left to run fails.

A caveat fails the run only when `--fail-on-caveats` or
[`config.gate.failOnCaveats`](saga-schema.md#configgate) lists its kind.

**Contextual tips.** After a console scan, up to two rows that depend on the run may be added to
`TRY`, in this order of precedence. None of them affects the verdict:

| Tip | Shown when |
|---|---|
| `--fail-on P2` | The gate is on severity, the run passed, and it carries P1 or P2 findings |
| `builtBy: upstream` | The `images` control has findings and no component or image declares `builtBy` |
| `--cache-dir <dir>` | The run took a minute or more and `--cache-dir` is unset |
| `draugr controls` | A declared surface has no enabled control |
| `draugr tools install <tool>` | A scanner that ran is on `PATH`, was not installed by Draugr, and is one Draugr can install |

Beside those, `TRY` has a row for each control that is off for a surface another enabled control
already examines, such as `tls` with `headers` on for a host, or `secrets` with `sca` on for a
repository. The row is the key that turns it on and what the control finds, and it names the
components that have it off where others have it on. These rows are not capped:

```
  config.controls.sast.enabled: true     find patterns in a repo's own code that let somebody in (static analysis)
  config.controls.secrets.enabled: true  find passwords and keys committed by accident
```

`--no-tips`, `DRAUGR_NO_TIPS=1` or `output.tips: false` in [`draugr.config.yaml`](#draugr-config)
turns all of them off.

`TRY` also points at what the console left out. These rows are not capped, and `--no-tips` leaves
them in place:

| Row | Shown when |
|---|---|
| `--top 0` | The ranked list stopped short or put several findings on a row, or a list under `--view actions` stopped short |
| `--report json,sarif,html -o .draugr/out` | A block stopped short, at `… and 4 more` or `… and 4 more findings, not listed.`, or `--top 0` listed every finding, and the run writes no HTML report. In every view, `--view compact` included. The run it suggests writes the HTML report beside the files `draugr explain`, `--base` and `draugr diff` read, where `explain` looks for them. With `-o` set, the row is `--report` with the formats the run writes and `html`, because `--report` replaces its default |
| `--evidence` | A caveat row stands for several files, such as `Cargo.lock ×2`, and `--evidence` is off |

Under a run that listed findings, in the findings and actions views, `TRY` also names
[`config.exclude`](saga-schema.md#configexclude), where a finding that does not apply, or a risk
accepted on purpose, is set aside. A [zero-config](#draugr-scan-sagayaml--dir) run offers
`draugr init` instead, which writes the file the entry goes in:

```
  config.exclude                     set aside; findings stay, suppressed
    - rules: [<full rule id>]
      paths: [<file without :line>]
      reason: <why it is set aside>
      expires: <YYYY-MM-DD>
```

Every view prints a rule id whole, however long, so an id copied from a row matches as
`config.exclude` reads it: whole, or with `*` for any run of characters. The short name an
action's title quotes is not the id, and matches nothing. `paths` takes the file as the finding's
row prints it, without the `:line`. Without `paths`, the entry sets aside every finding of the rule
in every file, including ones a later run finds. After the `expires` date the finding counts again.

A run that writes report files lists them under `REPORTS`, above `TRY`, each as a path and what it is
for, the HTML report first:

```
REPORTS
  .draugr/out/report.html    every finding, searchable and filtered by component
  .draugr/out/results.sarif  what draugr explain, --base and draugr diff read
  .draugr/out/report.json    the whole run, for a script
```

**A run ends on its answer.** The last lines of a console scan, under `TRY`, repeat the verdict
and the counts, name what fails the run, and give the first row of `FIX FIRST` again:

```
DRAUGR  FAIL  3 P1 3 P2 3 P3 1 P4
  iac, sast, sca and secrets fail · dast errored
  FIX FIRST  CVE-2019-10906 · jinja2 2.10 → 2.10.1 · app/requirements.txt:5
```

| Line | Shown when |
|---|---|
| The verdict and counts | Always. A clean run reads `no findings`, and a scoped or partial run adds what it covered, such as `scoped to 1 of 3 components and the sast control`. A run that passes and left files unread adds `partial: 2 files unread`. Where several components report one finding (from a file they share, or the same advisory against the same package version in their lockfiles), each counts it at its own band, so the bands can add up to more than there is to fix. The line then adds `· 373 distinct findings`, the count with each finding once. Findings in different repositories or images stay separate |
| What fails the run | A control fails (`sca fails`), a control shows `ERROR` under `CONTROLS` because its scanner hit a scan error (`dast errored`), or a caveat fails the run, named by kind and component (`unread-files in api and storefront fail the run`) or, where that would pass the terminal's width, by kind alone or counted (`2 caveats fail the run`) |
| `FIX FIRST` | The run listed `FIX FIRST`, in the findings view and `--view compact`. The rule id and location are printed whole; where the line would pass the terminal's width or 96 columns, the location goes on the line under the rule, and the fix with it where the rule and the fix alone would pass it |

### Installing a missing scanner

On a terminal, a scan that needs a scanner `draugr tools install` fetches and cannot find asks
before it starts:

```
semgrep and trivy are not installed, so iac, sast and sca would not run.
Install them now with draugr tools install semgrep trivy? [Y/n/never]
```

| Answer | Does |
|---|---|
| Enter, `y` or `yes` | installs them, at the version the config pins if it pins one, then scans |
| `n`, or anything else | scans without them; the affected controls read `<tool> not installed`, and a scanner a [zero-config](#draugr-scan-sagayaml--dir) scan chose from the tree is a `not-checked` caveat instead |
| `never` | scans without them and writes `output.offerInstall: false` to `~/.draugr/config.yaml`, or to the file `--config` or `DRAUGR_CONFIG` names |

It asks only when stdin, stdout and stderr are all terminals, and never with `--offline`, so a
pipeline, an assistant and a redirected report scan as before. The tools a scan needs are the ones
[`draugr doctor`](#draugr-doctor-sagayaml) checks, narrowed by `--controls`. A tool Draugr does not
fetch is not offered.

### While a scan is running

A scan plans one job per repository, image, host and cluster and runs them concurrently. On a
terminal it redraws a progress display: how many jobs have finished, then a row per control and
scanner with its finished and total jobs.

```
Scanning 1/2
  ▸ secrets/gitleaks                   1/2
```

A row's mark is `·` before its jobs start, `▸` while one runs, `✓` when all have finished and `✗`
when they have finished and one failed. A row whose oldest running job has taken two seconds or more
shows how long, and the first line adds the run's elapsed time and the count of failed jobs. While a
scanner refreshes its data before the jobs start, the first line reads `Refreshing` and names the
data. The display is erased before the report.

It is drawn **only when stderr is a terminal**, so a report on stdout stays parseable when piped and
a CI log carries no frames. `--no-tips`, `DRAUGR_NO_TIPS=1` and `output.tips: false` turn it off
along with the tips.

### What the run cost

Under `--evidence`, the `run` row accounts for the run:

```console
$ draugr scan . --controls secrets --cache-dir .draugr/cache --evidence
…
  run         1 job in 16ms · secrets took the most scanner time, 15ms · 1 from cache, oldest 9m0s
  memory      gitleaks used the most, 60 MiB at its peak · Draugr itself 49 MiB · 63 GiB available
```

The row holds, in order, the job count and the run's wall-clock time; the concurrency limit, where
the run had more jobs than it; the control with the most scanner time, summed across its jobs;
how many jobs were answered from [the cache](#using-the-cache-in-a-scan) and the age of the oldest
entry used; time spent waiting for a tool's own cache; and scanner data refreshes of a second or
more.

The `memory` row names the scanner whose largest process used the most memory, and that process's
peak; Draugr's own peak; and the memory the run could use, which is the machine's or the lowest
container limit above Draugr. Each figure is one process at its peak, not a total of what ran at
once. `report.json` keeps every job's figure under `stats.jobMemory`.

### Scoping a run

`--components` and `--controls` narrow a run to the named components and controls without
touching the descriptor:

```bash
draugr scan --components app,frontend
draugr scan --controls sca
draugr scan --components app --controls sca --log-level debug
```

**`--labels`, `--exposure` and `--criticality` select components by what they declare** rather
than by name, so the selection follows the descriptor as components are added.

```bash
draugr scan --labels team=web                  # what the web team owns
draugr scan --labels team=web --labels tier=1  # the web team's tier-1 components
draugr scan --exposure public                  # everything internet-facing
draugr scan --exposure public --criticality critical
```

Values within one flag are alternatives and the flags narrow together, so `--labels team=web
--labels team=payments` is either team and `--labels team=web --exposure public` is that team's
public components. `--labels` reads the component's own [`labels`](saga-schema.md), which is the
organization's vocabulary. `--exposure` and `--criticality` are Draugr's own, so a value that is
not one of them is refused by name:

```
draugr: --exposure: no such exposure "pubic" (want one of: public, authenticated, internal, restricted)
```

**A selector that matches nothing is an error**, not an empty run. The error offers the values
that key does have:

```
draugr: --labels team=nope matches no component (this descriptor uses team=platform, team=web)
draugr: --labels squad=web matches no component (no component declares label "squad")
```

The selector is resolved to component names before the run starts, so the console's scope line, the
component list and the SARIF analysis category all describe what was covered. `results.sarif` also
records the selector itself.

The scope flags apply to one run and change nothing in the descriptor.

**A scoped run still gates**, and the line under its band counts names the scope:

```console
$ draugr scan --components web --controls secrets
DRAUGR  FAIL  storefront 1.0  567ms

 5 P1 0 P2 0 P3 0 P4
 Scoped to 1 of 3 components and the secrets control.

CONTROLS
  secrets  FAIL   5 P1
…
COMPONENTS
  web     FAIL   5 P1
  api     not scanned
  worker  not scanned
```

Components outside the scope are **listed as `not scanned`**, so the breakdown never shows a
skipped component as one that passed.

The scope travels into the artifacts too: `report.json` gains a `scope` object, and the SARIF
carries it as run provenance. Both are absent on an unscoped run.

**[`draugr diff`](#draugr-diff-basesarif-headsarif) refuses reports of different scope**, because
a finding outside the narrower scan would be reported as fixed. Two runs of the same scope compare
normally.

A component or control name that matches nothing is an **error** listing what the descriptor
declares:

```
draugr: --components: this descriptor declares no component "frontnd" (it has: api, web, worker)
```

The scope flags change **what runs**, and so the verdict.
[`--min-priority`](#what---min-priority-narrows) changes only what is *printed* from a full run.

**Zero-config.** A directory with no descriptor is scanned with the descriptor
[`draugr init`](#draugr-init-dir) would write for it, read from the same tree: one component with
`sca`, `secrets` and `sast`, and the controls and scanners the files call for.

| In the tree | Turned on |
|---|---|
| infrastructure code, such as a Dockerfile, Terraform or a CloudFormation template | `iac` |
| a `go.mod` | `sast.gosec`, and `govulncheck` as the reachability analyzer |
| copied JavaScript, such as `jquery.min.js` | `sca.retirejs` |
| a requirements file Trivy opens only by pattern, such as `requirements-dev.txt` | `sca.trivyFs.filePatterns` |
| a file only Grype reads, such as `setup.py` or `pdm.lock` | `sca.grypeFs` |
| a `Cargo.lock` | `sca.osvScanner` |

What `init` writes commented out stays off: the `images:` entry for a Dockerfile, and the host for
an OpenAPI document. The report gains a `FOUND` section after `CONTROLS`, in the console, HTML and
markdown reports, listing each kind of file, its paths and what the run did with it; `draugr init`
prints the same rows. A run from a descriptor has a `FOUND` section only when it sets
[`config.detect`](saga-schema.md#configdetect), which turns the controls on the same way.

A scanner the tree called for that cannot run on this machine, because its tool or the runtime it
runs on is missing, is turned off for the run after the
[install offer](#installing-a-missing-scanner). Its `FOUND` row writes it `off`, as in
`sca · gosec off · govulncheck off`, and `CAVEATS` lists it as `not-checked` with the files that
called for it and what is missing, such as `govulncheck needs Go` or
`gosec not installed · draugr tools install gosec`. The run is not marked incomplete for it. A
missing `trivy`, `semgrep` or `gitleaks` fails the control that needs it, except for `iac`, which is
turned off and listed the same way. A descriptor that sets `config.detect` is treated alike, except
that a scanner it names under `config.controls` fails its control when it cannot run.

A zero-config run names no key of a file you do not have yet:

- `FOUND` reads `findings not read` for a SARIF file, not `imports off`.
- `CAVEATS` opens with `do not fail the run`, and an unread file's reason leaves out
  `add to ignore`.
- `TRY` offers `draugr init  writes draugr.saga.yaml: imports, ignores and exclusions` in place of
  a `config.exclude` entry. It lists no row that turns on a control, and no `--view` row when
  nothing was found.

The line `No *.saga.yaml here, scanning <dir>.` is printed to stderr, with the directory's absolute
path, so machine formats on stdout stay clean. The project, component and repository names are the
ones `draugr init` writes (`My.Service` becomes `my-service`), and a scan of the working directory
records its repository `url` as `.`. `draugr diff` between a zero-config run and the first run after
`init` therefore reports shared findings as unchanged.

```bash
draugr scan            # zero-config: scan the current repo
draugr scan ./service  # zero-config: scan another repo directory
draugr scan draugr.saga.yaml   # full control from a descriptor
```

The flag tables below follow the groups in `draugr scan --help`.

**What is scanned**

| Flag | Default | Description |
|------|---------|-------------|
| `--components` | - | Scan only these components; the verdict says what it covered |
| `--labels` | - | Scan only components carrying these `key=value` labels; repeat for more, one key twice means either value |
| `--exposure` | - | Scan only components declaring one of these exposures: `public`, `authenticated`, `internal`, `restricted` |
| `--criticality` | - | Scan only components declaring one of these criticalities: `critical`, `important`, `supporting` |
| `--controls` | - | Run only these controls; the verdict says what it covered |
| `--working-tree` | `false` | Scan local repositories as they are on disk, uncommitted work included. See [below](#--working-tree-for-the-loop-of-fixing-something) |

**What fails the build**

| Flag | Default | Description |
|------|---------|-------------|
| `--fail-on` | `P1` | What fails the gate, in either vocabulary: a priority band (`P1`–`P4`) or a severity (`critical`, `high`, `medium`, `low`). A severity is compared with each finding's [ranked severity](../concepts/verdict-and-gating.md), after the control's floor and every signal. Overrides [`config.gate.failOn`](saga-schema.md#configgate); `P1` applies when neither sets one. Refused when a threshold under `config.gate.controls` for a control the run judges is in the other vocabulary, since those keep applying under the flag |
| `--fail-on-priority` | - | Deprecated: write the band in `--fail-on`. Refused together with `--fail-on` |
| `--fail-on-caveats` | - | Kinds of caveat that fail the run as an error does: `not-checked`, `not-measured`, `unread-files`, `unread-checks`, `unbound-imports`, `uncommitted-files`, or `none`. Overrides [`config.gate.failOnCaveats`](saga-schema.md#configgate) |
| `--base` | - | The `results.sarif` of a scan to compare this one against, by the comparison [`draugr diff`](#draugr-diff-basesarif-headsarif) makes. With a gate on new findings set, the verdict and the exit code come from what this scan reports and the base does not. See [below](#gating-on-new-findings) |
| `--fail-on-new` | - | The gate on new findings: a priority band (`P1`–`P4`) or a severity (`critical`, `high`, `medium`, `low`). Overrides [`config.gate.failOnNew`](saga-schema.md#configgate) |
| `--trust-descriptor-change` | - | The digest a comparison printed for this scan's descriptor. That descriptor decides the comparison with `--base` in place of the base's. Refused without `--base`. See [below](#draugr-diff-basesarif-headsarif) |
| `--no-gate` | `false` | Report the verdict, and the outcome of the gate on new findings, but exit 0 on a fail, for producing a report to compare later, where [`draugr diff`](#draugr-diff-basesarif-headsarif) is the gate |
| `--allow-scan-errors` | `false` | Treat a control whose scanner could not run as a warning rather than a failure. The verdict line then carries `partial`, with the number of targets not reached. A run that planned no jobs at all still fails |

**Exploitability data**

| Flag | Default | Description |
|------|---------|-------------|
| `--kev` | - | CISA KEV catalog: a file path, or `cache`/`auto` to read `~/.draugr/feeds`. A CVE on it is escalated to critical. Overrides `config.exploitability.kev` |
| `--epss` | - | FIRST EPSS scores: a file path, or `cache`/`auto` to read `~/.draugr/feeds`. A CVE at/above `--epss-threshold` is bumped one level. Overrides `config.exploitability.epss` |
| `--epss-threshold` | `0.5` | EPSS probability (0–1) that triggers a severity bump. `0` turns EPSS off. Overrides `config.exploitability.epssThreshold` |

**Output**

| Flag | Default | Description |
|------|---------|-------------|
| `--format` | `console` | What to print: `console`, `markdown`, `json`, `sarif`, `vex`, `template` |
| `-o, --output` | - | Directory to write reports into: `report.json` and `results.sarif` unless `--report` says otherwise, and one SBOM per target when [`config.sbom`](saga-schema.md#sbom-generation) is set |
| `--report` | `json,sarif` | Formats to write into `-o`: `console`, `evidence`, `html`, `json`, `junit`, `markdown`, `sarif`, `code-scanning` (the `sarif` report as GitHub code scanning accepts it), `vex`, and the `gitlab-*` reports. Replaces the default rather than adding to it. See [below](#--format-prints---report-writes) |
| `--view` | `findings` | What the report shows: `findings`, `actions`, `compact` or `verdict` |
| `--group` | - | Deprecated. `--group action` is `--view actions`, `--group none` is `--view findings` |
| `--evidence` | `false` | Console: also print what stands behind the verdict: tool provenance, what each control measured against, the scanned revision, and what the run cost. `--report evidence` writes the same content to a file |
| `--top` | `10`, or `3` under `--view actions` | Console: how many rows the ranked list shows. Findings of one rule at one priority in one component and repository share a row. Under `--view actions`, actions listed in each list. `0` = every finding, one row each. A shared row reads `G115 · 250 findings in 18 files` |
| `--min-priority` | - | List findings at or above this priority band (`P1`–`P4`). Narrows what is printed; `results.sarif` and publishers keep the full set. See [below](#what---min-priority-narrows) |
| `--artifact-min-priority` | - | Narrow `results.sarif`, `code-scanning.sarif` and `report.json` in `-o` to this band, and record the band in the two SARIF files. Without one of those files to write, the run says the flag changed nothing. See [below](#what---min-priority-narrows) |
| `--compact` | `false` | Deprecated. Use `--view compact` |
| `--template` | - | Inline Go `text/template` (with `--format template`) |
| `--template-file` | - | Go `text/template` file (with `--format template`) |
| `--no-tips` | `false` | Suppress the console's contextual tips and progress line (also `DRAUGR_NO_TIPS`, or `output.tips: false` in `draugr.config.yaml`) |

`--view` takes:

- `findings`: a block per finding, saying what it is, what is known about it, and where. The
  findings of one rule at one priority in one component and repository share the block of the
  first of them, which counts them, and `--top 0` gives each its own.
- `actions`: a row per thing to do, saying how many findings it clears. See
  [what to fix first](../concepts/what-to-fix-first.md).
- `compact`: one line per finding; in `json` and `sarif` output, no indentation and no rule
  documentation. See
  [machine-readable output](../guides/reports-and-publishers.md#compact-output-for-tools-and-agents).
- `verdict`: the verdict, the count in each band, each control's result and where the reports
  went, and nothing that names a finding. For a log people other than the ones who fix the
  findings can read, such as a public repository's GitHub Actions log. Only the console changes:
  `--format json`, `--format sarif`, the `-o` files and what each publisher delivers are the
  `findings` view's, every finding included.

Under `--view verdict` the console prints:

```
DRAUGR  FAIL  draugr-demo 0.0.0  34.5s

 3 P1 3 P2 3 P3 1 P4

CONTROLS
  iac       FAIL   1 P1 1 P3
  licenses  pass   1 P3
  sast      FAIL   1 P2 1 P3
  sca       FAIL   2 P1 1 P2 1 P4 · 2 files unread
  secrets   FAIL   1 P2
  dast      ERROR  did not run

CAVEATS  do not fail the run · config.gate.failOnCaveats lists the kinds that do
  unread-files  2  in payments

SIGNALS
  KEV   not read · --kev auto reads it
  EPSS  not read · --epss auto reads it

Gate: fails on P1.

REPORTS
  out/results.sarif  what draugr explain, --base and draugr diff read
  out/report.json    the whole run, for a script

PUBLISHED
  https://draugr.example.com/runs/run-0042  draugr-demo · run-0042

PUBLISHING  delivered after this summary; one that cannot deliver says so below
  github
  file: evidence/

TRY
  --view findings  each finding, with its rule and where it is
```

What each block holds under `--view verdict`:

| Block | Holds |
|---|---|
| The verdict line and band counts | As in every view, with the notes under the counts, such as no component declaring exposure or criticality |
| `CONTROLS` | Each control's result and counts, and how many files it left unread. A control that errored says `did not run`, `did not finish` or which tool is not installed, never the scanner's own message, which can quote what it read. A policy check is counted, `2 rules broken`, without the rows that quote a setting |
| `ERRORS` | How many targets no scanner reached, not which |
| `CAVEATS` | How many caveats of each kind, and the components they are in, not the files |
| `SIGNALS` | Only the feeds not read, as under `--view compact` |
| `Gate:` | Always, since the verdict means only as much as the rule it was measured against |
| `REPORTS`, `PUBLISHED` | The files `-o` wrote and the servers the run was published to, as in every view |
| `PUBLISHING` | The other publishers the descriptor names, which deliver after the console is printed. One that cannot deliver logs why |
| `TRY` | `--view findings`, and `-o .draugr/out` where the run wrote its findings nowhere |

It leaves out `FIX FIRST`, `WHAT TO DO`, `FOUND`, `COMPONENTS`, `MEASURED AGAINST`, `ACCEPTED`,
`UNMATCHED` and the evidence, which name a rule, a file, a package or what a scanner recorded, and
the closing lines' `FIX FIRST`. A run held to its base with `--base` prints its strips by state and
the change's gate, and no `CHANGED` listing.

The `-o` report files carry every finding whatever the view. The ranked list's heading says
whether it is a shortlist or every finding, and `--top 0` also lists every row under `ERRORS` and
`CAVEATS`, where the default is ten each. By default the unread files of one component that share a
reason take one row under `CAVEATS`, which counts them and names the first three. `--top 0` gives
each file its own row.

**Caching**

| Flag | Default | Description |
|------|---------|-------------|
| `--cache-dir` | - | Enable content-hash caching in this directory |
| `--cache-ttl` | `24h` | Cache entry lifetime (`0` = no expiry) |
| `--cache-read-only` | `false` | Read the cache but never write it, for a run whose results the next run should not reuse |
| `--cache-require-digest` | `false` | Do not cache an image identified only by a tag. Left off, such a result is still reused and the report names it. See [what a hit does and does not promise](../guides/caching-and-performance.md#what-a-hit-does-and-does-not-promise) |

**Running the scan**

| Flag | Default | Description |
|------|---------|-------------|
| `-j, --jobs` | `0` (auto) | Max scan jobs to run in parallel (`0` = one per CPU or per 2 GiB of memory, whichever is fewer); reported as `stats.concurrency` (or `scan.jobs` in `draugr.config.yaml`) |
| `--limit-tool-threads` | `false` | Hold each tool's threads and Go build processes to its job's share of the parallelism bound, for a machine with many cores and little memory per core. Uses less memory and makes a run slower; left off, each tool sizes itself to the machine, as *Each tool's own parallelism* below explains (or `scan.limitToolThreads` in `draugr.config.yaml`) |
| `--share-workers` | `false` | Hold Semgrep's analysis processes and Trivy's files in flight to each job's share of the parallelism bound. Uses less memory and CPU, and can make a run slower, as *Each tool's own parallelism* below explains. Implies `--limit-tool-threads` (or `scan.shareWorkers` in `draugr.config.yaml`) |
| `--tool-memory` | none | Stop a tool once it and the processes it starts hold more than this much resident memory, such as `8GiB`, failing its control and keeping the rest of the scan. Linux only, as *When a tool runs out of memory* below explains (or `scan.toolMemory` in `draugr.config.yaml`) |
| `--allow-effects` | - | Accept scanner effects for this run: `disclosure`, `mutate`, `network`, `privilege`. Any other value is refused before the scan. `config.allowEffects` is the reviewed equivalent. See [below](#scanners-that-do-more-than-read) |
| `--no-publish` | `false` | Skip the descriptor's configured publishers (still writes `-o` artifacts and stdout) |
| `--policy` | `false` | Require the [organization's policy](#the-organizations-policy) check |
| `--policy-wait` | `5m` | Total time to wait for the `draugr-api` servers' [verdict on the published run](#the-organizations-policy). A verdict not decided by then is named on the `POLICY` line, and is an error under `--policy` (`0` = do not wait) |

Under `--policy`, a descriptor publishing to no `draugr-api` server, a missing token, an unreachable
server or `--offline` is an error rather than `not checked`, and so is a verdict on the published
run that the server could not give or had not decided within `--policy-wait`. With `--no-publish`,
the policy check runs only under `--policy`.

The `--cache-*` flags have counterparts in [`draugr.config.yaml`](#draugr-config) under `cache:`
(`dir`, `ttl`, `readOnly`, `requireDigest`); `--view`, `--evidence`, `--top` and `--no-tips` under
`output:` (`view`, `evidence`, `top`, `tips`); and `--jobs`, `--limit-tool-threads`, `--share-workers`
and `--tool-memory` under `scan:` (`jobs`, `limitToolThreads`, `shareWorkers`, `toolMemory`). A flag on
the command line wins over the file.

```bash
draugr scan draugr.saga.yaml
draugr scan draugr.saga.yaml -o out/ --fail-on medium
draugr scan draugr.saga.yaml --min-priority P2        # focus on what matters now
draugr scan draugr.saga.yaml --fail-on P2             # widen the default gate from P1 to P2
draugr scan draugr.saga.yaml --fail-on critical      # gate on severity instead of the band
draugr scan draugr.saga.yaml --cache-dir .draugr/cache
draugr scan draugr.saga.yaml -j 4                      # cap parallelism (or -j 1 for serial)
draugr scan draugr.saga.yaml --format markdown        # portable report (MR comment, wiki)
draugr scan draugr.saga.yaml --format json | jq .      # machine-readable
draugr scan draugr.saga.yaml -o out/ --report html    # shareable browser report
draugr scan draugr.saga.yaml -o out/ --report junit   # CI test panel
draugr scan draugr.saga.yaml --format template --template '{{.Verdict}}: P1={{.Priorities.P1}}'
```

**Output formats (`--format`).** stdout defaults to a human **console** summary (verdict,
priority/severity counts, "fix first"). `markdown` is a portable report for MR comments or wikis.
Its Fix first sits under the priority counts and lists actions rather than findings: up to ten, each
with its priority, how many findings it clears and where, and the rest in the HTML report's What to
do. `json` and `sarif` are the machine formats; `vex` is an OpenVEX document; `template` renders your
own Go `text/template` (see [`config.publishers`](saga-schema.md#configpublishers) for the
available fields). `html`, `junit` and the GitLab formats are files, written with `--report` into
`-o`. To render several formats and deliver them somewhere in one run, declare
[`config.publishers`](saga-schema.md#configpublishers) in the Saga.

**Tuning parallelism (`-j`/`--jobs`).** By default Draugr runs one scan job per CPU or one per 2 GiB
of memory, whichever is fewer, counting the CPUs and memory it may use under a container's limits.
Trivy and Semgrep are multi-threaded themselves, so on a busy machine a lower `-j` can finish
sooner; `-j 1` runs serially. Each tool sizes its own threads to the machine unless you limit them,
under *Each tool's own parallelism*. The run's JSON `stats` reports the effective `concurrency` alongside
`jobs` (total jobs), `scans`, `cacheHits` and `deduped`.

It also reports where the time went, in milliseconds: `durationMs` (wall-clock), `byControlMs` (each
control's job time, summed across its jobs), `toolWaitsMs` (time spent queueing for a tool's own
cache rather than scanning) and `orderWaitsMs` (per scanner, time its jobs waited before starting:
for another scanner's job on the same repository to finish, or for their turn at a Go package
load). Jobs run concurrently, so the per-control times add up to more than the wall-clock. They are
absent, not zero, when a run recorded no timings. `dataRefresh` lists each scanner's data refresh before the jobs started, in milliseconds. The console puts the total
beside the duration when it is five seconds or more and at least a quarter of the run, and
`--evidence` names each refresh of a second or more.

**Each tool's own parallelism.** By default each external tool except Semgrep, covered below, sizes
itself to the machine, as it does when run on its own: a Go tool runs on every CPU it can see, and a
Go build it starts, such as govulncheck's package load, runs as many compile processes. That is the
fastest a scan runs. govulncheck and gosec take turns, so only one of them is loading Go packages at
any moment across the run, on any number of repositories, and their jobs count as one. Within its
turn, gosec loads two packages at once, each building with `-p` at half the CPUs, rounded down, so
together they run as many compile processes as one build would. A run with several such loads takes
longer than loads in parallel would, and each job's wait is in `stats.orderWaitsMs`.

On a machine with many cores and little memory per core, several jobs whose tools each use every
core can run out of memory, and the kernel then kills the tool using the most. Such a failure says
how to rerun under the limit. `--limit-tool-threads`, or `scan.limitToolThreads: true` in
`draugr.config.yaml`, holds every tool to a bound, n: Draugr starts it with `GOMAXPROCS=n` and with
`-p=n` added after the flags already in `GOFLAGS`, so a Go tool runs on at most n threads and a Go
build at most n compile processes. The jobs running at once share n: each starts its tools under n
divided by the jobs that can run beside it, rounded down and at least 1, so a job running alone,
such as the last of a run, keeps all of n, and gosec's two loads each build with `-p` at half of its
job's share. The run then holds less memory and takes longer.

With the limit or without it, a `GOMAXPROCS`, or `-p=<n>` in `GOFLAGS`, set before running
`draugr scan` is passed on unchanged.

Some tools size a pool of their own, which `GOMAXPROCS` does not reach. Semgrep sizes its analysis
processes to the CPUs it can see: 7 on 8 CPUs, and never more than 14. Where several Semgrep jobs
run at once, each gets `--jobs` at the CPUs divided among them. One running alone gets `--jobs` at
half the CPUs where there are 2, 8 or 16, and keeps Semgrep's default at any other count. Trivy
reads five files at once. With `--share-workers`, Semgrep's `--jobs` and Trivy's `--parallel` are
instead each job's share of n, never more than the tool's own default, and every tool is held to the
limit as under `--limit-tool-threads`. The run then holds less memory and CPU, and can take longer,
because a share is fixed when the tool starts and a long Semgrep job that starts beside many short
ones keeps its small share after they finish. Syft, Grype, Gitleaks, Nuclei, Prowler and Mend's `ua`
take no such setting from Draugr.

n is half the CPUs or one per 4 GiB of memory, whichever is fewer, and at least 1. The CPUs are
the ones Draugr may use after a container's CPU limit. The memory is the lower of the machine's and
any cgroup v2 `memory.max` on Draugr's group or a parent, such as a container's limit or a systemd
scope's `MemoryMax`. Where neither reports memory, n is half the CPUs. `stats.peakToolMemoryBytes`
records the largest resident memory any one tool process reached, `stats.peakDraugrMemoryBytes`
Draugr's own, and `stats.jobMemory` each job's largest tool process; see the [report
schema](report-schema.md#tool-memory).

**When a tool runs out of memory.** A tool that the kernel kills for memory fails its own control,
with an error naming the tool, and the other controls' results are reported as usual. On Linux,
Draugr raises each tool's `oom_score_adj` to 500 as it starts it, so that when memory runs out the
kernel kills a tool before it kills Draugr, which holds every finished control's results.

That depends on the kernel killing one process and the rest carrying on. Whatever set the memory
limit may instead end everything inside it once one process is killed. A systemd service or scope
does that under `OOMPolicy=stop`, which it takes from `DefaultOOMPolicy=` unless it delegates its
cgroup: the unit "is terminated cleanly by the service manager" (`systemd.scope(5)`), so Draugr is
sent SIGTERM with every other process in it and the controls still running are canceled. Under
`OOMPolicy=kill` the kernel kills every process in the unit at once. Run such a scan with
`OOMPolicy=continue`, or give it a bound below the limit with `--tool-memory`.

`--tool-memory 8GiB`, or `scan.toolMemory: 8GiB` in `draugr.config.yaml`, stops a tool once the
resident memory of the tool and of the processes it starts, added together, passes 8 GiB. Draugr
reads it from `/proc` four times a second and stops the tool's whole process group with SIGKILL, so a
tool can pass the bound by what it allocates in a quarter of a second before it is stopped. Memory
two of those processes share is counted for each. The control's error names the tool and the bound,
and says to raise it:

```
run govulncheck: used more than the 8GiB of memory --tool-memory allows, so Draugr stopped it. Raise `--tool-memory`, or `scan.toolMemory`, to let it finish.
```

The bound is per tool run, so jobs running at once can together use up to `--jobs` times the bound.
It takes a whole number of `KiB`, `MiB`, `GiB` or `TiB`. There is no bound by default, so each tool
may use all the memory the machine gives it, and `0` removes a bound a configuration file set. The
bound is enforced on Linux only. On macOS and Windows a run given one logs a warning and runs its
tools unbounded, and the kernel's choice is left as it is.

**Severity bands.** The console reports each finding's severity band (critical, high, medium or
low), derived from its CVSS score where the scanner supplies one, and `--fail-on` takes the same
words:

| Severity band | From CVSS | `--fail-on critical` | `--fail-on high` | `--fail-on medium` | `--fail-on low` |
|---------------|-----------|:--------------------:|:----------------:|:------------------:|:---------------:|
| critical | 9.0–10.0 | fails | fails | fails | fails |
| high | 7.0–8.9 | passes | fails | fails | fails |
| medium | 4.0–6.9 | passes | passes | fails | fails |
| low | 0.1–3.9 | passes | passes | passes | fails |

The SARIF levels `error`, `warning` and `note` are accepted as `high`, `medium` and `low`. A word
that is neither a band nor a severity is **rejected**:

```
draugr: --fail-on: "severe" is neither a priority band (P1, P2, P3, P4) nor a severity (critical, high, medium, low)
```

A severity gate judges each finding's ranked severity, not the SARIF level, so a
CVSS 7.8 a scanner emits as `warning` is `high` for the gate as it is in the report. A finding with
no CVSS score takes its band from the level its scanner assigned. A control may hold its findings
at a **floor** (a `secrets` finding is never below `high`, however the scanner scored it), and
signals then move the result, so a CVE on KEV is judged `critical` and an unreachable `critical` is
judged `high`. `--fail-on-new` judges a new finding the same way.

**Priority** (P1–P4) is ranked from a finding's severity and the component's declared `exposure`
and `criticality` (see the [Saga reference](saga-schema.md)). A component that declares neither is
ranked as public and critical, so its bands follow severity alone; when no component declares
either, the console says so. See [prioritization](../concepts/prioritization.md).

**Exploitability (`--kev`/`--epss`)** raises a finding's severity by real-world signals. A CVE on
CISA's [KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (confirmed
exploited) becomes critical; a CVE at or above the [EPSS](https://www.first.org/epss/) threshold
(predicted likely) is bumped one level. Both are optional and only affect findings that name a CVE,
in the rule id or, where the rule id holds none, among the identifiers the scanner relates to it.
A finding named only by a `GO-…` or `GHSA-…` id is matched on the CVE the cached Go vulnerability
database lists for it, when `--kev` or `--epss` reads the cache and `draugr feeds update govulndb`
has fetched a copy within `maxAge`.
[Using the cache in a scan](#using-the-cache-in-a-scan) says where the data comes from.

### Scanners that do more than read

Most scanners read an artifact and nothing else. A few send traffic to a target, tell a third party
about it, change something, or need elevated access, and each of those is declared as an **effect**
that Draugr shows before a scan and records afterwards. A scanner with the `mutate` or `privilege`
effect does not run until a descriptor accepts it, or `--allow-effects` does for one run.

See [what a scan does](../trust-and-operations/what-a-scan-does.md) for each effect and how to
accept one.

### Which build of each scanner ran

A scan runs whatever is on `PATH`, and the `scanners` row under `--evidence` records which build
of each tool that was:

```
scanners    gitleaks 8.30.1, trivy 0.69.3
unverified  semgrep 1.173.0 · not installed by Draugr
```

The first line lists, together, the builds at `pinned` or `signed`: in `~/.draugr/bin`, in the
install record, and still hashing to what was recorded. Every other build gets its own line with
the reason. The version of a tool Draugr installed comes from its install record; a tool brought
some other way is asked, and one that does not answer is listed without a version.

Where Draugr can install a tool the scan ran from elsewhere on `PATH`, `TRY` offers the command:

```
TRY
  draugr tools install semgrep   scan on builds Draugr fetched and checked
```

Each build is recorded at one of these levels:

| Level | What it means |
|---|---|
| `pinned` | Installed at the version Draugr ships, matching a checksum recorded in this build |
| `signed` | Installed at another version, matching checksums signed by the upstream's Sigstore identity |
| `checksum` | Installed, matching an unsigned checksums file fetched from the upstream |
| `unverified` | Installed, with nothing published to check it against |
| `external` | Not installed by Draugr, found on `PATH` |

An unsigned checksums file over HTTPS shows the download was not corrupted or truncated, without
showing the upstream published it.

None of this affects the verdict.

### How current each scanner's data is

Under `--evidence`, the `data` row lists each data source the run's scanners read, with the date
this machine downloaded it and, where the tool records one, the date its publisher built it:

```
data        trivy checks bundle downloaded 2026-10-17 · trivy vulnerability database published
            2026-10-16, downloaded 2026-10-17 · retire advisory database downloaded 2026-10-17
```

Dates are UTC. `refused as too old` marks a copy the tool will not use, which fails that tool's
scans. By default Grype refuses a database built more than five days ago, and
`GRYPE_DB_MAX_ALLOWED_BUILT_AGE` changes the limit. Refresh the copy with the tool's own update
command; on a runner without a network, copy a newer cache in, as
[running air-gapped](../guides/air-gapped.md) describes.

`report.json` carries the same entries under `scannerData`:

| Key | Holds |
|---|---|
| `tool`, `data` | the tool and the data source, as the row names them |
| `version` | the schema version of a Trivy or Grype database, the first twelve characters of the Trivy checks bundle's digest, the Nuclei template release, or `root` and the version of the Sigstore root metadata cosign holds |
| `published`, `downloaded` | each an RFC 3339 time in UTC, absent where the tool records none |
| `tooOld` | the tool's own reason, for a copy it refuses |

[`draugr doctor`](#data) lists the same sources before a scan.

### `DESCRIPTOR`, under `--evidence`

A descriptor assembled from more than one file, or holding a control default from a configuration
file, gets a `DESCRIPTOR` section naming each file, and the `descriptor` evidence row summarizes it:

```console
$ draugr scan draugr.saga.yaml --evidence
…
DESCRIPTOR
  draugr.saga.yaml                        root · digest b2e3b3ae8794
  security/exclusions.saga-fragment.yaml  digest 8ba02e9af9a5
…
  descriptor  draugr.saga.yaml + 1 fragment · merged digest 186eb88ac44b
```

A local file carries the digest of its content. A fragment from another repository carries
`<repository>@<revision>` and, where the revision is not itself a commit, `commit <sha>` for the
commit it resolved to.

A [configuration file](../guides/configuration.md#controls) that supplied a control default is
listed after them as `<path>  config · digest <sha> · <settings>`, and the `descriptor` row ends
`· includes config defaults`. The row's fragment count leaves configuration files out.

A descriptor that is a single file, with no configuration file behind any of its settings, gets no
section.

### `--format` prints; `--report` writes

`--format` chooses what a run prints to stdout, and `--report` chooses which files it writes into
`-o`.

**`--format`** accepts the formats a person or a pipe reads: `console`, `markdown`, `json`,
`sarif`, `vex`, `template`. A document format is refused with the flag that writes it:

```
draugr: html is a document, not something to print: use `--report html` with `-o <dir>`
```

**`--report`** names the files written into the directory `-o` names:

```bash
draugr scan draugr.saga.yaml -o out/                          # report.json + results.sarif
draugr scan draugr.saga.yaml -o out/ --report html,junit      # report.html + report.junit.xml
draugr scan draugr.saga.yaml -o out/ --report vex             # openvex.json
draugr scan draugr.saga.yaml -o out/ --report html --format console
draugr scan draugr.saga.yaml -o out/ --report gitlab-codequality
```

`html`, `junit`, `evidence` and the GitLab formats (`gitlab-sast`, `gitlab-dependency-scanning`,
`gitlab-secret-detection`, `gitlab-container-scanning`, `gitlab-codequality`, `gitlab-cyclonedx`)
are `--report` only. `evidence` is a companion to a report rather than a replacement for one: it
holds what stands behind the verdict and none of the findings. A GitLab runner reads its formats
from the paths named in `artifacts: reports:`; see
[reports & publishers](../guides/reports-and-publishers.md#gitlabs-own-report-formats) for which
GitLab surface each one feeds, and on which tier.

`gitlab-cyclonedx` is written only when the run has a CycloneDX JSON SBOM with a package in it.
Otherwise the scan warns `report not written`, says why, and writes the other reports. The exit code
does not change.

`-o` on its own writes `report.json` and `results.sarif`. `--report` replaces that default rather
than adding to it.

A publisher in [`config.publishers`](saga-schema.md#configpublishers) keeps the same split: its
`reports:` names what to render and its `kind` names where to send it.

### `--working-tree`, for the loop of fixing something

`--working-tree` scans each local repository as it is on disk, uncommitted work included, so
fixing a finding needs no commit between scans:

```bash
draugr scan draugr.saga.yaml --working-tree
```

Without it, a scan reads the committed revision, and a local checkout with uncommitted changes says
so under `CAVEATS` in every view:

```console
CAVEATS  do not fail the run · config.gate.failOnCaveats lists the kinds that do
  uncommitted-files
    2 uncommitted files  not in commit b447e384 · --working-tree reads them
```

Where Git would not count them, such as in a checkout another user owns, the row says
`uncommitted files not counted` and why.

Files Draugr itself loads from disk are not counted, whether or not they are committed: the
descriptor the scan was given, its fragments and its configuration file, such as
`draugr.config.yaml`. Its reports are not counted either: those in `.draugr/out`, in the folder `-o`
names, and in any folder holding a `report.json` or `results.sarif` an earlier scan wrote, such as
the `base/` of a scan to compare against. A file of yours in that folder still counts.

Under `--evidence`, the `scanned` row marks the revision with `+` and counts the uncommitted files:

```console
$ draugr scan . --controls secrets --working-tree --evidence
…
  scanned     github.com/draugr-dev/draugr commit 6acefbc6+ · working tree · 1 uncommitted file, not
              reproducible
```

The result is **not reproducible**: nobody else can check out what was scanned. These scans are
**never cached**, because two runs at one revision can read different files. The same holds for an
[SBOM](saga-schema.md#sbom-generation) the run writes: it lists the packages in the copy the scanners
read, uncommitted changes included, so two SBOMs of one commit can differ.

It reads a **copy**, not your checkout, so scanners cannot write into your files and `paths` /
`ignore` scoping prunes the copy. The copy holds `git ls-files -co --exclude-standard`: tracked
files plus untracked ones that are not ignored, so a `node_modules` or a local `.env` is left out as
a commit would leave it out.

A remote repository is **refused**, naming it:

```
draugr: --working-tree needs a local checkout, and https://github.com/acme/api.git is a remote: scan without the flag, or point the descriptor at a path
```

### What `--min-priority` narrows

`--min-priority` decides what a **run shows you**. It never decides what a run **records**:

| Output | Narrowed by `--min-priority`? |
|---|---|
| Console, markdown, HTML, JUnit, whether printed or written with `--report` | **Yes**, with a note saying how many were hidden |
| `--format json` / `--format sarif` on **stdout** | **Yes** |
| `-o <dir>/report.json` | Its **findings list** only. The priority counts still describe the whole run |
| `-o <dir>/results.sarif` | **No**, always complete |
| Configured publishers, including `github` code scanning | **No**. Each delivers what its own `reports` ask for, and the run logs that it ignored the flag |

The files stay complete because **GitHub code scanning and
[`draugr diff`](#draugr-diff-basesarif-headsarif) both read a finding missing from a file as
fixed**.

#### Narrowing on purpose

These narrow a file deliberately:

- **`--artifact-min-priority P1`** narrows `results.sarif`, `code-scanning.sarif` and `report.json` in
  `-o`. The other formats `--report` writes ignore it.
- **`minPriority: P1`** on a report in [`config.publishers`](saga-schema.md#configpublishers) narrows
  what that publisher delivers. The files `-o` writes stay complete.
- **`draugr diff --format sarif`** emits only the findings a change introduced.

With the first two, a narrowed SARIF **records its band** in a `draugr/min-priority` provenance entry,
as a scoped run records its scope. `report.json` names no band: its `priorities` still count the whole
run, beside a shorter `findings` list.

**A comparison refuses a report narrowed to a band it would misread.** A base narrowed to `P2`
compared with a whole head would report every P3 or P4 finding as new, and a head narrowed above its
base would report the base's lower findings as fixed. `draugr diff` compares two reports narrowed
alike, or a narrowed base with `--min-priority` at or above its band. `draugr scan --base` accepts
only a base written without narrowing. A report narrowed to `P4` counts as written without narrowing.

An upload narrowed to `P1` resolves the P2–P4 alerts **for the ref and category it was uploaded
against**. A pull-request run uploads against the pull request's own ref and leaves the default
branch's alerts alone, while a narrowed upload from a push to the default branch resolves the
omitted alerts there.

`--min-priority` alone is for reading: a terminal, or an agent asking for the short list. With
`--format sarif` it also drops the rules that only the omitted findings referenced.

### Gating on new findings

`--base` names the `results.sarif` of an earlier scan, usually of the branch a pull request merges
into. The scan compares itself with that report by the comparison
[`draugr diff`](#draugr-diff-basesarif-headsarif) makes, and a finding it reports that the base does
not is **new**.

With a gate on new findings set, `--fail-on-new` or
[`config.gate.failOnNew`](saga-schema.md#configgate), the scan is judged on its change. The verdict
and the exit code come from that gate alone, which fails the run when a new finding is at or above
it. `--fail-on` still judges every finding the scan reports, and `report.json` records that outcome
as `gate.wholeRun`, where it decides nothing.

Without `--fail-on-new`, a base whose descriptor set a stricter `failOnNew` holds the scan to it, as
[`draugr diff`](#draugr-diff-basesarif-headsarif) does, and the change line says
`fails on P1, the base's gate, which this scan's descriptor weakens`. The scan is held to the base's
classification, controls and exclusions as `draugr diff` is, typed threshold or not, and says so
under the change line.

```bash
draugr scan draugr.saga.yaml -o main/ --no-publish     # on main, kept as an artifact
draugr scan draugr.saga.yaml -o head/ --base main/results.sarif --fail-on-new P3
```

The console prints the change in the layout `draugr diff` uses. Band counts for new and unchanged
findings follow the verdict line, then for the whole run, then a line naming the base's revision,
how many findings are new and the gate, then what changed. The policy, MEASURED AGAINST, errors and caveats
blocks are unchanged. A failed run's last line names the gate, the new findings that met it and
the base.

With `--working-tree` and a base scan of `HEAD`, the comparison covers the work not yet committed.
The `draugr` hook for pre-commit runs that pair on every commit; see [check each commit with
pre-commit](../guides/pre-commit.md).

`--report junit` fails the findings the exit code fails on, the new ones that met the gate, and each
failure's message ends `new since <revision>`. A control with no such finding gets one passing test,
`nothing new at <gate> since <revision>`. Findings that were already there, and new ones below the
gate, are not in the JUnit report; the console, `report.json` and the HTML report still list them.

```console
$ draugr scan --base base/results.sarif --fail-on-new P3 --view actions --no-publish
DRAUGR  FAIL  shop  3.894s

 new        0 P1 0 P2 15 P3 0 P4
 unchanged  0 P1 0 P2 1 P3 0 P4
 whole run  0 P1 0 P2 16 P3 0 P4
 Change since b5bcb4b · 15 new · fails on P3

WHAT TO DO  2 actions clear 15 findings
  P3  Upgrade urllib3 1.26.5 → 2.8.0  control sca · 10 findings
      requirements.txt:3 · CVE-2023-43804 +9
  P3  Upgrade jinja2 3.1.2 → 3.1.6  control sca · 5 findings
      requirements.txt:2 · CVE-2024-56201 +4

TRY
  --view compact                     one line each, to see how much there is
  --view findings                    the findings themselves, one row each
  config.exclude                     set aside; findings stay, suppressed
    - rules: [<full rule id>]
      paths: [<file without :line>]
      reason: <why it is set aside>
      expires: <YYYY-MM-DD>
  draugr explain <rule>              what a rule means and how to fix it, from .draugr/out
draugr: fails on P3: 15 new findings since b5bcb4b
```

- **One verdict per run.** The organization's policy and a scan that could not finish still fail the
  run, as they fail any other. `--no-gate` exits 0, and `report.json` still states each outcome.
- **Without a gate on new findings, `--base` changes no verdict.** The run is judged on every finding
  and prints what a run without `--base` prints; `report.json` records the comparison.
- **The base has to cover what the scan covers.** A base whose [scope](#scoping-a-run) differs from
  the run's, or one [narrowed to a band](#narrowing-on-purpose), is refused before anything is
  scanned, as `draugr diff` refuses two such reports.
- **Both sides are committed revisions**, so the base and this scan differ only where they read
  different commits. See [`draugr diff`](#draugr-diff-basesarif-headsarif).
- **A gate on new findings with no `--base`** is reported rather than applied. `report.json` states
  the setting with no comparison, and stderr says that no finding was judged as new.

`report.json` states the comparison in its [`gate`](report-schema.md#gate) block: the setting,
the commit and repositories the base records, the new findings by band, and the verdict. Its
top-level `verdict` is the one the exit code came from.

### The organization's policy

A descriptor that publishes to a [`draugr-api`](saga-schema.md#configpublishers) server is checked
against the organization's policy before any scanner starts, with the endpoint and token publishing
uses, or, where no token is set, the login [`draugr login`](#draugr-login-server) stored. The server
judges the descriptor and words each verdict; Draugr shows what it says and acts on it:

| A broken setting that | Does |
|---|---|
| refuses, and is in force | stops the run before any scanner starts, and the command exits non-zero |
| fails the gate, and is in force | runs the scan, then fails the gate naming the rule, whatever the findings say |
| observes, or is not in force yet | is shown, and changes nothing |

The scan lists each broken rule under `CONTROLS`, one item per line, then the profile that set it
and what it does:

```console
POLICY  version 7 · https://draugr.example
  threshold  failOn: P1 · required: P2 or stricter        PCI scope · fails the gate, since 2026-10-01
  scanners   sca scanners: trivy-fs · required: grype-fs  Default · observed
```

A run that could not ask says `POLICY  not checked` and one of these reasons:

- `no $DRAUGR_API_URL or $DRAUGR_API_TOKEN`, with neither an endpoint nor a token;
- ``no $DRAUGR_API_TOKEN, and no login for <server>; run `draugr login <server>` ``, for a `url:`
  with no token and no [`draugr login`](#draugr-login-server) for its server;
- ``the login for <server> expired at 2026-10-28 06:12 UTC; run `draugr login <server>` ``, for a
  login past its expiry;
- `offline`, under `--offline`;
- `<server> checks no organization policy`, from a server that judges none;
- the error, from a server that could not be reached;
- `the descriptor's url is not an allowed origin`, for a `url:` the environment does not allow;
- `publish.apiUrl in the project's draugr.config.yaml is not an allowed origin`, for the same in
  that file;
- `the descriptor publishes to no draugr-api server`, with `$DRAUGR_API_URL` set and no
  `draugr-api` publisher;
- `run with --policy to ask the server`, from `draugr doctor` without `--policy`.

`--policy` makes each of them an error.

A rule the server judges from the run's findings rather than from the descriptor is decided once the
run is published. So a scan publishes to its `draugr-api` servers first and waits up to
`--policy-wait`, across all of them, for their verdict on the run, then prints the report, writes `-o` and runs the
other publishers with that verdict in them. The verdict on the run replaces the pre-flight's in the
`POLICY` block, and a broken rule in force fails the gate as the pre-flight's does. A verdict the
scan could not get is never a pass, and the `POLICY` line says which:

- `not decided within --policy-wait`, where the wait ended with a rule still undecided;
- `run not checked` and the status, where the server answered the request for the run's verdict
  with `401`, `404` or a `5xx`.

Without `--policy`, neither fails the gate. `report.json` records the server, the policy version and
every verdict as [`policy`](report-schema.md#telling-a-partial-run-from-a-clean-one), and the
verdict on the published run as `policy.run`. A scan with `--no-publish` is published nowhere, so it
asks nothing unless `--policy` is passed.

## `draugr explain <rule-id>`

Print what a scan's own report holds about one rule: its description, the detail or the fix its
scanner published, where the scan found it (up to five locations), its reference link, and the
report it read, with when that report was written.

```bash
draugr scan draugr.saga.yaml -o out/
draugr explain kube-bench/cis/4.3.1 -r out/
```

```
kube-bench/cis/4.3.1
Ensure that the kube-proxy metrics service is bound to localhost

FIX
  Modify or remove any values which bind the metrics service to a non-localhost address.
  The default value is 127.0.0.1:10249.

LOCATION
  kubernetes/prod-cluster

REFERENCE
  https://www.cisecurity.org/benchmark/kubernetes

REPORT
  out/results.sarif · written 2026-11-12 23:41 UTC
```

The section under the description is `FIX` where the scanner publishes its remediation there, as
Prowler, kube-bench and draugr-k8s-policies do, and `DETAIL`, what the rule finds, for every other
scanner. It is wrapped to the terminal, and left out when the scanner published nothing beyond the
description. `REPORT` names the
file read: a checkout can hold an older report, such as one a `file` publisher committed under
`.draugr/out`, and `explain` reads the first it finds.

| Flag | Default | Description |
| --- | --- | --- |
| `-r, --report` | - | The `results.sarif` to read, or the directory a scan wrote with `-o`, whose `results.sarif` is read. Without it, the first that exists of `.draugr/out/results.sarif`, `results.sarif`, `draugr-out/results.sarif` and `.draugr-out/results.sarif` |

The id can be given in full, or by its trailing `/`-separated segments: `4.3.1` and `cis/4.3.1`
both find `kube-bench/cis/4.3.1`, and `4.3` finds nothing. An id copied from a finding works as
printed. The end of an id after a leading `…` works too, as does the name alone:
`…security.missing-user.missing-user` and `missing-user` both find
`dockerfile.security.missing-user.missing-user`. A whole id also matches
regardless of case. An abbreviation matching more than one rule lists them rather than choosing
one.

A report holds only the rules its scan reported, so a rule the scan did not find is not there.

## `draugr diff [base.sarif] <head.sarif>`

Compare two scans and classify every finding as **new**, **unaccepted**, **accepted**, **fixed**,
**moved**, **reranked** or **unchanged**: the security delta of a change, typically a pull request's head against
its base branch. Inputs are the `results.sarif` files that
[`draugr scan -o`](#draugr-scan-sagayaml--dir) writes, which are always complete regardless of
`--min-priority`. Two reports of different [scope](#scoping-a-run) are refused, and so are two
[narrowed to different bands](#narrowing-on-purpose), unless `--min-priority` is at or above the
base's band.

**Accepted** is a finding somebody excused rather than fixed: an exclusion added, or a finding that
arrived already covered by one. **Unaccepted** is a finding whose exclusion was removed or reached
its `expires` date, so it counts again. **Still accepted** is a finding suppressed in `base` and
still suppressed in `head`; it counts toward the unchanged total and is never listed as a change.
Accepted findings are counted apart from fixed ones.

**Moved** is a finding reported under a different component in `head`, with the same tool, rule,
file, repository and suppression, and the same content hash or message. Splitting or renaming a
component moves every finding it held. Moves are listed in a `MOVED` table, one row per pair of
components, then a `PRIORITY CHANGED` table with a row for each finding whose priority changed with
its component.

**Reranked** is a finding in both scans and excused in neither, in the same component, whose priority band
changed: a component that declared its exposure or criticality, or a new exploitation signal. The
exception is a [higher-ranked copy in another file](../guides/pr-diff.md#reranked-findings), which is
new. A `RERANKED` table lists each with the band it had and the band it has (`P1 → P3`), raised ones
first, and the headline counts how many were raised and how many lowered. A line under the heading
names a component's changed exposure or criticality. The line under a row names what moved that
finding alone, such as `↑ KEV` or `↓ unreachable`. Both appear only where both scans record the
input. A reranked finding
is not counted as unchanged. A finding that changed component and band is moved, not reranked, and its
band change is in `PRIORITY CHANGED`.

An unchanged or reranked flaw that `head` has in more files than `base` did is listed again in an
`IN MORE FILES` table, with the files only `head` has it in, a renamed one included, and the files
`base` had it in. It is not new and the gate does not read it. The [diff guide](../guides/pr-diff.md#known-flaws-in-more-files)
has an example.

New, unaccepted, accepted and fixed findings are listed in one `CHANGED` table, ranked by priority,
with what happened to each finding in its own column. Within a band, what needs somebody comes
before what does not.

A check that lists the objects failing it, such as a `kubernetes` one, is one row however many
objects it lists. An `OBJECTS` block after the table names every object that joined a check, then
every object that left one, with the check's rule, component and cluster, one line per object under
`--view compact`; `--format markdown` lists them under `### Objects`. Where every row is such a
check and one scanner made them all, the heading names the scanner and the table drops its Scanner
column. The [diff guide](../guides/pr-diff.md#objects-in-a-check) has an example.

`--view actions` lists the changes as things to do instead: one upgrade per package and one row for
the lines of code taking the same instruction, titled as `draugr scan --view actions` titles them
and listing every rule that flags those lines. A row names its component and repository when the actions span several.

Above the `CHANGED` table, one strip per state counts the prioritized findings in `head` by band:
new, unaccepted, accepted, moved, reranked, unchanged and still accepted. A strip with nothing in it is not drawn, and fixed has none,
because a fixed finding is not in `head`.

```console
$ draugr diff head/results.sarif
DRAUGR DIFF  4 new

 new  3 P1 1 P2 0 P3 0 P4

Base: none, so every finding is new.

CHANGED  4, by priority
  Change  Priority  Severity  Rule                 Scanner      Location                    Upgrade
  + new   P1        high      CVE-2021-44906       trivy        package-lock.json:15        minimist 1.2.5 → 1.2.6
          Fixture: prototype pollution in minimist
…
```

| Flag | Default | Description |
|------|---------|-------------|
| `--format` | `console` | Output format: `console`, `json`, `markdown`, `sarif`. `sarif` emits the new findings only, for code scanning on a pull request |
| `--view` | `findings` | Console: how much of each row to show. `findings` adds the finding's own sentence under the row, `compact` is one line each, `actions` groups by the thing to do. `verdict` lists no finding: the console and the `markdown` comment print the verdict, the gate and the strips, with `new` and `fixed` drawn even at zero and `fixed` counted from `base`. `json` and `sarif` are unchanged. See [below](#the-verdict-view-of-a-diff) |
| `--top` | `0` | Console: how many changed findings to list (`0` = all), or how many actions under `--view actions`. Also caps the moved findings whose priority changed, the reranked findings and the flaws in more files |
| `--min-priority` | - | Report only new findings at or above this priority band (`P1`–`P4`), plus new findings with no priority; fixed, moved, reranked and unchanged are unaffected. Narrows the diff, never the scans it was computed from |
| `--repository` | - | Keep only new findings from this repository, plus those belonging to none (an image, a host). For a code-scanning upload, whose paths anchor to one checkout |
| `--fail-on-new` | - | Fail if a new finding is at or above this: a priority band (`P1`–`P4`) or a severity (`critical`, `high`, `medium`, `low`). Overrides [`config.gate.failOnNew`](saga-schema.md#configgate). Without either, the diff exits 0, unless the head scan could not run a control |
| `--fail-on-new-priority` | - | Deprecated: write the band in `--fail-on-new`. Refused together with `--fail-on-new` |
| `--allow-scan-errors` | `false` | Pass a diff whose head scan could not run a control. Without it such a diff fails, whatever gate was asked for, and names the control, because the change was never read by it. Accepts what `draugr scan --allow-scan-errors` accepts: a failed scanner, not a run that planned nothing. A control the base scan could not run is named and never fails the diff |
| `--trust-descriptor-change` | - | The digest a diff printed for the head's descriptor. That descriptor decides in place of the base's, for a change that edits it on purpose. Refused without a base report |
| `--saga` | - | The descriptor, or a directory holding one, whose `config.gate.failOnNew` applies when `--fail-on-new` is not passed, and on whose `image:` lines `--format sarif` places new findings on an image. Without it, the descriptor in the working directory |
| `--publish` | `false` | Post the diff as a sticky pull-request comment. Picks `github-pr-comment`, `azure-pr-comment` or `gitlab-mr-comment` from the CI environment. Outside a pull request or with `--offline` it posts nothing and says so |

`--view` and `--top` have counterparts in [`draugr.config.yaml`](#draugr-config), `output.view` and
`output.top`, read as `draugr scan` reads them: a flag on the command line wins over the file, and a
`top` of `0` in the file keeps the default of every row. A diff has no evidence section, so
`output.evidence` sets nothing here.

The gate reads **new** only. Accepted, unaccepted, moved and reranked findings do not trip it, and
each is reported.

#### The verdict view of a diff

`--view verdict` prints what the gate decided and how many findings are in each state and band,
and lists none of them. It is for a pull request or a CI log that people other than the ones who
fix the findings can read. The console:

```console
$ draugr diff base/results.sarif head/results.sarif --view verdict --fail-on-new P1
DRAUGR DIFF  FAIL  10 new  3 fixed  10 unchanged

 new        7 P1 3 P2 0 P3 0 P4
 fixed      2 P1 1 P2 0 P3 0 P4
 unchanged  5 P1 5 P2 0 P3 0 P4

Gate: fails on any P1 this change introduces.

TRY
  --view findings  each change, with its rule and where it is
```

And the comment `--publish` posts, which `--format markdown` prints:

```markdown
## Draugr diff

❌ **FAIL** · 🔺 10 new · ✅ 3 fixed · 10 unchanged

_new_ · **7 P1** · **3 P2** · 0 P3 · 0 P4<br>
_fixed_ · **2 P1** · **1 P2** · 0 P3 · 0 P4<br>
_unchanged_ · **5 P1** · **5 P2** · 0 P3 · 0 P4

_Gate: fails on any P1 this change introduces._
```

Where the diff does not fail and a control did not check every file in full in the head scan, a line
names the control, in every view and in the comment: `Partial: sast did not check every file in full,
so a finding there would be missing here.` A file with no code in it does not count. The head scan's `CAVEATS` name the files.

The notes on controls that did not run, uncommitted files and the base's declarations print as in
every view, since they name controls, repositories and descriptors rather than findings.

**The gate in the descriptor.** Without `--fail-on-new`, the gate is
[`config.gate.failOnNew`](saga-schema.md#configgate) in the descriptor `--saga` names, or in the
descriptor in the working directory. A working directory holding several is read as holding none,
and stderr says so. A descriptor that is there and cannot be read is an error.
[`draugr scan --base`](#gating-on-new-findings) applies the same setting with the same comparison.

**Uncommitted files.** `draugr scan` reads each local repository's committed revision, so a diff
cannot see a change that is not committed yet. Where the head scan left uncommitted files out, the
diff counts them on its first line and names each repository and the commit it read:

```console
DRAUGR DIFF  pass  1 uncommitted file not compared  1279 unchanged
…
Uncommitted changes were not compared: the head scan read commit 9cf48f06 of https://github.com/draugr-dev/draugr-demo and left out 1 uncommitted file.
To compare them, run draugr scan --working-tree, then draugr diff again.
```

Run [`draugr scan --working-tree`](#--working-tree-for-the-loop-of-fixing-something) and diff again.
`--format json` lists the repositories under `leftOut`. The files fail the diff only where
[`config.gate.failOnCaveats`](saga-schema.md#configgate) lists `uncommitted-files`.

**The base's gate still applies.** A pull request's descriptor is part of the change under review,
so a change that deletes `failOnNew` or loosens it could otherwise pass a finding its base fails on.
Each `results.sarif` records the `failOnNew` of the descriptor it was scanned with, and without
`--fail-on-new` the stricter of the base's and the head's applies: the lower threshold in one
vocabulary, both when one is a band and the other a severity. The diff says when the base's decided,
for example `The base's config.gate.failOnNew is P1 and this change's sets none, so the base's gate
applies until the change merges.` Where no descriptor is in reach, the line says `no descriptor was
read for this change` instead, since the diff cannot know what the change's descriptor sets. A typed `--fail-on-new` replaces both. A base report from a release
that did not record the gate, or from a descriptor that sets none, leaves the head's gate alone.

**The base's declaration still applies.** Each `results.sarif` also records what its descriptor
declared: each component's `exposure`, `criticality`, controls and repositories with the `paths`,
`ignore` and `revision` of each, a digest of each setting of every control it runs, and the
[`config.exclude`](saga-schema.md#configexclude) rules in force. It also records a digest of each
file outside the descriptor that can set findings aside or change what a scanner finds: every VEX
document the descriptor names, the [scanners' own configuration files](#files-recorded-for-each-scanner)
in each checkout a scan reads, and each ruleset or template a control's
setting names (Gitleaks and Semgrep `config`, trivy-config `checks`, Nuclei `templates`), a
directory by every file under it. A setting or a file is recorded as a digest and never as its
value, since a value may hold a credential. A repository's `url`, `paths`, `ignore` and `revision`
are recorded as the descriptor writes them, and a setting is digested that way, a `${{ NAME }}`
reference as the reference and a file it names by that reference, since a pipeline variable such as
`GITHUB_SHA` holds another value on every run. Whatever threshold applies, typed or not, the diff holds
the change to the base's declaration until it merges:

- A new finding ranks by the more exposed and the more critical of the base's classification and the
  head's. The base's is the component of the same name, a component that declared a repository the
  change moved to this one, or a component a finding moved from.
- A control the base ran on a component's part of a repository, or on a component that declares
  none, and that no head component runs there any more fails the gate, because nothing the change
  adds there was looked for. A part is the repository with the component's `paths`, so in a
  monorepo, turning a control off for one component, or narrowing its `paths`, counts even while
  another component runs the control on the rest of the repository. The base's findings from it read
  as not scanned rather than fixed.
- `ignore` and `revision` count as `paths` do. A head component still covers a part only where it
  reads the same `revision` and adds no `ignore` entry, and an entry spelled differently counts as new.
  So an entry over the file a change adds a finding to, or a `revision` pinned to a commit without the
  change, fails the gate the same way.
- A control's settings count too, compared one top-level key at a time: a scanner's block, such as
  `trivyFs`, or a setting of the control's own, such as `nonShippingPaths`. A component's are the
  project's with its own laid over them. Turning on another scanner, a new block that sets only
  `enabled: true`, passes. Any other change, stricter or not, fails until trusted with the digest,
  because the diff cannot tell which way a setting moves what a scanner finds. So switching `sca` from
  `trivyFs` to `retirejs`, narrowing `pkgTypes` or pointing `semgrep` at another ruleset fails the
  gate the way a narrowed `paths` does, on one component or on a project-wide control.
- A new finding set aside by a `config.exclude` rule the base did not have is listed as accepted and
  gated as new. What is new is read as though the change's own rules did not apply, so a flaw the base
  excuses in one folder is new in another, and one the base counts is new where the change adds it at
  a higher band.
- A file the change adds, or reads with other content than the base did, fails the gate until
  the pipeline trusts the change, whichever control it applies to: a `not_affected` statement in a
  VEX document, a line in `.trivyignore` or `.gitleaksignore`, an allowlist in `.gitleaks.toml`, or
  a ruleset edited in place under a setting that still names it. A file the change removes passes,
  since that only widens what is reported. A VEX document fetched from a URL or read from another
  repository is compared by where it is, not by what it says, because the change cannot edit it and
  the base already chose to trust it.
- A base report from 0.189.3 or earlier did not record a `.semgrepignore` below the root. Of the other files in
  [the table](#files-recorded-for-each-scanner), one from 0.209.0 or earlier recorded only those marked
  `*`. The diff reads a file the base did not record at the commit the base report names, from the checkout it runs in, so an unchanged
  file passes and an edited one is held as changed. Where it cannot read it, because the checkout
  lacks the commit (a shallow clone), the report names no commit, or the base was scanned with
  uncommitted changes, the file is held as added and the run says how to settle it. For a missing
  commit that is the command fetching it, `git fetch --no-tags --depth 1 origin <commit>`, which the
  comparison prints and never runs.
- A comment in the source that sets a finding aside, such as `# nosemgrep`, `gitleaks:allow` or
  `#nosec`, is not held: the finding stays in the report marked suppressed. Where the base did not
  have the finding, the listing says `accepted by this change: suppressed in source (nosemgrep)`,
  with the tool's reason where it gave one and the directive's name where it gave none.

The diff says each, for example `The base ran sca on api and this change does not, so nothing it
adds there was looked for.`, or, where the control still runs, what changed: `This change alters
what secrets reads on api (ignore src/client.py), so what it adds there may not have been looked
for.` or `This change alters what sca reads on api (setting trivyFs changed), so what it adds there
may not have been looked for.` or `This change adds .gitleaksignore and changes
vex/pyyaml.openvex.json, which can set findings aside or change what a scanner finds, so the gate
fails until the pipeline trusts this change.`, naming the repository after a file where the run
reads more than one (`.gitleaksignore in api.git`). When a gate is set and the change is not
trusted, the first line counts what failed the run before any finding: `2 files need trust`, `1
control stopped` or `1 control narrowed`, as in
`DRAUGR DIFF  FAIL  2 files need trust  3 unchanged`. A change that lowers a classification or adds
an exclusion, and adds no finding of its own, passes. A base report from a release that did not
record the declaration says so and leaves the head's to decide. One from 0.189.0 recorded each
repository without its `paths`, so its controls are compared by repository alone. One from 0.189.1
recorded neither `ignore` nor `revision`, so a head that declares either looks newly added. It
recorded no control's settings either, and reads as declaring none, so a head with settings is held
until trusted. It recorded no files either, and reads as reading none, so a head that reads any of
them is held until trusted. Scan the base with the same release as the head.

A diff held to its base prints a digest of the head's descriptor. Given that digest as
`--trust-descriptor-change`, the diff is judged by the head's descriptor and still says what the
base's would have decided. See [when a pull request changes its own
descriptor](../guides/pr-diff.md#when-a-pull-request-changes-its-own-descriptor).

**The head alone.** The pull request that adds a repository's first descriptor has nothing at its
base to scan. `draugr diff head/results.sarif`, with no base report, compares the head against no
findings, so every finding in it is new and `--fail-on-new` gates on them, and the report says there
was no base. A base path that names no file is still an error. The GitHub Action and the GitLab and
Azure DevOps templates diff the head alone when the base commit lacks the descriptor, so the first
pull request that turns Draugr on is gated like any other.

Where no gate is asked for, the report states no verdict, and `draugr diff` exits 0.

```bash
draugr diff base/results.sarif head/results.sarif                     # console delta
draugr diff base/results.sarif head/results.sarif --format markdown   # MR comment
draugr diff base/results.sarif head/results.sarif --fail-on-new P1
draugr diff base/results.sarif head/results.sarif --publish           # sticky PR comment (in CI)
```

**Differential gating.** `--fail-on-new` fails a pull request only for findings it
*introduces*, not for the backlog already on the base branch, and the command exits non-zero when
the gate trips. A typical CI setup scans `main` on push and stores `results.sarif` as an artifact,
scans the pull request, then diffs the two.

**Both sides are committed revisions** unless a scan used
[`--working-tree`](#--working-tree-for-the-loop-of-fixing-something). A repository is cloned before
it is scanned, whether it was given as a URL or a local path, so scanning, editing and re-scanning
locally produces two identical files and an empty diff. Commit between the two scans, or point
`revision` at each revision in turn. See
[URLs and paths](saga-schema.md#where-a-repository-comes-from-urls-and-paths).

**Finding identity.** A finding in both reports is matched first by a hash of the lines around it,
then by tool, rule, file, message, component and repository, then, for a finding that lists the
objects failing a check such as a `kubernetes` one, by the same without the message, and then by
each of those again without the component, which is how a moved finding is found. A check that
gained an object is new; one that only kept or lost objects is unchanged, never fixed. The line number and the severity are
never part of it, so a finding that moved within a file or was re-scored is unchanged, or reranked
where its band changed, rather than fixed and new, except for a
[higher-ranked copy in another file](../guides/pr-diff.md#reranked-findings). The [diff guide](../guides/pr-diff.md#what-counts-as-the-same-finding) has the
detail.

### Files recorded for each scanner

A change that adds or edits one of these files fails the gate until the pipeline trusts it:

| Scanner | Files | Files they name |
|---|---|---|
| Trivy | `.trivyignore`\*, `.trivyignore.yaml`\*, `trivy.yaml`\* | `ignorefile`, `vulnerability.vex`, `misconfiguration.helm.values` and `misconfiguration.terraform.vars` |
| Grype | `.grype.yaml`\*, `.grype/config.yaml`\*, and either name ending in `.yml`, `.json` or `.toml` | `vex-documents` |
| Gitleaks | `.gitleaksignore`\*, `.gitleaks.toml`\* | `path` under `[extend]`, two files deep |
| Semgrep | `.semgrepignore`\* in any directory | `:include` |
| Retire.js | `.retireignore`, `.retireignore.json` | |
| KICS | `kics.config` | |

\* Also recorded from 0.189.2 to 0.209.0, at the root of a repository's checkout.

Each is read at the root of the checkout unless the table says otherwise. A scan of an image reads Trivy's
and Grype's files from the directory Draugr runs in, so those are recorded there, with no repository beside
their name.

Where a `.semgrepignore` includes a file outside the checkout, Draugr does not read that file, so the gate
fails on every change until it is trusted. Copy the file into the repository to avoid that. A Gitleaks
ruleset the descriptor names may extend a file outside the checkout. That file is held to its base like the
ruleset, and one that cannot be read fails the gate. Draugr ignores a Trivy or Grype setting that points outside the
checkout.

---

## `draugr survey`

Discover what an application is made of and write it into a descriptor.

Each surveyor is its own subcommand:

| Command | Discovers |
|---|---|
| `draugr survey k8s images` | unique container images running in a cluster, with their digests |
| `draugr survey k8s cluster` | the cluster itself, as a component's `kubernetes:` entry |
| `draugr survey github repos` | repositories in a GitHub organization |
| `draugr survey gitlab projects` | projects in a GitLab group, subgroups included |
| `draugr survey azure repos` | Git repositories in an Azure DevOps organization or project |
| `draugr survey provenance` | who signs the images the descriptor already declares |

`--k8s-images`, `--k8s-namespace` and `--github-org` are not flags; use the subcommands above.

| Flag | Applies to | Default | Description |
|------|------------|---------|-------------|
| `--context` | `k8s images`, `k8s cluster` | the current context | Kubeconfig context to survey |
| `--namespace` | `k8s images` | every namespace | Describe only this namespace; repeat for several |
| `--namespace` | `k8s cluster` | - | The component owns this namespace rather than the whole cluster; repeat for several |
| `--no-exposure` | `k8s images` | `false` | Leave each component's `exposure` unset rather than proposing it |
| `--org` | `github repos` | - | The GitHub organization to discover repositories in. Required |
| `--group` | `gitlab projects` | - | The GitLab group to discover projects in, subgroups included. Required |
| `--org` | `azure repos` | - | The Azure DevOps organization, or on Azure DevOps Server the collection, to discover repositories in. Required |
| `--project` | `azure repos` | - | Limit discovery to one project |
| `--trust-root` | `provenance` | - | A Sigstore trusted-root file, for an organization running its own Sigstore |

Shared by all of them:

| Flag | Default | Description |
|------|---------|-------------|
| `-o, --output` | stdout | Write the descriptor here, adding to the one already at that path |
| `--replace` | `false` | Overwrite the descriptor at `--output` instead of adding to it |
| `--fragment` | `false` | Write a [Saga fragment](#writing-a-fragment-instead-of-a-descriptor) |
| `--name` | - | Project name for a newly created descriptor |
| `--version` | - | Release version for a newly created descriptor, omitted when empty |

`provenance` reads `--output` as well as writing it: the images it asks about are the ones that
descriptor already declares. A descriptor that does not exist yet, `--replace`, or a descriptor that
declares no images is an error.

### Discovering who signs your images

`survey provenance` writes `signers:` from the identities that sign the descriptor's images
today. A job calling a reusable workflow is signed as that workflow's repository rather than as
the caller, which is the identity this reads.

```bash
draugr survey provenance -o draugr.saga.yaml
```

It writes the exact identity and the exact image, never a pattern, and groups images sharing an
identity under one signer. An unsigned image produces no signer and is not an error.

**Read what it proposes.** A signer derived from what signs an image today passes the check by
construction, so it catches the signature changing and does not show that today's signer is the
right one. The command names each identity it adopted and the image it came from, and writes the
same note beside the value in the descriptor.

An organization running its own Sigstore passes `--trust-root`, naming the same file
`config.controls.provenance.trustRoot` does.

### Writing a fragment instead of a descriptor

`--fragment` writes a [Saga fragment](../guides/saga-fragments.md) for a descriptor to include. It
holds components, and from `survey provenance` the `provenance.signers` a fragment may carry.

```bash
draugr survey k8s images --namespace team-a --fragment -o team-a.saga-fragment.yaml
```

A fragment carries no `release:`, so `--name` and `--version` are refused alongside it. It enables
no controls either; the descriptor that includes it decides what runs.

`draugr validate` and a `fragments:` reference both decide what a file is from its suffix, so with
`--fragment` an `-o` path must end in `.saga-fragment.yaml` (or `.yml`). The check runs before the
survey connects to anything. Without `-o`, the fragment goes to stdout.

### Not proposing an exposure

`--no-exposure` leaves `exposure` unset rather than proposing it from cluster topology:

```bash
draugr survey k8s images --no-exposure -o draugr.saga.yaml
```

The topology lookups are then not made, so a credential that cannot read Ingresses, Services and
NetworkPolicies produces no warnings about them. Use it when `draugr classify` is where exposure
gets decided.

Auth: each forge surveyor reads a token from the environment; the Kubernetes surveyors use your
ambient kubeconfig (`KUBECONFIG` / `~/.kube/config` / in-cluster).

**Without a token, every forge answers with the public repositories only**, and the survey warns
that the descriptor is missing every private one.

| Forge | Token | Self-hosted instance |
|---|---|---|
| GitHub | `GITHUB_TOKEN` | `GITHUB_API_URL`, including Enterprise Server's `/api/v3`. GitHub Actions sets it on a GHES runner |
| GitLab | `GITLAB_TOKEN` | `CI_API_V4_URL`, which a runner sets, then `GITLAB_URL`, then `CI_SERVER_URL` |
| Azure DevOps | `AZURE_DEVOPS_EXT_PAT`, else `AZURE_DEVOPS_TOKEN`. Needs the **Code (read)** scope | `AZURE_DEVOPS_URL`, without the collection, which `--org` names |

```bash
draugr survey github repos --org my-org -o draugr.saga.yaml
draugr survey gitlab projects --group my-group -o draugr.saga.yaml
draugr survey azure repos --org my-org -o draugr.saga.yaml
draugr survey k8s images --namespace prod -o draugr.saga.yaml
```

**`draugr survey azure repos` takes `--project` or leaves it out**: with it, the survey covers that
project's repositories; without it, the whole organization's.

```bash
draugr survey azure repos --org my-org --project Platform -o draugr.saga.yaml
```

**With `k8s images`, each `--namespace` becomes its own component** with its own proposed
exposure:

```bash
draugr survey k8s images --namespace payments --namespace checkout -o draugr.saga.yaml
draugr survey k8s images --namespace payments,checkout -o draugr.saga.yaml   # equivalent
```

With no `--namespace`, every namespace is described, each as its own component with its own
images and proposed exposure. `--namespace` limits which namespaces are described.

`k8s cluster` puts every named namespace on one component.

**It says what it wrote.** A survey that writes a file reports the path and what is now in it, on
stderr so a descriptor sent to stdout stays a descriptor:

```
wrote draugr.saga.yaml · 12 components, 12 repositories
```

A survey that added to an existing descriptor says `merged into <path>` and what it contributed,
and one that discovered nothing says the descriptor scans nothing. The line is printed only with
`-o`.

**The output is scannable as written.** Discovery enables the controls for the surfaces it found:
repositories enable `sca`, `secrets`, `sast` and `iac`; images enable `images`; hosts enable
`headers` and `tls`; clusters enable `kubernetes`. `dast` is never enabled this way, because it
sends attack traffic at a live service.

**A control already configured is never touched**, including one set to `enabled: false`. A component
the survey does not find enables nothing, even if the descriptor holds it: `survey provenance`, which
finds no component, enables only `provenance`.

**Several surveys can write one descriptor**: each folds into the descriptor already at `--output`,
which is also how discovery is added to a descriptor maintained by hand.

Unless `--no-exposure` is given, `k8s images` **proposes each component's `exposure`** from its
namespace's topology: an Ingress or a `LoadBalancer` or `NodePort` Service → `public`, a
NetworkPolicy → `restricted`, otherwise `internal`. Where none of them can be read, nothing is
proposed. Each proposal is listed on stderr with the value chosen:

```
exposure proposed from cluster topology, not confirmed. Run `draugr classify` to set it:
  payments  public
```

A component that already carries an exposure keeps it and is not listed. Confirm the rest, and set
`criticality`, with [`draugr classify`](#draugr-classify-sagayaml--directory).

---

## `draugr classify [saga.yaml | directory]`

A guided wizard that sets each component's **`exposure`** and **`criticality`**, the two inputs to
finding prioritization, and writes them back into the descriptor (preserving comments and
formatting). It asks a few questions per component and derives the values. By default it asks only
about components missing either one.

Where [`draugr init --per-deployable`](#draugr-init-dir) wrote the descriptor, each question names
what deploys the component, read from the comment beside its name:

```console
Component: web
  Deployed by Dockerfile cmd/web/Dockerfile · Kubernetes Deployment web
  Exposure, who can reach it?
```

Finds the descriptor the same way [`draugr scan`](#draugr-scan-sagayaml--dir) does: with no
argument, or with a directory, it uses the `*.saga.yaml` or `*.saga.yml` there. With more than one,
it asks which on a terminal and otherwise exits naming them.

A directory holding none has no descriptor to write the answers into. On a terminal, classify
offers to write one with [`draugr init`](#draugr-init-dir) in that directory, then asks its
questions about it; the default answer is no:

```console
$ draugr classify
No *.saga.yaml in the current directory. Write draugr.saga.yaml with `draugr init`? [y/N]
```

Declining, or a run with no terminal, writes nothing and exits naming the command that writes the
descriptor:

```console
$ draugr classify
draugr: no *.saga.yaml in the current directory. Run `draugr init` to write one
$ draugr classify ..
draugr: no *.saga.yaml in "..". Run `draugr init .. -o ../draugr.saga.yaml` to write one
```

| Flag | Default | Description |
|------|---------|-------------|
| `--all` | `false` | Re-classify every component, not just unclassified ones |
| `--components` | *(all)* | Only these components, by name. Naming one re-asks about it even if it is already classified |

A name that matches no component is an error, suggesting the closest name where one is close and
otherwise listing the components that exist.

```bash
draugr classify                              # the descriptor in this directory
draugr classify draugr.saga.yaml             # a specific file
draugr classify --components gateway,api     # redo two, leave the rest alone
```

---

## `draugr validate [saga.yaml | glob ...]`

Parse each descriptor, resolve `${{ VAR }}` references, and check it against the schema and the
controls and report formats this build provides, without running any scanners. It needs no scanner
installed, so it suits a pre-commit hook, a CI lint step, or an editor; a fragment from another
repository is fetched with `git`. **Exits non-zero if any file is invalid.**

Accepts paths and globs, and with no arguments discovers every `*.saga.yaml` and
`*.saga-fragment.yaml` (and their `.yml` forms) beneath the current directory, useful in a repo
holding one descriptor per service. `.git`, `node_modules`, `vendor` and `dist` are skipped.

**A fragment is checked as a fragment**, against the fragment schema, so its missing `release:`
is not an error.

```bash
draugr validate                          # every descriptor in the repo
draugr validate draugr.saga.yaml         # one file
draugr validate 'services/*/*.saga.yaml' # a glob (quote it, so the shell doesn't expand it first)
draugr validate azure.saga.yaml --resolved  # print the descriptor with every fragment merged
```

With more than one file, each is reported on its own line, then a count:

```console
$ draugr validate
✓ draugr.saga.yaml is valid
✗ svc-a/api.saga.yaml
    parse saga: unknown field "componnets" in the top level. Check the spelling, or see https://draugr.dev/docs/latest/reference/saga-schema/
✗ svc-b/web.saga.yaml
    parse saga: unknown field "failOnn" in config.gate. Check the spelling, or see https://draugr.dev/docs/latest/reference/saga-schema/
✗ svc-c/worker.saga.yaml
    parse saga: release.name was removed: it named the project, which is what the top-level `project` names. Move the value there, `project: payments-api`, and a release keeps only its version
draugr: 3 of 4 Saga files invalid
```

The section named is the path you write, which is also the heading to look for in the
[Saga schema](saga-schema.md). A key that was removed says so and where its value belongs. A single
file's error is printed on its own, as `draugr: parse saga: …`. A valid file can carry warnings,
marked `!`, and notes, marked `·`, on the lines under it.

A pattern that matches nothing is an error:

```
draugr: no files match "nothing/*.saga.yaml"
```

### `--resolved`

Print the descriptor with every [fragment](../guides/saga-fragments.md) merged in, each source
named in a comment at the top. A descriptor with no fragments says so there. Each component's
`exposure`, `criticality`, `builtBy` and labels carry a `# from <file>` comment when the descriptor
has fragments.

```bash
draugr validate azure.saga.yaml --resolved
```

```yaml
# Resolved Saga, every fragment merged. Generated by `draugr validate --resolved`.
# Valid input: comments are the provenance, so this can be scanned as it stands.
#
# root:     azure.saga.yaml
# fragment: services/payments/draugr.saga-fragment.yaml
# fragment: https://github.com/acme/platform.git@v2.4.0 (40d23df24acc) components/api/draugr.saga-fragment.yaml
```

Provenance is carried in comments, so the output is **also a valid descriptor**:

- **Flatten it to cross an air gap.** Resolve where there is network, scan the result where there
  is none. See [running air-gapped](../guides/air-gapped.md).
- **Pin it.** Each remote fragment is recorded at the commit it resolved to, so a flattened copy
  behaves as a lockfile.
- **Diff it in CI.** Commit the resolved descriptor and fail when it stops matching, so a one-line
  `fragments:` change is reviewed by its effect rather than its cause.
- **Query it.** `draugr validate azure.saga.yaml --resolved | yq '.components[].name'`

The `fragments:` block is dropped from the output, since everything it named is already merged
in. `--resolved` takes one descriptor at a time.

## `draugr doctor [saga.yaml]`

Preflight the environment: report which external scanner tools are **present, missing, or out of
date**, with an install hint for each. Given a descriptor, it first loads it and reports a
parse or schema error, then checks only the tools needed by the scanners its enabled controls
select (plus `git` for repository targets and `syft` when `config.sbom` is enabled), then checks
that each [target](#targets) the scan would read is reachable from this machine. It refuses a
control name this build does not provide with the message
[`draugr validate`](#draugr-validate-sagayaml--glob-) gives. It does not check report formats;
`validate` does.

With a descriptor, it **exits non-zero** when:

- the descriptor cannot be loaded or names a control this build does not provide;
- a required tool is missing, has no data, or cannot write where it keeps its data;
- a [feed](#draugr-feeds-status) the scan would fail without is missing from the cache, or is a
  `govulndb` copy that is too old or fails its checks;
- a target check fails, or a Sigstore `trustRoot` file the scan verifies against is missing or is not
  one;
- a publisher's [`template`](saga-schema.md) is missing or does not parse, which stops the scan too;
- the scan would refuse a scanner because nobody accepted its [effects](#effects);
- `provenance.unmatched: fail` applies to an image no signer covers, and `cosign` is off;
- under `--policy`, the organization's [policy](#policy) would refuse or fail the scan;
- a `draugr-api` publisher has an endpoint with neither a token nor a
  [login](#draugr-login-server), or a token without an endpoint, or a `tokenEnv` that
  `$DRAUGR_TOKEN_ENVS` does not list;
- `--strict`, `--policy` or `--fail-on-uncovered` applies, as the flag table says.

So it gates CI: `draugr doctor saga.yaml && draugr scan saga.yaml`.

**A descriptor that sets [`config.detect`](saga-schema.md#configdetect)** gets a `DETECTED` block
under the descriptor line: per component, each repository with the controls every repository gets,
then a row per kind of file naming the files and what they turned on.

```console
DETECTED  config.detect turned these on, from the files that call for them
  shop
    repository  .           sast · sca · secrets
    go          go.mod      gosec · govulncheck
    Dockerfile  Dockerfile  iac · images off
```

A tool only detect asked for is optional: missing, it is listed without failing doctor, since the
scan turns its scanner off and names the files it would have read.

**Without a descriptor it is an inventory.** It lists every tool Draugr can use and which are
present, and exits zero when tools are missing, because nothing has been selected. Tools that back
only opt-in scanners, such as `kube-bench` and `grype`, are needed only by a descriptor that enables
them. The `kubernetes` control's default scanner reads the Kubernetes API directly, so it needs no
binary.

A tool is also reported as unusable (`✗ no data`) when it is installed but its supporting data is
not: `kube-bench` without its `cfg/` benchmarks, `nuclei` without its templates.

It is reported as `✗ can't write` when it cannot write where it keeps its downloads or settings,
such as Trivy's database under a read-only home directory. The row names each such place and the
setting that moves it: [`DRAUGR_HOME`](#environment), which moves every tool's, or the tool's own
variable where somebody set it to that place.

### Versions

Doctor holds each installed tool to the build `draugr tools install` fetches for it: the version
Draugr tests, or the version [`tools.<name>.version`](#draugr-config) pins where there is a pin.
Draugr's own suite runs against the tested build. A tool on `PATH` at another version, from a
distribution package or installed with `--version`, has its row say which version was tested, and
one line under the table counts them:

```console
$ draugr doctor --offline
…
TOOLS  looked for in ~/.draugr/bin, then on PATH
Tool         Status     Version  Notes
…
trivy        ✓ found    0.69.3   /usr/bin/trivy · tested against 0.74.0
4 installed tools are not the version Draugr tests. `draugr tools install --force` installs the tested build.
```

The line is a note, not a failure, unless `--strict` is given. An older scanner can find fewer
things than the tested build.

A tool whose version Draugr cannot read, such as a build that reports `dev`, shows
`? version unknown` instead of `✓ found`, the status [`draugr tools list`](#draugr-tools-list)
gives it. The line under the table does not count it, and `--strict` does not fail on it.

`govulncheck` is also held to the Go it was built with, read from the binary's build information.
A build from a Go older than the release `draugr tools install` builds it with cannot load a module
declaring a newer Go, so its row says `built with go1.26.10, older than go1.27.3`. The line under
the table counts it in a clause of its own, joined to the version clauses with `and` when there are
both:

```
1 installed tool is built with an older Go than Draugr builds it with. `draugr tools install --force` rebuilds it.
```

`prowler` is not installed by Draugr, so its row has no tested version. When its release is not the
one its scanner's read tables come from, a line under the table says so, here for a newer one:

```
prowler 5.56.0 is newer than 5.55.0, the release Draugr's read tables come from. A check whose reads changed may have its result discarded though it ran, or kept though a read it needs was denied. `pip install prowler==5.55.0` matches them, without what Prowler added since.
```

It is a note, and `--strict` does not fail on it.

A pinned tool is held to its pin instead. Its row names the file that sets the pin, and the
version when the tool is not at it. The line under the table counts the two kinds apart:

```yaml
# pin.yaml
tools:
  trivy: { version: "0.69.3" }
  semgrep: { version: "1.177.0" }
```

```console
$ draugr doctor --config pin.yaml --offline
…
TOOLS  looked for in ~/.draugr/bin, then on PATH
Tool         Status     Version  Notes
…
semgrep      ✓ found    1.177.0  /home/wilson/.draugr/bin/semgrep · pinned in ./pin.yaml
syft         ✓ found    1.51.1   /home/wilson/.draugr/bin/syft · tested against 1.55.0
trivy        ✓ found    0.74.0   /home/wilson/.draugr/bin/trivy · pinned to 0.69.3 in ./pin.yaml
5 installed tools are not the version Draugr tests and 1 is not at its pinned version. `draugr tools install --force` installs the pinned build where there is a pin and the tested build otherwise.
```

`--strict` holds a pinned tool to its pin as well.

### Targets

Given a descriptor, doctor plans the scan and checks each target the plan reads, with this machine's
network and credentials:

| Kind | Check | Passes when |
|------|-------|-------------|
| `repository` | resolves the revision; a full commit name is looked up in the repository | `git` resolves it |
| `paths` | reads the tree at that commit | every entry of the component's `paths` is committed there |
| `image` | the local Docker daemon, then the registry's manifest, with the credential `docker login` stored | either one has the image |
| `host` | opens a TCP connection, and completes the TLS handshake for `https` | the connection opens |
| `cluster` | resolves the kubeconfig context the cluster names, or the current one, and asks its API server for its version | the API server answers |
| `account` on Google Cloud | asks whether the Application Default Credentials can read the project | they hold `resourcemanager.projects.get` on it |
| `account` on AWS | asks STS which identity the default credential chain resolves to | the identity is in the declared account |
| `account` on Azure | asks Azure Resource Manager for the subscription, with the credential a scan would use | the credentials can read it and hold an action on it |
| `file` | reads each file in `components[].imports` | it opens and is SARIF 2.1.0 |

A target two components share is checked once. A certificate this machine does not trust still
passes, with the reason in the row, because the scanners that probe an endpoint do not verify it.
An image's digest is shortened to twelve hex characters, and `--json` keeps it whole. On a
terminal too narrow for the table, each target takes a line with its result on the line under it.

```console
$ draugr doctor draugr.saga.yaml
TARGETS
Kind        Target                                              Result
repository  https://github.com/draugr-dev/draugr-demo.git@main  ✓ resolves to a103420078f4
paths       web                                                 ✓ in the tree at a103420078f4
paths       services/api                                        ✗ paths "services/api": not in the repository at a103420078f4
image       python:3.8-slim                                     ✓ in the local Docker daemon
image       ghcr.io/acme/api:2.1                                ✗ 403 forbidden, no credential for ghcr.io
```

The scope flags `draugr scan` takes narrow the target checks, the trust root
check and the [effects](#effects) to the components and controls they
select; the tool, network and data lists still cover the whole descriptor, and without a descriptor
the flags do nothing. `--offline` skips every check that needs the network and marks each
`not checked: --offline`, while a local repository and the local Docker daemon are still checked.
It also skips the [policy](#policy) check, and a descriptor with a fragment from another
repository cannot be loaded under it.

### Policy

Given a descriptor that publishes to a `draugr-api` server and `--policy`, doctor asks that server
what the organization's policy makes of it, as [`draugr scan`](#the-organizations-policy) does, and
lists every rule that reaches the project, passing and broken, with what its setting does to a run
that breaks it:

```console
$ draugr doctor --policy draugr.saga.yaml
POLICY  payments · version 7 · https://draugr.example
Rule       Profile    Result                                                If broken
threshold  PCI scope  ✗ failOn: P1 · required: P2 or stricter               fails the gate, since 2026-10-01
upgrade    Default    ✓ fixes.upgrade: minor · required: minor or stricter  fails the gate, since 2026-10-01
licenses   Default    – judged at publish                                   observed
```

A rule marked `–` is one the server judges from the run's findings rather than from the descriptor,
or one that asks nothing of this project. Doctor exits non-zero where a scan of the descriptor would
be refused or would fail its gate.

**Without `--policy`, doctor sends no token and asks no server.** It prints `POLICY  not checked ·
run with --policy to ask the server`, or the reason the check could not run at all, such as `the
descriptor's url is not an allowed origin`.

With neither an endpoint nor a token it prints
`POLICY  not checked · no $DRAUGR_API_URL or $DRAUGR_API_TOKEN`, and `--policy` makes that an
error; with only one of the two it is an error either way. `$DRAUGR_API_TOKEN` is the project's
ingest token, which belongs in CI.

On your own machine, [`draugr login`](#draugr-login-server) stands in for the token. A login's
check, and one made with a personal API token (`drgr_api_…`) in `$DRAUGR_API_TOKEN`, is made for
the project the descriptor's `project:` names, by any role you hold in it. Doctor names whose login
the server was asked with and when it expires:

```console
$ draugr doctor --policy draugr.saga.yaml
POLICY  payments · version 7 · https://draugr.example
  login  ana@acme.com · acme · until 06:12 UTC
```

A login that has expired, been revoked, or lacks the `check` scope leaves the policy not checked,
and the reason names the `draugr login` command to run. So does a descriptor with no `project:`, a
project your token cannot reach, and one you hold no role in, each named in the reason.

### Effects

Given a descriptor, doctor lists what its scanners do besides reading, and whether each
[effect](../trust-and-operations/what-a-scan-does.md) that needs accepting has been:

```console
$ draugr doctor draugr.saga.yaml
EFFECTS  (what this scan's scanners do besides reading)
  Scanner         Effect     Consent         What happens
  kube-bench-job  mutate     ✗ not accepted  creates a short-lived Job in the cluster and deletes it when the scan finishes
  kube-bench-job  privilege  ✗ not accepted  that Job runs with hostPID and mounts host paths read-only, which is what reading a node's kubelet and control-plane configuration requires
draugr: the scan would not run kube-bench-job without accepting mutate and privilege: add mutate and privilege to config.allowEffects in your Saga, or to --allow-effects here and on the scan
```

A scanner with an effect marked `✗` would not run, so doctor exits non-zero. Accept it in
[`config.allowEffects`](saga-schema.md#configalloweffects), or pass the `--allow-effects` you pass to
the scan. `--json` carries the list under `effects`, each with `scanner`, `kind`, `detail` and, where
it needs accepting, `consent`, which is `accepted` or `refused`.

### Network

Doctor lists every host a scan contacts besides its targets, per control: the reference data each
scanner fetches, and the third party a disclosing scanner tells about a target. Given a descriptor,
the list holds only the scanners that scan runs, and for the `cloud` control only the hosts of the
clouds its components' accounts are in, which makes it the egress allowlist for that runner. Without
one, it holds every control and every cloud.

```console
$ draugr doctor draugr.saga.yaml
NETWORK  (besides its targets · --offline stops all of it)
  draugr scan
    sca      ghcr.io               vulnerability database · before the scan
             mirror.gcr.io         vulnerability database · before the scan
    threats  urlhaus-api.abuse.ch  learns each host's name
```

`before the scan` data is fetched once per run and can be put on the machine in advance; `every
scan` data is fetched by the tool on each invocation. [Running air-gapped](../guides/air-gapped.md)
covers both.

### Data

Doctor lists the data each scanner reads as it stands on this machine, as a scan's
[`--evidence`](#how-current-each-scanners-data-is) does. Given a descriptor, it lists the scanners
that scan runs; without one, every scanner:

```console
$ draugr doctor draugr.saga.yaml
DATA
  retire advisory database downloaded 2026-10-17
  trivy vulnerability database published 2026-10-16, downloaded 2026-10-17
  trivy checks bundle downloaded 2026-10-17
```

Doctor reads what the tools left on disk and downloads nothing. `--json` carries the entries under
`data`, in `report.json`'s `scannerData` form. A tool that reports nothing about its data has no
line, and neither does one that is not installed, which `TOOLS` already reports as missing.

Given a descriptor, the block also lists each feed its scan reads from the cache. `✗` marks one the
scan would fail without, and any other text after the date says what the scan does about a missing
or old copy. `--json` carries them under `feeds`, each with `name`, `downloaded` where there is a
copy, and `problem` or `note` where there is something to say.

### What nothing is looking at

Doctor lists each surface a component declares with every control for it off, from the same
check that gives [`draugr scan`](#draugr-scan-sagayaml--dir) its `not-checked` caveats:

```
NOT CHECKED
  Component  Surface  Controls off
  api        hosts    dast, headers, tls
  api        images   images
```

A second table lists each control that is on while the scanner it needs is off:

```
NOT CHECKED
  Component  Not checked  Why
  api        sca          no scanner on · trivy-fs off
```

`draugr validate` warns about the same controls.

The list is **reported, not failed**, unless `--fail-on-uncovered` is passed or
`config.gate.failOnCaveats` lists `not-checked`. An image that `provenance.unmatched: fail` applies to
while `cosign` is off fails doctor without either. A missing tool is reported first. After it, an
`UNTRACKED` block names any component no issue publisher selects.

| Flag | Default | Description |
|------|---------|-------------|
| `--json` | `false` | Emit the report as JSON instead of tables. A tool not at the version Draugr tests carries `testedVersion`; a tool not at its configured pin carries `pinnedVersion` and `pinnedIn`, the file that pins it, in its place. `govulncheck` carries `buildGo`, the Go it was built with, and `testedGo` where that Go is older than the one Draugr builds it with |
| `--allow-effects` | - | Count these scanner effects as accepted, as the same flag on [`draugr scan`](#scanners-that-do-more-than-read) does |
| `--fail-on-uncovered` | `false` | Exit non-zero when anything is listed under `NOT CHECKED`. Also the behavior when [`config.gate.failOnCaveats`](saga-schema.md#configgate) lists `not-checked` |
| `--strict` | `false` | Exit non-zero when a tool is not at its configured pin, or not the version Draugr tests where it has none, or is a `govulncheck` built with an older Go than Draugr builds it with, with or without a descriptor. With one, a missing tool's message comes first |
| `--policy` | `false` | Ask the `draugr-api` server for the organization's policy, sending the token. Exit non-zero when it could not be checked, as well as when a scan would be refused or fail by it |
| `--offline` | `false` | Make no network call: skips the release check, the policy check, remote fragments and every target check that needs the network. `DRAUGR_NO_UPDATE_CHECK=1` skips only the release check |
| `--components` | - | Check only the targets of these components |
| `--controls` | - | Check only the targets these controls would read |
| `--labels`, `--exposure`, `--criticality` | - | Select components as [`draugr scan`](#draugr-scan-sagayaml--dir) does |

The JSON's top-level fields are `draugr`, `descriptor`, `toolsDir`, `tools`, `missing`, `targets`,
`policy`, `data`, `uncoveredSurfaces` and `notChecked`, the controls and targets whose scanner is off. `toolsDir` is the directory looked in before `PATH`, the
one the `TOOLS` heading names, which is `~/.draugr/bin` or `bin/` under [`DRAUGR_HOME`](#environment).
`missing` counts each required tool that is absent or has no data. An optional tool that is absent
is listed and not counted. A tool with no data carries the hint for getting it. A tool that cannot
write where it keeps its data fails the check as a missing one does. It carries `unwritable`, a list
with one entry for each such place: its `path`, and the `variable` to set to a writable directory
to move it. `cannotWrite` is the first entry's path, and the hint names every place in words.

```bash
draugr doctor                       # inventory: what Draugr can use, and what you have
draugr doctor draugr.saga.yaml      # check only what this descriptor needs
draugr doctor --json draugr.saga.yaml
draugr doctor --fail-on-uncovered draugr.saga.yaml   # and fail if something is unexamined
draugr doctor --components web draugr.saga.yaml     # only web's targets
draugr doctor --offline             # no network: skip the update check and remote targets
```

Doctor also reports the running Draugr version and, best-effort (unless `--offline` /
`DRAUGR_NO_UPDATE_CHECK`), whether a newer release is available, nudging [`draugr
self-update`](#draugr-self-update). The check has a short timeout and never blocks or fails the
command.

Doctor never installs anything; [`draugr tools install`](#draugr-tools-install-tool) provisions
missing tools. The only repository data it fetches is what its target checks read and fragments
from other repositories.

---

## `draugr login [server]`

Sign in to a Draugr server by OAuth 2.0 device authorization and keep the token it
issues in the OS keychain. `draugr doctor --policy` and the scan's
[policy check](#the-organizations-policy) send it where `$DRAUGR_API_TOKEN` is not set, so
checking a descriptor on your own machine needs no token in your shell.

Log in when you check a descriptor at your own terminal. A pipeline sets `$DRAUGR_API_TOKEN` to the
project's [ingest token](glossary.md#cross-cutting-terms) instead, because a login cannot publish a
run and lives in a keychain a CI job does not read.

```console
$ draugr login https://draugr.example
LOGIN  https://draugr.example
  code     ABCD-EFGH
  open     https://console.example/device
  expires  15m

approved · ana@acme.com · acme · until 06:12 UTC (12h)
```

Open the address under `open` in a browser, on this machine or another, and enter the code. The server may ask you to
sign in first, under the organization's single sign-on and second-factor rules, and the command
waits until the request is approved, denied, or the code expires. A request that is not approved
ends with one line on stderr and a non-zero exit:

```console
draugr: denied · ABCD-EFGH · nothing stored
draugr: expired · ABCD-EFGH · not approved within 15m · run `draugr login https://draugr.example` again
```

With no server given, `draugr login` uses the first of these that is set:

1. `$DRAUGR_API_URL`
2. `publish.apiUrl` in this machine's configuration, `~/.draugr/config.yaml`, or in the file
   `--config` or `$DRAUGR_CONFIG` names
3. `https://app.draugr.dev`, the server Draugr hosts

A `publish.apiUrl` in a project's own `draugr.config.yaml` is ignored here. The server must be
`https`, or `http` to this machine.

Login prints the server's address before sending anything to it. When it falls back to
`https://app.draugr.dev`, it says so and sends the device name `unnamed`. For a server named by
argument, variable or configuration, it sends this machine's hostname, which whoever approves sees.

```console
$ draugr login
LOGIN  https://app.draugr.dev
  default  for your own server, run `draugr login <server>` or set $DRAUGR_API_URL
  code     ABCD-EFGH
  open     https://app.draugr.dev/#/device
  expires  15m
```

**The token checks policy and nothing else.** It carries only the `check` scope, lasts until the
server's expiry with no refresh, and the [`draugr-api`](saga-schema.md#configpublishers) publisher
never sends it, so a person's login cannot publish a run. When it expires, run `draugr login`
again.

**Where it is kept.** Draugr keeps one login per server origin in the macOS Keychain, the Windows
Credential Manager, or a Secret Service such as GNOME Keyring or KWallet on Linux, and never in a
file. On a machine with none of them, `draugr login` fails and says so. A CI job never reads the
keychain; it uses `$DRAUGR_API_TOKEN`.

**Where it is sent.** The token goes only to the origin that issued it. The policy check uses it
for a `draugr-api` publisher whose server is `$DRAUGR_API_URL`, `publish.apiUrl`, or a `url:` with
the login's origin; a `url:` naming any other server is not checked. A `$DRAUGR_API_TOKEN` in the
environment is always used in its place.

## `draugr logout [server]`

Tell the server to revoke the token `draugr login` stored, and remove it from the
keychain.

```console
$ draugr logout https://draugr.example
logged out · https://draugr.example · ana@acme.com · acme · token revoked
```

With no server given, it uses the one [`draugr login`](#draugr-login-server) would. Where the server cannot be reached, or under
`--offline`, logout still removes the login and exits non-zero, because the token stays valid on
the server until it expires. With no login for the server, it prints `not logged in` and exits
zero.

---

## `draugr tools`

Provision and inspect the external scanners Draugr runs. Installs are **opt-in and
verified**, and a scan never installs a tool.

### `draugr tools outdated`

Asks each tool's upstream what it publishes now and reports it beside the version this Draugr
installs, along with two pins nothing installs: the KICS image the `kics` scanner runs, and the Go
that builds Draugr. Nothing is downloaded and nothing on disk changes. Refused under `--offline`.

```console
$ draugr tools outdated
Tool         Pinned                       Upstream
cosign       3.1.6                        3.1.6                        current
gitleaks     8.30.1                       8.30.1                       current
go           1.27.5                       1.27.5                       current
…
kics         2.2.1 · sha256:49ccc54b6ae7  2.2.3 · sha256:3a4b37f6dc3e  comes with a Draugr release
…
semgrep      1.188.0                      1.189.0                      draugr tools install semgrep --version 1.189.0

3 of 15 behind the version their upstream publishes.
```

A tool whose upstream could not be asked shows `?` and `could not ask:` with the reason, and the
last line adds how many could not be asked. Where GitHub gave a reason with its refusal, the reason
follows the status. A tool published as a GitHub release is read from the address
`https://github.com/<owner>/<repo>/releases/latest` redirects to, which needs no token and does not
count against the API's rate limit. `govulncheck`, read from its tags through GitHub's API, is asked with
`GITHUB_TOKEN` where it is set, which raises the rate limit. The tags are public, so where GitHub
refuses the token, they are asked for again without it. The command beside a tool that is behind installs the
upstream's version. Without `--version`, `draugr tools install <tool>` installs the pinned one.

`govulncheck` is also compared on the Go it is built with, against the newest stable release
`https://go.dev/dl/` lists. Its `Pinned` and `Upstream` cells each name a Go, as in
`1.9.0 · go1.27.3`. It is behind when its version is newer upstream, or a newer Go minor release is
out. Its command then sets `GOTOOLCHAIN` to that Go, with `--force` where its own version has not
moved.

| Flag | Default | Description |
|------|---------|-------------|
| `--json` | `false` | Write the comparison as JSON, for a pipeline proposing a bump |

Being behind does not fail the command. It exits non-zero only when a tool could not be asked, in
both output modes.

`kics` is the image the `kics` scanner runs, compared with the newest release of
`https://github.com/Checkmarx/kics` and with the digest Docker Hub serves for that release's tag.
Its cells name a version and the start of the image's digest, as `2.2.1 · sha256:49ccc54b6ae7`. It
is behind when the release has moved, or when the pinned release's tag now names another digest.
`go` is the Go release Draugr's own builds use, compared with the newest stable Go. Unlike the Go
`govulncheck` is built with, a patch release counts as behind, because that is where Go's security
fixes land. There is nothing to run for either: they come with a Draugr release, and the row says
so in place of a command.

In the JSON, each tool has `tool`, `pinned`, `latest` and `behind`, `govulncheck` also has
`pinnedGo` and `latestGo`, and `kics` also has `pinnedDigest` and `latestDigest`. A tool that could
not be asked carries `error` and has `behind: false`, the same value a current tool has, so check
`error` or the exit code rather than `behind` alone.

### `draugr tools install [tool...]`

Download **pinned** tool builds, verify each against a digest **recorded in Draugr** (a SHA-256
taken from the upstream checksums files for a release binary), and install them into
`~/.draugr/bin`, which Draugr **adds to `PATH` automatically**, so `scan` and `doctor` use them with
no shell config. Refused under `--offline`, naming the tools it would fetch.

To install somewhere else, such as a tool cache a CI runner keeps between jobs or a writable
directory in a container whose home is read-only, set [`DRAUGR_HOME`](#environment) to an absolute
path. The tools go to its `bin/` and their data to its `data/`, and every later command that sees
the same variable looks there:

```bash
export DRAUGR_HOME=/opt/draugr
draugr tools install --saga draugr.saga.yaml   # into /opt/draugr/bin
draugr doctor draugr.saga.yaml                 # TOOLS  looked for in /opt/draugr/bin (DRAUGR_HOME), then on PATH
```

What the tools write as they run goes under `data/` as well, so a scan needs nothing from the home
directory. Draugr sets each tool's own variable to a directory there, unless it is already set:

| Tool | Variable | Under `data/` |
|---|---|---|
| Trivy | `TRIVY_CACHE_DIR` | `trivy/` |
| Grype | `GRYPE_DB_CACHE_DIR` | `grype/db/` |
| Syft | `SYFT_CACHE_DIR` | `syft/` |
| Semgrep | `SEMGREP_SETTINGS_FILE`, `SEMGREP_LOG_FILE` | `semgrep/` |
| cosign | `TUF_ROOT` | `cosign/` |
| Nuclei | `NUCLEI_CONFIG_DIR`, `NUCLEI_TEMPLATES_DIR` | `nuclei/` |

Those tools then keep their caches under `DRAUGR_HOME`, apart from any other install of the same
tool. Semgrep reads its settings there too, a `semgrep login` included; set `SEMGREP_SETTINGS_FILE`
to keep using yours.
gosec and govulncheck build the code they read with Go, whose build and module caches follow Go's
own `GOCACHE` and `GOMODCACHE`, as they do for `go build`. `draugr doctor` checks that both take a
write wherever gosec or govulncheck is among the tools. Where either cache does not, the tool's row
is `can't write` and names each cache that fails with the variable that moves it.

**What gets installed.** `--saga` installs the tools that descriptor's scan will run and nothing
else. With no arguments it reads the current directory the way `draugr scan` does: it installs what
the descriptor there runs, or, with no descriptor, what a zero-config scan runs, which is what
`draugr init` would enable for the tree, and says which on its first line. `--saga` given a
directory reads that directory the same way, so `draugr tools install --saga ./service` installs
what `draugr scan ./service` runs. With more than one descriptor it asks which on a terminal and
otherwise exits naming them. `--all` installs everything
this host can have. `--all`, `--saga` and a tool list are refused in combination.

**Some are built from a package, not downloaded as a binary.** `govulncheck` needs Go 1.21 or newer,
`retire` needs Node 18 or newer, and `semgrep` needs Python 3.10 or newer, because none publishes a
release binary. With `--all`, a tool whose Go or Python is missing or too old, or whose `npm` is
missing, is **skipped and named** with the command to run once it is there, and the rest install:

```
– govulncheck: govulncheck is distributed as a Go package and no `go` is on PATH, install Go 1.21
  or newer from https://go.dev/dl/, or install it yourself with `go install golang.org/x/vuln/cmd/govulncheck@v1.8.0`
3 tools skipped, this host has no runtime to build them with. Install one and run
`draugr tools install govulncheck retire semgrep`.
```

Each skipped tool gets its own `–` line. A Node older than 18 is a failure rather than a skip.
Naming a tool whose runtime is missing, as in `draugr tools install govulncheck` on a host without
Go, fails and exits non-zero. `draugr tools list` names the runtime each one needs.

**`govulncheck` is built with a pinned Go.** The install uses the `go` on PATH where it is at least
the pinned release, and otherwise sets `GOTOOLCHAIN` to the pin, which `go` downloads and verifies
against the Go checksum database. A `GOTOOLCHAIN` in the environment that names a release, such as
`GOTOOLCHAIN=go1.28.0`, is used instead, and one set to `auto` or `local` is replaced. A build from
a Go older than the pin is not current, so the next install replaces it.
[govulncheck](../../internal/scanners/govulncheck.md) explains why, and has the scan-time check.

| Flag | Default | Description |
|------|---------|-------------|
| `-y, --yes` | `false` | Skip the confirmation prompt |
| `--dry-run` | `false` | Print the install plan and exit |
| `--force` | `false` | Reinstall even when the pinned build is already present, which also repairs a modified binary |
| `--version` | - | Install this version instead of the one Draugr ships. Takes exactly one named tool |
| `--saga` | - | Install only the tools that descriptor's scan will run. A directory is read as `draugr scan <dir>` reads it: the descriptor in it, or with none, what its zero-config scan runs |
| `--all` | `false` | Install every tool Draugr can provision |

```bash
draugr tools install --saga draugr.saga.yaml   # only what this project's scan runs
draugr tools install trivy      # just one
draugr tools install --all      # plan → confirm → the whole catalog, into ~/.draugr/bin
draugr tools install --dry-run  # preview the plan, change nothing
draugr tools install -y         # non-interactive
draugr tools install trivy --version 0.68.0    # a version other than the one Draugr ships
```

**Pinning a version.** A team wanting every pipeline to scan with the same Trivy writes it once,
where it gets reviewed:

```yaml
# draugr.config.yaml
tools:
  trivy:    { version: "0.69.3" }
  gitleaks: { version: "8.30.1" }
```

`--version` overrides that for a single invocation.

Draugr **installs a version it cannot vouch for**, such as a fork, a release candidate or a build
newer than this release, and records its verification
[level](#which-build-of-each-scanner-ran), which appears in every report the tool produces. It
**refuses** a download that does not match a checksum the upstream published.

The plan's `Verify` column says which you are getting before anything is downloaded:

| Verify | Meaning |
|---|---|
| `sha256` | the pinned build, against a SHA-256 recorded in Draugr |
| `sha256 + cosign` | the same, and the upstream's cosign signature over its checksums file, when `cosign` is installed |
| `upstream cosign` | another version, against checksums the upstream signed, when `cosign` is installed |
| `upstream sha256` | another version, against checksums the upstream published |
| `unverified` | another version, with nothing published to check it against; or `semgrep` or `retire` at a version other than the pinned one. Omit `--version` to install the pinned build, which is checked |
| `sha256 (+deps)`, `sha512 (+deps)` | `semgrep` and `retire` at the pinned version, with every dependency checked against digests recorded in Draugr |
| `checksum db (+deps)` | `govulncheck` at any version, with every module checked against the Go checksum database |
| `-` | nothing to install: the tool is already current, or Draugr cannot provision it |

Each installed tool's line repeats the check, as in `sha256 + cosign verified`. A weaker check adds
a note after `;` saying why, for example `sha256 verified; cosign not installed, skipped signature
check`. A line reading `unverified` means nothing was checked.

**`--saga` installs what a descriptor needs**, resolved the same way
[`draugr doctor`](#draugr-doctor-sagayaml) decides what to check: the enabled controls, and the
scanners those controls will select. Where a descriptor needs something Draugr cannot provision
(`kubectl`, `git`, `prowler`) the plan **names it** before the table.

**Tools already current are not downloaded again.** A tool is current when Draugr's install record
in `~/.draugr/bin` holds the version the install would fetch, the pinned one or the one `--version`
or the config names, and the file on `PATH` in `~/.draugr/bin` still matches the checksum recorded
with it. For `semgrep` and `retire` that file is the launcher, and the environment it runs must
still exist; for a tool with data, such as `kube-bench`, the data directory must too. The plan marks
a current tool `already at <version>`, and when every planned tool is current the command prints
`Everything is already current.` and stops without asking. Otherwise each tool's result is printed,
and the current ones are left alone and counted:

```
✓ syft 1.51.1 → /home/you/.draugr/bin/syft (sha256 verified)
7 tools unchanged.
```

A copy elsewhere on `PATH` is not current by this test, whatever version it reports, because no
record says what it is, so the install puts Draugr's own in `~/.draugr/bin`. A file that no longer
matches its record is replaced, and a changed pin also reinstalls. `--force` reinstalls
unconditionally.

**Plan and confirmation.** It first prints the plan (tool, version, category, verification,
destination). On a terminal it asks for confirmation; without one (CI, pipes) it proceeds. `-y`
skips the question and `--dry-run` only previews.

**cosign** is a utility Draugr uses to verify the signatures of other tools and of its own releases
in `self-update`. Without it, signature verification is skipped and the install says so.
`draugr tools install cosign` installs it, pinned by SHA-256. `doctor` reports it without failing
when it is absent, unless the descriptor's `provenance` control needs it.

**Provenance.** The SHA-256 pin is the integrity floor for every release binary. Trivy also
publishes a keyless **cosign** signature over its checksums file; with the `cosign` CLI installed,
Draugr verifies that signature, checking the signing certificate identity and OIDC issuer, and
confirms the archive is listed in the signed checksums. The line reads `sha256 + cosign verified`,
or `sha256 verified; cosign not installed, skipped signature check` without `cosign`. If `cosign` is
present and verification fails, that tool's install fails.

Semgrep publishes no release binary, so it is installed from PyPI into a virtual environment Draugr
owns (`~/.draugr/venv/semgrep`), with every artifact in the resolved tree matched against a digest
recorded in this build, dependencies included. The digests cover Python 3.10 to 3.14 on x86-64 Linux
and Apple-silicon macOS. Anywhere else, or when `pip check` finds the pinned tree incomplete, the
install falls back to an unpinned resolve and its line reads `unverified` with the reason. The
digests describe the pinned version only, so `--version` installs another version by name, and its
line reads `unverified; no digests recorded in this build for this version`. `retire` works the same way with its pinned lockfile. When `semgrep` is missing, `doctor`
suggests `draugr tools install semgrep`.

Naming a tool Draugr runs but does not provision, such as `kubectl` or `git`, is refused, and
`draugr doctor` names where it comes from.

### `draugr tools uninstall [tool...]`

Remove tools `draugr tools install` put on this machine: the binary in `~/.draugr/bin`, the Python
or Node environment beside it, and the data Draugr keeps for the tool under `~/.draugr/data`, or
the same paths under [`DRAUGR_HOME`](#environment) when it is set. A copy installed any other way is left where it is, and the line for it says where it was found.

Each tool's own cache stays unless `--caches` is given: Trivy's and Grype's vulnerability
databases, Nuclei's templates, and the smaller ones Syft, Notation and cosign keep. A tool's settings
are not a cache and stay either way, such as `~/.config/nuclei` and Semgrep's login in `~/.semgrep`.
The caches sit at the tool's default location, or where its own variable moves it, such as
`TRIVY_CACHE_DIR`, which `DRAUGR_HOME` sets. At the default, removing them also empties the cache of
any other install of the same tool.
`~/.draugr/feeds` belongs to no tool, and [`draugr feeds`](#draugr-feeds) manages it.

Name the tools to remove, or pass `--all`; with neither, the command is an error.

| Flag | Default | Description |
|------|---------|-------------|
| `--all` | `false` | Remove every tool Draugr installed |
| `--caches` | `false` | Also remove each tool's own cache |
| `-y, --yes` | `false` | Skip the confirmation prompt |
| `--dry-run` | `false` | Print the plan and exit |

```bash
draugr tools uninstall trivy             # one tool
draugr tools uninstall --all --dry-run   # what removing everything would free
draugr tools uninstall --all --caches    # every tool and its cache
```

```console
$ draugr tools uninstall retire semgrep trivy --dry-run
PLAN
  Tool     Version  Size  Also removes
  retire   5.7.0    10M   node env, data 431K
  semgrep  1.177.0  347M  python env
  trivy    0.74.0   161M

3 tools to remove from /home/you/.draugr, 518M.
The tools' own caches stay (trivy 2.9G). `--caches` removes them too.

(dry run, nothing removed)
```

It asks for confirmation when run interactively, proceeds without asking otherwise, and `--yes`
skips the prompt. It exits non-zero if any named tool was not removed; run it again to retry that
tool. A removed cache refills on the tool's next run.

### `draugr tools list`

Show every tool Draugr knows about: its **category** (scanner or utility), the **controls** it
backs, its pinned version (`-` for a tool with none), the command that installs it
(`draugr tools install`, with the runtime it needs, or `-` for a tool Draugr does not install), and
its status:

- `✓ <version> (<path>)`: found at the pinned version, or found for a tool with no pin.
- `~ <version> (<path>)`: found at a version other than the pin.
- `? version unknown (<path>)`: found, and Draugr cannot read its version.
- `✗ not found`: no copy on `PATH`.

A copy of a tool Draugr installs, found outside `~/.draugr/bin`, is marked `not installed by Draugr`
after its path, and `draugr tools uninstall` leaves it alone.

```bash
draugr tools list
```

---

## `draugr feeds`

Fetch and inspect the datasets a scan reads from `~/.draugr/feeds`. A scan reads the cache, and
fetches on its own in two cases only:

- `kev` and `epss`, when `--kev`, `--epss` or `config.exploitability` says `auto` and the copy is
  missing or older than its maximum age, and the `osv-` feeds the descriptor names with them.
- `govulndb`, online, when a copy `draugr feeds update` fetched is too old or fails its checks
  ([govulncheck](../../internal/scanners/govulncheck.md#data)). A machine with no copy is not given
  one.

Anything else waits for `draugr feeds update`.

| Feed | Dataset | Read by |
|------|---------|---------|
| `kev` | CISA's Known Exploited Vulnerabilities catalog | [exploitability](saga-schema.md#configexploitability) |
| `epss` | FIRST's EPSS scores | [exploitability](saga-schema.md#configexploitability) |
| `govulndb` | the Go vulnerability database | [govulncheck](../../internal/scanners/govulncheck.md); also the CVE lookup for `GO-…` and `GHSA-…` findings ([exploitability](saga-schema.md#configexploitability)) |
| `osv-npm`, `osv-pypi`, `osv-crates.io`, `osv-go` | OSV.dev's advisories for one ecosystem | the CVE lookup for findings with an advisory id and no CVE, where `config.exploitability.advisories` names the ecosystem ([exploitability](saga-schema.md#configexploitability)) |

### `draugr feeds update [kev|epss|govulndb|osv-<ecosystem>]`

Download the feeds into `~/.draugr/feeds`. With none named, that is `kev`, `epss` and `govulndb`,
and the `osv-` feed of each ecosystem the descriptor `--saga` names in
`config.exploitability.advisories`. A copy younger than the
[limit](#staleness) is left alone unless `--force` is given. Refused under `--offline`.

Each feed gets a line saying it is `current (<age> old)`, or `fetching <url>…` followed by the path
and size written. A fetch that fails with a copy already cached keeps that copy, says so and exits
0; with nothing cached, the command stops at that feed and exits non-zero.

| Flag | Default | Description |
|------|---------|-------------|
| `--force` | `false` | Fetch even if the cached copy is current |
| `--saga` | none | Descriptor, or directory holding one, to read the [limit](#staleness) and `advisories` from. One that does not load is an error |

```bash
draugr feeds update            # every feed
draugr feeds update epss       # just the daily one
draugr feeds update --force    # refetch regardless of age
```

EPSS is published gzipped and is decompressed on the way in, so the cache holds a CSV the scanner
can read directly. The Go vulnerability database is published as a zip and unpacked into
`~/.draugr/feeds/govulndb`, the directory govulncheck's `-db` reads; an archive whose index is
empty or unreadable is refused and the previous copy kept. An OSV.dev archive is downloaded to a
temporary file and kept as an index of each record's id, aliases and stated license, in
`osv-<ecosystem>.json`; one with no advisory record is refused and the previous copy kept. Each
write is atomic.

**In CI, run this as its own step**, so a feed outage shows in that step rather than inside the
scan.

### `draugr feeds status`

What is cached, how old it is, the digest of each copy, and where each feed comes from.

```
FEED       FETCHED                AGE            SIZE       DIGEST
kev        2026-09-23 22:05Z      6 hours        1.7 MiB    sha256:e4988831e6d3
epss       2026-09-21 04:05Z      3 days (stale) 11.0 MiB   sha256:38015ed64ff2
govulndb   2026-09-24 02:05Z      2 hours        3.2 MiB    sha256:f0645ee8b56c

SOURCES  (cached in /home/you/.draugr/feeds)
  kev        CISA Known Exploited Vulnerabilities catalog · https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  epss       FIRST EPSS scores · https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
  govulndb   Go vulnerability database · https://vuln.go.dev/vulndb.zip

epss older than 24 hours. A scan uses it and marks the report stale. Refresh with `draugr feeds update`.

Stale after 24h · default · --saga applies a descriptor's config.exploitability.maxAge
```

A copy is `(stale)` here when it is older than the [limit](#staleness). A stale KEV or EPSS copy
does not fail a scan: it ranks findings on older data, and the report names the age. A stale
`govulndb` copy is fetched again when a scan starts. When that fetch fails, govulncheck queries
`vuln.go.dev` instead, and with `--offline` the control reports an error. `--saga` works as it does for `feeds update`.

An `osv-` feed is listed where it is cached, or where the descriptor `--saga` names its ecosystem in
`config.exploitability.advisories`, in which case a missing copy is named with the command that
fetches it. One nothing asked for is left out.

### Staleness

The limit is 24 hours, or [`config.exploitability.maxAge`](saga-schema.md#configexploitability) in
the descriptor `--saga` names, the same limit a scan of that descriptor applies with `auto`.
Without `--saga` no descriptor is read, so the commands answer the same in every directory. Both
commands end with the limit and where it came from:

```
Stale after 24h · default · --saga applies a descriptor's config.exploitability.maxAge
Stale after 168h · config.exploitability.maxAge in draugr.saga.yaml
Never stale · config.exploitability.maxAge in draugr.saga.yaml
```

The last is `maxAge: 0s`.

### Using the cache in a scan

Set it once in the descriptor under
[`config.exploitability`](saga-schema.md#configexploitability), or pass it per run. `--kev` and
`--epss` accept a path or a keyword:

| Value | Behavior |
|-------|-----------|
| a path | read that file; never touches the cache or the network, the air-gapped route |
| `cache` | read `~/.draugr/feeds`; **never** fetches. Errors if nothing is cached |
| `auto` | read the cache, fetching when it is missing or older than `config.exploitability.maxAge` (default a day) |

With `auto`, a failed fetch falls back to a cached copy and says so. With nothing cached, it is an
error.

`DRAUGR_OFFLINE=1` or `--offline` stops `auto` fetching: it reads the cache, or reports that there
is nothing to read.

With `cache` or `auto`, the scan also reads the cached `govulndb` copy, never fetching it, to find
the CVE of a finding whose scanner named it only by a `GO-…` or `GHSA-…` id. A copy that is
missing, or older than `maxAge`, is not read: those findings are matched on nothing, and the
Signals section counts them and names `draugr feeds update govulndb`. A path reads no cache, so
nothing is looked up, and the Signals section counts those findings and says the lookup needs the
cache.

**A flag overrides the descriptor only when you type it.** `--epss-threshold 0.5` beats a
descriptor saying `0.1`, although 0.5 is also the flag's default; leaving it off keeps the
descriptor's value.

See [prioritization](../concepts/prioritization.md#exploitability) for what the
signals mean and how to choose a threshold.

---

## `draugr config`

Settings for a machine or an organization, read from `draugr.config.yaml`: scanner versions,
control defaults, cache, output, parallelism, logging, offline and the publish URL. A descriptor
can override control defaults and the publish URL, and no other key.

```yaml
# draugr.config.yaml
cache:                  # where results are reused between runs, and for how long
  dir: /var/cache/draugr
  ttl: 24h
tools:                  # which build `draugr tools install` fetches
  trivy: { version: "0.69.3" }
controls:               # merged *underneath* the descriptor's own settings
  sast:
    semgrep:
      config: p/owasp-top-ten
```

<!-- config keys: generated by `go test ./internal/cli -run TestTheReferenceListsEveryConfigKey -update`; edit internal/cli/configkeys.go or configFields in internal/schemagen/config.go -->
| Key | Accepts | Default | What it does |
|---|---|---|---|
| `cache.dir` | a directory | none, caching off | The directory results are cached in. Unset leaves caching off. Overridden by `--cache-dir`. |
| `cache.readOnly` | true or false | false | Serve cached results without writing new ones. A project file's `false` does not override a `true` set in `~/.draugr/config.yaml`. Overridden by `--cache-read-only`. |
| `cache.requireDigest` | true or false | false | Refuse to cache an image named only by a tag, which can be rebuilt under the same name. A project file's `false` does not override a `true` set in `~/.draugr/config.yaml`. Overridden by `--cache-require-digest`. |
| `cache.ttl` | a duration such as 12h; 0s, no expiry | 24h | How long a cached result stays usable, as a duration such as `24h`. `0s` means no expiry; unset keeps the built-in default. Overridden by `--cache-ttl`. |
| `log.format` | console, json or text | console | How log records are written. Overridden by `--log-format`. |
| `log.level` | trace, debug, info, warn or error | info | The least severe level logged. Overridden by `--log-level`. |
| `offline` | true or false | false | Make no network calls: optional fetches are skipped, and commands that exist to download refuse. A more specific file's `false` does not turn it off. Overridden by `--offline` and `$DRAUGR_OFFLINE`. |
| `output.evidence` | true or false | false | Also print what stands behind the verdict: tool provenance, what each control measured against, the scanned revision, and what the run cost. Overridden by `--evidence`. |
| `output.offerInstall` | true or false | true | Whether `draugr scan` on a terminal offers to install the scanners it is missing. Unset means it offers. |
| `output.palette` | standard or light-background | standard | The colors of every command's output on a terminal that announces full color in `$COLORTERM`. Other terminals keep their own sixteen colors. |
| `output.tips` | true or false | true | Whether a console scan prints its contextual tips and its progress line. Unset means it prints them. Overridden by `--no-tips` and `$DRAUGR_NO_TIPS`. |
| `output.top` | a whole number of 0 or more | 10 for scan, every row for diff | How many rows a console report lists. `0` keeps the command's own default, a cap for `scan` and every row for `diff`. Overridden by `--top`. |
| `output.view` | findings, actions, compact or verdict | findings | What a console report shows. Overridden by `--view`. |
| `publish.apiUrl` | a URL | none | Where the `draugr-api` publisher posts when `$DRAUGR_API_URL` is unset. In a project's draugr.config.yaml it is used only on the origin of `publish.apiUrl` in `~/.draugr/config.yaml`, or one `$DRAUGR_API_ORIGINS` lists. Never holds a token. |
| `scan.jobs` | a whole number of 0 or more; 0, sized to the machine | 0 | How many scan jobs run at once. `0` means one per CPU or per 2 GiB of memory, whichever is fewer. Overridden by `--jobs`. |
| `scan.limitToolThreads` | true or false | false | Whether each tool's threads and Go build processes are held to its job's share of half the CPUs or one per 4 GiB of memory, whichever is fewer, for less memory and a slower scan. Unset means each tool sizes itself to the machine. Overridden by `--limit-tool-threads`. |
| `scan.shareWorkers` | true or false | false | Whether Semgrep's analysis processes and Trivy's files in flight are held to each job's share of the bound `limitToolThreads` applies, for less memory and CPU and a slower scan, and turns that limit on. Unset means each tool sizes its own pool. Overridden by `--share-workers`. |
| `scan.toolMemory` | a size such as 512MiB or 8GiB, or 0 for none | none | The most resident memory one tool may use, with the processes it starts, before Draugr stops it and fails its control, as a whole number of KiB, MiB, GiB or TiB such as `8GiB`. Enforced on Linux only. Unset or `0` means no bound. Overridden by `--tool-memory`. |
| `tools.<tool>.version` | a release, such as 0.69.3 | Draugr's pin | The version to install, e.g. `0.69.3`. |
<!-- end of generated config keys -->

`controls.<control>` holds one control's defaults, in the shape a descriptor's `config.controls`
takes, and is merged underneath it. The defaults apply to a control the descriptor turns on, at the
top level or on a component, and `enabled: true` in the block turns the control on for a descriptor
that leaves it out. `draugr config keys controls.<control>` lists one control's keys.

A flag typed on the command line always wins over the file. See [caching &
performance](../guides/caching-and-performance.md) for the cache settings.

`controllers:` is the older spelling of `controls:`. It still loads and is folded into `controls`
when the file is read; a file holding both is merged key by key, with
`controls` winning where both set a key. `get` and `unset` accept a key under either name, and
`show` and every error report it under `controls`.

### Where it comes from

| | |
|---|---|
| `--config <path>` or `DRAUGR_CONFIG` | that file **alone** |
| `./draugr.config.yaml` | this project |
| `~/.draugr/config.yaml` | this machine |

Discovered files are layered, project over home. An explicit one replaces both. The project file is
read from the working directory only; run anywhere else, `show` names the directory it searched.

A more specific file's value replaces a less specific file's, `false` and `0s` included, except
for the settings that [only turn on across files](../guides/configuration.md#where-it-is-read-from).
`show` lists a `false` one of those outranks under **Overridden**, and `set` reports it when it
writes one.

For `draugr scan`, `doctor`, `tools install` and the `scan` and `check_tools` tools of
[`draugr mcp`](#draugr-mcp), the full order is **component → descriptor → config → built-in**,
deep-merged, so an override replaces only the keys it names.

`log.level` and `log.format` take the lowercase values the flags list. Any other value makes
`config validate` and every command that reads the configuration refuse the file and name the key. A command that declines to fetch under
`offline` names the file that set it.

```console
$ draugr --config machine.yaml self-update --check
draugr: self-update needs the network; ./machine.yaml sets offline: true

it would have fetched https://github.com/draugr-dev/draugr/releases/latest
```

### Commands

| | |
|---|---|
| `draugr config show` | what is in effect, and **which file each value came from** |
| `draugr config get <key>` | one resolved value |
| `draugr config set <key> <value>` | write a value |
| `draugr config unset <key>` | remove one, pruning anything it empties |
| `draugr config init` | write a commented starter with the editor modeline; `--force` replaces an existing file |
| `draugr config validate [path...]` | hold the discovered files, or the files named, to every check a scan makes, reporting each file |
| `draugr config keys [prefix]` | every key, what it accepts and its default; a prefix, or `--all`, lists each control's and each tool's keys |
| `draugr config edit` | open the file in an editor, and write the result if it adds no problem |

`set`, `unset`, `init` and `edit` write the file a scan reads: the one `--config` or `DRAUGR_CONFIG` names,
or else `./draugr.config.yaml`, or `~/.draugr/config.yaml` with `--global`. `--global` together
with `--config` or `DRAUGR_CONFIG` is refused, because the global file is not read while either is
set.

`set` reads a value by its first character. A value starting with `[` or `{` is a YAML flow list or
mapping and has to parse as one; any other value is one scalar, written as typed, so a URL or a
value holding `: ` needs no quoting. `true`, `false` and whole numbers are written as booleans and
numbers. Quote a flow value for the shell, because `[library]` is also a glob pattern:

```bash
draugr config set controls.sca.trivyFs.pkgTypes '[library, os]'
```

A string that itself starts with `[` or `{` cannot be written by `set`; `edit` writes it.

`keys` lists the keys this build accepts, and `show` the values in effect. Each control is one line
naming its scanners' keys, with opt-in scanners marked `*`. A prefix lists the keys under it, so
`controls.sca` lists that control's keys, and `--all` lists every key on a line of its own.

```console
$ draugr config keys controls.sca
Key                                     Accepts                               Default
controls.sca.enabled                    true or false                         off unless the descriptor turns it on
controls.sca.cpeMatches                 suppress or report                    suppress
controls.sca.devDependencies            suppress or report                    suppress
controls.sca.nonShippingPaths           report or suppress                    report
controls.sca.ownPackages                suppress or report                    suppress
controls.sca.providedDependencies       suppress or report                    suppress
controls.sca.trivyFs.enabled            true or false                         true
controls.sca.trivyFs.dbRepository       a list                                -
controls.sca.trivyFs.detectionPriority  precise or comprehensive              precise
controls.sca.trivyFs.filePatterns       a list                                -
controls.sca.trivyFs.includeDevDeps     true or false                         false
controls.sca.trivyFs.pkgTypes           a list of os, library                 os, library
controls.sca.trivyFs.resolveMaven       true or false                         false
controls.sca.grypeFs.enabled            true or false                         false
controls.sca.grypeFs.byCve              true or false                         true
controls.sca.mendSca.enabled            true or false                         false
controls.sca.mendSca.productToken       a string, required                    -
controls.sca.mendSca.project            a string                              -
controls.sca.mendSca.resultTimeout      a duration such as 90s, 15m or 1h30m  10m
controls.sca.mendSca.settings           a mapping                             -
controls.sca.retirejs.enabled           true or false                         false
- no default of its own. `draugr controls sca --options` says what each option does.
```

`edit` opens a copy of the file in `$VISUAL`, else `$EDITOR`, else `vi`. The copy is named
`draugr.config.yaml`, so an editor that chooses a schema by file name applies the config schema. A
save is held to the check `set` makes. One that adds a problem is not written, and the editor
reopens with each problem as a comment line at the top, which the next save removes. Saving the file
unchanged, or empty, cancels and writes nothing. A file that does not exist opens as the starter
`init` writes.

```console
$ draugr config edit
./draugr.config.yaml does not exist; editing the starter `draugr config init` writes
wrote ./draugr.config.yaml
```

What the editor reopens with after a save that added two problems:

```yaml
# that edit would add a problem to the file, so nothing was written:
#   output: "veiw" is not a setting Draugr has, did you mean "view"?
#   cache.ttl: expected a duration such as 12h, got 5
# Save again once fixed. Saving it unchanged, or empty, cancels. These lines are removed.
output:
  veiw: actions
cache:
  ttl: 5
```

Without a terminal, `edit` refuses:

```console
$ draugr config edit < /dev/null
draugr: config edit needs a terminal; `draugr config set <key> <value>` writes one key
```

`unset` of a key the file does not set is refused and writes nothing, naming the file. A key
Draugr does not have is refused as `get` refuses it, naming the nearest key it does have:

```console
$ draugr config get output.veiw
draugr: "output.veiw" is not a setting Draugr has, did you mean "output.view"? `draugr config keys` lists every key
```

```
$ draugr config show
Files, least specific first:
  ~/.draugr/config.yaml
  ./draugr.config.yaml

In effect:
  Setting                       Value            From
  controls.sast.semgrep.config  p/owasp-top-ten  ./draugr.config.yaml
  tools.trivy.version           0.69.3           ~/.draugr/config.yaml
```

`show` names the file each value came from: relative to the working directory when it is under it,
under `~` when it is in the home directory, and in full otherwise. A duration is printed as written
in the file, such as `12h`. With `--config` or `DRAUGR_CONFIG` set, the discovered files that exist
and are not read are listed under `Skipped while … is set:`.

```
$ DRAUGR_CONFIG=ci/draugr.yaml draugr config show
Files, least specific first:
  ./ci/draugr.yaml

Skipped while DRAUGR_CONFIG is set:
  ./draugr.config.yaml

In effect:
  Setting    Value  From
  cache.ttl  12h    ./ci/draugr.yaml
```

### If the file breaks

**A command that reads the config refuses to run rather than falling back to the defaults.** That
includes `scan`, and covers what `draugr validate` refuses in a descriptor: a control or scanner this
build does not provide, a scanner option its schema rejects, an `enabled` that is not `true` or
`false`, a tool `tools install` does not provision, a value a scan would refuse, such as an
`output.view` that is not a view or a negative `output.top`, and a key written with no value.

```console
$ draugr config validate draugr.config.yaml
✗ ./draugr.config.yaml
  output: "veiw" is not a setting Draugr has, did you mean "view"?
  controls: "sats" is not a control this build of Draugr provides, did you mean "sast"?
  controls.sca: "trivy-fs" is not a scanner of the "sca" control (it has grypeFs, mendSca, retirejs or trivyFs), did you mean "trivyFs"?

run `draugr controls` to see what this build provides
`draugr config keys` lists every key
draugr: 1 of 1 file did not validate
```

```bash
draugr config validate          # every problem in every file, by key
draugr config init --force      # discard the file and start again from the built-in defaults
```

`set` and `unset` cannot break a file. They edit the parsed document, **so comments survive**, and
refuse an edit whose result has a problem the file did not have, naming that problem. An edit to a
file that already has problems is written when it adds none, and `set` and `unset` then say how
many are left, so a file with several is mended one key at a time. The document is re-indented as it
is written. Draugr does not repair a file it cannot parse.

### Secrets

Keep credentials out of the file. It is read as written, with no `${{ }}` substitution, and is
meant to be committed. Use the variables under [Environment](#environment) instead.

---

## `draugr controls`

List the security controls Draugr can run, the scanners behind each, and what each checks.
Default scanners are listed first; `*` marks an opt-in scanner and `†` a reachability analyzer, each
explained under the table. `PUBLISHERS` names who publishes each scanner, and `EFFECTS` lists the
scanners that do more than read. [`tools list`](#draugr-tools-list) maps the other way, from each
tool to its controls.

`draugr controls [control]` narrows everything to one control. A name that is not a control says so
and lists the ones that are.

```bash
draugr controls
draugr controls --options          # also: what each scanner accepts in its block
draugr controls sast --options     # just one control
```

| Flag | Default | Description |
|---|---|---|
| `--options` | `false` | List the options each scanner accepts in a descriptor, read from the schemas the gate enforces |

A scanner shown with no options is configured by choosing it, and any other key under its block is
an error.

Enable a control in your descriptor under `config.controls.<name>` (or per component). A control's
scanners are configured under their own keys, `config.controls.<name>.<scanner>`, each with an
optional `enabled` flag plus that scanner's options (e.g. `sast: { gosec: { enabled: true } }`).
See [per-scanner config](saga-schema.md#per-scanner-config).

---

## `draugr mcp`

Serve Draugr to AI coding assistants over the
[Model Context Protocol](https://modelcontextprotocol.io), on stdin/stdout.

```bash
draugr mcp                 # scan asks first only when it does more than read
draugr mcp --scan=ask      # scan asks before every call
draugr mcp --scan=always   # scan never asks
draugr mcp --scan=off      # read-only tools; scan is not offered
```

Each `*.saga.yaml` in the working directory and up to three levels below it is also exposed as an
MCP **resource**, so a client can read the descriptor without a tool call. Discovery runs once at
startup and takes at most 50 files. It skips `node_modules`, `vendor`, `dist`, `build`, `target`
and `__pycache__`, and every hidden directory except `.draugr`.

| Tool | Purpose |
|---|---|
| `list_controls` | Which controls exist, what each checks, which scanner backs it, and the options each scanner accepts |
| `get_saga_schema` | One field of the Saga schema this build enforces, named by `field` (`components.exposure`); with no `field`, an outline of every field |
| `validate_saga` | Validate a descriptor, by `path` or by `content` |
| `propose_saga` | Return the descriptor `draugr init` would write for `path`, a directory under the working directory, with `perDirectory` for `--per-directory`; writes nothing and names any descriptor already there |
| `check_tools` | Report which scanners are installed and what to run if any are missing; given a descriptor, the tools `draugr doctor` requires for it |
| `feeds_status` | Report whether each feed is cached, with its fetch date, age, size, digest and staleness, and the `draugr feeds update` command to run if any is missing or stale |
| `explain_rule` | What a finding means and how to fix it, from the scan's own report |
| `fix_list` | A report as the things to do about it, one list per kind of work, each most urgent first, each action saying how many findings it clears and what it ranks by |
| `list_surveyors` | The surveyors this build has and what each discovers |
| `survey` | Discover what an application is made of and return a descriptor for it; writes nothing |
| `diff_reports` | Compare two scans, with `failOnNew` to learn whether a pull-request gate would fail |
| `summarize_report` | Rank an existing `results.sarif` by priority, with accepted findings and their decisions listed apart |
| `scan` | Run a scan and return the verdict, the scope it covered, and where the descriptor's publishers delivered it (not offered with `--scan=off`) |

| Flag | Default | Description |
|---|---|---|
| `--scan` | `effects` | Whether the assistant may start scans, and when you approve one first |

| `--scan` | The `scan` tool |
|---|---|
| `effects` | Asks before a scan in which a planned scanner declares an [effect](saga-schema.md#configalloweffects), `config.dependencyHealth` is enabled, or a publisher other than `file` delivers the report |
| `ask` | Asks before every scan |
| `always` | Never asks, for sandboxes and CI |
| `off` | Is not offered |

Asking needs a client that supports MCP elicitation. A client that cannot prompt is refused and
given the `draugr scan` command instead.

The server speaks MCP on stdin and stdout, so run by hand in a terminal it waits for a client and
prints nothing. `scan` and `check_tools` read [`draugr.config.yaml`](#draugr-config) as
`draugr scan` does, from the directory the server was started in or from the file `--config` or
`DRAUGR_CONFIG` names, and fail on a file `draugr scan` refuses. See
[use Draugr from an AI coding assistant](../guides/ai-agents-mcp.md) for client setup.

---

## `draugr self-update`

Update the running `draugr` binary in place to the latest published release (or a specific
`--version`), verified against the release's **SHA-256 checksums** (mandatory) and its keyless
**cosign** signature (when the `cosign` CLI is present). It replaces the binary that is running,
wherever it is on `PATH`. On a terminal it asks for confirmation first; without one it proceeds.
Refused under `--offline`, `--check` included.

Where Homebrew installed `draugr`, it changes nothing and exits 1 with the command to run, `brew
upgrade draugr`. `--check` and `draugr doctor` name that command too.

| Flag | Default | Description |
|------|---------|-------------|
| `--version` | latest | Target release to install (e.g. `0.16.0` or `v0.16.0`) |
| `--check` | `false` | Report current vs latest available; make no changes |
| `-y, --yes` | `false` | Skip the confirmation prompt |

```bash
draugr self-update            # update to the latest release, asking first on a terminal
draugr self-update --check    # just report current vs latest
draugr self-update --version 0.15.0 -y
```

In CI, install a pinned release; do not run `self-update`.

## `draugr version`

Print the version, commit, build date, and Go version.

| Flag | Default | Description |
|------|---------|-------------|
| `--json` | `false` | Emit the same fields as JSON (`version`, `commit`, `built`, `go`), for scripts and CI |

```bash
draugr version            # draugr <version> (commit <sha>, built <date>, go<version>)
draugr --version          # the same bytes; -v is the short form
draugr version --json     # an indented JSON object
```

Output goes to stdout in both forms, so `v=$(draugr version --json | jq -r .version)` works.

## `draugr schema`

Print the Saga JSON Schema **this build enforces** (it's embedded in the binary).

| Flag | Default | Description |
|------|---------|-------------|
| `-o, --output` | stdout | Write to this file instead, and print the modeline that references it |
| `--fragment` | `false` | Print the [Saga fragment](../guides/saga-fragments.md) schema instead |
| `--config-file` | `false` | Print the [`draugr.config.yaml`](#draugr-config) schema instead |

```bash
draugr schema                      # print it
draugr schema -o .saga.schema.json # pin editor validation to this exact build
draugr schema --fragment           # the schema for *.saga-fragment.yaml
draugr schema --config-file        # the schema for draugr.config.yaml
```

A fragment has its own schema (no `release:`, no policy); pick it with `--fragment`. The config
file's schema checks what [`draugr config validate`](#draugr-config) checks. `--fragment` and
`--config-file` cannot be combined.

Editors normally fetch the schema from draugr.dev, which needs network access and follows a
published version. A local copy pins validation to the installed Draugr and works offline. See
[editor support](../guides/editor-support.md).

## `draugr completion <shell>`

Generate a shell completion script for `bash`, `zsh`, `fish` or `powershell`.
