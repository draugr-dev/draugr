---
title: Report schema
description: Every property a finding and a run carry in Draugr's SARIF and report.json, for anything reading them programmatically.
section: Reference
order: 35
---

# Report schema

What a Draugr report contains, field by field, for a gate or a dashboard reading it rather than a
person. How to produce and deliver one is [render a report and send it
somewhere](../guides/reports-and-publishers.md).

## Telling a partial run from a clean one

A gate reading `report.json` should check more than `verdict`. A run where a scanner never started
and a run that found nothing both produce findings-shaped output, and the difference is what your
pipeline should do about it. One is broken infrastructure, the other is work.

| Field | Meaning |
|---|---|
| `controls[].scanErrors` | what stopped that control, in the scanner's own words. A control with any scan error has `"verdict": "fail"` whatever its other scanners found, and the console marks it `ERROR`. Its counts cover only the scanners in `controls[].reported`. A control that produced nothing at all is still listed, with `"verdict": "fail"` and no counts. |
| `controls[].reported` | the scanners that returned a report for a control with `scanErrors`, the ones its counts come from. A scanner that read one component's target and failed on another's is listed here and in `scanners[].failed[]`, and so is one that read part of a target and failed on the rest, such as gosec failing on one Go module of several. Absent where every scanner failed. |
| `targets[]` | each distinct target the run planned, named as `draugr doctor` names it: `kind` (`repository`, `image`, `host` or `cluster`), `target` (a repository's source and revision, an image's pinned reference, a host's URL, `kubernetes/<cluster>`), `status` and `components`, the components that declare it. `status` is `reached` when any scanner read the target, `failed` when every scanner that tried failed, and `skipped` when no scanner was run for it, because none could honor its scope or the tool was not installed, with `detail` saying why in the scanner's words or the skip's reason. A `failed` target, and one skipped for a missing tool, is a scan error, and `controls[].scanErrors` carries the same message. |
| `targets[].refusal` | present on a `failed` image its registry declined to serve: `registry`, the host as `docker login` takes it (`docker.io` for Docker Hub); `status`, `401` when the registry asked for a credential and `403` when it declined the request it was given; and `credential`, whether the Docker configuration of the user who ran the scan, `~/.docker/config.json` and the credential helpers it names, held a credential for that registry. `credential` is absent where that configuration could not be read. `localDaemon`, present and `true` where the local Docker daemon held the image: built on this machine and never pushed, so the registry's answer is not the problem and the errors block offers no login. `daemonUnreachable`, present and `true` where no Docker daemon answered (the `docker` CLI, or the socket `DOCKER_HOST` names, `/var/run/docker.sock` by default): the image may have been built here and never pushed, and the errors block names that cause beside the login. |
| `unreadChecks[]` | per component, control and service, the checks a scan could not evaluate: `component`, `control`, `service`, `checks[]` and `reason`. For a cloud check, `service` is the cloud service and `reason` the denied read, such as `denied compute.instances.list`. For `kube-bench-job`, `service` is the node, such as `node worker-1`, and `reason` why the check read nothing there, `not a control-plane node`, `journalctl not found` or `journalctl could not run`. A check in `checks[]` is not among the findings whatever the tool reported for it. On AWS, `partlyRead[]` lists the checks of the service that passed or failed on the reads they were allowed: their findings are in the report, and they are not counted as decided. For `headers`, `service` is the endpoint URL, and `partlyRead[]` holds `response-headers` when the endpoint answered with a non-2xx status, with `reason` naming it, such as `findings describe the HTTP 404 response`; the findings in the report describe that response. Omitted when every check could be evaluated. |
| `unsettledChecks[]` | the checks a scanner left for a person rather than decided, one entry each: `component`, `control`, `scanner`, `ruleId` (as `config.exclude` takes it), `title`, `location` and `kind`, which is `manual` for a check the benchmark leaves to a person. They are not findings: nothing was seen to fail, so they are not in `findings`, `priorities` or the gate. An entry a `config.exclude` rule names carries `suppressed` with the reason given. Omitted when every check was decided |
| `priorities.distinct` | how many distinct findings `priorities` counts, present only where that is fewer than `p1`+`p2`+`p3`+`p4`. A finding several components report (from a file they share, or the same advisory against the same package version in their lockfiles) is counted once per component in the bands and once here. Findings in different repositories or images stay separate. Nothing ranks or gates on it. A script that adds up `priorities` adds `p1` to `p4` only, since `distinct` counts the same findings again |
| `policy` | the organization's policy, checked before the scan against the `draugr-api` server the descriptor publishes to: `server`; `checked`, and where it could not ask, `reason`; the `version` judged against; the `outcome`, `none`, `fail` or `refuse`; and `verdicts[]`, each with `rule`, `profile`, `state`, `items[]` of `field`, `found`, `constraint` and `expected` (and, on a descriptor's exclusion an approver declined, `request` and, where the server knows the console's address, `requestUrl`), and the setting's `mode`, `enforceFrom`, `response` and `acts`. Absent where the descriptor publishes to no `draugr-api` server and `DRAUGR_API_URL` is unset; with it set, present with `checked: false`. |
| `policy.run` | the servers' verdict on the published run, its findings included, in the same shape as `policy`. `pending: true` where a rule was still undecided when `--policy-wait` ended; `checked: false` with the status as `reason` where the server answered `401`, `404` or a `5xx`. Absent where the run was published to no server that judges policy |
| `failedCaveats[]` | the caveats of a kind [`gate.failOnCaveats`](saga-schema.md#configgate) lists, which fail the run as an error does: `component`, `what`, `kind` and `detail`. `gate.failOnCaveats` names the kinds. With `--allow-scan-errors` they are listed and the run passes. Each is also in the field of its kind. |
| `notChecked[]` | a `not-checked` caveat: something the run was meant to examine and did not. `component`; `what`, the surface or the files; `controls[]`, the controls that are off (a declared surface only); `paths[]`, each file (files that turned on a scanner this machine cannot run, on a run with no descriptor or one that sets [`config.detect`](saga-schema.md#configdetect)); and `reason`, such as `controls off: dast, headers, tls` or `govulncheck needs Go`. |
| `found[]` | what the run read from its repositories to turn its controls on, on a run with no descriptor or one that sets [`config.detect`](saga-schema.md#configdetect), a row per kind of file as the console's `FOUND` prints it: `kind`, such as `go` or `Dockerfile`; `paths[]`, each file, relative to its repository, or joined to the repository's url where the run read more than one; and `did`, what the run did with them, each control or scanner it did not run written `<name> off`. A repository named by a remote URL is a row of kind `repository`, which `did` says was not read. Absent where the descriptor names its controls itself. |
| `notMeasured[]` | a scanner that was planned and then not run because it could not answer the question its target asked, the control, scanner, component and reason. Not an error: nothing went wrong, and no `scanErrors` are recorded for it. |
| `unboundImports[]` | an `unbound-imports` caveat: an imported SARIF file, or GitHub's alerts, that names no commit. `component`; `file`, or for GitHub's alerts the service, as `Dependabot`; `controls[]`, the controls that read it; and `reason`. Its findings are in the report. |
| `scopedImports[]` | an imported SARIF file narrowed by a repository's [`paths:` and `ignore:`](saga-schema.md#scoping-a-repository), or one that lists a result twice, per component. Not a caveat: `failOnCaveats` does not fail on it. Fields: `component`; `file`; `controls[]`, the controls that read it; `outsidePaths`, findings left out because their path is outside `paths:`; `ignored`, findings left out because `ignore:` matches them; `notScoped`, findings kept unscoped because the file names no one repository of the component's (add `versionControlProvenance` to the file); `folded`, results that repeated another of the file's exactly (rule, place, message and package) and were counted once. A count is absent at zero. Left-out findings appear nowhere else in the document. A folded result is identical to the one kept, so nothing is missing. |
| `scanners[].failed[]` | each job of that scanner that returned an error, with `control`, `component`, `kind`, `target` and `detail`. `kind` and `target` name the target as `targets[]` does, and `detail` is the error as `controls[].scanErrors` carries it. A scanner whose every job failed is still in `scanners[]`, with the version it reported; a scanner the descriptor did not configure is absent. |
| `dependencyFiles[]` | per component and control, what the scanners that list their inputs read in full (`read`, a count), what they did not (`unread[]`: `repository`, `path`, `reason`, `partly: true` for a file read in part, and [`extent`](#how-far-a-file-is-unread) where the gap is less than a whole file of code), and what one of them missed of a file another read (`missed[]`). |
| `dependencyFiles[].unread[]`, a dependency file | a dependency file no scanner read packages from. A reason is `no lockfile`, `no pinned versions`, `no packages read`, or `not parsed:` followed by the parser's error, as Trivy logs it. The packages the file declares were not checked. |
| `dependencyFiles[].missed[]` | a dependency file one scanner read no packages from while another scanner of the control read it, one entry per file and scanner: `repository`, `path`, `scanner`, and `reason` in the words of `unread[]`. The file is counted in `read`, its packages were checked by the other scanner, and it is not a caveat: `failOnCaveats` does not fail on it. |
| `dependencyFiles[].unread[]`, `iac` | a Terraform file calling a module Trivy could not load, with a reason such as `module "vpc" not loaded`, or a Terraform root module directory with module calls Trivy skipped, with a reason such as `32 of 33 module calls checked; "zbad" skipped`. The resources those modules define were not checked. A Helm chart's `Chart.yaml` where Trivy could not render the chart, with a reason such as `run helm dependency build; redis not in charts/`; none of the chart's templates were checked. An `iac` entry's `read` counts the configuration files Trivy checked, and a file listed here is not among them. |
| `dependencyFiles[].unread[]`, `secrets` | a file Gitleaks skipped for an archive extension in its name and Draugr did not read, such as `bundle.zip`, with the reason `archive extension, not read · add to ignore to accept it unread`. A text file is listed too where Draugr could not run its second pass, or the repository root `.` with `no files read` where Gitleaks read nothing from a tree holding a file with content. A secret in it was not looked for. A `secrets` entry has `read` at 0. `.gitleaksignore` is listed where entries naming a commit set nothing aside in the tree, with a reason such as `1 entry names a commit and sets nothing aside: the checkout holds no history to match it in · add it again without its commit, <file>:<rule>:<line>, to match a tree scan`; the findings those entries were written for are reported. A shallow clone of a repository on this machine fetches the history first; a clone of a remote URL, or of a repository that is itself shallow, still has none, see [`gitleaks`](../../internal/scanners/gitleaks.md#exclusions). |
| `dependencyFiles[].unread[]`, `sast` | a source file Semgrep did not check in full, with a reason such as `over 1 MB, not scanned · split it if it is source, or add to ignore` or `1 rule timed out, not checked: "x"`. The file contents, or the rules, Semgrep did not run were not checked. A `sast` entry has `read` at 0 and appears only when a file is unread. |
| `dependencyFiles[].draugrOutput[]`, `sast` | a file Semgrep skipped for its size that an earlier Draugr run wrote: a name a run gives a report, such as `report.html` or `sbom-project.cdx.json`, in a folder whose `report.json` or `results.sarif` says by its content that Draugr wrote it. `repository`, `path`, and `reason`, `Draugr's own report from an earlier run, over 1 MB, not scanned`. Recorded here and in the HTML report's Evidence, and not a caveat: the console does not list it and `failOnCaveats` does not fail on it. A file of that name with no such report beside it stays under `unread[]`. |
| `dependencyFiles[].unread[]`, a `go.mod` govulncheck could not load | an `sca` entry for a Go module whose packages govulncheck could not load, listed whether or not another scanner read the file's packages. The reason starts `govulncheck:` and names the action where there is one, such as `set GOFLAGS=-tags=noassets, under which cmd/infra/strelaypoolsrv/auto/noassets.go declares auto.Assets`, or gives govulncheck's first diagnostic. The module's findings carry no reachability verdict, and advisories only govulncheck reports were not checked in it. |
| `dependencyFiles[].unread[]`, a `go.mod` govulncheck did not finish | an `sca` entry for every Go module a repository's govulncheck job was given, where a run in the job was killed or exited with an error other than a load failure. The scan still fails on it, under `scanners[].failed`. The reason is `govulncheck: was killed before it finished, most likely for lack of memory, so no Go module here was analyzed` for a kill, and `govulncheck: did not finish, so no Go module here was analyzed` otherwise. No module in that repository carries a reachability verdict. |
| `dependencyFiles[].unread[]`, a Go file gosec built for no platform | a `sast` entry for a Go file that only a platform outside linux/amd64, windows/amd64 and darwin/arm64 builds, with the reason `gosec: not built for` and the builds gosec read. gosec did not analyze the file. |
| `dependencyFiles[].unread[]`, a `go.mod` with another platform's code govulncheck did not check | an `sca` entry for a Go module holding code only another platform builds that imports only the standard library, with a reason such as `Go standard-library advisories not checked for windows/amd64-only code · 2 files`, counting the files of that code. govulncheck ran no analysis for that build. An advisory on the Go standard library is still reported against the Go version. |
| `dependencyFiles[].unread[]`, a `go.mod` gosec found no package in | a `sast` entry for a Go module holding no Go package, such as a documentation site built with Hugo, with the reason `no Go packages`. gosec's findings from the repository's other modules are in the report. |
| `dependencyFiles[].unread[]`, a requirements file read in part | a requirements file a scanner took packages from that holds requirements with no exact `==` version. The reason names them, such as `1 requirement not pinned: urllib3`, or counts them past three, such as `29 requirements not pinned`. Under Trivy's `detectionPriority: comprehensive`, which takes a range at its minimum version, the reason counts the requirements Trivy did not take, such as `2 requirements not read`. The entry has `partly: true` and the file is not counted in `read`. The requirements the reason covers were not checked. |
| `dependencyFiles[].unread[]`, a `pom.xml` read in part | a `pom.xml` Trivy left dependencies of unchecked, because it ran with `--offline-scan` and the poms it needed were not in the checkout or the local Maven repository. The reason counts the direct dependencies whose version comes from a parent POM, an imported BOM or a property one of them defines, such as `2 dependency versions not resolved, run mvn dependency:resolve`; where every direct dependency has a version, it is `transitive dependencies not resolved, run mvn dependency:resolve`. A `pom.xml` `grype-fs` read is `transitive dependencies not read by Grype`, unless Trivy read the same file in part, whose reason is given instead. The entry has `partly: true` and the file is not counted in `read`. What the reason names was not checked, and under `licenses` neither were the licenses of the dependencies it covers. |
| `dependencyFiles[].unread[]`, a `licenses` file with no license | a dependency file with a package `trivy-license` read without a license, unread for `licenses`. It has an entry of its own in `unread[]`, with one of two reasons: `records no licenses for 12 packages` (`records no license for 1 package` for one), or `licenses of 12 packages not read, run dotnet restore` (`…, run go mod download` for a `go.mod`). The count leaves out the project's own root and workspace entries. Its packages were read, so the entry has `partly: true`, and the file is not counted in `read`. [`licenses`](../../internal/controllers/licenses.md#sources) says why each reason appears and what clears it. |

`scanErrors`, `reported`, `notChecked[]`, `found[]`, `notMeasured[]`, `unboundImports[]`, `scopedImports[]` and `scanners[].failed[]` are omitted when there is nothing to report, so a clean run's
document is unchanged. `targets[]` is omitted when the run planned no target. `dependencyFiles[]` is present whenever a scanner that lists its inputs ran,
and an entry with no `unread` means every dependency file was read in full. Each file is counted once, so `read` plus the length of `unread[]` is the number of files.

### How far a file is unread

`dependencyFiles[].unread[].extent` is set for a `sast` file where the scanner's own account shows how
much was missed, and absent otherwise.

| `extent` | Which files | In `Partial:` beside a pass, and in the control's row |
|---|---|---|
| absent | a file, or part of one, nobody checked | counted, as `2 files unread` |
| `not-fully-traced` | a file Semgrep checked, and ran out of time tracing data through | counted apart, as `12 files not fully traced` |
| `no-code` | a file over 1 MB that is an image, audio, video or font, or the `go.mod` of a module with no Go file | not counted, because no finding can be missing from it |

Each is an `unread-files` caveat, and `failOnCaveats: [unread-files]` fails the run on any of them. An
image, audio, video or font is told by its extension and by binary content together. An SVG and an
archive are counted, since both can hold text or code. In `results.sarif`, the notification for a file
with no code has `noCode: true` in its `properties`.

```bash
draugr scan draugr.saga.yaml -o out/
jq -e '[.controls[].scanErrors // empty] | length == 0' out/report.json   # fail the build on a partial run
jq -e '[.dependencyFiles[]?.unread // empty] | length == 0' out/report.json   # fail on a file no scanner read
jq -r '.targets[]? | select(.status != "reached") | "\(.kind) \(.target): \(.detail)"' out/report.json   # what was not reached, and why
jq -r '.scanners[]? | "\(.name) \(.version // "")" as $s | .failed[]? | "\($s) \(.component // "") \(.target // ""): \(.detail)"' out/report.json   # which scanner failed, at which version, and where
jq -r '[.targets[]?.refusal | select(.credential == false) | .registry] | unique[]' out/report.json   # registries to log in to
```

## Notifications

`runs[].invocations[].toolExecutionNotifications` in `results.sarif` lists each [caveat](saga-schema.md#configgate) and each scan error of the run as a SARIF notification. A run with neither writes no `invocations`. The HTML report's SARIF download carries the same notifications, and `draugr diff --format sarif` writes none. `draugr diff` and `--base` do not read them, so they change no count.

| Field | Meaning |
|---|---|
| `executionSuccessful` | `false` where any notification has level `error`, and otherwise `true`. SARIF defines `false` as a run whose results may be incomplete. Findings do not affect it |
| `descriptor.id` | the notification's kind: a kind of caveat, `not-checked`, `not-measured`, `unread-files`, `unread-checks`, `unbound-imports` or `uncommitted-files`, or `scan-error` |
| `level` | `error` for a scan error and for a caveat of a kind `gate.failOnCaveats` lists, and `warning` for any other caveat. `--allow-scan-errors` does not lower it |
| `message.text` | what the caveat names and why, as the console's row says them: `package.json: no lockfile`. A scan error's is its control and the scanner's own words. URL userinfo, bearer tokens and `token=`, `password=`, `passwd=` and `secret=` parameters are replaced with `<redacted>`, in this file only: `report.json` keeps a tool's words as they were. Cut at 1024 bytes |
| `locations[].physicalLocation.artifactLocation.uri` | the file or image the caveat names, one location per file on a row that folds several. A path is percent-encoded and relative to its repository, with `uriBaseId` `%SRCROOT%`. An image is its pinned reference, with no base. Absent where the caveat names neither |
| `locations[].properties.repository` | the repository a path is in, as `dependencyFiles[].unread[].repository` names it |
| `properties.kind` | the same value as `descriptor.id` |
| `properties.component` | the component the caveat belongs to. Absent on a scan error |
| `properties.controls` | the controls the caveat or scan error concerns. Absent on a caveat that names none |
| `properties.locationsLeftOut` | how many locations a notification has past the ten it lists |
| `properties.leftOut` | set on the notification that closes a kind past its limit: how many of that kind the file leaves out |

The file lists at most 200 notifications of a kind. A kind of caveat with more is filled in turns: one from each pair of component and reason, then a second from each, until 200 are listed. A reason that hundreds of files share does not crowd out a rarer one, unless the kind has more than 200 such pairs. `scan-error` keeps its first 200. A kind past the limit closes with one more notification at the same level, whose message counts the rest and names what lists them:

```text
3 unread-files caveats left out of this file · report.json lists every one
```

`report.json` lists every scan error and caveat on every run, in the field of its kind:

| Kind | Field in `report.json` |
|---|---|
| `scan-error` | `controls[].scanErrors` |
| `not-checked` | `notChecked[]` |
| `not-measured` | `notMeasured[]` |
| `unread-files` | `dependencyFiles[].unread[]` |
| `unread-checks` | `unreadChecks[]` |
| `unbound-imports` | `unboundImports[]` |
| `uncommitted-files` | `repositories[].uncommitted`, or `repositories[].uncommittedUnread` with the reason where Git would not count them |

```bash
jq -r '.runs[].invocations[]?.toolExecutionNotifications[] | "\(.level) \(.descriptor.id) \(.message.text)"' out/results.sarif
jq -e '[.runs[].invocations[]?.executionSuccessful] | all' out/results.sarif   # fail on a run SARIF calls failed
```

## Gate

`gate` in `report.json` is the policy the run was judged against, and the outcome of the gate on new
findings where a comparison ran.

The top-level `verdict` is the run's verdict, the one its exit code came from. On a scan given a
[`--base`](cli.md#gating-on-new-findings) with a gate on new findings set, that is the gate on new
findings' outcome; the run also fails where the organization's policy fails or the scan could not
finish. The whole run's outcome against `failOnPriority` or `threshold` decides nothing there and is
kept in `gate.wholeRun`, with each control's own in `controls[].verdict`. On any other run, the
top-level `verdict` is the whole run's outcome and `gate.wholeRun` is absent.

| Field | Meaning |
|---|---|
| `gate.failOnPriority` | the band a control fails at, on a run that gates on the band. The default, `P1`, is written out |
| `gate.threshold` | the severity a control fails at, on a run that gates on severity. Exactly one of `threshold` and `failOnPriority` is present |
| `gate.perControl` | the controls judged against a threshold of their own, in the gate's vocabulary |
| `controls[].highest` | the most severe ranked severity among the control's findings, after the control's `severityFloor`, `escalation` and `reachability`. A severity gate compares it with `controls[].threshold`. Suppressed findings are left out |
| `controls[].highestPriority` | the most urgent band among the control's findings, which a band gate compares with `gate.failOnPriority`. Suppressed findings and a second scanner's copy of a finding already counted are left out |
| `gate.disabled` | `true` under `--no-gate`: the verdicts stand and the command exited 0 |
| `gate.failOnCaveats` | the kinds of caveat that fail the run, from [`config.gate.failOnCaveats`](saga-schema.md#configgate) or `--fail-on-caveats` |
| `gate.failOnNew` | the gate on new findings in force, from [`config.gate.failOnNew`](saga-schema.md#configgate) or `--fail-on-new`. Absent when neither set one |
| `gate.new` | the comparison with the scan [`--base`](cli.md#gating-on-new-findings) named, present only when one ran |
| `gate.new.base.commit` | the revision the base read, where it read one repository. Absent where it read several |
| `gate.new.base.repositories[]` | each repository the base read, with `url` and `revision`, as its `results.sarif` records them |
| `gate.new.introduced` | the new findings by band, `p1` to `p4`, without a second scanner's copy of a finding already counted |
| `gate.new.dropped[]` | each control the base's descriptor turned on and this run's does not, with `control` and, for a component's control, `component`. Absent where the change stops none |
| `gate.new.verdict` | the gate on new findings' outcome, `pass` or `fail`. A dropped control fails it whatever was introduced, since what the change adds there was never looked for. Absent where no `failOnNew` is set |
| `gate.wholeRun` | the outcome of `failOnPriority` or `threshold` over every finding, `pass` or `fail`, on a run whose `verdict` the gate on new findings gave. Absent on any other run |

`failOnNew` with no `new` is a gate on new findings that was asked for and had no base to apply to.
From a scan given a `--base`, under `failOn: critical` and `failOnNew: P2`, of a change that
committed a token. The token is a high-severity P1, so the change fails and the whole run passes its
own gate, and the document's top-level `verdict` is `fail`:

```json
"gate": {
  "threshold": "critical",
  "failOnNew": "P2",
  "new": {
    "base": {
      "commit": "0b4a9232671686284eeb6d2dd7d6d26a503b013b",
      "repositories": [
        {
          "url": ".",
          "revision": "0b4a9232671686284eeb6d2dd7d6d26a503b013b"
        }
      ]
    },
    "introduced": {
      "p1": 1,
      "p2": 0,
      "p3": 0,
      "p4": 0
    },
    "verdict": "fail"
  },
  "wholeRun": "pass"
}
```

```bash
jq -e '.verdict != "fail"' out/report.json                               # fail where the run failed, as its exit code did
jq -e '.gate.failOnNew == null or .gate.new != null' out/report.json     # fail where the gate had no base
jq -r '.gate.wholeRun // .verdict' out/report.json                       # the whole run's outcome, whichever gate decided
```

## What each finding carries

Draugr reports as one SARIF tool, so every finding keeps its own attribution in its property bag:

| Property | What it says |
|---|---|
| `control` | The check that produced it, `sca`, `sast`, `secrets`, `iac`, `images`, `licenses` |
| `tool` | The tool that found it, as it names itself, such as `Trivy`, `Semgrep OSS` or `gitleaks`. Part of the finding's identity |
| `scanner` | The Draugr scanner whose run found it, such as `trivy-config`, `trivy-fs` or `semgrep`, as `draugr controls` lists it. Two scanners can run one tool, as `trivy-config` and `trivy-fs` both run Trivy, and the HTML report names findings by this. A finding imported from another tool's SARIF carries `sarif-import`, and the HTML report shows its `tool`. Each entry in `report.json`'s `findings` carries it under the same name |
| `component` | The part of the application it belongs to |
| `repository` | Which repository it was found in, for a component holding more than one |
| `title` | The rule's title, such as `Privileged`, on a finding whose `message.text` is the sentence about this occurrence, such as `Container 'api' of Pod 'demo-api' should set 'securityContext.privileged' to false`. Absent where the message is the title |
| `priority` | The band Draugr computed from that component's exposure and criticality |
| `exposure`, `criticality` | That component's declared classification, the two inputs to the band that do not come from the scanner |
| `security-severity` | The numeric score, where the scanner gave one |
| `draugr/rating` | The scanner's own rating, set where it decided the severity: `severity`, `detail` (the line the report prints) and `fields` (the scanner's own names and values). Set for Semgrep (`impact`, `likelihood`, `confidence`, `subcategory`), for a gosec `G101` finding whose [value is no credential](../../internal/scanners/gosec.md#values-that-are-not-credentials), with no `fields`, and for an imported file rated by its tool's own rating or the import's mapping, with the properties that tool's table reads (for Bandit, `issue_severity` and `issue_confidence`; see [`sarif-import`](../../internal/scanners/sarif-import.md#each-tools-own-rating)). The result's `level` stays the scanner's, except on a `secrets` finding: its `level` is always `error`, and where the scanner's level rated it, `draugr/rating` holds that level as `fields.level` and its severity, with no `detail`. Each entry in `report.json`'s `findings` carries the same object as `rating` |
| `distroRating` | The distribution's own rating of a flaw in an operating system package, present only where it is lower than the severity of the score the finding ranks by: `distro` (`Debian`), `severity` (as Trivy maps it: its `low` stands for both `unimportant` and `low` in Debian's tracker), `url` (the distribution's page for the CVE, absent where Draugr knows of none), `scoreSource` and `score` (the higher CVSS score and who published it, such as `NVD`). It is shown and never ranked on. Each entry in `report.json`'s `findings` carries it too |
| `priorityCap` | Why the band is lower than severity and context gave: `pinned to a commit by .github/workflows/actions.lock` on a GitHub Actions mutable-tag finding the lockfile pins, held at P3, `kernel headers, which hold no kernel code` on a kernel advisory matched to a kernel headers package, held at P4, `only people with write access set the values the step inserts` on a workflow shell injection, held at P4, or `rated unimportant by Debian's security tracker for this release` on a finding `distroStatement` names, held at P4. Present only where the cap lowered the band. Each entry in `report.json`'s `findings` carries the same value |
| `severityFloor` | The minimum severity the finding's control holds its findings at, present only where it raised the scanner's rating, such as `high` on a `secrets` finding rated `medium` or `low`. Each entry in `report.json`'s `findings` carries the same value |
| `escalation` | Why the band is higher than the severity: the dataset, the fact, and the day it was fetched. `cve` names the CVE KEV or EPSS matched where the rule id names none and the CVE came from the finding's aliases, as on a Grype finding named `GHSA-…` |
| `exploited` | The KEV listing of the finding's CVE, whether or not it raised the severity: `signal` (`kev`), `detail` (`on KEV`), `asOf`, and `cve` where the rule id names no CVE, as on `escalation`. Absent where KEV does not list the CVE or was not consulted. Each entry in `report.json`'s `findings` carries the same object |
| `distroStatement` | Debian's rating of the finding's CVE for the package it built, where the run read Debian's security tracker and the tracker rates the CVE unimportant for the image's release at the source version installed: `distro` (`debian`), `release` (`trixie`), `source` (the source package, `openssh`), `cve`, `urgency` (`unimportant`), `url` (the tracker's page for the CVE, where Debian's reasoning is) and `asOf`, the day the tracker was fetched. The band is then held at P4 and `priorityCap` says so. Absent on every other finding. Each entry in `report.json`'s `findings` carries the same object. [Flaws Debian rates unimportant](../concepts/prioritization.md#flaws-debian-rates-unimportant) |
| `cveLookup` | The CVEs Draugr found for a finding that names none, in its rule id or its aliases, so KEV and EPSS could match it: `cves` (the record's CVE aliases, uppercase), `id` (the id that led to `record`: a `GO-…` id itself, or a `GHSA-…` id the record lists), `record` (the record that lists them), `dataset` (`govulndb`, or `osv-npm`, `osv-pypi`, `osv-crates.io` or `osv-go` for OSV.dev's advisories) and `asOf`. A CVE from OSV.dev's advisories also carries `source` (the database the record came from, `GitHub Advisory Database`), `license` (the record's license as an SPDX id, `CC-BY-4.0`), `licenseUrl` and `url` (the record on osv.dev). A CVE here was looked up, not reported by the scanner. Where the record lists exactly one CVE, correlation also counts the finding once with another scanner's copy keyed on that CVE, in the same component, repository or image, package and version. Absent where the finding names a CVE, no current copy of the database was read, or the id leads to no record or to more than one. Each entry in `report.json`'s `findings` carries the same object |
| `reachability` | Whether your code can reach the vulnerable code, which analyzer decided, and how. `reachability.platforms` names the build, as `windows/amd64`, where the verdict came from code only another platform builds. `state: not-built` means the module is in none of the packages the analyzed build compiled, and `reachability.build` names that build: `platforms`, the machine's own first, and `tags`, absent where no build tag was set. An `unreachable` verdict from Draugr's own govulncheck run carries `reachability.build` too, naming the build its call graph covered. It is evidence shown beside the finding and moves nothing, because the platforms analyzed may not be all that ship: no `rankedAs`, and no count in `reachability`. An `unknown` verdict carries `reachability.reason` where the analyzer can say why, such as `module used, the advisory names no function`, and then `reachability.usedFrom`, the files that call into the module, relative to it. A verdict read from the Go programs in an image has the method `program-symbols` and carries `reachability.programs`, the paths in the image it was read from |
| `shipped` | The version of the finding's package that each Go binary built from its `go.mod` installs, on a Go dependency finding whose component declares images. A binary is built from a `go.mod` where the module its build information names is the one the `go.mod`'s `module` line declares. `state` is `installed` where one of them installs the finding's version, `not-installed` where none does, and `unknown` where none does and an image the component declares was not read, which `unread` lists. `binaries[]` lists each one as `image`, `path` in the image and `version` of the package it installs, absent where it installs none. `complete` is `true` where the component declares [`ships: images`](saga-schema.md#components), that its images are everything it ships. Only `not-installed` with `complete` moves the band, one level down, with `rankedAs` set, and not where `reachability` already lowered it. Absent where no binary in a declared image was built from the `go.mod` |
| `historical` | `true` on a finding from a commit in the repository's history. Absent on a finding from the current tree. The location is the path the file had in that commit |
| `module` | The downloaded Terraform module an `iac` finding lies in: `source` and `version` as the calling `module` block gives them, and the `file` and `line` inside the module. The finding's location is the `module` block. Absent on a finding in the repository's own files. Each entry in `report.json`'s `findings` carries it under the same name |
| `privilegeDrop` | The line of an image's entrypoint script that starts the application as another user, on an `iac` `DS-0002` finding (*Image user should not be 'root'*): `command` (`su-exec`, `gosu`, `setpriv`, `runuser`, `s6-setuidgid` or `chpst`), `user` as the script writes it, and the script's `file`, relative to the repository root, and `line`. Absent where the script was not read or does not drop root on every path a start as root takes; [trivy-config](../../internal/scanners/trivy-config.md#images-whose-entrypoint-drops-root) says what is read. |
| `baseUser` | The base image that sets a user other than root, on an `iac` `DS-0002` finding: `image` as the Dockerfile names it, `user`, and the Dockerfile's `file`, relative to the repository root, and `line` of the `FROM`. Absent where the base image is not one Draugr recognizes; [trivy-config](../../internal/scanners/trivy-config.md#images-whose-base-sets-a-user) lists them. Each entry in `report.json`'s `findings` carries it under the same name |
| `cwe` | The CWE ids of the flaw, such as `CWE-1321`, where the file a finding was read from states them: a declared converter's, or a Checkmarx, GitLab, Semgrep JSON, SonarQube or Veracode Pipeline Scan import. Absent on a finding from a scanner Draugr runs, and on an imported SARIF file's findings. Each entry in `report.json`'s `findings` carries it under the same name |
| `draugr/converter` | The declared converter that wrote the finding: `name`, `version`, `contract`, the `sha256` of the file read, `set` (the properties it set on this finding, such as `package` and `cwe`) and `raise` where it asked for one. Absent on a finding no converter wrote. Each entry in `report.json`'s `findings` carries it as `converter`. [Converter contract](converter-contract.md#the-stamp) |
| `nonShipping` | The kind of directory the finding's file sits under where it holds documentation, examples or tests: `docs`, `example` or `test`, and `test` for a Go test file wherever it sits. Absent on a finding in shipped code. Set by `sast`, `iac` and `sca`, counted or suppressed, and by `secrets`, always counted. Each entry in `report.json`'s `findings` carries it under the same name. [Non-shipping paths](saga-schema.md#non-shipping-paths) lists the directories |
| `aside` | Why a counted finding is listed after the rest, apart from docs, examples and tests: `generated` (code a generator wrote), `tooling` (a dependency of a tool the developers install: a lockfile under `.config/mise/`, or the `go.mod` or `go.sum` of a Go module whose files all need the `tools` build tag, or that has no `.go` file and declares `tool` directives), `pinned` (an action `actions.lock` pins), `kernel-headers` (a kernel advisory a scanner matched to a kernel headers package in an image through the kernel source it is built from) or `write-access` (a GitHub Actions shell injection whose step inserts only values people with write access set). The console prints these as `generated`, `developer tool`, `pinned by actions.lock`, `kernel headers: no kernel code in this package` and `values set only with write access`. Absent on every other finding. [`sast`](../../internal/controllers/sast.md#generated-code-and-pinned-actions) and [`sca`](../../internal/controllers/sca.md#developer-tools) say what the first three match, [Kernel headers](../concepts/prioritization.md#kernel-headers) the fourth and [Write access only](../concepts/prioritization.md#write-access-only) the last |
| `draugr/writeAccess` | What Draugr read in the workflow of a Semgrep `run-shell-injection` finding: `values`, the `${{ }}` expressions its step inserts, on a finding whose `aside` is `write-access`, or `notLowered`, why the finding kept its band, such as `the step inserts github.head_ref` or `a workflow in this repository dispatches workflows: .github/workflows/bot.yml`. Absent on every other finding. Each entry in `report.json`'s `findings` carries it as `writeAccess`. [Write access only](../concepts/prioritization.md#write-access-only) |
| `platforms` | The builds, as `GOOS/GOARCH` such as `windows/amd64`, that alone hold the code a `sast` finding lies in, where gosec read it in a run for a platform other than the machine's own. Absent on a finding in code the machine's own build holds. Each entry in `report.json`'s `findings` carries it under the same name. [gosec](../../internal/scanners/gosec.md#code-for-other-platforms) says which builds are read |
| `package.fixedVersion` | The release or releases the scanner names as fixing the finding, comma-separated where it names one per release line. Absent where it names none. `report.json`'s `findings` do not carry it |
| `package.fixedRelease` | The one release to move to for this finding, `6.7.3` for `qs` 6.7.0 where `package.fixedVersion` is the scanner's `6.10.3, 6.9.7, 6.8.3, 6.7.3`: the lowest of them that clears it, by the order of the package's own ecosystem. The release that clears every finding in an upgrade is `actions[].target`, which can be higher. Absent where the scanner names no fix, where it names several releases for an ecosystem Draugr does not order, and, in an ecosystem Draugr does order, where a version cannot be read or none is newer than the installed one. The console and the HTML report print this release for the finding. Where it is absent, they print the first release the scanner listed, except where every listed release is at or below the installed one: there they print `none listed above` and the installed version, with no release named. Each entry in `report.json`'s `findings` carries it as `fixedRelease` |
| `package.dev` | `true` on a finding in a development dependency, a package the manifest declares for development only. Absent on a runtime dependency and where no scanner could tell. Each entry in `report.json`'s `findings` carries it as `dev`, where `dev: true` means a development dependency. [Development dependencies](saga-schema.md#development-dependencies) says which scanner marks one |
| `package.provided` | `true` on a finding in a dependency the runtime provides, one a `pom.xml` declares in `provided` or `system` scope. Absent on a dependency the application ships and where no manifest said. Each entry in `report.json`'s `findings` carries it as `provided`. [Provided dependencies](saga-schema.md#provided-dependencies) says how the scope is read |
| `package.cpeMatch` | `true` on a finding Grype matched only through a CPE built from the package's name and version. Absent where any match used the package's own ecosystem, and on a binary Grype identified by its contents. Each entry in `report.json`'s `findings` carries it as `cpeMatch`. [CPE matches](saga-schema.md#cpe-matches) says which matches are marked |
| `package.upstream` | The kernel source package a scanner matched a kernel advisory through, such as `linux` for Debian's `linux-libc-dev`, on a finding whose `aside` is `kernel-headers`. Absent on every other finding. `report.json`'s `findings` do not carry it. [Kernel headers](../concepts/prioritization.md#kernel-headers) |
| `package.source`, `package.sourceVersion` | The Debian source package an installed Debian package is built from, and its version with the epoch, such as `openssh` and `1:10.0p1-7+deb13u4` for `openssh-client`, as Trivy and Grype name them. Each is present only where it differs from the package's own name or version. Debian's security tracker rates CVEs by source package, so this is what `distroStatement` is matched through. `report.json`'s `findings` do not carry them |
| `package.range` | The version requirement the finding's package version was read from, such as `>=10.4`, on a finding `trivy-fs` read from a `requirements.txt` range with `detectionPriority: comprehensive`. The version is then the range's minimum. Absent on a pinned version. `report.json`'s `findings` do not carry it. [Version ranges](../../internal/scanners/trivy-fs.md#version-ranges) |
| `package.affected` | The versions an advisory affects, as the service that reported the finding wrote them, such as `>= 2.0-beta9, < 2.15.0`, on a finding that names no installed version: a [Dependabot alert](../../internal/scanners/sarif-import.md#dependabot-alerts). Correlation reads it to count the alert once with a scanner's copy of the same advisory installed at a version inside it. Absent wherever a version was read. `report.json`'s `findings` do not carry it. |
| `package.own` | `true` on a finding about a package the repository itself builds, such as a `package-lock.json`'s root or a Cargo workspace member. Absent on a dependency, and where no dependency file or scanner named the package as the project's own. Each entry in `report.json`'s `findings` carries it as `own`. [Own packages](saga-schema.md#own-packages) lists the files read |
| `objects` | Every object a finding stands for, where one finding lists the objects failing a check: the pods, containers, roles, bindings or namespaces of a `kubernetes` check, named as the message names them, and all of them where the message shortens the list. `draugr diff` reads it to tell a check that gained an object from one that was fixed. Absent on a finding about one thing |
| `noLocation` | In `report.json`'s `findings` only: `true` on a finding whose scanner gave no location, where `location` is absent. The console, markdown and HTML reports show `no location from the scanner` in its place. gosec does this for a position inside cgo-generated code |
| `fingerprint` | The finding's identity, a hash of its tool, rule, level, message (its `title`, where it has one), location, component and repository. `report.json` names findings by it in `actions[].findings[]`, and in `findings[].fingerprint` when `--min-priority` lists them |

A rule Trivy names `Misconfiguration` is written under its title, such as `Privileged`, which is what a SARIF viewer shows beside the rule's id.

Beside the property bag, a finding at a line of a file carries `partialFingerprints.primaryLocationLineHash/v1`, its identity across runs, hashed from the text of the line and the two lines either side so that it holds when the finding moves within the file. Two findings of one rule in one file whose lines read alike hash alike, so in line order the second has `:2` appended and the third `:3`.

`control` and `tool` answer different questions, and both matter to anything grouping findings:
one rule id reported by two controls is two separate things to do.

**`exposure` and `criticality` are what makes the band arithmetic checkable.** Priority folds a
component's classification into the scanner's severity, so the same CVE is P1 on an internet-facing
service and P3 on a restricted one. Naming the component is not the same as stating that premise:
without these two, reconstructing a band means fetching the descriptor, and the descriptor in the
repository today is not necessarily the one that produced this finding. Both are empty for a
project-scoped finding, which belongs to no one component, and for a component that declares
neither, which Draugr reads as public and critical so that an unclassified component surfaces rather
than hides.

**`escalation` and `reachability` are why a band is not what the severity alone would give.** One
moves a finding up and one moves it down, and both carry the evidence rather than only the verdict,
the analyzer and method for reachability, the dataset and the date for escalation. A reader is told
to reject a reachability claim that does not say how it was reached; the same standard applies to a
claim that something is more urgent than its score.

**The ranked severity is computed from these fields, in this order.** Start from the score, the
`draugr/rating` severity, or the level (`error` high, `warning` medium, `note` low), in that order.
Raise it to `severityFloor` where present. Where `escalation` is present, take `escalation.to`, which
was raised from that floored severity. Where `reachability` found no path and carries `rankedAs`,
take `rankedAs`, which was lowered from the severity before it, and likewise `shipped.rankedAs`; at
most one of the two is present. The result is the ranked severity a
severity gate judges and `controls[].highest` reports.

**`historical: true` marks a finding from the repository's commit history.** Its location is the
path the file had in the commit that introduced the secret, which a file renamed or deleted since
no longer has. The credential is still readable by anyone who can clone the repository, so a
historical finding needs rotating like a tree one. A secret present in both the tree and the history
is reported once, as the tree finding. Each entry in `report.json`'s `findings` carries the same
`historical` field.

### Suppressions

A finding that something set aside stays in the report with the decision recorded. In `report.json`
each entry in `findings` carries it as `suppressed`. In `results.sarif` it is a `suppressions`
entry, with `justification` as its own field and the rest in its `properties`.

| Field | What it says |
|---|---|
| `justification` | The reason given for setting it aside. Absent where none was given, which a tool's own suppression may leave out |
| `origin` | Whose decision it was: `saga` for a rule in this project's descriptor, `vex` for a supplier's VEX claim this project accepted, `tool` for a directive written beside the line, `scanner` for an entry in the scanner's own ignore file, `setting` for a control's setting that sets a kind of finding aside |
| `author`, `asserted` | For a `vex` suppression, who made the claim and the date they made it. For an alert dismissed in GitHub, who dismissed it and the day they did |
| `service` | For an alert dismissed in GitHub, where it was dismissed: `GitHub code scanning` or `Dependabot` |
| `source` | The descriptor file a rule was written in, where the descriptor is split across several, or the VEX document a claim came from. For a `setting` suppression, the key that decided, such as `config.controls.sca.devDependencies` |
| `line` | For a rule in the descriptor, the line in `source` it starts at. With `source` it names the rule's entry in [`descriptor.exclusions[]`](#what-each-exclusion-carries), which carries git's record of who last changed it |
| `statementId` | For a `vex` suppression, the statement's `@id` within its document, where the supplier gave one |
| `everyVersion` | `true` for a `vex` suppression whose claim names a package URL with no version, and so covers every version, later ones included. Absent otherwise, including for a claim that lists no products |
| `digest` | For a `vex` suppression, the sha256 of the document as Draugr read it |

A finding [imported](../guides/importing-sarif.md) from another tool's file, whose `scanner` is
`sarif-import` and whose `tool` names that tool, reads:

- `origin` `tool`: the tool suppressed it in a comment in the code.
- `origin` `scanner`: the tool suppressed it in its own settings.
- `source`: the imported file, or the file the tool's own JSON names, such as `.trivyignore`.
- `author` is absent: SARIF has no field for who suppressed a finding.

A finding imported from GitHub's alerts and dismissed there reads `origin` `scanner`, `service`
naming where it was dismissed, `author` the login of who dismissed it, `asserted` the day, and
`source` the alert's address on GitHub.

To tell two revisions of one VEX document apart, compare `digest`. To raise a claim with its
supplier, quote `statementId`.

### Unknown licenses

A license the scanner could not identify is reported under the rule `license/unknown/<package>`,
and the message quotes the text it found. `deny` and `warn` accept `unknown` to select every such
license.

## What each descriptor source carries

`descriptor.sources[]` in `report.json` lists the files the run's descriptor was assembled from, in
order: the descriptor, its fragments as they merged, and each configuration file that supplied a
[control default](../guides/configuration.md#controls), least specific first. The
[guide](../guides/reports-and-publishers.md) shows the block and the two digests it carries.

| Field | Meaning |
|---|---|
| `path` | the descriptor's path as `draugr scan` was given it; a local fragment's path joined to the descriptor's directory, or a remote fragment's path in its repository; a configuration file's path as `draugr config show` names it |
| `digest` | the sha256 of the file as read, before `${{ VAR }}` substitution |
| `root` | `true` for the descriptor |
| `url`, `revision`, `resolved` | for a fragment fetched from another repository: the repository, the revision the descriptor names, and the commit it resolved to |
| `config` | for a configuration file, where it was found: `machine` for `~/.draugr/config.yaml`, `project` for `./draugr.config.yaml`, or `--config` or `DRAUGR_CONFIG` for the file either one names, which is read alone |

`descriptor.contributed` maps each control setting that a file other than the descriptor supplied
to the files that supplied it. Absent when every setting came from the descriptor. Its keys:

- a fragment's setting: `control.option`, for example `provenance.signers`
- a configuration file's setting: the path from the control's name, for example
  `secrets.gitleaks.history`

A configuration file is listed only when one of its control defaults reached the descriptor, which
is when it changes `descriptor.effective` and `descriptor.digest`. A default the descriptor sets
itself is not listed, and neither is a file that sets no control default.

```bash
jq -r '.descriptor.sources[] | select(.config) | "\(.config)  \(.path)  \(.digest)"' out/report.json
jq -r '.descriptor.contributed // {} | to_entries[] | "\(.key)  \(.value | join(", "))"' out/report.json
```

## What each exclusion carries

`report.json` lists the merged descriptor's [`config.exclude`](saga-schema.md#configexclude)
entries as `descriptor.exclusions[]`, in the order `descriptor.effective` lists them. Each entry
carries every field it sets, the file and line it is written at, and the last commit to change
what it says.

| Field | Meaning |
|---|---|
| `source` | the descriptor or fragment: the descriptor's path as `draugr scan` was given it, a local fragment's path joined to the descriptor's directory, or `<url>@<revision> <path>` for a fragment fetched from another repository, with the commit the revision resolved to in parentheses after it when the two differ |
| `line` | the line the entry starts at |
| `rules`, `paths` | the entry's `rules` and `paths` as written, wildcards and trailing slashes kept. Absent where the entry sets none |
| `reason` | the entry's `reason` |
| `expires` | the entry's `expires`, `YYYY-MM-DD`. Absent where the entry sets none |
| `vex.status`, `vex.justification` | the entry's [`vex`](saga-schema.md#configexclude) claim. Absent where the entry makes none; `justification` is absent where the claim gives none |
| `gitHistory.path` | the file's path in the repository that holds it. Absent where no git repository holds the file |
| `gitHistory.commit`, `gitHistory.author`, `gitHistory.date` | the last commit to change what the entry says, its author's name, and its author date in RFC 3339 with the author's offset. Present only where the history is reliable |
| `gitHistory.unavailable` | why no commit is reported. Present exactly where `commit` is absent |

A finding an entry set aside names it by the same `source` and `line`, on the finding's
[`suppressed`](#suppressions) object in `report.json` and in its suppression's `properties` in
`results.sarif`.

**The history is that of the whole entry.** Adding, editing or deleting any field counts, so a commit
that deletes `expires`, which makes the exception permanent, is the one named. A commit that only
moves the entry, reformats it or changes a comment is passed over, and a renamed file is followed to
its earlier name. `git blame` can name another commit, because it reads the lines that are there and
cannot show a deleted one.

**It is reported only where it is reliable.** That is where the checkout holds the entry's history
and the last commit to change it is not the boundary of a shallow clone. Every older change appears
to come from that boundary commit, whoever made it, so an entry last changed there is reported as
unavailable rather than attributed. No email address is recorded, and nothing is fetched to deepen a
clone.

| `unavailable` | What to do |
|---|---|
| `the line is older than the shallow clone's history; fetch full history` | set the fetch depth to full history, see [Full history](#full-history) |
| `the line is not committed` | commit the change, and scan the commit |
| `the file is not committed` | commit the file, and scan the commit |
| `the file is in no git repository` | scan from inside the repository |
| `git is not installed` | install git |
| `git failed: <git's message>`, `git rev-parse failed: <git's message>` | fix what git's message names, such as a repository owned by another user, or a partial clone that does not hold an earlier version of the file |
| `git did not answer within 10s` | retry; reading a very long history can exceed 10s |

A fragment fetched from another repository always names a `revision`, and Draugr clones its
repository with full history to check that revision out. Its entries carry that repository's
history, and `gitHistory.path` is the path in that repository.

### Full history

Most CI systems check out a shallow clone by default. Full history on the scan job makes the history
reliable for every entry:

| CI | Setting |
|---|---|
| GitHub Actions | `fetch-depth: 0` on `actions/checkout` |
| GitLab CI | `GIT_DEPTH: 0` in the job's `variables` |
| Azure Pipelines | `fetchDepth: 0` on the `checkout` step |

```bash
jq -r '.descriptor.exclusions[] | "\(.source):\(.line)  \(.gitHistory.commit // .gitHistory.unavailable)"' out/report.json
```

## Component labels

`componentLabels` in `report.json` maps each component the descriptor declares to its
[`labels`](saga-schema.md#components), after fragments are merged, with no key or value
normalized.

```json
"componentLabels": {
  "storefront": {"team": "web", "data-class": "pii"},
  "worker": {}
}
```

Every declared component has an entry, `{}` where it declares no labels. A run narrowed with
`--components` or `--labels` still lists every one, and `scope` names the components that ran. A
missing `componentLabels` means the labels were not recorded, as in a report from a release that
predates the key.

```bash
jq -r '.componentLabels | to_entries[] | select(.value.team == "web") | .key' out/report.json   # the components labeled team=web
```

## What each action carries

`report.json` carries the [fix list](../concepts/what-to-fix-first.md) as `actions[]`, most urgent
first, grouped as `draugr scan --view actions` groups it. An action is one change and every finding
that change clears.

| Field | Meaning |
|---|---|
| `id` | identifies the action across runs. It changes when what the action groups on, or its target, changes; a dependency action groups on its component, package and installed version, and a `sast` action on its component, repository, file and line |
| `title`, `summary` | what to do, and the scanner's description of the rule where the title names a rule. For code, the title is `Fix` followed by one scanner's description of the flaw, in quotes, or the rule's name where one rule flags the line and its description does not fit the title |
| `kind` | the kind of work: `image` (update an image the descriptor declares `builtBy: upstream`), `bump` (upgrade a dependency), `code` (change the code or its configuration, or investigate what it talks to), `infrastructure` (IaC, a cluster or a cloud account), `credential` (remove and rotate a committed secret), `wait` (a fix that has to come from somebody else's release, or no fixed version yet) or `decide` (a license, an operating system past its end of life, a finding that reports a fact). A control that could be code or infrastructure counts as `code` |
| `component` | the component every finding belongs to. Absent where the findings span several, which only an action for a rule or an image can |
| `control`, `priority` | the control the findings came from, and the highest band among them |
| `clears` | how many findings the action resolves |
| `severity` | the worst ranked severity among the findings, after the control's `severityFloor`, KEV, EPSS and reachability analysis, the severity the band was computed from |
| `severityFrom` | the worst severity as the scanners reported it. Present only where a minimum severity, KEV, EPSS or reachability analysis changed the worst |
| `exploitation` | the strongest exploitation evidence among the findings, KEV outranking EPSS. Taken from a finding's `exploited` where KEV lists it, else from the `escalation` of a finding EPSS raised. Fields: `signal` (`kev` or `epss`), `ruleId` (the finding's rule, usually the CVE), `detail` (`on KEV`, `EPSS 0.87`), `asOf`, and `cve`, the CVE matched, where `ruleId` names none. Absent where no finding is on KEV and EPSS raised none |
| `upstream` | `true` where the unit of work is something somebody else publishes, such as an image |
| `ecosystem`, `package`, `from` | the package's ecosystem, its name and the version installed, for an action that upgrades or replaces a dependency |
| `versioning` | the ecosystem whose rules order the package's versions, in lower case, such as `debian`, `red hat`, `maven`, `pypi` or `npm`. `ecosystem` is the scanner's own name, which can differ, as `pip` does from `pypi` |
| `target` | the lowest release that clears every finding, by the ecosystem's own version order. Absent where no one release can be named |
| `policy` | the component's [`fixes.upgrade`](saga-schema.md#configfixes), `patch` or `minor`, on an upgrade it applies to. Absent for the default, `major` |
| `policyFrom` | the descriptor key that set `policy`, `config.fixes.upgrade` or the component's own, such as `components["web"].fixes.upgrade`. Absent with `policy`, and in a report whose findings did not record it |
| `withinPolicy` | `true` for an upgrade within `policy`, `false` for the step past it, which carries only the findings it alone clears |
| `after` | on the step past the policy, the `id` of the step within it, which this one presumes has been taken |
| `beyond` | on a step past the policy, its size, `minor` or `major`, measured from the release the `after` step reaches, or from the installed version when there is no `after`. With `policyFrom` and `policy` it makes the label `major, past config.fixes.upgrade: minor` |
| `policyApplies` | `false` where the versions are not semantic, such as a distribution's packages, so the action was not split. Absent wherever `withinPolicy` is present |
| `fixedVersions` | the release each advisory names as its fix, in its own words |
| `locations[]` | every place the findings are, then each other file holding a second report of one of them, such as a vendored copy or the same advisory in a second Go module. A second report is a result `results.sarif` marks with `countedUnder`, and it adds its file here and nothing to `clears`. An upgrade names each file once, at the line that declares the dependency, where two scanners counting different advisories in one file write different lines: Grype writes line 1 for every package. Each place has `repository`, `path`, `line` and `kind`. `kind` is `manifest`, `lockfile`, `vendored` for a copy of the dependency committed to the tree, `image`, or `file` |
| `where`, `ruleIds` | the first five locations as text, then `and N more`, and the first five rule identifiers. A location names its repository when the action spans several, and a code action's names it once the list does. A code action's `ruleIds` start with the rule its title quotes, then follow the console's order, by scanner |
| `row` | the `id` of the first action on the row this one shares in `--view actions`, which lists the actions for single lines that say the same thing, in one band, component and repository, as one row. Every action on such a row carries it, the first included. Absent for an action on a row of its own |
| `findings[]` | the fingerprint of each finding the action clears, most urgent first. Each matches the `fingerprint` property of one result in `results.sarif` |

`priority`, `exploitation`, `severity` and `clears` are the keys the list is [ordered
by](../concepts/what-to-fix-first.md#how-the-list-is-ordered), so two actions can be compared from
their own fields. The two steps of an upgrade split by `policy` rank together, by the worst band
and every finding either step clears:

- `exploitation`, `severity` and `severityFrom` are the package's, the same on both steps;
- `priority` and `clears` are each step's own.

The MCP server's `fix_list` returns the same objects without `findings[]`, in one list per `kind`.

```bash
jq -r '.actions[] | select(.package) | "\(.component) \(.package) \(.from) → \(.target // "no single release")"' out/report.json
jq -r '.actions[].locations[] | select(.kind == "vendored") | .path' out/report.json   # copies a manifest bump leaves as they were
jq -s '.[0].actions[0].findings as $ids | .[1].runs[].results[] | select(.properties.fingerprint | IN($ids[])) | .ruleId' out/report.json out/results.sarif   # what the first action clears
```

## What the cache contributed

A finding can come from a cache rather than from a scan, and `stats.cache` says what that rests on.

```jsonc
"cache": {
  "enabled": true,
  "dir": "/home/runner/.cache/draugr",
  "ttl": "24h0m0s",
  "readOnly": false,
  "hits": 12,
  "oldestHit": "2026-08-31T04:11:02Z",
  "unpinned": ["ghcr.io/acme/api:1.4.2"]
}
```

| Field | What it says |
|---|---|
| `enabled` | whether a cache was in use at all. Always present, because a run told not to cache and a run whose every entry expired both report zero hits, and a missing key is not an answer |
| `dir` | the directory as it was given, neither resolved nor probed. Enough to tell a CI cache from a laptop's; what restored an archive into it is the pipeline's fact rather than the scan's |
| `ttl` | how long an entry stays usable. Absent when there is no expiry, which `--cache-ttl 0` selects and which means a hit has no upper bound on its age |
| `readOnly` | a cache this run served from and did not write to |
| `hits` | the same number as `cacheHits`, beside the caveats that qualify it |
| `oldestHit` | when the oldest reused entry was written. An instant rather than an age, because a duration is true only at the moment it is computed and a kept report is read later |
| `unpinned` | targets whose reused result could not be content-addressed, today images named by a tag alone. Such a hit is right about its key and possibly wrong about the image: the tag can have been rebuilt since, and nothing in the reused report says so |

A gate that re-runs when results are too old has everything it needs here:

```bash
jq -e '.stats.cache.enabled and (.stats.cache.unpinned // [] | length == 0)' out/report.json
```

## Tool memory

`stats.peakToolMemoryBytes` is the largest resident memory, in bytes, that any single process
reached among the tools Draugr ran and the processes those tools started and waited for, such as
the compile processes of a Go build. It is the largest one process, not the sum of the processes
that ran at the same time. The operating system keeps the figure for the life of the Draugr
process, so under `draugr mcp`, which runs several scans in one process, it covers every scan since
the server started. Absent where the operating system does not report it, which is the case on
Windows. A figure near the memory of the machine or container says the tools took more of it than
it has to spare; `--limit-tool-threads` holds each tool to a share of the machine on the next run,
and a lower `GOMAXPROCS`, and `-p` in `GOFLAGS`, set a bound of your own, as the [CLI
reference](cli.md) describes under *Each tool's own parallelism*.

```bash
jq '.stats.peakToolMemoryBytes / 1073741824' out/report.json   # in GiB
```

`stats.peakDraugrMemoryBytes` is the largest resident memory, in bytes, Draugr's own process
reached, the tools left out. Draugr holds every finding the tools report and reads their reports,
so a run's memory is this figure as well as the tools'. Like `peakToolMemoryBytes`, it covers the
life of the Draugr process, and it is absent where the operating system does not report it.

`stats.jobMemory` lists, for each job that ran a tool, the largest resident memory one of its tool
processes reached, together with the processes that one started and waited for, such as Semgrep's
workers or a Go build's compile processes. A job served from the cache, or by an identical scan
another job of the run made, ran no tool and has no entry. A job whose tool failed, or was killed
when memory ran out, has one.

| Field | Meaning |
|---|---|
| `scanner`, `control` | the job's scanner and control |
| `component` | the job's component, absent for a project-wide control |
| `kind`, `target` | the target, as `targets` names it |
| `peakBytes` | the largest resident memory of one of the job's tool processes, in bytes |

Neither figure is a sum of what ran at the same time: jobs overlap, and Draugr's peak and a tool's
need not fall at the same moment.

```bash
jq '.stats.jobMemory | max_by(.peakBytes)' out/report.json   # the job whose tool took the most
```

## Effects

`effects` records the [scanner effects](../trust-and-operations/what-a-scan-does.md) the run
accepted (`allowed`), the ones its descriptor declares (`declared`), and the ones its scanners had
(`used`). `allowed` differs from `declared` only by what `--allow-effects` added.

| Field | Meaning |
|---|---|
| `declared` | [`config.allowEffects`](saga-schema.md#configalloweffects) in the descriptor the run read, fragments included |
| `allowed` | the effects the run accepted, `declared` and `--allow-effects` together |
| `used[]` | one entry per effect of a scanner that executed in this run, with `kind` and `detail` (the scanner's statement of what happens to the target), plus a `disclosure` to deps.dev when the run asked the [dependency-health](saga-schema.md#dependency-health-configdependencyhealth) lookup, answered or not. A result reused from the cache does not count, because nothing was sent to produce it |

All three lists are present in every report, empty when nothing applies.

`network` and `disclosure` run without being accepted, so `used` can name a kind `allowed` does not
hold. Only `mutate` and `privilege` in `used` are bounded by `allowed`.

The block below is from a run whose descriptor declares `allowEffects: [mutate]`, given
`--allow-effects privilege`, with a `headers` check against one host.

```jsonc
"effects": {
  "declared": ["mutate"],
  "allowed": ["mutate", "privilege"],
  "used": [
    {
      "kind": "network",
      "detail": "sends an HTTP GET to the endpoint and follows its redirects, and sends it again at TLS 1.2 alone when the TLS handshake is reset, closed or times out"
    }
  ]
}
```

```bash
jq -e '.effects.allowed - .effects.declared | length == 0' out/report.json   # fail when a flag accepted an effect the descriptor does not
```

## SBOMs

`sboms` records each [SBOM](saga-schema.md#sbom-generation) document the run wrote and each it
failed to produce.

| Field | Meaning |
|---|---|
| `documents[]` | each document the run wrote, with `scope`, `component`, `target`, `format`, `file` and `digest` |
| `documents[].scope` | `component` for the inventory of one repository or image, `project` for the document assembled from them, which has no `component` or `target` |
| `documents[].target` | the repository's source or the image's pinned reference. A repository is named without the `@<revision>` that `targets[].target` adds, and with its `paths` and `ignore` after a `#` when it lists them, as `.#app` or `.#app,!app/vendor`, so one repository listed once per subtree names each inventory apart |
| `documents[].file` | the file's name in the `-o` directory, and the name every publisher delivers it under |
| `documents[].digest` | the SHA-256 of the file, as `sha256:<hex>` |
| `failed[]` | each document the run did not produce, with `scope`, `component`, `target`, `format` and `reason` (the generator's error). `target` is absent on a project document that could not be assembled, and on a failure that belongs to no one target, such as a run with no SBOM generator or a canceled run |

Each `failed[]` entry is also one of the `scanErrors` of the `(sbom)` entry in `controls[]`, so the
run is incomplete unless `--allow-scan-errors` accepts it. `targets[]` accounts for the controls'
scans and not for SBOMs, so a repository whose inventory failed can be `reached` there, or absent
when no control scans it.

Under `scope: project` a target listed in `failed[]` is missing from the assembled document.

`sboms` is absent when the run wrote no document and recorded no failure, which includes every run
with `config.sbom` off.

The block below is from a run of one component holding two repositories, the second of which could
not be cloned.

```jsonc
"sboms": {
  "documents": [
    {
      "scope": "component",
      "component": "storefront",
      "target": "https://github.com/draugr-dev/draugr-demo",
      "format": "cyclonedx-json",
      "file": "sbom-storefront-https-github-com-draugr-dev-draugr-demo.cdx.json",
      "digest": "sha256:b9ffb8fd666d3a4437eabf3cb82c006f794a44dec2aaf136bea48b37b524b209"
    }
  ],
  "failed": [
    {
      "scope": "component",
      "component": "storefront",
      "target": "https://github.com/draugr-dev/storefront-theme",
      "format": "cyclonedx-json",
      "reason": "checkout https://github.com/draugr-dev/storefront-theme: git clone: exit status 128: remote: Repository not found.\nfatal: repository 'https://github.com/draugr-dev/storefront-theme/' not found\n"
    }
  ]
}
```

```bash
jq -r '.sboms.failed[]? | "\(.target // .scope): \(.reason)"' out/report.json   # which inventories are missing, and why
(cd out && jq -r '.sboms.documents[]? | "\(.digest | ltrimstr("sha256:"))  \(.file)"' report.json | sha256sum -c)   # the files are the ones recorded
```

## What the run carries

Some statements are about the scan rather than about any one finding, and those live in the run's
own property bag:

| Property | What it says |
|---|---|
| `draugr/provenance` | What each scanner said about its own run, the standard applied, the scope, how much of it could be decided. An entry stating `coverage` carries `component`, the component whose tree it describes |
| `decided` | The classifications this run settled, whether or not a finding resulted |
| `unsettledChecks` | The checks a scanner left for a person: `scanner`, `ruleId`, `title`, `control`, `component`, `location`, `kind`, and `suppression`, the exclusion's reason and source, where a `config.exclude` rule names one. They are not in `results`; their rules are in the run's `rules` |
| `consulted` | The datasets the run ranked with: the exploitability feeds it had loaded, `govulndb` when it read the Go vulnerability database and `osv-npm`, `osv-pypi`, `osv-crates.io` or `osv-go` for each ecosystem's OSV.dev advisories it read, to find the CVE of findings named only by an advisory id, `debian-tracker` when `config.exploitability.debianTracker` is set, and `dependency-health` when its lookup was asked. Each entry gives the signal, the day the copy was obtained, whether it was older than the run's `maxAge`, how many records it held, the EPSS threshold, what set it, `failed`, why a lookup did not answer in full, `asked`, how many packages that lookup was asked about, or would have been offline, and `offline`, `true` on a lookup not made because the run was offline. `report.json` carries the same entries under `consulted` |

**`decided` and `consulted` both exist to separate "looked and found nothing" from "never
looked."** A scanner that reports nothing about a control has either examined it and been
satisfied or never examined it; `escalation` appears on a finding only when a signal *raised* it,
so its absence covers a CVE that is not listed, one that is listed but was already at the top
band, and a dataset nobody loaded at all. `exploited` is on every finding KEV lists, raised or not,
which tells the second case from the other two.

Without `consulted`, anything explaining a priority, a dashboard, a pull-request comment, a person
reading the file, cannot tell *not on KEV* from *KEV was not consulted*, and silence reads as the
second. `asOf` is empty when you supplied a feed file by hand, which has no fetch to record;
`entries` is there because a dataset that loaded and turned out to be empty answers every lookup
with "not listed" and looks exactly like one that is working. `stale` is `true` when the copy was
older than the run's `maxAge` when it was read, and absent otherwise; the run is the only reader
that knew the limit.

`thresholdFrom` names what set the EPSS threshold, `the default`,
`config.exploitability.epssThreshold`, or `--epss-threshold`. The number alone is the one input to
an escalation that arrives anonymous: the dataset names itself and the day its copy was obtained,
while the line a score was measured against does not say who drew it. Whether a band is a policy or
an accident depends on the answer.

A run that loaded no exploitability data and asked no dependency-health lookup writes no `consulted` block. A lookup that answered and knew none of the run's packages leaves no `dependency-health` entry. One that failed leaves one with `failed`, the reason the lookup gave, `entries` counting the packages it did answer for and `asked` the packages it was asked about, so a run that could not check reads differently from one that checked and found nothing. Its `entries` is the number of packages it knew, and the fields that describe a feed, `stale` and the threshold, are absent from it. A run under `--offline` makes no lookup and leaves one entry with `offline: true`, `asked` counting the packages it would have sent, and `failed` naming the setting that stopped it. A `govulndb` entry appears only for a current copy, since a stale one is not read; its `entries` is the number of records in the database. A `debian-tracker` entry for a copy the run read has `entries` counting the ratings it holds, and one for a copy it could not use, missing, older than `maxAge` or not fetched offline, has `failed` saying which, `offline: true` where `--offline` stopped the fetch, and no `entries`: that run lowered no finding on the tracker.

The `sarif` report is also what your editor reads. See [see findings in your
editor](../guides/findings-in-your-editor.md) for inline diagnostics in VS Code and JetBrains.

For the exact schema of `config.publishers`, see the
[Saga schema](../reference/saga-schema.md#configpublishers); for the full
catalog of reporters and publishers, see the
[integrations catalog](../reference/catalog.md#reporters).
