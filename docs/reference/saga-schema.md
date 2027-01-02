---
title: Saga schema
description: Every field of draugr.saga.yaml, release, config, components, and references.
section: Reference
order: 20
---

# Saga reference

The **Saga** is Draugr's descriptor, a declarative account of an application's security surface and
the controls that must pass.

**Any `*.saga.yaml` file is a Saga.** `draugr init` writes `draugr.saga.yaml` by default, but the
name is yours: `draugr scan azure.saga.yaml`, `payments.saga.yaml`, a bare `.saga.yaml`, Draugr
loads whatever path you hand it, so a repo can hold several.

Your editor can complete these fields, document them on hover and flag a typo as you type, from
the JSON Schema Draugr publishes. See [write a Saga in your editor](../guides/editor-support.md).

## Top level

```yaml
project: payments-api         # which project this describes
release: { ... }              # optional, the version the reports are labeled with
config: { ... }               # optional, controls, reports, and publishers
clusters: { ... }             # optional, the Kubernetes clusters the components run on
accounts: { ... }             # optional, the cloud accounts the components run in
components: [ ... ]           # the app's parts
fragments: [ ... ]            # optional, merge other Saga files into this one
references: [ ... ]           # optional, links to manual/human controls
```

### Substitution

Any string value, in the descriptor and in every fragment, may reference an environment variable
with `${{ VAR_NAME }}`. The variable must be one of:

- a name listed in `$DRAUGR_SAGA_ENVS`, comma-separated and set by the pipeline. List only
  variables that hold no secret, because a substituted value can reach a host the descriptor names
  and every report the run publishes;
- a built-in name, CI metadata or a name these examples use, none of which holds a credential:
  `GITHUB_SHA`, `GITHUB_REF`, `GITHUB_REF_NAME`, `GITHUB_RUN_ID`, `GITHUB_RUN_NUMBER`,
  `GITHUB_REPOSITORY`, `CI_COMMIT_SHA`, `CI_COMMIT_REF_NAME`, `CI_PIPELINE_ID`, `CI_PROJECT_PATH`,
  `BUILD_SOURCEVERSION`, `BUILD_SOURCEBRANCHNAME`, `BUILD_BUILDID`, `BUILD_REPOSITORY_NAME`,
  `RELEASE_VERSION`, `IMAGE_TAG`, `GIT_SHA` and `KUBE_CONTEXT`.

Video: [Saga substitution: one descriptor for every pipeline, and no secrets in it](https://youtu.be/S-jX_kYYXI4) (1:42).

Any other name fails the load before anything runs, naming the variable, and the error is the same
whether or not the job holds it. A listed name that is unset also fails the load, rather than
leaving an empty value, except in an import's [`commit`](#componentsimports), where it leaves the
file unbound. The [environment reference](cli.md#environment) says why the pipeline
decides.

```bash
export DRAUGR_SAGA_ENVS=STAGING_HOST,DEPLOY_REGION
```

A scan runs with the values, and records some fields with the references. Each `results.sarif`
holds what its descriptor declared, so that
[`draugr diff`](cli.md#draugr-diff-basesarif-headsarif) can judge a pull request against its base:
each repository's `url`, `paths`, `ignore` and `revision`, a digest of every control's settings,
and each VEX document and each file a setting names. Those are recorded as the descriptor writes
them, `${{ GITHUB_SHA }}` rather than the commit, because a variable can hold another value in
every job while the descriptor stays the same.

The reference is put back wherever its value appears, so a literal that holds the value of a
variable the descriptor references elsewhere is recorded as that reference too, in whole or in
part. With `ROOT` set to `/work`, a literal `/work/rules.yml` is recorded as
`${{ ROOT }}/rules.yml`. In that job the literal and the reference name the same path. Only a
variable the descriptor or one of its fragments references, and that holds a value, is put back.

### Values

Every key needs a value. `config:` on its own line, `release: null`, `release: ~` and a bare `-` in
a list are refused. The word null as a value is quoted, `"null"`.

A field that takes text, such as a version, a path or a name, takes it quoted when YAML would read
it as a number or a boolean, `version: "1.10"` or `dir: "true"`. Unquoted, the value still loads as
its literal text, so `version: 1.10` stays `1.10` instead of becoming `1.1`, and `draugr validate`
and every scan print a warning naming the field, its line and the quoted value to write. A later
release refuses the unquoted form, and an editor using the JSON Schema marks it already.

A label's value and an `item.fields` value keep any scalar, so the label `pci: true` has the value
`true` with no warning. Values from Draugr's fixed lists, such as `exposure`, are different: an
unquoted number or boolean is refused.

## `project`

Which project this descriptor describes: lowercase letters, digits and dashes.

It is the identity of the thing being assessed, and it does not change between builds. A platform
receiving runs files them under it, and a run whose project does not match the one its credential
writes to is refused, two descriptors publishing into one project close each other's findings as
fixed, which is a misconfiguration nothing else detects.

```yaml
project: payments-api
release:
  version: "2.4.0"
```

> **`release.name` was removed.** It named the project, which is what `project` names. Move the
> value up, `project: payments-api`, and a release keeps only its version. A descriptor still
> carrying it is refused, with that sentence.

## `release`

| Field | Required | Description |
|-------|----------|-------------|
| `version` | | The version being assessed, shown on every report and appended to the VEX product identifier. Without one, a report names the project alone |

## `clusters`

Each Kubernetes cluster the components run on, declared once by a name their `kubernetes:` entries
refer to. The facts that belong to the cluster itself are here rather than on each component, so
every component on a cluster agrees about it.

Video: [Saga: Kubernetes clusters, one cluster shared by many teams](https://youtu.be/C72htxa8ysg) (1:11).

```yaml
clusters:
  prod-us:                      # the name components use
    context: prod-us-admin      # optional, the kubeconfig context that reaches it
    operatedBy: provider        # optional, self (default) or provider
    benchmark: eks-1.5.0        # optional, what kube-bench audits against
  prod-eu:
    context: prod-eu-admin
    version: "1.30"             # optional, selects kube-bench's benchmark when benchmark is unset
components:
  - name: payments
    kubernetes: [{cluster: prod-us}]
  - name: analytics
    kubernetes: [{cluster: prod-eu, namespaces: [analytics]}]
```

| Field | Description |
|---|---|
| `context` | The kubeconfig context that reaches the cluster. Omit for the kubeconfig's current context. Reports name the cluster, not the context, so `context: ${{ KUBE_CONTEXT }}` lets machines that name their contexts differently run one descriptor |
| `operatedBy` | `self`, the default, or `provider` for a managed service |
| `benchmark` | The CIS benchmark kube-bench and kube-bench-job audit against, such as `cis-1.10` or `eks-1.5.0`. Omit to let kube-bench choose from the cluster's version |
| `version` | The Kubernetes version kube-bench selects a benchmark from when it cannot read it from the cluster. Ignored when `benchmark` is set |

**Who operates it:** `operatedBy` says whether this team runs the cluster (`self`, the default) or a
managed platform does (`provider`). It states a fact, and what follows from it is derived rather
than asserted: on a managed cluster the control plane, the API server and etcd are not reachable.
There is no host to log into and no file to change, so findings about their configuration are
reported and counted but never presented as work this team can do.

It narrows what it excuses, deliberately. RBAC, Pod Security, network policy and the rest of the
policies section stay this team's whoever runs the cluster underneath, and node configuration is
usually theirs too through node pool settings. Marking a whole cluster as somebody else's problem
would hide the half that is not, and those are usually the findings that matter.

Whether a cluster is managed is a fact about a contract, not something a scanner can see in what
it reads, which is why it is declared rather than detected, as `exposure` and `criticality` are.

A component's `kubernetes:` entry names a cluster with `cluster:` and may narrow it to the
namespaces it owns. `draugr validate` refuses a name nothing declares and the same cluster twice in
one component, and warns about a declared cluster no component uses. A fragment may declare the
clusters its components run on; a name two documents declare must carry the same facts in both.
`draugr doctor` resolves each cluster's context and asks its API server for its version.

## `accounts`

Each cloud account the components run in, declared once by a name their `cloud:` entries refer to,
and checked by the [`cloud`](../../internal/controllers/cloud.md) control. An account is the unit a
provider bills and grants permissions on: a Google Cloud project, an AWS account or an Azure
subscription.

Video: [Saga: cloud accounts, and the grant nobody reviews](https://youtu.be/DDoSajikbYQ) (1:13).

```yaml
accounts:
  shop-prod:                    # the name components use
    provider: gcp               # required; gcp, aws or azure
    project: shop-prod-4821     # required for gcp, the project ID
  web-prod:
    provider: aws
    account: "123456789012"     # required for aws, the 12-digit account ID, quoted
  console-prod:
    provider: azure
    subscription: 00000000-0000-0000-0000-000000000000   # required for azure, the subscription ID
components:
  - name: platform
    cloud: [{account: shop-prod}]
  - name: api
    cloud: [{account: shop-prod, regions: [us-central1]}]
  - name: web
    cloud: [{account: web-prod}]
  - name: console
    cloud: [{account: console-prod}]
```

| Field | Description |
|---|---|
| `provider` | The cloud the account belongs to: `gcp`, `aws` or `azure` |
| `project` | The Google Cloud project ID, as `gcloud projects list` prints it. `gcp` only |
| `account` | The AWS account's 12-digit ID, as `aws sts get-caller-identity` prints it. `aws` only |
| `subscription` | The Azure subscription's ID, a GUID, as `az account list` prints it. `azure` only |

Quote an AWS account ID. Unquoted, it is read as a number and warned about, and a YAML 1.2 reader,
as in most editors, drops a leading zero.

A component's `cloud:` entry names an account with `account:` and may narrow it to the regions its
resources are in. Findings that belong to no region, such as the project's IAM policy, go to the
component that declares the whole account, on AWS whatever region Prowler files them under. A
component runs in one account.

`draugr validate` refuses:

- a name nothing declares
- a provider other than `gcp`, `aws` or `azure`
- an account with no ID
- an AWS ID that is not 12 digits
- an Azure ID that is not a GUID
- another provider's ID field on an account

It warns about a declared account no component uses. A fragment may declare accounts on the rule
clusters follow. `draugr doctor` asks Google whether the credentials in the environment can read each
project, asks AWS whether they are an identity in each account, and asks Azure whether they can read
each subscription.

## `components`

Each component is one logical part of the app. All surface lists are optional; provide
what applies.

```yaml
components:
  - name: web                 # required, unique
    labels: { team: platform } # optional key/value metadata; --labels selects on it
    exposure: public          # optional, risk exposure
    criticality: critical     # optional, business criticality
    builtBy: self             # optional, self (default) or upstream, for every target below
    repositories:
      - url: https://github.com/acme/web.git   # required
        revision: main                          # optional
        paths: ["services/web"]                 # optional, scan only this subtree
        ignore: ["**/testdata/**"]              # optional. Remove these from the scan
        builtBy: self                           # optional, overrides the component's
    images:
      - image: registry.example.com/acme/web:1.0  # required
        builtBy: self                             # optional, overrides the component's
        digest: sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  # optional. Pin the immutable content digest
        signedBy: our-ci                          # optional. The provenance signer to expect here,
                                                  # whatever that signer's own patterns say
    ships: images             # optional, the images above are everything this component ships
    hosts:
      - name: api
        url: https://api.example.com            # required
        type: api                               # browser | api (default browser); tunes header checks
        auth:                                   # optional, authenticates the dast scan
          type: header                          #   bearer | header
          header: X-API-Key                     #   required with type: header, refused with bearer
          tokenEnv: STAGING_API_TOKEN           #   the variable holding it, which
                                                #   $DRAUGR_TOKEN_ENVS must list; there is no
                                                #   field for the credential itself, because a
                                                #   descriptor is committed
    kubernetes:
      - cluster: prod-cluster                   # required, a name declared under clusters:
        namespaces: [team-a, team-a-jobs]       # optional, the namespaces this component owns
    cloud:
      - account: shop-prod                      # required, a name declared under accounts:
        regions: [us-central1]                  # optional, the regions this component's resources are in
    imports:
      - control: sast                           # required, the control its findings belong to
        file: reports/checkmarx.sarif           # required, a SARIF 2.1.0 file another tool wrote
        commit: ${{ GITHUB_SHA }}               # optional, the commit the file describes
        severity:                               # optional, how to read the tool's own rating
          property: severity                    #   required, the result property it rates in
          values: {Critical: critical, High: high, Medium: medium, Low: low}  # required
    controls:              # optional per-component overrides (same shape as config.controls)
      images:
        enabled: true
```

**Control resolution:** a component-scoped control runs for a component when it is enabled
on the component, or (absent an override) enabled globally under `config.controls`.

**Several repositories on one component** is supported and worth knowing the shape of: Draugr plans
one job per repository and runs them concurrently, and paths in a finding are relative to the
repository it came from. Two repositories that share a path therefore produce findings that look
alike, so a finding records which repository it came from, that is part of what makes it a distinct
finding, and the report grows a `Repository` column when findings span more than one. The same
applies to repositories a [fragment](../guides/saga-fragments.md) contributes from another project.

**How the component ships:** `ships: images` says the images this component declares are
everything it ships. A Go dependency finding that no binary built from its `go.mod` installs then
drops one level ([Shipped](../concepts/prioritization.md#shipped)). Unset, nothing is lowered, and
`report.json` still records the comparison as `shipped`. `images` is the only value and needs at
least one declared image.

**Who publishes it:** `builtBy` says whether this team publishes the thing being scanned (`self`,
the default) or somebody else does (`upstream`). It may be declared on a **repository**, on an
**image**, or on the **component**, where it covers every target that does not say otherwise. Most
specific wins, the same rule `controls:` follows.

It decides what the report tells you to do, and nothing else. The finding keeps its severity and
its band, is still counted, and still reaches the gate: a flaw in somebody else's software is
exactly as dangerous, and what differs is who can end it.

Nobody can upgrade a library inside an image they do not build. The fix is a newer image, or a wait
for whoever publishes it, so for an `upstream` image the fix list groups every finding in it into
one action, *update the image*, instead of listing each library as something to upgrade.

The same holds for a repository, and licenses are where it is felt most. A denied license in the
dependency tree of a repository you do not publish is not a license you chose and not one you can
swap out. The answers are to stop using the component or to record an exception, and "change the
code" is neither. It applies to every control for the same reason: the declaration is about who can
change the thing, which does not vary by what found the problem.

**It is declared, never detected.** Nothing inside an image says who built it, and a git remote is
not a statement of ownership, plenty of teams publish from a fork, and plenty consume from one.

`self` is the default because a descriptor written by hand describes what a team builds. One
written by a surveyor describes a running cluster, where most images come from somebody else, and
that is the case worth declaring.

**Component-wide is the form to reach for** when the whole component is somebody else's software, a
vendor console, an open-source service you run from source. Writing it on each target instead means
a repository or image added later silently defaults back to `self`.

```yaml
- name: analytics-console
  builtBy: upstream            # everything here is the vendor's
  repositories:
    - url: https://github.com/vendor/console.git
    - url: https://github.com/acme/console-config.git
      builtBy: self            # …except this, which we do publish
  images:
    - image: ghcr.io/vendor/console:4.2
```

**Cluster namespaces:** `namespaces` narrows a cluster to the part the component owns; omit it and
the component declares the whole cluster. The cluster-wide checks, such as ClusterRoleBindings,
admission webhooks and the CNI, run only for a component that declares the whole cluster, so a
shared cluster's answer is filed once. A namespaced entry gets the checks about objects in its
namespaces, and the whole-cluster component's namespace-scoped checks leave those namespaces out
when the claiming component runs the same checks, so each is counted once, for the component that
claims it. `kube-bench` runs checks written as cluster-wide `kubectl` queries and `kube-bench-job`
reads a node's own filesystem, which has no namespace, so neither can honor a scope and neither is
run against a component that sets `namespaces`. The alternative would be a report that
looks scoped and lists somebody else's namespaces against this component, so the scan is not
planned, and the report says so under **Caveats**, in a `not-measured` row naming the component,
the scanner and the namespaces it could not be narrowed to.

Nothing has to be turned off by hand. One component claims the cluster whole and gets the
cluster-wide and node-level checks; each team's component claims its namespaces:

```yaml
clusters:
  prod-cluster: {context: prod-eu-admin}
components:
  - name: platform               # the cluster, claimed whole
    kubernetes:
      - cluster: prod-cluster    # cluster-wide checks, kube-bench and kubeBenchJob run here
  - name: team-a
    kubernetes:
      - cluster: prod-cluster
        namespaces: [team-a]     # draugr-k8s-policies narrows to this
```

**Risk classification** (`exposure`, `criticality`), optional, and the two axes of risk
prioritization: exposure is how reachable the component is (likelihood), criticality is the business
impact if it fails. Both are fixed ladders whose meaning an organization can redefine (the levels
stay stable). They feed finding prioritization; a component may be left unclassified.

![Exposure drawn as four rings from the edge to the center; public, anyone on the internet, no sign-in; authenticated, on the internet, behind a login; internal, only from inside your network or VPN; restricted, inside your network and locked down further. Criticality drawn as three levels; critical, an outage or data loss for the business; important, degraded service, but no outage; supporting, limited impact, easily worked around](../assets/exposure-criticality.svg)

| `exposure` | meaning | | `criticality` | meaning |
|------------|---------|-|---------------|---------|
| `public` | anyone on the internet, no sign-in | | `critical` | an outage or data loss for the business |
| `authenticated` | on the internet, behind a login | | `important` | degraded service, but no outage |
| `internal` | only from inside your network or VPN | | `supporting` | limited impact, easily worked around |
| `restricted` | inside your network and locked down further, an allowlist, a private link, its own segment | | | |

The wording names no platform on purpose: a Kubernetes network policy is one way to arrange
`restricted`, and Draugr classifies repositories and images as well as clusters. `draugr classify`
asks these same questions with the same words.

**`labels`** is free-form `key: value` metadata about a component, optional, and it is the
organization's vocabulary rather than Draugr's. Nothing here reads a key or attaches a meaning to
one, and no key is privileged: a team filing by squad, by regime, by data class or by all three is
describing its own shape, and a tool that decided what `team` meant would be describing a different
one.

```yaml
components:
  - name: storefront
    labels:
      team: web
      data-class: pii
```

They never reach a verdict. What they do is answer *whose*, in the two places that question is
asked. `draugr scan --labels team=web` runs only what that team owns, which is how a pipeline in a
repository holding many teams' code stays about one of them. And every finding carries its
component's labels into `results.sarif`, while `report.json` lists the labels of every declared
component as [`componentLabels`](report-schema.md#component-labels), including a component with no
findings. A platform expands a run from these two documents, so a fleet of many components can be
narrowed to the ones somebody is answerable for.

They are deliberately absent from the console, the Markdown report and a pull-request comment.
Those answer what to fix, for a reader who already knows the work is theirs; filtering is a
question asked where there is a fleet.

### `components[].imports`

`imports` reads a SARIF 2.1.0 file another tool wrote, a tool's own JSON, or a converter's file, into one
of Draugr's controls, as though one of that control's scanners had produced it. Its findings take this component's exposure and
criticality into their priority, count toward the gate, and appear in the fix list beside everything
Draugr found.

```yaml
components:
  - name: api
    exposure: public
    criticality: critical
    imports:
      - control: sast
        file: reports/checkmarx.sarif   # relative to where Draugr runs
```

| field | meaning |
|---|---|
| `control` | the control the file's findings belong to, such as `sast` or `sca`. Each tool's JSON [format](#import-formats) names the control it takes, and an import into another is refused. `checkmarx-one-json` takes `sast`, `sca` or `iac`, `jfrog-simple-json` takes `sca`, `sast`, `secrets` or `iac`, and each import reads that control's results from the file. `sarif` and `draugr-converter` take any control |
| `file` | the file, relative to where Draugr runs: a SARIF 2.1.0 log, or the tool's own JSON or a converter's file `format` names. Exactly one of `file` and `source` |
| `source` | a service's findings for the component's repository, read from its API in place of a file: `github-code-scanning` or `github-dependabot` ([GitHub's alerts](#githubs-alerts)), or `sonarqube`, a SonarQube project's security issues, into `sast` only ([SonarQube](#sonarqube)). Exactly one of `file` and `source` |
| `tokenEnv` | optional, `source` only: the environment variable holding the token, `GITHUB_TOKEN` when unset, or `SONAR_TOKEN` for `sonarqube`. Any other name must be listed in `$DRAUGR_TOKEN_ENVS`, which the pipeline sets |
| `project` | required by `source: sonarqube` and refused otherwise: the key of the SonarQube project whose security issues to read |
| `repository` | `source` only: the repository whose findings to read, as `owner/name`. Optional where the component declares one repository; required, one import each, where it declares several |
| `format` | optional, `file` only: what the file is, one of the [formats](#import-formats) below. `sarif` when left out |
| `converter` | `file` only, required for `draugr-converter`, refused for any other format: the converter that wrote the file. `name` is the name the file has to state, `contract` the contract version it writes (`1`), and `sets`, optional, which of `package`, `cwe`, `labels`, `reachable` and `raise` it may set. A property outside `sets`, or one [no converter may set](converter-contract.md#what-no-converter-may-set), is refused. A fragment may not declare one: declare it in the descriptor itself ([Write a converter](../guides/writing-a-converter.md)) |
| `commit` | optional, `file` only: the commit the file describes, such as `${{ GITHUB_SHA }}`, as 7 to 64 hexadecimal characters. Binds the file as its own `runs[].versionControlProvenance` does, for a tool that writes none. The only binding for a tool's JSON, which names no commit |
| `severity` | optional, SARIF only: the result property the tool states its rating in, and the severity each of its values means |
| `suppressions` | optional: `honor` (the default) sets aside findings the tool suppressed, alerts a person dismissed in GitHub, results triaged Not Exploitable or Ignored in Checkmarx One, or vulnerabilities Snyk's policy ignores; `count` counts them. Any other value is refused, and so is the setting on an `osv-scanner-json` import (its file leaves out what OSV-Scanner's configuration ignores), and on a `veracode-pipeline-json`, `gitlab-sast`, `gitlab-dependency-scanning`, `jfrog-simple-json`, `mend-json`, `twistcli-json`, `aqua-json` or `draugr-converter` import (none of those files records one). Also refused on a `semgrep-json` import, whose file leaves out what a `nosemgrep` comment suppressed. |

#### Import formats

- **`sarif`**, the default: a SARIF 2.1.0 log, from any tool.
- **`trivy-json`**: what `trivy fs --format json` writes, for `sca`, or what `trivy image --format json`
  writes, for `images`. Each is read for its vulnerabilities, and an import into the other control is refused.
- **`govulncheck-json`**: what `govulncheck -format json` writes, for `sca`.
- **`grype-json`**: what `grype dir:<path> -o json` writes, for `sca`. Only a directory scan is read.
- **`osv-scanner-json`**: what `osv-scanner scan --format json` writes, for `sca`. Only lockfile and
  SBOM results are read. Draugr does not run OSV-Scanner, so the file is read by the score and fix it states.
- **`veracode-pipeline-json`**: the `results.json` Veracode Pipeline Scan writes with `-jo true`,
  for `sast`. Each flaw is read with its file, line, CWE and Veracode's severity
  ([Import Veracode Pipeline Scan](../guides/importing-sarif.md#import-veracode-pipeline-scan)).
- **`gitlab-sast`**: a SAST report in GitLab's security report format, schema version 15.x, as
  GitLab's analyzers and `semgrep scan --gitlab-sast` write it, for `sast`. Each vulnerability is read
  with its file, line, rule, CWE and the severity the report states.
- **`gitlab-dependency-scanning`**: a dependency scanning report in GitLab's format, schema version
  15.x, as GitLab's Gemnasium analyzer writes it, for `sca`. Each vulnerability is read with its package,
  installed version, fixed version, CVE and severity
  ([Import GitLab's security reports](../guides/importing-sarif.md#import-gitlabs-security-reports)).
- **`jfrog-simple-json`**: what `jf audit --format simple-json` writes, for `sca`, `sast`, `secrets`
  and `iac`, imported once into each. Each import reads its control's findings: each dependency
  vulnerability with its package, installed version, fixed version, CVE and Xray's severity, and each
  SAST, secrets and IaC finding with its file, line, JFrog's rule and severity and, for SAST, its CWE
  ([Import JFrog Xray](../guides/importing-sarif.md#import-jfrog-xray)).
- **`checkmarx-one-json`**: what `cx results show --report-format json` writes, for `sast`, `sca` and
  `iac`, imported once into each. Each import reads its control's results: SAST with its file, line,
  query and CWE, SCA with its package, installed version, recommended version, CVE and CWE, and KICS with
  its file, line and query, each with Checkmarx's severity
  ([Import Checkmarx One](../guides/importing-sarif.md#import-checkmarx-one)).
- **`mend-json`**: what `mend dep --format json --export-results <file>` writes, for `sca` only. Each
  vulnerable library is read with its package, installed version, the fixed version Mend's fix names
  for it, CVE and Mend's severity
  ([Import Mend](../guides/importing-sarif.md#import-mend)).
- **`twistcli-json`**: what Prisma Cloud's `twistcli images scan --output-file <file>` writes, for
  `images` only. Each vulnerable package is read with its name, installed version, fixed version, CVE,
  and CVSS score or `twistcli`'s severity
  ([Import Prisma Cloud](../guides/importing-sarif.md#import-prisma-cloud)).
- **`aqua-json`**: what Aqua's `scannercli scan --jsonfile <file>` writes, for `images` only. Each
  vulnerable package is read with its name, installed version, fixed version, CVE, and CVSS score or
  Aqua's severity ([Import Aqua](../guides/importing-sarif.md#import-aqua)).
- **`semgrep-json`**: what `semgrep ci --json-output=<file>` or `semgrep scan --json-output=<file>`
  writes, for `sast` and `sca`, imported once into each. `sast` reads the code results with their file,
  line, rule and CWE, rated as Draugr's Semgrep run rates them, and `sca` the Supply Chain results with
  their package, installed version, fixed version, CVE and the advisory's severity
  ([Import Semgrep](../guides/importing-sarif.md#import-semgrep)).
- **`snyk-json`**: what `snyk test --json-file-output=<file>` writes, of one project or, with
  `--all-projects`, a list of them, for `sca` only. Each vulnerable package is read with its name
  (for Go, its module, where the checkout's `go.mod` requires one holding the package), installed
  version, the versions that fix it, the dependency that brings it in, CVE, CWE, and CVSS
  score or Snyk's severity, and each vulnerability the `.snyk` policy ignores as the tool's
  suppression, with its expiry. License issues are not read
  ([Import Snyk Open Source](../guides/importing-sarif.md#import-snyk-open-source)).
- **`draugr-converter`**: a converter's file in the [converter contract](converter-contract.md),
  with `converter` declaring the converter.

A tool's JSON is read as Draugr's run of that tool reads it ([a tool's own
JSON](../../internal/scanners/sarif-import.md#a-tools-own-json)).

A finding in the file keeps the path the file wrote, so write paths relative to the repository's
root, and belongs to this component where that path is inside the repository's
[`paths:` and `ignore:`](#scoping-a-repository). The report counts the findings left out under
**Measured against** and in `report.json`.
Severity comes from each result's `security-severity`, a score written as a string such as `"7.5"`.
A result without one is rated by its tool's own rating where Draugr has a table for the tool:
Bandit, gosec, CodeQL, Fortify Static Code Analyzer, OWASP dependency-check and Snyk Open Source,
each by the table on the [`sarif-import`](../../internal/scanners/sarif-import.md#each-tools-own-rating)
page. Any other result is rated from its SARIF `level`, which tops out at high. The report says which
source each file's severities came from, and names the tool and version the file states, when it was
written, and its SHA-256, under **Measured against**.

**`severity`** rates a file from a tool Draugr has no table for. Name the property the tool writes
its rating in, and map each value it writes to a severity:

```yaml
imports:
  - control: sast
    file: reports/acme.sarif
    severity:
      property: acme-severity      # read from the result, else from its rule
      values: {Blocker: critical, Major: high, Minor: medium, Info: low}
```

| field | meaning |
|---|---|
| `property` | the name of the key in the result's `properties` that holds the rating, as the tool writes it. A result without it is read from its rule's `properties` |
| `values` | each value the tool writes and the severity it means: `critical`, `high`, `medium` or `low` |

- **Values match regardless of case and surrounding space**, and a number matches however it is
  written, so `3` names a value the file writes as `3.0`. Where the property holds a list, such as
  a rule's `tags`, the most severe value the mapping names decides.
- **A value the mapping does not name, or a result with no such property, keeps the SARIF level**,
  and a result with a numeric `security-severity` keeps its score.
- **The mapping replaces Draugr's table** for a tool it has one for.
- **A value that is not `critical`, `high`, `medium` or `low` is refused** when the descriptor
  loads, as are two keys that differ only in case or number formatting.

The report's `severity` field under **Measured against** then reads `acme-severity, mapped by the
descriptor`, and each finding it rated prints the value, `acme-severity Blocker`.

A finding the control's own scanner also reports is counted once, naming both; [Merging with the
control's scanners](../../internal/scanners/sarif-import.md#merging-with-the-controls-scanners)
says which findings merge.

**`commit`** names the commit the file describes, for a tool that writes none into the file:

```yaml
imports:
  - control: sast
    file: reports/bandit.sarif
    commit: ${{ GITHUB_SHA }}      # the commit the pipeline checked out for the tool
```

A file with a commit, from `commit` or from its own `runs[].versionControlProvenance`, is held to
the commit this run reads:

- **A different commit leaves the file unread.** Its control reports an error naming both commits,
  the rest of the scan runs, and the run fails as incomplete. Run the tool again on this commit, or
  remove the import.
- **`commit` and the file's own commit must agree.** Where they differ, the file is not read, and
  its control's error names both and says to fix `commit` or run the tool again. An abbreviated commit matches the whole one.
- **A variable the environment does not set leaves the file unbound** instead of failing the load,
  so a descriptor written for CI still runs on a laptop. Any other unset variable still fails it.
  The report's `commit` field reads `not stated, ${{ GITHUB_SHA }} is not set`.
- **In a component with several repositories**, `commit` is held to the repository the file's
  `versionControlProvenance` names by `repositoryUri`. A file that names none of them, or more than
  one, stays unbound, and `commit` reads `not stated, the file names none or several of the
  component's repositories`.

**`suppressions`** says what a finding the file's tool suppressed does here, whether the tool
recorded that in a comment in the code (SARIF `kind` `inSource`) or in its own settings
(`external`):

```yaml
imports:
  - control: sast
    file: reports/bandit.sarif     # honored: the default
  - control: sast
    file: reports/acme.sarif
    suppressions: count            # every finding counts
```

- **`honor`**, the default, sets the finding aside where every suppression on it is `accepted` or
  has no `status`. It stays in the report and out of the gate, on a row of the `ACCEPTED` block
  named for the tool, as [Findings an imported tool suppressed](#findings-an-imported-tool-suppressed)
  shows.
- **`count`** counts every finding, so only [`config.exclude`](#configexclude) sets one aside. A
  finding the tool suppressed says so in its detail:
  `bandit suppressed it in a comment in the code · no reason given · counted, as the import says suppressions: count`.
- **A `rejected` or `underReview` suppression** leaves its finding counting under either value.
- **A suppression the tool recorded with an expiry**, such as an ignore in Snyk's policy, lapses the
  day after it, as a [`config.exclude`](#configexclude) rule does. Under either value its finding then
  counts, and the detail says what lapsed: `Snyk Open Source suppressed it in the tool's own settings
  until 2027-06-29 · reason: ignored in Snyk's policy (…) · counted, since that day has passed`.

A file that states no commit is read and listed under **Caveats** as `unbound-imports`,
which [`config.gate.failOnCaveats`](#configgate) can make fail the run. A missing, unreadable or
invalid file fails the run as a scanner that could not run does. The
[`sarif-import`](../../internal/scanners/sarif-import.md) page has the details, and [Import another
scanner's SARIF](../guides/importing-sarif.md) walks through a pipeline.

#### GitHub's alerts

**`source`** reads a repository's alerts from GitHub's REST API in place of a file:

```yaml
imports:
  - control: sast
    source: github-code-scanning   # the repository's code-scanning alerts
  - control: sca
    source: github-dependabot      # its Dependabot alerts
    tokenEnv: GH_TOKEN             # listed in $DRAUGR_TOKEN_ENVS; GITHUB_TOKEN when unset
```

- **The repository** is the component's own, read from its `url`, or from the remote of a local
  checkout. A component of several repositories names one with `repository: owner/name`, one
  import per repository; validate refuses a source that leaves the choice open.
- **The token** is read from `tokenEnv` when the scan runs, sent to GitHub's API and nowhere else,
  and never written to a report or a log. A classic token needs `security_events`, or `public_repo`
  for a public repository.
- **Open and dismissed alerts are read**, and Dependabot's `auto_dismissed` ones. A fixed alert is
  not.
- **A person's dismissal is honored** under `suppressions: honor`, set aside with who dismissed it,
  the reason and comment, or `no reason given`. `count` counts it, with the same in its detail.
- **A bot's dismissal counts** under either value, since a workflow is not a person's decision about
  the finding, and so does one by an account whose type GitHub does not state. Its detail names the
  account and gives the `config.exclude` entry that sets it aside here.
- **An alert Dependabot dismissed by its own rule counts** under either value, since nobody looked
  at the finding, and its detail gives the `config.exclude` entry that sets it aside here.
- **Reading the alerts is a `network` effect**, recorded in the report. It needs no
  `allowEffects` entry: naming the source and the token in the descriptor is the decision.

Code-scanning alerts carry a rule, a location and a severity bucket, and no score, package or fixed
version, which the report's `severity` field says. Dependabot alerts carry the advisory, its CVE, a
CVSS score, the package and the first patched version. GitHub marks Dependabot's alerts API "public
preview and subject to change". The
[`sarif-import`](../../internal/scanners/sarif-import.md#githubs-alerts) page has how each is read,
bound to a commit, and the errors.

#### SonarQube

**`source: sonarqube`** reads a SonarQube project's security issues from its Web API, into `sast`:

```yaml
imports:
  - control: sast
    source: sonarqube
    project: acme_api              # the project key
```

- **The server** is `$SONAR_HOST_URL`, which SonarSource's scanners read too, or SonarQube Cloud
  where it is unset. It never comes from the descriptor, so a pull request cannot send the token
  elsewhere.
- **The token** is read from `tokenEnv`, `SONAR_TOKEN` when unset, and needs permission to browse
  the project.
- **Issues with a security impact are read**, open, confirmed, accepted and false positive ones, each
  at its file and line under its rule, rated by its security impact. A fixed issue is not, and
  neither are security hotspots, whose API SonarQube deprecated in favor of security issues.
- **An accepted or false-positive issue is set aside** under `suppressions: honor`, with the latest
  comment on it as the reason. `count` counts it.
- **The commit** of SonarQube's latest analysis binds the import where it is this run's; otherwise the
  import is unbound and listed under **Caveats**.
- **Reading the issues is a `network` effect**, recorded in the report.

The [`sarif-import`](../../internal/scanners/sarif-import.md#sonarqubes-security-issues) page has how
each issue is read, its severity, and the errors.

## `config.detect`

Turns on the controls the repositories' files call for, the ones `draugr scan .` turns on in a
directory with no descriptor. [`draugr init`](cli.md#draugr-init-dir) writes it, so the file holds
what only you can decide, the components and their repositories, and nothing Draugr can read off the
files:

```yaml
project: shop
config:
  detect: true
components:
  - name: shop
    repositories:
      - url: .
```

- `sca`, `secrets` and `sast` are always on. The files add the rest: `gosec` and govulncheck
  reachability for a `go.mod`, `iac` for a Dockerfile, Terraform or other infrastructure file, and
  retire.js, Grype or OSV-Scanner where their files are. The [`draugr init`](cli.md#draugr-init-dir)
  table lists each.
- The files are read on every run, so a pull request that adds the first Terraform file turns `iac`
  on for that run, and its findings count as new.
- A control written under `config.controls` is set as written over what was detected.
  `iac: {enabled: false}` keeps `iac` off, and a setting under `sast` sits beside the `gosec` a
  `go.mod` turned on. A control the descriptor does not name stays as detected.
- A scanner only detect turned on that this machine cannot run is turned off, and the report lists
  the files it would have read as not checked under CAVEATS rather than failing its control.
  `sca`, `secrets` and `sast`, and any scanner the descriptor names, still fail their control when
  their tool is missing.
- The controls are one set for the descriptor. With two repositories, a scanner one repository's
  files call for runs on both, and reads nothing where there is nothing for it to read.
- Only repositories on this machine are read. A repository named by a remote URL is fetched once the
  scan runs, after the controls are decided, so the scan warns that detect did not read it.
- [`draugr doctor`](cli.md#draugr-doctor-sagayaml) lists what detect turned on under `DETECTED`, by
  component, with the files behind each. A scan lists the same under `FOUND`, and `report.json`
  records it in `found[]`.

Off when absent. A descriptor without it runs the controls it names and nothing else, one that
names none because it only imports another tool's results included.

## `config.controls`

A map of control name → free-form settings. A control runs only when **enabled**:

> `controllers:` is the older spelling. It still loads and is folded into `controls` when a
> descriptor is read, so nothing breaks; `controls` is what to write, and what every other surface
> says. `draugr controls` lists them, the catalog names them, and
> `config.gate.controls` used the word already. A *controller* is the Go type that plans the jobs.

```yaml
config:
  controls:
    images:
      enabled: true          # absent entry ⇒ disabled; entry without `enabled` ⇒ enabled
```

**A control name Draugr does not provide is an error**, wherever it appears, here, in
`config.gate.controls`, or in a component's own `controls`. A typo is otherwise invisible: the
descriptor claims a decision it is not making, and the run goes green either way.

```
$ draugr validate draugr.saga.yaml
draugr: config.gate.controls: "iaac" is not a control this build of Draugr provides, did you mean "iac"?
```

Checked against what **this build** can run, which is also what [`draugr
controls`](cli.md#draugr-controls) lists and what the [JSON
Schema](../guides/editor-support.md) offers for autocompletion. All three
come from one place and cannot disagree.

**A pull request that changes a control's settings is held to its base.** A scanner switched, turned
off or given other options, or a setting of the control's own changed, here or in a component's
`controls`, fails the new-findings gate on a pull request until the pipeline trusts the change,
since what the change adds may not have been looked for. Turning on one more scanner passes. A
ruleset or template a setting names, edited in place under a setting that still names it, fails the
same way, a directory by any file under it. [`draugr diff`](cli.md#draugr-diff-basesarif-headsarif)
names the setting or file that changed and how to trust it.

### Scanning an API from its specification

`dast` tests the URL a host declares and the paths Nuclei's templates name beneath it. It follows no
links, so a page reached only through a link or a script is not tested unless a template names it.
A host can point it at an OpenAPI document instead, and it then tests the operations the service
declares.

Video: [Saga DAST: test a running API from its OpenAPI document](https://youtu.be/qdfgzAm6O-8) (1:49).

```yaml
hosts:
  - url: https://staging.example.com
    spec:
      path: ./openapi.yaml
      methods: [get, post]      # absent → GET and HEAD only
```

**The declared URL wins over the document's `servers:` block.** A scanner takes its targets from
the specification it is given, so a document naming production would send probe traffic there while
your descriptor said staging. Draugr rewrites `servers:` to your URL before the scan.

**A spec scan fuzzes the API, and needs `mutate` in `config.allowEffects`.**
[Nuclei](../../internal/scanners/nuclei.md#scanning-from-an-openapi-specification) has what each run
sends and the refusal.

**`GET` and `HEAD` unless you name more methods.** A specification lists `DELETE` too, and a scanner
handed one will use it. Every operation whose method is not named is removed from the copy the
scanner receives, so the restriction does not depend on the tool behaving. Naming `post` or `delete`
is how you accept it, per endpoint, and visible in review. `methods` limits which operations run,
not the payloads sent to them.

**The run reports what it excluded**, and how many operations declare parameters it could not
supply, so a scan that covered part of an API does not read like one that covered all of it.

Paths resolve relative to where Draugr runs, like every other path in a descriptor.

### Authenticating a dynamic scan

`dast` probes an endpoint anonymously unless a host says otherwise. Against an application that
requires a login that means it tests the login page, finds little, and passes, a verdict about the
least interesting part of the system.

Video: [Saga: a signed-in scan, and no quiet pass on the login page](https://youtu.be/oS1JNyk2tBI) (1:11).

```yaml
hosts:
  - url: https://api.example.com
    auth:
      type: bearer
      tokenEnv: STAGING_API_TOKEN
```

```bash
export DRAUGR_TOKEN_ENVS=STAGING_API_TOKEN   # set by the pipeline, beside the secret itself
```

**Every dast `auth.tokenEnv` must be listed in `$DRAUGR_TOKEN_ENVS`**, because dast has no variable
of its own. An unlisted one fails the scan before the scanner starts, naming the variable.

`type: bearer` sends `Authorization: Bearer <token>`; `type: header` with `header: X-API-Key` sends
that header instead.

**`tokenEnv` names a variable; there is no field for the credential.** A descriptor is committed, so
a token in one is a leaked token. The value is read at the moment of the scan, written to a `0600`
file for the scanner to read, and removed afterwards, never placed on a command line, where a
process list would show it, and never in a cache key or a report.

**An unset variable fails the scan** rather than falling back to anonymous, because a quiet fallback
produces the pass this feature exists to prevent. The report records *that* the scan authenticated
and which variable it read, so an authenticated run is never mistaken for an anonymous one, and the
cache key carries the same marker, so adding credentials invalidates results gathered without them.

### Per-scanner config

A control can be served by more than one scanner, and each scanner is configured under its own key
in `controls.<control>.<scanner>`. **The key is camelCase**, like every field in a Saga, so a
scanner whose name is hyphenated is configured under the camelCase form of it (`kube-bench-job` →
`kubeBenchJob`, `draugr-tls` → `draugrTls`). A hyphenated key is rejected at load: it would
otherwise match no scanner and quietly run one fewer than asked for. A scanner block holds an
optional **`enabled`** flag plus that scanner's options. Default scanners run unless turned off with
`enabled: false`; a non-default scanner runs only when it sets `enabled: true`. A component may
override the project config (component keys deep-merge over project keys). For `sast`:

```yaml
config:
  controls:
    sast:
      enabled: true
      semgrep:
        config: p/owasp-top-ten   # ruleset: a registry ref or a path/URL (default: p/default)
      gosec:
        enabled: true             # opt-in scanner (Go-only), off unless enabled here
    threats:
      enabled: true
      virustotal:
        enabled: true             # opt-in: a second feed is a second party told about your hosts
        requestsPerMinute: 1000   # only if your key is a paid one; defaults to the free tier's 4
```

Video: [Saga: scanner settings, refused when they do nothing](https://youtu.be/yDPWhyUtyIM) (1:09).

**Every scanner declares the options it accepts**, and anything else under its block is rejected
before the scan runs, naming the key it could not honor. That includes the scanners that accept
nothing: an option a scanner does not read is an error, not a setting that quietly does nothing.

**A control declares its own settings too**, so a key directly under a control is one of exactly
three things: `enabled`, a scanner's block, or a setting the control takes. Anything else is
rejected, whatever shape its value has.

**Options for a non-default scanner that no block enables draw a warning.** Such a block is valid,
since a project may set a scanner's options that one component turns on, but where no block in the
descriptor says `enabled: true` the scanner never runs, and `draugr validate` and `draugr scan` name
the block. A block that says `enabled: false` is a decision and draws nothing, and neither does a
descriptor that sets `detect`, where the repositories' files decide which of these scanners run.

**`enabled` is `true` or `false`**, under a control and under a scanner. `yes`, `1` and a quoted
`"true"` are rejected.

```console
$ draugr validate draugr.saga.yaml
draugr: config.controls.sast: scanners are enabled under their own name, not in a list. Write `config.controls.sast.<scanner>.enabled: true` (it has gosec or semgrep)

run `draugr controls` to see what this build provides
```

The shapes that used to be accepted and do nothing: a list of scanner names, a scanner given a
value rather than a block (`gosec: true` enables nothing, because only a block is read), and a
misspelled setting. Each produced a descriptor that claimed a decision it was not making.

`licenses` takes settings of its own, `deny`, `warn` and
[`devDependencies`](#licenses-of-development-dependencies), and `sca` takes
[`devDependencies`](#development-dependencies),
[`providedDependencies`](#provided-dependencies), [`cpeMatches`](#cpe-matches) and
[`ownPackages`](#own-packages). `images` takes [`cpeMatches`](#cpe-matches). `secrets` takes
[`detectSecretsBaselines`](#detect-secrets-baselines). `sast`, `iac` and `sca` each take
[`nonShippingPaths`](#non-shipping-paths).

**Which scanners take options, and which take only `enabled`:**

| Scanner | Options |
|---|---|
| `mend-sca` | `productToken` (required), `project`, `resultTimeout`, `settings` |
| `mend-licenses` | the `mend-sca` options, plus `deny` and `warn` |
| `kube-bench-job` | `targets`, `benchmark`, `namespace`, `image`, `nodeSelector`, `timeout`, `context` |
| `kube-bench` | `targets`, `benchmark`, `version`, `context`, `configDir` |
| `trivy-license` | `deny`, `warn`, SPDX identifiers; `full`, read `LICENSE` files and source headers too |
| `draugr-tls` | `expiryErrorDays`, `expiryWarnDays` |
| `gosec` | `include`, `exclude`, rule IDs; `tags`, Go build tags |
| `trivy`, `trivy-fs` | `pkgTypes` (`os`, `library`), `dbRepository`, an internal mirror |
| `trivy-fs` | `filePatterns` (`analyzer:regex`), which `trivy-license` reads the same repositories with; `detectionPriority` (`precise`, `comprehensive`), where `comprehensive` also reads a `requirements.txt` range at its minimum and reports the Go standard library at the lowest toolchain a `go.mod` accepts, whatever toolchain its builds use, and a range finding whose advisory a lockfile in the same directory also reports is counted once, at the lockfile ([Version ranges](../../internal/scanners/trivy-fs.md#version-ranges)); `resolveMaven`, fetch pom dependencies from Maven Central, declares [`disclosure`](../../internal/scanners/trivy-fs.md#what-is-sent); `includeDevDeps`, deprecated for [`devDependencies`](#development-dependencies) |
| `grype`, `grype-fs` | `byCve`. Report under the CVE rather than the advisory ID, on by default |
| `trivy-config` | `checks`, paths to your own Rego; `namespaces`, the top-level package names to evaluate, derived from the checks' `package` lines when unset |
| `semgrep` | `config`, a registry ref, path or URL; `writeAccessInputs` (`lower`, the default, or `report`), whether a GitHub Actions shell injection whose step inserts only values people with write access set is ranked P4 ([Write access only](../concepts/prioritization.md#write-access-only)) |
| `gitleaks` | `config`, a rules file shared across repositories; `history`, scan commit history too, keeping findings whose path is inside the component's [`paths` and `ignore`](#scoping-a-repository) and reporting a secret still in the tree once, as the tree finding |
| `virustotal` | `requestsPerMinute` |
| `nuclei` | `intrusive`, run the templates that may write to the endpoint, declares [`mutate`](../../internal/scanners/nuclei.md#intrusive-templates); `rateLimit`, `concurrency`, `timeout`, `retries`, the scan's pace; `tags`, `excludeTags`, `templates`, which templates run; `interactsh`, the callback templates. [Options](../../internal/scanners/nuclei.md#options) |
| `draugr-headers`, `draugr-k8s-policies`, `urlhaus`, `retirejs`, `osv-scanner` (key `osvScanner`), `cosign`, `notation`, `kics` | `enabled` only |


[`examples/scanner-options.saga.yaml`](../../examples/scanner-options.saga.yaml) writes every
option every scanner takes, with a line on what each one decides. It is a reference rather than a
starting point; copy the two or three lines you need.

### Development dependencies

`config.controls.sca.devDependencies` decides whether a finding in a development dependency counts.
A development dependency is a package the manifest declares for development only, such as a test
runner, a build tool or a linter.

| Value | Each finding in a development dependency |
|---|---|
| `suppress`, the default | Stays in the report and in `report.json`, suppressed with the reason `development dependency`, and out of the counts and the gate |
| `report` | Is counted, with `dev` beside its package |

```yaml
config:
  controls:
    sca:
      devDependencies: report       # count findings in development dependencies
components:
  - name: build-tools
    controls:
      sca:
        devDependencies: suppress   # replaces the project's setting for this component
```

Trivy reads development dependencies on every run and marks each one, in npm, Yarn, pnpm, Bun, uv
and Poetry lockfiles. Grype marks none, so a Grype finding takes the mark from Trivy's finding about
the same package in the same file. A Grype finding with no matching Trivy finding carries no mark and
is counted, including every Grype finding when `trivyFs` is off.

A `pom.xml` dependency in `test` scope is a development dependency too. Draugr reads the scope from
the pom in the checkout and marks every finding about that dependency in that pom. Trivy's pom
parser leaves test-scoped dependencies out, so their findings come from `grypeFs`.

The suppression's `origin` is `setting` and its `source` is the key that decided, so the report
lists it apart from `config.exclude`. A setting sets aside only the copy of a flaw it applies to. A
package that is a development dependency in one lockfile and a runtime one in another is counted
for the runtime copy.

**`trivyFs.includeDevDeps` is deprecated.** It is read for one release where `devDependencies` is
not written beside it, `true` as `report` and `false` as `suppress`, and `draugr validate` and
`draugr scan` print a warning naming the key to write.

### Provided dependencies

`config.controls.sca.providedDependencies` decides whether a finding in a dependency the runtime
provides counts. A provided dependency is one a `pom.xml` declares in `provided` or `system` scope.
The application compiles against it and leaves it out of what it packages, and the server or
platform it is deployed into supplies the copy that runs.

| Value | Each finding in a provided dependency |
|---|---|
| `suppress`, the default | Stays in the report and in `report.json`, suppressed with the reason `provided by the runtime`, and out of the counts and the gate |
| `report` | Is counted, with `provided` beside its package |

Video: [Saga: provided dependencies, the server's libraries are not yours to ship](https://youtu.be/cXEF7r7ROzU) (1:31).

```yaml
config:
  controls:
    sca:
      providedDependencies: report       # count findings in provided dependencies
components:
  - name: batch
    controls:
      sca:
        providedDependencies: suppress   # replaces the project's setting for this component
```

Draugr reads the scope from the pom in the checkout and marks every finding about that dependency
in that pom, whichever scanner reported it. Trivy's pom parser leaves provided and system
dependencies out, so their findings come from `grypeFs`. A dependency with no scope of its own takes
the one the same pom's `dependencyManagement` gives it. A scope the pom leaves to a parent POM or an
imported BOM is not read, and the dependency is counted as one the application ships. An
`<optional>true</optional>` dependency is on the application's own classpath and is counted.

The suppression's `origin` is `setting` and its `source` is the key that decided, as for
development dependencies.

### CPE matches

A CPE is a product identifier, such as `cpe:2.3:a:ffmpeg:ffmpeg:0.0.1`.
`config.controls.sca.cpeMatches` and `config.controls.images.cpeMatches` each decide whether a
finding Grype matched only through a CPE counts in that control. For a package type with no
matcher of its own, such as Dart's `dart-pub` and CocoaPods' `pod`, Grype builds a CPE from the
package's name and version and matches it against advisories for the product of that name. A package
named like a product then takes that product's advisories, whatever it is. A project's own Dart
package named `ffmpeg` gets every FFmpeg advisory, and the `Flutter` pod a Flutter app holds at
version `1.0.0` gets the Flutter SDK's.

Video: [Saga CPE matches: a package named like a product gets its advisories](https://youtu.be/v8CRZxMkGRw) (1:57).

Grype's `apk` matcher also looks in the NVD by CPE, for a flaw Alpine's own data does not list. Such
a match on an Alpine package is either a wrong match or a real flaw Alpine has not assessed, and
Draugr cannot tell which, so `suppress` sets aside both and `report` counts both. The packages of a
Debian or RPM-based image are matched through their distribution's data and carry no mark.

The defaults differ, because the matches do. `sca` suppresses: its CPE-only matches come mostly from
a package type with no matcher, where a name gives a project's own package another product's
advisories. `images` reports: on an Alpine image most are real, 22 of 25 on one checked one by one,
four of them P1, and `suppress` would hide them with the 3 wrong ones.

| Value | Each finding matched only by CPE |
|---|---|
| `suppress`, the default for `sca` | Stays in the report and in `report.json`, suppressed with the reason `matched by CPE only`, and out of the counts and the gate |
| `report`, the default for `images` | Is counted, with `cpe` beside its package |

```yaml
config:
  controls:
    sca:
      cpeMatches: report       # count findings Grype matched only by CPE
    images:
      cpeMatches: suppress     # set aside an image's, real flaws Alpine has not assessed included
components:
  - name: mobile
    controls:
      sca:
        cpeMatches: suppress   # replaces the project's setting for this component
```

A finding is matched only by CPE when every match Grype made for it is a CPE match by its `apk`
matcher or its stock matcher, the one it uses for a package type with no matcher of its own. A
finding Grype matched in the package's own ecosystem, such as a Dart advisory for a `pubspec.lock`
package or an Alpine advisory for an `apk` package, is counted. A binary Grype identified by its
contents keeps its CPE matches, because the CPE is the only identifier it has. Any other package
type with a matcher of its own is matched by CPE only where Grype's configuration turns that on, and
its findings are counted.

The suppression's `origin` is `setting` and its `source` is the key that decided, as for
development dependencies.

### Own packages

`config.controls.sca.ownPackages` decides whether a finding about the project's own package counts.
The project's own package is a package the repository itself builds, such as a `package-lock.json`'s
root, a Cargo workspace member, a Dart package with `publish_to: none` or a pod taken from a local
`:path:`. Scanners read it as they read a dependency and match it against the advisories of a
published package with the same name: a workspace member named `telemetry` gets the advisories of
the crates.io crate `telemetry`.

| Value | Each finding about the project's own package |
|---|---|
| `suppress`, the default | Stays in the report and in `report.json`, suppressed with the reason `the project's own package`, and out of the counts and the gate |
| `report` | Is counted, with `own` beside its package |

Video: [Saga: findings that aren't yours, set aside by default](https://youtu.be/8URkw_rzoLg) (1:41).

```yaml
config:
  controls:
    sca:
      ownPackages: report       # count findings about the project's own package
components:
  - name: site
    controls:
      sca:
        ownPackages: suppress   # replaces the project's setting for this component
```

Draugr reads the project's own packages from the dependency file in the checkout and marks every
finding about one of them in that file, whichever scanner reported it:

| File | The project's own packages |
|---|---|
| `package-lock.json`, `npm-shrinkwrap.json` | The root, named by `packages[""]`, by the lockfile's top-level `name` and `version`, or by the `package.json` beside it, and each workspace member, an entry under `packages` keyed by a folder rather than a path under `node_modules` |
| `Cargo.lock` | Each `[[package]]` with no `source`: a workspace member, or a crate taken from a path |
| `pubspec.yaml` | The package it declares, where it says `publish_to: none` |
| `pubspec.lock` | Each package with `source: path`, taken from a folder of the project |
| `Podfile.lock` | Each pod under `EXTERNAL SOURCES` with a `:path:` |
| Any file Trivy reads, such as `go.mod` or `pom.xml` | Each package Trivy reports as `root` or `workspace`: a `go.mod`'s module, a `pom.xml`'s artifact |

A package that is also marked `dev`, `provided` or `cpe` is set aside under `ownPackages`, with the
reason `the project's own package`.

Set `report` where the repository holds a published package's source under its published name, such
as a fork of a crate taken by path through `[patch]`. An advisory against that version then describes
code in the checkout.

Grype gives a Cargo workspace member no package URL and Trivy gives it one. The two findings about the
same flaw are still counted as one, matched on the package's type, name and version, and with
`report` Grype's is listed beside Trivy's.

The suppression's `origin` is `setting` and its `source` is the key that decided, as for
development dependencies.

### Detect-secrets baselines

`config.controls.secrets.detectSecretsBaselines` decides whether findings on the hashes in a
detect-secrets baseline count. detect-secrets commits a `.secrets.baseline` file that lists what it
found, and each entry's `hashed_secret` field holds the SHA-1 of the value, not the value.
Gitleaks's `generic-api-key` rule matches that field, so each hash was reported as a credential to
rotate.

| Value | Findings on baseline hashes |
|---|---|
| `suppress`, the default | Stays in the report and in `report.json`, suppressed with the reason `a hash in a detect-secrets baseline`, and out of the counts and the gate |
| `report` | Is counted |

```yaml
config:
  controls:
    secrets:
      detectSecretsBaselines: report   # count findings on baseline hashes
components:
  - name: api
    controls:
      secrets:
        detectSecretsBaselines: suppress   # replaces the project's setting for this component
```

Set aside means only a `generic-api-key` finding on a line of a file named `.secrets.baseline` that
holds nothing but a `hashed_secret` field and exactly 40 lowercase hex characters. Everything else
still counts: other rules' findings in that file, the same field in any other file, the secrets in
the files the baseline lists, and findings from the repository's history.

One case is set aside wrongly: a real token of 40 lowercase hex characters written into a
`hashed_secret` field of a `.secrets.baseline` file. The format cannot tell it from a hash. Set
`report` if your baseline is edited by hand.

Each finding set aside carries a suppression with `origin: setting` and a `source` naming the key
that decided, `config.controls.secrets.detectSecretsBaselines` or a component's own.

### Non-shipping paths

`nonShippingPaths` decides whether a finding in a file under a directory of documentation, examples
or tests, or in a Go test file, counts. `sast`, `iac` and `sca` each take it under the control, and
each reads its own. `secrets` does not take it. Its findings are always labeled, listed and counted
as under `report`, because a credential committed in a test fixture is as live as one committed
beside the code if it is real. Their fix reads `rotate the credential if it is real`.

| Value | Each finding in a file under one of these directories |
|---|---|
| `report`, the default | Is counted, labeled with the kind of directory beside its location, and listed after the findings in shipped code, except that the console lists any finding that fails the gate first |
| `suppress` | Stays in the report and in `report.json`, suppressed with the reason `in docs, examples or tests`, and out of the counts and the gate |

Video: [Saga: what ships, development dependencies and test code](https://youtu.be/6T13kg9ezeA) (1:51).

```yaml
config:
  controls:
    iac:
      nonShippingPaths: suppress   # set aside findings in example manifests and test fixtures
components:
  - name: chart
    controls:
      iac:
        nonShippingPaths: report   # replaces the project's setting for this component
```

A directory is matched by its whole name at any depth, so `charts/app/tests/` matches and
`contest/` and `docsite/` do not. A file's own name is not matched, except a Go test file's. The kind
is the label:

| Directory | Label |
|---|---|
| `docs`, `doc` | `docs` |
| `examples`, `example` | `example` |
| `test`, `tests`, `testdata`, `__tests__`, `__fixtures__`, `spec`, `fixtures`, `test_fixtures` | `test` |

Names that also hold shipped code in some projects, such as `demo`, `samples`, `testing` and `e2e`,
are not on the list.

A Go file whose name ends in `_test.go`, such as `handler_test.go`, is labeled `test` wherever it
sits. The Go toolchain never builds one into the program, by the language's rule rather than by
convention. Other languages' test names, such as `test_app.py`, `app.test.js` or `app.spec.ts`, are
not matched, and none will be added on the same grounds: nothing in those languages enforces them,
so a file wearing one can still be imported by shipped code. Only the directory such a file sits in
can mark it.

A Go module whose every `.go` file ends in `_test.go`, such as an end-to-end suite with a `go.mod` of
its own, builds no program either, so a dependency finding in its `go.mod` or `go.sum` is labeled
`test` too. It is read from the module's files during the scan, never from its path, and nothing is
labeled where a file can't be read or the repository's `paths` or `ignore` could leave one out.

The path is read below the repository's [`paths`](#scoping-a-repository), so a component scoped to
`examples/demo` is shipped code, and only a directory beneath it is matched. A path that is itself
one of these directories, such as `docs` or `e2e/tests`, names that directory, and what it holds is
labeled: the root component `draugr init --per-deployable` writes lists `docs` beside the source no
deployable builds from, and its documentation stays documentation. For `sca` the location
is the dependency file, so a `tests/go.mod` for a module only the tests build is marked. A flaw
another manifest that ships also holds is counted under that manifest's copy.

In the console, the marked total is printed with the band counts, as `N findings in test files`
where every one is a test and `N findings in docs, examples or tests` otherwise, and the Fix first
heading says `shipped code first`. On a run the gate failed, the findings that fail it are listed
first, ahead of shipped code, and the heading says `gate failures first, then shipped code`. Where
every finding that fails it is marked, the run's last lines say so and name this setting for each
control that takes it, counting the findings it clears. Findings under `secrets`, which takes none, are
counted on a line of their own, with an exclusion as their only way out. `report.json` carries the label on each finding as `nonShipping`.

The suppression's `origin` is `setting` and its `source` is the key that decided, as for
development dependencies. [`draugr init`](cli.md#draugr-init-dir) proposes an `ignore` line for each of
these directories it finds, commented out. Uncommented, a line takes that directory out of the scan
for every control, `secrets` included.

### Reachability for Go

The `sca` control can also run [`govulncheck`](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck),
which asks a different question from the other scanners: not *which dependencies have known
vulnerabilities*, but *which of those vulnerabilities this code can actually reach*.

```yaml
config:
  reachability:
    analyzers: [govulncheck]   # `draugr tools install govulncheck`; Go only, and needs a Go toolchain
  controls:
    sca:
      enabled: true
```

**Beside `config.exploitability`, not in the `sca` scanner block**, and the placement is the point.
Every entry in a scanner block adds findings, so enabling one there means *check this too*. An
analyzer named here adds none: it ranks findings already found, **downward**, which can turn a
failing gate green. That is a decision about how findings are ranked, the same kind
`config.exploitability` makes in the opposite direction, and it belongs where whoever owns the gate
will see it in a diff.

Naming an analyzer in a scanner block is rejected at load, with the line to write instead.

It adds no findings of its own. Its verdicts are folded onto the findings the manifest scanner
already produced, so a Go vulnerability is still reported once, not once as `CVE-2022-32149` and
again as `GO-2022-1059`. A vulnerability only it reports is kept.

**What a verdict does.** A finding nothing can reach is ranked one severity level down when the analyzer says
it followed calls or data to get there, and the report says why. A verdict reached any other way is
reported and moves nothing;
[prioritization](../concepts/prioritization.md#reachability) has the methods and
what each one earns. The severity the scanner reported is unchanged either way: reachability feeds
the [priority](../concepts/prioritization.md) matrix, exactly as exploitability enrichment does in
the other direction, and where exploitability has already raised a finding that wins.

The report says what it decided, beside everything else that moved a ranking:

```console
SIGNALS
  reachability  govulncheck · 2 reachable, 6 unreachable
```

and every finding whose band moved says so, the way an escalated one does:

```console
  P2        medium    CVE-2020-14040  trivy  go.mod  golang.org/x/text v0.3.0 → v0.3.8
            ↓ unreachable · possibility to trigger an infinite loop · govulncheck, 2026-08-21
```

**It never suppresses.** An unreachable finding stays in the report at a lower band, because a
suppression records that a person decided and an inference is not a decision. A call graph does not
see reflection, dynamic dispatch or code generation, and the call that makes something reachable can
be written tomorrow. To excuse a finding, use [`config.exclude`](#configexclude) or a [VEX
document](#reading-a-suppliers-vex-componentsvex-configvexsources), both of which carry an author.

**Three verdicts, not two.** `reachable`, `unreachable`, and `unknown`, and the third is what keeps
the other two honest. A dependency used only from test files produces no `govulncheck` output at
all, so the absence of a verdict is not evidence of unreachability. `unreachable` is only claimed
for a module the run actually analyzed. Anything else is reported as `unknown`, and so is a module
your code uses where the advisory names no vulnerable function. `report.json` counts all three so you
can see how much of the answer is missing.

**Go programs in images are read too**, where the component declares `images` and the `images`
control is on. An image finding is `unreachable` where no program in the image contains the
vulnerable function. Reading them downloads the image layers that hold them:
[Go programs in images](../../internal/scanners/govulncheck.md#go-programs-in-images) has the limits.

The call path is in the SARIF and in `report.json`, ordered from your own code to the vulnerable
symbol. **Go only**, a reachability claim without its language is an overclaim.


### Dependency health (`config.dependencyHealth`)

A CVE in a package whose publisher has walked away is a different problem from the same CVE in one
that ships a fix next week, and no scanner reports the difference because it is not in the code.

Video: [Saga dependency health: deprecated and malicious packages, and what is sent to check](https://youtu.be/LwRIfm4V1Gc) (1:14).

```yaml
config:
  dependencyHealth:
    enabled: true
```

Off unless you switch it on. Unlike the other two enrichments, which read a local cache somebody
chose to fill, this one reaches [deps.dev](https://deps.dev) during the scan and sends it the name
and version of every package the run found: each package a finding names, and each package `trivy-fs`
or `grype-fs` listed in a dependency file, with or without a finding. Nothing else leaves the machine: no source,
no findings, no descriptor. The run lists the lookup among its [effects](report-schema.md#effects)
as a `disclosure`. Like a scanner's disclosure, it needs no `config.allowEffects`: `enabled: true` is
the decision.

**Two statements move a finding, and both name who made them.**

| Signal | What it means | What it does |
|---|---|---|
| Malicious | the package is in the [OSSF Malicious Packages Project](https://github.com/ossf/malicious-packages) | ranks it critical |
| Deprecated | the publisher marked this version as no longer supported | raises its severity one level |

Everything else the service reports is read and deliberately ignored. A newer version existing is
true of nearly every dependency, and a vulnerability it knows about is one your scanners already
found, so acting on either would count one problem twice or rank on nothing.

**Health scores never move a band.** Not a simplification, a finding: reported vulnerability counts
*rise* with OpenSSF Scorecard's aggregate score rather than falling, at an R² of 9% to 12%, and
Scorecard's `Maintained` check scores PyYAML zero because it reads a 90-day activity window and
PyYAML is stable rather than abandoned. Ranking a CVE up because a maintainer commits rarely would
be wrong in a way the people who depend on that package would notice first.

**A malicious package with no finding becomes one.** A package on the OSSF Malicious Packages list
that no scanner reported is a finding of its own under `sca`: rule `malicious-package`, scanner
`deps.dev`, at the file and line the package is declared on, ranked critical. It gates like any
other `sca` finding, and it can be excluded like one. Its action is
`Remove <package> <version>, flagged as malicious`, which is also the action for a scanner's finding
in a flagged package.

**Deprecation never gates on its own.** A dependency choice is not a defect, and a build that failed
because a maintainer walked away is one people learn to route around.

In the report, beside the other signals:

```console
P1  critical  NSWG-ECO-328 · Cross-Site Scripting (XSS)
    ↑ deprecated · component web · scanner trivy · jquery 1.8.3 → >=3.0.0
    web/package-lock.json:10
```

The publisher's own words travel in `report.json` and the SARIF, where there is room for a sentence.

When the lookup answers, `SIGNALS` lists `malicious` and `deprecated` with the findings each raised,
or `nothing raised`. When the lookup fails, both rows say `not read · deps.dev did not answer`, and
`results.sarif` records why under `consulted`, so a run that could not check never reads as one that
checked and found nothing. A lookup that answered for some packages lists what it raised and adds
`deps.dev did not answer for every package`. Under `--offline` both rows say
`not read · offline, so deps.dev was not asked`. The run carries on either way, since this signal
never gates.

```console
SIGNALS
  KEV           2 findings listed · 2 raised
  EPSS          2 findings raised
  malicious     nothing raised
  deprecated    12 findings raised
  reachability  govulncheck · 2 reachable, 3 unreachable
```

`report.json` records the lookup under [`consulted`](report-schema.md#what-the-run-carries).

**What it covers.** The language ecosystems deps.dev indexes: Cargo, Go, Maven, npm, NuGet, PyPI and
RubyGems. Operating-system packages from a container image are not among them, so on an image-heavy
project this speaks to the dependencies you chose rather than to the base you built on. Packages with
no finding come from `trivy-fs` and `grype-fs`. If `sca` runs neither, a malicious package that no
scanner reported is not reported.

**What it costs.** One request per hundred packages, cached for an hour. The hour is the API's own
`max-age`, so it is a term rather than a setting, and it is why this signal has no offline path: a
run with no network reports that it could not consult the data and ranks without it.


### CI (`config.ci`)

A run records who its CI system reports as having started the pipeline and who wrote the commit, as
a handle and the platform's stable id (see [the report's `ci` block](../guides/reports-and-publishers.md)).
Email addresses are personal data, so they are recorded only when asked for:

```yaml
config:
  ci:
    recordEmail: true
```

When off, no address is read. When on, a run records the addresses GitLab, Azure Pipelines and
Buildkite report for those two people, and on GitHub the commit author's address from the push event.
GitHub reports no address for whoever started the run.

### Running two scanners on one control

A flaw both of them find is **counted once**. Both findings stay in the report. Each keeps its own
rule id, severity and account, because the disagreement between two scanners is the reason to run
two, but only one is counted in the verdict, the priority bands and the fix-first list, and the row
you act on names the other tool:

```console
P2  medium  4.3  CVE-2026-27205  sca  trivy  app/requirements.txt
    flask 0.12.2: Flask: Information disclosure via improper caching of session data
    also found by grype (low 2.3)
```

Where the scanners disagree about how bad it is, the **stronger reading is the one counted** and
the row says what the other said. Where they agree, the rating is not repeated. Every scanner's own
rule id, severity and score are in `report.json` and the SARIF either way.

Video: [Saga: two scanners on one control, counted once](https://youtu.be/gQW5SR4wwDs) (0:59).

Findings are matched on **repository, package and vulnerability id**, not on the rule id, because
scanners spell an advisory differently. Grype reports `CVE-2020-14343-pyyaml` where Trivy reports
the bare CVE, since one advisory can affect several packages in a scan.

An image's operating system package is matched on its package URL as both scanners mean it. Grype
adds `upstream=`, naming the source package (`login` from `shadow`); an epoch is a qualifier in
Trivy's URL and a version prefix in Grype's; and Alpine's `distro` carries an `alpine-` prefix in
Grype's alone. None of the three makes two packages of one, and each finding keeps the URL its
scanner wrote.

A package one scanner wrote no URL for, such as a Cargo workspace member in Grype's report, is
matched on its type, name and version: Grype's `rust-crate` and Trivy's `cargo` are both
`pkg:cargo`. Where two different URLs fit, it is left unmatched rather than joined to a guess.

An infrastructure setting has no package or advisory to match on, and KICS and Trivy name their
checks in ids that share nothing. Turned on with `iac: { kics: { enabled: true } }`, KICS runs
beside `trivy-config`, and a KICS finding is matched to Trivy's where four things hold: KICS's
query is one Draugr lists as testing the same setting as that Trivy check, both are in the same
file of the same repository, KICS's line falls inside the lines Trivy reported, such as one
container's, or anywhere in a Dockerfile for a check about the whole file, and the two do not name
different resources. Where both name the Kubernetes resource, or both name the container, the names
must be the same. Where either side names nothing, the line decides alone. A finding either side
could match twice is left unmatched and counted.
[`kics`](../../internal/scanners/kics.md#counted-once) lists the pairs.

**An exclusion covers every scanner's copy, in the files it names.** What the entry lists decides how
far it reaches:

| The entry lists | It sets aside |
|---|---|
| `rules` only | the flaw in every file, whichever scanner found it. `CVE-2020-14343` covers Trivy's finding and Grype's |
| `paths`, with or without `rules` | findings in files the paths match, whichever scanner found them. The same flaw in any other file still counts |

So with `paths: [examples/]`, a vulnerable package locked in `examples/package-lock.json` and in the
root `package-lock.json` is set aside in the first and still fails the gate in the second. To set
both aside, add the other file to `paths`. The copies that still count are one finding.

A [supplier's VEX statement](../guides/vex.md) names a package rather than a file, so it covers every
file. An exclusion with `paths` and a `vex:` block still covers only the files its `paths` match.

An entry in a scanner's own ignore file, such as `.trivyignore.yaml`, sets aside the other scanners'
copies too. Where that scanner still reports the flaw in another file, only the copies in the files it
set aside are.

```bash
draugr controls --options   # the authoritative list, read from the same schemas the gate enforces
```

**Your editor knows these too.** The published schema names each control's scanners and the
options each accepts, so completion and hover docs work inside a control block, and a scanner or
option that does not exist is flagged as you type. It is generated from the same registry the gate
consults, so the three answers cannot disagree.

**No scanner option filters findings**, and that is a rule rather than an omission. Trivy's
`--severity` and `--ignorefile`, gosec's `-severity` and `-confidence`, each drops findings inside
the tool, where Draugr never sees them. A finding Draugr never saw cannot be reported as suppressed,
cannot carry the reason someone gave for accepting it, and cannot be told apart from one that was
never made. Use [`config.exclude`](#configexclude) for a finding you have judged, which keeps it in
the report marked suppressed, and the gate thresholds for what should fail a build. Scanner options
decide **what gets looked at**; the gate decides what the answer means.

Paths in options, `gitleaks.config`, `semgrep.config`, `trivyConfig.checks`, `nuclei.templates`, resolve relative to **where Draugr
runs**, not to the repository being scanned. Repository scanners work in a temporary clone, and a
path resolving inside it would point at somewhere your file is not.

Scanners in the last row run with the arguments Draugr chooses. Where a control has more than one
scanner, the choice you make is **which one serves it**, and that choice is the one that matters
most, because it is what lets a descriptor outlive any particular tool.

> Implemented today: **`images`** (Trivy), **`sca`** (Trivy fs), **`licenses`** (Trivy),
> **`secrets`** (Gitleaks), **`sast`** (Semgrep; opt-in gosec), **`iac`** (Trivy config),
> **`kubernetes`** (native CIS checks; opt-in kube-bench), **`headers`** (native HTTP-header
> checks, including a graded CSP), **`dast`** (Nuclei), **`tls`** (native TLS/certificate
> probe), and **`threats`** (abuse.ch URLhaus reputation. Needs a free key, and discloses your
> hostnames to a third party). `sbom` ships as evidence under `config.sbom` rather than as a
> control.
>
> **`draugr controls` is the authoritative list**. It asks the same registry the validator and the
> JSON Schema do, so it cannot be out of date with the binary you are running. This one is prose,
> and prose drifts.

## `config.publishers`

Declare where a run's results go, and what each destination is given. A **publisher** is a
destination (a Publisher); a **report** is one rendered format
(a [Reporter](../contributing/plugin-api.md#reporter)).

```yaml
config:
  publishers:
    - kind: file           # the artifacts, complete
      dir: ./out           # → ./out/results.sarif, ./out/report.html
      reports:
        - format: sarif    # any scan --format: console, markdown, html, junit, json, sarif
        - format: html
    - kind: github-pr-comment
      reports:
        - format: markdown
          minPriority: P2  # narrow the comment, not the artifact on disk
```

**A destination that can deliver only one thing renders it for itself:**

```yaml
config:
  publishers:
    - kind: github         # complete. The SARIF is not a choice anybody makes.
    - kind: draugr-api     # the same: the run report and the evidence are its business
```

`reports` narrows those, and is required for `file`, which has no format of its own. Each distinct
report is rendered once, however many destinations ask for it.

### Publisher fields

A field not listed for a publisher is refused, by `draugr validate` and by the schema. `reports` may
name only the formats in the last column.

| publisher | fields | reports |
|---|---|---|
| `azure-pr-comment` | `org`, `project`, `repo`, `pr`, `marker`, `tokenEnv` | `markdown`, `template` |
| `azure-work-item` | `org`, `project`, `tokenEnv`, `label`, `branches`, `select`, `split`, `minPriority`, `children`, `maxChildren`, `labelBy`, `item` | none |
| `draugr-api` | `url`, `tokenEnv` | `json`, `sarif` |
| `file` | `dir` (required) | any format, one or more required |
| `github` | `repo`, `commit`, `ref`, `tokenEnv` | `sarif` |
| `github-issue` | `repo`, `tokenEnv`, `label`, `branches`, `select`, `split`, `minPriority`, `children`, `maxChildren`, `labelBy`, `item` | none |
| `github-pr-comment` | `repo`, `pr`, `marker`, `tokenEnv` | `markdown`, `template` |
| `gitlab-issue` | `repo`, `tokenEnv`, `label`, `branches`, `select`, `split`, `minPriority`, `children`, `maxChildren`, `labelBy`, `item` | none |
| `gitlab-mr-comment` | `repo`, `pr`, `marker`, `tokenEnv` | `markdown`, `template` |

**`tokenEnv`** names the environment variable holding the publisher's token, in place of the kind's
own: `$GITHUB_TOKEN` for the `github` kinds, `$GITLAB_TOKEN` for the `gitlab` kinds,
`$SYSTEM_ACCESSTOKEN` for the `azure` kinds and `$DRAUGR_API_TOKEN` for `draugr-api`. Any other name
must be listed in `$DRAUGR_TOKEN_ENVS`, comma-separated and set by the pipeline, or the publisher
fails before it sends anything. The [environment reference](cli.md#environment) says why the
pipeline decides.

For local artifacts and no destination at all, `-o <dir>` writes `report.json` and `results.sarif`.
`--report <format>` writes the formats it names instead of those two.

The **`template`** format renders a [Go `text/template`](https://pkg.go.dev/text/template) against a
stable view of the scan, `.Release`, `.Verdict`, `.Pass`, `.Priorities.{P1..P4}`, `.Controls`, and
`.Findings` (each with `.Priority .Level .Score .Control .Tool .RuleID .Message .Location`). Use it
for a bespoke summary line, a Slack payload, or any custom text without writing code.

Reports are delivered regardless of the gate verdict, so you get evidence on a FAIL too. This is
independent of `scan --format` (stdout) and `scan -o` (which always writes `report.json` +
`results.sarif`). Use `config.publishers` when you want a declarative, multi-format,
multi-destination setup in the Saga itself.

Built-in publishers: **`file`** and **`github`** (uploads the `sarif` report to code scanning):

```yaml
config:
  publishers:
    - kind: github         # repo/commit/ref default to the GitHub Actions env
      # repo: owner/name   # optional overrides ($GITHUB_REPOSITORY / $GITHUB_SHA / $GITHUB_REF)
      # ref: refs/heads/main
      # tokenEnv: GITHUB_TOKEN   # the token is read from this env var, never the Saga
```

**`minPriority`** narrows one report to findings at or above a priority band (`P1`–`P4`), leaving
every other report complete, the files `-o` writes included. It exists for the SARIF that becomes review comments: a reviewer shown
every finding in the repository reads none of them, while the JSON beside it is evidence and
evidence is not something to trim.

Narrowing an artifact is otherwise refused, and for a good reason, a file that claims to be the scan
and is not misleads whatever reads it, most sharply `draugr diff`, which reads a missing finding as
a fixed one. What makes this different is that it is **declared**: written in the descriptor, and
recorded inside the SARIF it produced, so a consumer can tell a narrowed file from a whole one. Only
SARIF names the band; a narrowed `report.json` lists fewer `findings` than its `priorities` count.
`--min-priority` on the command line leaves the SARIF complete; `--artifact-min-priority` is the flag
that narrows it, and it records the band the same way.

The `github` publisher renders the `sarif` report for itself, so `kind: github` is the whole of
it. It never stores a secret in
the descriptor. The token comes from an environment variable. Code scanning is free for public
repos; private repos need GitHub Advanced Security.

The **`github-pr-comment`** publisher posts the `markdown` report as a **sticky** pull-request
comment (updated in place on each push). It renders the `markdown` report for itself; `repo`
and the PR number default from the GitHub Actions environment; the token comes from `$GITHUB_TOKEN`
(or `tokenEnv`). It no-ops off a pull request. It's most useful with
[`draugr diff --publish`](cli.md#draugr-diff-basesarif-headsarif), which posts a PR **security
delta** (new / fixed findings) as that comment.

The **`azure-pr-comment`** publisher is its Azure DevOps counterpart, with the same sticky behavior.
`org`, `project`, `repo` and the PR number default from the Azure Pipelines environment, so `kind:
azure-pr-comment` on its own is usually the whole configuration. The token comes from
`$SYSTEM_ACCESSTOKEN` (or `tokenEnv`), which a pipeline must map into the step explicitly. See
[reports & publishers](../guides/reports-and-publishers.md#azure-devops) for that and for the
repository permission the build identity needs.

**`org`** is the collection URL every request is sent to, with the token. It is used where its
origin is that of `$SYSTEM_TEAMFOUNDATIONCOLLECTIONURI`, or Azure DevOps Services
(`https://dev.azure.com`, `https://<organization>.visualstudio.com`). Any other origin is refused
before anything is sent. For Azure DevOps Server outside Azure Pipelines, set
`$SYSTEM_TEAMFOUNDATIONCOLLECTIONURI` to the collection's URL.

The **`gitlab-mr-comment`** publisher is the GitLab counterpart, with the same sticky behavior. The
project and the merge-request IID default from the GitLab CI environment, so `kind:
gitlab-mr-comment` on its own is usually the whole configuration; `repo` accepts a numeric project
id, quoted as `repo: "12345"`, or a full path, groups included. The token comes from `$GITLAB_TOKEN` (or `tokenEnv`) and must
carry **`api`** scope. `CI_JOB_TOKEN` is read-only on the notes API and cannot post, which is worth
knowing before reaching for the variable GitLab already provides. See [reports &
publishers](../guides/reports-and-publishers.md#gitlab).

The **`github-issue`** publisher keeps a GitHub issue open while the gate fails. A run on a tracked
branch opens the issue, rewrites its body when the findings change, and closes it with a comment
when the gate passes. A pull-request run changes nothing. The body lists the actions that clear the
findings and the findings under each. See [reports &
publishers](../guides/reports-and-publishers.md#github-issues) for the lifecycle.

```yaml
config:
  publishers:
    - kind: github-issue
      select:                        # the whole run when unset
        labels: { team: payments }
      split: component               # none (default) | control | component
      minPriority: P2
      children: actions              # none (default) | actions | controls
      maxChildren: 20                # 100 when unset
      label: draugr                  # the default
      labelBy: [priority, control]   # [priority] when unset; [] keeps none
      branches: [main, "release/*"]  # the default branch when unset
      item:
        labels: [triage]
        assignees: [octocat]
        milestone: Q4 hardening
        type: Bug
```

| Field | Default | Meaning |
|---|---|---|
| `select` | the whole run | the findings and errors this entry's issues cover. `components`, `labels` and `controls` mean what `--components`, `--labels` and `--controls` mean. A list matches any of its values, every label must match, and the keys together must all match. |
| `split` | `none` | `control` or `component`: one issue per control or per component within what `select` covers. An issue closes when its own part passes. |
| `minPriority` | every band | `P1` to `P4`. An issue opens only while it holds a failing finding at or above this band, and its body lists only those. The body's count of failing findings stays complete. |
| `children` | `none` | `actions` or `controls`: each issue becomes a parent with a child per action, or per control holding that control's actions. `controls` is refused with `split: control`. |
| `maxChildren` | `100` | `1` to `100`. The most children open under one parent; the actions without one are listed in the parent. Set only with `children`. |
| `label` | `draugr` | the label that finds this entry's issues, applied to each. Created when it does not exist. A comma is refused, and on Azure DevOps a semicolon. |
| `labelBy` | `[priority]` | the facts kept on each issue as labels, from `priority`, `control`, `exposure`, `criticality` and `incomplete`. `[]` keeps none. |
| `branches` | the default branch | branch names or globs, `*` matching any characters. A run on any other branch changes nothing. |
| `item.labels` | none | labels applied beside `label` when an issue is created. A later run adds back one that was removed. |
| `item.assignees` | none | logins on GitHub, or usernames of project members on GitLab, assigned when an issue is created. |
| `item.milestone` | none | a milestone's title, open or closed, set when an issue is created. |
| `item.type` | none | set when an issue is created: on GitHub an issue type the organization defines, on GitLab `issue`, `incident` or `task`, where `incident` needs the Reporter role and `task` is refused with `children`, and on Azure DevOps a work item type, the Task category's default when unset, or the Requirement category's for a parent. A child takes no type on GitHub, is a task on GitLab and the Task category's default on Azure DevOps. |
| `item.confidential` | `true` | whether a new issue is visible only to project members. `gitlab-issue` only. |
| `item.tags` | none | tags applied beside `label` when a work item is created. A later run adds back one that was removed. `azure-work-item` only. |
| `item.assignedTo` | none | an email address, or a display name the organization resolves to one person. `azure-work-item` only. |
| `item.areaPath`, `item.iterationPath` | the project's defaults | where a new work item is placed, as in `Payments\Platform`. `azure-work-item` only. |
| `item.priority` | the process default | `1` to `4`. `azure-work-item` only. |
| `item.fields` | none | other fields set on a new work item, by reference name, and never on a child. A field the publisher writes, or one another `item` key sets, is refused. `azure-work-item` only. |

Each fact in `labelBy` is a label named `draugr:<fact>:<value>`:

| Fact | Label | On the issue while |
|---|---|---|
| `priority` | `draugr:priority:P1` | the band is the highest among the findings the issue lists |
| `control` | `draugr:control:sca` | the issue lists a finding of the control |
| `exposure` | `draugr:exposure:public` | the issue lists a finding on a component declaring the exposure |
| `criticality` | `draugr:criticality:critical` | the issue lists a finding on a component declaring the criticality |
| `incomplete` | `draugr:incomplete` | a scan error stops a control the issue covers |

Every run adds the fact labels that apply and removes the ones that no longer do, writing only when
they change, so a fact label removed by hand comes back and one added by hand is removed. A `label`
or `item.labels` value named like a fact label is refused.

The title names what tells an issue apart, then the project: the split part, the `select`, and the
run's `--components`, `--labels` or `--controls`, as in `sca fails the Draugr gate · team=payments ·
shop`. An issue with none of them is `shop fails the Draugr gate`.

With `children`, a child's title is its priority, then the action's title or the control's name, as
in `P1 · Upgrade jinja2 2.10`, and its body is the action's findings or the control's actions. The
parent opens with how many actions have a child, then lists the actions that have none. Children are
created highest priority first, up to `maxChildren` open under one parent and within the run's [wait
budget](../guides/reports-and-publishers.md#when-a-forge-is-having-a-bad-minute); the next run
creates the rest. A child closes when the run no longer reports its action or control, when the
parent's part passes, or when `children` changes. A child is a sub-issue on GitHub, which needs
GitHub.com or GitHub Enterprise Server 3.18 or later, a task given its parent through the GraphQL
API on GitLab, and a child work item on Azure DevOps.

After an issue is created it belongs to whoever triages it: a reassignment, a moved milestone or an
edited title survives the next run, and a child's edited title survives until its priority changes. Each issue carries a hidden marker naming the project, the run's
scope, `select` and the split part, and a run acts only on the issues whose marker matches it, so a
run narrowed with `--controls` never closes an issue a full run opened. The descriptor must set
`project`.

In GitHub Actions the repository and `$GITHUB_TOKEN` (or `tokenEnv`) come from the environment, and
the workflow grants `permissions: issues: write`. A fine-grained token needs *Issues: write*. Without
push access GitHub drops labels, assignees, milestone and type from a new issue without an error,
so the publisher compares the created issue with the request and fails naming what was dropped.
With push access GitHub refuses a value it cannot apply, such as a login that cannot be assigned,
and the publish fails naming it.

**An issue on a public repository is readable by anyone**, and the body lists findings with their
files and lines. Listing the same repository's code-scanning alerts takes write access. For a public
repository, upload findings to code scanning with the `github` publisher instead.

The **`gitlab-issue`** publisher keeps a GitLab issue open on the same terms and reads the same
fields. The project and the API root come from the GitLab CI environment, and `repo` accepts a
numeric project id, quoted as `repo: "12345"`, or a full path. The token comes from `$GITLAB_TOKEN` (or `tokenEnv`): a
fine-grained token with *Work Item: Create, Read and Update*, *Label: Read* and *Member: Read*, or
one with the `api` scope, of a user with the Planner role or higher. `CI_JOB_TOKEN` cannot write
issues. A new issue is confidential unless `item.confidential` is `false`. GitLab records no close
reason, so the comment posted before the close is the only record of why. GitLab Free keeps one
assignee, and the publish fails naming any assignee GitLab dropped.

```yaml
config:
  publishers:
    - kind: gitlab-issue
      item:
        assignees: [alex]      # a project member's username
        type: incident         # issue (default) | incident | task
        confidential: false    # true when unset
```

The **`azure-work-item`** publisher keeps an Azure Boards work item open on the same terms and
reads the same fields, with Azure's in `item` in place of labels, assignees and milestone. `org` and
`project` default from the Azure Pipelines environment, and `org` is held to the rule above. The token comes from `$SYSTEM_ACCESSTOKEN`
(or `tokenEnv`), mapped into the step; the build identity needs *View* and *Edit work items in this
node* on the area path, and *Create tag definition* for a tag new to the organization. The
description is Markdown; Azure DevOps Services is supported, and Server is untested. A work item
closes to the state in the Completed category of its type, after a comment saying why. Azure
Pipelines names no default branch, so unless `branches` is set the publisher reads it from the
repository, which needs *Read* on it. See [reports &
publishers](../guides/reports-and-publishers.md#azure-work-items).

```yaml
config:
  publishers:
    - kind: azure-work-item
      item:
        tags: [security]
        assignedTo: alex@example.com
        areaPath: Payments\Platform
        priority: 1                     # 1 to 4
        type: Bug                       # the Task category's default when unset
        fields:
          Custom.Team: Payments
```

When an entry sets `select`, `draugr doctor` lists the components no issue entry covers under
`UNTRACKED`.

The **`draugr-api`** publisher posts the run to any server implementing Draugr's run-ingest API.
[Draugr Server](https://draugr.dev) is one, hosted, or installed where you want it, the same
artifact either way, and the calls are documented in [reports &
publishers](../guides/reports-and-publishers.md#the-calls) so anything else can be another.

```yaml
config:
  publishers:
    - kind: draugr-api
      # url: https://draugr.acme.example   # only on $DRAUGR_API_URL's origin, or one
      #                                    # $DRAUGR_API_ORIGINS lists
```

It renders the run report and its evidence for itself. The token comes from `$DRAUGR_API_TOKEN` (or
`tokenEnv`) and never from the descriptor, which is a file people commit.

A server that judges an organization's policy is also asked about the descriptor before the scan
starts, with the same endpoint and token, and its verdict can refuse the run or fail its gate. See
[the organization's policy](cli.md#the-organizations-policy).

**The environment chooses the server.** The token goes to the first of:

1. `$DRAUGR_API_URL`.
2. `publish.apiUrl` in `~/.draugr/config.yaml`, or in the file `--config` or `$DRAUGR_CONFIG` names.

`url:` is used only on that server's [origin](cli.md#environment), or one `$DRAUGR_API_ORIGINS`
lists (comma-separated). A `url:` on any other origin fails the scan before any scanner runs,
naming the two values that disagree. With a token set and no `$DRAUGR_API_URL`, a `url:` the list
does not name is refused the same way, and the error names `$DRAUGR_API_URL`. `publish.apiUrl` in
the `./draugr.config.yaml` beside the descriptor is held to the same rule, and is ignored while
`$DRAUGR_API_URL` is set or the descriptor has a `url:`.

In practice, put the endpoint in the runner's `~/.draugr/config.yaml` or `$DRAUGR_API_URL`, and
write `url:` in a descriptor only to choose a path on that server, or a second server the pipeline
lists in `$DRAUGR_API_ORIGINS`.

`report.json` travels in the request; **`results.sarif` does not travel through the API at all**.
The server answers with a URL and the publisher uploads the evidence directly to storage. At roughly
2.5 KB of SARIF per finding, a descriptor covering twenty images is around 20 MB before anything
unusual happens, and a request body is the wrong place for it.

Two things follow that are worth knowing when reading a build log:

- **A re-run that produced the same findings uploads nothing.** The server addresses evidence by its
  content, so it can say it already holds it.
- **Each scan is a run of its own, and a request sent again is not.** The `Idempotency-Key` is the CI
  run or job id with a digest of the report, or the digest alone outside CI. Two jobs of one pipeline
  run each leave a run, and so does a job you re-run.

With neither the URL nor the token set, the publisher **skips**, so the same descriptor a pipeline
uses still runs on a developer's machine. Setting one without the other is an error: a scan that
silently did not publish is one somebody believes was published.

## Provenance signers (`controls.provenance`)

```yaml
config:
  controls:
    provenance:
      enabled: true
      unmatched: observe          # observe (default) | warn | fail
      trustRoot: .draugr/sigstore-root.json   # optional, for a runner with no egress
      signers:
        - name: our-ci            # required. How an image's signedBy refers to it
          images: ["ghcr.io/acme/*"]          # what this signer covers; * spans any characters
          github:                             # a GitHub Actions signer, written as its parts
            repository: acme/ci-workflows
            workflow: .github/workflows/build-image.yml
            ref: refs/tags/v3
        - name: chainguard
          images: ["cgr.dev/chainguard/*"]
          keyless:                            # the general form, one field per cosign flag
            issuer: https://token.actions.githubusercontent.com
            identityRegexp: ^https://github\.com/chainguard-images/images/.*$
        - name: acme-pki
          images: ["acme.azurecr.io/*"]
          x509:                               # a Notary Project signature, checked with notation
            trustStore: .draugr/truststore/acme-ca.pem
            subject: "C=US, ST=WA, O=Acme, CN=Acme Release Signing"
```

Checks that each image is signed by the identity declared for it.

A signer declares exactly one of `keyless`, `github` and `x509`, because a signature is checked one
way. `keyless` takes an `issuer` and one of `identity` or `identityRegexp`; `github` takes the three
parts and expands to the same thing, which `draugr validate` prints; `x509` takes a PEM file of
root certificates and the subject the signing certificate must carry.

**Which verifier runs follows from that.** `keyless` and `github` go to `cosign`, `x509` goes to
`notation`, and an image no signer covers goes to `cosign`, which is the only one that can read
back a signer nobody named. A project signing some images with Sigstore and others with a
certificate declares both kinds and needs no flag.

**An identity is not optional.** A signer with none would accept a signature from anybody, which
is the failure this control exists to catch, and it is refused rather than treated as a default.

**Which signer covers an image:** the one its `signedBy` names, or the one whose `images` patterns
match. Two signers matching one image is refused; narrow the patterns, or name one with `signedBy`.
An image no signer covers is observed, and `unmatched` decides what that absence is worth. Under
`warn` or `fail` that holds for a signed image as much as an unsigned one: a signature from an
identity no signer names is not coverage.

A component's signers are **added to** the project's rather than replacing them, the same way the
license policy is unioned. A component that replaced the list could stop checking most of what it
runs while still reading as a policy.

`builtBy` is not consulted here. `draugr survey` records images with no `builtBy`, which resolves
to `self`, so keying on it would expect the organization's own signer on every sidecar in a
surveyed namespace.

**An image declared with a separate `digest:`** is matched against a signer's `images` both as
written and as `<repository>@<digest>`, the form `draugr survey provenance` writes, so a pattern
naming the digest covers it. Two signers matching it under either name is still two signers.

See the [how-to](../guides/provenance.md) for finding the identity your builds already sign with.

## License policy (`controls.licenses`)

```yaml
config:
  controls:
    licenses:
      enabled: true
      deny: ["AGPL-3.0-only", "GPL-3.0-only"]   # → error, whatever category Trivy assigned
      warn: ["MPL-2.0"]                          # → warning

components:
  - name: shipped-cli          # distributed to customers, so stricter
    controls:
      licenses:
        deny: ["LGPL-3.0-only"]
```

Reports dependency licenses that carry an obligation. Requires Trivy.

Video: [Saga policies: which licenses you ship, and who may sign what you run](https://youtu.be/7LmQaezchZw) (1:55).

> **Not legal advice.** License interpretation depends on facts Draugr can't know, whether you
> distribute, how you link, which jurisdiction applies. Findings are a starting point for a
> conversation, not a determination. See
> [scope and disclaimer](../trust-and-operations/disclaimer.md).

**It reports problems, not inventory.** By default the level follows Trivy's own classification:

| Trivy category | Level | |
|---|---|---|
| `forbidden` | error | generally incompatible with shipping proprietary software |
| `restricted` | warning | copyleft, GPL, LGPL |
| `reciprocal` | note | file-level copyleft, MPL, EPL |
| `unknown` | note | Trivy couldn't identify it |
| `notice`, `permissive`, `unencumbered` | *not reported* | |

A file Trivy names `Copyright` isn't reported. Trivy gives that name to a file holding a © sign or
a field called Copyright, with no license in it. So the `licenses` control doesn't find code that
carries a copyright notice and no license; a file holding only "All rights reserved" gives Trivy
0.76.1 nothing to report either.

Permissive licenses aren't findings, they're inventory. Every dependency has one, and listing them
buries the few that matter under dozens that don't. On Draugr's own repository that's 77 licenses,
of which zero carry an obligation. The inventory question is what [`config.sbom`](#sbom-generation)
answers, with a license per package.

`restricted` is a **warning** rather than an error because whether copyleft matters depends on
whether you distribute, which the Saga doesn't say. If you ship binaries to customers, raise it:
`deny: ["GPL-3.0-only"]`.

**`deny` and `warn` name SPDX ids and beat the category**, because whether a license is acceptable
depends on what you do with your software. Trivy can't know that; you always do.

Trivy names a license file or a source header for the GNU licenses by the bare id SPDX deprecated,
such as `GPL-3.0`, which does not say whether the grant is for that version only or for any later
one. So a bare id matches an entry for either form: `deny: ["GPL-3.0-only"]` denies a file Trivy
calls `GPL-3.0`, and so does `deny: ["GPL-3.0-or-later"]`. An entry naming the bare id matches both
forms. `-only` and `-or-later` don't match each other, and every other id matches only itself.

**Gate it separately from vulnerabilities** with [`config.gate`](#configgate). License policy is
usually owned by different people than security policy:

```yaml
config:
  gate:
    failOn: high           # this descriptor gates on severity…
    controls:
      licenses: error      # …and a denied license fails the build on its own threshold
```

### How project and component settings combine

This differs from every other controller, deliberately, and it's the one thing worth reading
twice.

Elsewhere, a component's block **deep-merges over** the project's and the component wins, so a
component setting a list *replaces* the project's list. For `deny` and `warn`, the two **union**
instead. A component can add restrictions; it cannot remove them:

```yaml
config:
  controls:
    licenses:
      deny: ["GPL-3.0-only", "AGPL-3.0-only"]   # the organization's policy

components:
  - name: web
    controls:
      licenses:
        deny: ["Sleepycat"]      # web denies all three, not just Sleepycat
```

Under the usual rule, `web` would have silently dropped both organization-wide denials, a component
opting out of company license policy, invisible in review. That's the failure a license gate exists
to prevent, so **components can only tighten**.

There is exactly one way to loosen, and it requires a reason:

```yaml
config:
  exclude:
    - rules: ["license/GPL-2.0-only/*"]
      reason: "Legal reviewed 2026-07; we link dynamically and don't distribute."
```

Which is the point. An exemption you have to justify, that stays in the report marked and auditable,
is a different thing from a list entry nobody has to explain.

### Licenses of development dependencies

`config.controls.licenses.devDependencies` decides whether a license finding in a development
dependency counts. It is the licenses control's own key, separate from
[`config.controls.sca.devDependencies`](#development-dependencies), so a component can count the
flaws in its test runner and set aside that runner's license.

| Value | Each license finding in a development dependency |
|---|---|
| `suppress`, the default | Stays in the report and in `report.json`, suppressed with the reason `development dependency`, and out of the counts and the gate |
| `report` | Is counted, with `dev` beside it |

Video: [Saga: licenses of the tools you never ship](https://youtu.be/_RtmGg1gzt8) (1:18).

```yaml
config:
  controls:
    licenses:
      devDependencies: report       # count licenses in development dependencies
components:
  - name: build-tools
    controls:
      licenses:
        devDependencies: suppress   # replaces the project's setting for this component
```

`trivy-license` reads development dependencies on every run, so a lockfile that holds nothing else
is read rather than listed as unread. A license finding carries the mark when every package of its
name in that lockfile is a development dependency. A license names no version, so a package
declared once for development and once for runtime is counted.

### Rule ids

`license/<spdx-id>/<package>`, e.g. `license/GPL-3.0-only/github.com/somelib/thing`. License
first so the common exemption is `license/GPL-3.0-only/*`; the full id when you mean one
dependency. Package names contain slashes, which is why `rules` patterns match `*` across
separators.

Findings resolve onto the line where the dependency is declared, so they land on the right row in
your editor. `go.mod` and `requirements.txt` resolve cleanly; nested lockfiles may not, and a
finding whose line can't be determined still points at the file.

## `config.allowEffects`

Scanner effects this project accepts. A scanner that does more to a target than read it declares
an effect; the kinds that require consent (`mutate`, `privilege`) will not run unless listed here.

| Kind | |
|---|---|
| `mutate` | creates or changes something that outlives the scan. **needs consent** |
| `privilege` | needs access beyond what reading the target requires. **needs consent** |
| `network` | sends traffic to the target rather than reading an artifact |
| `disclosure` | sends information about the target to a third party |

Video: [Saga allowEffects: what a scan may do to your systems, and who agreed to it](https://youtu.be/YNRySe3P_lw) (1:04).

`network` and `disclosure` are recorded but not gated. The controls that do them exist to do
them, and a prompt for the thing the control is *for* becomes a keystroke people learn to skip.
Both carry an obligation stated rather than enforced: that you are entitled to probe the host, and
that you are content for the third party to know what was sent. What was sent is in the effect's
detail line, because "a hostname" and "your source code" are not the same decision.

```yaml
config:
  allowEffects: [mutate]
```

In the descriptor rather than only a flag because it is a decision about what may be done to your
systems: reviewed in a pull request, and applied identically by every pipeline instead of
remembered by whoever wrote the workflow. `--allow-effects` does the same for a single run.

## `config.gate`

```yaml
config:
  gate:
    controls:
      licenses: P2         # this control fails on a P2…
      sast: P4             # …this one fails on anything at all
```

`controls` refines the gate, **in the gate's own vocabulary**. A descriptor that writes no `failOn`
still has one, the default `P1`, so the thresholds above are bands. Writing a severity under a band
gate is refused rather than compared against something it does not measure:

```console
draugr: config.gate.controls["licenses"] is "high" and the gate it refines is the band P1, which
asks the other question. Write `failOn: high` to judge this run on severity, or write these
thresholds as bands (P1, P2, P3, P4)
```

The severity form is the same shape with `failOn` written out:

```yaml
config:
  gate:
    failOn: high           # gate on severity rather than on the band
    controls:
      licenses: critical   # this control fails only on a critical…
      sast: low            # …this one fails on anything at all
```

Severity values are `critical`, `high`, `medium`, `low`. The SARIF levels `error`, `warning` and
`note` are still accepted and mean `high`, `medium` and `low`.

[`--fail-on`](cli.md#draugr-scan-sagayaml--dir) replaces `failOn` for one run, in either
vocabulary. The thresholds under `controls` keep applying under it, so the flag must use their
vocabulary. A flag in the other one is refused before the scan. Under `--controls`, only the
thresholds of the controls that run count:

```console
$ draugr scan --fail-on P2
draugr: --fail-on P2 is a priority band, and config.gate.controls sets severities for licenses
(critical) and sast (low). One run gates in one vocabulary, so both cannot apply. Pass --fail-on
as a severity (critical, high, medium, low), or write config.gate.controls as priority bands (P1,
P2, P3, P4)
```

One threshold can't serve every control. License policy is owned by legal and vulnerability
policy by security; *"fail the build on a forbidden license but only warn on a medium CVE"* is a
reasonable position that a single global threshold makes unsayable.

`failOn` takes either vocabulary. A [priority band](../concepts/prioritization.md) (`P1`–`P4`) asks
what band a finding landed in for the component it was found in; a severity (`critical`, `high`,
`medium`, `low`) asks what the scanner called the flaw on its own terms. One field, because two
made it possible to write both, and a verdict with two possible reasons cannot be read back to the
rule that produced it. Empty is the default, which is `P1`.
[`--fail-on`](cli.md#draugr-scan-sagayaml--dir) overrides it for a single run. `failOnPriority` is
the older spelling of the band and still works.

Both live in the Saga rather than in a flag because they're **policy**, reviewed in a pull request
and applied identically by every pipeline, not remembered by whoever wrote the workflow. Resolution
order is per-control setting → `--fail-on` → `failOn` → `P1`.

The report says which gate produced a verdict, so a narrowed one is visible to whoever reads it. See
[the verdict and the gate](../concepts/verdict-and-gating.md).

`failOnCaveats` lists the kinds of caveat that fail the run as an error does. A caveat is a shortfall
in what the run covered, listed under **Caveats** in the report:

| kind | means |
|---|---|
| `not-checked` | a part of the component the run did not examine: a surface it declares that no enabled control looks at (for a host, `headers` or `tls`; `dast` leaves both to them), or a file that needs a scanner this machine cannot run, where [`config.detect`](#configdetect) turned the scanner on or the scan has no descriptor |
| `not-measured` | a scanner that cannot honor a component's scope, so it did not run for that component |
| `unread-files` | a file whose contents no scanner read in full, in a repository that was read: a dependency file, a Terraform file calling a module that was not loaded or not evaluated, a Helm chart that was not rendered, a file the secrets scan skipped, a source file Semgrep skipped or did not finish, a `go.mod` gosec found no Go package in, a Go file whose compile error made gosec skip rules, or an image whose operating system the scanner does not support |
| `unread-checks` | a check the scan could not evaluate, or could evaluate only in part: a cloud check whose read was denied, a CIS Kubernetes check whose audit read nothing on the node `kube-bench-job` ran it on, or an HTTP header check on an endpoint that answered with a non-2xx status |
| `unbound-imports` | an imported SARIF file, GitHub's alerts or SonarQube's issues, naming no commit or another one, so nothing ties its findings to the code being scanned |
| `uncommitted-files` | a local repository with uncommitted changes the scan did not read, because it read the committed revision; [`--working-tree`](cli.md#--working-tree-for-the-loop-of-fixing-something) reads them. Also a local repository whose uncommitted files Git would not count, such as a checkout another user owns. Draugr's own reports are not counted: those in `.draugr/out`, in the run's `-o`, and in any folder holding a `report.json` or `results.sarif` an earlier run wrote. A file of yours beside them still counts |

```yaml
config:
  gate:
    failOnCaveats: [unread-checks]   # a check that could not be evaluated fails the run
```

A caveat of a listed kind stays under **Caveats**, marked `✗`, and the heading says how many fail the
run and under which setting. Its component and the controls it names read `FAIL`, the scan exits
non-zero as an incomplete one does, and `--allow-scan-errors` accepts it. `ERROR` is kept for a
target no scanner read. Empty, the default, fails on none, because a caveat
often follows from a choice: a descriptor narrowed on purpose declares surfaces no control looks at.
[`--fail-on-caveats`](cli.md#draugr-scan-sagayaml--dir) overrides the list for one run, and
[`draugr doctor`](cli.md#draugr-doctor-sagayaml) fails before the scan when the list names
`not-checked`. A list naming `uncommitted-files` also fails
[`draugr diff`](cli.md#draugr-diff-basesarif-headsarif) when the head scan left uncommitted files
out.

`failOnNew` is the threshold at which a new finding fails the build. A finding is new when this scan
reports it and the base scan it is compared against does not. It takes the vocabulary `failOn`
takes, a band or a severity, and asks its question of the new findings alone, so the two can name
different thresholds and different vocabularies.

```yaml
config:
  gate:
    failOn: P1             # a scan of the whole tree fails on a P1…
    failOnNew: P2          # …and a change fails on a new P2
```

[`draugr scan --base`](cli.md#gating-on-new-findings) and
[`draugr diff`](cli.md#draugr-diff-basesarif-headsarif) apply it, and their `--fail-on-new` overrides
it for one run. A scan given a `--base` is then judged on its change alone: `failOnNew` gives the
verdict and the exit code, and the outcome of `failOn` over the whole run is recorded and decides
nothing. A scan with no `--base` has nothing to compare against, so `failOn` judges it and the report
states the setting with no comparison. Empty, the default, applies no gate to new findings.

A change is judged by at least the `failOnNew` of its base. `results.sarif` records the setting, and a
comparison applies the stricter of the base's and the change's own, so deleting or loosening it takes
effect for the changes after the one that does it. A typed `--fail-on-new` replaces both.


## `config.fixes`

```yaml
config:
  fixes:
    upgrade: minor          # patch, minor, or major (the default)

components:
  - name: billing
    fixes:
      upgrade: patch        # overrides config.fixes for this component's findings
```

`upgrade` is the largest version step the [fix list](../concepts/what-to-fix-first.md) proposes for
a dependency. An upgrade the policy covers stays one action. Where some of a package's findings
need a larger step, the package gets two actions: the upgrade within the policy, banded by the
findings it clears, and the step past it, banded by the findings only it clears and labeled with
its size and the setting it goes past, `config.fixes.upgrade` or the component's own
`components["billing"].fixes.upgrade`. On draugr-demo with `upgrade: minor`:

```
  P2  Upgrade jquery 1.8.3 → 1.12.0
      component api · control sca · 3 findings · app/static/js/jquery.min.js vendored · CVE-2012-6708 +2
  P1  Upgrade jquery 1.12.0 → 3.5.0  major, past config.fixes.upgrade: minor
      component api · control sca · 4 findings · app/static/js/jquery.min.js vendored · CVE-2020-11023 +3
```

Video: [Saga fix upgrades: the largest version step Draugr asks you to take](https://youtu.be/NV7lVcpFriU) (1:33).

A package's two actions are listed together, ranked by the worse band of the two.

| Value | The largest step proposed |
|---|---|
| `patch` | keeps the major and minor version, `1.4.2` to `1.4.9` |
| `minor` | keeps the major version, `1.4.2` to `1.9.0`. Below `1.0`, a minor step counts as major, as npm's and Cargo's caret ranges treat it, so `0.3.0` to `0.4.0` is past `minor` |
| `major` | any, the lowest release that clears every finding |

The policy changes what is recommended, never the verdict: the gate counts every finding whichever
action it lands in.

It applies where versions are semantic. A distribution's packages (Debian, Alpine, Red Hat), a
calendar version, and a Maven version with a qualifier such as `31.1-jre` are not split, and
`report.json` marks their actions `policyApplies: false`. The fix list counts them once, under its
heading, by ecosystem, over the whole list however many rows `--top` prints. On draugr-demo's
`python:3.8-slim`, scanned as an image the team builds under `upgrade: patch`:

```
  policy patch · not applied to 37 actions · debian 37
```

A component's `fixes` replaces the project's, and `fixes` has no effect on an action that is not
an upgrade.

## Where a repository comes from: URLs and paths

`url` accepts either a **remote URL** or a **local path**. The field is named for the common case;
anything git can clone is valid.

```yaml
repositories:
  - url: https://github.com/acme/web.git   # remote, cloned over the network
  - url: git@github.com:acme/web.git       # remote, uses your SSH agent
  - url: ../web                            # local, relative to where Draugr runs
  - url: /srv/checkouts/web                # local, absolute
```

A relative path resolves against **where Draugr runs**, like every other path in a descriptor, so
run it from the directory the descriptor's paths were written for. In CI that is the GitHub
Action's `working-directory` input or a pipeline step's working directory. `draugr scan <dir>` with
no descriptor synthesizes one whose `url` is that directory's path from where Draugr runs: `.` for
the working directory, a relative path for a directory beneath it, and the absolute path for any
other.

**A directory inside a checkout is scanned as part of that checkout.** Draugr clones whole
repositories, so `url: services/payments`, or the `url: .` that `draugr init` writes in a
subdirectory, clones the checkout's root and scans the directory as though
[`paths`](#scoping-a-repository) had named it. `paths` and `ignore` written beside such a `url` stay
relative to the directory, but findings name files from the repository root. A directory that no
repository holds fails as `not a git repository`, even with `--working-tree`.

**Both kinds are cloned.** A local path is not read in place: Draugr clones it into a temporary
directory the same way it clones a URL, applies [`paths` and `ignore`](#scoping-a-repository) as
a sparse checkout, and runs the scanners over that. Three things follow, and they are the reason
this section exists.

**The scan sees the committed revision, not your working tree.** Uncommitted work, edited, staged,
or untracked, is simply absent. A change that introduces a finding passes until it is committed, and
a fix appears not to have worked. This is deliberate: a report has to name a revision that someone
else can check out and reproduce, and "whatever was on one machine at one moment" is not that.

**So the report names it**, along with what it left out:

```
Scanned: https://github.com/acme/web at 3f9a1c2b (3 uncommitted files not included)
```

Video: [Draugr scans your commit, not your working tree, and --working-tree for the fix loop](https://youtu.be/vFF6Tz59mFg) (1:06).

**A repository is named by the repository, not by how you reached it.** Three details follow, and
all three exist so that one repository reads as one thing however it was scanned.

*A local checkout is reported as the repository it was cloned from.* Point a descriptor at `.` or
`/srv/web` and the report names its git remote, because the path is where the code sits on one
machine rather than which repository it is. That is what lets a scan on a laptop and a scan in a
pipeline recognize each other: same repository, same revision, same identity, so they share a cache
entry, and `draugr diff` can compare them. A checkout with **no** remote keeps its path, which is
then the only name it has and the one you can act on.

*Credentials and usernames are dropped.* `https://oauth2:TOKEN@github.com/acme/web.git` is reported,
cached and named as `https://github.com/acme/web`, and Azure DevOps URLs stop carrying the
organization as a username as well as in the path. The URL used to **clone** keeps everything it
had. Fetching is the one thing credentials are for.

*Every spelling is one name.* A repository is reported as `https://host/path`, whichever way the
descriptor or the remote wrote it:

| written | reported as |
|---|---|
| `https://github.com/acme/web.git` | `https://github.com/acme/web` |
| `git@github.com:acme/web.git` | `https://github.com/acme/web` |
| `ssh://git@github.com:22/acme/web` | `https://github.com/acme/web` |
| `git@ssh.dev.azure.com:v3/acme/platform/web` | `https://dev.azure.com/acme/platform/_git/web` |
| `https://acme.visualstudio.com/platform/_git/web` | `https://dev.azure.com/acme/platform/_git/web` |

The host is lowercased and the path is not, because some forges treat a path's case as meaningful.
A port stays where it is part of the address, `https://ghe.internal:8443/…`, and goes where it
belongs to SSH. A local path with no remote, and a `file://` URL, are reported as written.

`draugr diff` compares by the same name, so a baseline from before this rule still matches a scan
made after it.

That line is in the console report, the Markdown and HTML ones, and the JSON under `repositories`.
It is per repository and per revision rather than per control: several controls scanning one
checkout is one fact. If two controls somehow read different commits, possible on a branch that
moves mid-scan, since each scanner checks out independently, both are listed, because a single
revision would be an assumption rather than a record.

For the loop of fixing something, `draugr scan --working-tree` reads the checkout as it is.
Uncommitted work included, from a copy, and marked in the report as not reproducible. See [the CLI
reference](cli.md#--working-tree-for-the-loop-of-fixing-something).

**`revision` still applies.** A local path with `revision: main` scans `main`, whatever branch the
working copy happens to be on. Left unset, the scan follows the checkout's current `HEAD`, which is
usually what you want locally and worth pinning in CI.

**The clone is a copy.** Nothing a scanner does can modify your checkout, and the temporary
directory is removed when the scan ends.

Use a local path for iterating on a descriptor, for scanning something not pushed anywhere, and
for a monorepo where several components share one checkout. Use a URL in CI, where the path is
the runner's and means nothing to anyone reading the report later.

### What this means for `draugr diff`

`diff` compares two `results.sarif` files, so it inherits this: both sides describe committed
revisions. In CI that is exactly right. The base is a merge-base commit and the head is the PR's
head commit, both pushed, both reproducible, and it is why the [GitHub
Action](../guides/github-action.md) needs `fetch-depth: 0` to reach the base.

Locally it is the part that surprises people. This does nothing:

```bash
draugr scan . -o base/
vim app/handler.py          # introduce something
draugr scan . -o head/
draugr diff base/results.sarif head/results.sarif   # → no change
```

Both scans cloned the same `HEAD`, so both SARIF files are identical. Commit between them, and
the diff is real:

```bash
draugr scan . -o base/
git commit -am "add the endpoint"
draugr scan . -o head/
draugr diff base/results.sarif head/results.sarif
```

Or scan two revisions explicitly by pointing `revision` at each in turn, which is closer to what
CI does and does not disturb your branch.

## Scoping a repository

A monorepo holds more than one component, and a component is rarely the whole tree. `paths` and
`ignore` narrow what a scan looks at.

Video: [Saga scoping: one repository, a verdict for each part](https://youtu.be/JOUIfSlNWmU) (1:03).

```yaml
repositories:
  - url: https://github.com/acme/monorepo.git
    revision: main
    paths:
      - services/web        # only this subtree…
    ignore:
      - "**/testdata/**"    # …minus the fixtures inside it
      - vendor/
```

**`paths` selects directories and files.** `services/web` and `services/web/**` mean the same
subtree; a trailing `/**` is accepted because it reads naturally. `go.mod` means that one file.
Draugr checks out only what `paths` names, so a large repository is also cheaper to scan. The rest
is never fetched.

**A file at the repository root is scanned only when `paths` names it.** A root lockfile, `go.mod`
or `Dockerfile` belongs to the component that lists it, so two components sharing a repository do
not each report the findings in it. A component built from the root module or workspace names the
files it builds from:

```yaml
paths: [services/web, go.mod, go.sum]
```

A workspace member whose lockfile sits at the root and is not named appears under **Caveats** as
`unread-files` with `no lockfile`, so a missing entry shows in the report. The scanners' configuration at the root is
kept for every component whatever `paths` says: `.trivyignore`, `.trivyignore.yaml`, `trivy.yaml`,
`.semgrepignore`, `.gitleaks.toml`, `.gitleaksignore`, `.grype.yaml` and `.grype/config.yaml`. Each
tool reads them at the root of the checkout only; a file of the same name inside `paths` is not read
in its place. The exception is `.semgrepignore`: Semgrep also reads one in any directory inside
`paths`.

**An entry the repository does not hold is an error**, naming the entry, at the revision being
scanned.

**`ignore` removes paths, and runs last**, so it can carve out of a subtree `paths` selected. The
patterns are gitignore-shaped: a trailing `/` matches a directory and everything beneath it, `*`
matches within one path segment, `**` matches across segments. A bare name like `vendor` means the
directory and its contents.

Both are relative to the repository root; an absolute path or one containing `..` is rejected
when the descriptor loads.

**Scope is part of a target's identity.** Two components pointing at different subtrees of the
same repository are two different scans, cached separately, and their findings stay apart.

**A pull request that narrows a scope is held to its base.** On a pull request, a change that
narrows `paths`, adds an `ignore` entry or changes `revision` fails the new-findings gate until it
merges, because what it adds may not have been looked for; [`draugr
diff`](cli.md#draugr-diff-basesarif-headsarif) says what narrowed and how to trust the change. So
does a change that adds or edits one of the scanners' configuration files above, which can set its
own findings aside without touching the descriptor; one it removes passes.

**History findings follow the same scope.** Git history cannot be checked out by subtree, so
`gitleaks` with `history: true` walks every commit in the repository. Draugr keeps a history
finding only when the path it names would have been checked out, by the rules above. That path is
the one the secret had in the commit that introduced it, so the finding belongs to the component
whose `paths` held that path. The scope is applied after Gitleaks has reported every commit's
findings, so `paths` and `ignore` do not lower the time or memory a history pass takes.

**Imported findings follow the same scope.** An imported SARIF file is scoped by the same `paths`
and `ignore`; [Paths and ignore](../../internal/scanners/sarif-import.md#paths-and-ignore) has the
rules.

**[`gosec`](../../internal/scanners/gosec.md) and [`govulncheck`](../../internal/scanners/govulncheck.md)
analyze whole Go modules.** Both type-check packages, and a package does not type-check without the
packages it imports, so a component whose `paths` hold part of a module is analyzed with all of it.
The modules analyzed are the ones holding a `.go` file `paths` selects and the ones whose `go.mod`
it names. A path with no Go code in it, a frontend directory, adds none. Components carved out of
one module share one checkout. gosec analyzes it once; govulncheck analyzes it once per component,
starting from the packages that component's `paths` hold, so its verdict describes calls from that
component's own code. Each finding goes to:

- the component whose `paths` hold the finding's file;
- when no component's `paths` hold it, every component whose `paths` name the module's `go.mod`.
  An `internal/` package two services import and neither lists is the usual case.

A component's `ignore` still removes the findings in the paths it matches. A repository named by a
remote URL is analyzed as `paths` writes it, because its tree cannot be listed without fetching it.

> `ignore` here is not the same tool as `config.exclude`, below. `ignore` narrows what is
> **scanned**, the files never reach the tool, and nothing is reported about them. `exclude`
> narrows what is **counted**: the finding is still made, still in the report, marked suppressed
> with the reason someone gave. Use `ignore` for code that is not yours to answer for, like a
> vendored tree. Use `exclude` for a finding you have looked at and accepted.

#### Settings a scanned repository may not make

Trivy, Grype and Syft read their configuration from the repository they scan. Draugr passes on the
settings about findings and ignores the rest, so scanning a repository you did not write cannot write
files on your machine, send what it holds elsewhere or run a program the repository names. A warning
names each setting ignored and where to make it instead: `config.exclude` for a finding an
`ignore-policy` set aside, and trivy-config's `checks` for a custom check named under `rego`.

| File | Passed on | Ignored, among others |
|---|---|---|
| `trivy.yaml` | `severity`, `ignorefile`, and the options under `scan`, `pkg`, `vulnerability`, `license` and `misconfiguration` that choose what is reported | `output`, `server`, `db`, `cache`, `module`, `registry`, `ignore-policy`, `rego` |
| `.grype.yaml`, `.grype/config.yaml` | `ignore`, `exclude`, `only-fixed`, `match` and the other options about matches | `file`, `output`, `log`, `db`, `registry`, `external-sources` |
| `.syft.yaml`, `.syft/config.yaml` | `exclude`, `scope`, `default-catalogers`, `select-catalogers`, `platform` | `file`, `output`, `log`, `registry` |

A file these settings name, such as `ignorefile`, has to be inside the repository. Grype's and Syft's
TOML files are not read. To make an ignored setting yourself, use the tool's environment variables,
such as `TRIVY_CACHE_DIR`, or name a file of your own with `TRIVY_CONFIG`, `GRYPE_CONFIG` or
`SYFT_CONFIG`, which replaces the repository's.

## `config.exclude`

```yaml
config:
  exclude:
    - paths: ["test/integration/repo_scan_test.go"]
      rules: ["private-key"]
      reason: >-
        The integration test writes a throwaway key so the secrets control has something real
        to find. The material is fake and was never valid anywhere.

    # A risk accepted for now rather than forever.
    - rules: ["CVE-2026-12345"]
      reason: "Upstream fix lands in v2.4. Reachable only from the offline importer."
      expires: 2026-08-14
```

Video: [Saga: suppression comments, counted instead of hidden](https://youtu.be/oBv0-ZEojwM) (1:19).

Every real repository has paths that aren't the application, fixtures, examples, generated code,
vendored trees, and rules that don't apply to them. Saying so in the Saga means one syntax for every
scanner, in the file that already describes your scope, rather than learning each tool's own ignore
format.

### How `paths` matches

Two rules, and which one applies is decided by the last character.

| Pattern | Rule | Matches |
| --- | --- | --- |
| ends in `/` | prefix | everything beneath that directory, at **any depth** |
| anything else | glob | one path, where `*` and `?` stay **inside a single segment** |

**`*` does not cross a `/`.** `tests*` matches `tests` and `testsuite.go`, and matches nothing
inside `tests/`. To exclude a directory and everything under it, write the trailing slash:

```yaml
paths: ["tests/"]        # the whole tree beneath tests/
paths: ["tests/*.go"]    # Go files directly in tests/, and no deeper
```

**`**` is refused.** It is not a syntax this field has, and left to the glob the second star reads
as another single-segment wildcard, so `tests/**` would quietly match one level down while looking
like it matched every level. `draugr validate` rejects it and names the trailing-slash form, which
already expresses the same thing.

**A path names a file, never a line.** Write `deploy/rbac.yaml`, not the `deploy/rbac.yaml:18` a
finding prints. The entry then sets aside every finding of its `rules` in that file, not only line
18. `draugr validate` and `draugr scan` refuse the line form when the repository is checked out
locally.

`draugr validate` warns when a pattern names a directory that exists and does not select what is
in it, which is the shape that reads as written and applies to nothing:

```
✓ draugr.saga.yaml is valid
  ! config.exclude[0].paths[0] "tests*" matches inside one path segment, so it will not match
    anything under tests/. Write "tests/" to exclude the directory and everything beneath it
```

A warning rather than a failure, because a rule written ahead of the file it covers is legal, and
the check is against whatever tree sits beside the descriptor. A descriptor whose repositories are
all remote has nothing to check against and says nothing.

**Two fields take path patterns and they do not match alike.**
[`repositories[].ignore`](#scoping-a-repository) decides what is *scanned* and does cross
separators, so `**/testdata/**` is valid there. `config.exclude[].paths` decides what is *counted*
and does not. There is no pattern here for "every `fixtures` directory wherever it sits"; name each
one from the repository root, one per line.

**A suppressed finding is reported, not deleted.** It stays in the SARIF marked with its
justification (`suppressions[].kind: external`), so an auditor can see exactly what was set aside
and why. Code scanning does not read that mark: the `github` publisher dismisses each accepted
finding's alert as won't fix, with the reason as the comment, and an upload made any other way
leaves it open ([Accepted findings](../guides/code-scanning.md#accepted-findings)). It stops
counting: no summary, no verdict, no fix-first row. The console says how many:

```
ACCEPTED
  config.exclude  5 findings suppressed
```

That line is the point. An exclusion that left no trace would read exactly like a finding that
was never there.

| Field | Meaning |
|-------|---------|
| `paths` | Location patterns. A pattern ending in `/` matches everything beneath that directory; otherwise it's a glob against the whole location, so `*.md` and `test/fixture.go` both work. |
| `rules` | Rule ids. `*` matches any run of characters, **including `/`**, so `CVE-2019-*` and `license/GPL-3.0-only/*` both work. A pattern with no `*` matches exactly. |
| `reason` | **Required.** Why this exclusion exists. |
| `expires` | The date it stops applying (`YYYY-MM-DD`). Past it the finding returns and the report says the exclusion lapsed. |
| `vex` | What this suppression claims about the product, for [`--report vex`](../guides/vex.md). Optional. See [below](#declaring-what-a-suppression-means-in-vex). |

**Who, why, and until when.** The question asked of a suppression is not whether the scanner ran. It
is who decided this was acceptable, and when. `reason` answers why and `expires` until when. The
repository's history says who last changed the exclusion and when: the last commit to change any of
its fields, a deleted `expires` included, with its author and date. The report carries it for each
exclusion.

That author is who made the change, not who approved it, and git records whatever name the person
committing configured. The approval is the review of the pull request or merge request that made
it, so it exists only where the branch requires a review before a change merges. Where the
branch does not, nothing records a decision beyond the author's own.

`--evidence` prints each exclusion that set findings aside, with its file and line and git's record
of who last changed it. From a scan of a descriptor and one fragment, each committed by a different author:

```
DECISIONS
  a fixture key, issued by nobody
  draugr.saga.yaml:15 · covers 1 finding · aws-access-token · no expiry
  last changed in 2a4674526bba by Ada Lovelace, 2026-09-14

  test fixtures, never deployed
  excl/fixtures.saga-fragment.yaml:4 · covers 1 finding · aws-access-token · no expiry
  last changed in 216dcec72cb8 by Grace Hopper, 2026-10-01
```

The history is reported only where it is reliable. A shallow clone, which is what most CI systems
check out by default, holds no history behind its boundary commit and attributes every older change
to it, so an exclusion last changed there is reported as unavailable rather than credited to whoever made that commit.
The same repository cloned with `--depth 1` prints:

```
DECISIONS
  a fixture key, issued by nobody
  draugr.saga.yaml:15 · covers 1 finding · aws-access-token · no expiry
  git history unavailable: the line is older than the shallow clone's history; fetch full history

  test fixtures, never deployed
  excl/fixtures.saga-fragment.yaml:4 · covers 1 finding · aws-access-token · no expiry
  git history unavailable: the line is older than the shallow clone's history; fetch full history
```

An uncommitted change is reported as unavailable too. `report.json` carries the same record for every
exclusion, matched or not; [report schema](report-schema.md#what-each-exclusion-carries) lists the
fields, and [Full history](report-schema.md#full-history) the CI setting that checks out full
history.

**Attribution.** A suppression from one of these rules carries `origin: saga`, and the `source` and
`line` of the rule, so a reader knows which line of the descriptor to read. A report uses four
values:

| `origin` | what set the finding aside | who to ask |
|---|---|---|
| `saga` | a rule in this descriptor | whoever last changed the rule, as its git history records |
| `vex` | a claim [imported from a supplier's document](#reading-a-suppliers-vex-componentsvex-configvexsources) | the supplier |
| `tool` | a directive in the scanned file, a `#nosec` or `//nolint:gosec`, a `# nosemgrep` or a `gitleaks:allow` | whoever committed the line |
| `scanner` | the scanner's own configuration, a `.trivyignore` line or a Grype `ignore:` rule | whoever owns that file |

Draugr writes the first two and reads the other two from the scanner's own record of what it
excluded, using SARIF's `kind` where the scanner writes one. It records which party made the claim and does not check the claim: nothing here opens
the supplier's document or reads the comment, so the origin says who to ask and never that the
answer is right. Draugr reads one directive itself, because gosec ignores it:
[`//nolint:gosec`](../../internal/scanners/gosec.md#what-a-nolintgosec-becomes).

Neither of the scanner's own is a decision this project recorded. They are listed and counted
under `scanner exclusions`, never under `config.exclude`. A finding the tool of an
[imported](#componentsimports) file suppressed carries the same two origins and is counted on a row
named for that tool instead, as [Findings an imported tool
suppressed](#findings-an-imported-tool-suppressed) shows.

### Declaring what a suppression means in VEX

`reason` is prose for whoever reviews the descriptor. A [VEX](../guides/vex.md) status is a
machine-readable claim your customers' tooling acts on without reading it. They are different
statements, so `vex` is a separate field rather than something inferred from the other one:

```yaml
config:
  exclude:
    - rules: ["CVE-2018-18074"]
      reason: "The redirect path that leaks the header is never taken; we pin the host."
      vex:
        status: not_affected
        justification: vulnerable_code_not_in_execute_path
```

| Field | Meaning |
|-------|---------|
| `status` | The claim, from the three below. |
| `justification` | Why the product is not affected, from VEX's fixed vocabulary. Valid only with `not_affected`. |

| `status` | The claim |
|---|---|
| `not_affected` | No remediation is required regarding this vulnerability. Requires a justification. |
| `affected` | Actions are recommended to remediate or address this vulnerability. |
| `fixed` | These product versions contain a fix for the vulnerability. |

`justification` is a closed list, because the entire value of the field is that a consumer can act
on it without reading English. These are the five, in the words the OpenVEX specification defines
them in, except where saying only that would not tell two of them apart:

| `justification` | The claim |
|---|---|
| `component_not_present` | The component is not included in the product at all. |
| `vulnerable_code_not_present` | The component is included, but the vulnerable code is not, typically because of how it was configured or built. |
| `vulnerable_code_not_in_execute_path` | The vulnerable code is present and cannot be executed as the product uses it: the product does not call it. |
| `vulnerable_code_cannot_be_controlled_by_adversary` | The vulnerable code does run, and nothing an attacker supplies reaches it. The specification calls this difficult to prove conclusively. |
| `inline_mitigations_already_exist` | Built-in protections completely prevent exploitation by known attack vectors, and a user cannot disable them. |

The same words are on each value in the schema, so an editor shows them beside the completion.
Omit the field and the `reason` is published as VEX's prose alternative instead, which is valid and
simply less useful to a machine.

**Omitting `vex` entirely is fine.** The suppression is then published as `affected` carrying your
reason. True, since you did find it and did decide to accept it. Draugr will not read the reason to
work out whether you meant `not_affected`: that is a claim of safety made on your behalf, inferred
from prose, and published over your name.

`under_investigation` is not accepted here, because it is what an untriaged finding already reports, and
claiming it for something you have suppressed says the matter is both open and settled.

**An expiry is enforced, not advisory.** On the day after `expires` the exclusion stops suppressing
and the finding comes back, with the report saying the exclusion lapsed, so a finding that used to
be accepted does not simply reappear unexplained:

```
ACCEPTED
  config.exclude  4 findings suppressed · 1 expired and no longer suppressing
                  expired 2026-08-14 · draugr.saga.yaml:9 · Upstream fix lands in v2.4…
```

An exclusion accepted "until the upstream fix lands" otherwise has nothing that brings the
finding back, which is how a suppression mechanism decays into a way of never seeing something
again. A date that cannot be parsed is rejected at load: it would suppress indefinitely while the
descriptor claims otherwise.

**`paths` and `rules` glob differently, on purpose.** In `paths`, `*` stops at a directory
separator, so `*.md` matches `README.md` but not `docs/README.md`. They really are paths. In `rules`
it doesn't, because a rule id is an opaque string and the compound ones are the ones worth matching:
a package name contains slashes, so a wildcard that stopped at `/` couldn't express "this rule,
whichever package".

A wide pattern is safe to use because it is **loud**. Nothing is deleted, so `rules: ["*"]`
reports `config.exclude: N findings suppressed` and every one of them sits in the SARIF with
your justification. An exclusion that swallowed more than you meant shows up in the count.

**A rule that matched nothing gets a block of its own.** It is doing nothing and reads exactly like
one that is working, and the cause is usually a typo, a rule id that moved, a finding somebody fixed
and forgot to stop excusing, or a `paths` pattern that does not mean what it looks like. The rule is
named rather than counted, because the thing to do about it is open the descriptor and edit that
line:

```console
UNMATCHED
  config.exclude  paths tests* · test files that are not deployed
```

That one is the `paths` glob rule above, met in the wild: `tests*` stops at the separator, so it
matches a file called `testsuite.go` and nothing inside `tests/`. `tests/` is the spelling that
excludes the directory.

Run without `--controls` or `--components` to check which rules match nothing. A narrowed run lists
no exclusion rule under **Unmatched**, because a rule matches by rule id and path and can apply to a
control or a component the run left out.

The report counts three kinds of acceptance separately, because they have different people at the
end of them and one total could only support the weakest:

```console
ACCEPTED
  config.exclude     5 findings suppressed
  VEX                1 finding excused
  scanner exclusions 2 findings suppressed
```

Who set each one aside is asked of the evidence rather than of a scan somebody is reading to find
out what to fix, so `--evidence` adds it: the author of each supplier's statement on the row, and
each exclusion's git history in the `DECISIONS` block shown above.

```console
ACCEPTED
  config.exclude     5 findings suppressed
  VEX                1 finding excused · 1 asserted by ACME Security <sec@acme.example>
  scanner exclusions 2 findings suppressed
```

**`scanner exclusions` is every finding a scanner set aside on its own**, with nothing in this
descriptor asking it to: a `# nosemgrep`, `#nosec`, `//nolint:gosec` or `gitleaks:allow` beside the line, or a
rule in a file the scanner reads such as `.trivyignore`, `.gitleaksignore` or `.grype.yaml`. Draugr reports them rather
than letting them disappear, because a finding somebody excluded and a finding nobody ever had look
identical once the scanner has dropped it.

An exclusion the scanner records in no output format cannot be counted, such as a
`#trivy:ignore` comment in an IaC file. Where a run read a file that can set findings aside without
listing them, the block says so once per repository and scanner, as in `.semgrepignore kept some files
from semgrep; what it covered is not listed`, and `report.json` lists it under `unlistedSetAsides`:

- a `.semgrepignore`, a `.retireignore`, a `.retireignore.json` or a `kics.config`;
- a `.gitleaks.toml`, or a file it extends, with an allowlist;
- a `trivy.yaml` with a setting that chooses what is reported, such as `severity`, `scan.skip-dirs` or
  `vulnerability.ignore-status`;
- a Grype configuration file with a setting such as `exclude`. The matches its `ignore` rules set aside
  are counted under `scanner exclusions`;
- in a scan of an image, a `.trivyignore`, a `.trivyignore.yaml` or the file `ignorefile` names, since
  Trivy's report on an image does not list what they set aside.

Where a scanner reports
only some of its exclusions, its page in the [catalog](catalog.md) says which.
[`config.exclude`](#configexclude) keeps the finding and the reason in every case.

It is the weakest of the three, and that is why it is a row of its own rather than part of a total.
Both kinds were written outside the descriptor, neither carries an author or a date, and neither
went past a reviewer. A single count would let that hide inside the two that did.

Which of the two a finding is stays on the finding, as `origin: tool` or `origin: scanner`, because
they send you to different people: whoever committed the line, or whoever owns the file of
exclusions. `--evidence` names the files.

**When both `paths` and `rules` are set, a finding must match both.** That's the narrow reading,
"this rule, in this place", and the safe one: the alternative would quietly widen *ignore the
fixture's fake key* into *ignore that rule everywhere*.

**A reason is required** because an exclusion without one is indistinguishable from an oversight six
months later, and a reviewer has nothing to judge. It's the cheapest guard against a scanner being
quietly defanged. An entry with neither `paths` nor `rules` is rejected too. It would suppress every
finding in the project.

Findings a scanner suppressed itself (a Semgrep `nosem` comment, say) keep their own reason and
aren't re-attributed to your Saga.

### Findings an imported tool suppressed

A finding the tool of an [imported](#componentsimports) SARIF file suppressed is set aside and
counted on an `ACCEPTED` row of its own, named for the tool, rather than under `scanner exclusions`:
Draugr never ran that tool, and the tool is where a reader goes to see or undo the suppression. The
row ends `--evidence lists why`, and with `--evidence` the reasons are under it: where the tool
recorded each suppression, with the last day it holds where the tool recorded one, why, or
`no reason given`, and that SARIF records nobody as having made it.

```console
ACCEPTED
  imported bandit  2 findings the tool suppressed, not counted
              who: not recorded by the tool
              in a comment in the code · no reason given · 1 finding · B105
              in the tool's own settings · reason: cache keys, not passwords · 1 finding · B324
```

Where a long tool name leaves no room on the row, `--evidence lists why` is the line under it. The
import's [`suppressions: count`](#componentsimports) counts these findings instead.

An alert a person dismissed in GitHub, read by an import's [`source`](#githubs-alerts), is counted on
a row named for the service and the tool, and names who dismissed it on its line; the line saying
nobody is recorded is left out where every reason names someone. A bot's dismissal is not here: it
counts.

```console
ACCEPTED
  GitHub code scanning (CodeQL)  2 alerts dismissed in GitHub, not counted
              dismissed in GitHub code scanning by octocat · reason: false positive (the path is a constant) · 1 finding · go/path-injection
              dismissed in GitHub code scanning by monalisa · reason: won't fix · 1 finding · go/sql-injection
```

## `config.exploitability`

Raises a finding's severity by real-world exploitability before it is ranked, so priority reflects
what is being exploited rather than only what could be.

Video: [Saga exploitability: rank by what is being exploited, and what your code can reach](https://youtu.be/_E9XATFS2ts) (1:38).

```yaml
config:
  exploitability:
    kev: cache          # path | cache | auto. Omit to leave KEV off
    epss: cache
    epssThreshold: 0.5  # optional; default 0.5
    maxAge: 24h         # optional; default 24h
    advisories: [npm]   # optional; npm | pypi | crates.io | go
    debianTracker: cache  # optional; path | cache | auto. Omit to leave it off
```

| Key | Meaning |
|-----|---------|
| `kev` | CISA's Known Exploited Vulnerabilities catalog. A CVE on it becomes **critical**, whatever it was. |
| `epss` | FIRST's EPSS scores. A CVE at or above `epssThreshold` is raised **one level**. |
| `epssThreshold` | The EPSS probability (0–1) that triggers the bump. Zero disables it while leaving KEV in force. |
| `maxAge` | How old a cached feed may be before `auto` refetches it and a scan warns, and before govulncheck stops reading the local Go vulnerability database. `draugr feeds status --saga` and `feeds update --saga` apply the same limit. A Go duration; `0s` never expires a copy. |
| `advisories` | The ecosystems whose OSV.dev advisories are read to find the CVE of a finding with an advisory id and no CVE: `npm`, `pypi`, `crates.io`, `go`. Needs `kev` or `epss`. Omit to read none. |
| `debianTracker` | Debian's security tracker, the same three kinds of value as `kev`, a path naming an index `draugr feeds update debian-tracker` wrote. A Debian package's CVE the tracker rates unimportant for the image's release, at the version installed, ranks **P4**, whatever KEV or EPSS say, unless Debian's security-support list marks the package `limited` or `non-supported`. A copy that is missing, older than `maxAge`, or not fetched under `--offline` lowers nothing, and `SIGNALS` says it was not read. See [Flaws Debian rates unimportant](../concepts/prioritization.md#flaws-debian-rates-unimportant). |

KEV wins where both apply: observed exploitation outranks a prediction about it. Either signal works
without the other. Set one key and omit the other.

**Left out, a scan reads neither, and says so.** On a run with a finding that names a CVE, `SIGNALS`
lists each dataset the run did not read and the flag that reads it, in every view:

```console
SIGNALS
  KEV   not read · --kev auto reads it
  EPSS  not read · --epss auto reads it
```

A run with no CVE has nothing either could raise and lists neither.

**Where the data comes from.** `kev` and `epss` each take three kinds of value:

| Value | Behavior |
|-------|-----------|
| a path | that file. Touches neither the cache nor the network, the air-gapped route |
| `cache` | reads `~/.draugr/feeds`; **never** fetches. Errors if nothing is cached |
| `auto` | reads the cache, fetching when it is missing or older than `maxAge` |

Populate the cache with [`draugr feeds update`](cli.md#draugr-feeds). In CI, make that its own
step and use `cache`, so a feed outage fails where it happened rather than producing a scan that
ranked everything as though nothing were exploited.

**A finding named only by an advisory id.** KEV and EPSS list CVEs, and some scanners name a finding
only by its Go advisory id (`GO-…`) or a GitHub advisory id (`GHSA-…`). When `kev` or `epss` reads
the cache, the scan also reads the Go vulnerability database that `draugr feeds update govulndb`
keeps in the cache, and matches such a finding on the CVEs of the one record that names it. A copy
that is missing or older than `maxAge` is not read, and `auto` does not fetch it. An id that leads to
more than one record, or to a record with no CVE, resolves nothing. `SIGNALS` then counts the
findings KEV and EPSS could not check.

**Advisories of other ecosystems.** A GitHub advisory id on an npm package, a PyPI one (`PYSEC-…`)
or a RustSec one (`RUSTSEC-…`) has no record in the Go database. Each ecosystem `advisories` names
reads [OSV.dev's](https://google.github.io/osv.dev/data/) archive of that ecosystem's records, one
feed each (`osv-npm`, `osv-pypi`, `osv-crates.io`, `osv-go`), fetched when `kev` or `epss` is `auto`
and read from the cache when they are `cache`. A copy the scan cannot read fails it. `go` is used
for a Go finding whose Go database record lists no CVE. npm's archive measured 211 MB on
2026-11-17, PyPI's 36 MB and crates.io's 4 MB, and the cache keeps an index of each record's ids
rather than the archive. [Prioritization](../concepts/prioritization.md#exploitability) has how an
id resolves and what `SIGNALS` says about it.

The records are under their sources' licenses: GitHub's, PyPA's and the Go team's under CC BY 4.0,
RustSec's under CC0 1.0 except those adapted from GitHub's, which RustSec marks CC BY 4.0 on the
record. A CVE found in one names its source, license and record in the finding's `cveLookup`.
OSV.dev offers the archives over HTTPS with no account and no terms of use
([OSV-Scanner's terms](../../internal/scanners/osv-scanner.md#license-terms-and-what-is-sent) has the
reading). Fetching one sends nothing about the repository: it is a download of the archive from
`storage.googleapis.com`, the request `draugr feeds update osv-npm` makes.

A scan started by an assistant through [`draugr mcp`](../guides/ai-agents-mcp.md) reads `auto` as
`cache`. It never fetches, and a feed the cache does not hold fails the call with the
`draugr feeds update` command that fetches the feeds it lacks.

**Flags override this block**, but only the ones you actually type: `--kev`, `--epss` and
`--epss-threshold`. Passing `--epss-threshold 0.5` beats a descriptor saying `0.1` even though
0.5 is also the flag's default; not passing it leaves the descriptor's value alone.

Raise `maxAge` on a runner deliberately pinned to a known copy of the data, reproducing last
quarter's verdict requires last quarter's feed.

See [prioritization](../concepts/prioritization.md#exploitability) for what the
signals mean and how to choose a threshold.

## VEX (`config.vex`)

Names the party making the claims in a generated [VEX document](../guides/vex.md)
(`--report vex`), and the product they are about.

```yaml
project: acme-api         # what you call this internally
release:
  version: "2.4.0"

config:
  vex:
    author: "Acme Ltd <security@acme.example>"   # who is making the claim
    product: "pkg:oci/acme/api"                  # what a consumer will match on
```

| Field | The question it answers |
|-------|-------------------------|
| `author` | **Who is making this claim?** An organization, ideally with a way to reach them. |
| `product` | **What will a consumer's tooling look this up by?** An IRI; a package URL is conventional. |

### `release` and `config.vex` are not the same thing

They describe the same product and rarely with the same string, which is the part worth being
careful about.

**`release` is what you call this internally.** It names what Draugr is qualifying, and it is
what appears at the top of your report.

**`config.vex` is how the outside world refers to it.** A VEX statement is matched by product
identifier: a consumer applies it when the identifier equals what *their* SBOM calls the thing they
are scanning. That is usually not your release name. It is an image reference, a package URL, a
digest.

Both fields are optional, and the defaults produce a valid document rather than a publishable
one:

| Unset | Falls back to | Why that is not enough |
|-------|---------------|------------------------|
| `author` | `project` | A project name is not a party. A consumer with a question about your claim needs somebody to ask. |
| `product` | `pkg:generic/<project>@<release.version>`, without `@` where no version is given | Synthesized from your descriptor. `pkg:generic/` says so plainly. Unless a consumer happens to call your product exactly that, nothing will match. |

**A document nothing matches fails silently.** A consumer cannot tell that a statement was meant for
it, so a wrong identifier does not error. It is read, understood, and applied to nothing. This is
the single field most worth checking against a consumer's SBOM before you publish.

### Versions track the release

A VEX statement is about a *version* of a product: `not_affected` in 2.3 says nothing about 2.4.

**Leave the version out of `product` and Draugr appends `release.version`.** This is the recommended
form, and it cannot go stale, the identifier moves when the release does.

```yaml
project: acme-api
release: { version: "2.4.0" }
config:
  vex:
    product: "pkg:oci/acme/api"     # → pkg:oci/acme/api@2.4.0
```

A version you write yourself is kept exactly as given, because pinning is sometimes what you
want:

```yaml
    product: "pkg:oci/acme/api@sha256:0123…"   # a digest, left alone
```

That escape hatch has a cost worth stating: **a literal version does not follow the release.**
Write `pkg:oci/acme/api@2.4.0`, ship 2.5.0, and the document keeps claiming 2.4.0. Prefer the
version-less form unless you are pinning to something immutable.

Qualifiers and a subpath are preserved. The version is inserted where the package-URL specification
puts it (`pkg:type/name@version?qualifiers#subpath`). A `product` that is not a package URL is left
untouched, since VEX identifies a product by IRI and a purl is only the convention.

## Reading a supplier's VEX (`components[].vex`, `config.vexSources`)

The other direction from `config.vex`. That describes the document Draugr **writes** about your
product; these list documents Draugr **reads** about somebody else's, applying their statements to
your findings.

```yaml
config:
  vexSources:                       # applies to every component
    - url: https://platform.internal/vex/current.openvex.json
components:
  - name: payments-api
    vex:                            # applies to this component only
      - path: vendor/acme-api.openvex.json
      - repository:
          url:  https://github.com/acme/security
          ref:  v2026.08
          path: vex/api.openvex.json
```

Each entry names **exactly one** of three sources. Naming two is an error rather than a
precedence rule: a source carrying both a path and a URL is a descriptor whose author believed two
different things about where the document lives.

| Field | Meaning |
|-------|---------|
| `path` | A file on disk, resolved **relative to where Draugr runs**, not to the descriptor and not to the repository, the same rule [`hosts[].spec.path`](#scanning-an-api-from-its-specification) follows. |
| `url` | Fetched over HTTPS each run. The report records the URL, the fetch time and the digest of what came back. |
| `repository.url` | A git repository holding the document. Cloned with whatever credentials git already has; Draugr stores none, so no token belongs here. |
| `repository.ref` | Branch, tag or commit. Optional, the default branch otherwise. Worth pinning for a claim you gate on; the report records the commit actually read either way. |
| `repository.path` | The document's path inside the repository. Required, and it may not climb out of it. |

**Scope.** A component's own sources apply to its findings; `config.vexSources` applies to every
component. Statements are matched by package identifier regardless, so listing a source widens which
findings are considered. It does not let a statement claim more than it says.

**Effect.** Only `not_affected` and `fixed` suppress. `affected` and `under_investigation` are
recorded and reported but change nothing, because they concede exposure rather than excusing it.
Where `config.exclude` already covers a finding, your own reason stands.

**Attribution.** A suppression from a claim carries `origin: vex`, the document's author, and the
date the claim was asserted, in the console, in `report.json` and in the SARIF property bag. That
separation is the reason to read a document rather than retype it: a copied `not_affected` becomes a
decision you are answerable for, while an imported one stays a claim somebody else made.

**A source that cannot be read fails the run.** Not a warning and never a skip: a scan that
quietly dropped a supplier's analysis would report more findings than the last one with nothing
saying why, which reads exactly like a codebase that got worse.

**A pull request that adds a source, or edits a `path` source, is held to its base.** It fails the
new-findings gate until it merges, since a `not_affected` statement the change writes can excuse a
finding the change adds; [`draugr diff`](cli.md#draugr-diff-basesarif-headsarif) names the document
and how to trust the change. A `url` or `repository` source the base already read is compared by
where it is and not by what it says, because the change cannot edit it and the base already chose
to trust it.


## SBOM generation

```yaml
config:
  sbom:
    enabled: true
    format: cyclonedx-json   # defaults to cyclonedx-json
    scope: component         # component (default) | project | both
```

Produces one [Software Bill of Materials](glossary.md#sbom-software-bill-of-materials) per distinct
repository and image in the Saga, an inventory of what each one contains. Requires
[Syft](https://github.com/anchore/syft) (`draugr tools install syft`). Syft runs with
`SYFT_CHECK_FOR_APP_UPDATE=false`, so it does not ask `toolbox-data.anchore.io` whether a newer Syft
exists.

**Choosing a format.** Both open specifications, each in both of its standard encodings, pick
whichever the thing consuming the document reads:

| `format` | Written as | Media type |
|----------|------------|------------|
| `cyclonedx-json` (default) | `sbom-<component>-<target>.cdx.json` | `application/vnd.cyclonedx+json` |
| `cyclonedx-xml` | `sbom-<component>-<target>.cdx.xml` | `application/vnd.cyclonedx+xml` |
| `spdx-json` | `sbom-<component>-<target>.spdx.json` | `application/spdx+json` |
| `spdx-tag-value` | `sbom-<component>-<target>.spdx` | `text/spdx` |

**Why CycloneDX is the default.** Both are open standards and neither is going away, so the default
is decided by what a document is likely to be *used for* rather than by seniority. CycloneDX
(ECMA-424) composes: a document can carry nested components and state how complete it is, so it
answers "what is in this project" and not only "what is in this repository". It is also what most
security tooling reads first, and the format VEX is expressed in. SPDX (ISO/IEC 5962) is the name a
procurement questionnaire or license-compliance process is more likely to ask for. Set `format:
spdx-json` when that is who the document is for.

Syft can emit more, its own `syft-json`, GitHub's dependency-snapshot format, a bare PURL list, but
those are either vendor-specific or not an SBOM, so Draugr doesn't offer them. Every document it
produces is one a third party can read. An unsupported value is rejected when the Saga loads, naming
the four, rather than failing after the scan has run.

**It is not a control, and this is deliberate.** Every control checks something and returns a
verdict the gate acts on. An SBOM finds nothing, so it has no verdict to give; a control row
that always reads "pass" without having looked is exactly the meaningless green Draugr exists
to remove. So SBOMs are evidence: they never appear in the controls table and never affect
pass or fail, and the console reports what was written where it reports the rest of what the run
did, under `--evidence`:

```
EVIDENCE
  sbom        2 documents (cyclonedx-json)
```

`report.json` lists each document under [`sboms`](report-schema.md#sboms) with its file and digest,
and each target whose inventory failed, with the reason.

### One document per target, or one per product

`scope` decides what each document covers.

| `scope` | Produces |
|---------|----------|
| `component` (default) | one document per distinct repository and image |
| `project` | one document covering the whole release |
| `both` | the per-target documents **and** the assembled one |

Video: [Saga: one SBOM for the whole product, not one per repository](https://youtu.be/JnlBZep7yjo) (1:36).

**Why this exists.** An SBOM is asked for per *product*. A customer questionnaire, EO 14028 and the
CRA all want the bill of materials of the thing you shipped. Draugr scans per repository and image,
so a project with four repositories and three images produces **seven documents and no answer to the
question being asked**.

```yaml
config:
  sbom:
    enabled: true
    scope: project
```

```
EVIDENCE
  sbom        1 project document (cyclonedx-json)
```

The assembled document is written as `sbom-project.cdx.json`. Its root component is the release,
with one node per Saga component beneath it, one per repository or image beneath that, and the
packages beneath those.

**This is assembly, not merging.** A generic merge tool has a pile of documents and has to guess how
they relate. Draugr is handed a release containing named components containing named targets. The
hierarchy is declared, so it does not have to be inferred.

That matters for the question a merge usually destroys. When `requests 2.19.1` appears in three
components, deduplicating to one entry answers *what do we ship* and loses *who ships it*, which
is what a triager needs the moment a CVE lands; keeping three entries answers the second and makes
any consumer counting packages report a meaningless number. So Draugr keeps **one entry per
package** and a **dependency graph** saying which targets contain it, and both questions are
answerable from the same document. Two versions of one library stay two packages.

`scope: project` replaces the per-target documents rather than adding to them. You asked for a
document covering the product. Use `both` when you want the parts as evidence for the whole.

**CycloneDX only.** `project` and `both` require `format: cyclonedx-json`, and `draugr validate` refuses
any other format before a scan runs. SPDX expresses containment through relationships and could carry this, but
assembling it correctly is different work, and a half-right SPDX document would be worse than
declining because nothing about it would look wrong.

**Where the documents go.** `-o <dir>` writes them beside `report.json` and `results.sarif`, and any
configured publisher delivers them alongside its reports, including with no `reports` at
all, if the inventory is the only output you want. Filenames are `sbom-<component>-<target>` plus
the suffix for the format, with the target slugged so two images in one component can't collide.
A repository that lists `paths` is named with them, so one repository listed once per subtree, as
`url: .` with `paths: [app]` and again with `paths: [checkout]`, writes `sbom-api-app.cdx.json` and
`sbom-api-checkout.cdx.json`, and gets one node per subtree in the project document.

There is no `--format sbom`: a run produces one document per target, and a format that writes
several files has no meaning on stdout.

**If Syft is missing, the scan fails.** Generation errors are reported under `(sbom)` and make the
run incomplete, exactly as a missing scanner does. You asked for an inventory and didn't get one,
and silence would let you believe you had it. `--allow-scan-errors` accepts the partial result if
that's what you want; the error is still reported either way.

Deduplicated by target: several controls scan the same repository, and its inventory is one
document however many touched it. The same image referenced by two components is likewise one.

## `fragments`

Merge other files into this descriptor. See [split a Saga across
files](../guides/saga-fragments.md) for the monorepo shape.

```yaml
fragments:
  # Local: a path relative to the file that names it.
  - path: "**/draugr.saga-fragment.yaml"

  # Remote: the same shape as a repository, plus which files to read.
  - url: https://github.com/acme/platform.git
    revision: v2.4.0
    path: "components/**/draugr.saga-fragment.yaml"
```

| Field | Meaning |
|-------|---------|
| `path` | **Required.** Which files to read. Globs use the same dialect as `paths` and `ignore`, `*` within a segment, `**` across them. Relative to the file that names it, so `../shared/x.saga-fragment.yaml` works. |
| `url` | A git repository to read from. Omit for a local path. |
| `revision` | Branch, tag or commit. **Required with `url`**, and not defaulted. See below. |

**A fragment adds scope, adds attributed suppressions, or contributes a setting that can only add
findings. It cannot change policy.** It may carry `components`, `config.exclude`, further
`fragments`, and the short list of control settings in the table below. Nothing else. `release`,
`config.gate`, a component's own `controls` and any other control setting are rejected, naming the
rule. That is what makes a
`fragments:` line safe to review: pulling a file in can never quietly lower your gate or switch a
control off, and the worst it can do is add suppressions, which are individually attributed and
counted in the report.

| Setting a fragment may contribute | What it does |
|---|---|
| `config.controls.provenance.signers` | Adds signers to the descriptor's own, so an organization can declare who signs what once and include it everywhere. |

A contributed setting is **appended, never assigned**: the descriptor's own values stay, and the
fragment's are added after them. `report.json` records which file each one came from, under
`descriptor.contributed`, so a reviewer can find out which included file expects an identity nobody
reading the descriptor declared. The same map names the configuration file behind each control
default that reached the descriptor, keyed by the setting's path, as `secrets.gitleaks.history`;
[the report schema](report-schema.md#what-each-descriptor-source-carries) lists both kinds of key.

`config.controls.provenance.unmatched` and `trustRoot` are **not** on the list. Whether an
uncovered image is a gap or a fact about the ecosystem, and which certificate roots are trusted,
stay with whoever answers for the verdict.

**Components merge by name**, and their surfaces union. `exposure`, `criticality`, `builtBy` and
each label key take the value of the first file that sets them, the root descriptor first; the
guide gives [the full order](../guides/saga-fragments.md#precedence).

**A pattern that matches nothing is an error.** Somebody wrote the line on purpose, so silence from
it is indistinguishable from a typo, and the result would be a descriptor scanning less than it
claims. If a product genuinely has no components on one cloud, do not list that pattern.

**A remote fragment must name a revision.** Defaulting to the repository's default branch would
make your gate change with no commit in your own repository. A tag is fine; the commit it
resolved to is recorded, so a tag that moves is visible afterwards.

Fragments are files named `*.saga-fragment.yaml` (or `.yml`), with [their own
schema](https://draugr.dev/schema/draugr.saga-fragment.schema.json). A fragment has no `release:`,
so validating one against the Saga's schema would report every valid fragment as broken. `draugr
validate` checks a fragment on its own, and `draugr schema --fragment` prints the schema this build
enforces.

```bash
draugr validate azure.saga.yaml --resolved   # the merged descriptor, with sources
```

## `references`

Links to manual or human-performed controls (threat model, architecture diagram, …). Each entry
needs both `type` and `link`:

```yaml
references:
  - type: ThreatModel
    link: https://example.com/threat-model
```
