# Draugr

> Know which security findings to fix first, [across the scanners you already run](docs/guides/importing-sarif.md). SAST, SCA, secrets, IaC and containers, every finding ranked by exposure, criticality, exploitability and, for Go, reachability.

```bash
curl -fsSL https://draugr.dev/install.sh | sh
draugr tools install   # fetch the scanners a scan here runs, pinned and verified
draugr scan .          # scan this repository, no descriptor needed
```

Installs to `~/.local/bin`, no `sudo`, and installs nothing if the archive fails [verification](docs/trust-and-operations/verifying-releases.md). [Other ways to install](docs/getting-started/install.md) · [See a sample report](https://draugr.dev/demo/cli/report/)

**Nothing to write first.** Three commands in any repository, and its findings come back as one list, most urgent first.

- **The whole system in one run.** Code, dependencies, container images, infrastructure and [cloud accounts](#what-it-checks), with each finding ranked higher where its part of the app is more exposed and more critical.
- **One short list for the team.** A flaw several scanners report is counted once, and each part of the app gets its own pass or FAIL, so nobody reads scanner output to see where the risk is.
- **Self-hosted and open source.** Apache-2.0, run in your terminal and your CI with no account or service of ours, and nothing about your code goes to a third party unless you turn on [a scanner that sends it](docs/trust-and-operations/what-a-scan-does.md), which `draugr doctor` names before a scan.
- **Every exception on record.** A finding set aside stays in the report with its reason and the last commit to change it.

[![CI](https://github.com/draugr-dev/draugr/actions/workflows/ci.yml/badge.svg)](https://github.com/draugr-dev/draugr/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draugr-dev/draugr/badge)](https://scorecard.dev/viewer/?uri=github.com/draugr-dev/draugr)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13631/badge)](https://www.bestpractices.dev/projects/13631)
[![Latest release](https://img.shields.io/github/v/release/draugr-dev/draugr?sort=semver)](https://github.com/draugr-dev/draugr/releases)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue)](LICENSE)

**Then describe your app in one file, and the order follows your app: who can reach each part, and what the business loses when it stops.**

Every application carries problems nobody put there on purpose: a library that turned out to have a
hole in it, a password committed by accident, a server setting that leaves a door open. Draugr finds
them, works out which ones actually matter for *your* app, and answers the question you are really
asking before a release, **is this safe to ship?**

It runs the established open-source scanners for you, Trivy, Semgrep, Gitleaks and others, so there
is nothing to choose between, wire up, or read five of. You describe what you built, once, in one
file: where the repositories are, what images it builds, what it exposes, what infrastructure it
runs on. Draugr picks the checks that apply, runs the right tool for each, and produces evidence you
can hand to somebody else. Bring the scanners you already pay for, or use the open-source defaults.

Findings are **ranked**, not listed. A scanner's "critical" describes a flaw in the abstract,
how bad it could be at its worst, anywhere. The same flaw is act-now in the service strangers can
reach and backlog in the internal tool three people use, and no scanner can tell those apart because
the difference is in the file you wrote, not in the code. And [`draugr diff`](docs/guides/pr-diff.md)
gates a pull request on **new** findings only, so inheriting two hundred existing ones does not
block every change.

**[Quickstart](#quickstart)** · [See it in action](#see-it-in-action) ·
[What it checks](#what-it-checks) · [In your pipeline](#in-your-pipeline) ·
[Documentation](#documentation) · [What Draugr doesn't promise](#what-draugr-doesnt-promise) ·
[Security](#security--supply-chain)

## See it in action

<img src="docs/assets/scan.svg" width="900" alt="A draugr scan of the demo sandbox: a FAIL verdict, the four priority bands, the two controls that ran with their priority counts, what each was measured against, a per-component verdict, the signals that raised findings and what reachability analysis concluded, an accepted risk, then the ranked findings. The fifth is jQuery 1.8.3, marked as being on CISA's exploited catalog, and the seventh as deprecated.">

**Priority (P1–P4) is not severity.** Severity says how bad a flaw is at its worst, anywhere.
Priority weighs that against how exposed and how important the part of your app it sits in is, which
no scanner can work out, because it is not in the code.

**[draugr-dev/draugr-demo](https://github.com/draugr-dev/draugr-demo)** is a deliberately
vulnerable app wired to Draugr: every control lights up, findings land in the repo's
**Security → Code scanning** tab, and its example pull requests show the new-vs-fixed diff.

## Quickstart

```bash
curl -fsSL https://draugr.dev/install.sh | sh
```

Installs to `~/.local/bin`, no `sudo`, and installs nothing if the archive fails
[verification](docs/trust-and-operations/verifying-releases.md). The script is [readable in the
repo](install.sh).

Or with Homebrew, on macOS or Linux:

```bash
brew install draugr-dev/tap/draugr
```

A download by hand, the GitHub CLI and `go install` are in the [install
guide](docs/getting-started/install.md).

```bash
draugr tools install   # fetch the scanners a scan here runs, pinned and verified
draugr scan .          # scan this repository, no descriptor needed
```

`tools install` reads the tree as `draugr init` does, or the descriptor beside it, so a small service
gets the few scanners it runs rather than every one Draugr can provision. `--all` when you are
preparing a machine for several projects.

Then describe what you actually ship, with `draugr init` writing a first draft:

```yaml
project: my-app
release:
  version: "1.0"
config:
  controls:
    images:
      enabled: true
components:
  - name: web
    images:
      - image: alpine:3.19
```

```bash
draugr scan draugr.saga.yaml            # console summary; exits non-zero on fail
draugr scan draugr.saga.yaml -o out/    # also writes report.json + results.sarif
draugr scan draugr.saga.yaml --format markdown   # or html, junit, json, sarif
```

**Your editor already knows this file.** Draugr's
[JSON Schema](https://draugr.dev/schema/draugr.saga.schema.json) is registered with
[SchemaStore](https://www.schemastore.org/), so any `*.saga.yaml` gets completion, hover docs and
typo warnings on open with nothing to configure.

Or let discovery write the descriptor for you:

```bash
draugr survey github repos --org my-org -o draugr.saga.yaml
draugr survey k8s images --namespace prod -o draugr.saga.yaml
```

Full walkthrough: [quickstart](docs/getting-started/quickstart.md).

**Want Draugr set up on your open-source project?** Ask in [the pinned discussion](https://github.com/draugr-dev/draugr/discussions/1370) with the repository's link. We'll open a pull request that adds a descriptor tuned to the project and a workflow, and says what's worth fixing and what was set aside.

## What it checks

Each control is backed by a tool Draugr executes rather than bundles, so every scanner stays under
its own license, and you can swap it.

| Control | Looks for | By default |
|---|---|---|
| `sca` | known flaws in the libraries you depend on | Trivy, Grype, OSV-Scanner and Mend opt-in |
| `secrets` | passwords and keys committed by accident | Gitleaks |
| `sast` | patterns in the code you wrote that let somebody in | Semgrep, gosec opt-in for Go |
| `iac` | settings that leave a door open, in Terraform, Kubernetes and Dockerfiles | Trivy, KICS opt-in |
| `images` | what is baked into your container images | Trivy, Grype opt-in |
| `licenses` | terms attached to code you did not write | Trivy |
| `dast` | problems only visible from outside a running app | Nuclei, authenticated, and from an OpenAPI spec |
| `headers` | how your site answers a browser | native |
| `tls` | certificates and encryption | native |
| `kubernetes` | your Kubernetes cluster, against the CIS benchmarks | native, kube-bench opt-in |
| `cloud` | your cloud account as it is, against the CIS benchmarks | Prowler |
| `threats` | whether anything you talk to is on a public blocklist | abuse.ch URLhaus |
| `provenance` | whether an image is signed by the builder you expect | Sigstore cosign |

Every scanner, what it sends and whose terms it carries:
[integrations catalog](docs/reference/catalog.md).

Alongside them: content-hash caching, an SBOM per repository and image, KEV/EPSS enrichment,
per-control gate thresholds, and suppressions that stay in the report **with the reason someone
gave** rather than disappearing.

## In your pipeline

The first-party GitHub Action installs Draugr, and with `tools: true` the scanners the descriptor
needs. On a pull request it compares the head with the base, posts the findings the change adds and
fixes as one comment, and fails on a new P1 finding. On a push to `main` it runs the full scan,
fails on any P1 finding, and sends every finding to the Security tab as one **Draugr** tool.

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

Save it as `.github/workflows/draugr.yml` and commit it with the `draugr.saga.yaml` that
`draugr init` wrote. The upload needs code scanning, which public repositories have and private ones
get with GitHub Advanced Security; without it, delete the last step. To block a merge on a failing
run, make the `draugr` check a [required status
check](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches#require-status-checks-before-merging)
in the branch's protection rule or ruleset.

[GitHub Actions](docs/guides/github-action.md) · [Code scanning](docs/guides/code-scanning.md):
findings in the Security tab · [GitLab](docs/guides/gitlab-ci.md): an include, GitLab's own report
formats, a sticky merge-request comment · [Azure Pipelines](docs/guides/azure-pipelines.md): a step
template · [pre-commit](docs/guides/pre-commit.md): a hook that fails a commit adding a finding

**From an AI coding assistant.** Ask one to check a change and it will, using whatever scanner it
finds over a scope it chose. `draugr mcp` serves Draugr over the [Model Context
Protocol](https://modelcontextprotocol.io) so it reads your *committed* descriptor instead. A scan
that does more than read the checkout, such as probing a live host or sending data to a third
party, asks you first.

```bash
claude mcp add draugr -- draugr mcp
```

See [use Draugr from an AI coding assistant](docs/guides/ai-agents-mcp.md).

[![Glama score for the Draugr MCP server](https://glama.ai/mcp/servers/draugr-dev/draugr/badges/score.svg)](https://glama.ai/mcp/servers/draugr-dev/draugr)

## Documentation

**[Documentation index →](docs/README.md)**

- [Quickstart](docs/getting-started/quickstart.md): install, first scan, first survey, CI
- [Concepts](docs/concepts/saga.md): the descriptor, controls, scanners, the verdict
- [Saga schema](docs/reference/saga-schema.md) · [CLI reference](docs/reference/cli.md):
  every field, every flag
- [Integrations catalog](docs/reference/catalog.md): every scanner, with licenses and terms
- [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## What Draugr doesn't promise

A passing verdict means the controls you configured found nothing they were looking for. It is not a
statement that your software is secure. It is silent about anything your descriptor does not
declare, controls you did not enable, and whatever the underlying scanners miss. License findings
are information, not legal advice. Draugr is provided under Apache-2.0 **without warranty**.

The details, including whose terms the scanners carry and your responsibility for authorization
when scanning live endpoints: [scope and disclaimer](docs/trust-and-operations/disclaimer.md).

## Security & supply chain

A security tool should hold itself to what it checks. Draugr does:

- **Standard output.** Every finding is normalized to **SARIF 2.1.0** (OASIS), so results flow
  into GitHub / GitLab / Azure DevOps code scanning and any SARIF-aware tool.
- **Signed releases and provenance.** Release archives' `checksums.txt` is **keyless-signed with
  cosign** (Sigstore) into a `checksums.txt.sigstore.json` bundle, and each release publishes
  **SLSA build-provenance** attestations (`gh attestation verify …`); verify before installing
  ([recipe](docs/trust-and-operations/verifying-releases.md)).
- **SBOMs.** A Syft **SBOM** is published for every release archive.
- **Verified tooling.** `draugr tools install` fetches scanners pinned by **SHA-256** and, where
  the upstream signs them, verifies the **cosign** signature too, and cosign itself is
  installable, so verification is self-sufficient.
- **We scan ourselves.** Draugr runs its own scan on every pull request to this repository,
  static analysis included (Semgrep and gosec through the `sast` control, and gosec again in
  `golangci-lint`), and the findings are in the repository's Security tab. Supply-chain posture is
  tracked on the [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/draugr-dev/draugr).
- **Report a vulnerability.** See [SECURITY.md](SECURITY.md).

## Development

Requires Go 1.27.1+. `make build` builds `./bin/draugr`; `make gate` runs the full local gate (fmt,
vet, lint, race tests with coverage and govulncheck). See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Draugr is licensed under the [Apache License 2.0](LICENSE).
