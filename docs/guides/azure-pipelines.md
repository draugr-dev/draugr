---
title: Use in CI with Azure Pipelines
description: Run Draugr in Azure DevOps, surface findings in the Tests tab, and post a sticky pull-request comment.
section: Guides
order: 15
---

# Use in CI (Azure Pipelines)

There is no extension to install and no service connection to create. Draugr is a single binary.

## Set it up

Copy [`azure-pipelines/draugr.yml`](https://github.com/draugr-dev/draugr/blob/main/azure-pipelines/draugr.yml)
into your repository as `.azure/draugr.yml`, then:

```yaml
# azure-pipelines.yml
trigger:
  branches:
    include: [main]
pr: none          # Azure Repos ignores this. See Pull requests below

pool:
  vmImage: ubuntu-latest

steps:
  - template: .azure/draugr.yml
    parameters:
      saga: draugr.saga.yaml
```

That installs Draugr, provisions the scanners, scans, gates a pull request on what it introduced,
and publishes findings to the Tests tab.

A pull request that adds the repository's first descriptor has none on the target branch, and is
compared against no findings instead: every finding is new and the gate applies to them.

| Parameter | Default | |
|---|---|---|
| `saga` | `draugr.saga.yaml` | the descriptor to scan |
| `mode` | `auto` | `auto` gates a push on the descriptor and a pull request on what it introduced. `scan` gates every build on the descriptor, and `diff` runs only the pull request's comparison |
| `version` | latest | pin a release. **do this for real pipelines** |
| `tools` | `true` | provision the scanners the controls need |
| `failOnNewPriority` | `P1` | fail a pull request on a new finding at or above this priority. Set it empty to apply the descriptor's [`config.gate.failOnNew`](../reference/saga-schema.md#configgate) instead, which a release without `draugr diff --saga` ignores |
| `diffView` | `findings` | what the pull-request comment says: a row per finding, or `actions` grouped into the things somebody would do |
| `trustDescriptorChange` | | the digest a failing diff printed for the pull request's descriptor, which then decides the gate in place of the base's. See [when a pull request changes its own descriptor](pr-diff.md#when-a-pull-request-changes-its-own-descriptor) |
| `cacheDir` | | keep scan results in this directory and reuse them for a target that has not changed. A `Cache@2` task keeps it between builds: see [caching](caching-and-performance.md#on-gitlab-and-azure) |
| `cacheReadOnly` | `false` | read that cache and write nothing to it |
| `publishResults` | `true` | Tests tab and build artifacts |

**Copy it rather than referencing it remotely.** Azure can pull a template from a GitHub
repository resource, but that needs a service connection and means your pipeline changes when we
change the template. A copied file is one `curl` to update and pinned by your own git history.

### Two one-time settings

Neither can come from a descriptor or a template, and both are needed before Draugr can comment on
a pull request. Skip them and everything else still works.

1. **Build validation policy**. Without one there are no pull-request builds at all.
   *Project settings → Repositories → your repo → Policies → your branch → Build Validation → `+`*.
   Start it **optional**, not required.
2. **`Contribute to pull requests`** for **`<Project> Build Service`**,
   *Project settings → Repositories → your repo → Security*. Without it the comment gets a 403
   while the token is perfectly valid.

Draugr names both in its error messages, so a failure points at the fix.

To scan an image before pushing it, see [Scanning an image before it is pushed](../../internal/controllers/images.md#scanning-an-image-before-it-is-pushed).

## Pull requests

**Azure Repos ignores `pr:` in YAML.** Silently, no build, no warning. Pull-request builds come from
the build validation policy above. (`pr:` works only when the pipeline's source is GitHub or
Bitbucket, which is why the key exists.)

### A sticky comment

The template posts one for you: `Gate on new findings` puts what the pull request introduced on it,
updated in place on each push rather than stacking a copy per run. Its scans run with `--no-publish`
on a pull-request build, so a publisher in the descriptor posts nothing there.

In a pipeline you write yourself, add the publisher to the Saga and the Markdown report goes on the
pull request:

```yaml
config:
  publishers:
    - kind: azure-pr-comment
```

Everything else defaults from the pipeline environment, and off a pull request it does nothing, so
the same descriptor works on push builds and on a laptop. `SYSTEM_ACCESSTOKEN` must be mapped into
the step; Azure does not expose it to scripts by default.

`config.publishers` is what a destination delivers; `--report` is what gets written to disk. Different
destinations, so the `markdown` entry above is what the comment needs regardless of `--report`.

If a branch policy requires all comments resolved before merging, someone has to resolve Draugr's
thread. It is created active, like any other.

### Gating on new findings

`mode: auto` does this for you. Written out, it is two scans and a comparison:

```yaml
  - script: |
      set -euo pipefail
      target="${SYSTEM_PULLREQUEST_TARGETBRANCH#refs/heads/}"

      # The commit the pull request was merged onto, or the branch's tip where this is not that merge.
      base="origin/$target"
      parents=$(git log -1 --format=%P "$BUILD_SOURCEVERSION")
      if [ "${parents#* }" = "$SYSTEM_PULLREQUEST_SOURCECOMMITID" ]; then
        base="$BUILD_SOURCEVERSION^1"
      fi

      git checkout -q --detach "$base"
      draugr scan draugr.saga.yaml --no-gate --no-publish --report sarif -o "$(Pipeline.Workspace)/base"

      git checkout -q --detach "$BUILD_SOURCEVERSION"
      draugr scan draugr.saga.yaml --no-gate --no-publish --report sarif -o "$(Pipeline.Workspace)/head"

      draugr diff "$(Pipeline.Workspace)/base/results.sarif" \
                  "$(Pipeline.Workspace)/head/results.sarif" \
                  --publish --fail-on-new P1 --view actions
    displayName: Gate on new findings
    condition: eq(variables['Build.Reason'], 'PullRequest')
    env:
      SYSTEM_ACCESSTOKEN: $(System.AccessToken)
```

`--view actions` decides what the comment says. It groups the change into the things somebody would
do, so six advisories in one library are one upgrade; drop it for a row per finding. The reusable
template takes it as `diffView`, which also handles an older pinned `version` that does not have
the flag.

Details that are easy to get wrong:

- **`--no-gate` on both scans.** A scan exits non-zero on `FAIL`, which under `set -e` kills the
  step before the diff runs, and the base scan fails on any repository with a backlog. `--no-gate`
  suppresses the verdict's exit code only; a scan that could not *run* still fails. `|| true`
  cannot tell those apart.
- **`--no-publish` on both scans.** Without it each scan runs the descriptor's publishers on code
  that has not merged, beside the comment the diff posts.
- **The merge's first parent as the base.** Azure builds the pull request merged onto one commit of the
  target branch. Compared against the branch's tip instead, a finding fixed there since reads as new in
  the pull request, and one added there reads as fixed by it.
- **`$BUILD_SOURCEVERSION` to get back.** A pull-request build checks out `refs/pull/N/merge`,
  which is on no branch, so `git checkout -` cannot find its way home.
- **Priority, not severity.** `--fail-on-new` takes a band, which folds in the component's exposure and
  criticality, so it blocks a critical finding in something exposed and lets one in a sandbox
  through.

The diff keeps its own comment, so a pipeline running both leaves one for the branch and one for
the delta. See [gate PRs on new findings](pr-diff.md) for how findings are matched across scans.

## Findings in the Tests tab

`--report junit` writes `report.junit.xml`, and `PublishTestResults@2` renders each finding as a
failed test, control and scanner as the suite, rule and location as the name. Each failure carries
the description, the upgrade that clears every failing finding on that package, and a link to the
advisory, so a CVE number is something you can follow. With `--base` and a [gate on new
findings](../reference/cli.md#gating-on-new-findings), only the new findings that met the gate fail,
which are the ones the exit code fails on.

Two conditions matter:

- `condition: succeededOrFailed()` on the publishing tasks. **the run that failed is the one
  whose evidence you want.**
- `failTaskOnFailedTests: false`. The scan has already decided; failing here too reports one
  problem as two.

Azure has no native SARIF ingestion, so `results.sarif` goes to the build artifacts, where another
tool or your editor can read it ([findings in your editor](findings-in-your-editor.md)).

The gate itself needs no wiring: `draugr scan` exits non-zero on `FAIL`, which fails the build.

## What the template does

The [template](https://github.com/draugr-dev/draugr/blob/main/azure-pipelines/draugr.yml) is
readable and commented; the two things worth knowing are that `install.sh` puts Draugr in
`~/.local/bin` and Draugr puts provisioned scanners in `~/.draugr/bin`, so **both** need
`prependpath` on a hosted agent, and that `fetchDepth: 0` is required, since a diff needs the base
branch's commit.

## Server

The [`draugr-api` publisher](reports-and-publishers.md#a-server-that-keeps-your-runs) sends each run
to a Draugr server, which keeps it with the runs before it. Without a server, the scan still decides
the verdict and the gate.

Create an ingest token for the project on your server. It is write-only and scoped to that project.

[Publish runs to a Draugr server](publish-to-a-draugr-server.md) goes from creating the token to the
first run in the console. The hosted server, [app.draugr.dev](https://app.draugr.dev), takes sign-ups
by invitation for now, and you can [ask for one](https://draugr.dev/contact/?about=early-access). A
server you run yourself works the same way at its own address.

Keep it as a secret variable named `DRAUGR_API_TOKEN`, on the pipeline or in a variable group under
*Pipelines → Library*. A group reaches the pipeline once it is linked:

```yaml
# azure-pipelines.yml
variables:
  - group: draugr-server   # holds DRAUGR_API_TOKEN, marked secret
```

Azure gives a script a secret variable only when the step maps it, so add both variables to the
`Scan` step's `env:` in your copy of `.azure/draugr.yml`:

```yaml
# .azure/draugr.yml, the Scan step
env:
  SYSTEM_ACCESSTOKEN: $(System.AccessToken)
  DRAUGR_API_URL: https://draugr.acme.example
  DRAUGR_API_TOKEN: $(DRAUGR_API_TOKEN)
```

Put the address on that step with the token, rather than in a pipeline variable: a pipeline variable
reaches every step, and a scan that publishes with one and not the other fails.

The template publishes from push builds only, as the GitHub Action and the GitLab template do. On a
pull-request build every scan runs with `--no-publish`, so a pull request's run never reaches the
server.

Add the publisher to the descriptor, beside any it already has:

```yaml
# draugr.saga.yaml
config:
  publishers:
    - kind: draugr-api
```

## Several repositories

A Saga's `url` takes a local path, so let the agent check them out. With more than one
`checkout`, Azure puts each repository in a directory named after it under
`$(Build.SourcesDirectory)`, and steps run in `$(Build.SourcesDirectory)`. A relative `url`
resolves against where Draugr runs, so each one names its checkout's directory. Here the pipeline's
own repository is `storefront`:

```yaml
# azure-pipelines.yml
resources:
  repositories:
    - repository: payments
      type: git
      name: integration/payments
steps:
  - checkout: self                      # $(Build.SourcesDirectory)/storefront
  - checkout: payments                  # $(Build.SourcesDirectory)/payments
  - template: .azure/draugr.yml
    parameters:
      saga: storefront/draugr.saga.yaml
      mode: scan
```

```yaml
# storefront/draugr.saga.yaml
components:
  - name: storefront
    repositories:
      - url: storefront
  - name: payments
    repositories:
      - url: payments
```

`mode: scan`, because the pull-request diff checks out the base branch in the working directory,
which here is no repository.

A remote `url:` also works, Draugr shells out to `git`, so it behaves exactly as `git clone` would
on that agent. Letting `checkout:` do it is simpler and keeps Azure's credentials in play.

## Make the second scan cheap

A pull request scans the base as well as the head, which is what makes the two comparable. Caching
Trivy's databases and Draugr's own results makes the pair cost about what one scan does, and a
cache that expired or was never written costs time rather than correctness: the base is still
scanned and both sides still come from the same binary.

Two `Cache@2` tasks ahead of the template do it. See [caching and
performance](caching-and-performance.md#on-gitlab-and-azure) for the keys and for what a hit does
and does not promise, which is worth reading before sharing a cache with pull-request pipelines.

## Verifying the images you sign

Azure Pipelines signs container images with the `Notation@0` task and a certificate in Azure Key
Vault, which pushes the signature into Azure Container Registry. That is the Notary Project trust
model rather than the Sigstore one: a certificate chaining to roots you hold, rather than a
short-lived identity tied to a workload.

The [`provenance`](provenance.md) control checks it. Declare the roots and the subject, and Draugr
runs `notation` against each image:

```yaml
config:
  controls:
    provenance:
      enabled: true
      signers:
        - name: acme-pki
          images: ["acme.azurecr.io/*"]
          x509:
            trustStore: .draugr/truststore/acme-ca.pem
            subject: "C=US, ST=WA, O=Acme, CN=Acme Release Signing"
```

`trustStore` is a PEM file of root certificates, committed beside the descriptor or fetched by the
pipeline before the scan. `subject` is the signing certificate's subject as a comma-separated
distinguished name; run `notation inspect <image>` against something you have signed and copy the
`issued to:` line verbatim, because it has to match exactly.

Draugr writes the trust policy itself, scoped to the image being verified. There is no
`trustpolicy.json` to maintain beside the descriptor, which would be a second place stating who may
sign.

Nothing here contacts a transparency log, so this path works on an agent whose only egress is the
registry.

## Air-gapped and self-hosted agents

[Running air-gapped](air-gapped.md) applies unchanged: `DRAUGR_OFFLINE=1`, a pre-provisioned
`~/.draugr/bin`, and feeds refreshed as their own step. A self-hosted agent with a warm scanner
cache is the fastest way to run Draugr in Azure. The scan itself is usually seconds.
