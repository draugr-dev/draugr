# Controller: `images` (container image scanning)

- **Industry term:** Container image scanning
- **Scope:** component
- **Status:** ✅ implemented
- **Scanners:** [`trivy`](../scanners/trivy.md) (default); [`grype`](../scanners/grype.md) (opt-in)
- **Resource:** a component's `images:`

## What it does

Plans one scan per image declared on a component, runs the image scanner(s), and
aggregates + deduplicates findings into a per-control result with a severity summary.

What [`trivy`](../scanners/trivy.md) reads of each image's Go binaries also ranks the component's
Go dependency findings: one that no binary built from its `go.mod` installs drops a level, as
[Shipped](../../docs/concepts/prioritization.md#shipped)
describes.

With [`config.reachability.analyzers: [govulncheck]`](../../docs/reference/saga-schema.md#reachability-for-go),
a finding on a Go program in an image drops a level where no program there contains the vulnerable
function. [Go programs in images](../scanners/govulncheck.md#go-programs-in-images) says what is
downloaded and what stays undecided.

## Scanning an image before it is pushed

[`trivy`](../scanners/trivy.md) reads an image from the local Docker daemon where the daemon holds
it, and from its registry otherwise. An image built in the same job can be scanned before anything
leaves the runner: declare the tag the build gave it, scan, and push only once the gate passes.

```yaml
components:
  - name: app
    images:
      - image: app:${{ GITHUB_SHA }}
```

```bash
set -e
docker build -t app:$GITHUB_SHA .
draugr scan draugr.saga.yaml     # exits non-zero when the gate fails, so nothing below runs
docker tag app:$GITHUB_SHA registry.example.com/app:$GITHUB_SHA
docker push registry.example.com/app:$GITHUB_SHA
```

`${{ GITHUB_SHA }}` is replaced with the `GITHUB_SHA` environment variable when the descriptor is
read, so the scan runs where that variable is set and the build tags the image with the same value.
See [Substitution](../../docs/reference/saga-schema.md#substitution).

### From inside a container

A scan that runs in a container, such as a CI job that runs in a container image, cannot see the
daemon that built the image. Push the image to a registry the scan can reach before scanning it. A
registry on `localhost`, such as a CI service container, is enough, and the image need not leave
the runner.

The other way is to mount the daemon's socket into the scan's container, with
`-v /var/run/docker.sock:/var/run/docker.sock`. Trivy then reads the image through it, with no
`docker` CLI installed in the container. Anything that runs in that container can then control
every container on the host and gain root on it, so mount it only into a container you would trust
with the host itself. Where the socket is elsewhere, set `DOCKER_HOST` to it, such as
`unix:///run/user/1000/docker.sock` for a rootless daemon.

Without a daemon, Trivy asks the registry, and Docker Hub answers `401 unauthorized` for an image it
does not hold as it does for one that needs a login. **Errors** lists both causes, with the fix for
each.

[`grype`](../scanners/grype.md) reads registries only. With Grype alone, an image only the daemon
holds is reported under **Errors** as in the local Docker daemon only, with the two ways to read
it: enable `trivy`, or push the image to a registry first. A registry on `localhost`, such as a CI
service container, is enough.

## Private registries

Both scanners read registry credentials where `docker login` stores them,
`~/.docker/config.json` and the credential helpers it names. In a workflow, the registry's login
step before the scan is all a private image needs:

```yaml
- uses: docker/login-action@v3
  with:
    registry: ghcr.io
    username: ${{ github.actor }}
    password: ${{ secrets.GITHUB_TOKEN }}
- uses: draugr-dev/draugr@v0
```

The [GitHub Action guide](../../docs/guides/github-action.md) covers the action's own inputs.

`draugr doctor` checks each image before a scan: the local daemon first, then the registry's
manifest with the stored credential. An image the registry refuses is reported under **Errors**
with the registry's answer, and, where a login would change it, the `docker login` command to run.

## CPE matches

`cpeMatches` decides whether a finding counts when [`grype`](../scanners/grype.md) matched it only
through a CPE, a product identifier built from the package's name and version. On an Alpine image,
Grype looks in the NVD by CPE for a flaw Alpine's own data does not list, and the match is either a
wrong one or a real flaw Alpine has not assessed. `report`, the default, counts each, with `cpe`
beside its package. `suppress` lists each under ACCEPTED with the reason `matched by CPE only`, out
of the counts and the gate. A component's setting replaces the project's.

The default is `report` because most of these matches are real. Checked one by one on an Alpine 3.22
image with `sqlite-libs` and `python3`, 22 of 25 were flaws in the image that Alpine had not
patched, four of them P1, and 3 were wrong matches, such as a flaw in the `sqlite3` shell on an
image with no shell. Nothing in Grype's match tells the two apart, so `suppress` hides both.

```yaml
config:
  controls:
    images:
      cpeMatches: suppress   # set aside every finding matched only by CPE, real ones included
```

[CPE matches](../../docs/reference/saga-schema.md#cpe-matches) in the Saga reference says which
matches are marked.

## Kernel headers

A kernel advisory that a scanner matched to a kernel headers package, such as `linux-libc-dev`,
through the kernel source it is built from ranks P4, marked `↓ kernel headers`, from `trivy` and
`grype` alike. The package holds the kernel's headers and none of its code, and a container runs on
its host's kernel. The finding stays counted and listed.
[Kernel headers](../../docs/concepts/prioritization.md#kernel-headers) says which packages and
matches it covers.

## Links

- Glossary: [Container image scanning](../../docs/reference/glossary.md#container-image-scanning)
- Saga reference: [`docs/reference/saga-schema.md`](../../docs/reference/saga-schema.md)
