---
title: "trivy"
description: "Container image vulnerabilities: OS packages and language dependencies baked into an image."
section: Scanners
order: 160
---

# Scanner: `trivy` (container images)

- **Control:** [`images`](../controllers/images.md)
- **Tool:** Aqua **Trivy**, https://trivy.dev
- **Status:** ✅ implemented
- **Target:** container image (`ImageTarget`)
- **License / terms:** Trivy is **Apache-2.0** (permissive). Run via **exec** (no bundling
  required). Trivy's vulnerability **database** has its own distribution terms + pull rate
  limits, review before caching/redistributing.

## What it does

Runs `trivy image --quiet --format json --list-all-pkgs <ref>` to find known vulnerabilities in a
container image's OS packages and bundled libraries, and converts the result to SARIF. Trivy's JSON
names the package, the image and its operating system as fields, where its SARIF names the package
only in prose.

**An operating system Trivy has no advisory data for is reported, not passed.** Trivy names the
distribution and returns nothing for its packages, so the image would read as clean. The image is
listed under Caveats as `unread-files`, with the distribution and `OS packages not checked`, and
the control's line counts it as an operating system not checked. Its libraries are still scanned.
A scan narrowed to libraries with `pkgTypes: [library]` asked for no OS packages, and says nothing.

**A library finding keeps the other identifiers Trivy lists for its vulnerability**, as a
[`trivy-fs`](trivy-fs.md) finding does. An OS package finding keeps none: Trivy lists the
distribution's errata there (`DSA-…`, `RHSA-…`), and one erratum fixes several flaws.

**A kernel advisory on a kernel headers package is held at P4.** On Debian and Ubuntu, Trivy looks
up a package's advisories by the source package it is built from, which matches a headers package
such as `linux-libc-dev` to every advisory against the kernel source `linux`. Such a finding is
marked `↓ kernel headers` and names the source under its row, as Grype's copy of the same match is.
On Red Hat, Trivy looks a package up by its own name, and a `kernel-headers` finding keeps its band.
[Kernel headers](../../docs/concepts/prioritization.md#kernel-headers) says why.

**Every Go binary in the image is listed**, with the module its build information names and the
modules it was linked with, vulnerable or not. A Go dependency finding in a repository of the same
component is compared with the binaries built from its `go.mod`, as
[Shipped](../../docs/concepts/prioritization.md#shipped)
describes. A scan narrowed to `pkgTypes: [os]` lists no binaries, and its image counts as not read
for that comparison.

## Links

- Home / docs: https://trivy.dev
- Repo: https://github.com/aquasecurity/trivy
- Report formats: https://trivy.dev/latest/docs/configuration/reporting/

## Saga options

```yaml
config:
  controls:
    images:
      trivy:
        pkgTypes: [library]                          # skip the OS layer
        dbRepository: [registry.internal/trivy-db:2] # an internal mirror
```

| Option | What it does |
|---|---|
| `pkgTypes` | Which package types to analyze: `os`, `library`, or both (`--pkg-types`). Narrow it when the OS layer is a platform team's responsibility. |
| `dbRepository` | OCI repositories to pull the vulnerability database from, in priority order (`--db-repository`). For runners with no route to a public registry. |

The same two options apply to the `trivy` image scanner and the `trivy-fs` filesystem scanner.
Trivy's `--severity` and `--ignorefile` are deliberately absent: both drop findings inside the
tool, where a suppression cannot be recorded or reviewed. Use `config.exclude` instead.

## Notes

- Integration mode: **exec** (separate process); Trivy must be on `PATH`.
- Trivy reads the image from the local Docker daemon where the daemon holds it, and pulls it from
  its registry otherwise, with the credential `docker login` stored. No local checkout is needed.
- Trivy keeps what it learns about an image in a cache under its cache directory, which one
  `trivy image` at a time can open, and holds it for the whole scan, the pull included. A run's
  image jobs, this scanner's and [`trivy-license`](trivy-license.md)'s, take turns at it, so a slow
  pull delays the next image job rather than failing it. The time spent waiting is
  `stats.toolWaitsMs["trivy"]` in `report.json`. A Trivy outside the run that holds the same cache,
  such as a second Draugr, is waited for between 35 and 40 seconds, and then the job fails with
  Trivy's own message, `cache may be in use by another process`.

## Data

The **vulnerability database**, from `mirror.gcr.io` and `ghcr.io`, which are Trivy's own
defaults in that order. Draugr warms it once before the jobs fan out, and passes
`--skip-db-update` when `--offline` is set so an offline run reads the local copy rather than
reaching out once per job.

Every run passes `--offline-scan`, so no Trivy run resolves a `pom.xml` against a remote Maven
repository.

Every run, and the database warm, passes `--skip-version-check` and `--disable-telemetry`, so
Trivy makes no version-check or telemetry request to `check.trivy.dev`. A Trivy older than 0.63.0
has neither flag and makes no such request.

`config.controls.images.trivy.dbRepository` replaces both with an internal mirror.

**`169.254.169.254`, the cloud metadata address, for an image in `gcr.io`, `*.gcr.io` or
`*-docker.pkg.dev`.** Trivy asks Google's credential helper for a registry token for such an image,
whether or not the image needs one, and the helper tries the machine's metadata server, where a
Google Cloud machine's service-account credentials come from. Nothing about the image is sent to it.
A runner that blocks the address still scans a public image: the request fails and Trivy pulls
without a token. `mirror.gcr.io`, which the database comes from, and every other registry do not
reach it.
