---
title: Run Draugr in a container
description: Build an image holding Draugr and the scanners a first scan runs, from the Dockerfile in the repository, and scan a checkout with it.
section: Guides
order: 32
---

# Run Draugr in a container

[`contrib/docker/Dockerfile`](../../contrib/docker/Dockerfile) builds an image holding Draugr and the
scanners a first scan runs: Trivy, Semgrep, Gitleaks, gosec, govulncheck, retire.js, Syft and
cosign, with the Python, Node and Go runtimes they need. You build it on your own machine; Draugr
publishes no built image.

## Build the image

```bash
docker build -t draugr https://github.com/draugr-dev/draugr.git#main:contrib/docker
```

Docker fetches the Dockerfile from the repository, so no checkout is needed. The build installs the
latest release of Draugr, then the scanner versions that release pins, each downloaded from its
maker.

Two build arguments change what goes in:

| Argument | Default | Effect |
| --- | --- | --- |
| `DRAUGR_VERSION` | `latest` | The release to build, such as `v0.191.0`. Pin it to choose which Draugr, and so which scanner versions, the image holds. |
| `EXTRA_TOOLS` | none | More tools to install, such as `grype osv-scanner nuclei`, for a descriptor that turns them on. |

```bash
docker build -t draugr --build-arg DRAUGR_VERSION=v0.191.0 --build-arg EXTRA_TOOLS="grype" \
  https://github.com/draugr-dev/draugr.git#main:contrib/docker
```

Each tool is a layer of its own, so `docker history draugr` shows what each one adds. The base
images are named by tag rather than digest, and `docker build --pull` fetches their latest builds,
security fixes included, where a plain rebuild reuses the copies Docker already holds.

Draugr is cached the same way. With the default `DRAUGR_VERSION=latest`, the step that installs it
reads the same each time, so a plain rebuild keeps the release it installed the first time, and the
scanners that release pins. To move to a new release, name it, `--build-arg
DRAUGR_VERSION=v0.202.3`, which runs that step and the ones after it again, or build with
`--no-cache`.

## Scan a checkout

From the root of the repository to scan:

```bash
docker run --rm \
  -v "$PWD":/work \
  -v draugr-feeds:/opt/draugr/feeds \
  -v draugr-data:/opt/draugr/data \
  draugr scan --kev cache --epss cache
```

Everything after the image name is a `draugr` command, so `draugr doctor`, `draugr validate` and
the rest run the same way. Run `doctor` on your descriptor first to check that the image holds
every tool its scan runs. Without a descriptor, `doctor` checks every tool Draugr can run, and lists
as missing the ones the recipe leaves out:

```bash
docker run --rm -v "$PWD":/work draugr doctor draugr.saga.yaml
```

**`--kev cache` and `--epss cache` rank findings by what is being exploited**, using the copies the
container fetched. A CVE on KEV, CISA's list of known exploited vulnerabilities, becomes critical, and
its fix comes first among findings of the same priority. A CVE's EPSS score is FIRST's estimate, from 0
to 1, of how likely it is to be exploited, and at 0.5 or more the CVE goes up one severity. On a project
that pins `log4j-core` 2.14.1, two findings are on KEV, and EPSS raises two others:

```console
SIGNALS
  KEV    2 findings listed
  EPSS   2 findings raised
  floor  nothing raised
```

Without the flags, the scan reads a feed only if the descriptor names it, with `kev` or `epss` under
[`config.exploitability`](../reference/saga-schema.md#configexploitability). If yours does, leave the
flags out, because a flag overrides the descriptor.

**Before a scan, the container fetches the feeds that scan reads:** the ones the descriptor or a flag
asks for, and the Go vulnerability database when the scan runs govulncheck or reads KEV or EPSS.
Without a descriptor it always fetches the Go database. Where it cannot tell which feeds the scan
reads, it fetches KEV, EPSS and the Go database, and says why. An image holding a Draugr older than
v0.211.1 does that for every scan of a descriptor. To move to a newer release,
[build it again](#build-the-image) with `--no-cache`, or with a newer `DRAUGR_VERSION` if you pin one.

A copy fetched in the last 24 hours is kept, so with the `draugr-feeds` volume this is a quick check
after the first run. If a download fails and the volume holds an older copy, the scan uses that copy.
With no copy, the container stops before the scan. A scan run with `--offline`, or with
`-e DRAUGR_OFFLINE=1` on `docker run`, fetches nothing and uses what the volume holds.

**The two volumes keep what goes stale out of the image.** `draugr-feeds` holds the feeds, and
`draugr-data` holds what the scanners download as they run, such as Trivy's database and the Go
modules govulncheck and gosec read. Without them each run downloads all of it again.

**The scan runs as user 1000.** A checkout owned by any user can be scanned, as can a repository
mounted below `/work`, when user 1000 can read its files. To write a report into it, make `/work`
writable by user 1000; the file belongs to that user.

**Mount a whole repository.** A Git worktree or a submodule mounted on its own keeps its Git data in
a folder the container does not see, so the scan reports that it is not a git repository. Do not run
`git init` there; scan a clone of it instead.

## Scan an image

The image scan reads an image from a registry the container can reach. For an image only the host's
Docker holds, push it to a registry first, even one on `localhost`. The other way is to mount the
host's Docker socket, as
[the `images` control](../../internal/controllers/images.md#from-inside-a-container) describes,
with the socket's group added so user 1000 can open it:

```bash
docker run --rm \
  -v "$PWD":/work \
  -v draugr-feeds:/opt/draugr/feeds \
  -v draugr-data:/opt/draugr/data \
  -v /var/run/docker.sock:/var/run/docker.sock \
  --group-add "$(stat -c %g /var/run/docker.sock)" \
  draugr scan --kev cache --epss cache
```

Mounting the socket gives the container root on the host. Mount it only into a container you would
trust with the host itself.

## Give the image to somebody else

Passing a built image on, or pushing it to a registry other people pull from, hands out every program
inside it, and their licenses ask you to include their texts and, for some, the source code. Two more
targets in the recipe collect both from the versions the image holds:

```bash
git clone https://github.com/draugr-dev/draugr.git
docker build --target distributed -t draugr-distributed draugr/contrib/docker
docker build --target sources -t draugr-sources draugr/contrib/docker
```

`distributed` is the same image with the license and notice texts in `/usr/share/doc/draugr-image`;
Debian's packages keep theirs in `/usr/share/doc`. `sources` holds no program, only the source of the
Debian packages, of Semgrep and the libraries it ships, and of each Go module whose license asks for
it. Publish the two together and keep the source available for as long as you offer the image.

Build both from one checkout, one after the other, so the second reuses the first's layers and the
source matches the image. The build stops when a program has no license text it can find, or when a
download differs from the hash recorded for it. It reads the tools the recipe installs by default, so
review the licenses of anything you add with `EXTRA_TOOLS` yourself.
