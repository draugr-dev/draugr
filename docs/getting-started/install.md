---
title: Install
description: Install Draugr and the scanners its controls need, and verify the download.
section: Getting started
order: 10
---

# Install

Draugr is a single binary that orchestrates external scanners. **Install Draugr first** (below),
then let it fetch the scanners its controls need. See [Scanners](#scanners-the-tools-draugr-runs).
Once you're set up, head to the [quickstart](quickstart.md) for your first scan.

## Install script (recommended)

One line, latest release, Linux and macOS:

```bash
curl -fsSL https://draugr.dev/install.sh | sh
```

It detects your OS and architecture, installs to `~/.local/bin`, and tells you if that isn't on
your `PATH`.

**It verifies before it installs, says which checks ran, and installs nothing if one fails.**
Install [cosign](https://docs.sigstore.dev/cosign/) first to get the stronger of the two, which
[verifying releases](../trust-and-operations/verifying-releases.md) covers along with how to run
them yourself.

Piping a script into a shell means trusting the host that served it. If you'd rather not, the
script is [readable in the repo](https://github.com/draugr-dev/draugr/blob/main/install.sh) and
the [manual steps](#from-a-release-by-hand) below do the same work.

Three knobs, all optional. **They go on `sh`, not on `curl`**, where they are silently ignored:

```bash
curl -fsSL https://draugr.dev/install.sh | DRAUGR_INSTALL_DIR=~/bin sh
```

| Variable | Effect |
| --- | --- |
| `DRAUGR_VERSION` | Pin a release (`vX.Y.Z`) instead of tracking the latest |
| `DRAUGR_INSTALL_DIR` | Install somewhere other than `~/.local/bin` |
| `DRAUGR_REQUIRE_SIGNATURE` | Set to `1` to refuse to install unless the signature verifies |

Pick a version to pin from the [releases page](https://github.com/draugr-dev/draugr/releases). In
CI, pin the version **and** require the signature, a build runner shouldn't install anything it
can't prove the origin of:

```bash
curl -fsSL https://draugr.dev/install.sh \
  | DRAUGR_VERSION=vX.Y.Z DRAUGR_REQUIRE_SIGNATURE=1 sh
```

Already have a draugr binary? Update it in place with `draugr self-update`.

## With Homebrew

On macOS or Linux:

```bash
brew install draugr-dev/tap/draugr
```

This installs shell completions too. Installing by the full name also [trusts that formula, and nothing
else in the tap](https://docs.brew.sh/Tap-Trust), which Homebrew 6 and later requires.

Homebrew installs the same archive the release publishes and checks it against the SHA-256 in the
formula. Draugr's release workflow takes that SHA-256 from `checksums.txt` after verifying its cosign
signature.

Update with `brew upgrade draugr`. On a Homebrew install, `draugr self-update` changes nothing and
names that command.

## From a release, by hand

What the install script does, by hand. Grabs the **latest** release, no version to look up:

```bash
tag=$(curl -fsSLI -o /dev/null -w '%{url_effective}' \
  https://github.com/draugr-dev/draugr/releases/latest | sed 's#.*/tag/##')
curl -fsSL "https://github.com/draugr-dev/draugr/releases/download/${tag}/draugr_${tag#v}_linux_amd64.tar.gz" \
  | tar -xz draugr
sudo mv draugr /usr/local/bin/       # or anywhere on your PATH
draugr version
```

Swap `linux_amd64` for `darwin_arm64`, `darwin_amd64`, `linux_arm64`, or `windows_amd64`.

To **pin** a release, set `tag=vX.Y.Z` yourself (pick one from the
[releases page](https://github.com/draugr-dev/draugr/releases)) and drop the first command.

This path doesn't verify anything on its own. See [verifying
releases](../trust-and-operations/verifying-releases.md) for the checksum and signature steps.

## From a release, GitHub CLI

If you already have [`gh`](https://cli.github.com), it handles the download and the platform
suffix for you. Omit the tag to get the latest release, or pass a `vX.Y.Z` to pin:

```bash
gh release download --repo draugr-dev/draugr -p 'draugr_*_linux_amd64.tar.gz'
tar -xzf draugr_*_linux_amd64.tar.gz draugr
sudo mv draugr /usr/local/bin/
draugr version
```

**Verify the download (recommended).** Releases ship a cosign-signed `checksums.txt` and
per-archive SBOMs:

```bash
gh release download --repo draugr-dev/draugr \
  -p 'checksums.txt' -p 'checksums.txt.sigstore.json'
# verify the signature came from Draugr's release workflow (needs cosign)
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/draugr-dev/draugr/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt
# verify your archive matches
sha256sum --ignore-missing -c checksums.txt
```

For the full verification story (cosign, SLSA provenance, SBOMs) see
[verifying releases](../trust-and-operations/verifying-releases.md).

## From source

Requires Go 1.27.1+.

```bash
git clone https://github.com/draugr-dev/draugr.git
cd draugr
make build
./bin/draugr version
```

`make build` produces `./bin/draugr`. To install a verified release into `~/.local/bin` instead
of building, from the same checkout:

```bash
make install-latest
```

## With Go

Requires Go 1.27.1+.

```bash
go install github.com/draugr-dev/draugr/cmd/draugr@latest
```

## In a container

To run Draugr without installing it or its scanners on your machine,
[build an image from the repository's Dockerfile](../guides/docker.md).

## Scanners. The tools Draugr runs

With Draugr installed, add the scanners for the controls you use. The fastest way is to let
Draugr fetch pinned, verified copies into `~/.draugr/bin` (added to your `PATH` automatically). For
another directory, such as a CI runner's tool cache or a container whose home is read-only, set
[`DRAUGR_HOME`](../reference/cli.md#environment) to its absolute path first; the tools, and what they
write as they run, go there. Go's module and build caches, which gosec and govulncheck fill, stay
where Go keeps them; set `GOMODCACHE` and `GOCACHE` where the home directory is read-only, and
`draugr doctor` checks that both take a write:

```bash
draugr tools install --saga draugr.saga.yaml   # only what this descriptor's scan will run
draugr tools install --all      # everything Draugr can provision, pinned + verified
draugr tools list               # what's pinned, which controls it backs, and what's installed
draugr tools uninstall --all    # remove what install added; --caches also removes tool databases
```

The narrow one first because it is the one to reach for. A small service needs a few of the tools
Draugr can fetch, and every other one is a binary to trust, patch and explain. Take everything when
you are preparing a machine for several projects rather than scanning one.

Prefer your own install (Homebrew, package manager, an existing copy)? That works too. Then run
`draugr doctor` to confirm everything's found:

- [Trivy](https://github.com/aquasecurity/trivy), `images`, `sca`, `iac` and `licenses` controls.
- [Gitleaks](https://github.com/gitleaks/gitleaks), `secrets` control.
- [Semgrep](https://semgrep.dev), `sast` control (default; opt-in [gosec](https://github.com/securego/gosec) for Go).
- [Grype](https://github.com/anchore/grype), opt-in second scanner for `sca` and `images`.
- [OSV-Scanner](https://github.com/google/osv-scanner), opt-in for `sca`, for the PyPA, RustSec,
  Go and Erlang advisories Trivy's and Grype's databases do not carry.
- [retire.js](https://github.com/RetireJS/retire.js), opt-in for `sca`, and the one that finds
  JavaScript no lockfile describes.
- [Nuclei](https://github.com/projectdiscovery/nuclei), `dast` control.
- [kube-bench](https://github.com/aquasecurity/kube-bench), **opt-in** for the `kubernetes`
  control's scored checks, which read a node's filesystem. Needs `kubectl` as well: its CIS checks
  are scripts that invoke it.
- [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck), opt-in for `sca`, and what
  turns a list of known vulnerabilities into the ones this Go code can reach.
- [KICS](https://github.com/Checkmarx/kics), opt-in second scanner for `iac`. Draugr runs it from
  its image with Docker, and `draugr tools install` does not pull the image: run the
  `docker pull` command [its page](../../internal/scanners/kics.md#setup) gives, which pins the digest.
- [Syft](https://github.com/anchore/syft), SBOM generation (`config.sbom`), which is not a
  control.
- `git`, needed for any repository scan (`sca`, `secrets`, `sast`, `licenses`).

Two of these need a language runtime already present: **Semgrep** needs Python 3.10 or newer with
`pip`, and **retire.js** needs Node 18 or newer with `npm`.

`headers`, `tls` and `kubernetes` are native by default and need nothing installed: the
`kubernetes` control reads the cluster through the Kubernetes API unless you opt into
kube-bench for the checks that need a node's filesystem. `draugr doctor` reports which of these
*your* Saga requires, so the list you have to care about is usually shorter than this one.
