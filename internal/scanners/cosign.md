---
title: "cosign"
description: "Checks that a container image carries a Sigstore signature from the identity the descriptor expects."
section: Scanners
order: 110
---

# Scanner: `cosign` (signature verification)

- **Control:** [`provenance`](../controllers/provenance.md)
- **Tool:** **Sigstore cosign**, https://github.com/sigstore/cosign
- **Status:** ✅ implemented
- **Target:** a component's `images:` (`ImageTarget`)
- **License / terms:** **Apache-2.0** (permissive). Run via **exec**. No account, no key and no
  terms to accept: verification reads what the registry and the public Sigstore instances already
  publish.

## What it does

Runs `cosign verify` against each image, with the issuer and identity the
[`provenance`](../controllers/provenance.md) controller resolved for it, and turns the outcome
into at most one finding, plus what it observed either way.

```
cosign verify --output json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/acme/ci/.github/workflows/build.yml@refs/tags/v3 \
  ghcr.io/acme/payments@sha256:9c8f…
```

The verdict is cosign's. Draugr decides what to expect and passes it in; it never reads a
signature back with a permissive pattern and then compares the subject itself. A pattern loose
enough to match anything accepts a signature from anybody, and putting the guarantee behind a
string comparison in Draugr would be the same weakness one layer further in.

### Signatures and attestations answer differently

An artifact can carry a bare cosign **signature** or an **attestation**, and cosign reports on the
two in different ways. A GitHub artifact attestation pushed to the registry with
`push-to-registry: true` is the second kind, which makes it the common case rather than the
exotic one.

For an **attestation**, cosign exits 1 and explains, naming the identity it found in the same
sentence. So a refusal carrying both `no matching attestations` and `failed to verify certificate
identity` is an unexpected signer, and the identity is read out of that message rather than by
asking a second time. Every other reason for exit 1 stays an error: reading them all as a mismatch
would turn a registry nobody could reach into a finding about somebody's artifact.

An attestation's identity is also absent from the payload a successful read prints, and so is its
issuer. The same holds for a signature in the Sigstore bundle format. So discovery asks for each,
in two reads. cosign checks the identity before the issuer, so the first read names an identity no
certificate can carry and reads the one cosign names instead. The second names that identity and
an issuer no certificate can carry, and reads the issuer cosign names. Without the first, the
images most likely to carry provenance are the ones discovery says nothing about. Without the
second, the issuer would be a guess, and a signer written with the wrong issuer fails the image it
was read from. An issuer that cannot be read stays empty, and `draugr survey provenance` proposes
no signer from that identity.

Each value is read only from a refusal about its own field. cosign refuses an identity and an
issuer in sentences of the same shape, `expected SAN value "…", got "…"` and `expected issuer value
"…", got "…"`, and a finding never gives an issuer in the identity's place. Where the
identity is the one the signer names and only the issuer differs, the finding gives both issuers.

### What the exit code means

For a **signature**, cosign distinguishes its failures with exit codes it defines, and this scanner
reads only those. Observed against cosign 3.1.1:

| Code | Meaning | Finding |
|---|---|---|
| 0 | verified | none |
| 10 | no signature on the image | `provenance-unsigned` |
| 11 | the reference does not exist | `provenance-unsigned` |
| 12 | signed, by none of the expected identities | `provenance-unexpected-identity` |
| 13 | signed, no certificate on the signature | `provenance-unexpected-identity` |
| 1, message starts `no matching attestations` | signed, the signature does not verify against the declared signer | `provenance-unexpected-identity` |
| 1, message `no matching signatures exist` | an attestation verified against the declared signer (cosign 3.1.6 and later) | none |
| anything else | cosign could not answer | the control reports an error |

The last row is the one that matters. cosign returns 1 for everything it has no specific code for,
which includes a registry it could not reach and a transparency log that did not answer. Reading
that as "unsigned" would turn an unreachable registry into a finding somebody triages, and reading
it as a pass would turn it into nothing at all.

Exit 1 with a message starting `no matching attestations` is the exception. cosign prints it only
after it has fetched a signature, so the image is signed and the signature does not verify against
the declared signer: a signature made with a key and no transparency-log entry, or one whose log
entry names a different certificate. The finding is `provenance-unexpected-identity`, with the same
message as code 13, since neither signature offers an identity that can be believed. Sign with the declared
signer, or declare the signer that signs.

Exit 1 with `no matching signatures exist` is the other. From 3.1.6, `cosign verify` accepts only
cosign's own signing predicate, `https://sigstore.dev/cosign/sign/v1`, and refuses with that
sentence once something has verified and all of it is an attestation, such as a GitHub artifact
attestation's SLSA provenance. Where nothing verifies, cosign fails earlier with `no matching
attestations`, so this sentence means the attestation verified against the identity asked for.
Against the declared signer that is a pass, as exit 0 was from earlier releases on the same image.

On code 12 the image is read back a second time with a permissive identity pattern, to say **who**
did sign it. That read never produces a pass; it only supplies a name for a finding that has
already been made.

### An image no signer covers

With no signer to check against, the same permissive read asks who signed the image. Codes 10 and
11 mean nothing did. Exit 1 with `no matching signatures exist` means an attestation verified, and
its signer is read with the two probes above. Codes 12 and 13, and an exit 1 whose message starts `no matching attestations`,
mean the registry holds a signature that does not verify as a Sigstore keyless one: a signature
made with a key, which carries no certificate, or one that fails verification. The image is
recorded as signed with its identity unread, and the control goes on to the next image. Any other
failure is an error, because a registry that did not answer has said nothing about what it holds.

## Rules

| Rule | Level | When |
|---|---|---|
| `provenance-unexpected-identity` | error | a signer was expected and the artifact is signed by a different workload |
| `provenance-unsigned` | error | a signer was expected and no signature is in the registry |
| `provenance-not-covered` | warning or error | no signer covers this image and `unmatched` is `warn` or `fail`, whether or not it carries a signature |

An image no signer covers produces **no finding** under the default `unmatched: observe`. What was
found is recorded in the control's account of the run instead: the identity on each signed image,
and a count of the ones carrying none.

Under `warn` or `fail`, a signature on an image no signer covers does not make it covered. It
shows only that somebody signed, and anybody can. The finding names the identity found, so the
image can be given a signer or refused.

A note per image would be the obvious alternative and is the wrong shape. Most of what a project
runs is published by somebody else, so an inventory of fourteen images becomes fourteen rows about
nothing anybody can fix. And a Sigstore identity runs to about ninety-five characters where the
console gives a finding's message ninety-six, so the one part worth copying is the part that would
be cut.

## Saga options

None yet. The expectation belongs to the control, so it is declared once under
`config.controls.provenance.signers` and applies to every scanner serving it. See the
[`provenance` controller](../controllers/provenance.md).

## Digests and tags

An image declared with a `digest:` is verified against that digest. One declared with only a tag
is verified against whatever the tag resolves to at scan time, and the report says how many images
were checked that way under **Measured against**.

Verifying a tag establishes less than verifying a digest, because a tag can be repointed after the
check. It establishes a great deal more than not looking, and refusing would withhold the control
from exactly the descriptors most likely to carry an unexpected signer. What it may not do is go
unsaid.

## Notes

- Integration mode: **exec**. cosign must be on `PATH`; `draugr tools install cosign` provisions
  the pinned build.
- `--insecure-ignore-tlog` is never passed. Without the transparency log there is nothing to
  establish that the signing certificate was valid **when it signed** rather than valid now, and a
  certificate that lives ten minutes is the whole design. cosign 2.x had a vulnerability
  (GO-2026-4529) in exactly that combination.
- A signature establishes where an artifact came from. It does not establish that the artifact is
  safe, and this scanner's findings never relax another control's.

## Data

**Sigstore trust root**, from `tuf-repo-cdn.sigstore.dev`. cosign keeps it under `~/.sigstore`,
and Draugr warms it once per run with `cosign initialize` so a component with fourteen images does
not open fourteen concurrent requests for one file. `TUF_ROOT` moves that copy, and `TUF_MIRROR`
names another repository to fetch it from. A scan whose every image is checked against `trustRoot`
fetches nothing.

`draugr doctor`, and the `data` row under `draugr scan --evidence`, report the copy cosign holds:
the version of its root metadata, such as `root 16`, and when cosign last refreshed it. They report
nothing where cosign has not fetched one yet. A run given `trustRoot` verifies against that file
instead, and the row still describes the cached copy.

A runner that cannot reach it verifies against a copy instead: point
`config.controls.provenance.trustRoot` at a trusted-root JSON file, which becomes
`cosign --trusted-root`. Without either, verification reports an error rather than a pass.

Under `--offline`, cosign runs only with `trustRoot` set, because without a file it fetches the root
from its CDN on every verify, a cached copy or not. With it, Draugr also passes cosign's own
`--offline`, since the trusted root alone does not keep cosign from asking the transparency log
about a signature with no inclusion proof. cosign answers such a signature with `offline
verification failed`, and the control reports the image as not checked: it is signed, but nobody
has confirmed by whom.

## What is sent

The digest of each image checked, to the registry holding it. An inclusion proof is a receipt,
stored with the signature, that it was recorded in the Sigstore transparency log, a public,
append-only record of signatures. Where a signature carries none, cosign asks the Sigstore transparency log for it, sending the
signature, its certificate and a hash of what it signed, which identify the image to the log. Most
signatures made in the last few years carry one, and cosign then verifies the log entry offline
and contacts nothing. Under `--offline` the log is never asked.

No source, no manifest and no credential leaves the machine. The registry already knows which
digests you pull; the transparency log is public, and an entry looked up there is an entry anybody
can already read.

## Links

- cosign: https://github.com/sigstore/cosign
- Verifying signatures: https://docs.sigstore.dev/cosign/verifying/verify/
- OIDC identities in Fulcio certificates: https://github.com/sigstore/fulcio/blob/main/docs/oidc.md
