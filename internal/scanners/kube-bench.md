---
title: "kube-bench"
description: "Audits a cluster against the CIS Kubernetes Benchmark by shelling out to kubectl. Opt-in."
section: Scanners
order: 90
---

# Scanner: `kube-bench` (CIS Kubernetes Benchmark)

- **Control:** [`kubernetes`](../controllers/kubernetes.md)
- **Tool:** Aqua **kube-bench**, https://github.com/aquasecurity/kube-bench
- **Status:** ✅ implemented (CIS section 5)
- **Target:** a Kubernetes cluster (`KubernetesTarget`)
- **License / terms:** **Apache-2.0** (permissive). Run via **exec**.

## What it does

Runs

```
kube-bench run --json --targets policies [--version <cluster version> | --benchmark <name>] [--config-dir <dir>]
```

and converts the result to SARIF. `--version` is supplied for a vanilla cluster, and `--benchmark`
with the provider's benchmark for a managed one. See [choosing the benchmark](#draugr-chooses-the-benchmark).

**JSON rather than SARIF**: kube-bench has no SARIF output, so the conversion is ours. It is the
second such scanner after [`trivy-license`](trivy-license.md), which is why a tool adapter can
declare a parser of its own rather than assuming SARIF.

## Draugr points it at the right cluster

kube-bench has no cluster flag: every `policies` check shells out to `kubectl`, which takes its
cluster from the environment. Left alone it would audit whatever context the machine happens to
have selected.

So the scanner resolves the context, the cluster's `context` under `clusters:` or the kubeconfig's
current one, copies the kubeconfig with that context made current, and points the tool at the copy through `KUBECONFIG`.
A copy rather than `kubectl config use-context`, which would change the operator's own default as a
side effect of running a scan. The temporary file is removed afterwards.

## Draugr chooses the benchmark

kube-bench maps a Kubernetes version to a CIS benchmark, and detects that version by reading the
kubelet on the node it runs on. Off a node it cannot, and it does not say so. It falls back to
**1.18** and audits against **cis-1.6**, a benchmark for Kubernetes 1.16.

Measured against a v1.34 cluster with kube-bench 0.16.0:

| | benchmark used | findings |
|---|---|---|
| kube-bench detecting for itself | `cis-1.6` | 24 |
| version supplied by Draugr | `cis-1.12` | 29 |

From kube-bench 0.17.0, the release `draugr tools install` pins, the version a v1.34 cluster
supplies maps to `cis-2.0`, which has the same check numbers as `cis-1.12`.

A compliance report against the wrong standard is worse than no report, and this one arrives
quietly. So Draugr asks the cluster for its version, the same ambient kubeconfig the `k8s-images`
surveyor uses. For a vanilla cluster it passes `--version`, and kube-bench's own mapping picks the
benchmark.

If the version cannot be determined, the scan **fails** rather than falling back. Set the cluster's
`version` or `benchmark` under `clusters:` to override.

### On a managed cluster, supplying the version is the wrong move

kube-bench chooses like this, in
[its own benchmark resolution](https://github.com/aquasecurity/kube-bench/blob/main/cmd/common.go):

```go
if isEmpty(benchmarkVersion) && isEmpty(kubeVersion) && !isEmpty(platform.Name) {
    benchmarkVersion = getPlatformBenchmarkVersion(platform)
}
```

kube-bench's own selection reaches the provider benchmarks, `eks-*`, `gke-*`, `aks-*`, `ack-*`, and
the k3s and RKE ones, only when neither flag is set. Passing `--version` therefore guarantees a
different answer: every managed cluster falls through to generic `cis-*`.

And that is not a near-miss. The provider benchmarks are not subsets: they drop the control-plane
checks that are not the customer's to make, and are unanswerable on a managed control plane anyway,
and add provider-specific ones the generic benchmark has never heard of. The mismatch fails a
cluster for what it cannot fix while skipping what it can.

So Draugr reads the platform out of the same `GitVersion` it already fetched
(`v1.30.4-eks-a737599` → `eks`) using kube-bench's own expression, and then:

| cluster | flags passed | benchmark chosen by |
|---|---|---|
| vanilla (`v1.34.0`) | `--version 1.34` | kube-bench's version mapping |
| recognized platform | `--benchmark <provider's>` | kube-bench's platform mapping, applied by Draugr |
| `benchmark` set | `--benchmark <value>` | you |
| `version` set | `--version <value>` | kube-bench's version mapping |

kube-bench would apply that mapping itself if given neither flag. It detects the platform by
running `kubectl version -o json` and reading stdout and stderr together. A kubectl more than one
minor version away from the server prints a skew warning into that output, the JSON does not parse,
and kube-bench assumes 1.18 and audits `cis-1.6`. So Draugr applies kube-bench's platform table to
the version it already read, and passes the result as `--benchmark`.

A build suffix is not automatically a platform. `v1.31.0-rc.1` parses exactly like
`v1.30.4-eks-a737599`, so only suffixes kube-bench actually maps count. A release candidate stays
vanilla rather than sending the scan after an `rc` benchmark.

### AKS does not announce itself in the version string

GKE and EKS stamp their version (`v1.29.7-gke.1104000`), so a regex is enough. A real AKS cluster
reports a bare **`v1.34.2`**, indistinguishable from kubeadm, and was therefore audited against the
generic benchmark, with nothing to signal it: no detected platform means no expectation, so the
output check had nothing to disagree with.

kube-bench knows this and looks at a node instead, for a `kubernetes.azure.com/cluster` label or an
`azure://` provider ID. It only does so along its in-cluster path, because that is where it happens
to build a client. The check itself is an ordinary `List`. So Draugr does the same, fetching **one**
node (a two-hundred-node cluster should not pay for two hundred objects to answer a yes/no
question), and only when the version string came back bare.

If reading nodes is denied, the platform is simply not detected and the version string decides,
exactly as before. A permission Draugr may not have is not a reason to fail a scan it can run.

Only the `kubernetes.azure.com/cluster` label counts, **not** the `azure://` provider ID that
kube-bench also accepts. A provider ID says which cloud the VM is on, not who runs the control
plane: RKE2, RKE and kubeadm all set it when the Azure cloud provider is configured, and calling one
of those AKS would audit it against a benchmark written for a control plane nobody can see, dropping
the checks a self-managed cluster most needs.

kube-bench can afford the looser signal because it only reaches that check from inside the
cluster, having already tested for RKE. A node read from outside carries no such context.

Distributions that stamp their own version are unaffected either way, RKE2 reports `v1.27.6+rke2r1`,
so it is resolved before any node is fetched. Node inspection is a fallback, never an override.

OpenShift is still not detected here. kube-bench identifies it by running `oc`, not from any API
object, so this scanner cannot reach the same conclusion; set `benchmark` for it.

### The output is the guarantee, not the input

A kube-bench other than the pinned one, or a config tree without the benchmark named, can still end
up elsewhere, by the same 1.18 fallback described above. So Draugr does not assume it worked:
kube-bench states the benchmark it used in every control it emits, and the scan **fails** if that
does not match the platform detected.

A run that audited the wrong standard is a failed scan, not a finding-free pass. The error names
the benchmark used, the platform expected, and the setting that resolves it.

## Why only `policies`

kube-bench audits **the machine it runs on**, which decides what Draugr can honestly ask of it.

Sections 1–4 read node-local files: API server manifests, kubelet config, etcd data-dir permissions.
Off a cluster node those checks do not fail loudly. They find every file missing and report a wall
of failures about a cluster nobody looked at. Running them from a laptop or a CI runner would
produce a confident, entirely fictional verdict.

Section 5 is different. Every check shells out to `kubectl`, so it audits whatever cluster the
ambient kubeconfig points at, read-only, and means the same thing from anywhere. 35 of the 130
checks in `cis-1.9`.

Covering the rest means running kube-bench inside the cluster as a Job, Draugr creating something in
the system it is scanning. That is a different contract, and is
[`kube-bench-job`](kube-bench-job.md) rather than this scanner.

### What section 5 is worth, stated plainly

The count is the flattering way to describe this mode. In `cis-1.12`:

| | |
|---|---|
| checks in section 5 | 34 |
| **scored** | **0**. Every one is `(Manual)` |
| carrying an audit command | 11 |

So 23 of them are prompts for a human with nothing behind them, and none of the 34 counts toward
a compliance score. kube-bench reports a check it does not score as `WARN` when it fails, the
status it also gives a manual check, and the check's type tells them apart: a failure of a check
with an audit command is a finding, at warning, and a manual check is listed as left for a person.

Two consequences worth being direct about:

- **A clean section 5 is not a clean benchmark.** The scored checks are in sections 1–4.
- **It is slow at scale.** Every check is a `kubectl` subprocess and most pass
  `--all-namespaces`. Against a 78-namespace managed cluster, where each invocation also
  re-runs a cloud auth plugin. A full pass takes tens of minutes.

## Scope

This scanner always audits the whole cluster. Its checks are `kubectl` pipelines with the scope
written into them, `--all-namespaces`, with no flag to change it, so a component that sets
`namespaces` on its `kubernetes` entry cannot be honored.

So it is not planned for such a component. The alternative is worse than a missing feature: the
report would look scoped, the rule ids would look scoped, and the findings would be somebody
else's. The report names the skip under **Caveats** as `not-measured`, because a scanner that
quietly does not run reads exactly like one that ran and found nothing.

Nothing needs disabling by hand. Declare the cluster twice, once narrowed to the namespaces a
component owns, once whole, and each scanner runs where it can answer.
[`draugr-k8s-policies`](draugr-k8s-policies.md) reads the Kubernetes API and can be narrowed, so it
serves both.

`kubeBenchJob` is the answer to both where a privileged pod is permitted. Where it is not, a
namespace enforcing the restricted Pod Security Standard will reject it, this mode is what runs, and
11 automated advisory checks beat nothing. [`draugr-k8s-policies`](draugr-k8s-policies.md) answers
the same section against the Kubernetes API instead, which is faster, needs no `kubectl`, and
decides more of the 34 than a shell pipeline can. It is the default.

## Mapping

| kube-bench status | SARIF level | Reported? |
|---|---|---|
| `FAIL`, scored | error | yes |
| `WARN` on a check with an audit command | warning | yes |
| `WARN` on a manual check |, | **no**, listed as left for a person |
| `PASS`, `INFO` |, | **no** |

A scored `FAIL` is the benchmark saying the cluster is out of compliance and counting it.
kube-bench reports a check it does not score as `WARN` when its audit fails it, so a `WARN` on a
check with an audit command is a decided failure. A `WARN` on a manual check, one kube-bench runs
no audit for, is a prompt for a person to review it. It is listed as left for a person
([`unsettledChecks`](../../docs/reference/report-schema.md)) rather than reported as a finding:
nothing was seen to fail, and nothing changed in the cluster clears it.

Passing checks are not findings. A report listing three hundred passes buries the dozen failures,
which is the same reasoning that keeps permissive licenses out of the `licenses` control.

Rule ids are `kube-bench/cis/<check number>`, e.g. `kube-bench/cis/5.1.1`, namespaced because
`draugr-k8s-policies` audits the same benchmark with the same numbering, and a bare
`cis/5.1.1` would be an id two tools both claim. A `config.exclude` rule reads the way the benchmark
does. Where both scanners report a check of the same benchmark revision, the check is one finding,
counted under the copy that decided it, and excluding either rule id sets both copies aside.

## Installation

`draugr tools install kube-bench` fetches the binary **and its `cfg/` tree together**, 276 benchmark
definitions that kube-bench cannot run without. The binary goes to `~/.draugr/bin`, the definitions
to `~/.draugr/data/kube-bench`, and the scanner passes `--config-dir` at that tree so kube-bench
does not have to find it.

Installing the binary alone is the common mistake and does not look like one: every run then exits
with `config file is missing 'target_mapping' section`, which names an internal structure rather
than the directory nobody copied. `draugr doctor` reports the difference before a scan.
Present-but-empty shows as `✗ no data`.

An explicit `configDir` in the descriptor always wins, and a system install with its own `cfg/`
keeps working as before: Draugr only supplies the flag when it has a tree of its own and the
descriptor said nothing.

## Links

- kube-bench: https://github.com/aquasecurity/kube-bench
- Output format: https://github.com/aquasecurity/kube-bench/blob/main/docs/output.md
- CIS Kubernetes Benchmark: https://www.cisecurity.org/benchmark/kubernetes

## Notes

- Integration mode: **exec**. `draugr tools install kube-bench` fetches kube-bench and its
  benchmark definitions. `kubectl` is not fetched, and has to be on `PATH` with a kubeconfig that
  reaches the cluster. Both are declared, so `draugr doctor` reports either as missing before a
  scan rather than after.
- **The kubectl requirement is kube-bench's, not Draugr's.** Its section 5 checks are shell
  scripts that invoke kubectl; exec'ing the tool means exec'ing kubectl.
  [`draugr-k8s-policies`](draugr-k8s-policies.md) reads the API directly and needs neither.
- Running the node-level sections needs kube-bench inside the cluster as a Job, which is what
  [`kube-bench-job`](kube-bench-job.md) does.
- Findings are located at the cluster (`kubernetes/<ref>`), not a file. That is what was
  assessed.
- kube-bench ships its own `cfg/` benchmark definitions and looks for them in
  `/etc/kube-bench/cfg` by default. Installing only the binary leaves them elsewhere, and the
  tool then fails with `config file is missing 'version_mapping' section`. Point the
  `configDir` setting at the directory to resolve it.

## Data

Nothing fetched. The benchmark definitions ship with the binary; the scan talks to the
cluster's API server, which is the target rather than a data source.
