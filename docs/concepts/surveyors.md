---
title: Surveyors
description: Discovery plugins that map your app's surface and write the Saga for you.
section: Core concepts
order: 40
---

# Surveyors

**Surveyors** discover your app's surface and return Saga fragments, so the
[descriptor](saga.md) can write itself. Run them with
[`draugr survey`](../reference/cli.md#draugr-survey).

## Why discovery exists

The honest problem with a descriptor is the first one: writing it. A platform team with sixty
services is not going to hand-type sixty components, and a hand-typed list is out of date the week
after it's written. A service is added, an image is retagged, a namespace is split.

Discovery inverts that. The environment already knows what is running; a surveyor reads it and
produces the components, so the descriptor starts complete and stays that way by being re-run.

## Built-in surveyors

| Command | Discovers | Auth |
|---|---|---|
| `draugr survey k8s images` | Unique container images running in a cluster or namespace, with their digests | Ambient kubeconfig (`KUBECONFIG`, `~/.kube/config`, or in-cluster) |
| `draugr survey k8s cluster` | The cluster itself, as a component's `kubernetes:` entry | Ambient kubeconfig |
| `draugr survey github repos` | Repositories in a GitHub organization | `GITHUB_TOKEN`, or a token in scope config |
| `draugr survey gitlab projects` | Projects in a GitLab group, subgroups included | `GITLAB_TOKEN`, or a token in scope config |
| `draugr survey azure repos` | Git repositories in an Azure DevOps organization or project | `AZURE_DEVOPS_EXT_PAT` |

Each surveyor is a subcommand, so its options live with it. `--namespace` belongs to `k8s images`
and cannot be handed to `github repos` to be quietly ignored.

```bash
draugr survey github repos --org my-org -o draugr.saga.yaml
draugr survey k8s images --namespace prod -o draugr.saga.yaml
draugr survey k8s cluster --context prod -o draugr.saga.yaml

# Several namespaces, one component each
draugr survey k8s images --namespace payments --namespace checkout -o draugr.saga.yaml
```

**In `k8s images`, a namespace is a component.** `--namespace` repeats, and each one is surveyed on its own terms:
its component is named after it, and its exposure is proposed from its own topology. Naming none
surveys every namespace in the cluster the same way.

`k8s images` and `k8s cluster` read the same cluster but describe different things, and are
deliberately separate: the images are the application, the cluster is what it runs on, and they
will differ in criticality. A surveyor named for images that also emitted an infrastructure
component would surprise anyone reading the command that produced the descriptor.

`--context` selects which cluster, for both.

`draugr survey` on its own lists the surveyors rather than guessing what you meant to discover.

## Merging, not overwriting

A survey folds discovered components into the Saga already at `--output` instead of replacing
it, and that is the default rather than a flag. It is what makes discovery repeatable: whatever has
appeared in the environment since the last run is added, and the rest of the file stays as you wrote
it, comments included. Where an addition has no line of its own, such as to a list written `[a, b]`,
the file is reformatted and keeps its comments. Pass `--replace` when you do want to start again,
which loses everything you added by hand.

**A repository already listed is left alone.** It counts as listed under any component, at any
`revision`, and with or without `.git` at the end of its `url`, so a repository you renamed the
component of or pinned to a release branch is not added a second time.

**Two repositories with one name are two components**, so each has its own exposure and criticality. A
new repository whose name is taken is named with its group or project too, such as `two/api`. When one
survey finds both, both are: `one/api` and `two/api`.

**An included fragment stays in its own file.** When the descriptor has
[`fragments:`](../reference/saga-schema.md#fragments), a survey reads them to know what is already
described, and copies nothing from them. If it finds something new for a component a fragment
declares, such as another image, the descriptor gets an entry with that component's name and the
image alone. It writes no `exposure` there, because the descriptor's value wins over the fragment's.
Where neither file sets one, it prints the exposure it would have proposed and the fragment to set it
in.

## What `k8s-images` records beyond the image

Two things that matter later:

**The running digest.** A tag is mutable; the digest is the bytes actually running. Recording it
makes caching content-addressed, a rebuilt image pushed under the same tag re-scans immediately
instead of serving a stale result until its TTL expires, and it means the finding describes what is
deployed rather than what the tag points at today. See [content-hash
caching](controls-and-scanners.md#content-hash-caching).

**A proposed `exposure`.** When scoped to a specific namespace, `k8s-images` infers each
component's exposure from cluster topology: an Ingress or externally-reachable Service means
`public`, a NetworkPolicy that scopes it means `restricted`, and anything else is `internal`.

## What discovery cannot do for you

A surveyor reads the environment, so it can only recover what the environment knows.

**`criticality` is not in the cluster.** What it costs your business when a component fails is not a
property of any manifest. It is a judgement, and Draugr will not manufacture one. Discovery leaves
it unset; [`draugr classify`](../reference/cli.md#draugr-classify-sagayaml--directory) asks you.
Until both axes are set, [prioritization](prioritization.md) has half its input.

**The proposed `exposure` is a proposal, and the survey tells you which ones it made.** Topology is
good evidence, not proof. An Ingress says a route exists, not who may take it, and a Service with
none may still be reachable through a gateway the cluster cannot see.

```
exposure proposed from cluster topology, not confirmed. Run `draugr classify` to set it:
  payments      public
  cert-manager  internal
```

Each is named with the value chosen, because the next action is per component. A component that
already carries an exposure is left alone and not listed: the merge keeps a decision somebody
made, so there is nothing there to confirm.

The failure discovery protects you from is a component nobody scanned. The one it cannot protect
you from is a component ranked as though it does not matter.

## Going deeper

- [`draugr survey`](../reference/cli.md#draugr-survey), every flag
- [`draugr classify`](../reference/cli.md#draugr-classify-sagayaml--directory). Set the two risk axes
- [The Saga](saga.md). What the fragments are merged into
- [Prioritization](prioritization.md), what `exposure` and `criticality` drive
- [`k8s-images`](../../internal/surveyors/k8s-images.md) ·
  [`github-org-repos`](../../internal/surveyors/github-org-repos.md) ·
  [`gitlab-group-projects`](../../internal/surveyors/gitlab-group-projects.md) ·
  [`azure-devops-repos`](../../internal/surveyors/azure-devops-repos.md), per-surveyor detail
