---
title: Configure Draugr for a machine or an organization
description: Where draugr.config.yaml lives, what belongs in it rather than in a Saga, and how a platform team sets defaults for every repository.
section: Guides
order: 95
---

# Configure Draugr for a machine or an organization

`draugr scan` has a lot of flags. Most of them answer the same question every time you run it on a
given machine. Where the cache lives, which build of a scanner to use, how you like the report, and
retyping them, or pasting them into every pipeline, is how they end up inconsistent.

`draugr.config.yaml` is where those answers live.

```yaml
tools:
  trivy:
    version: "0.69.3"

cache:
  dir: .draugr/cache
  ttl: 12h

output:
  view: actions
  top: 20

controls:
  sca:
    trivyFs:
      pkgTypes: [library]
```

## The question that decides where a setting goes

**Is this a fact about the application, or about the machine reading it?**

A descriptor describes an application: its components, what they are exposed to, which controls
apply, what has been accepted and by whom. It is committed, shared, and read by everyone who scans
that application.

Configuration describes the place the scan is happening. A cache directory is a fact about a
runner image; two projects on one runner want the same one, and one project on two runners does
not want its descriptor naming a path that exists on only one of them. Rendering preferences are
the same: an auditor wants the evidence on every scan *they* run, and asserting that in a
descriptor imposes it on everybody else.

If the answer would be wrong for a colleague scanning the same application on a different machine,
it belongs here rather than in the Saga.

## Where Draugr writes

Everything a run produces belongs under `.draugr/` in the project, beside the descriptor and
exclusions it already keeps there:

| Path | What |
|---|---|
| `.draugr/out/` | reports and SARIF from `-o` |
| `.draugr/cache/` | the result cache, when you enable one |
| `.draugr/self.saga.yaml`, `.draugr/exclusions/` | descriptor and shared exclusions |

One directory to ignore in git rather than several names, and it stays out of the way of the
project's own files.

Neither is a default Draugr imposes: `-o` writes where you point it, and caching stays opt-in. A
cache is a promise that an unchanged input has an unchanged answer, which somebody should ask for.
These are the paths the examples use and the ones `draugr explain` looks in first.

Draugr also reads `draugr-out/` and `.draugr-out/`, the names it recommended before, so a
pipeline built on those keeps working.

## Where it is read from

| Source | Use |
|---|---|
| `--config <path>` or `$DRAUGR_CONFIG` | That file **alone**. The organization-wide lever: set it in a runner image and every pipeline reads the same defaults with no per-repository change |
| `./draugr.config.yaml`, in the directory the command runs from | This project |
| `~/.draugr/config.yaml` | This machine |

The two discovered files are layered, the project's over the machine's, and only per key: a project
that sets one thing inherits the rest. A value the project writes replaces the machine's, `false`
and `0s` included, except for `cache.readOnly`, `cache.requireDigest` and `offline`, which only turn
on across files. An explicit file replaces both.

Controller settings are merged **underneath** the descriptor's, so a project that has an opinion
keeps it: the file never replaces a key the Saga sets, and a Saga's `enabled: false` still wins. `report.json` and `--evidence` name
each file whose control default reached the descriptor;
[the report schema](../reference/report-schema.md#what-each-descriptor-source-carries) has the
fields.

## Reading and editing it

```bash
draugr config keys          # every key, what it accepts and its default
draugr config show          # every setting in effect, and which file each came from
draugr config get cache.dir # one value, as resolved
draugr config set cache.ttl 12h
draugr config set controls.sca.trivyFs.pkgTypes '[library]'
draugr config unset cache.ttl
draugr config edit          # the file in an editor; a save that adds a problem is not written
```

`show` reports provenance rather than just values, which is the question you actually have when a
scan behaves unexpectedly on one machine, and it lists a discovered file that `--config` or
`DRAUGR_CONFIG` skips. `set` edits the file in place and keeps it valid, preserving the comments you
wrote around the setting. A value starting with `[` or `{` is written as a YAML list or mapping, and
any other value as one string, number or boolean. `edit` holds a save to the same check, and reopens
the editor with the problems when a save adds one.

The file is held to the checks `draugr validate` makes of a descriptor. `set`, `validate` and every
command that reads the file, `scan` included, refuse a control or scanner this build does not
provide, a tool `tools install` does not provision, a value a scan would refuse, and a key written
with no value, naming the file, the key and the nearest valid name:

```console
$ draugr config set controls.sats.semgrep.config x
draugr: that edit would add a problem to the file, so nothing was written:
  controls: "sats" is not a control this build of Draugr provides, did you mean "sast"?

run `draugr controls` to see what this build provides
```

## In your editor

Draugr publishes a [JSON Schema](https://draugr.dev/schema/draugr.config.schema.json) for this
file, generated from the checks `draugr config validate` makes. With it, an editor completes keys
and the names of controls, scanners and tools, shows what each one does on hover, and flags a
misspelled key or an option a scanner does not take as you type it.

`draugr config init` writes the modeline on the starter's first line, with the URL for the Draugr
version that wrote it, so any editor running the YAML language server picks the schema up on open.
Paste the same line at the top of an existing `draugr.config.yaml` or `~/.draugr/config.yaml`:

```yaml
# yaml-language-server: $schema=https://draugr.dev/schema/draugr.config.schema.json
```

To match validation to the installed binary and work offline, write its own copy and point the
modeline at it:

```bash
draugr schema --config-file -o .draugr/config.schema.json
# then on the first line of draugr.config.yaml:
# yaml-language-server: $schema=./.draugr/config.schema.json
```

To map the file in your editor settings instead of a modeline, see
[Editor support](editor-support.md).

## What it can hold

### `tools`

Pins the build of an external scanner:

```yaml
tools:
  trivy: { version: "0.69.3" }
```

Provisioning rather than behavior, and deliberately not readable from a Saga, a descriptor that
pinned a scanner version would be asserting something about every machine that ever scans it.

### `cache`

```yaml
cache:
  dir: .draugr/cache
  ttl: 12h
  readOnly: false
  requireDigest: true
```

See [caching & performance](caching-and-performance.md) for what each means and
[the cache architecture](../contributing/cache.md) for why the settings live here.

`ttl: 0s` means no expiry, as `--cache-ttl 0` does. Leaving `ttl` out keeps the built-in default.

A project's `readOnly: false` or `requireDigest: false` under the machine's `true` is listed by
`draugr config show` under **Overridden**, beside the file that outranks it, and reported by
`draugr config set` when it writes one.

### `output`

```yaml
output:
  view: actions      # findings (the default) | actions, a row per thing to do | compact | verdict, naming no finding
  evidence: false    # true to always print what stands behind the verdict
  top: 20            # rows in the fix list
  tips: false        # leave out the contextual tips and the progress display, as --no-tips does
  palette: light-background  # colors that stay readable on a white terminal
```

`palette` sets the colors on a terminal that announces full color, as `COLORTERM=truecolor` does.
`standard`, the default, uses the colors of the HTML report and the website. `light-background`
deepens P2's yellow to amber, P3's blue-grey to blue and P1's red to crimson, so every color keeps
at least 3:1 contrast on a white terminal. The standard yellow, which also draws the caveat lines
and `↑ KEV`, is hard to see there. In both, a pass and a fixed version are blue, because in green a
reader with a red-green color vision deficiency can take them for a failure's red. A terminal that
does not announce full color keeps its own sixteen colors, green included, whichever you choose. The
setting describes the terminal you read on, not the project, so it usually goes in
`~/.draugr/config.yaml`.

### `scan`

```yaml
scan:
  jobs: 4            # scan jobs run at once; 0 is the automatic default
  limitToolThreads: true  # hold each tool to its job's share of the machine, as --limit-tool-threads does
  shareWorkers: true      # hold Semgrep's and Trivy's own pools to that share too, as --share-workers does
  toolMemory: 8GiB        # stop a tool past 8 GiB and fail its control, as --tool-memory does
```

`jobs` is the default for `--jobs` on every scan the machine runs. A project's `jobs: 0` restores
the automatic default over the machine's cap. See [tuning parallelism](caching-and-performance.md#tuning-parallelism)
for choosing a number.

`limitToolThreads` is the default for `--limit-tool-threads`. Off, each tool sizes itself to the
machine, which is fastest; on, the tools use less memory and the scan takes longer, which suits a
machine with many cores and little memory per core. A project's `false` turns off a machine's `true`.

`shareWorkers` is the default for `--share-workers`, and turns on `limitToolThreads` with it. On,
Semgrep's analysis processes and Trivy's files in flight are held to each job's share as well, which
saves more memory and can make a long run slower. A project's `false` turns off a machine's `true`.

`toolMemory` is the default for `--tool-memory`: the resident memory one tool, with the processes it
starts, may hold before Draugr stops it and fails its control, keeping the rest of the scan. Unset,
there is no bound, and a project's `0` removes a machine's. It is enforced on Linux only; the [CLI
reference](../reference/cli.md) explains it under *When a tool runs out of memory*.

### `log`

```yaml
log:
  level: debug       # trace | debug | info (the default) | warn | error
  format: json       # console (the default) | json | text
```

`level` and `format` are the defaults for `--log-level` and `--log-format` on every command. They
are read when the command starts, before it reads a descriptor, so they hold for every record it
writes.

### `offline`

```yaml
offline: true
```

Makes no network calls in any command: optional fetches are skipped, and commands that exist to
download refuse. Read when the command starts. See [running air-gapped](air-gapped.md) for what
each command does without a network.

A more specific file's `offline: false` does not turn it off. `--offline=false` or
`DRAUGR_OFFLINE=0` turns it off for one run.

### `controls`

The same shape as `config.controls` in a Saga, merged underneath it. A platform team can set a
default for every repository, a scanner's options, a database mirror an internal network requires,
without editing a descriptor anywhere.

A block of settings configures a control the descriptor turns on, at the top level or on a
component, and does not turn the control on. To run the control on every scan that reads the file,
including one whose descriptor leaves it out, set `enabled: true` in the block:

```yaml
controls:
  sast:
    enabled: true
    semgrep:
      config: p/owasp-top-ten
```

A descriptor that sets `enabled: false` for the control still turns it off.

`controllers:` still loads and is read as `controls:`.

### `publish`

Where runs are delivered, for the organization rather than per project.

```yaml
publish:
  apiUrl: https://draugr.acme.example
```

Forty repositories pointing at one install would otherwise repeat the endpoint in forty
descriptors, and change it in forty places when the host moves. Set it once in a runner image and
every pipeline picks it up.

**The environment names the server.** The `draugr-api` publisher sends its token to the first of:

1. `$DRAUGR_API_URL`.
2. `publish.apiUrl` in `~/.draugr/config.yaml`, or in the file `--config` or `$DRAUGR_CONFIG` names.

- A `url:` in the descriptor, or `publish.apiUrl` in `./draugr.config.yaml`, is used only on the
  origin of the server above, or on an [origin](../reference/cli.md#environment)
  `$DRAUGR_API_ORIGINS` lists (comma-separated).
- Any other origin fails the scan before it starts, naming both values.
- With no server set and a token present, every `url:` that `$DRAUGR_API_ORIGINS` does not list is
  refused.
- `publish.apiUrl` in `./draugr.config.yaml` is ignored while `$DRAUGR_API_URL` is set, or while the
  descriptor has a `url:`.

**No token, here or anywhere in this file.** It is committed alongside a project, and a credential
in it is a credential in somebody's git history. `$DRAUGR_API_TOKEN` is the only way in.

## Flags always win

Precedence, highest first: a typed flag, `DRAUGR_OFFLINE` or `DRAUGR_NO_TIPS`,
`./draugr.config.yaml`, `~/.draugr/config.yaml`, the built-in default. `--config` or
`DRAUGR_CONFIG` replaces the two files with one.

Every setting here except `controls`, `output.offerInstall`, `output.palette` and `publish.apiUrl`
has a flag that overrides it, and typing the flag wins **even when what you typed is the zero
value**. `--top 0` means show everything, and a configured cap does not quietly override an
explicit instruction.

That is what makes a configured default safe to set: it is a default, not a policy. Whether the
*gate* should work the same way. Whether an organization can set a floor a descriptor cannot lower,
is [an open question](https://github.com/draugr-dev/draugr/issues/809) rather than settled behavior,
and the gate is deliberately not configurable here yet.

## A worked example: one runner, many repositories

A platform team maintains a CI image and wants every pipeline to share a warm cache, use the
scanner builds they have reviewed, and never fail a build on a tag-named image:

```yaml
# /etc/draugr/config.yaml, referenced by DRAUGR_CONFIG in the runner image
tools:
  trivy: { version: "0.69.3" }
  semgrep: { version: "1.173.0" }

cache:
  dir: /var/cache/draugr
  requireDigest: true

output:
  view: actions
```

Nothing changes in any repository. A project that needs something different sets that one key in
its own `draugr.config.yaml`, or passes the flag, and inherits everything else.
