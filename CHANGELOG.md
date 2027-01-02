# Changelog

All notable, user-facing changes to Draugr. Format based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

Each release's notes are written for **users first** (what you can do, what changed for
you), with technical detail linked from the commit history. Keep an `Unreleased` section
and move it under a version on release.

## [Unreleased]

_Nothing yet._

## [0.214.0] - 2027-01-02

### Added

- **Install Draugr with Homebrew.** `brew install draugr-dev/tap/draugr` works on macOS and Linux, and `brew upgrade draugr` updates it.

### Changed

- **Semgrep leaves fewer files unfinished on 2, 8 or 16 CPUs.** When only one Semgrep job is running, it now uses half of them. On one machine, scans of two services took 21% to 54% less time, and a small project saw no real difference. A scan can report findings missed before, so a passing gate can now fail.

- **The image you build from the Docker recipe holds 131 Debian packages instead of 490.** The recipe now removes npm after using it to install retire.js. Build the image again to get it.

- **A scan refuses a cache folder that holds committed files.** Keep the folder out of the repository. A `.gitkeep` or `.gitignore` in it is accepted.

### Fixed

- **A missing or unparsable publisher template is found before the scan.** `draugr doctor` checks each template in `config.publishers`, and `draugr scan` stops before any scanner runs. When the gate fails and a template also fails to render, the error names both.

### Security

- **Draugr now refuses a committed folder that git treats as a repository.** Scanning one could run a pull request's commands, or change the commit scanned. Affected: up to 0.213.0, scanning a subfolder (`working-directory`, repository `url`). Update pinned Actions and `version`. Check all pull requests for an added `HEAD` file below the root; if CI scanned one, rotate that job's secrets.

- **Reports and cached results that a pull request commits are no longer trusted.** Affected: up to 0.213.0, in the Action, the GitLab template and any cache folder inside the repository. Check pull requests for files in `draugr-out`, `draugr-base-out` or the cache. Update pinned Actions, templates and `version`, then rescan `main`. A head scan without a report now fails the Action.

## [0.213.0] - 2027-01-02

### Changed

- **`draugr self-update` won't overwrite a Homebrew install.** Where Homebrew installed Draugr, it now changes nothing and exits 1, naming `brew upgrade draugr`. `self-update --check` and `draugr doctor` name that command when an update is available. Draugr's Homebrew formula was not yet published when this version was released.

### Fixed

- **A GitHub survey skips what cannot be scanned or fixed.** `draugr survey github repos` now leaves out archived, disabled and empty repositories and logs why. An empty one made the whole scan incomplete. A survey removes nothing, so delete an empty repository an earlier one added to your descriptor.

- **A survey keeps same-named repositories apart.** Two repositories named `api` now get a component and an exposure each, such as `one/api` and `two/api`, including one added from a second group, project or organization. A component an earlier survey filled with both stays merged, so split it by hand.

- **A survey keeps your comments.** `draugr survey … -o <file>` into a file that exists adds what it found and keeps your comments, including the reasons beside proposed exposures.

- **A survey no longer adds a repository twice.** A repository the descriptor already lists is left alone, whichever component holds it, whatever `revision` it names, and with or without `.git` in its `url`.

- **A survey no longer copies an included fragment into the descriptor.** `draugr survey … -o <descriptor>` copied each fragment's components into it. The descriptor's values win, so later changes to a fragment's `exposure` or `criticality` were ignored. If you surveyed into a descriptor with `fragments:`, delete what was copied from them.

- **An unknown subcommand fails.** A command that only groups others, such as `draugr completion` or `draugr tools`, now exits 1 on a name it does not have and lists the ones it does. Before, `draugr completion tcsh` printed help and exited 0, so an install script saved help text as its completion script.

- **`draugr diff --publish` posts nothing under `--offline`.** It sent the pull-request comment anyway, unlike `draugr scan`, and now logs `not delivered: offline`. Online, where it finds no pull request to post to, it logs `not delivered` with the reason.

- **`draugr survey --name` refuses a name no descriptor may have.** A name such as `Shop` was written and then refused by every other command. It is now refused before the survey connects to anything.

- **Scan flags that cannot work are refused before the scan.** `draugr scan` now stops on a missing or broken template, on `--template` or `--template-file` without `--format template`, and on an `--epss-threshold` outside 0 to 1 (write 50% as `0.5`). A template that fails while rendering no longer stops the `-o` reports.

- **Two scans of one commit list findings in the same order.** `results.sarif` followed the order a scanner finished its files in, so two reports of an unchanged commit differed.

## [0.212.0] - 2027-01-02

### Added

- **Draugr names the file when a change adds a known flaw to one more file.** Unless it ranks higher there, it is not new and passes a gate on new findings. `draugr diff` lists it under `IN MORE FILES`, as do pull request comments, JSON, `diff_reports`, and the HTML and markdown reports of a scan gated against a `--base`.

- **Keep the result cache on GitLab and Azure.** Update your copy of the template, or the version your `include:` names, and add a GitLab `cache:` key or an Azure `Cache@2` task. Then set `DRAUGR_CACHE_DIR`, or `cacheDir` on Azure. The [caching guide](https://draugr.dev/docs/latest/guides/caching-and-performance/#on-gitlab-and-azure) shows both, and how to make a build's cache read-only.

### Changed

- **A `fixed` VEX statement that lists no products no longer excuses anything.** It excused that vulnerability in every package, without saying which versions hold the fix, so those findings reopen. It is listed under **Unmatched** as `a fixed statement needs a version`. Ask the supplier to add the package URL with its version.

- **`draugr doctor` fails where the scan would refuse a scanner over what it does.** It lists what the descriptor's scanners do besides reading, and fails on a `mutate` or `privilege` effect you have not accepted. Accept it in `config.allowEffects`, or pass doctor the `--allow-effects` you pass to the scan.

- **More of a supplier's VEX statements apply.** A package URL with no version now covers every version, except with status `fixed`. Vulnerability `aliases` and `identifiers.purl` are read too. Open findings can become excused, and excused ones can reopen under a newly matched `affected` or `under_investigation` statement. The HTML report marks an excuse that covers every version.

### Fixed

- **Each job in a pipeline gets its own run on a Draugr server.** On GitHub Actions, Azure Pipelines, CircleCI and Buildkite, a second job that scanned another part of the project was answered with the first job's run, and its findings were lost. Upgrade, then run the pipeline again to record them.

- **The Docker image fetches only the feeds a scan reads.** A network that cannot reach a feed's host no longer stops a scan that does not read it. Build the image again with `--no-cache` to get this. Where the image cannot tell which feeds are read, it fetches KEV, EPSS and the Go database, and says why.

- **A scan with your own Sigstore trust root no longer fetches the public one.** With `config.controls.provenance.trustRoot` set, a runner with no egress waited on that fetch. `draugr doctor` now fails when the file is missing or is not a trusted root, and it and `draugr scan` name the setting and the file.

### Security

- **A shell injection through a workflow input no longer ranks P4 where someone without write access may be able to set that input.** Affected: 0.206.0 to 0.211.1. Scan `main` again and fix what reopens. `writeAccess.notLowered` in `report.json` names the workflow and why, such as missing `permissions`.

## [0.211.1] - 2027-01-01

### Fixed

- **A checkout another user owns now fails a gate on `uncommitted-files`.** Newer Git clones such a repository and refuses to list its uncommitted files, so the gate passed as though there were none. The caveat now says they were not counted and names Git's `safe.directory` setting, and `draugr doctor` reports the repository as readable, as the scan does (https://github.com/draugr-dev/draugr/issues/2991).

- **A fragment named by a fetched fragment is reported with its repository and commit.** `--evidence`, `report.json` and `draugr validate --resolved` named it by a temporary folder that changed on every run, so a committed resolved descriptor never matched. A fetched fragment that names a file outside its own repository is now refused.

- **A scan says when Git refuses a repository another user owns.** The targets table ended on Git's "Could not read from remote repository". It now names the folder to add to Git's `safe.directory`, and `draugr doctor` reports the repository as unreadable instead of resolved.

- **A subfolder of a checkout another user owns can be scanned.** `draugr scan services/payments` failed with `repository does not exist` where Git clones another user's checkout. Where Git refuses, the targets table now names the folder to add to `safe.directory` (https://github.com/draugr-dev/draugr/issues/3008).

- **A supplier's VEX statement is no longer listed as unmatched when you excluded the finding yourself.** A statement naming the right vulnerability and package was listed under **Unmatched** when `config.exclude` already covered the finding. Your own reason still stands on it.

- **An error in a fragment from another repository names the repository, commit and path.** It named the temporary folder the repository was cloned into, which is gone when the command ends.

- **The MCP tool `diff_reports` gives the verdict `draugr diff` gives.** With `failOnNew`, it now fails a change that turns off a control, adds an ignore file or excludes its own gated finding. It also fails when a scanner could not run. It gives the `reason`, and no longer counts findings nobody looked for as fixed.

- **`draugr controls` shows the key that turns on a scanner whose name has a hyphen.** It listed `mend-sca` and the descriptor takes `mendSca`. `--options` gives the key beside each name (https://github.com/draugr-dev/draugr/issues/2975).

- **`draugr doctor` checks the feeds a descriptor reads.** It lists KEV, EPSS, the OSV.dev advisories and the Go vulnerability database with the date each was downloaded. It fails where the scan would fail for a feed that is missing or too old, and names the `draugr feeds update` command to run.

- **`draugr scan` says the gate passed when only publishing failed.** The error starts with `the gate passed, but publishing failed`, as it does for `draugr diff --publish`, so a failed delivery no longer reads like a failed gate.

- **The reason a target was not reached is shown in full.** The console, HTML and markdown reports no longer cut it off, so you can read what to do, which often comes last. A missing copy of `config.exploitability.advisories` no longer suggests a file path, which the key does not take.

- **Guide commands match what Draugr writes.** The command that checks `descriptor.digest` now matches it, and the one naming what failed prints the band under the default gate. The converter guide says a finding needs `ecosystem` or `purl` to merge with another scanner's copy.

- **Images signed by different identities no longer share a row.** With `unmatched: warn` or `fail`, a console row named the signer of its first image for every image it counted, unsigned ones included, so a reader could declare the wrong signer. Images now share a row only where the signer is the same, and the row counts images.

- **Infrastructure findings name a folder as the repository does.** A finding in `a b/Dockerfile` printed `a%20b/Dockerfile`, so `config.exclude` with `a b/` missed it. An exclusion written with the encoded path keeps working. A folder whose name is no valid URL, such as `50%`, no longer stops the `iac` control.

- **JUnit counts the findings a priority band hid, beside the ones it lists.** `--artifact-min-priority` now says when the run writes no file it can filter. Its help and the reference name the files it filters, and say that only the SARIF files record the band.

- **The console shows who signed an image no signer covers.** The identity `provenance-not-covered` found was cut off. It now has a line of its own, split into the `repository`, `workflow` and `ref` a GitHub signer takes (https://github.com/draugr-dev/draugr/issues/2976).

- **The container guide's scan ranks by what is being exploited.** Its command now passes `--kev cache --epss cache`. The image already fetched both feeds, but a scan reads them only when a flag or the descriptor asks. Add the flags to your own command to get [the same ranking](https://draugr.dev/docs/latest/guides/docker/).

- **The Docker recipe scans a checkout any user owns.** Each control that reads the repository ended in ERROR unless user 1000 owned it. Build the image again to pick this up.

- **The guides say what a published fragment can hold.** A fragment takes a VEX source under a component's `vex:`, not under `config.vexSources`. A relative `repositories` url in a fetched fragment is looked for where Draugr runs, and [the fragments guide](https://draugr.dev/docs/latest/guides/saga-fragments/) shows the form that works for every project that pulls it in.

- **The reachability line says where an analyzer failed, and why.** With Go not installed, it reads `failed: govulncheck needs Go`. `no go.mod found` is printed for a component only when none of its repositories or scopes has one.

- **The TSV agrees with the report it came from.** `Severity` in `findings.tsv` is the severity the HTML report shows, so a flaw raised by KEV or EPSS sorts where it ranks. Two columns at the end hold the scanner's own rating and what moved the finding.

- **The VEX document keeps its `@id` while its author and statements are the same.** A later scan of an unchanged commit wrote a new one, so a consumer caching by `@id` read each scan as a new document. `timestamp` is still the time of the scan, and [the VEX guide](https://draugr.dev/docs/latest/guides/vex/) shows how to diff a committed copy.

### Security

- **A supplier's VEX statement with no package `@id` no longer excuses a flaw in every package.** Affected: 0.100.0 to 0.211.0, where a subcomponent, or a product without subcomponents, has no `@id`. Scan `main` again: each such statement is listed under **Unmatched**, and its flaw's findings count. Ask the supplier to put the package URL in `@id`.

- **A change can no longer pass the gate by excluding a new copy of a flaw the base already has.** Affected: 0.189.0 to 0.211.0, `draugr diff` and `draugr scan --base`, where the new copy is in another file. Check merged pull requests that added both an exclusion and a dependency. Such copies now count as new, under **accepted**.

## [0.211.0] - 2027-01-01

### Changed

- **A publisher's `minPriority` no longer narrows the files `-o` writes.** `results.sarif` and `report.json` hold every finding, so a pull-request diff and its gate see a new finding below the band. To narrow the files, pass `--artifact-min-priority`. To narrow the Action's upload, set `code-scanning-min-priority` (https://github.com/draugr-dev/draugr/issues/2954).

### Fixed

- **`minPriority` on a `github` publisher's report now narrows its upload, and `minPriority` or a `template` now changes a comment publisher's comment.** If your descriptor already sets a band for `github`, the next upload from the default branch resolves the alerts below it (https://github.com/draugr-dev/draugr/issues/2954).

- **A run whose findings are all below `--min-priority`, or a publisher's `minPriority`, no longer says `No findings`.** The console, HTML, markdown, JUnit and pull-request comments say how many are hidden and at which band, and `--view actions` says it too (https://github.com/draugr-dev/draugr/issues/2984).

- **`--report vex` names a vulnerability once, by its own id.** A finding from Grype was published as `CVE-2020-14343-pyyaml`, which no consumer matches, beside a statement for the CVE. Both are now one statement, with the least favorable status. Regenerate a VEX document you have shared.

### Security

- **An exclusion with `paths` no longer sets aside the same package flaw in other files, where a gate could pass it.** Affected: 0.103.0 to 0.210.0, with `paths` in `config.exclude` or `.trivyignore.yaml`. Scan `main` again and read the findings in files your `paths` do not name. To exclude one on purpose, add its file.
- **The gate on new findings no longer passes a flaw that a change adds at a higher rank than the copy in `base`.** Affected: 0.188.0 to 0.210.0, `draugr diff` and `draugr scan --base`. Look in past diffs for findings listed as raised, or run `draugr diff` again on saved results, and fix those still on `main`.

## [0.210.0] - 2027-01-01

### Changed

- **A URL or a path given to a name like `token` can now rank below a hard-coded password.** gosec reports each as `G101`. Where the whole value is a path, a URL or a SQL statement that holds no credential, the finding is one level lower and its evidence line says which (https://github.com/draugr-dev/draugr/issues/2885).

### Fixed

- **A fix one scanner knows is no longer reported as "no fix available".** When two scanners report one dependency flaw and only one names a fixed version, the finding now shows that version. A package imported from `npm audit` without one, for example, is listed as an upgrade when Trivy names it.

- **A signature check that could not finish says why.** Where notation stops for a reason other than the image's signature, such as a registry that cannot be reached, the run shows the reason it gave instead of only `exit status 1`.

- **A Python flaw in an imported OSV-Scanner file is no longer counted twice when another scanner reports it too.** OSV-Scanner writes `jinja2==2.10` as `2.10.0`, and the two now match. Also add `-r` to your `osv-scanner` command, as the import guides now do. Without it, OSV-Scanner skips every subfolder.

- **GitLab Code Quality no longer shows an old finding as new when a change elsewhere in the file moves it.** Its `fingerprint` ignores the line number and the severity; an edit within two lines of a finding in code still changes it. After you upgrade, every finding can show as fixed and new until this version scans the target branch.

- **Grype's `vex-add` setting in a repository's own configuration is used again.** It brings back findings that an ignore rule set aside, for the VEX statuses you list. Draugr 0.209.0 and 0.209.1 left the setting out with a warning, so such findings stayed set aside.

- **`draugr diff` names a changed settings file once.** Where a scan read the file in two ways, such as an ignore file that a repository scan reads and a setting also names, it said "This change changes my.ignore and my.ignore" and counted two files.

- **The Azure Pipelines template compares a pull request with the commit its build merged it onto.** It used the target branch's latest commit, so a finding fixed there since then read as new and could fail the pull request. Copy the new template to get it.

- **The Azure Pipelines template no longer fails a pull request on findings already in the repository.** In `mode: auto` the scan step applied the whole gate, so one old P1 failed every pull request. A control that cannot run still fails it. Copy the new template to get it; `mode: scan` gates every build as before.

- **The ERRORS table keeps the reason when a scanner's message ends in a file name.** It shows `invalid VEX status in vex-add setting: vex.json` where it showed `vex.json`.

- **The GitLab template no longer fails a project that has no SBOM.** Its job exited 1 without `config.sbom`, or in a repository with no packages, and never compared the merge request. The scan now warns, writes the other reports and lets the gate decide. Updating Draugr is enough; the template needs no change.

## [0.209.1] - 2026-12-31

### Changed

- **A stored base report from 0.209.0 or earlier can fail the gate on a settings file nobody changed.** Scan the base again with 0.209.1. The GitHub Action and the GitLab and Azure templates already scan both sides with one release.

### Fixed

- **A run names each settings file that can set findings aside without listing them.** This now includes `trivy.yaml`, Grype's settings files, `.retireignore` and `kics.config`, as well as `.semgrepignore` and `.gitleaks.toml`.

### Security

- **A pull request can no longer pass the gate on new findings through a scanner settings file Draugr did not record.** Affected: 0.20.0 to 0.209.0. Check merged pull requests for changes to any [file listed here](https://github.com/draugr-dev/draugr/blob/main/docs/reference/cli.md#files-recorded-for-each-scanner) or a file it names. For image scans, look in the directory Draugr ran in. Then scan again with each file as it was before.

## [0.209.0] - 2026-12-31

### Added

- **Go findings in an image rank lower where no program in it contains the vulnerable function.** With `config.reachability.analyzers: [govulncheck]`, Draugr downloads the image layers that hold Go programs and reads their functions. `gosu` in the official database images is the common case. A stripped program changes nothing.

### Changed

- **A Dockerfile built on a distroless `nonroot` image is no longer told to add `USER`.** Its `DS-0002` finding names the base image and the user it sets, and is listed after the rest of its band. The band and the gate do not change. Reports carry the evidence as `baseUser`.

- **An entrypoint script that drops root inside its own functions is now recognized.** Where it prepares a volume or a group in one, then starts the application with `gosu` or `su-exec`, the `DS-0002` finding names the script instead of asking for `USER`, which can break it. The finding is listed after the rest of its band.

- **Semgrep findings from low-confidence rules now rank one level higher, so a gate that passed may fail.** Low confidence means the tool could not tell, so it no longer lowers a finding. Across 82 open-source services this gave 10% more P1 findings, nearly all from `path-join-resolve-traversal`. Audit rules still rank lower. Imported Bandit findings change too (https://github.com/draugr-dev/draugr/issues/2891).

### Fixed

- **Beside a higher score, a Debian `low` now reads `Debian marks this flaw unimportant or low`.** Trivy reports both words as low. Debian uses `unimportant` for a flaw that does not affect its package, or is no problem in practice.

- **A finding in several Dockerfiles names the one most likely to ship.** The row named `Dockerfile.e2e` when `Dockerfile` had the same problem. The plain name now comes first, and a Dockerfile or Compose file named for CI or tests comes last. Priorities are unchanged.

- **A Go finding is `reachable` only where the advisory says where the flaw is.** Some advisories name the module and no function in it, and any use of the module showed as a call path to the flaw. Those findings now say `module used, the advisory names no function`. Their priority is unchanged.

- **A Semgrep finding hidden by a `nosemgrep` comment keeps its rating.** Where comments hid every result of a rule, Draugr rated them on the rule's level alone, so a medium or a critical finding read as high in `draugr diff` and the pull-request comment. It now has the severity and priority it has without the comment.

- **The report says when a Go package that does not compile missed gosec's data-flow checks, which trace input through code.** Uncommitted generated code is a common cause. An `unread-files` caveat names the file and the error, and counts the packages affected. Where `config.gate.failOnCaveats` lists `unread-files`, a run that passed may now fail.

- **A passing scan says how many files it did not check in full.** The verdict reads, for example, `Partial: 1 file unread · 12 files not fully traced.` `draugr diff` and the pull-request comment name the control. Large pictures, fonts and other files with no code are not counted. `CAVEATS` now shows each reason whole.

- **A long property in a `pom.xml` no longer expands without limit.** Draugr resolves a dependency's name, version or scope only up to 1,024 bytes, so a value repeated many times cannot use up memory. A longer one is left unresolved, as an undefined property is.

- **The ERRORS table says when a scanner crashed.** Its Why column now reads, for example, `crashed: fatal error: fault (SIGSEGV: segmentation violation)`, where it showed only `segmentation violation)`.

- **The report names who last changed an exclusion, whichever field they edited.** `--evidence`, `report.json` and the HTML report followed the entry's first line only, so extending or deleting `expires` kept an earlier commit's name and date. They now name the last commit to change any field, or to delete one.

- **Two scans started together no longer break each other after a Grype upgrade.** The first scan by a new Grype rewrites its vulnerability database, and a second one started then failed with `bad db checksum`. Draugr now locks that cache while it is rewritten, so the second scan waits.

- **Two scans started together on an empty Trivy cache both finish.** Draugr locks the cache while it downloads the vulnerability database and the checks bundle, so a second scan by the same user waits for the first download. Before, Trivy could open a half-written database and crash.

### Security

- **A scanned repository's `.gitleaks.toml` can only extend a file in that repository.** Up to 0.208.1, `path` under `[extend]` could name any file on the scanning machine, and the error could show whether it exists. Check yours for one outside the repository: the built-in rules replace such a ruleset, so findings its allowlist hid return. Name shared rules with `secrets.gitleaks.config`.

## [0.208.1] - 2026-12-30

### Security

- **A scanned repository's scanner configuration is read for settings about findings only** ([GHSA-rcjw-xmrm-536w](https://github.com/draugr-dev/draugr/security/advisories/GHSA-rcjw-xmrm-536w)). Up to 0.208.0, its Trivy, Grype or Syft configuration could overwrite files, contact hosts or run policies. If you scanned repositories you do not control, check `trivy.yaml`, `.grype*` and `.syft*` for `output`, `file`, `log`, `server`, `db`, `cache`, `registry`, `module`, `external-sources`, `ignore-policy` and `rego`.

- **Some scanner settings in a scanned repository no longer apply** ([GHSA-rcjw-xmrm-536w](https://github.com/draugr-dev/draugr/security/advisories/GHSA-rcjw-xmrm-536w)). After upgrading from 0.208.0 or earlier, findings hidden by `ignore-policy`, `.grype.toml` or `.syft.toml` return, custom `rego` checks stop running, and `db`, `server`, `cache` and `registry` settings are ignored. Use `config.exclude`, trivy-config's `checks` or the tool's environment variables.

- **A scanned repository can no longer redirect reports or run git commands** ([GHSA-rcjw-xmrm-536w](https://github.com/draugr-dev/draugr/security/advisories/GHSA-rcjw-xmrm-536w)). Up to 0.208.0, a committed link could make a report overwrite an outside file, and an unpacked archive's `core.fsmonitor` could run commands. Check report paths and `.git/config`. Report links are now replaced, linked report folders refused, and outward-linking scanner configuration stops that scanner.

## [0.208.0] - 2026-12-29

### Added

- **See when a distribution rates an image flaw lower than its score.** Where it does for an operating system package, the finding says so, such as `Debian rates this flaw low; NVD scores it 9.8`, and the HTML report links to Debian's page for the CVE. The priority is unchanged. Use the rating to decide whether to accept the flaw.

### Changed

- **`draugr tools install` fetches gosec 2.31.0**, up from 2.30.0.

- **`draugr tools install` fetches osv-scanner 2.8.1**, up from 2.8.0.

### Fixed

- **`results.sarif` no longer drops a caveat because its reason is rare.** Past 200 caveats of one kind, it kept the first 200, so hundreds sharing one reason could push out a file whose rules did not run, or a whole component. Each component and reason now takes a place in turn.

- **`draugr init --per-deployable` says when a component may be only a base image.** Where a Dockerfile sits in a directory with `base` in its name, such as `images/app_base/`, and another Dockerfile builds `FROM` an image named after that directory, the component's comment names the second Dockerfile. Delete the component if nothing deploys it.

- **`draugr survey` enables controls only for what it finds.** A survey into an existing descriptor also turned on controls for components already there that it had not found. `draugr survey provenance`, which adds signers and no component, now enables `provenance` alone.

- **`provenance` names the issuer when only the issuer differs.** A signature carrying the identity your signer declares, but vouched for by another issuer, used to read as signed by the very identity you expected. The finding now gives both issuers, so you can correct `issuer:` or question the image.

- **The `tls` control now checks a server that speaks only TLS 1.2 or newer and resets post-quantum handshakes.** The control failed there with `connection reset by peer`, leaving the certificate and cipher suites unchecked. `tls-no-tls13` is also no longer reported when TLS 1.3 works without the post-quantum key exchange.

## [0.207.0] - 2026-12-28

### Added

- **A scan says how many distinct findings it has where several components report the same finding.** Each component still counts it at its own band, so the counts can run above the work to do. The closing line adds `· N distinct findings`, and `report.json` adds `priorities.distinct`; a script adding up `priorities` should add only `p1` to `p4`.

- **The GitHub Action runs on a repository with no descriptor.** Leave out `saga`, or name a directory, and it scans zero-config, as `draugr scan` does. `tools: true` installs the scanners that scan runs, and `draugr tools install --saga <dir>` does the same on the command line.

### Fixed

- **A Semgrep scan now lists each file where Semgrep ran out of time tracing data through a function.** Semgrep keeps only the findings it made before stopping, so Draugr lists the file as an `unread-files` caveat saying findings may be missing.

- **`draugr init --per-deployable` notes when a Compose service may not be deployed because it has `profiles:`.** A plain `docker compose up` does not start such a service, so the comment beside its component says so, for you to judge before classifying it.

- **`draugr init --per-deployable` says when a component may not run the Go code it lists.** Where a Dockerfile builds only from another language's runtime or a web server, such as `python` or `nginx`, a comment above `paths:` names the Go module's shared code and says to delete it if the image runs no Go.

- **`draugr init --per-deployable` writes no component for a development container, or for a Dockerfile or Compose file named for CI, tests or evaluations.** It keeps the component for a file in a dot-directory, or a Dockerfile named as a base image, with a comment saying it may not be deployed. `draugr classify` shows the comment when it asks.

- **Findings under `docs`, `examples` or `tests` are labeled when that directory is one of a component's `paths`**, as on the root component `draugr init --per-deployable` writes. They were counted as shipped code, so a documentation site's lockfile could rank first. A component rooted at `examples/demo` is still shipped code.

- **The `headers` check tries once more at TLS 1.2 when the TLS handshake is reset, closed or times out.** A server that resets a handshake offering TLS 1.3's post-quantum key exchange used to leave `headers` in `ERROR`; its headers are now read on the second request. When both requests fail, the error holds both messages.

- **The TLS check retries at TLS 1.2 alone before reporting `tls-modern-unsupported`.** A connection reset, a timeout, or a rejected post-quantum key exchange, which Go's client offers with TLS 1.3, could get a server that accepts TLS 1.2 reported as refusing it.

## [0.206.0] - 2026-12-28

### Added

- **A report names the one release that clears a finding.** A package finding in `results.sarif` now carries `fixedRelease`, and so does each finding `report.json` lists with `--min-priority`. It is chosen by the ecosystem's own version order, so a tool reading the report no longer has to order the scanner's list. Absent where there is no fix or Draugr cannot choose.

- **Each release attaches the demo scan's Markdown report and SARIF**, as `draugr-demo-report.md` and `draugr-demo-results.sarif`, beside `draugr-demo-report.html`. All three come from one scan by the release's own binary.

- **`draugr init --per-deployable` writes a component for each Dockerfile, Compose service and Kubernetes workload**, with the source it builds from and the image it runs, plus a root component for the rest. Go code two deployables share is on both. When `draugr classify` asks about a component's exposure and criticality, it shows what deploys it.

- **Import Snyk Open Source's JSON with `format: snyk-json`.** Each finding gets the versions that fix it, the dependency that brings it in, and its CVE, so KEV and EPSS reach it. Snyk's policy ignores are honored as the tool's suppressions, and a suppression from any imported tool stops applying once its expiry date passes.

- **A `snyk-json` Go finding is named by the module the checkout's `go.mod` requires**, such as `golang.org/x/text`, rather than the package Snyk names, so it merges with Trivy's and govulncheck's copy of the advisory and takes govulncheck's reachability. Snyk's package stays in the detail.

- **Keep findings out of a CI log anyone can read.** `draugr scan --view verdict` prints the verdict, the count in each band, each control's result and where the reports went, naming no rule, file or package. `draugr diff --view verdict` prints and posts the gate and the new and fixed counts. Reports, JSON, SARIF and publishers keep every finding.

### Changed

- **A GitHub Actions shell injection only people with write access can reach now ranks P4.** Semgrep's `run-shell-injection` finding is marked `↓ write access only` where the step inserts only the event's name, the kind of ref, or a hand-dispatched workflow's inputs with written defaults such as `inputs.channel || 'dev'`, and no workflow in the repository dispatches others. `config.controls.sast.semgrep.writeAccessInputs: report` keeps the finding in its original band.

- **A run gated with `failOnCaveats: [unread-files]` now fails where a `.gitleaksignore` entry that names a commit cannot apply**, as in a shallow clone of a remote, which has no history to match it in. Add a copy of the entry without its commit beside the original, as the run says, or scan with `history: true`.

- **`draugr login` needs no address for the hosted server.** With none given, `draugr login` and `draugr logout` use `$DRAUGR_API_URL`, then `publish.apiUrl` in your machine's configuration, then `https://app.draugr.dev`. Login prints which server it uses before anything else, and sends the hosted server no hostname unless you give one. Other commands never fall back to it.

- **`draugr tools install` fetches newer scanners**: cosign 3.1.7 (was 3.1.6), grype 0.124.0 (was 0.122.1), osv-scanner 2.8.0 (was 2.7.1), retire 6.1.3 (was 6.1.2), semgrep 1.190.0 (was 1.189.0) and syft 1.58.0 (was 1.57.2). The `kics` scanner runs KICS 2.2.3 (was 2.2.1).

- **On a public repository, the GitHub Action keeps findings out of its log by default.** The log, a fork's job summary and the diff-mode comment show the gate's verdict and the count in each priority band, since anyone signed in to GitHub can read them. Reports and code scanning still get every finding. Set `log: findings` for the previous output.

### Fixed

- **A finding in your own code, configuration or credentials now ranks with a dependency upgrade in its priority band.** An edit fixes it as an upgrade fixes a package. Exploitation, reachability and severity then decide which comes first, so a Dockerfile running as root can lead an advisory of lower severity.

- **A `.gitleaksignore` entry that names a commit now sets aside the tree finding it was written for.** It applies where `git blame` shows the line last changed in that commit, fetching a local repository's history first. Elsewhere the run says how many entries set nothing aside, why, and the line to add beside each.

- **A KICS finding is no longer counted under Trivy's finding about another container.** Where KICS reports a setting at a line inside a neighboring Pod, Draugr pairs the two only when both name the same Pod and container, so "also found by KICS" is about that row's own container. A finding that names neither is still matched by its line.

- **An image scan ranks a kernel advisory on a kernel headers package, such as `linux-libc-dev`, at P4 whichever scanner found it.** The package holds no kernel code. The row is marked `↓ kernel headers` and names the kernel source it was matched through, These findings are counted under Signals, and Grype's copies are now listed instead of dropped.

- **An imported SARIF file with a run per repository counts each repository's findings.** Where one file's runs name different repositories of a component, a result reported in both is now a finding in each, instead of one finding that lists the other as a repeat. Findings from a file about one repository keep their fingerprints.

- **Snyk Open Source findings imported from SARIF are checked against KEV and EPSS.** Draugr reads the CVEs Snyk states in each rule's description, so a Snyk finding whose CVE is on the KEV catalog is escalated to critical, and the import no longer reports every Snyk finding as naming no CVE.

- **A dependency finding no longer tells you to upgrade to a release older than the one you have.** Where the scanner lists fixes only for older versions, such as `6.5.3` for `qs` 6.7.0, the console and the HTML report now say `none listed above 6.7.0`.

- **The GitHub Action no longer fills `/tmp` on a self-hosted runner.** It downloaded each Draugr release, about 94 MB, into `/tmp` and left it there after the job. It now uses the job's `RUNNER_TEMP`, which the runner empties itself.

## [0.205.1] - 2026-12-21

### Fixed

- **A `go.mod` that could not load because a dependency is missing from the module cache now says to run `go mod download`**. Its reason under Caveats names the first missing import and counts the rest. Before, it said to generate code, which was wrong offline or when the module proxy could not be reached (https://github.com/draugr-dev/draugr/issues/2766).

### Security

- **`--offline` now stops `draugr survey`** ([GHSA-35vr-3xmq-wmcj](https://github.com/draugr-dev/draugr/security/advisories/GHSA-35vr-3xmq-wmcj)). From 0.81.0 to 0.205.0, `--offline` and `offline: true` did not stop `survey` asking the code host, cluster, registry or Sigstore it reads, with credentials sent only to their own host. `DRAUGR_OFFLINE=1` did, and `scan` was unaffected. If you ran `survey` offline on those versions, check your egress logs for those hosts.

## [0.205.0] - 2026-12-20

### Changed

- **`draugr tools install` builds govulncheck 1.11.0 with go1.27.5**, up from 1.10.0 with go1.27.4. Run it again to replace a copy you already installed.

- **`draugr tools install` fetches semgrep 1.189.0**, up from 1.188.0. Run it again to replace a copy you already installed.

- **The `cloud` control now expects Prowler 5.55.0**, up from 5.53.0. With that release installed, the AWS checks follow CIS 7.1.0, which adds four Amazon Bedrock checks and RDS deletion protection; Prowler still names it `cis_7.0_aws`. `draugr doctor` gives the `pip install` command when the Prowler on PATH is older or newer, and other releases still run.

### Fixed

- **Grype findings in a pom.xml cite the line that declares the dependency.** A finding about a dependency declared in a pom now cites its `<dependency>` instead of line 1, and one whose dependency comes from a parent POM or a BOM loses the line rather than pointing at the top of the file.

## [0.204.0] - 2026-12-16

### Changed

- **`--offline` no longer delivers reports off this machine or fetches VEX.** Reports bound for an issue, a pull-request comment, a code-scanning upload or a Draugr server are not sent, and each is logged as `not delivered: offline`; the verdict is unchanged. A VEX document at a URL or in a remote repository stops the run with an error; point `path` at a local copy. `draugr survey` refuses offline too.

### Fixed

- **An offline scan through the MCP server no longer downloads scanner data first.** retire.js with no local advisory database now stops with an error naming the folder to copy one into, instead of fetching it.

- **Offline, Draugr no longer contacts vuln.go.dev to find govulncheck's version.** `doctor`, `tools list` and the report read it from the govulncheck binary. The lookup sent nothing about the code scanned.

### Security

- **`--offline` no longer sends Mend your dependency inventory or downloads Go modules** ([GHSA-rcpr-rxw5-hq5m](https://github.com/draugr-dev/draugr/security/advisories/GHSA-rcpr-rxw5-hq5m)). On a runner that could still reach the network, two things left the machine. From 0.70.0 to 0.203.0, a Saga with `mendSca` or `mendLicenses` enabled sent the Mend server the repository's dependency inventory. From 0.56.0 to 0.203.0, gosec and govulncheck reachability fetched a Go module missing from `vendor/` and the module cache from `GOPROXY`, naming its path and version. Offline, both Mend scanners now refuse to run, and every tool runs with `GOPROXY=off`, so a missing module is reported as an unread file: vendor it, or fill the module cache, before scanning offline.

## [0.203.0] - 2026-12-15

### Added

- **`draugr tools outdated` reports the KICS image and the Go that builds Draugr.** The `kics` row compares the pinned image with the newest KICS release and the digest its tag names, and the `go` row counts a Go patch release as behind. There is nothing to run for either: both come with a Draugr release.

### Security

- **`--offline` no longer reaches Sigstore** ([GHSA-q843-pg5w-fm2c](https://github.com/draugr-dev/draugr/security/advisories/GHSA-q843-pg5w-fm2c)). From 0.126.0 to 0.202.4, an offline scan with the provenance control enabled fetched Sigstore's trust root and, for a signature with no inclusion proof, sent the signature, its certificate and a hash of what it signed to the transparency log. If you ran one where nothing was meant to leave the machine, the log may have learned which images it checked. Offline, the provenance control now needs `config.controls.provenance.trustRoot`, and reports a signature only the log could confirm as not checked.

## [0.202.4] - 2026-12-15

### Fixed

- **The effects list names what dependency health sends.** A run that asks deps.dev now lists `disclosure: the name and version of every package the run found, to deps.dev` beside its scanners' effects, in the console and under `effects.used` in `report.json` (https://github.com/draugr-dev/draugr/issues/2670).

### Security

- **An offline scan no longer sends your package list to deps.dev.** In 0.128.0 through 0.202.3, `--offline` and `DRAUGR_OFFLINE` did not stop `config.dependencyHealth` from sending deps.dev the name and version of every package a scan found. If a Saga you scanned offline on a connected machine sets `dependencyHealth.enabled: true`, that list was sent (https://github.com/draugr-dev/draugr/security/advisories/GHSA-8phv-hf3q-9g4m, https://github.com/draugr-dev/draugr/issues/2747).

## [0.202.3] - 2026-12-15

### Fixed

- **A Dockerfile with no `USER` is one finding and one fix.** Trivy (iac) and Semgrep (sast) each reported it, at different priorities, so it counted up to three times. Semgrep's copies now count under Trivy's finding, at the stronger rating, and the fix list has one action. An exclusion of any copy covers them all.

## [0.202.2] - 2026-12-11

### Fixed

- **License findings in `results.sarif` now name their package.** Each finding's `properties.package` holds the package's `name` and, where the manifest lists a single version of it, its `version`; before, it was empty or missing. Console output and other reports are unchanged.

## [0.202.1] - 2026-12-11

### Fixed

- **`draugr diff` now fails when the scan of your change could not run a control**, such as Semgrep, and names it. The GitHub Action's pull-request check passed in that case. Pass `--allow-scan-errors` to accept the partial results, as with `draugr scan`.

- **`draugr diff` no longer reports a finding as fixed when the scan of your change could not run the control that found it.** The finding is set aside as not compared. The note names the control, and `--format json` lists it as `notCompared`.

- **Semgrep no longer crashes on self-hosted runners whose home directory persists between jobs.** `draugr tools install` could build it with a Python that starts only in the installing job's environment. It now picks one that starts without it, and the next `draugr tools install` rebuilds a broken copy.

- **A license finding now names its package and marks a development dependency with `dev`.** Its fix used to read `no package reported`. It now says to replace the package or accept its license.

## [0.202.0] - 2026-12-10

### Changed

- **Building Draugr from source, `go install` included, now needs Go 1.27.1 or later.** It needed 1.26 before. The released binaries are unaffected.

- **`draugr tools install` now fetches semgrep 1.188.0 and trivy 0.77.0**, up from 1.187.0 and 0.76.2. Run it again to replace a copy you already installed.

### Fixed

- **`cloud` no longer reports a Google service whose API is turned off as having nothing to check.** Prowler skips such a service without calling it, so its checks had no result, which read as a project holding none of those resources. They are now listed as unread, with the reason `iam.googleapis.com disabled`, or `state unknown` where Prowler could not tell whether the API is on.

- **When `CLOUDSDK_CONFIG` is set, `draugr doctor` and the `cloud` control now check the Google credentials Prowler uses.** They had read `~/.config/gcloud`, which can hold another account, so a check could pass or fail for credentials the scan never used. Their messages now name the credentials file they checked.

- **The ERRORS block no longer cuts a reason short when it contains an apostrophe.** A phrase such as "the pipeline's environment" was read as the start of a quoted name. For an `auth.tokenEnv` naming a variable `DRAUGR_TOKEN_ENVS` does not list, the block showed only `auth.tokenEnv` instead of the variable and what to set.

## [0.201.7] - 2026-12-09

0.201.6 was never published, so
[its changes](https://github.com/draugr-dev/draugr/blob/main/CHANGELOG.md#02016---2026-12-09) ship
in this release.

### Security

- **Every release before 0.201.7 can be driven to excessive CPU or memory by a server `draugr scan` contacts, through a long invalid hostname, many trailers, or a crafted media type or multipart header** (CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049). govulncheck traces all four from `draugr scan`. Fixed by building with Go 1.27.5 and `golang.org/x/net` v0.64.0. Upgrade to 0.201.7.

## [0.201.6] - 2026-12-09

### Fixed

- **A pod or namespace that another component claims is now reported once, for that component.** The component that declares the whole cluster no longer counts it too, as long as the claiming component scans it in the same run, and its scan's scope lists the namespaces it left out.

- **An authenticated `dast` scan now reports when its credential stops working.** With an OpenAPI `spec`, Draugr requests a GET the spec marks as needing the credential before and after the scan. A 401 or 403 first stops the scan. A failure at the end puts the control in error, keeps the findings, and names the operation and both status codes.

## [0.201.5] - 2026-12-07

### Fixed

- **A run that fails on findings in docs, examples or tests no longer suggests `nonShippingPaths` for `secrets` findings.** The final lines now say how many findings the suggested settings clear and list the `secrets` ones separately. Those stay counted until you exclude each with a reason in `config.exclude`.

- **`report.json` now records a failed dependency-health lookup.** Its `consulted` list matches `results.sarif`, including why the lookup failed. The new `asked` field gives how many packages were asked about, so a script can tell a failed lookup from no lookup. `summarize_report` returns both.

## [0.201.4] - 2026-12-06

### Fixed

- **A failing run now says when every finding that fails the gate is in tests, docs or examples.** Its last lines count them and give two ways to clear them: exclude each with a reason in `config.exclude`, or set `config.controls.<control>.nonShippingPaths: suppress`. On a failing run, FIX FIRST now starts with the findings that fail the gate.

- **The dependency-health warning now starts on its own line.** When deps.dev does not answer during a scan, the warning no longer runs onto the end of the progress line.

## [0.201.3] - 2026-12-06

### Fixed

- **A passing sast gate can now fail: test files Semgrep skipped by default are now read.** Without a `.semgrepignore`, `test/`, `tests/` and Go `_test.go` files count, labeled non-shipping: fix or exclude each finding, or set `nonShippingPaths: suppress`. With `.semgrepignore` files only below the root, they stay skipped and are listed unread; a root `.semgrepignore` replaces Semgrep's built-in list.

- **`--report vex` no longer publishes a supplier's claim as your own.** A vulnerability a supplier's VEX document excused is written as `under_investigation`, with `status_notes` naming the supplier, their document and the date of their claim. Your scan's gate still honors the claim, and an exclusion with its own `vex:` status keeps its `not_affected`.

- **A Dart advisory that `trivy-fs` and `grype-fs` both find is counted once.** It was counted twice, because Grype names pub.dev in the package URL and Trivy does not. The counted row now says "also found by grype".

- **A failed dependency-health lookup is reported.** When deps.dev does not answer, `SIGNALS` now shows `malicious` and `deprecated` as `not read · deps.dev did not answer` in the console, Markdown and HTML, and `results.sarif` records why under `consulted`, instead of reading like dependency health turned off. A partial answer still ranks what it found and says it is incomplete.

- **A license denial says whose policy denied it.** A license listed only in a component's `controls.licenses` read `Denied by this project's license policy`, which the console cuts before the setting it names. It now reads `Denied by the "api" component's license policy`, and `this project's` is kept for a license `config.controls.licenses` lists.

- **A scanner refused at planning is refused once.** A component with several repositories printed the same refusal for an unaccepted effect, or for an option the scanner rejects, once per repository. It now prints each refusal once per component.

- **`draugr validate` prints a provenance signer's refusal once.** A signer declared under `config.controls` with no identity is now refused once rather than once per component that inherits it, and the refusal ends there instead of pointing to `draugr controls --options`, which lists scanner options and says nothing about signers.

- **`draugr validate` refuses a project SBOM in a format it cannot be assembled in.** `config.sbom.scope` `project` or `both` with a format other than `cyclonedx-json` is now refused before a scan, by `validate` and the editor schema, with the message the scan gave at the end of the run.

- **Each subtree listed for one repository gets its own SBOM, and per-component files are renamed.** Each inventory is now named for its `paths`, as `.#app`, so the project document gives each its own `bom-ref`, which CycloneDX requires to be unique, and the per-component files read `sbom-api-app.cdx.json` instead of `sbom-api--2.cdx.json`.

- **Options for a scanner that never runs are named.** A block of options for a non-default scanner, such as `mendSca` with a product token, did nothing without `enabled: true`, and nothing said so. `draugr validate` and `draugr scan` now warn about it, naming the block, unless some block in the descriptor enables the scanner.

- **The `draugr explain` hint names the report your run wrote.** With no `-o`, a run whose `file` publisher writes `results.sarif` to another folder was told to read `.draugr/out`, which could hold an older report. The hint now names that file, with `-r` where `draugr explain` would not find it by itself.

## [0.201.2] - 2026-12-05

### Fixed

- **A first run fits an 80-column terminal.** The note under the counts, which says every component is read as public and critical, now wraps to fit 80 columns instead of running past the edge.

- **A scan no longer lists Draugr's own committed reports as unread source.** A file over 1 MB with a report's name, beside a `report.json` or `results.sarif` Draugr wrote, is no longer listed as unread or counted by `failOnCaveats`. `report.json` and the HTML report's Evidence record it instead. Any file given a report's name there is treated the same.

- **An exclusion past its `expires` date is now reported even when nothing else is suppressed.** Before, the console and the Markdown report said nothing about a lapsed exclusion unless another exclusion still matched, so its findings reappeared unexplained. Each lapsed entry now appears with its date and where it is written.

- **`draugr diff` no longer counts an earlier scan's SBOM files as uncommitted.** With `sbom` on, each `-o` folder holds the inventories beside the reports, and a later scan counted them as your uncommitted changes. They are now left out, as the reports are.

- **The fix list's upgrade-policy line now counts every action in the list.** In `--view actions` it counted only the rows printed, so a list cut at `--top` read `not applied to 3 actions` above `… and 37 actions not listed`. It now counts the whole list, as the HTML report does.

## [0.201.1] - 2026-12-04

### Fixed

- **A `--fail-on` in a different vocabulary from `config.gate.controls` is now refused.** It left every control without its own threshold ungated, so a run with P1 findings could exit 0. The run now exits 1 before scanning: pass `--fail-on` in the thresholds' vocabulary, or rewrite them in the flag's. Under `--controls`, only the controls that run count.

- **The MCP `scan` tool now gives the verdict `draugr scan` gives.** It judged every descriptor on high severity: with `failOn: P2` it could pass where `draugr scan` failed, and with `failOn: critical` fail where it passed. It now reads `config.gate`, per-control thresholds included.

## [0.201.0] - 2026-12-04

### Changed

- **A passing component is no longer drawn in blue.** `draugr scan` draws every row's `pass` in the muted grey that passing controls already used, so the rows that fail stand out. The HTML report's tables match. The run's own verdict, `DRAUGR PASS` and the closing lines, keeps the pass color.

- **The caveats row names the unread files it counts.** Where several unread files of one component share a reason, the row lists up to three and ends with `… and N more` when there are others, the only case that offers `--top 0`. The reason, said once for the group, reads `split them if they are source`.

## [0.200.0] - 2026-12-03

### Changed

- **A scan with no `draugr.saga.yaml` no longer points you at config you do not have.** TRY suggests `draugr init` instead of a `config.exclude` example, SARIF files show `findings not read`, and CAVEATS names no config key. Under the priority counts, "These bands rank severity alone" is gone, and the classification warning is followed by a `draugr classify` pointer.

### Fixed

- **A narrow terminal no longer prints a file path with its start cut off.** When the terminal is too narrow to show a row's first path in full, the FOUND list now shows the file count, such as `2 files`, so every path shown is complete and can be copied into an exclude or a shell.

## [0.199.0] - 2026-12-01

### Changed

- **`draugr tools install` fetches kube-bench 0.17.0**, up from 0.16.0, and the `kube-bench-job` scanner runs the same release. Kubernetes 1.34 and 1.35 are audited against CIS 2.0, which keeps CIS 1.12's check numbers. A k3s 1.28 cluster is audited against `k3s-cis-1.10`, and k3s 1.29 or later against `k3s-cis-1.11`.

- **`draugr doctor` names 5.53.0 as the Prowler release Draugr's AWS, Azure and Google Cloud checks were verified against.** With another release on PATH, doctor warns that a check whose reads changed may be discarded though it ran, or kept though a permission it needs was denied, and suggests `pip install prowler==5.53.0`. Other releases still run.

### Fixed

- **A failed scanner download names who refused it.** The error from `draugr tools install` names the host that answered after redirects, its `Server` and `Via` headers when sent, and the error page's title or the first 200 characters of its body, so you can tell an upstream outage from a proxy or rate limit.

- **`draugr tools install` retries a download that may succeed on a second try.** After a server error, a rate limit, a nonstandard status, a failed connection or a cut-short body, it tries three more times over seven seconds, warning with the reason each time. A missing or forbidden file, or a checksum or signature mismatch, still fails at once.

- **`draugr tools outdated` works on shared CI runners for tools released on GitHub.** It reads each tool's newest release from github.com's `releases/latest` page, which needs no token, instead of GitHub's API, so neither the API's rate limit nor an organization's IP allow list stops the comparison.

## [0.198.0] - 2026-11-30

### Added

- **A scan tells you where `ships: images` would lower findings.** Where no binary in a component's images installs a finding's version and the component does not declare `ships`, `SIGNALS` names the component and how many findings the key would lower, if those images are everything it ships. The HTML and markdown reports show the same.

- **`SIGNALS` counts the findings `not shipped` lowered.** The row appears in the console, HTML and markdown reports, and links to its findings in HTML. The HTML row of a lowered finding now names the version each binary installs.

### Fixed

- **`draugr diff` no longer counts an earlier scan's reports as uncommitted files.** Scanning to `base/`, committing, then scanning to `head/` reported `base/` itself as `1 uncommitted file not compared`, and failed a gate listing `uncommitted-files`. A folder holding a `report.json` or `results.sarif` Draugr wrote is now left out, in `draugr scan` too. Any other file in it still counts.

- **A finding lowered as `not shipped` now shows why at a normal terminal width.** The line under it names the version each binary in the images installs, ahead of the call path that used to push it off the edge.

## [0.197.0] - 2026-11-30

### Added

- **A Go dependency finding can rank a level lower when no image ships it.** Declare `ships: images` on a component to say its images are everything it ships. A finding in a `go.mod` that no Go binary built from it installs at its version then drops one level, marked `↓ not shipped`. Without the line, `report.json` only records the comparison.

### Fixed

- **An AI assistant's scan now fails on the caveats your gate lists.** The MCP `scan` tool returns `fail` when a caveat listed in `config.gate.failOnCaveats` is raised, as `draugr scan` does. It names each one under `failedCaveats`, and a report it delivers gives the same verdict.

- **`draugr diff` says when uncommitted changes were not compared.** A scan reads the committed revision, so the diff's first line now counts the uncommitted files it did not compare and names the commit it read. The diff fails where `config.gate.failOnCaveats` lists `uncommitted-files`.

- **`draugr init --help` describes the file init writes.** It says init writes `config.detect: true`, that every scan turns on `sca`, `secrets`, `sast` and what the files call for, and that `draugr doctor` lists what was turned on, instead of describing a scanner per file found.

- **`propose_saga` now describes its output correctly to AI assistants.** Its descriptions say the descriptor sets `config.detect: true`, and that the controls a scan turns on come back in a separate `controls` field.

## [0.196.1] - 2026-11-29

### Fixed

- **`draugr scan --view actions` reads cleanly in a 50-column terminal.** Lines wrap between words instead of running past the edge. Each entry under TRY keeps its description, on the line below. Caveat notes are no longer cut short, and a `key: value` pair or a number and its noun stays on one line. Output to a file or a pipe is unchanged.

## [0.196.0] - 2026-11-29

### Added

- **`draugr init` writes a short descriptor that keeps up with your files.** It sets `config.detect: true` instead of listing controls, so each run turns on what your files call for, as `draugr scan .` does, such as `iac` once a Dockerfile appears. Controls you write still apply as written. `draugr doctor` lists what was turned on and why.

### Fixed

- **A local scan ends on its closer and exit message.** Outside CI, the note that publishers needing GitHub Actions, GitLab CI or Azure Pipelines were skipped no longer prints after the closer. It is logged at debug level, so `--log-level debug` shows it locally. On a CI system it still prints at info.

- **An assistant's scan on a machine missing a scanner now matches `draugr scan`.** When `config.detect` turns on a scanner such as gosec or retire.js and this machine can't run it, the `scan` tool your assistant calls lists the files it skipped under `notChecked` instead of ending in an error. `check_tools` reports that scanner as optional, as `draugr doctor` does.

- **`draugr config keys` says when `output.palette` applies.** Its row now notes that the palette takes effect only on a terminal that announces full color in `$COLORTERM`.

- **`draugr diff` rows fit the terminal.** A rule id too wide for the Rule column, such as a Semgrep id, is written whole on a line under its row, with `↓` left in the cell, so one long id no longer pushes every row of the RERANKED, CHANGED and PRIORITY CHANGED tables past the edge. Piped output is unchanged.

- **`draugr scan --view actions` fits an 80-column terminal.** Long notes, receipts and the closing error wrap between words instead of running off the edge, and on a narrow terminal an action's location moves to a line of its own rather than being cut, so it can still be copied into `config.exclude` whole.

- **The last lines of a scan name the caveats that fail it.** The closer now says which kind failed and where, such as `unread-files in api and storefront fail the run`, instead of only counting them. On a narrower terminal it names the kinds without the components, and on a narrower one still it counts them.

## [0.195.0] - 2026-11-28

### Added

- **Choose colors that read on a white terminal.** Set `output.palette: light-background` in `~/.draugr/config.yaml` and P2, caveats and `↑ KEV` turn from yellow to amber, and P3 from blue-grey to blue, so every color keeps at least 3:1 contrast on white. `standard` is the default.

### Changed

- **A pass and a fixed version are blue, not green.** In the HTML report and on terminals that set `COLORTERM=truecolor`, `pass` and the version that ends a finding (`→ 3.5.0`) are blue, because green and red look alike to a reader with deuteranomaly. Other terminals keep green.

- **A scan ends on its answer.** The last lines of `draugr scan` repeat the verdict and counts, name the controls and caveats that fail the run, and give the first `FIX FIRST` row again: its rule, its fix and where it is. A long run that scrolled its top away still ends with what failed and where to start.

### Fixed

- **A caveat that fails the run reads FAIL, not ERROR.** The caveat's component and the controls it names now read `FAIL` in the console, markdown and HTML reports. The component used to read `ERROR`, and a control `pass` or `FAIL`. `ERROR` stays for a target no scanner read, so a caveat no longer sends you looking for a scanner that broke.

## [0.194.0] - 2026-11-28

### Added

- **`jfrog-simple-json` imports JFrog's SAST, secrets and IaC findings**, not only its dependency vulnerabilities. Import the file `jf audit --format simple-json` writes once into each of `sca`, `sast`, `secrets` and `iac`; each import reads that control's findings at their file and line, with JFrog's rule and severity and, for SAST, the CWE.

### Changed

- **A policy setting your organization's plan does not enforce reads as observed, not as failing.** Where a Draugr server marks an enforce setting `not-on-plan`, a scan's POLICY block and `draugr doctor` show `observed, enforcement not on the plan`, not `fails the gate`. Any other reason a server gives for not enforcing a setting reads as observed too, even one this version does not know.

- **`draugr doctor` says when the Prowler on PATH is not 5.52.0.** Draugr's list of what each AWS, Azure and Google Cloud check reads comes from that release. For any other, doctor suggests `pip install prowler==5.52.0` and warns that a check's result may be dropped though it ran, or kept though a read it needs was denied. Other releases still run.

### Fixed

- **A run that fails on its findings and on a caveat or a scanner error says both.** The last line names the failing gate first, then what the scan did not cover, and no longer suggests `--allow-scan-errors` where accepting the partial results would still fail the run.

- **A scan on a fresh machine lists every missing feed in one error.** With KEV, EPSS or OSV.dev advisories read from the cache, the error names every feed the cache lacks, the Go vulnerability database included, and gives one `draugr feeds update` that fetches them. Before, the scan stopped at the first missing feed.

- **`get_saga_schema` answers one descriptor field at a time.** Pass `field` as a dotted path, such as `components.exposure`, for that field's meaning and accepted values, or leave it out for an outline of every field. The whole schema was longer than Claude Code passes to a model, which then guessed values such as an exposure.

- **`draugr version` in an image built from `contrib/docker/Dockerfile` names its commit and build time.** It printed `commit none, built unknown`, so a report from the container could not say which build it came from.

## [0.193.0] - 2026-11-26

### Added

- **A scan that publishes to a Draugr server says where the run went.** The console ends with a Published block, and the HTML report repeats it in its footer. Each names the project, and gives the address of the run's page, or the run's id and the server where the server returns no address.

- **`draugr doctor` and `draugr scan --evidence` say how current the Sigstore trust root is.** They name the version of the trust root cosign holds and when cosign last refreshed it, as they do for the Trivy and Grype databases and the Nuclei template set.

### Changed

- **`draugr diff` counts what failed a run in its first line.** A control the change stops or narrows, or an ignore file or VEX document it edits, now appears as `1 control stopped` or `2 files need trust` ahead of the findings, and the note says the gate fails until the pipeline trusts the change.

- **`draugr diff` says why a reranked finding moved.** A component that declared a new exposure or criticality gets one line under `RERANKED`, and a row names what moved that finding alone, such as `↑ KEV`, `↓ unreachable` or a new severity. The pull-request comment and `--format json` carry the same.

- **`draugr tools install` fetches newer versions:** cosign 3.1.6 (was 3.1.4), grype 0.122.1 (was 0.121.0), retire 6.1.2 (was 6.1.0), semgrep 1.187.0 (was 1.182.1), syft 1.57.2 (was 1.55.0) and trivy 0.76.2 (was 0.76.1), and it builds govulncheck 1.10.0 with go1.27.4 (was 1.9.0 with go1.27.3).

- **`draugr tools install semgrep` installs the pinned, hash-checked set on Python 3.10 to 3.14, on x86-64 Linux and Apple-silicon macOS.** Before, only the Python the set was resolved with got it, and the others installed unverified. `pip check` now confirms the pinned tree is complete. Linux on arm64 or musl still installs unverified.

### Fixed

- **`draugr diff` no longer cuts a word from its note about a base report that records no declarations.** The note now reads "so this change's own declarations decide".

- **A saved report keeps each suppression's VEX details.** `results.sarif` now records a suppression's VEX status and justification, the VEX statement and document it came from, and the service an imported alert was dismissed in, so the MCP `summarize_report` and `draugr diff` read them back.

- **The provenance control passes again on an image whose provenance is a GitHub artifact attestation.** cosign 3.1.6 refuses such an attestation where earlier versions printed it, which stopped the control. An attestation from a declared signer passes, and discovery names who signed it.

## [0.192.0] - 2026-11-26

### Added

- **Import Aqua image scans.** An import with `format: aqua-json` reads what Aqua's `scannercli scan --jsonfile` writes into `images`: each vulnerable package with its installed and fixed versions, under its CVE so KEV and EPSS reach it, rated by Aqua's CVSS score or severity, whichever is more severe.

- **Import Mend's dependency scan.** An import with `format: mend-json` reads the JSON `mend dep --format json --export-results` writes into `sca`: each vulnerable library with its installed version, the fixed version Mend names, its CVE so KEV and EPSS reach it, and Mend's severity. A transitive library's detail names the direct dependency that brings it in.

- **Import Prisma Cloud image scans.** An import with `format: twistcli-json` reads what `twistcli images scan --output-file` writes into `images`: each vulnerable package with its installed and fixed versions, under its CVE so KEV and EPSS reach it, rated by its CVSS score, or by Prisma Cloud's severity where that is more severe.

- **Import Semgrep's JSON, Supply Chain findings included.** `format: semgrep-json` reads what `semgrep ci --json-output` writes. Import the file once into `sast` for code results, rated from each rule's impact and likelihood, and once into `sca` for Supply Chain results, with the package, installed and fixed versions and CVE, so KEV and EPSS reach them.

- **Read a SonarQube project's security issues into `sast`.** An import with `source: sonarqube` and `project:` reads them from SonarQube Cloud, or the server named in `$SONAR_HOST_URL`, with `$SONAR_TOKEN`. Each finding keeps its file, line, rule and severity. An accepted issue is set aside with its latest comment as the reason. Run the scan after SonarQube analyzes the same commit.

- **Run Draugr in a container you build.** `contrib/docker/Dockerfile` builds an image holding Draugr and the scanners a first scan runs. Before a scan, the container fetches the KEV, EPSS and Go vulnerability feeds, keeping a copy less than a day old. [Run Draugr in a container](https://draugr.dev/docs/latest/guides/docker/) shows how to build it and keep the feeds and databases in volumes.

### Fixed

- **A Trivy import goes only into the control its scan belongs to.** `draugr validate` and the editor refuse a `trivy-json` file imported into `secrets`, `iac` or another control its scan does not cover. An image scan from `trivy image --format json` imports into `images`, each finding at the image Trivy scanned, and a filesystem scan into `sca`.

- **Every import goes only into the control its format's findings belong to.** `draugr validate` and the editor refuse a JFrog, GitLab, Veracode, govulncheck, Grype or OSV-Scanner file imported into another control, such as JFrog's dependency findings into `sast`.

- **`draugr tools outdated` reads a public release listing when GitHub refuses your `GITHUB_TOKEN`.** It asks again without the token, so a token GitHub rejects no longer stops a tool from being compared. When GitHub refuses the request without the token too, the error prints the reason GitHub gave beside its status.

## [0.191.0] - 2026-11-26

### Added

- **`draugr doctor --json` lists every place a tool cannot write.** A tool's new `unwritable` field has one entry for each such place, with its `path` and the `variable` to set to move it. A script can now fix them all in one run. `cannotWrite` still names the first.

- **Import Checkmarx One's own JSON.** An import with `format: checkmarx-one-json` reads what `cx results show --report-format json` writes. Import the file once for each of `sast`, `sca` and `iac`. It reads code findings with their CWE, dependency findings with their package, versions and CVE, and KICS findings. A result triaged Not Exploitable or Ignored counts as suppressed by the tool.

- **Import GitLab security reports.** An import with `format: gitlab-sast` reads a GitLab SAST report, such as Semgrep writes with `--gitlab-sast`, and `format: gitlab-dependency-scanning` reads a Gemnasium dependency scanning report, each finding with its rule or package, CVE, fixed version and the severity the report states.

- **Import JFrog Xray's dependency findings.** An import with `format: jfrog-simple-json` reads what `jf audit --format simple-json` writes, each vulnerable package with its installed and fixed version, CVE and Xray's severity, in each manifest that brings it in.

- **Keep a scan's results when one tool runs out of memory, with `--tool-memory 8GiB` or `scan.toolMemory`.** On Linux, Draugr stops a tool once it and the processes it starts hold more than that much memory, and fails only that control. Without the bound, a memory limit on the scan can end every control at once.

### Fixed

- **`draugr diff` keeps an image or dependency finding unchanged when the vulnerability feed rewords its advisory.** The same package at the same version was reported fixed and new, which failed a gate on new findings for a pull request that changed nothing. A change in priority band on these findings now shows as reranked.

## [0.190.1] - 2026-11-25

### Fixed

- **An advisory two imported files name by different ids is counted once.** One file names it by GitHub advisory id, the other by CVE. Where the first lists the CVE as an alias, or Draugr looked it up, the two now merge even where only one file gives a package URL, as Trivy's SARIF gives none for a Go module.

- **`draugr doctor` lists every place a tool can't write.** Before, a row named only the first. With both `GOMODCACHE` and `GOCACHE` unwritable, the gosec and govulncheck rows now name both in the Notes column, so you can fix both before running again.

## [0.190.0] - 2026-11-25

### Added

- **Find the CVE of npm, PyPI, crates.io and Go findings that name only an advisory id.** With `kev` or `epss` on, set `config.exploitability.advisories`, for example `[npm, pypi]`, and Draugr reads those ecosystems' OSV.dev advisories, so KEV and EPSS apply. Each CVE found names its source and license.

### Fixed

- **An imported finding whose path matches no file in the checkout is kept.** gosec writes such a relative path for a Go module in a subdirectory. The file is listed under `unread-files`, and `paths:` and `ignore:` no longer drop the finding.

- **`draugr doctor` checks Go's module and build caches when gosec or govulncheck runs.** On a read-only home directory it reports `can't write` and names `GOMODCACHE` or `GOCACHE`, where it used to pass and the scan then failed.

## [0.189.5] - 2026-11-25

### Fixed

- **A scan works when your home directory is read-only.** Set `DRAUGR_HOME` to a directory you can write to, and what Trivy, Grype, Syft, Semgrep, cosign and Nuclei write as they run goes under it, so the scan no longer fails. `draugr doctor` marks a tool that cannot write where it keeps its data, names the place, and fails.

- **`draugr feeds --help` says when a scan fetches a feed itself.** A scan fetches KEV and EPSS, when set to `auto`, if the copy is missing or stale. Online, it fetches the Go vulnerability database again if a copy you fetched is too old or fails its checks.

- **Pull requests no longer warn that the branch's code-scanning configuration is missing.** The GitHub Action now uploads a pull request's new findings under the same category as the branch's own scan, so GitHub can compare the two.

- **REPORTS fits your terminal with a long `-o` path.** Each report's path stays whole on its line, with what the file is for on the next, instead of padding every row past the edge.

- **The HTML report names every way findings were set aside.** It now lists a setting such as `config.controls.sca.devDependencies: suppress`, and a scanner configuration file such as `.semgrepignore` that kept findings without listing them, as the console and Markdown reports already did.

## [0.189.4] - 2026-11-25

### Fixed

- **A pull request that adds or edits a `.semgrepignore` in any directory of a scanned repository now fails the gate until it merges, as one at the root already did.** Semgrep reads the file wherever it sits. The run names it by its path, such as `src/.semgrepignore`, and the console and Markdown reports list each one as set aside.

- **Against a base report kept from Draugr 0.189.3 or earlier, `draugr diff` and `scan --base` pass a pull request that leaves a nested `.semgrepignore` alone.** Those releases did not record nested files, so the diff reads them at the base's commit. A shallow clone without that commit holds the file as added and prints the `git fetch` that clears it.

## [0.189.3] - 2026-11-25

### Fixed

- **A pull request passes the gate again when a repository's `revision` is set from a pipeline variable, such as `${{ GITHUB_SHA }}`, and the descriptor is unchanged.** 0.189.2 read each commit as a moved revision and failed every such pull request. The gate now compares `url`, `paths`, `ignore` and `revision` as the descriptor writes them, not as the variables resolve.

## [0.189.2] - 2026-11-25

### Changed

- **A finding set aside by an inline directive on a line a change adds is now listed as accepted by that change.** The console and the pull request comment read `accepted by this change: suppressed in source (nosemgrep)` for a `# nosemgrep`, `gitleaks:allow` or `#nosec`, and the gate does not hold.

- **Comparing a 0.189.2 head against a base report from 0.189.1 or earlier can hold the change.** Scan the base with the same release as the head, as the GitHub, GitLab and Azure templates already do.

### Fixed

- **A pull request that adds an `ignore` entry or changes a repository's `revision` now fails the gate until it merges.** The run names what changed, and `--trust-descriptor-change` with the digest it prints lets an intended change through.

- **A pull request that adds or edits a file that can set findings aside now fails the gate until it merges.** This covers a VEX document, `.trivyignore`, `.gitleaksignore`, `.semgrepignore`, `.gitleaks.toml` and a ruleset a setting names. Pass an intended change with the digest the run prints.

- **A pull request that changes a control's settings now fails the gate until it merges.** This covers switching sca's scanner, narrowing a scanner's options and changing a control's own setting. Turning on one more scanner still passes. Trust an intended change with the digest the run prints.

## [0.189.1] - 2026-11-24

### Fixed

- **A monorepo pull request that turns a control off for one component now fails the gate on new findings.** Where components split one repository by `paths`, `draugr diff` and `draugr scan --base` counted the control as running while any component ran it there, and the base's findings read as fixed. Narrowing `paths` now counts too.

## [0.189.0] - 2026-11-24

### Added

- **A pull request that changes its descriptor on purpose can pass the gate.** A diff held to the base's descriptor prints a digest of the pull request's. Pass it as `--trust-descriptor-change` in that pull request's pipeline (the Action's `trust-descriptor-change`, GitLab's `DRAUGR_TRUST_DESCRIPTOR_CHANGE`, Azure's `trustDescriptorChange`), and that descriptor decides. A later edit changes the digest, so it is held again.

### Changed

- **`draugr init` turns on OSV-Scanner beside Trivy where the tree holds a `Cargo.lock`, and so does a scan with no descriptor.** On a Rust project it reported five flaws in pinned versions that Trivy missed, for about 0.3s more per scan. Its database is a 4 MB download from `osv-vulnerabilities.storage.googleapis.com`, so scan once online before scanning offline. Python stays opt-in.

- **The GitHub workflows in the docs gate pull requests.** Each one is a file under `examples/` and sets `fail-on-new: P1`, so a pull request fails on a new P1 finding with the descriptor `draugr init` writes. `examples/github-actions-code-scanning.yml` now gates a push at the action's default, any P1 finding, instead of `fail-on: error`.

### Fixed

- **`draugr diff` no longer says a change sets no gate when it read no descriptor for it.** Where no descriptor is in reach, its note on why the base's gate applies now says no descriptor was read for the change.

- **`draugr diff --view actions` names the version each upgrade goes to**, `Upgrade urllib3 1.26.5 → 2.6.0`, as `draugr scan` does. Where the findings one upgrade clears are fixed in different releases, it names the one that clears them all.

### Security

- **A pull request is held to its base's descriptor until it merges.** `draugr diff` and `draugr scan --base` rank a new finding by the two descriptors' higher exposure and criticality, fail where the change turns off a control the base ran, and gate a finding it excludes. Rescan the base with this release: an older `results.sarif` records no descriptor.

- **Fixes [GHSA-3wqw-wvq7-v4rf](https://github.com/draugr-dev/draugr/security/advisories/GHSA-3wqw-wvq7-v4rf), which affects 0.20.0 through 0.188.1.** Upgrade if a pull request can edit the descriptor without the review the pipeline files get. Then check the pull requests the gate passed on those versions for a descriptor change that lowered a component's `exposure` or `criticality`, turned a control off, or excluded a finding the pull request added.

## [0.188.1] - 2026-11-23

### Security

- **These changes fix [GHSA-qjj2-j3rr-4fq8](https://github.com/draugr-dev/draugr/security/advisories/GHSA-qjj2-j3rr-4fq8), which affects 0.164.0 through 0.188.0.** Upgrade if a pipeline on those versions takes its gate on new findings only from `config.gate.failOnNew` in the descriptor, with no `--fail-on-new` (the GitHub Action's `fail-on-new` input is empty by default). Check the pull requests it passed for one that removed or loosened that setting.

- **A pull request can no longer turn off the new-findings gate by editing the descriptor.** `draugr diff` and `draugr scan --base` apply the stricter of the base's `config.gate.failOnNew` and the change's own, and print when the base's setting decided. `results.sarif` now records it, so scan the base with 0.188.1 or later. An explicit `--fail-on-new` still replaces both.

## [0.188.0] - 2026-11-23

### Changed

- **`draugr init` writes `iac` commented out when the repository has no infrastructure code.** The `hosts:` example appears only where something serves, such as an OpenAPI document or a Dockerfile with `EXPOSE`. A scan with no descriptor turns on `iac` and shows `hosts` under the same conditions.

### Fixed

- **A Dependabot alert and your own scanner's finding of the same flaw now count once.** Where both name the same advisory, package and manifest, and the installed version is inside the versions the alert says are affected, the higher-priority copy counts and the other is listed as also found by. Before, each such advisory counted twice.

- **OSV-Scanner's Go findings now merge with Trivy's and Grype's.** OSV-Scanner's Go module versions now carry the leading `v` go.mod writes, so a Go advisory is no longer counted, gated and listed twice. Imported Grype and OSV-Scanner files that name one Go module version now give one upgrade, not two.

- **A govulncheck run that does not finish names the modules it left unchecked.** When govulncheck is killed, usually for lack of memory, or fails partway, the scan still fails, and every `go.mod` it was given is now listed as unread with the reason. `failOnCaveats: [unread-files]` reads them like any other unread file.

- **A scan of an image built here and never pushed now says why when no Docker daemon is reachable.** The error suggests pushing the image to a registry the scan can reach, or mounting the daemon's socket, which gives the scan's container full control of the host.

- **A scan that stops because the draugr-api publisher has its address and no token, or a token and no address, now says so.** The message names the missing variable and says no scanner ran. To go on, set the missing variable, or unset the one that is set to scan without publishing.

- **A secret in a text file whose name looks like an archive's is now found.** Gitleaks skips a file whose name holds an archive extension, such as `notes.zip.txt`, unread. Draugr now searches such a file at its own path when it is text, with your Gitleaks allowlists and `.gitleaksignore` applied. A real archive is still listed unread.

- **An imported SARIF file that states a commit and no repository is no longer held to the repository declared as `.`.** In a component with several repositories, it stops the run, naming the repositories the component declares, so you add `repositoryUri` to the file. With one repository it binds as before.

- **`draugr diff` and `draugr scan --base` judge a flaw across scanners.** A flaw is new only when no scanner's copy was in the base, and fixed only when none reports it at the head. Turning a scanner on or off no longer reads as a new or fixed flaw, so a `failOnNew` gate passes on flaws main already had.

- **`draugr doctor` now fails an imported file written for another commit.** It holds the file to the commit the scan reads, from the file or the import's `commit:`, and fails it with the scan's message, so you find it before `draugr scan` stops on it. A file with no commit passes and names the `unbound-imports` caveat the scan lists.

- **`draugr init` and a zero-config scan no longer list a Dockerfile's own ignore file as a Dockerfile.** `Dockerfile.agent.dockerignore` stays out of the Dockerfile row under FOUND and out of the count before `+N`.

- **`draugr init` and a zero-config scan no longer turn on retire.js for a test file whose name carries a version**, such as `release-2.2.test.js`. A `*.test.js` or `*.spec.js` file counts as copied JavaScript only under `vendor/`. A library copied into a test directory is still read.

- **FOUND and TRY fit your terminal.** `draugr init` and a scan with no descriptor cut a long file list to the paths that fit and count the rest, and a TRY command too long for its column puts its description on the next line. Output to a file or a pipe is unchanged.

- **KICS and Trivy now count a whole-Dockerfile check once.** With KICS on beside trivy-config, a Dockerfile with no `HEALTHCHECK` or no `USER` that does not start with its `FROM` was counted twice. Each such finding is now counted once and names the other tool's copy.

- **A Go advisory id and its CVE now count as one flaw.** A finding named only by its GitHub advisory id, such as a govulncheck import's, and another scanner's copy named by its CVE now count as one flaw when the Go vulnerability database lists that CVE as the record's only one. The flaw keeps the higher band.

- **The developer-tool label no longer says where the tool runs.** A finding in a developer tool's dependencies, such as a lockfile under `.config/mise/`, is labeled `developer tool`. The old label said the tool runs in CI, which Draugr cannot know.

- **The first scan after `draugr init` no longer counts the new descriptor as uncommitted.** The descriptor a scan is given, its fragments and its configuration file, such as `draugr.config.yaml`, are left out of the `uncommitted-files` count, because Draugr reads them from disk whether or not they are committed.

- **Turning KICS on no longer fails a run over an ordinary comment.** A manifest or Dockerfile with a plain `#` comment and no `kics-scan` comment was reported as having lines KICS ignored, which failed a descriptor with `failOnCaveats: [unread-files]`. A file holding a `kics-scan` comment is still named as not checked by KICS.

- **Two components that import the same file each get their own account of it.** The import's row under the control named only one of them, whichever read the file first, on a fresh run and from the cache alike. Each now names its own component.

- **With `sca` on `grype-fs`, dependency health now asks about every package it read.** A package on the OSSF Malicious Packages list that no advisory names is reported as a `malicious-package` finding, as it already was with `trivy-fs`.

## [0.187.1] - 2026-11-23

### Fixed

- **Go findings are no longer ranked lower as unreachable when govulncheck could not load their module on the scanning machine.** A windows/amd64 or darwin/arm64 run that loaded it used to decide, and its findings were marked `↓ unreachable`. They now keep their priority, with no mark. A severity or priority gate may newly fail.

## [0.187.0] - 2026-11-22

### Added

- **Run KICS beside Trivy on infrastructure code.** With `config.controls.iac.kics.enabled: true`, Checkmarx KICS runs as a second `iac` scanner, from its pinned image with no network and the checkout read-only, and a setting both tools flag on one resource counts once. `draugr doctor` names the `docker pull` command when the image is missing.

- **Stop a leaked credential before it is committed.** Draugr's pre-commit hook fails a commit that adds a finding the last commit did not have, and passes one that only carries existing findings. It checks for credentials by default; `args` in `.pre-commit-config.yaml` replaces that with your own descriptor, controls or gate. [The pre-commit guide](https://github.com/draugr-dev/draugr/blob/v0.187.0/docs/guides/pre-commit.md) sets it up.

- **The classify guide says how to pick exposure and criticality for a library**, by where it is used: a library inside public services stays public, and one only a build tool uses may declare internal on its owner's say-so. A lower declaration ranks its findings lower, so it is made in the descriptor, where review sees it.

- **Turn on OSV-Scanner for `sca`** to add the PyPA, RustSec, Go and Erlang advisories Trivy and Grype do not carry. Set `config.controls.sca.osvScanner.enabled: true`, and its findings merge with Trivy's and Grype's. It never sends your package list to OSV: it downloads each ecosystem's database once per run and reads it locally. `draugr tools install osv-scanner` fetches it.

### Changed

- **`report.json` says how many infrastructure files `iac` checked.** Its `dependencyFiles` list now has an `iac` entry whose `read` counts the configuration files Trivy checked. Files it could not read in full are listed under `unread`, as before.

### Fixed

- **A cosign download cut short no longer fails the GitHub Action.** With `verify` on, the action tries the cosign install once more when the first attempt fails, with the same pinned installer and checks. When both attempts fail, the job says it could not install cosign, not that the scan failed.

- **A first scan on a slow network no longer fails `images` or `licenses` on Trivy's cache lock.** A run's image scans now wait for each other at Trivy's image cache, so a slow pull delays the next image scan instead of failing it. `stats.toolWaitsMs` in `report.json` shows how long they waited.

- **A Python finding named by its PyPA id (`PYSEC-…`) now merges with the same flaw under its CVE.** An imported pip-audit or OSV-Scanner file and Trivy no longer count one advisory twice.

- **A version range and its lockfile no longer count one advisory twice.** With `trivyFs.detectionPriority: comprehensive`, an advisory reported both for a `requirements.txt` range such as `pillow>=10.4` and for the lockfile beside it is now counted once, at the lockfile's line and version. The range's copy stays in the report, counted under it.

## [0.186.2] - 2026-11-22

### Changed

- **Go findings with no govulncheck call path are ranked lower again.** 0.186.0 stopped lowering them, and 0.186.1 never published. Their severity drops one level and the band is recomputed, usually by a step. The console marks them `↓ unreachable` and names the build, such as `govulncheck on linux/amd64`. A severity or priority gate may newly pass.

### Security

- **Draugr's own Go dependencies are updated for three advisories.** golang.org/x/net v0.62.0 fixes CVE-2026-78661 and CVE-2026-97045, and every earlier Draugr release ships an older x/net. golang.org/x/crypto v0.59.0 fixes GO-2026-5932 in v0.58.0, shipped since Draugr 0.174.0. govulncheck finds no call path from Draugr to any of them, so upgrading is all there is to do.

## [0.186.1] - 2026-11-22

### Changed

- **Go findings with no govulncheck call path are lowered again.** Their ranked severity drops one level, high to medium, and the band is recomputed, so it usually drops a step. The console marks them `↓ unreachable` and credits the build, such as `govulncheck on linux/amd64, 2026-11-22`, which `report.json` records as `reachability.build`. A severity or priority gate may newly pass.

## [0.186.0] - 2026-11-22

### Added

- **Import Veracode Pipeline Scan results.** An import with `format: veracode-pipeline-json` reads the `results.json` Pipeline Scan writes with `-jo true` into `sast`. Each flaw keeps its file, line, CWE and Veracode's severity, and a Java class named by its bare file name is placed at its file in the checkout.

### Changed

- **Go findings with no govulncheck call path are no longer lowered.** They keep their severity and priority and no longer show `↓ unreachable`; the verdict stays in report.json and the HTML report. Some findings now rank higher, so a gate on severity or priority can newly fail. Fix them, or add them to `config.exclude` with a reason.

### Fixed

- **A flaw two scanners found is now one code-scanning alert in every upload path.** The GitHub Action's `sarif` output, `code-scanning.sarif` and `draugr diff --format sarif` list it once, naming the second scanner in `correlation.alsoFoundBy`. Before, only the `github` publisher did, and an `upload-sarif` step opened one alert per scanner.

- **A Go module the go command will not load is reported with its fix.** When gosec or govulncheck cannot load a module, the error or caveat now ends with the command the go command printed, such as `go mod tidy`. Before, the message stopped at `to update it:`.

- **A vulnerability with no score yet now ranks as high, labeled `not scored yet`.** It used to rank low (Trivy, Grype) or medium (OSV-Scanner). A gate on severity or priority can newly fail on these. Fix the finding, or add it to `config.exclude` with a reason. The rank updates once its database publishes a score.

- **Importing a govulncheck file now warns about the Go modules it did not analyze.** Each is listed under `unread-files` with the `govulncheck -C <dir>` command to run and import. Before, those modules' findings had no reachability verdict and nothing said so.

## [0.185.0] - 2026-11-21

### Added

- **Install tools somewhere other than `~/.draugr`.** Set `DRAUGR_HOME` to an absolute path, such as a CI runner's shared tool cache. `draugr tools install` then writes there, every command looks there before `PATH`, and `draugr doctor` names the directory it used.

### Changed

- **`draugr validate` refuses a `references` entry missing `type` or `link`.** The schema already required both. Add the missing field, or remove the entry.

- **Scans no longer limit each tool's threads by default.** Each tool sizes itself to the machine, which roughly halves a scan of a large Go repository. If a tool is killed for memory, rerun with `--limit-tool-threads`, or set `scan.limitToolThreads` to true in `draugr.config.yaml`. `--share-workers` turns the limit on too.

### Fixed

- **An assistant's scan now follows your `draugr.config.yaml`.** The MCP `scan` tool reads `scan.jobs`, `scan.limitToolThreads` and the new `scan.shareWorkers`, so a limit you set for `draugr scan` also applies when an assistant starts the scan.

- **Your editor flags the import and publisher settings Draugr refuses.** The Saga schema now marks a `converter`, `severity`, `suppressions`, `tokenEnv` or `repository` on an import that cannot take it, a missing `converter` on `draugr-converter`, an empty exclusion or `select`, a VEX source naming two places, and an incomplete signer.

## [0.184.0] - 2026-11-20

### Added

- **Import a tool Draugr has no reader for, through a converter you declare.** Set `format: draugr-converter` and `converter:` with its name, its contract version and the properties it may set (`package`, `cwe`, `labels`, `reachable`, `raise`). Draugr refuses a file from another converter, a property not granted, and a converter import in a fragment. `contrib/converters/npm-audit` is a worked example.

- **Import OSV-Scanner's own JSON.** Set `format: osv-scanner-json` on an import of what `osv-scanner scan --format json` writes. Each finding keeps its package, package URL, fixed version and CVSS score, and carries the advisory's CVE, so KEV and EPSS apply and it merges with another scanner's finding of that CVE. A file holding container-image or git results is refused.

### Fixed

- **Code scanning no longer refuses an upload holding a container-image finding.** The `github` publisher, `draugr diff --format sarif` and the new `code-scanning` report (`code-scanning.sarif`, the Action's `sarif` output) leave out the image reference GitHub refused, so the upload goes through. The Action now annotates a failed publish as an error.

- **Code scanning shows findings inside container images.** A vulnerable package in an image appears in the Security tab on the `image:` line of the descriptor or fragment that declares the image. `results.sarif` still keeps the image reference as the finding's location.

- **The Azure Pipelines template no longer publishes from pull-request builds.** Its scans run with `--no-publish` there, so a pull request's unmerged code sends no run to a Draugr server and posts no second comment beside the diff's. Push builds publish as before, and the reports are still written.

## [0.183.0] - 2026-11-20

### Added

- **Import a repository's GitHub code-scanning and Dependabot alerts.** With `source: github-code-scanning` or `github-dependabot` on an import, Draugr reads the alerts from GitHub with the token in `GITHUB_TOKEN` or the variable `tokenEnv` names, and ranks and gates them like your own findings. An alert a person dismissed is set aside, with who and why; a bot's or rule's dismissal still counts.

- **Import Grype's own JSON.** Set `format: grype-json` on an import of what `grype dir:. -o json` writes. Its findings keep their package, fixed version and CVE, so KEV and EPSS reach them and they merge with another scanner's finding of that CVE. A scan of an image (`grype <image>`) is refused; scan the directory instead.

### Fixed

- **A flaw two scanners found is now one code-scanning alert.** The `github` publisher uploads one finding per flaw, the one the gate counts, and its `correlation.alsoFoundBy` names the other scanners, so the Security tab no longer shows one alert per scanner. GitLab's security and Code Quality reports also list it once. `results.sarif` still holds every scanner's result.

- **An imported SARIF file keeps every package an advisory affects.** Trivy's SARIF puts every Go dependency at `go.mod:1`, so one advisory in two packages used to import as one finding. Each package is now its own finding with its own fix. A result repeated exactly in one file counts once and is marked `folded`; nothing is dropped.

- **Diff mode compares a pull request against the commit it was merged onto.** If the event's base differs from the commit GitHub merged the pull request onto, the Action now diffs against that commit and prints a notice. Changes the base branch made on its own are no longer counted as the pull request's.

- **`draugr explain` no longer points at a SARIF file the scan didn't write.** If you scan with `-o` and your `--report` list leaves out `sarif`, the `TRY` hint now shows a scan command that writes it, keeping your formats and directory, followed by the `draugr explain` command that reads it.

## [0.182.0] - 2026-11-17

### Added

- **Import Trivy's and govulncheck's own JSON.** Set `format: trivy-json` or `format: govulncheck-json` on an import, and Draugr reads the file as its own run of that tool would, keeping each finding's package, fixed version and package URL. Bound with `commit:`, a govulncheck file's reachability verdicts apply; unbound, its unreachable verdicts lower nothing.

- **Imported SARIF findings the tool itself suppressed now show in ACCEPTED, and `suppressions: count` counts them.** Each imported tool gets its own row, such as `imported bandit  2 findings the tool suppressed, not counted`. `--evidence` lists where each was recorded and why, or `no reason given`.

### Fixed

- **A `config.exclude` path copied with its line, such as `deploy/rbac.yaml:18`, is refused instead of matching nothing.** `draugr validate` and `draugr scan` name the file to write, and say it sets aside every finding of the entry's rules in that file, not only that line.

- **A Dockerfile with no `USER` whose entrypoint script drops to another user now gets a `DS-0002` finding that names that line, instead of asking for `USER`.** This applies where every root start ends in `exec su-exec`, `gosu`, `setpriv`, `runuser -u`, `s6-setuidgid` or `chpst -u`. It is listed after the rest of its band; band and gate count are unchanged.

- **The `config.exclude` entry under `TRY` now includes `paths` and `expires`, so copying it no longer excludes the rule everywhere.** Before, the entry carried only the rule, so a copy set aside every finding of that rule in every file, including ones added later.

## [0.181.1] - 2026-11-17

### Fixed

- **A finding whose SARIF suppression was rejected or is under review now counts.** An imported file's suppression set its finding aside whatever its `status`; now a `rejected` or `underReview` entry leaves the finding counting and says so in its detail, and a finding is set aside only when every entry is `accepted` or has no status.

## [0.181.0] - 2026-11-17

### Added

- **An import can set `commit: ${{ GITHUB_SHA }}`, so a file from a tool that records no commit is checked against the commit this run reads.** A file for another commit stops the run and names both commits. Where the variable is unset, as on a laptop, the file is read without the check and listed under Caveats.

- **`draugr init` proposes importing the SARIF you already have.** A `.sarif` file in the repository, or a CI step that writes or uploads one (`upload-sarif`, or a tool run with a SARIF flag), gets a commented `imports:` entry with the control its findings go in, and a row under `FOUND`.

- **KEV and EPSS now cover findings that have only a Go or GitHub advisory id.** With `--kev` or `--epss`, a `GO-…` or `GHSA-…` finding with no CVE is matched through the CVE its Go vulnerability database record lists. `draugr feeds update govulndb` fetches the database; without it, the run counts the findings it could not check.

### Changed

- **A Go module made only of test files is labeled `test`.** A dependency finding in the `go.mod` of a module whose every `.go` file ends in `_test.go`, such as an end-to-end suite, is listed after shipped code and still counts. Where a component sets `nonShippingPaths` under `sca`, these findings are now set aside too.

- **An imported SARIF file now follows the component's `paths:` and `ignore:`.** A finding in an excluded path is no longer counted for that component, so counts may fall, and a file covering a whole monorepo divides its findings between components. Where a component has several repositories, the file must name its own in `versionControlProvenance` to be scoped.

- **`__fixtures__/` and `test_fixtures/` count as test directories.** A finding under either is labeled `test` and listed after shipped code, still counted. Where a component sets `nonShippingPaths`, findings there are now set aside too, and `draugr init` proposes an `ignore:` line for each. `test_server/` is not included, since a test server may ship.

- **Imported SARIF findings take their severity from the tool that wrote them.** gosec, CodeQL, Fortify Static Code Analyzer, OWASP dependency-check and Snyk Open Source files are read on each tool's own scale, so a file with no numeric score can yield critical findings, and imported gosec MEDIUM and LOW findings may rank differently. `imports[].severity` maps any other tool's rating.

### Fixed

- **A finding on a Go dependency your build doesn't compile is now marked `not built`.** Where govulncheck analyzed the module, a `go.mod` requirement missing from that build is marked, with the platforms and build tags analyzed. The finding keeps its priority, because the platforms analyzed may not be all that ship.

- **An imported dependency finding now carries its package and fixed version.** SARIF from Trivy, Grype or OSV-Scanner groups into one upgrade per package naming the release to move to, a CVE the file lists beside a GitHub or Go advisory id reaches KEV and EPSS, and Signals counts imported findings that name no CVE.

- **An imported SARIF finding is counted once with the same finding from the control's own scanner.** A dependency finding merges on advisory and package, a code finding on rule, file and line, keeping the higher rating and naming both scanners. In a component with several repositories, the file's `versionControlProvenance` must name the repository it scanned.

- **`draugr diff` no longer says "Nothing changed" when findings moved between priority bands.** A finding in both scans at another band, as after declaring a component's exposure or criticality, is listed as reranked with both bands (`P1 → P3`) in the console, the pull-request comment and JSON. The unchanged count no longer includes these findings.

- **Trivy findings now join their copies under other advisory ids.** A Trivy finding keyed on a CVE is counted once with another scanner's copy keyed on the same flaw's GitHub advisory id, and a govulncheck reachability result recorded under that id now applies to the Trivy finding and its priority.

- **Within a priority band, a finding something reaches now comes first.** Bands are unchanged; within each, a finding govulncheck shows a call path to is listed before one no analysis answered for, and both before one marked `↓ unreachable`, in the findings list and the fix list. Before, an unreachable finding could lead its band.

## [0.180.0] - 2026-11-16

### Changed

- **An unquoted text value in a Saga now warns.** An unquoted `dir: true` or `version: 1.0` still loads as written, and `draugr validate` and every scan warn with the field, its line and the quoted value to write. Editors using the published schema flag it too, and a later release will refuse it.

### Fixed

- **A grouped FIX FIRST row for mutable GitHub Actions tags now points at a third-party action.** When one row covers several `uses:` references, its location shows one from outside the `actions` and `github` organizations, such as `codecov/codecov-action@v5`, instead of `actions/checkout`. The band, count and row order are unchanged.

- **A Go module that only pins developer tools no longer leads FIX FIRST.** This covers a module where every `.go` file needs the `tools` build tag, and a module with no `.go` file whose `go.mod` has `tool` directives. Its findings are labeled as developer-tool findings and listed after the application's. They still count at their priority.

- **Another tool's SARIF file is read in full.** A numeric `security-severity` no longer makes it unreadable. Rules named by `ruleIndex`, locations by artifact index or `originalUriBaseIds` base, and absolute paths inside a local checkout are now read, and Draugr's own fields, such as `priority` and `aside`, are ignored. `draugr doctor` fails on a file the scan would refuse.

- **Composite action steps that the lockfile pins are now marked pinned.** A mutable-tag finding on a step in a composite action under `.github/actions/` is held at P3 when `actions.lock` lists its reference for every workflow that calls the action. A `uses:` path to a local action (`./…` or `$/…`) is no longer reported as a mutable tag.

## [0.179.0] - 2026-11-16

### Added

- **gosec and govulncheck read Go code built only for other platforms.** A file behind `//go:build windows` on Linux is analyzed in a run for windows/amd64, and its findings name that build. The run adds gosec time in proportion to the packages holding such code. Files no analyzed platform builds, and platform code govulncheck skipped, are reported as unread under CAVEATS.

### Changed

- **The markdown report you post on a pull request opens with Fix first.** Right under the priority counts it lists up to ten actions, each with the findings it clears and where, and `↑ KEV` when the fix removes a flaw known to be exploited. It replaces the table with a row per finding; the HTML report has the rest.

- **A rule that fires many times takes one row in the console's FIX FIRST list.** Findings of one rule at one priority, in one component and repository, share a row such as `G115 · 194 findings in 17 files`, so other rules stay in view, and the list's heading counts findings rather than rows. `--top` caps rows; `--top 0` gives every finding its own row.

- **More of what does not ship is listed after the code that does.** Findings in generated Go code, in developer tools' lockfiles under `.config/mise/`, on actions `actions.lock` pins, and credentials under `tests/`, `docs/` or `examples/` still count at their priority and show why beside their location: `generated` (the fix points at the generator), `developer tool`, `pinned by actions.lock` or `test`. A Go `_test.go` file is a test wherever it sits, and a credential there keeps the fix `rotate the credential if it is real`. report.json and SARIF carry the first three as `aside`.

- **Fix lists follow the same order.** The markdown Fix first, the HTML report's What to do, `--view actions` and `fix_list` list an action that touches shipped code first, then one in generated code or tooling, then one whose findings are all under docs, examples or tests.

- **An action that `.github/workflows/actions.lock` pins to a commit no longer fails the default gate.** Its mutable-tag finding is held at P3 and marked `↓ pinned`, still counted and listed, because GitHub runs the locked commit. A reference the lockfile does not pin keeps its band.

- **A fix list split by `fixes.upgrade` says why the second step is there.** The step past the limit reads `major, past config.fixes.upgrade: minor`; where a component sets its own `fixes.upgrade`, the note names that key. It appears in every report format and in `fix_list`, as `policyFrom` in report.json.

### Fixed

- **A license deny or warn list naming `GPL-3.0-only` now applies to a file Trivy names `GPL-3.0`.** Trivy names license files and headers by the bare GNU id, and the policy matched only exact ids, so a denied license came out as a warning and the run could pass. A bare id now matches either its `-only` or `-or-later` entry.

- **A detect-secrets baseline no longer fails the `secrets` control.** Gitleaks matched every `hashed_secret` line in a `.secrets.baseline`, so each recorded hash was reported as a credential to rotate. Those findings are now suppressed by default, with the reason "a hash in a detect-secrets baseline", and stay in the report. Set `config.controls.secrets.detectSecretsBaselines: report` to count them again.

- **A markdown report row no longer prints its Upgrade text twice.** A package advisory with no title of its own filled both the Upgrade and the Finding cell with the same words, such as `dpkg 1.21.22, no fix available`; the Finding cell now shows a dash.

- **A `//nolint:gosec` line is no longer a new finding.** gosec ignores the golangci-lint directive, so a line a project had reviewed came back as a finding. Draugr now keeps the result on that line, or on the statement directly below the directive, suppressed in source as it does for `#nosec`, with the text after the second `//` as the reason.

- **A © sign or a field named Copyright is no longer reported as an unidentified license.** With `full: true`, Trivy names such a file `Copyright` though it grants no license, and Draugr asked you to read terms that do not exist. Those files are now left out. A license Trivy could not identify is still reported.

- **An `iac` finding inside a downloaded Terraform module now points at the `module` block that calls it.** It pointed at the module's own path, a file your repository does not hold, and two blocks calling one module read as one finding. The console location line names the module and its version, and `report.json` and the SARIF carry it as `module`.

- **An upgrade names each dependency file once.** When Trivy and Grype counted different advisories in one `go.mod`, the action listed the file once per scanner, as `go.mod:5 · go.mod:1`. It now names the file once, at the line that requires the dependency.

- **Grype findings named by a `GHSA-…` or `GO-…` advisory are now raised by KEV and EPSS.** With Grype's `byCve: false` setting, such a finding whose related CVE is on KEV, or above the EPSS threshold, now moves up a band like any other, and its row names the CVE: `↑ KEV (CVE-2020-35669)`.

- **The HTML report's Scanner filter tells `trivy-config` and `trivy-fs` apart.** Both run Trivy, and the filter listed them as `Trivy` and `trivy`, one tool apparently split by case. It now names each finding's scanner as `draugr controls` does; an imported finding keeps its tool's name. report.json and the SARIF add `scanner` beside `tool`.

- **Terraform findings no longer depend on what other Trivy runs left on the machine.** Trivy reads registry modules from a cache under the shared temporary directory before fetching them, so a module another program downloaded was checked even offline, and the same commit could give different findings on two machines. Each `iac` scan now uses its own temporary directory.

## [0.178.0] - 2026-11-14

### Added

- **See how much memory a scan needed with `--evidence`.** A `memory` row beside the run's timing names the scanner that used the most and its peak, Draugr's own peak and the memory the run could use, so you can size a CI runner without opening report.json.

- **Trade scan speed for less memory and CPU with `draugr scan --share-workers`.** Semgrep and Trivy then size their worker pools to each job's share of Draugr's parallelism bound rather than to the whole machine. It is off by default, because a long Semgrep job that starts beside many short ones runs slower with it.

### Changed

- **A component's row no longer lists the files it could not read.** In the HTML and markdown reports, a component a failing caveat concerns reads ERROR and says nothing more; the Caveats section lists every caveat, however many files went unread.

- **A Trivy configuration finding in the SARIF says what to change.** Its `message.text` is Trivy's sentence, such as `Container 'api' of Pod 'demo-api' should set 'securityContext.privileged' to false`, and the rule's title, `Privileged`, moves to `properties.title`. Rules are named by their title, not `Misconfiguration`. Fingerprints are unchanged, so `draugr diff` reports nothing new.

- **Copy a config.exclude entry straight from the output.** TRY now prints the entry's two required lines, the full rule id and the reason, and the HTML report shows the same block on every run with findings, so you can set a rule aside without the docs. The HTML fix list prints rule ids whole, the form an exclusion matches.

- **New findings lead the lists.** When a scan is judged on its change, the HTML and markdown reports list what the change introduced first, each marked `+ new`, so a long backlog no longer hides it, and the HTML Findings tab gains a Change menu that narrows to them.

- **Reach FIX FIRST without scrolling past unread files.** CAVEATS folds the files skipped for one reason into a counted row, shows every group even when the gate fails on them, says what to do about a file over 1 MB or one named like an archive, and fits 80 columns; --top 0 still lists every file.

- **report.json says how much memory Draugr itself took, and each job's tools.** stats.peakDraugrMemoryBytes records Draugr's own peak beside stats.peakToolMemoryBytes, and stats.jobMemory lists the largest tool process of each job that ran one, failed jobs included.

- **See everything a change did, in its own tab.** When a scan is judged on its change, the HTML report gains a Change tab: the gate and its verdict, then counts of new, unaccepted, accepted, fixed, moved and unchanged findings as draugr diff counts them, each linking to its findings, and what to do next. Markdown leads with the same summary.

- **See which fix list rows are checks, and how a check ends.** In `--view actions`, a Check row (one asking you to look before you change anything) is counted apart from the changes, so a heading no longer says it clears findings, and one line says a check ends in a change or in config.exclude with a reason.

- **The install script's closing steps start with a scan that needs no descriptor.** `draugr tools install`, then `draugr scan .`, as the quickstart teaches, with `draugr init` last for when you want to choose what runs.

### Fixed

- **5.2.1 no longer fails when Draugr cannot read the ValidatingAdmissionPolicy bindings.** A refused read, or a cluster older than Kubernetes 1.30, failed it with "no ValidatingAdmissionPolicy is bound". A refused read now lists it under CAVEATS with the read to grant, and an older cluster leaves it for a person, unless a namespace enforces a Pod Security level above `privileged` or a Gatekeeper or Kyverno webhook passes it.

- **A deprecated package keeps its publisher's whole reason in `report.json` and the SARIF.** The reason was cut at 120 bytes, often partway through the address it pointed to, and the cut could split a character and leave text that is not valid UTF-8.

- **A flaw in a Cargo workspace member counts once when Trivy and Grype both report it.** Grype gives a workspace member no package URL and Trivy gives it one; the two findings are now matched on the package's type, name and version. With `ownPackages: report`, Grype's copy is listed beside Trivy's instead of counted again.

- **A Kubernetes refusal says what to grant.** When the API server refuses a read, the errors block now gives the verb, resource, API group and scope, such as cannot list clusterrolebindings (rbac.authorization.k8s.io) at the cluster scope, instead of the scan identity cut off partway through the resource name. report.json keeps the full message.

- **A pull request that fails the GitHub Action's gate still shows its new findings in code scanning.** The Action writes the new-findings report before it fails the step, so code scanning annotates the findings that tripped the gate instead of receiving the whole scan.

- **A signature that does not verify no longer stops the `provenance` control.** An image signed with a key, or whose signature does not verify, is recorded as signed with its identity unread, and under a declared signer it is reported as `provenance-unexpected-identity`. The control goes on to the other images instead of stopping the run.

- **Adding someone to a Kubernetes role is not a new finding.** In draugr diff and scan --base, an access check (5.1.8 to 5.1.13) now pairs on the role, so a holder joining or leaving leaves it unchanged; the finding still names who holds it. The draugr-k8s-policies page says which checks a namespace binding always leaves for a person.

- **Adopt signers from images signed outside GitHub Actions.** Discovery and `draugr survey provenance` now read a bundle signature's issuer from the signature, so a signer surveyed from an image a Google service account signed names Google's issuer and verifies it. A mismatch reports the identity found, not an issuer.

- **`draugr classify` changes only the two values it sets.** It rewrote the whole descriptor, collapsing aligned comments and moving a commented-out block such as `draugr init`'s `images:` stub under the key above it, where uncommenting it nested it in the wrong place. Every other line now stays as written.

- **`draugr controls` describes the secrets control as it runs by default.** Its summary no longer says past commits are searched, since that needs the gitleaks `history` option, which is off unless you turn it on.

- **Draugr needs half the memory to read a Grype scan.** It now reads Grype's SARIF and JSON reports once each instead of rewriting and re-reading the SARIF, so a run with 2,254 findings allocates 32 MB rather than 66 MB and is read in half the time. Findings are unchanged.

- **Get headers results from a host whose certificate fails verification.** When tls checks the same host in the same component, headers reads the response without verifying the certificate, which tls already reports, instead of ending in ERROR. Redirects to other hosts are still verified, and a run without tls keeps the error.

- **History scans in the secrets control need far less memory.** With history: true, Gitleaks writes its history report as CSV, which takes it a fraction of the memory SARIF did on a long history, and Draugr reads the same findings from it.

- **One leaked key is one thing to do.** When the secrets scanner and a code scanner both flag the same line, the fix list shows a single action under credentials, at the more urgent of the two priorities, clearing both findings, instead of two actions for the one key.

- **Read what failed when you explain a cloud check.** `draugr explain` on a Prowler check no longer prints the check's title, which describes a passing account, under its id; it prints the sentence its findings say. The remediation is headed FIX and wraps to the terminal.

- **Require signer coverage and have it hold.** With `unmatched: warn` or `fail`, `provenance` now reports an image no signer covers even when it carries a signature, and names the identity that signed it. Until now an image signed by anybody passed.

- **Scans hold less memory while reading what their tools report.** Draugr keeps only the lines it reads of Gitleaks' trace log and Trivy's debug log, decodes Semgrep's and Trivy's image reports once instead of several times, and asks Nuclei to leave each finding's raw request and response out of its output.

- **See which objects joined or left a Kubernetes check in `draugr diff` and `scan --base`.** An OBJECTS block after CHANGED lists each object that joined a check, then each that left, one line per object under `--view compact`; the pull-request comment lists them too. A check that only lost objects now shows instead of "Nothing changed".

- **See which permission to grant when a cloud or Kubernetes check could not be decided.** A refused read is listed under CAVEATS as unread with the read that was denied, instead of counted as left for a person. `--evidence` lists every undecided check by kind.

- **See why an AWS member account's Organizations checks were not decided.** cloud now reads the Organizations denials Prowler logs as warnings. organizations_delegated_administrators and iam_root_credentials_management_enabled are listed as unread, with the advice to scan from the management account, instead of an unexplained gap in the coverage count. `LOG_LEVEL=ERROR` hiding them is now said on AWS too.

- **An exclusion's approval is the review of the change that added it, not its git author.** The docs said the git author decided an exclusion was acceptable. The author wrote the line; the approval is the review of the change that added it, which exists only where the branch requires a review.

- **The `provenance` scope field now counts a declared signer that matches none of your images.** A descriptor whose signer patterns matched no image read `scope: no signers declared`. It now reads, for example, `scope: 2 signers, 1 matching an image`; fix the patterns of the signer that matches nothing, or remove it.

- **Trust draugr diff and scan --base on Kubernetes checks.** A kubernetes check that gains a pod is reported new and still trips the gate. One that keeps or loses pods stays unchanged, and a lost pod appears in the OBJECTS block, instead of the old check reading as fixed while every object it listed still fails it. Each such finding lists its objects in SARIF as objects.

- **Use the signers `draugr survey provenance` writes on images declared with `digest:`.** A signer naming `<repository>@<digest>` now covers an image declared with a tag and a separate digest, so the image is checked, not only observed. The survey also names such a signer after the image.

- **With `dependencyHealth` on, a malicious package is reported even when no scanner flagged it.** The lookup now asks deps.dev about every package `trivy-fs` lists, not only those carrying a finding, and a package on the OSSF Malicious Packages list becomes a critical `malicious-package` finding with the action `Remove <package> <version>, flagged as malicious`.

- **You can grant draugr-k8s-policies what it needs.** Its page said a refused read never stops a scan, but five do: listing ClusterRoleBindings, ClusterRoles, Roles, ServiceAccounts and Pods. The page now separates required reads from optional ones for whole-cluster and namespace scans, says the built-in view role is not enough, and gives a ClusterRole to apply.

## [0.177.0] - 2026-11-14

### Changed

- **The Kubernetes control decides nine more CIS checks, 29 of 34:** who holds the RBAC permissions CIS singles out, such as impersonate; namespaces with no NetworkPolicy; secrets passed as environment variables; and whether any policy mechanism is in place. A cluster may show new findings. A credential refused the new reads leaves those checks for a person.

## [0.176.1] - 2026-11-14

### Fixed

- **CIS 5.2.7 (containers that can run as root) now checks containers with no `securityContext` of their own.** Such a container runs as root unless its pod sets `runAsNonRoot: true` or a non-zero `runAsUser`, so the check now reports it. A cluster that passed 5.2.7 before may now show findings.

## [0.176.0] - 2026-11-13

### Changed

- **The JUnit report matches the exit code on a pull request.** With `--base` and a gate on new findings, only the new findings that met the gate fail, each marked `new since <revision>`. A control with no new failing finding reports one passing test.

- **A failed JUnit test names the upgrade to make.** When several failing findings sit on one package, each test names the single release that clears all of them, not the release its own advisory named.

- **Kubernetes checks the CIS benchmark leaves to a person no longer count as findings.** They get no priority and cannot fail the gate. `--evidence` lists them, the coverage line counts them, and `report.json` and SARIF carry them as `unsettledChecks`. A `--base` report from an earlier release shows them as fixed on the first comparison.

- **`--view compact` and `--view actions` print rule ids in full**, so an id copied from a row matches its finding in `config.exclude`. After a run that lists findings, the `TRY` hints point to `config.exclude`, where a rule that does not apply is set aside with a reason.

### Fixed

- **CIS 5.6.3 (pods and containers with no security context) now reports on a live cluster.** A security context that sets nothing, such as the empty `securityContext: {}` the API server adds to every pod, counts as none, so workloads that set none fail the check. A cluster that passed 5.6.3 before may now show findings.

## [0.175.0] - 2026-11-13

### Added

- **The `tls` control reports weak cipher suites a server accepts beside current ones.** RC4, 3DES, RSA key exchange and CBC are each tested on every endpoint and reported as their own rule, so one kept for an old client can be excluded on its own.

### Changed

- **A scan sizes itself to the CPUs and memory it may use.** By default a scan runs one job per CPU or per 2 GiB of memory, whichever is fewer, and counts its container's limits rather than the host's cores. Jobs running together split each scanner's thread limit instead of each taking all of it.

- **An image's findings matched only by CPE now count by default.** A CPE match is made from the package's name and version alone. On an Alpine image these are flaws the NVD lists and Alpine's own data does not, most of them real and unpatched, so an image can show more findings after upgrading. `config.controls.images.cpeMatches: suppress` sets them aside as before. `sca` still suppresses its CPE-only matches by default.

- **An image you do not build is its own list, and FIX FIRST says to update it.** For an image declared `builtBy: upstream`, `--view actions` opens with Update an image you do not build, which `--top` never cuts, and FIX FIRST gives `update <image>` rather than upgrading a package inside it. The MCP `fix_list` tool returns it as kind `image`.

- **`draugr explain` reads the directory a scan wrote, and says which report it read.** `-r out/` reads `out/results.sarif`, so the directory given to `-o` works as typed. The answer ends with the report's path and when it was written, so one left over from an older run is not mistaken for the latest.

- **Every view points to the HTML report when there are more findings than it lists, and a run names the reports it wrote.** `--view compact` and `--top 0` now suggest it too. The suggested command, `--report json,sarif,html -o .draugr/out`, also writes the files `draugr explain` and `--base` read, in the folder `explain` looks in. Written reports are listed under REPORTS as paths.

- **The first line of a scan is the verdict, the project and the time, and what qualifies the verdict moves to the line under the band counts.** A scope, a partial result and the base a change was measured against print there, and the time spent refreshing scanner data is named only under `--evidence`.

- **The `tls` control tests every protocol on a host whose certificate fails, and reads the certificate itself.** A failing chain no longer stops the TLS 1.0, 1.1 and 1.3 checks. SHA-1 or MD5 intermediates, a missing SAN, a chain out of order and a key too weak to use are each reported as what they are.

### Fixed

- **A finding's row lists only the copies that count.** When a package is a runtime dependency in one lockfile and a suppressed development dependency in another, the development copy no longer appears as another location of the runtime finding or in its "also found by". It stays under ACCEPTED, which now counts it as a suppressed finding.

- **A Grype or Syft failure to read an image says why.** The control's row now gives the cause, such as `oci-registry: dial tcp 127.0.0.1:32769: connect: connection refused`, where it used to cut the tool's message before it. When the sources Grype tried failed for different reasons, it names each one.

- **A scan holds less disk while it runs.** Each repository checkout is removed as soon as the last job reading it ends, the SBOM reads the scanners' checkout instead of cloning again, and a run removes the read-only checkouts a killed run left in the temporary directory. Under `--working-tree` the SBOM now lists the working tree the scan judged.

- **A scan keeps Go dependency lookups on your machine when your local Go vulnerability database is stale.** A copy fetched with `draugr feeds update govulndb` and older than 24 hours, or `config.exploitability.maxAge`, is fetched again before the scan, as Trivy's and Grype's databases are. govulncheck queries vuln.go.dev only when that fetch fails, and the warning says why.

- **A scan says when it did not read KEV or EPSS, the lists of flaws known to be exploited and likely to be.** `SIGNALS` lists each one the run did not read and the flag that reads it, in every view, `--view compact` included, so a run that checked nothing for exploitation no longer reads as one that found nothing exploited.

- **A scan says when it left uncommitted files out.** A local checkout with uncommitted changes is listed under `CAVEATS` as `uncommitted-files` in every view, with `--working-tree` to read them, and `config.gate.failOnCaveats` can fail a run on it. Draugr's own reports folder is not counted.

- **A secrets scan with `history: true` holds far less memory once Gitleaks finishes.** Draugr reads the history report one finding at a time instead of decoding the whole file. On a history of two million findings, its own peak fell from 23.5 GB to 8.4 GB. What Gitleaks itself takes while it walks the history is unchanged.

- **`draugr doctor` lists only the cloud hosts your scan contacts.** Its NETWORK list gave every cloud's hosts to any descriptor enabling the `cloud` control, so an Azure-only allowlist was told to open AWS hosts, and the reverse. It now lists the hosts of the clouds your components' accounts are in.

- **report.json counts each dependency file once.** A file read in part, such as a lockfile that records no licenses, was counted in `dependencyFiles[].read` and also listed under `unread`. It is now listed under `unread` only, marked `partly: true`, so `read` plus the files in `unread` is the number of files.

- **report.json names the Trivy vulnerability database a scan used.** When a scan refreshed the database, `scanners[].version` for the Trivy scanners kept the date of the copy it replaced. It now agrees with `scannerData`, and cached results are keyed on the new database.

- **Running kube-bench beside the default no longer counts a Kubernetes check twice.** A section 5 check both kube-bench and the default Kubernetes scanner report is now one finding, marked `also found by kube-bench`. A kube-bench `WARN` on a check with an audit command now counts as a failure, and one on a manual check is marked `undecided`.

- **The `tls` control names the certificate when that is what failed.** A server that refused the TLS 1.2+ handshake for another reason, and whose certificate failed on the TLS 1.0-1.1 retry, was reported as `tls-no-shared-cipher`, sending the reader to the cipher suites. The retry's certificate failure is now the finding.

## [0.174.0] - 2026-11-12

### Added

- **Check an Azure subscription with the `cloud` control.** Declare an account with `provider: azure` and a subscription, and the scan runs CIS 6.0 for Azure through Prowler with `Reader` on the subscription. Checks the credentials cannot read are listed as unread, not passed. The Entra checks, which read the whole tenant's directory, are listed as not run.

- **`draugr doctor` says when the `prowler` on `PATH` is not the Prowler release Draugr knows each check's reads from.** A mismatched Prowler can drop a check's result though it ran, or keep one though a read it needs was denied. The line gives the matching `pip install prowler==<release>`.

- **report.json says which actions `--view actions` lists on one row.** Each action for a single line that shares a row with others carries `row`, the `id` of the row's first action, so a script can list one rule across hundreds of lines as one thing to do.

### Changed

- **A `dast` host with `spec` is refused until `config.allowEffects` lists `mutate`.** The scan sends injection payloads into every parameter of the document's operations, a `GET` that changes state included. Add `allowEffects: [mutate]` to `config`, or pass `--allow-effects mutate`. Once it is allowed, the host also runs the default templates at its URL, which a spec scan skipped.

- **A finding in `draugr scan` names its rule id whole**, beside its band, with the message on the line beneath, so the id can be copied into `config.exclude` as printed. An id too wide for the line takes a line of its own.

- **The `kubernetes` control rates privileged pods, host namespaces, hostPath volumes, host ports and bindings to `cluster-admin` high instead of medium**, so a gate that fails on high now fails on them. Objects your distribution installed are listed after yours, and a check only they fail is low.

- **`kube-bench-job` needs `list` on `nodes`, and reads the right node for each check.** Control-plane checks run on a control-plane node and worker checks on a worker, so every run reads the same nodes. A check that read nothing is an `unread-checks` caveat instead of a failure. k3s and RKE2 nodes mount `/var/lib/rancher`.

- **`licenses` marks a dependency file unread when any package in it has no license.** A `package-lock.json` where npm left the `license` field out of some entries counted as read, so a copyleft package among them passed unchecked. The caveat gives a reason such as `records no license for 1 package`. Under `failOnCaveats: [unread-files]` it now fails the run.

### Fixed

- **A `dast` scan that Nuclei stopped partway is reported as an error.** When Nuclei drops the endpoint after too many errors, the control is marked ERROR, keeps the findings made before the drop, and quotes Nuclei's cause.

- **A `dast` scan with `spec` no longer misses injections in operations that declare a JSON response.** Its fuzzing requests now send `Accept: application/json, text/plain, */*`, so an application that chooses its response by `Accept` returns the error message the injection templates match.

- **A failed cloud check names the change to make.** A Prowler row is titled with the instruction, such as `Turn on EBS encryption by default in the region`, over Prowler's sentence about the failed resource, with the check ID on its own line. It was `Fix ec2_ebs_default_encryption` over "EBS default encryption is enabled", which read as a pass.

- **A reachable finding's call path names each call by its package and receiver**, as in `gzhttp.GzipResponseWriter.FlushError → http.Header.Get`, so two methods of one name no longer print as `Close → Close`. Between paths of equal length the report picks the same one on every run.

- **A secrets scan whose history pass is killed keeps what it found.** With `history: true`, a Gitleaks killed during the history pass leaves the checkout's findings reported and the `secrets` control in error, naming the repository and saying findings only in its history were not read. Any tool ended by SIGKILL is reported as killed by SIGKILL.

- **A secrets scan with `history: true` no longer holds a Gitleaks report in memory while Gitleaks writes the next one.** Over a long history Draugr held several reports at once beside Gitleaks, and the scan could be killed for memory with no verdict. It now keeps a short key per finding until the last Gitleaks run ends.

- **A scan cache directory no longer grows with every commit scanned.** The first entry a run writes removes the entries older than `--cache-ttl`. A run with `--cache-read-only` removes nothing.

- **A refused effect's remedy is shown whole in the console.** The refusal names `config.allowEffects` and `--allow-effects <kind>` before what each effect does, so a long description no longer cuts the flag off the end.

- **`draugr diff --view actions` prints one row for the lines of code that take the same instruction**, as `draugr scan --view actions` does, in the console and the pull-request comment. A change that triggers one rule on 361 lines now shows one row naming the files and lines, where it showed 361.

- **`draugr-k8s-policies` no longer reports `kube-bench-job`'s own pod.** The Job's privileged pod ran while the policy checks read the cluster's pods, so a run could list it under privileged containers and host paths. Pods of Jobs the same run created are left out.

- **`draugr explain` shows a rule's description without its Markdown.** Prowler's recommendations printed `**bold**` and backticks as they are stored; the terminal now shows bold text, plain code and a link as its text and address.

- **gosec analyzes every module of a Go workspace that commits `go.work` without a complete `go.work.sum`.** It skipped each package needing a missing checksum, and `sast` passed. A module the go command cannot load now puts `sast` in error with the go command's message.

- **gosec analyzes every package whose path contains `vendor`.** A package in a directory such as `vendorhash/` was skipped without a word, and a module in a directory such as `vendor-api/` read as holding no Go packages. gosec now gets the packages the go command lists, so it no longer reads `testdata/` or directories starting with `.` or `_`.

- **Header findings say which HTTP response they describe.** When an endpoint returns a non-2xx status, a caveat names the status, and the findings for that response are kept.

- **Findings on CISA's Known Exploited Vulnerabilities (KEV) catalog rank first in their band.** One the catalog raised is marked `↑ KEV`, and one that was critical already is now marked `KEV listed`. EPSS-raised findings follow, so at the default `--top` the catalog's findings are no longer cut.

- **`kubeBench` audits a k3s, RKE2, EKS, GKE, AKS or ACK cluster against its provider benchmark when the local kubectl is more than one minor version from the server.** The scan used to stop because kube-bench fell back to `cis-1.6`.

- **Two findings of one rule at lines that read alike in one file no longer share a content fingerprint.** In line order the second carries `:2` after it and the third `:3`, so a tool that identifies findings by that fingerprint keeps each one. The first keeps the value it had.

- **MEASURED AGAINST fits a narrow terminal.** What each control was measured against now wraps within the terminal's width, counting the control names in front of it, and keeps every word. It used to run to 96 columns, and a long row was cut short with an ellipsis.

- **`--view actions` titles image signature findings with what to do, not with the rule name.** An image signed by an unexpected signer reads "Find out what signed the image before running it", and an image no declared signer covers reads "Declare a signer for the image, or accept it unsigned". Both are listed under Decide instead of Change the code.

- **A finding for an image signed by an unexpected identity shows the identity on a line of its own, under the keys a GitHub signer takes: `repository … · workflow … · ref …`.** The title line ends with the signer expected, such as `not our-ci`. The row cut the identity a few characters in, and never showed the signer.

- **A Prowler finding about a region's setting is located at the account and region, such as `aws/123456789012/us-east-1`.** Security Hub, EBS encryption by default, a Config recorder and a multi-region trail named an ARN template, such as `…:hub/unknown`, that matches no resource. Such findings read as new once.

- **`report.json` lists every `not-checked` and `unbound-imports` caveat on every run.** They are in `notChecked[]` and `unboundImports[]` whether or not `gate.failOnCaveats` names them; before, they appeared only in `failedCaveats[]` when the gate failed. The SARIF note for a kind cut at 200 notifications now points to `report.json` for every kind.

- **Several Semgrep runs in one scan no longer lose findings to each other.** Each run going at the same time takes a share of the CPUs instead of all of them, so none cuts its analysis short because the others are running. A run alone keeps Semgrep's default.

- **The Action posts its pull-request comment on a pull request between two branches of a forked repository.** It treated every pull request inside a fork as coming from another repository, so it left the comment off, though the token could post it, and read the cache without writing it.

- **`tls` reports a server that accepts only older cipher suites as a finding, naming the suite it chose and the problem with it.** It printed `ERROR did not run`. A server that refuses those too is reported as accepting no suite Draugr can offer, likely DHE, NULL or export suites.

- **Canceling a scan ends the processes its tools started, not only the tools.** Semgrep's workers, the `go` processes under gosec and govulncheck and the `kubectl` calls under kube-bench used to keep running, and a canceled scan could wait on them. It now returns within seconds.

- **The TRY row offering `draugr explain <rule>` says it needs a run with `-o <dir>` when the scan wrote no report.** `explain` reads the run's report, so the command it suggested failed with "no scan report here".

### Security

- **Release binaries are built with Go 1.27.4**, which fixes [GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859), a crash in an HTTP/1 server that limits request bodies with `MaxBytesReader`. Releases up to 0.173.0 used an earlier Go, but Draugr runs no such server, so they were not exposed. A binary from `go install` uses your own toolchain: build it with Go 1.26.11, 1.27.4 or later.

## [0.173.0] - 2026-11-09

### Changed

- **A finding on one line of code says what to do.** `Fix “Errors unhandled”` now reads `Handle the returned error`, for the rules behind most of these rows. Lines taking one instruction share a row in the console and the report: `5 lines · 5 findings · release.yaml:16,21,27,32,35`. `report.json` keeps one action per line, and fingerprints do not change.

- **More rows say what to change.** A row for a rule such as `missing-user` or `csp-missing` now reads `Set a non-root USER in the Dockerfile` or `Add a Content-Security-Policy header`, with the scanner's sentence beneath as the reason and the rule on its own line.

### Fixed

- **A cut row keeps the long value it is about.** A message like `Signed by <workflow>@<ref>, not our-ci` was cut to `Signed by…`, dropping the workflow at every ordinary terminal width. A row now keeps as much of the value as fits.

- **A Trivy configuration finding says what is wrong.** The sentence Trivy wrote now prints beneath the title: `KSV-0017 · Privileged`, then `Container 'api' of Pod 'demo-api' should set 'securityContext.privileged' to false`. The HTML report shows it and its search finds it. Fingerprints do not change, so no existing finding reads as new.

- **An action for one line of code quotes that line's finding.** A title could quote what the scanner said about another line, so `Fix “integer overflow conversion uint64 -> int64”` appeared on a line converting `int64` to `uint32`. A Semgrep message quoting several lines of code is no longer cut inside the code. Fingerprints do not change.

- **`dast` runs the cookie checks again.** `cookies-without-secure`, `cookies-without-httponly` and three CVE templates were skipped because they hold a JavaScript block beside an HTTP request. Those blocks only compute on the HTTP response. A template whose JavaScript requires a module, checks a port or takes one as an argument stays skipped.

- **`draugr explain` finds a rule by the name a row prints.** `draugr explain missing-user` was refused, though the row prints that name.

- **The HTML and markdown reports say when priorities rank severity alone.** With no exposure or criticality declared, the terminal said so and a report did not, and the HTML report claimed context had moved each priority. Both now say every component is read as public and critical, and that `draugr classify` makes the priorities describe the application.

- **The `kubeBench` error on k3s says what to set.** It named a key that no longer exists and pointed at `kube-bench --help`. It now names `benchmark` on the cluster's entry under `clusters:`, and lists the k3s configs kube-bench holds.

## [0.172.0] - 2026-11-09

### Changed

- **`images` sets aside what Grype matched only by CPE, as `sca` does.** On an Alpine image these are matches in the NVD for flaws Alpine's own data does not list, each either a wrong match or a flaw Alpine has not assessed. They stay under ACCEPTED, out of the counts and the gate. Set `config.controls.images.cpeMatches: report` to count them.

### Fixed

- **An `iac` finding's fix reads `change the infrastructure`, matching its action.** The findings view said `change the code` for a finding the actions view filed under Change the infrastructure.

- **`dast` no longer sends the target's name to third parties it does not declare.** Public DNS resolvers, `www.rdap.net` and `login.microsoftonline.com` no longer receive it, and a credential found on the target no longer goes to its issuer. Names are looked up with the machine's own resolvers, so `--offline` contacts nothing past the target and those resolvers.

- **`dast` tests only the URL a host declares.** A scan no longer connects to other ports on the host, including default logins for SSH, MySQL and Redis, and a service on another port no longer counts against the component. The measured-against line states what was left out.

- **`dast` no longer stops testing a target when the scanner cannot resolve an outside host.** A failed lookup of `login.microsoftonline.com` or `www.rdap.net` made Nuclei drop the target with nothing said. Those requests are gone, so such a scan runs to the end, about 18 minutes at the default `rateLimit`.

- **The `dast` docs state how far a scan goes.** It tests the paths Nuclei's templates name beneath the URL. It follows no links, so a page reached only through a link or a script is not tested unless a template names it, and a `PASS` does not cover that page.

## [0.171.0] - 2026-11-08

### Added

- **A declined exclusion request says where to read the decision.** Where an approver declined a descriptor's exclusion, the POLICY block and `draugr doctor` print the request's address in the console under the row, or its id where the server knows no address. `report.json` carries both as `request` and `requestUrl`. The approver's comment stays in the console.

### Fixed

- **A Dart package taken from a folder is marked as the project's own.** A `pubspec.lock` entry with `source: path` is set aside under `config.controls.sca.ownPackages`, like a `Cargo.lock` package with no source, where a scanner had matched it to a published package of the same name.

- **A finding in several files says so, and names each other scanner once.** A row named one lockfile and listed the rest as `also found by trivy, trivy`, repeating a scanner per file and naming its own. It now reads `admin/package-lock.json:14 · and 1 more · also found by grype`.

- **A scan of a local repository no longer fails when something writes to that repository during the clone.** Draugr now clones a local path as it clones a URL, shallow where the scan allows it. A commit no branch or tag reaches can still be scanned.

- **An image named by digest counts as pinned in `provenance`.** An `image:` of the form `<repository>@<digest>` was verified at that digest while the measured-against line said `pinning: none, all by tag`. It now counts as pinned, as one with a separate `digest:` does.

- **`cloud` reports a disabled Google API by name.** Google answers an API the project has not enabled with a 403, which was reported as a missing permission. The line now reads `essentialcontacts.googleapis.com disabled`, and the CIS check that depends on it is listed under Caveats.

- **`draugr doctor` lists the cloud metadata address for an image in a Google registry.** Trivy asks Google's credential helper for a registry token for an image in `gcr.io` or `*-docker.pkg.dev`, and the helper tries `169.254.169.254`. A runner with an egress allowlist can now see that before a scan.

- **`results.sarif` records what a run did not cover.** Each caveat and scan error is a notification under `runs[].invocations[]`, with its kind, level, message and file or image, and `executionSuccessful` is false when any is at level `error`. Findings, `draugr diff` and `--base` are unchanged. GitHub code scanning may not show these notifications.

- **The fix list shows one upgrade for a package Trivy and Grype spell differently.** PyPI names are compared as PEP 503 normalizes them and Maven packages by group and artifact, so `Flask` and `flask` are one action. The `id` of a PyPI or Maven action can change once, so an `id` saved from an earlier run may not match.

- **Two repositories using one remote Terraform module both report its findings.** On a machine that had not cached the module, one repository could report nothing from it, sometimes with no caveat, so it read as clean. `trivy-config` jobs now run one at a time, which slows a scan of many repositories.

## [0.170.0] - 2026-11-08

### Added

- **Check a live AWS account with the `cloud` control.** Declare it under `accounts:` with `provider: aws` and its 12-digit ID, quoted, in `account:`. The scan and `draugr doctor` confirm the credentials belong to that account. Prowler's default Control Tower mutelist is not applied, so findings it would mute are reported.

- **See which AWS reads were denied.** Under Caveats, the `cloud` control lists each AWS service whose reads were denied, with the action or call that was refused, as `unread-checks`. A check with no result is unread; one with results keeps its findings and is marked partly read. `failOnCaveats: [unread-checks]` fails on both.

### Fixed

- **A `.gitleaksignore` entry recorded with `gitleaks dir .` now applies.** Gitleaks runs from inside the checkout, so its fingerprints match. A secret an entry covers is listed suppressed with `origin: scanner` and leaves the counts and the gate. Check old entries: one that never matched may now hide a secret still to be fixed.

- **A scanner that cannot start is reported as one.** A tool that exits 127 or 126, such as a wrapper script whose Python environment is gone, is no longer reported as a missing repository. The control says the scanner could not start, shows the shell's message, and names `draugr tools install` or `draugr doctor`.

- **A local image is no longer told to `docker login`.** Where Grype alone scanned an image its registry refused and the local Docker daemon holds it, the errors block says the image is only in the daemon, and names the ways to read it: enable `trivy`, or push it to a registry first.

- **An operating system flaw found by both Trivy and Grype counts once.** This covers Debian, Ubuntu, Red Hat and Alpine packages, which the two identify differently, so counts on images scanned by both fall: a Debian 12 image goes from 399 findings to 215. Both stay in the report, the second listed as `also found by`.

- **An image whose operating system Trivy does not support is no longer reported clean.** Trivy checks none of its packages, CentOS Stream among them. The image is listed under Caveats as `unread-files`, with the distribution and `OS packages not checked`, and `failOnCaveats: [unread-files]` now fails on it. Its libraries are still scanned.

## [0.169.0] - 2026-11-07

### Added

- **Findings under docs, examples and tests are marked and listed last.** `sast`, `iac` and `sca` label each such finding `docs`, `example` or `test`, list it after the shipped code's findings and count it with the bands. `nonShippingPaths: suppress` sets them aside; `secrets` never does. `draugr init` proposes an `ignore` line for each such directory, commented out.

### Changed

- **The console's caveats sit under a heading per kind, controls and component**, as `unread-files · licenses · api`, so each row says only what and why and a block fits a terminal. When the console cuts a block short, `TRY` offers `--report html` for every row, and `--evidence` for a row that stands for several files.

### Fixed

- **A finding with no location says the scanner gave none.** Where a scanner reports a finding without a location, as gosec does inside cgo-generated code, the console, markdown and HTML reports show `no location from the scanner`, and `report.json` sets `noLocation: true`.

- **A gosec failure names its cause.** gosec logs its rule settings before the reason it stopped, so the error read `[gosec] … Including rules: default` and the cause never reached the report. Draugr now quotes the line that ended the run, such as `No rules/analyzers are configured`.

- **A Grype finding on a Maven dependency names every `pom.xml` that declares it.** Syft lists a package several poms declare at one version once, so `grype-fs` named one of them. Each pom declaring that version, directly, through a property or through its own `dependencyManagement`, now carries the finding and counts the package as read.

- **A library found inside a binary counts once per repository.** Grype reports such a package with no purl, so one flaw counted once for every DLL or executable holding it: two builds of 7-Zip 26.00 read as 20 findings for 10 flaws. It is now counted once, as in a lockfile.

- **A pull request from a fork no longer fails its Draugr check because the comment cannot be posted.** GitHub gives a fork's workflow a read-only token, so the Action now leaves the comment off, states why in a notice, and writes the diff to the job summary and the log. The step passes or fails on `fail-on-new` alone.

- **Findings about the project's own package are set aside by default.** A `package-lock.json` root, a Cargo workspace member, a Dart `publish_to: none` package and a local `:path:` pod no longer take the advisories of a published package with the same name. A fork kept under its upstream name is set aside too, even where the advisory applies. Each stays in the report marked `own`; `config.controls.sca.ownPackages: report` counts them.

- **`licenses` reads a lockfile of development dependencies, and sets their licenses aside by default.** Such a lockfile was listed as having no packages read, with no cause given. `trivy-license` now reads development dependencies, and `config.controls.licenses.devDependencies` decides whether their license findings count: `suppress`, the default, keeps them in the report under the reason `development dependency`; `report` counts them, marked `dev`.

- **`licenses` reads Go licenses after every repository's Go downloads.** The repositories in a run share one Go module cache, so a module another repository downloaded could reach one scan's licenses and not the next. `trivy-license` now waits for `govulncheck` and `gosec` on every repository, not only its own.

- **The ACCEPTED rows count findings as the bands and `report.json` do.** A finding held by two lockfiles was counted once per file, so `4 findings suppressed` stood beside a `suppressed.total` of 2. Each row now counts findings and adds the locations where they differ: `2 findings suppressed at 4 locations`.

- **The HTML report draws a band with no findings as a dimmed chip.** The class that marked an empty band was also the one that hides an inactive tab, so `0 P2` was never drawn on the Controls, Components and Accepted tabs, and a reader could not tell an empty band from a missing one.

## [0.168.0] - 2026-11-07

### Added

- **Each count in the HTML report's Signals section opens the findings it counts.** Clicking `3 findings raised` beside EPSS lists those three findings, with a control that clears the filter. The same holds for KEV, deprecated, malicious, the control floor and each reachability verdict.

- **The scan suggests each control that is off beside one that is on.** A host with `headers` on and `tls` off, or a repository with `sca` on and `secrets` off, gets a `TRY` row with the key that turns the control on and what it finds.

### Changed

- **A host with `headers` and `tls` off is listed as not checked when `dast` is on.** `dast` leaves response headers and TLS to those two controls, so turning it on no longer hides the gap. Every `not-checked` caveat now reads `controls off: …`.

- **`dast` skips Nuclei's intrusive templates by default, and declares its callback traffic.** Intrusive templates can write to the endpoint; `intrusive: true`, with `mutate` in `allowEffects`, runs them. Out-of-band templates contact ProjectDiscovery's public servers, now declared as a `disclosure` and skipped under `--offline` or with `interactsh: false`. The `nuclei` block also takes `rateLimit`, `concurrency`, `timeout`, `retries`, `tags`, `excludeTags` and `templates`.

- **Grype findings matched only by CPE are suppressed by default.** For package types Grype has no matcher for, such as Dart and CocoaPods, Grype builds a CPE from the package name, so a package named like a product takes that product's advisories. `config.controls.sca.cpeMatches: report` counts them again.

- **The HTML report's Accepted tab shows each exclusion whole.** Clicking an exclusion opens every field its `config.exclude` entry sets, git's record of its line and the findings it covers. A search box and menus for Priority, Recorded in and Ends narrow the list, and `report.json` carries each entry's `rules`, `paths`, `expires` and `vex`.

### Fixed

- **A malformed package no longer stops `iac`.** When a repository's dependency files gave Trivy a package it could not convert, such as a Swift `Package.resolved` pin whose location ends in `/`, `iac` failed and every misconfiguration was lost. Draugr now removes packages from the report before converting it.

- **`dast` reports an endpoint it could not reach as an error.** A host with no DNS record, a closed port or no connection within 15 seconds passed with `no findings`, because Nuclei exits 0 with no output when it cannot connect. Draugr now probes the endpoint first, and an endpoint that does not answer ends `dast` in an error naming the cause.

## [0.167.0] - 2026-11-06

### Changed

- **Findings on a `pom.xml` dependency in `provided` or `system` scope are suppressed by default**, with the reason `provided by the runtime`, and stay in the report. The server the application runs on supplies these libraries, so upgrading the pom changes nothing that runs. Set `config.controls.sca.providedDependencies: report` to count them again. A `test`-scoped dependency is a development dependency under `devDependencies`.

### Fixed

- **A leaked secret's severity is the one its scanner gave.** A Gitleaks finding now reads `severity: medium`, the scanner's own rating, in `results.sarif` and the MCP tools, and `draugr/rating` keeps the scanner's level. The minimum severity still ranks it at `high`. Its `error` level, priority and gate result are unchanged.

- **gosec's findings survive a Go module with no Go code.** A module holding only a `go.mod`, such as a Hugo docs site, is an `unread-files` caveat with the reason `no Go packages`, and `sast` keeps gosec's findings from the other modules. A module gosec fails on for another reason still fails `sast`, names its `go.mod`, and keeps findings from other modules.

## [0.166.3] - 2026-11-06

### Fixed

- **A gosec run now stays within Draugr's tool parallelism bound.** gosec loaded as many packages at once as the bound allowed, each building with the whole bound. It now loads two at a time, each with half the bound. A `-p` you set in `GOFLAGS` is kept.

- **A severity gate now judges the ranked severity, the severity the report prints for a finding.** `--fail-on critical|high|medium|low`, `config.gate.failOn`, per-control thresholds and `--fail-on-new` read it after the control's minimum severity, KEV, EPSS and reachability apply. Verdicts change both ways: a high on KEV now fails `--fail-on critical`, and an unreachable critical now passes it.

- **An assistant can explain a severity gate from the finding that tripped it.** Every finding from `scan`, `summarize_report` and `diff_reports` carries `rankedSeverity`, the ranked severity, and `severity`, the scanner's rating, plus `severityFloor` where the control raised it. Their severity `counts` and ordering now follow the ranked severity, as the report does.

- **Every mark matches its finding's ranked severity.** A severity the control's minimum severity raised is marked `↑ minimum`, and a finding a signal raised and an unreachable verdict lowered is marked `↓ unreachable`. The HTML report's Movement menu files each finding under the same marks and offers `raised to a minimum severity`.

- **GitLab security reports and `draugr diff` JSON now carry the ranked severity.** A GitLab report's `severity`, which approval policies read, and the diff's `newBySeverity` and `fixedBySeverity` counts match it, so a policy or a script reading them sees the same moves the gate does.

- **The console's SIGNALS legend and the glossary say a signal moves severity one level.** They said EPSS, a deprecated package and an unreachable verdict move a finding "one band", while band names the P1 to P4 priority, which may or may not move as a result. The rules are unchanged.

## [0.166.2] - 2026-11-05

### Fixed

- **A scan of a large Go module no longer starts one compile process per CPU.** Every tool Draugr runs gets `GOMAXPROCS` and a `GOFLAGS` `-p` of half the CPUs or one per 4 GiB of memory, whichever is fewer, within container and cgroup limits. Setting either variable yourself overrides it. `stats.peakToolMemoryBytes` in `report.json` records the largest tool process's memory.

- **Scanning several Go repositories at once no longer starts a Go package load per repository.** `govulncheck` and `gosec` now take turns, one load at a time across the run, each at the full per-tool parallelism bound. A run with several loads can take longer; `stats.orderWaitsMs` in `report.json` records each wait.

- **Scanning the same Go repository twice gives the same `licenses` result.** `trivy-license` starts after `govulncheck` and `gosec` finish on that repository, so the Go module cache is in the same state every time. A scan can take longer by that wait; `stats.orderWaitsMs` in `report.json` records it.

## [0.166.1] - 2026-11-03

### Fixed

- **A run with no findings and a caveat no longer ends `No findings. ✓`.** It ends `No findings. The run did not check what its caveats name.`

- **`licenses` reports a lockfile that records no licenses.** A `Cargo.lock`, `Gemfile.lock` or NuGet lockfile whose packages Trivy read without a license is now an `unread-files` caveat, as `Cargo.lock ×3 · records no licenses for 8 packages` or `licenses of 3 packages not read, run dotnet restore`, and each control's row counts the files it did not read. This caveat, like the Helm chart and `pom.xml` caveats in this release, can fail a gate on `unread-files` (`config.gate.failOnCaveats`) where the run passed.

- **A Helm chart Trivy skips is an `unread-files` caveat.** A chart with a dependency missing from `charts/`, an unset value or an invalid `Chart.yaml` is listed on its `Chart.yaml` with what to do.

- **`sca` reports a `pom.xml` whose transitive dependencies went unread when `grype-fs` runs beside `trivy-fs`.** The caveat had been dropped because Grype counted the pom as read in full; the row now shows Trivy's reason and the command that clears it. With `grype-fs` alone it reads `transitive dependencies not read by Grype`.

- **A retire.js advisory without a CVE counts once per repository.** An advisory retire.js reports under its own ID, such as `retirejs:jquery:11974`, is one finding per repository, however many vendored copies it holds, and it now appears in the VEX document.

- **Trivy and Syft make no update-check or telemetry request.** Every Trivy run passes `--skip-version-check` and `--disable-telemetry` (Trivy 0.63.0 and later; an older Trivy makes no such request), and Syft runs with `SYFT_CHECK_FOR_APP_UPDATE=false`.

## [0.166.0] - 2026-11-03

### Changed

- **Findings in development dependencies are suppressed by default.** Trivy now reads development dependencies in every lockfile format and marks them, and a Grype finding about the same package takes the mark. These findings leave the counts and the gate, and appear under ACCEPTED as `config.controls.sca.devDependencies: suppress  N findings suppressed · development dependency`. Set `config.controls.sca.devDependencies: report` to count them, each row marked `dev dependency`; Trivy used to leave them out, and Grype counted them only from pnpm, Yarn, uv and Poetry lockfiles.

- **Trivy no longer looks up a `pom.xml`'s dependencies in Maven Central.** Every Trivy run passes `--offline-scan` by default and reads only dependencies already in the local Maven repository. A pom with others is listed under `unread-files` as `N dependency versions not resolved, run mvn dependency:resolve` or `transitive dependencies not resolved, run mvn dependency:resolve`, and those dependencies get no findings until it is run. To resolve them as before for `sca`, set `config.controls.sca.trivyFs.resolveMaven: true`; trivy-fs then contacts Maven Central and declares the `disclosure` effect.

### Deprecated

- **`config.controls.sca.trivyFs.includeDevDeps` is deprecated and stops being read in the next release.** Replace it with `config.controls.sca.devDependencies`. Until then `true` is read as `report` and `false` as `suppress`, and `draugr validate` and `draugr scan` warn with the line to write.

### Fixed

- **A dependency file one `sca` scanner missed while another read it is recorded with that scanner.** `--evidence` and `report.json` (`dependencyFiles[].missed`) name the scanner and its reason. A file Trivy failed to parse gives the parser's error, as `not parsed: <cause>`, in place of `no packages read`.

- **A failed Trivy misconfiguration scan names its cause.** The `iac` error read `Fatal error`; it now carries Trivy's own cause, such as `--skip-db-update cannot be specified on the first run`.

- **A Go flaw reported by both govulncheck and Grype is one finding.** Where govulncheck names it by its GitHub advisory ID and Grype by its Go ID, the report counts it once and ranks it by govulncheck's reachability verdict, so a flaw with no call path no longer fails the gate through Grype's copy. Grype findings also match other scanners' findings through the identifiers Grype lists as related to each match.

## [0.165.6] - 2026-11-02

### Fixed

- **A Go module govulncheck cannot load names the fix.** Its `unread-files` caveat starts `govulncheck:` and names the system package that provides a missing C header or pkg-config library and the Go package needing it, the `GOFLAGS=-tags=` value where a file behind a build tag declares a missing identifier, or the identifier to generate or declare and where it is used.

- **A Go module that fails to load no longer hides the verdicts of the modules that loaded.** Those modules keep their reachability. The failed module's `go.mod` is reported as an `unread-files` caveat, and `gate.failOnCaveats: [unread-files]` fails the run on it. A module that holds only build-tagged files, such as a tools module, is skipped and raises no caveat.

- **Standard-library advisories follow each Go module's own Go version.** With govulncheck in `config.reachability.analyzers`, govulncheck runs in each module's directory, so the Go version its `go.mod` or `go.work` declares decides which standard-library advisories apply, rather than the checkout root's.

## [0.165.5] - 2026-11-02

### Fixed

- **A requirements file that mixes `==` pins with range requirements is reported under `unread-files`.** Trivy and Grype check only `==` pins. The file is listed with the requirements left unchecked, as `1 requirement not pinned: urllib3`, and a file with no pins still reports `no pinned versions`. A run that gates on `unread-files` through `config.gate.failOnCaveats` can now fail on such a file.

- **`licenses` checks the requirements files matched by `trivyFs.filePatterns`.** A file such as `requirements_all.txt`, matched by the patterns `draugr init` writes, is checked by both `sca` and `licenses`, and `licenses` no longer lists it as unread. One setting covers both controls.

## [0.165.4] - 2026-11-02

### Fixed

- **A control with a failed scanner no longer passes.** In `report.json` its `verdict` is `fail` even where another scanner found nothing, and `controls[].reported` lists the scanners that returned a report. In JUnit its suite holds a test in error carrying the scanner's message. A run with no findings ends on `A control marked ERROR checked less than it was asked to`.

- **A vendored JavaScript library and the same version in a lockfile are one finding.** retire.js now reports the npm package name (`dompurify`, not `DOMPurify`), and matches an advisory Trivy or Grype report under its CVE or its GitHub advisory ID. The fix list proposes one upgrade naming both files.

- **An `NSWG-ECO` advisory in several lockfiles of a repository is one finding.** Trivy's advisory for an npm package is counted once, with the other lockfiles' copies recorded under it, as a CVE already is. A VEX statement for one of these advisories, or for a Debian `TEMP` or `DLA` advisory in an image, now applies to the finding, and the VEX document lists it.

- **`scanners` in `report.json` includes a scanner that reports no version.** Its entry has no `version` field.

## [0.165.3] - 2026-11-02

### Fixed

- **A fix for a finding on KEV comes first in its priority band, including where the scanner already rated the finding critical.** It came first only when KEV raised the finding's severity. `report.json` marks each finding KEV lists as `exploited`, and the `KEV` line under `SIGNALS` reads `N findings listed`, followed by `· M raised` when KEV raised any.

- **A fix list over many findings is built faster.** On 64,000 findings it takes about a third of the time and half the memory.

- **A fixed version that names no release no longer stops the fix list.** A finding whose fixed version is only separators or a bound, such as `,` or `>=`, made the fix list fail. It now takes no part in choosing the release, as a finding with no fixed version does.

- **`draugr init <dir>` writes `draugr.saga.yaml` into `<dir>`.** It wrote the file into the working directory, so the suggested scan read the working directory. The `Next:` commands now `cd <dir>` first, and a `<dir>` that does not exist is refused.

- **govulncheck analyzes Go workspaces that commit no `go.work.sum`.** A repository committing `go.work` without `go.work.sum` no longer fails with `permission denied`, and nothing is written into the checkout. A module not listed in `go.work` is analyzed as a standalone module.

- **`report.json` lists every scanner a scan ran, including one whose jobs failed.** Each entry in `scanners` carries the scanner's version, and a `failed` list names the control, component and target of each failure, with the scanner's error.

## [0.165.2] - 2026-11-02

### Fixed

- **A flaw in two Go modules takes the band of the module that reaches it.** When `go.mod` calls the vulnerable function and `tools/go.mod` only requires it, the bands, fix list and gate now use the `go.mod` finding, whatever order the scanner listed them in. The reachability summary counts the flaw once, as reachable.

- **A package Trivy and Grype both report is one upgrade in the fix list.** The two scanners spell some ecosystems differently, `gomod` and `go-module` for Go, `pip` and `python` for PyPI, and the fix list produced one action per spelling. It now produces one action, listing every file.

- **govulncheck loads modules that declare Go 1.27.** `draugr tools install` builds it with the newer of your Go and Go 1.27.3 and replaces a build from an older Go. `draugr doctor` flags such a build. A scan names a module govulncheck cannot load, with the command that rebuilds it.

- **Grype findings carry their own package version.** Where one advisory matches a package at several versions, each Grype finding names its own version, fixed version and package URL. The fix list targets the right upgrade, VEX statements match the right copy, and each finding is counted once with Trivy's copy of the same version.

## [0.165.1] - 2026-11-01

### Fixed

- **A Go flaw in a module with a capital letter in its path is counted once.** Trivy writes such a module's package URL in lowercase and Grype keeps its case, so their two copies of one flaw were each counted. They now match as one, as they do for every other module.

- **The fix list names every file an upgrade has to reach.** A vulnerability required by two Go modules, `go.mod` and `tools/go.mod`, or found in a vendored script beside a lockfile, is listed with both files instead of one. It is still counted once.

## [0.165.0] - 2026-11-01

### Changed

- **`draugr scan --base` with a gate on new findings fails only on what the change introduced.** The verdict and the exit code come from `--fail-on-new` or `config.gate.failOnNew`, and the console prints the change as `draugr diff` does. The whole run's outcome against `failOn` no longer fails the run; `report.json` records it as `gate.wholeRun`.

### Fixed

- **`draugr diff` and `draugr scan --base` refuse a report narrowed to a band they would misread.** A base written with `--artifact-min-priority P2` no longer reports every P3 and P4 finding at the head as new, and a narrowed head no longer reports the base's lower findings as fixed. `draugr diff --min-priority` at or above the base's band still compares.

- **A Go flaw with no CVE is counted once, and ranked by govulncheck's verdict.** govulncheck now reports it under its GitHub advisory id, as Trivy and Grype do, so its reachability verdict reaches their copies. Before, it appeared twice. If an exclusion names the Go id (`GO-…`), change it to the GitHub id (`GHSA-…`).

## [0.164.1] - 2026-11-01

### Fixed

- **The gate on new findings keeps running while the base's descriptor sets a removed key.** In diff mode, the GitHub Action and the GitLab and Azure Pipelines templates scan the base with the pull request's descriptor when the release refuses the base's own, and print a warning quoting the refusal. Before, every pull request failed, including the one deleting `config.exclude[].acceptedBy`.

## [0.164.0] - 2026-11-01

### Added

- **Gate a scan on the findings it introduces.** With `config.gate.failOnNew` set to a band or a severity, `draugr scan --base <results.sarif>` fails on a new finding at or above it, and `report.json` records the setting, the base commit, the new findings by band and the verdict. `draugr diff` reads the same setting, and `--fail-on-new` overrides it for one run.

- **Group a stored run by team or data class without the descriptor.** `report.json` gains `componentLabels`, which maps every declared component to its `labels`, `{}` where it declares none, including components with no findings and those a narrowed run skipped.

- **The GitHub Action and the GitLab and Azure Pipelines templates apply `config.gate.failOnNew`.** Each hands `draugr diff` the descriptor it scanned, so the descriptor's setting gates a pull request when the template's own input is empty. The GitLab and Azure inputs default to P1; set them empty to apply the descriptor's setting. A release whose `draugr diff` lacks `--saga` ignores the setting.

### Removed

- **A descriptor that sets `config.exclude[].acceptedBy` is refused.** `draugr validate` and `draugr scan` name the key and say to delete the line. `git blame` on an exclusion's line shows who wrote it, and `report.json` carries the same record in `descriptor.exclusions[].gitHistory`. `report.json`, `results.sarif` and the MCP `accepted` list stop carrying `unverifiedAcceptedBy`, and `draugr diff` still reads baselines that have it.

### Fixed

- **A Go finding Trivy and Grype both report keeps govulncheck's verdict.** Grype's copy carries it as well as Trivy's, so a flaw govulncheck finds unreachable is ranked down whichever copy the report counts. The reachability counts in `report.json` and the console count each flaw once.

- **A repository's own `.gitleaks.toml` now applies to the secrets scan.** Its rules and allowlist are used, with Draugr's rule added. A file that does not set `[extend] useDefault = true` is now scanned without Gitleaks' built-in rules; add the setting to keep them. A `config` in the descriptor replaces the file.

- **A placeholder ingest token is no longer reported.** The secrets rule for Draugr's ingest token now requires 3.5 bits of entropy per character, so `drgr_ci_` followed by one repeated character no longer matches. A real token is unaffected.

- **A govulncheck error names the package it could not load, and why.** The scan error carries govulncheck's diagnostic, such as `undefined: generatedVersion` when a build step has not generated the file, so missing generated code reads differently from a module that failed to download.

## [0.163.0] - 2026-11-01

### Added

- **The GitHub Action's `diff` mode works in a merge queue.** On a `merge_group` event it compares the queued change with the commit the queue built it on, gates on `fail-on-new` and posts no comment. `auto` still picks `scan` there, and `docs/guides/github-action.md` shows the `mode:` line that picks `diff` for `merge_group`.

### Changed

- **Delete `config.exclude[].acceptedBy` from your descriptor before 0.164.0.** The removal moved from 0.163.0 to 0.164.0. `draugr validate` and `draugr scan` still warn on each one, and the warning names 0.164.0.

- **A scan with no descriptor runs what `draugr init` would declare for the tree.** A `go.mod` adds gosec and govulncheck, and JavaScript libraries copied into the repository add retire.js. A FOUND section lists what was read. A scanner the tree calls for that cannot run here is listed in FOUND and reported as a `not-checked` caveat, not an error.

### Security

- **Scanning a repository no longer changes the permissions of what its symbolic links point at.** From 0.65.0 through 0.162.2, a link to a file outside the checkout, such as a private key owned by the scanning user, had its target made world-readable. A link to a directory inside the checkout left that directory unreadable to the scanners. If you scanned a repository holding symbolic links with one of those versions, check the modes of the files they point at. https://github.com/draugr-dev/draugr/security/advisories/GHSA-p26r-3m94-f4wq

## [0.162.2] - 2026-10-31

### Fixed

- **`sast` errors when gosec runs without Go on PATH.** gosec analyzes nothing without the Go toolchain, so a `sast` pass from a machine without Go had not checked the Go code. The control now fails with ``gosec needs Go, and no `go` is on PATH``, and govulncheck names the missing Go the same way. Put Go on PATH to scan Go modules.

## [0.162.1] - 2026-10-31

### Fixed

- **A Notary Project signature from a root outside the signer's `x509.trustStore` is a finding.** The provenance control reports `provenance-unexpected-identity` on the image and names the trust store to check, where it reported that the control could not run.

- **`draugr doctor` marks a tool whose version it cannot read.** A build that prints `dev`, or a version check that fails, shows `? version unknown` in the tools table instead of `✓ found`, as `draugr tools list` already does.

- **`draugr validate` and `draugr config validate` refuse an `enabled` that is not `true` or `false`.** `enabled: yes` or `enabled: "true"` under a control or scanner passed validation, and then turned the control off or left a scanner at its default. Each is reported with its key and value.

- **The HTML report's labels are readable in the light theme, the one a printed report uses.** P2 and P3 were drawn in their band's fill color, under 2:1 on white. Every priority and severity label now clears 4.5:1 in both themes, and P1 stays apart from P2 for a reader with red-green color blindness.

- **The HTML report's rows use the full width of a phone.** On a narrow screen a finding, a fix-list row or a caveat opens with its priority and severity chips and wraps its text beneath them, where the chips had a column of their own taking about 40% of the row. A long rule id wraps inside its row, and the `more` mark that opens the row stays in view.

- **Reports list dependency health under `SIGNALS`.** With `config.dependencyHealth` on, the console, HTML and markdown reports list `malicious` and `deprecated` with the findings each raised, or `nothing raised`, and `report.json` names dependency health in `consulted`, the datasets the run read.

## [0.162.0] - 2026-10-31

### Added

- **`draugr config edit` opens the config file in your editor.** A save that would add a problem is not written, and the editor reopens with the problems listed as comments at the top. The next save removes them. Saving the file unchanged, or empty, cancels. With no file yet, it opens the starter `draugr config init` writes.

- **`draugr config keys` lists every key `draugr.config.yaml` takes, with what each accepts and its default.** Each control is one line naming its scanners' keys. `draugr config keys controls.sca` lists one control's keys, and `--all` lists every key on a line of its own. A mistyped key in `config get`, `set` or `unset` names the nearest real one.

- **`--evidence` names the config file behind each control default a run applied.** The `DESCRIPTOR` section lists each such file with its digest and the settings it supplied, and the `descriptor` row says the merged digest includes those defaults. `report.json` adds each file to `descriptor.sources`, with `config` saying which file it was (`machine`, `project`, `--config` or `DRAUGR_CONFIG`), and names it beside each setting in `descriptor.contributed`.

- **Your editor can complete and check `draugr.config.yaml`.** A JSON Schema for the file checks control, scanner and tool names and every scanner option, as `draugr config validate` does. `draugr config init` writes the comment line that points an editor at the schema, and `draugr schema --config-file` prints the schema your installed version enforces.

- **Narrow the HTML report's findings by what moved their band.** A Movement menu offers `raised by a signal`, `floored by a control`, `lowered as unreachable` and `ranked from severity alone`, each with its count. A finding can match more than one.

- **The HTML and markdown reports say how each signal moves a finding.** Their Signals table gains a column: KEV raises severity to critical, EPSS raises it one band at or above the threshold the run used, the context floor raises a leaked credential's priority to P1, and reachability lowers severity one band.

### Changed

- **A control block in `draugr.config.yaml` no longer turns its control on.** Its settings apply only to a control the descriptor turns on, whether at the top level or on a component. To run a control on every scan that reads the file, set `enabled: true` in its block.

- **`draugr.config.yaml` refuses a key written with no value**, such as `tools:` on a line of its own or `enabled: null`, as a Saga already does. Such a key was read as absent, so a setting somebody started was silently not in force. The error names the key and its line.

- **`draugr config keys` and your editor show the default of a scanner option that has one.** The Saga and config schemas declare it.

### Fixed

- **`draugr scan --allow-effects` refuses a value that is not an effect.** It accepts `disclosure`, `mutate`, `network` and `privilege`, as `config.allowEffects` does, and names the value before anything runs, so `report.json` never lists a misspelled effect as allowed.

- **`draugr survey azure repos` documents the Azure DevOps Server address it takes.** Set `AZURE_DEVOPS_URL` to the server without its collection, such as `https://tfs.example.com` or `https://tfs.example.com/tfs`, and pass the collection as `--org`. If `AZURE_DEVOPS_URL` names a collection instead, pass a project as `--org`.

- **The Components table shows the exposure and criticality each component was ranked with.** The HTML and markdown reports show them as two columns, `Exposure` and `Criticality`, in place of `Declared`, and a level the descriptor left out appears as the one the ranking used, `public` or `critical`, marked `assumed`. The HTML table also fits a phone screen.

- **A shared HTML or markdown report says what the scan did not cover.** Every row of the console's `CAVEATS` block appears under its component, in a Caveats tab in HTML and a Caveats section in markdown. A kind listed in `config.gate.failOnCaveats` is marked `✗`. The markdown report's separate not-measured and unread lists are now part of that section.

- **`ERRORS` names the registry that refused an image, and the command that fixes it.** `ERRORS` groups those images under the registry with its answer, such as `401 unauthorized, no credential`, and prints `docker login <host>` once, as the HTML report does. Both `ERRORS` and `draugr doctor` shorten digests and fit a narrow terminal.

- **Every component sharing a target no scanner could read is marked `ERROR`.** When two components declare one unreadable image, both are marked on every run, and `ERRORS` lists the image once with both components.

- **`SIGNALS` lists the context floor when it raised nothing.** A run in which the `secrets` control ran has a `floor` row saying `nothing raised`, in the console, HTML and markdown reports, so a floor that raised nothing can be told from one that did not run.

- **`draugr tools list` marks a copy of a tool that Draugr did not install.** The `Source` column is now `Install with`, with `-` for a tool Draugr does not install. A copy outside `~/.draugr/bin` is marked `not installed by Draugr`, and a version the tool does not report shows `? version unknown`, with no `✓`.

## [0.161.0] - 2026-10-30

### Added

- **Set parallelism, logging, tips and offline mode in `draugr.config.yaml`.** `scan.jobs`, `log.level`, `log.format`, `output.tips` and `offline` set the defaults for `--jobs`, `--log-level`, `--log-format`, `--no-tips` and `--offline`. A flag or environment variable overrides the file, and where files layer, `offline: true` in any one of them holds.

- **Deny or warn on licenses the scanner cannot identify.** `deny` and `warn` in the licenses control accept `unknown`, which matches every license the scanner could not identify. The finding's message quotes the license text the scanner found.

- **`report.json` gives each exclusion's file, line and git history.** `descriptor.exclusions[]` lists every `config.exclude` entry with the file and line it is written at, and the last commit to change that line, with its author's name and date. In a shallow clone, or for a line not yet committed, `gitHistory.unavailable` says why no commit is given.

- **`report.json` records the SBOMs a run wrote and the effects it allowed.** `sboms` lists each document with its file and digest, and each target whose inventory failed, with the reason. `effects` records `declared` (the descriptor's `config.allowEffects`), `allowed` (those and `--allow-effects` together) and `used` (the effects of each scanner that ran).

- **See which VEX claim excused a finding.** A finding a supplier's VEX document set aside records the statement's id and the document's sha256 in `report.json` and `results.sarif`. `report.json` also records each suppression's origin, author, date and source, as `results.sarif` already did.

### Deprecated

- **`config.exclude[].acceptedBy` is deprecated, and 0.163.0 removes it.** Each exclusion's git history records who wrote it. `draugr validate` and `draugr scan` warn with the file and line, `--evidence` and the reports show the history, and `report.json` and `results.sarif` keep the name as `unverifiedAcceptedBy`. Delete the key from your descriptor.

### Fixed

- **`draugr config --help` names the files it reads and where every key is listed.** It lists `~/.draugr/config.yaml` and `./draugr.config.yaml`, the second overriding the first, says `--config` or `DRAUGR_CONFIG` names one file read alone, and points at `draugr config show` and the reference page of keys.

- **`draugr diff --view actions` groups code findings the way `draugr scan --view actions` does.** Each flagged line of code is one action, titled as the scan titles it, with every rule that flags it listed by scanner. When a diff spans several components or repositories, each row names its component and repository.

- **`draugr diff` reads `output.view` and `output.top` from `draugr.config.yaml`.** They set the `--view` and `--top` defaults as they do for `draugr scan`, and a flag on the command line still wins. `output.evidence` has no effect on a diff, which has no evidence section.

- **`draugr doctor` checks a pinned tool against its pin.** A tool pinned with `tools.<name>.version` in `draugr.config.yaml` is compared with that version. Its row names the file that sets the pin, and the pinned version when the tool differs from it. The advice names the build `draugr tools install --force` installs.

## [0.160.0] - 2026-10-30

### Changed

- **`draugr.config.yaml` takes `controls:`, the name a descriptor uses.** `draugr config set controls.sast…` works, `config init` writes `controls:`, and `show` and every error name the section `controls`. `controllers:` still loads and is folded into `controls`, merged key by key where a file has both.

- **A run logs one `publishers skipped` record per reason.** It lists each kind it skipped with a count, such as `kinds.github=1 kinds.github-issue=3`, and `--log-format json` carries `kinds` as an object of kind to count.

### Fixed

- **`draugr config set` writes lists and mappings.** A value starting with `[` or `{` is written as YAML, so `'[library]'` sets a list option instead of being refused as a string. The first key set into an empty `{}`, as in the file `config init` writes, is written as a block mapping.

- **`draugr config show` lists the discovered files that `--config` or `DRAUGR_CONFIG` leaves unread.** It names each file relative to the working directory or under `~`, and prints a duration as written in the file, such as `12h`.

- **`draugr config unset` refuses a key the file does not set.** It names the file and writes nothing, so no empty `draugr.config.yaml` is left behind for `config init` to refuse. A misspelled key is reported as a setting Draugr does not have.

- **`draugr feeds status --saga` and `feeds update --saga` apply the descriptor's `config.exploitability.maxAge`**, so a copy is stale and refetched at the age a scan of that descriptor uses with `auto`. Both commands end with the limit they applied and where it came from.

- **Grype scans of several repositories or images no longer fail with `bad db checksum`, or report too few vulnerabilities, over a database an older Grype downloaded.** Draugr now reads the database once before the first scan, offline included, so Grype migrates it before concurrent scans open it.

- **`draugr explain --help` lists every report `-r` falls back to**, `.draugr-out/results.sarif` included.

- **`draugr validate --help` describes how a descriptor's fragments are merged before it is checked**, and how a fragment file is checked on its own.

- **The HTML report reads on a phone.** At phone widths, the labels under each finding and action, the priority and severity chips, the column headings and the page-size buttons are at least 12px. Rule links, row disclosures and finding counts are at least 24px tall to tap. The desktop layout is unchanged.

- **`draugr diff --min-priority` refuses a band outside P1 to P4**, as `--fail-on` refuses one, and accepts a lowercase band. `draugr scan --artifact-min-priority` refuses one too.

- **The `POLICY` block says what a refusing setting did to your run.** For a run that breaks the setting only in its findings, which are read after publishing, the block says `fails the gate`, where it said `refuses`.

- **A scan on a terminal keeps the command you typed on screen.** When the scan finishes, the progress display clears only the lines it drew, so the report starts below your command.

- **The run row shows the age of a cache entry under 30 seconds old**, such as `oldest 12s` or `oldest 412ms`.

## [0.159.0] - 2026-10-29

### Changed

- **`draugr tools install` fetches Grype 0.121.0**, which was pinned at 0.118.0.

### Fixed

- **A failed Grype scan says why.** The error quotes the reason Grype logged after the exit status, for example `exit status 1: failed to load vulnerability db: bad db checksum …`, in place of the bare `exit status 1`.

- **Grype scans no longer contact `toolbox-data.anchore.io`.** They skip Grype's check for a newer Grype release.

- **The MCP `scan` tool reads `draugr.config.yaml`.** It reads the file `draugr scan` reads in the same working directory, or the one `--config` or `DRAUGR_CONFIG` names, so the enabled controls, the gate and the publishers match a scan run in a terminal. A malformed file fails with the error `draugr scan` gives.

- **The MCP `check_tools` tool no longer reports tools a scan does not run as missing.** Given a descriptor, it lists what `draugr doctor` lists: the scanner each enabled control selects, `git` for a repository, and `syft` only when `config.sbom` is on. `check_tools` and `draugr doctor` both read `draugr.config.yaml` first, so a scanner selected there counts.

- **The MCP `list_controls` tool names the current key for turning on an opt-in scanner.** It suggests `config.controls.<control>.<scanner>.enabled` in place of the deprecated `controllers.<control>.<scanner>.enabled`.

- **The `kube-bench-job` scanner runs kube-bench 0.16.0, up from 0.15.6.** It is the release `draugr tools install` pins for the `kube-bench` scanner, so both audit a cluster against the same benchmark definitions.

- **`draugr diff` matches findings between a zero-config scan and the first scan after `draugr init`.** The zero-config scan now names the project, component and repository as `init` does (`My.Service` becomes `my-service`), so the two runs read as the same project.

## [0.158.1] - 2026-10-29

### Fixed

- **A cached scan result is never served to a different Draugr version.** The `--cache-dir` key includes the Draugr version, or the commit for a development build, so the first run after an upgrade scans again.

- **A scan now refuses an invalid `draugr.config.yaml`.** `scan`, `config set` and `config validate` fail on an unknown control, scanner, option or tool (`trivy-fs` for `trivyFs`) or a bad `output.view`, `output.top` or `cache.ttl`, naming the file, the key and the nearest valid name. These were ignored before. `draugr config validate` lists every problem.

- **`cache.ttl: 0s` now means no expiry, and a project file can turn a setting off.** A project's `false` or `0s` overrides the home file's `true` or duration. `0s` matches `--cache-ttl 0`; leave `ttl` out for the 24h default. `cache.readOnly` and `cache.requireDigest` still only turn on across files, and `config show` and `config set` report an overridden `false`.

- **`draugr config show` says when no project file was read.** Run from a directory with no `draugr.config.yaml`, it names that directory, so a command run from a parent directory no longer reads as a project that sets nothing.

- **`draugr doctor --offline` makes no network call.** The release check, the policy check and remote fragments stay offline. Doctor also suggests the nearest control name for a misspelled one, `--strict` applies without a descriptor when a tool is missing, and the `--json` `missing` count includes tools with no data.

- **A fragment now fills in the `exposure`, `criticality`, `builtBy` or labels a root descriptor leaves unset** for a component both name. Before, the fragment's values were ignored. A value the root sets still wins. `draugr validate --resolved` marks each value with the file that supplied it.

- **A fragment's `imports:` now apply to a component the root descriptor also names.** A SARIF file declared in both is read once, and the same control and file named in both count as one import.

- **`draugr tools install` shows how each install was verified.** Each line gives the plan's `Verify` result, so a `--version` install with nothing published reads `unverified`. A tool on PATH at the pinned version that Draugr did not install is now planned for install. `semgrep`, `retire` and `govulncheck` are skipped when current, and `tools outdated` suggests `--version <latest>`.

## [0.158.0] - 2026-10-28

### Added

- **Check a descriptor against the organization's policy without a token in your shell.** `draugr login <server>` prints a code and an address to approve it at, then keeps a short-lived, check-only token in the OS keychain; `draugr doctor --policy` and the scan's policy check use it where `$DRAUGR_API_TOKEN` is not set. It never publishes a run. `draugr logout` revokes it.

- **`draugr classify` offers to write a missing descriptor.** With no `*.saga.yaml` in the directory, on a terminal, it asks to run `draugr init` and then asks its questions. Declining, or a run with no terminal, prints the command to run.

- **A rule over findings in the organization's policy now fails the scan that produced them.** `draugr scan` publishes to `draugr-api` servers first, waits up to `--policy-wait` (default `5m`) for their verdict on the run, then prints the report and runs the other publishers. The `POLICY` line names a verdict not received, and `--policy` makes it an error.

### Fixed

- **A `bun.lock` that no scanner read packages from is reported as an `unread-files` caveat**, including one holding a dependency on a git repository, which `trivy-fs` reads nothing from. A lockfile of any format whose content Draugr cannot recognize is reported the same way when nothing is read from it, and no longer counts its manifest as locked.

- **A file Gitleaks skips by its name is reported instead of passing.** Gitleaks does not read a file whose name contains an archive extension, such as `notes.zip.txt`. The `secrets` control gives each such file an `unread-files` caveat, `name has an archive extension`, and a repository it read nothing from gets `no files read`. Rename the file, or fail on `unread-files`.

- **A file Semgrep skipped or did not finish is a caveat instead of a pass.** Semgrep exits 0 after leaving out a file over 1 MB or abandoning a rule that timed out on one. Each such file is now an `unread-files` caveat. Exclude generated files with `ignore:`, or fail the run on `unread-files`.

- **A lockfile that holds only the project and its workspace members is no longer reported as unread.** That covers a `package-lock.json`, Yarn Berry `yarn.lock`, `Cargo.lock` or `uv.lock` for a workspace whose members depend on nothing outside it, and the `yarn.lock` Yarn Berry writes for a project with no dependencies.

- **A Terraform root module with module calls Trivy skipped is reported.** Trivy evaluates a limited number of module calls per module and exits 0 without checking the rest. The `iac` control gives the root module an `unread-files` caveat, as in `32 of 33 module calls checked; "zbad" skipped`. Split the root module, or fail the run on `unread-files`.

- **An `unread-files` caveat names its repository whenever the component scans more than one.** A component with two repositories, only one of which had an unread file, showed a bare path such as `bun.lock`, which could be in either; it now reads `acme/remote:bun.lock`.

- **Counts in messages agree with their noun.** `tools install`, `validate`, `doctor`, TLS certificate expiry and the HTML report say `1 tool` and `1 day`, not `tool(s)` and `day(s)`.

- **`draugr init --per-directory` puts each commented image entry on the component that builds it.** A Dockerfile in a sub-app gives that sub-app's component its own `images:` entry, named after it.

- **`draugr tools install` names only tools that are missing.** A tool Draugr cannot provision, such as `git`, is mentioned only when it is not on `PATH`.

- **A descriptor referencing an unset environment variable names the fix.** The error names each `${{ NAME }}` reference and says to set the variable or remove the reference.

- **A person's API token in `$DRAUGR_API_TOKEN` checks the organization's policy.** The check now goes through the descriptor's `project:` instead of the route that accepts only a pipeline's ingest token, and a project the token cannot reach is named in the error.

## [0.157.0] - 2026-10-27

### Changed

- **`draugr tools install` fetches gosec 2.30.0.** A G702 finding now names the call it reaches, as in `Command injection via taint analysis: os/exec.Command`.

- **`fix_list` returns every action in each list unless `limit` is set, and `next` says why its action leads.** The default was three per list, which could drop actions tied with the third. When the action `next` quotes, from `summarize_report` and `scan`, clears a finding on KEV or with a raised EPSS score, `next` names that finding's rule and the signal.

## [0.156.0] - 2026-10-27

### Changed

- **`fix_list` returns one list per kind of work, as `--view actions` prints them.** `lists` holds `bump`, `code`, `infrastructure`, `credential`, `wait` and `decide`, leaving out any kind with no action. Each list runs most urgent first, shows three actions by default and counts the rest. A command injection now heads the code list instead of ranking below every exploited dependency.

### Fixed

- **`fix_list` and `report.json` say why each action ranks where it does.** Each action carries `exploitation` (the KEV or EPSS signal and its CVE), `severity`, and `severityFrom` where KEV, EPSS or reachability analysis changed the scanners' rating. Within a priority band, an upgrade that clears one finding on KEV ranks above one that clears more findings, none of them on KEV.

- **Advisory and rule links in the HTML report open in a new tab.** Following one used to replace the report, losing the filters, folded sections and scroll position you had. The advisory site also no longer receives the report's address.

- **`summarize_report` and `scan` name the same first step as `fix_list`.** Their `next` instruction quotes the highest-priority action heading a `fix_list` list, such as `Upgrade jquery 1.8.3 → 3.5.0`, with where it applies and how many findings it clears.

## [0.155.1] - 2026-10-26

### Fixed

- **An image or repository somebody else publishes is in Bump a dependency when moving it can clear a finding.** 0.155.0 put every such action under Wait for a release. It is now a wait only when none of its findings has a fix published. Its row no longer shows a package's fixed version as if it were the image's target.

### Security

- **These changes fix [GHSA-23g8-j5jp-q8fw](https://github.com/draugr-dev/draugr/security/advisories/GHSA-23g8-j5jp-q8fw).** Pipelines that run untrusted changes to a descriptor with secrets in the environment should upgrade, and rotate any secret such a change could have reached.

- **The `draugr-api` publisher sends its token to `DRAUGR_API_URL` or machine-config `publish.apiUrl`.** A descriptor `url:` on another origin fails the scan, as does a `url:` with a token and no `DRAUGR_API_URL`. Set `DRAUGR_API_URL`, or list the origin in `DRAUGR_API_ORIGINS`. Tokens go only over https or loopback, cross-origin redirects are refused, and `doctor` asks the policy server only with `--policy`.

- **A descriptor's `tokenEnv` must now be the integration's own variable or one listed in `DRAUGR_TOKEN_ENVS`.** Any other name fails the scan before anything is sent. Set `DRAUGR_TOKEN_ENVS=NAME1,NAME2` in the pipeline's environment. Every dast `auth.tokenEnv` must be listed, since dast has no variable of its own.

- **`${{ VAR }}` substitutes only built-in CI metadata and the variables the pipeline lists in `DRAUGR_SAGA_ENVS`.** A descriptor or fragment, remote ones included, that names any other variable fails to load, naming it. Add the name to `DRAUGR_SAGA_ENVS` (comma-separated). The built-in names are listed in the Saga reference under Substitution.

- **An Azure publisher's `org` now sends the token only to Azure DevOps Services or the collection the pipeline names.** Any other origin is refused before anything is sent. For Azure DevOps Server outside Azure Pipelines, set `SYSTEM_TEAMFOUNDATIONCOLLECTIONURI` to the collection's URL.

## [0.155.0] - 2026-10-26

### Changed

- **The fix list is one list per kind of work.** `--view actions` now shows Bump a dependency, Change the code, Change the infrastructure, Rotate a credential, Wait for a release and Decide as separate lists, each in priority order and showing three actions by default. `--top N` limits each list, not the whole. The MCP `fix_list` tool takes `kind` to return one list.

- **The fix list gives one action per line of code.** Where it gave one per rule, an action now clears every rule that flags the line. A shell command flagged by Bandit and three Semgrep rules is one `sast` action clearing four findings, listing each rule. `results.sarif` still holds one record per finding.

- **Exploited flaws come first within each band.** `--view actions` and the MCP `fix_list` tool rank an action clearing a flaw on CISA's Known Exploited Vulnerabilities catalog first, then one clearing a flaw whose EPSS score is above the configured threshold, then by worst severity, then by findings cleared.

- **SAST findings take their severity from Semgrep's and Bandit's own ratings, so some change band on your first scan.** Semgrep uses each rule's impact and likelihood instead of reading `error` as high. Semgrep `audit` or low confidence, and Bandit low confidence, lower the severity one step. The console shows the scanner's rating under each finding, and `report.json` carries it.

- **`draugr tools install` fetches newer versions of six tools:** cosign 3.1.4, govulncheck 1.9.0, retire 6.1.0, semgrep 1.182.1, syft 1.55.0 and trivy 0.76.1. Run it again to update.

### Fixed

- **A Notary Project signature with an unexpected certificate subject is reported as `provenance-unexpected-identity`.** The provenance control previously reported that it could not run.

## [0.154.2] - 2026-10-25

### Fixed

- **`draugr version` reports the release a `go install` build came from.** A binary installed with `go install github.com/draugr-dev/draugr/cmd/draugr@v0.154.2` prints `draugr 0.154.2`, where earlier releases installed this way printed `draugr dev`. A `go build` inside a checkout still prints `dev`, now with the commit and its date filled in.

### Security

- **Release binaries are built with Go 1.26.10**, which fixes [GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809). With it, `crypto/x509` no longer trusts a certificate that chains to a compromised intermediate, and Draugr relies on that check for tool downloads, vulnerability feeds and scanned HTTPS endpoints. A binary from `go install` is built with your own toolchain, so build it with Go 1.26.10 or later.

## [0.154.1] - 2026-10-18

### Fixed

- **The MCP `fix_list` tool returns the actions `draugr scan --view actions` prints.** It now gives one action per upstream image, a separate action to review that image's licenses, and a committed credential as one to remove and rotate. It had merged these into one action per component and called the credential a code fix. `clears` counts the distinct findings the returned actions clear, as the console heading does.

## [0.154.0] - 2026-10-18

### Added

- **A scan on a terminal offers to install the scanners it is missing.** It names them and the controls they would leave unrun, then asks `Install them now with draugr tools install <tools>? [Y/n/never]`. `never` writes `output.offerInstall: false` to `~/.draugr/config.yaml`, or to the file `--config` names. The prompt appears only when stdin, stdout and stderr are all terminals, and never with `--offline`.

### Changed

- **A scan names each missing scanner and prints one command that installs them all.** Each control it blocks reads `trivy not installed`, with the `draugr tools install` command under the last control. The Go exec error and the warm-up warnings no longer print on the console. `--log-level debug`, `report.json`, the markdown report and the PR comment keep the full error.

### Fixed

- **`draugr config set`, `unset` and `init` write the file a scan reads.** With `--config` or `DRAUGR_CONFIG` set they edit that file, and `--global` beside either is refused. `config get` no longer reports boolean, number and duration keys such as `output.top` as unknown.

- **The GitHub Action and the Azure DevOps template detect `diff` support correctly.** On a current release they could report it missing. That failed the pull request that adds a first descriptor, and made `diff-view` fall back to the findings list with a warning about an older release.

## [0.153.0] - 2026-10-17

### Added

- **Remove the tools Draugr installed.** `draugr tools uninstall` takes the tools you name, or `--all`, and removes each binary from `~/.draugr/bin` with its Python or Node environment and its data, after showing a plan with the space each takes. A copy installed any other way stays. `--caches` also removes the tools' own caches, such as Trivy's and Grype's databases.

## [0.152.1] - 2026-10-17

### Fixed

- **retire.js runs on a machine where Draugr has written no data yet.** The `sca` control could fail there with `run retirejs: exit status 1`, because retire.js does not create the parents of its cache directory. Draugr creates the directory first, and a retire.js failure now names its cause, such as `ENOENT mkdir <path>`.

- **The pull request that adds a repository's first descriptor is gated like any other.** `draugr diff` accepts the head report alone and treats every finding in it as new. When the base commit has no descriptor, the GitHub Action and the GitLab and Azure DevOps templates pass only the head report, where the diff used to fail for lack of a base report. With a pinned Draugr older than this release, they warn instead.

## [0.152.0] - 2026-10-17

### Added

- **See how much of a run went to refreshing scanner data.** When refreshing takes five seconds or more and at least a quarter of the run, the header reads `15.988s · 6.2s refreshing scanner data`. `--evidence` lists each refresh of a second or more, the progress line names a refresh once it has run a second, and `report.json` records every refresh under `stats.dataRefresh`.

- **See how current each scanner's data is.** `draugr scan --evidence` and `draugr doctor` list when each Trivy, Grype, Nuclei and retire.js data source was downloaded and, where the tool records it, published. A copy the tool will not use is marked `refused as too old`. `report.json` carries the same under `scannerData`.

## [0.151.0] - 2026-10-11

### Added

- **Each action in `report.json` carries a `kind`**, the kind of work it is: `bump`, `code`, `infrastructure`, `credential`, `wait` or `decide`. A pipeline or a dashboard can split the fix list into the lists people work from.

- **A component can import a SARIF file another tool wrote**, with `components[].imports` naming the control and the file. Its findings are ranked by the component's exposure and criticality and judged by the same gate. A file written for another commit stops the run, and one that states no commit is listed as an `unbound-imports` caveat.

### Changed

- **The Caveats block names each caveat by the kind `config.gate.failOnCaveats` takes**, such as `unread-files` or `not-checked`, and its heading names that setting, so a kind copied from a row into it makes that caveat fail the run.

- **Fix First names the lowest release that fixes a finding** when the advisory lists one fix per release line. `flask 2.0.1 → 2.3.2 +1`, where `+1` counted a second fixed release, now reads `flask 2.0.1 → 2.2.5`, and the compact view and the HTML report name the same release.

- **Fix First names the package on every dependency finding.** A row that read `fix upgrade to 3.0.18-1~deb12u2` now reads `libssl3 3.0.14-1~deb12u2 → 3.0.18-1~deb12u2`, and one with no release reads `openssl 3.0.14 · fix no upgrade published`. `--view compact` reads `libssl3 → 3.0.18-1~deb12u2`, and the same CVE in two packages of an image prints as two rows that name different packages.

- **Breaking: `draugr validate` refuses a publisher field its kind does not read.** It refuses `dir` on `github`, a report format the kind does not deliver, such as `html` on `github`, and a `file` publisher with no `dir`. Remove the field or add the `dir`; the descriptor reference lists the fields each kind reads under **Publisher fields**.

### Fixed

- **The `github` publisher dismisses the code scanning alert of every finding accepted in Draugr.** It dismisses the alert as won't fix, with the reason and who accepted it in the comment, because code scanning ignores SARIF suppressions and these alerts stayed open. An alert Draugr dismissed reopens when its finding is no longer accepted, and one a person dismissed is left alone.

- **`draugr scan --help` and the CLI reference list `unbound-imports`** among the kinds of caveat `--fail-on-caveats` takes.

- **An editor using the Saga schema accepts the publisher values `draugr validate` accepts**: a numeric GitLab project id in `repo`, and numbers in `commit`, `project` and a host's `auth.header`. It flags a field on a kind that does not read it, the same field `draugr validate` refuses.

- **A run narrowed with `--controls` or `--components` no longer lists an exclusion or a VEX statement as unmatched when its findings were in the part that did not run.** A narrowed run checks no exclusion rule, and checks a VEX statement only when everything it could match was scanned. Run without those flags to check all of them.

- **A statement from `config.vexSources` that matched a finding in one component is no longer listed as unmatched under the other components.**

## [0.150.0] - 2026-10-07

### Added

- **A descriptor can make chosen kinds of caveat fail the run**, by listing them in `config.gate.failOnCaveats`. A listed caveat is marked `✗` under **Caveats** and its component reads `ERROR`, as for a target no scanner reached, so `--allow-scan-errors` accepts it. `--fail-on-caveats` sets the list for one run, and `draugr doctor` fails on `not-checked` when the list names it.

### Fixed

- **A flag typed on `draugr scan` now overrides `draugr.config.yaml`.** `--view`, `--top` and `--evidence` lost to a value set under `output:`, so `view: compact` there won over `--view actions` on the command line.

## [0.149.1] - 2026-10-06

### Fixed

- **When several components share one Go module, each gets govulncheck's verdict for its own code.** A vulnerable function that only a restricted component calls now reads `unreachable` on a public one, instead of `reachable` or `unknown`, which ranked the public component by a call it never makes.

## [0.149.0] - 2026-10-06

### Added

- **`draugr scan` and `draugr doctor` check a descriptor against the organization's policy** on the `draugr-api` server it publishes to, before any scanner starts. A broken rule in force refuses the run or fails its gate. `doctor` lists every rule that applies, and `--policy` makes a check that could not run an error.

### Fixed

- **The `summarize_report` MCP tool no longer says `report.json` holds no findings**; it describes the file as the verdict and the fix list, with each finding named by its fingerprint.

## [0.148.0] - 2026-10-05

### Added

- **`report.json` actions say how far past the policy a step goes**, as `beyond`, and which ecosystem's rules order the package's versions, as `versioning`.

## [0.147.0] - 2026-10-05

### Added

- **`report.json` carries the fix list as `actions[]`**, each with a stable `id`, its control, priority, count and component, every location marked `manifest`, `lockfile`, `vendored`, `image` or `file`, and the fingerprints of the findings it clears. Each result in `results.sarif` carries the same `fingerprint`. A dependency action adds its ecosystem, package, installed version and target.

- **MCP `fix_list` returns each action with its dependency, versions and locations**, the fields `report.json` carries, without the fingerprints of its findings.

- **`config.fixes.upgrade` caps the version step an upgrade action proposes** at `patch`, `minor` or `major`, per project or per component. Findings that only a larger step clears get a second action, labeled `major · beyond policy minor` and listed beside the first. The gate still counts every finding.

### Changed

- **Each dependency gets one fix-list row per component and installed version.** A row names its component when the list spans several, marks a library copied into the tree as `vendored`, and names each location's repository when there are several. With `children: actions`, the first run on this release replaces each dependency's child issue with one per component and version.

- **The `draugr-api` publisher sends `report.json` as compact JSON**, a fifth smaller than the indented file a run writes to disk.

### Fixed

- **A coverage note under Measured against names the component it is about** when a run has more than one, such as `coverage: web: no go.mod found`, and `report.json` carries it as the provenance entry's `component`.

- **A secret found in history no longer carries the commit's author name, email, date or message** into `results.sarif` or a cache entry. The finding keeps the commit it was found at.

- **A failed retire.js run is reported by retire.js's own error**, such as a failed advisory download with its URL and cause, at scan time and at prewarm, where the message had been `exit status 1` alone.

## [0.146.0] - 2026-10-05

### Changed

- **With no descriptor in the directory, `draugr tools install` installs the zero-config scanners `draugr scan` runs there**, where it had refused. With several descriptors it names them and the `--saga` that picks one.

### Fixed

- **`draugr scan` and `draugr classify` given a path that does not exist say so.**

- **A control with no findings shows `no findings`** in the console's CONTROLS block, where it could read `no priorities set`.

- **A repository `url` naming a directory inside a checkout is scanned** as the checkout, scoped to that directory, which covers `draugr scan services/payments`, `url: services/payments` and the `url: .` that `draugr init` writes in a subdirectory.

- **`draugr scan --help` shows `--no-gate` as a switch**, where it had printed `--no-gate draugr diff` as though the flag took a value.

- **A Go scanner that crashes is reported by its reason and signal**, such as `crashed: fatal error: fault (SIGBUS: bus error)`, rather than by a memory address.

- **A kube-bench run that reports no controls fails the kubernetes control with an error**, where it had passed with nothing checked.

- **The error for a missing semgrep, retire or govulncheck suggests `draugr tools install`, which fetches all three**, where it had said the command does not fetch them.

- **When a run has no findings and a control failed, the report points at that control's ERROR row** in the console, Markdown and HTML, instead of at errors "above".

- **A local directory that no git repository holds is reported as `not a git repository`**, with `git init` and a commit as the fix, where the errors block had shown `fatal`.

- **The HTML and Markdown reports mark a component ERROR when one of its targets was not read**, as the console does, where a component that passed on the rest had read PASS.

- **When Prowler's log names no permission for a denial, the Caveats reason reads `denied a permission Prowler's log does not name`**, where it had been a broken sentence.

- **A scanner answer with nothing readable in it is an error, not a clean result.** That covers a Nuclei line that is not a finding, gosec or govulncheck printing nothing over Go modules, a Prowler run with no result for any check, and a VirusTotal response with no analysis.

- **The `--top 0` hint under a cut list says how many were listed**, `not the first three` after `--top 3`, where it always said ten.

## [0.145.0] - 2026-10-04

### Added

- **The `cloud` control checks a live Google Cloud project against the CIS benchmark**, through Prowler, which you install. Declare the account once under `accounts:`, with `provider: gcp` and its `project`, and name it from a component's `cloud:` entry, optionally narrowed to `regions`. A service the credentials cannot read is listed under Caveats with the denied permission, never as a pass.

- **`draugr doctor` checks that the credentials in the environment can read each declared cloud account.**

- **`report.json` lists every check a scan could not evaluate** under `unreadChecks[]`, by component and service, with the reason.

### Fixed

- **A scan answered from `--cache-dir` ranks each finding by its score**, as a fresh scan does. A cached finding had fallen back to its SARIF level, so a critical scored 9.5 read as high and could drop a priority band.

- **`draugr doctor` reports the version of the `prowler` it found**, where its tools table had shown `-`.

- **A scanner written in Python that crashes is reported by the exception that ended it**, such as `PermissionError: [Errno 13] Permission denied`, rather than by the first line of its traceback.

- **A repository that two components share and Draugr cannot read is named once under Errors**, and its control no longer repeats it with a count of the jobs that tried.

- **A missing tool's error and the closing line of `draugr doctor`'s inventory say whether `draugr tools install` fetches the tool**, where the error had called it one Draugr does not distribute and the inventory promised to fetch every missing tool.

## [0.144.0] - 2026-10-03

### Added

- **`report.json` lists each target the run planned**, under `targets[]`: its kind, the address `draugr doctor` uses, whether it was reached, failed or skipped, the scanner's message, and the components that declare it. A pipeline can name the repository, image, host or cluster that stopped a scan without parsing scanner text.

- **`draugr doctor` checks that each Kubernetes cluster under `clusters:` answers**, through the kubeconfig context the cluster names, or the current context when it names none.

### Changed

- **Each Kubernetes cluster is declared once, under a top-level `clusters:`, and components refer to it by name** with `kubernetes: [{cluster: <name>}]`. A `kubernetes:` entry written for 0.143 is refused, with a message naming where each field moved. An entry's `ref` becomes `cluster:`, and `operatedBy`, `context`, `benchmark` and `version` belong to the cluster. Only a whole-cluster component runs the cluster-wide checks.

- **What makes a run cover less without failing it is one Caveats block**, shown in every view. It lists a declared surface no enabled control checks, a scanner that cannot honor a component's scope, and a dependency file no scanner read, and it replaces the Not checked, Not measured and Unread sections.

- **A target no scanner could read is named once, under Errors**, with the components it leaves unscanned and the scanner's reason in a few words, rather than as the scanner's message under each control that tried. Every such component reads `ERROR`. Under `--allow-scan-errors` the verdict line carries `partial` and the number of targets not reached.

- **An upgrade names one version to move to, even where its advisories disagree.** It is the lowest release that clears every finding the upgrade counts, ordered by the package's own ecosystem, such as Debian's revisions or PEP 440, so jquery 1.8.3, whose advisories name nine releases, gets one. JSON output and MCP carry it as `target`.

## [0.143.1] - 2026-10-02

### Fixed

- **The JSON report names the Draugr version and commit wherever it goes**: on stdout with `--format json` and through every publisher, including `draugr-api`, as well as in the file `-o` writes. A platform that requires them accepts the run.

## [0.143.0] - 2026-10-02

### Changed

- **The `infrastructure` control is now `kubernetes`, and a component lists its clusters under `kubernetes:`**, the same entries without `kind`. `infrastructure:` on a component, `config.controls.infrastructure` and `--controls infrastructure` are refused, each with an error naming the new spelling.

## [0.142.2] - 2026-10-01

### Fixed

- **`draugr diff` reports a finding that changed component as moved**, rather than as fixed under the old component and new under the next. Splitting or renaming a component no longer fails a gate on new findings, and the diff lists each old and new component pair with the moved findings whose priority changed in the move.

- **A fragment that sets a component's `controls` is refused**, naming the file and the component. A component's `controls` are set in the descriptor, where `validate --resolved` and the scan both read them.

- **`draugr scan --format json` and `--format sarif` print one parseable document when a component cannot reach the gate's band.** The notice naming that component goes to stderr with the other notices.

- **gosec and govulncheck analyze a component whose `paths` hold part of a Go module.** Components in one module share a whole-module analysis, and each finding goes to the component whose `paths` hold its file. A finding in code that no component's `paths` hold goes to every component whose `paths` include the module's `go.mod`.

## [0.142.1] - 2026-10-01

### Fixed

- **Each finding in an issue names the version that fixes it, whichever scanner reported it,** as `jinja2 2.10 → 2.10.1`. A sub-issue's first line names a fixed version only when its action has one, rather than listing every package version an image update fixes.

## [0.142.0] - 2026-10-01

### Added

- **A GitLab issue that stays open while the gate fails.** The `gitlab-issue` publisher takes the same `select`, `split`, `minPriority`, `label` and `labelBy` as `github-issue`, and creates each issue confidential, visible to project members only, unless `item.confidential: false` is set. `item.type` sets `issue`, `incident` or `task`. The token needs the Planner role, or Reporter for an incident; `CI_JOB_TOKEN` cannot write issues.

- **An Azure Boards work item that stays open while the gate fails.** The `azure-work-item` publisher takes the same `select`, `split`, `minPriority`, `label` and `labelBy` as `github-issue`. `item` sets tags, the assignee, the area and iteration paths, the priority, the type and other fields by reference name. A work item closes to its type's Completed state.

- **An issue per fix under the issue the gate opens.** With `children: actions`, the `github-issue`, `gitlab-issue` and `azure-work-item` publishers open a child item for each action, titled with its priority, and `children: controls` opens one per control. `maxChildren` caps how many stay open; the parent lists the rest. A child closes when its action leaves the report.

## [0.141.0] - 2026-09-29

### Added

- **A `github-issue` publisher labels each issue with the highest priority among its findings**, such as `draugr:priority:P1`. The entry's `labelBy` adds labels for the control, the exposure, the criticality and an incomplete scan. Every run adds the labels that apply and removes the ones that no longer do.

### Changed

- **A new GitHub issue is titled by what tells it apart, then the project**, such as `sca fails the Draugr gate · team=payments · shop`. Issues already open keep their titles.

### Fixed

- **The Action's diff mode works on a self-hosted runner that keeps its checkout between jobs.** It clears a stale worktree record left by a canceled job instead of failing with `is a missing but already registered worktree`.

## [0.140.0] - 2026-09-29

### Added

- **A GitHub issue that stays open while the gate fails.** The `github-issue` publisher opens an issue on a failing default-branch run, rewrites it when the findings change, and closes it with a comment when the gate passes. `select` and `split` give each team its own issues, and `minPriority` keeps lower bands out of them. The workflow needs `issues: write`.

### Changed

- **Each row in `--view actions` and the HTML report starts with a verb.** A row that stands for a rule reads `Fix missing-user`, `Remove and rotate private-key`, or `Review ssl-issuer` when the finding reports information, with the scanner's description beneath. Licenses in an image somebody else builds become one review of that image, separate from the update.

### Fixed

- **The GitHub Action runs on a self-hosted runner without the `gh` CLI.** It downloads the Draugr release with `curl` and still verifies the signed checksums. It had used `gh`, which only GitHub's own runner images carry, and stopped at `gh: command not found` without it.

- **The MCP server's fix list counts a flaw two scanners report once**, as the console does. Actions for a library found by both Trivy and Retire.js no longer clear more findings than the scan contains.

## [0.139.0] - 2026-09-28

### Changed

- **`draugr diff` counts every finding in `head` by band, one strip per state.** Accepted and unaccepted findings each get a strip beside new and unchanged, and findings suppressed in both `base` and `head` get one labeled **still accepted**, so the risk a branch carries under exclusions stays visible on a passing diff.

### Fixed

- **`draugr diff` counts every finding of a rule in a file**, not one per rule, file and message. A change that adds a second instance of a finding the file already has now reports it as new, and `--fail-on-new` fails on it. Removing one of the two reports it as fixed.

- **gosec findings now match gosec's own severity ratings.** MEDIUM rules, among them G204, G304 and G306, are medium instead of high and rank one band lower, so a gate at `P1` no longer blocks on them. ([#1320](https://github.com/draugr-dev/draugr/issues/1320))

## [0.138.0] - 2026-09-28

### Changed

- **The HTML report opens in tabs, starting on Findings**, with the verdict and the tab row pinned while a long list scrolls. Each list shows 25, 50 or 100 rows at a time and narrows by priority, fix, severity, component, control and scanner, with a count of what matches. Clicking an action's finding count lists the findings it clears.

## [0.137.0] - 2026-09-28

### Added

- **A real HTML report to read before installing.** Every release attaches its scan of the [demo sandbox](https://github.com/draugr-dev/draugr-demo) as `draugr-demo-report.html`, and [draugr.dev/demo/cli/report](https://draugr.dev/demo/cli/report/) serves the newest.

### Fixed

- `draugr doctor` shows the commit an annotated tag points to for a remote repository, instead of the hash of the tag object. A scan of that tag now shares cached results with a scan naming the same commit by branch or by hash.

## [0.136.0] - 2026-09-27

### Added

- `draugr doctor saga.yaml` checks each target the scan would read from this machine: each repository revision resolves, each `paths:` entry is committed at it, each image is in the local Docker daemon or readable from its registry, and each host accepts a connection. A failed check exits non-zero. `--offline` skips the checks that need the network.

### Changed

- `draugr doctor` lists network use per control under `draugr scan`: each host a scanner fetches reference data from, and each third party a scanner tells about a target, such as `threats  urlhaus-api.abuse.ch  learns each host's name`. Given a descriptor, it lists only the scanners that scan runs. The `HOSTS` section is folded into this list.

- A component label's value written unquoted, such as `tier: 1` or `pci: true`, is accepted and kept as its literal text, where `draugr validate` refused it before. The published schema now accepts a boolean in any free-form field, and an integer or a boolean as the `project`, as `draugr validate` does.

## [0.135.1] - 2026-09-26

### Fixed

- A license finding names the setting that listed its license, such as `components["api"].controls.licenses.deny`, rather than always naming `config.controls.licenses.deny`. A license listed by several settings names each of them.

- A relative `semgrep.config` path now resolves against the directory Draugr runs in, as `gitleaks.config` does and the reference states. Semgrep had been resolving it inside each checkout, so a component scoped by `paths` failed with `exit status 7`.

- A scan through `draugr mcp` now applies `config.exploitability` and `config.dependencyHealth`, as `draugr scan` does, and reports the feeds it consulted. KEV and EPSS come from the feed cache only, and a missing feed fails the call with the `draugr feeds update` command that fetches it. Dependency health asks for approval under `--scan=effects`, because it sends package URLs to api.deps.dev.

- `draugr init` quotes a project name, component name or path that YAML would read as a number, a boolean or null, such as a directory named `2024`, so the descriptor it writes passes the published schema as well as `draugr validate`. This covers `--per-directory` and `--fragment`.

- An editor using the published schema no longer flags an unquoted number in a free-form field, such as `version: 1.10` or a component named `2024`. `draugr validate` already accepted these and keeps the value as written.

- The `summarize_report` MCP tool's description no longer offers `report.json`, a file the tool refuses because it holds the verdict and no findings.

- `iac` lists a Terraform file under **Unread** when Trivy could not load a module it calls, with the module names as the reason. Such a module's resources were never checked, and the scan still passed. `--offline` now stops Trivy downloading modules from a registry or git host.

## [0.135.0] - 2026-09-25

### Added

- **Draugr installs in Claude Code as a plugin.** `/plugin marketplace add draugr-dev/draugr` then `/plugin install draugr@draugr` registers the Draugr MCP server. When `draugr` is not on `PATH`, the session opens with the command that installs it.

- **An assistant can check the feed cache over MCP.** The `feeds_status` tool reports whether each feed is cached, when it was fetched, its size, digest and staleness, and returns the `draugr feeds update` command for any missing or stale feed without fetching anything itself.

- **An AI assistant can propose a descriptor for a project that has none.** The MCP tool `propose_saga` returns the `draugr.saga.yaml` that `draugr init` would write, one component per directory with `perDirectory`, and writes nothing. When the directory already holds a descriptor, the output names it.

- **An assistant can say why a finding ranks where it does, and who accepted the ones it does not rank.** MCP findings carry their exploitability escalation, reachability verdict and the other scanners that found them. Accepted findings come back in their own list, with who decided, why and until when. Each result names a next step, and stale KEV or EPSS copies are marked, in `results.sarif` too.

- **A finding a scanner excluded on its own now stays in the report, suppressed.** A `gitleaks:allow` comment, a Grype `ignore:` rule and a `.trivyignore` line covering a license or an IaC check are counted under `scanner exclusions`, with `origin: tool` or `origin: scanner`, the file, and the reason where one was given.

### Changed

- **A file at the repository root is scanned only by a component whose `paths` names it.** Components sharing a repository no longer each report the findings in a root lockfile, `Dockerfile` or committed secret. A component built from the root module names its files, as in `paths: [services/web, go.mod, go.sum]`. Scanner configuration such as `.trivyignore` stays in every scoped checkout.

- **Band counts read count first, as `13 P1`, in `draugr scan`, `draugr diff` and the HTML report**, the order the pull-request comment uses. `draugr diff` states its gate above the list of changes, in the terminal and in the pull-request comment, so a long list cannot push it out of view.

- **`draugr diff` counts the unchanged findings by band**, so a passing diff still shows the P1s the change inherited. The terminal and the pull-request comment both draw an `unchanged` strip under the `new` one, leaving out findings suppressed in both scans.

- **A key with no value is refused.** `config:` on its own line, `release: null`, `release: ~` and a bare `-` in a list fail validation with the line named, as they already did in your editor. Delete the key or give it a value.

- **`draugr mcp` offers the `scan` tool by default, and asks first only when a scan does more than read.** The new default, `--scan=effects`, asks when a scanner probes a live host, sends data to a third party, changes something or needs elevated access, or when a publisher delivers off this machine. `--scan=off` restores the previous default.

### Fixed

- **A gitleaks history scan stays inside each component's `paths` and `ignore`.** Components sharing a repository no longer report the secrets committed under each other's directories; a history finding belongs to the component whose paths held the file when the secret was committed.

- **An MCP scan of `tls` or `headers` asks for approval** before it contacts a host, as a `dast` scan already did. Both scanners now declare the `network` effect, so `draugr controls` and the report record the traffic they send to the endpoint.

- **Components scoped to different `paths` of one repository each get their own Mend project.** Their uploads shared one project and replaced each other's inventory, so both reported whichever finished last. A scoped component's project name now ends in its paths and an 8-character hash, which starts a new project in Mend; an unscoped repository keeps its project.

- **`draugr controls` gives the right way to enable each opt-in scanner.** The footer now writes the `config.controls.` prefix, and marks `govulncheck` as a reachability analyzer enabled through `config.reachability.analyzers`, which is the only key the descriptor accepts for it.

- **The dast MEASURED AGAINST line states each fact once.** `endpoint` shows the URL alone, and the spec, the methods and the authentication appear only in their own fields, in the console, the reports and `results.sarif`.

- **`draugr diff`, `draugr explain` and the MCP report tools refuse a file that is not SARIF.** Given `report.json`, they used to read it as a scan with no findings, so a diff printed "Nothing changed" and a summary listed nothing to fix. They now stop and name `results.sarif`, which holds the findings.

- **`draugr init --per-directory` keeps a JavaScript workspace member with its workspace root.** A directory named by the root `package.json` `workspaces` field or by `pnpm-workspace.yaml` is resolved by the root lockfile and gets no component of its own.

- **`draugr init` proposes gosec and govulncheck for a Go module that requires nothing.** A `go.mod` with no `require` block is enough, and `--per-directory` writes a component for such a module.

- **`draugr init` reaches `requirements-dev.txt` and every other requirements file Trivy does not open by name.** It writes `sca.trivyFs.filePatterns` for them, naming the files behind the patterns.

- **Each component and each Go module gets its own reachability verdict.** Two components sharing a repository no longer receive each other's verdict and call path for the same dependency. A module whose packages sit below its root, under `cmd/` for example, keeps its verdict on its own `go.mod` instead of the root one.

- **`gosec` `include` and `exclude` leave the other rules out of the report.** A rule outside the selection was listed as a finding the scanner had suppressed, with the justification "Globally suppressed.". It is no longer reported, because the descriptor said the rule does not apply to that code.

- **Grype image findings name the package.** Each finding carries its package, version, fixing version and purl, so an image scanned by both Trivy and Grype reports one finding with the other scanner listed under it. The same flaw in two images of one component stays two findings.

- **`summarize_report` and `scan` count a flaw two scanners reported once**, as the gate does, and name the second scanner on it.

- **Messages name `config.controls`.** The license policy reasons, the "no controls ran" error and the MCP hints give the current key rather than the deprecated `config.controllers`.

- **Components scoped to a nested path are cached.** A component whose `paths:` name a directory below the repository root, such as `services/api`, was re-scanned on every run because its cache entry was never written. A cache write that fails now logs a warning naming the control and the cause.

- **`--offline` stops Semgrep fetching a rule pack.** With `config.controls.sast.semgrep.config` unset or naming a registry ruleset or URL, the `sast` control reports that it cannot run offline and names the setting, instead of reaching `semgrep.dev`. A rules file or directory on disk runs as before.

- **A vulnerability both govulncheck and the manifest scanner find is reported once, whichever job finishes first.** When govulncheck finished first, both findings were kept, so one vulnerability appeared twice under two identifiers.

- **`results.sarif` and `report.json` mark a finding from the commit history.** A gitleaks finding from `history: true` carries `historical: true`, so a consumer of either file can tell a secret in an old commit, at a path the checkout may no longer have, from a secret in the tree.

- **A license a scanner block denies stays denied when the `licenses` control sets its own list.** A `deny` or `warn` under `trivyLicense` or `mendLicenses` was replaced by the control-level list instead of adding to it.

- **Components scoped to different `paths` of one repository each get their own SBOM**, and a `paths` entry the repository does not hold is refused with the entry named. An edit to `.trivyignore` or another root file a scoped checkout holds now invalidates that component's cached result.

- **The same scan writes the same SARIF file, whichever job finishes first.** A license rule now describes only the license, and each result's message states whether its component's policy denied or flagged it.

- **`trivyConfig.checks` runs without `namespaces`.** Draugr derives the namespaces from each check's `package` line, so a custom Rego check fires with `checks` alone. `draugr validate` prints the derived list and refuses a check with no `package` line or a path holding no `.rego` file.

- **License findings from `trivyLicense.full: true` name the file.** A license found in a file such as `LICENSE` opens with the file's path instead of a blank package name, and a package's license finding in `package-lock.json` points at that package's `node_modules/` entry.

- **With gitleaks `history: true`, a secret still in the tree is reported and counted once.** The history copy of a secret with the same rule, path and value as a tree finding is dropped, and the tree finding is kept. A secret at another path, or an older value replaced in place, is still reported from history.

## [0.134.0] - 2026-09-25

### Added

- **A server that needs a newer Draugr says which version, and the scan says how to get it.** When a `draugr-api` server refuses a run as too old, the error names the version it needs, the version you ran, and `draugr self-update`, instead of the server's error code.

- **`draugr init` reads the tree and enables what it finds.** Copied JavaScript enables retire.js, a `setup.py` or `pdm.lock` enables Grype, Go enables gosec and govulncheck reachability, and an OpenAPI document adds a commented host. Each line's comment names the files behind it; unread dependency files are listed. `--per-directory` writes a component per directory holding a dependency file.

### Changed

- **`release.version` is optional.** A Saga that names its project and its components is complete, and `draugr init` no longer writes a placeholder `0.0.0`. A version, where one is given, still labels every report and the VEX product identifier.

### Fixed

- **A `bun.lockb` or a conda `environment.yml` appears under Unread with the reason `no packages read`.** Both were counted as checked, though no scanner checks the packages in either.

- **The `github` and `draugr-api` publisher errors no longer point at `config.reports`.** A missing report named the removed key as the place to add it, and a descriptor that followed the advice was refused.

## [0.133.0] - 2026-09-25

### Added

- **A scan names the dependency files it did not read.** A `pyproject.toml` or `package.json` with no lockfile, a requirements file with no pinned versions, or a file the scanners passed over is listed under **Unread** with the reason, one line per component, and in `report.json` under `dependencyFiles`. Covers `sca` and `licenses`. ([#1202](https://github.com/draugr-dev/draugr/issues/1202))

- **govulncheck runs on an air-gapped runner.** `draugr feeds update govulndb` downloads the Go vulnerability database into `~/.draugr/feeds`, and a scan passes it to govulncheck once its age is within `config.exploitability.maxAge` and its index lists modules. A refused copy is never read. Online, the scan queries `vuln.go.dev` and warns; with `--offline`, the control reports an error.

- **`trivyFs` options for dependencies Trivy skips by default.** `filePatterns` adds files such as `requirements-dev.txt`, `includeDevDeps` reports development dependencies for npm, Yarn and Gradle, and `detectionPriority: comprehensive` reads a range such as `flask>=0.12` as its minimum version.

### Fixed

- **A dependency finding names its package's own line in the lockfile.** It named the first line mentioning the package, which could be a comment such as `# via flask`, a parent's dependency list, or a longer name like `rack-test`. It now takes the line Trivy's parser records, and otherwise searches for the whole name outside comments.

- **An offline scan no longer asks Maven Central about a `pom.xml`.** With `--offline`, Draugr now passes Trivy `--offline-scan`, so it reads the dependencies the pom declares without resolving them over the network.

- **`draugr init` writes `controls:`.** It wrote `controllers:`, the older name for the same key, which still loads.

- **Every example in the guides and the descriptor reference is one the CLI accepts.** Code scanning, Azure Pipelines, the `draugr-api` reference and the reports guide showed `config.reports`, which the CLI refuses; each now names its reports on the publisher, or leaves them out where the destination renders its own.

- **gosec and govulncheck analyze every Go module in a repository.** gosec ran once from the root, so a module below it was never analyzed and `sast` passed. It now runs per module. Each govulncheck verdict is located at its own module's `go.mod`, so a module that only requires a dependency is no longer marked reachable by another that calls it.

- **Semgrep rules from a local `config` keep the id their file declares.** Semgrep prefixed each id with the rules file's directory, so the same rule had a different id on every machine and an exclusion or `draugr diff` baseline written on one missed on another.

- **The `iac` control runs with `--offline`.** Draugr passed `trivy config` the vulnerability database's `--skip-db-update`, which it refuses, so every offline run reported `iac` as an error. It now passes `--skip-check-update`, and Trivy evaluates the checks built into the pinned release.

## [0.132.0] - 2026-09-24

### Added

- **A run records who its CI system reports as having started the pipeline and who wrote the commit**, each as a handle and the platform's stable id. Email addresses are recorded only with `config.ci.recordEmail`. ([#1167](https://github.com/draugr-dev/draugr/issues/1167))

### Changed

- **A repository has one name however it was cloned.** `https://…/api`, `https://…/api.git` and `git@…:api.git` are now one repository in reports and in `draugr diff`, as are the HTTPS, SSH and `visualstudio.com` forms of an Azure DevOps repository. Moving CI to a deploy key no longer reports every finding as new and every old one as fixed.

- **Breaking: every value a descriptor picks from a list is lowercase.** `hosts[].type`, `spec.methods` and `infrastructure.kind` refuse `API`, `GET` and `Kubernetes`, and the error names the spelling to write. A label value must be a string, so YAML's `tier: 1` is written `tier: "1"`.

### Fixed

- **`hosts[].type` is validated.** `type: apii` is refused rather than scanned with the browser checks. An editor flags a duration or an image digest in the wrong form, such as `maxAge: 1d`, as `draugr validate` does.

- **`report.json` written with `-o` records what produced the run.** It carries the descriptor, the CI job and the exploitability data the run was ranked against.

- **`draugr validate` refuses a provenance `unmatched` value other than `observe`, `warn` or `fail`.** The schema also refuses an unknown key inside a signer and a `vexSources[].url` that is not http(s), so an editor flags them before a run.

## [0.131.1] - 2026-09-23

### Fixed

- **A finding from the CSP page check names the origin within the width a terminal shows.** Each message opens `CSP blocks` rather than `Content-Security-Policy blocks`, so the default console view reads `CSP blocks script from https://cdn.example.com` instead of stopping before the origin.

## [0.131.0] - 2026-09-23

### Added

- **A finding your scanner excluded by its own configuration is reported, marked, with the file the rule was written in.** A `.trivyignore` line removed the finding from the report entirely, which left an exclusion somebody made looking exactly like a finding nobody ever had. Reported alongside the two Draugr already carried, under `scanner exclusions` and never under `config.exclude`, because nobody signed it and it was not written where the descriptor's reviewers look. Trivy older than 0.53.0 cannot list what it excluded and scans as before.

- **A report says which of two kinds a scanner's own exclusion was: `origin: tool` for a directive in the scanned file such as a `#nosec`, and `origin: scanner` for the scanner's own configuration such as a `.trivyignore` line.** They send you to different people, whoever committed the line or whoever owns that file, and both were reported as the first. Read from SARIF's own `kind` rather than guessed at.

- **A suppression carries the file it was written in through SARIF as well as through `report.json`, so a consumer reading the SARIF can still say which file authorized each exclusion when a descriptor is split across several.**

- **A finding in the HTML report opens to its full message.** A row with a shortened message is marked `more`; clicking anywhere on it, or pressing Enter on it, shows everything the scanner said in its place. It works without JavaScript, the report's search matches the whole message, and printing includes every message in full.

- **The `headers` control checks a Content-Security-Policy against the page it protects.** For a browser host, Draugr reads the HTML the server returns and reports what the policy refuses on it: inline scripts, inline event handlers, inline styles, and scripts, stylesheets, images or fonts from origins the policy does not list. Each finding names the origins and the directive to add them to. A `Content-Security-Policy-Report-Only` policy is checked for what enforcing it would refuse. These findings are notes and never fail a security gate. Where the policy allows `'unsafe-inline'`, the finding now lists what on the page depends on it, or states that nothing does. ([#251](https://github.com/draugr-dev/draugr/issues/251))

### Changed

- **A repository is named the same way wherever a report names one: the forge kept, the scheme and any `.git` suffix dropped.** The row saying what was scanned dropped the forge, on the argument that every row carries the same one, which is false for the descriptor this block exists for, one reading from a forge and from a vendor's mirror had two rows differing only where the name had been cut. A checkout with no git remote says so beside the revision, rather than leaving a relative path to be read as a repository's name.

- **`config.exclude` counts the files an exclusion came from once there are more than four of them, rather than naming every one.** How many files a descriptor is split across is your decision, so the named list had no end, and the line grew with it.

- **Every hash a report prints says what kind it is.** The evidence block printed a commit, the digest of a descriptor file and the digest of the merged document, three different questions answered in the same eight characters of hex with only one of them named. A repository row reads `commit 1ca53fda`, a descriptor file reads `digest 3b0afb46b138`, and a fragment pinned to another repository reads `commit d6a7fb0a3f4b`.

- **License findings state the obligation and stop.** A restricted license says what distributing it obliges you to do and that running it as a hosted service usually does not; an unidentified one says to read its terms before shipping it.

- **The accepted section counts the scanner's own exclusions on one line named `scanner exclusions`, where it said `source directives` and counted only one of the two kinds.** Every row there now reads the same way, a name and a count, and the reference explains what the name covers.

- **The evidence block says where each scanner came from and nothing else.** The row for a scanner Draugr did not install carried two clauses and a command, in a column where every other value is a fact about the run, and wrapped onto a second line to do it. It reads `semgrep 1.169.0 · found on PATH; Draugr can install a pinned build`, and `TRY` offers the command, which is where a scan puts the things to run next.

### Fixed

- **A finding excluded by a descriptor rule that named nobody was reported as one the scanner suppressed on its own.** A report says where each suppression came from, so a reader knows who to ask about it, and the three answers are different people: the descriptor's owner, the component's supplier, or whoever committed the line. The rule's origin is written into the report now rather than inferred from whether it carried a name, so a rule that recorded a reason and no signature is still a decision somebody made in the descriptor.

- **A finding's fix now says what to do about it for the control that found it.** Every finding not about a package was told to change the code, including a signature from an unexpected identity, a missing server header and a host on a blocklist, none of which has code to change. A leaked secret now says to rotate the credential, because removing it from the code leaves it in history and still valid; a provenance finding says to find out what signed the image, to sign it in the build, or to declare a signer, depending on which of the three it is.

- **A Go finding excluded with a `#nosec` comment is reported, marked, with the reason after the `--`.** gosec removes such a result from its output unless asked to keep it, and Draugr was not asking, so the finding did not reach the report at all: it read as a finding nobody had ever made, and the question asked of an exclusion later, who decided this was acceptable, had nothing to answer from. Runs on Go code may report more findings than the last one, all of them already accepted by somebody and none of them counted against the gate.

- **The `dast` control and `draugr doctor` no longer report that Nuclei has no templates when the templates are on disk.** Nuclei reads the version of its template set from its own config, so a set copied or restored without that config reported a blank version, which Draugr read as no set: the control refused to run, and `doctor` said to download templates that were already there. A set whose version cannot be read is now used, and the scan says it is scanning a set of unknown age.

- **Two scans of one descriptor list their repositories in the same order.** The order was the order the scanner jobs finished in, and those run concurrently, so the same run looked like a different one to anything comparing two reports as text. Measured over eight runs of a two-repository descriptor: three orderings before, one after.

## [0.130.0] - 2026-09-22

### Changed

`draugr tools install` with no arguments installs what the descriptor in that directory needs, and says which descriptor it read. It installed every tool Draugr can provision, which for a small service is a dozen binaries where three would run, and each one is something to trust and keep patched. `--all` still installs everything and is now the only way to; a directory with no descriptor is told to run `draugr init`, name tools, or pass `--all`, rather than being given the dozen.

### Fixed

The install script, the README quickstart and the install guide now show the same first five minutes, and one that does not fetch nine scanners this project will never run. The script told you to run draugr init and then draugr tools install, which ignores the descriptor init had just written, and described that as provisioning the scanners your controls need.

The README counted its own controls above the table listing them. A count of what is already on the page tells a reader what they can see, and goes wrong the day the list grows.

## [0.129.0] - 2026-09-21

### Added

`draugr survey provenance` reads the signature on each image your descriptor declares and writes the `signers:` that would accept it. Writing one by hand means already knowing the identity a build signs with, and a job calling a reusable workflow is signed as that workflow's repository rather than as the caller, so the obvious value is the wrong one and it fails later as a mismatch rather than as a syntax error. It writes the exact identity and the exact image, never a pattern, and says which image each signer came from both on the way out and beside the value in the file.

The HTML report says which component is failing. A table beside the controls gives each component its own verdict against the same gate, what the descriptor declared it to be, how its findings ranked, and whether anything went unscanned, which is the breakdown the terminal already printed and the shared copy dropped. Narrowing the findings to one component adds a strip above the list carrying that component's verdict, its bands and the controls it did not pass.

The markdown report's component table names what each component was declared to be, so the exposure and criticality behind a band are in the summary a pull request comment carries.

### Fixed

A component nothing was able to scan no longer reads as passing in the markdown report. Its scans failed, so there were no findings to have, and a row of zeros beside the word "pass" claimed a result nothing established. Such a component now reads ERROR and the row says what went unexamined, which is what the terminal has printed for a while.

One finding is a finding. The console, the markdown report, the differential report and the differential gate's own error each wrote `1 finding(s)` where a count could be one, a form nobody would write by hand which survives because the digit beside it is always right.

The HTML report says which findings belong to no component in the same words as the terminal and the markdown summary. It explained the mechanism instead, in a sentence the other two did not carry.

The issue raised when the integration suite fails on main described the suite as optional. It said the suite is skipped on a pull request that does not touch its paths and that a failure does not block a merge, both of which stopped being true when the suite became required and unconditional. The paragraph is the only thing on that page telling a reader how much a red main matters, and it was telling them it does not.

## [0.128.0] - 2026-09-20

### Added

A hub page for every lever that makes a finding count smaller: what each one does to the number, and the order to reach for them in. Linked from the docs index between Prioritization and Surveyors.

The `sca` control can rank a finding higher when the dependency it is in has been deprecated by its publisher or flagged as malicious, with `config.dependencyHealth.enabled: true`. Two statements move a finding and both name who made them; health scores are read as context and never change a band, and it never fails a build on its own. Off unless you switch it on, because a scan with it enabled sends the list of packages it found to deps.dev.

### Fixed

The HTML report's **Accepted** section now accounts for every finding it lists. It reported only the `config.exclude` count over a list that also held findings excused by a supplier's VEX document and findings silenced by a comment in the source, so the number under-reported the rows beneath it. Each row now names which of the three set it aside, and a source directive no longer appears among this project's own decisions as an unattributed acceptance.

`draugr doctor` asks each control what it would run rather than working it out beside it, so it no longer demands a tool a scan will never reach for. The `provenance` control picks its verifier per image from the matched signer's trust model, and a descriptor with no `x509:` signer never runs `notation` however its scanner blocks read, so doctor reported a missing tool and a control that could not run when it could.

The integration suite is a required check and runs on every pull request. It used to be advisory, and filtered to a list of paths that named the packages rendering an answer and not the ones producing it, so a change to what a control records could merge with every required check green and leave `main` red. Being required and running unconditionally are one decision: a required check that is skipped is never reported, and a branch waiting on a report that will not arrive cannot merge. A pull request whose diff is only prose, pictures or release notes still reports in seconds rather than spending several minutes on a cluster, and what counts as inert is a short list of things a Go test, a scanner and a build cannot read, so anything new runs by default. A red suite on `main` raises an issue and closes it when the suite is green again, because a merge race, the nightly run and an upstream image that moved are all ways the branch goes red when nobody is looking at a checks page.

## [0.127.0] - 2026-09-18

### Changed

`draugr scan` prints each ranked finding as a block rather than as a row of columns: what it is, then what is known about it, then where. A table sizes every column to its widest value, and one image reference carrying a digest set a width every other finding paid for, so a scan of a real project drew 217 columns on a 120-column terminal and every row wrapped. `--view findings` now fits any terminal, and so does `--view actions`, whose locations were printed with no bound at all.

The `EVIDENCE` block is one label column. Its seven facts were written in four grammars, double-spaced: two labeled with a colon, two as sentences ending in a full stop, one as a sub-heading with its own indented row beneath. They now read as `scanners`, `unverified`, `run`, `scanned`, `sbom`, `feeds`, `descriptor`, `ci` and `gate`, each with its value in the same column, and a value too long for the line wraps under its own label.

A decision in `DECISIONS` leads with the reason somebody gave, and the line under it says who accepted it, how many findings it covers, which rules, and when it lapses. The reason was a bare sentence indented under a row that gave neither what was excused nor, where an acceptance had no end date, anything at all: an exclusion that never expires was indistinguishable from one whose expiry the report failed to record. It now says `no expiry`, names the rules while there are no more than two, and counts them past that.

`--view compact` fits a terminal. It carried seven columns, whose header alone was 144 characters before the summary started, so the dense listing was the widest thing Draugr printed. It now shows the band, the rule, where it is and what to do: severity beside the band teaches a reader to trust the band and this view is for somebody who already knows, a scanner is the same value on nearly every row, and the components are broken out above it.

### Fixed

`draugr doctor` fails when a tool the descriptor selected is missing, whatever the catalog calls it. `cosign` is listed as optional because it is optional to have, and a descriptor that enables the `provenance` control it serves made that reading wrong: doctor reported a clean environment for a scan that could not run.

`draugr doctor` names the command that installs a missing tool, where Draugr has one. A tool it distributes was listed with its upstream page, which fetches whatever version is current rather than the pinned release with its checksum checked, and the summary line under the table named `draugr tools install` at the same time, so one screen gave two answers.

`FIX` names one release where a scanner reported several. Trivy reports one fixed version per maintained branch, so `upgrade to 1.24.13, 1.25.7, 1.26.0-rc.3` was three answers to "which branch are you on" rather than one instruction, and it grew with the number of branches upstream keeps. It now reads `upgrade to 1.24.13 +2`, and the report document carries them all.

`FIX` says what to do about a finding whose scanner reported no package. It said `change the code`, which is the wrong instruction for a CVE in a lockfile, because it keyed off whether package metadata arrived rather than off which control found it. A finding from `sca`, `images` or `licenses` with no package now says `no package reported`. This affects the HTML report as well as the console.

## [0.126.0] - 2026-09-17

### Added

A new `provenance` control checks that a container image is signed by the identity you expect, with `cosign`. Declare your signers once under `config.controls.provenance.signers`, saying which images each covers, and every pipeline applies the same expectation. An image signed by a workload the descriptor does not name is a critical finding, ranked by the exposure and criticality of the component running it. Turn it on with no signers and the run counts how much of what you already run carries a signature, with the identity and issuer of each image in `--format sarif`, which are the two fields a signer is written from. An image no signer covers is reported rather than failed, so the control is useful before it is configured; `unmatched: fail` requires full coverage once you are ready.

A Saga fragment can carry `config.controls.provenance.signers`, so an organization declares who signs its images once and every descriptor includes it. Contributed signers are appended to whatever the descriptor declares rather than replacing them, and `report.json` records which file each one came from under `descriptor.contributed`. The rest of a control's settings are still refused: `unmatched` and `trustRoot` decide what a finding is worth and what is trusted, which stays with whoever answers for the verdict.

An image carrying a GitHub artifact attestation is checked the same way, which is what `actions/attest` with `push-to-registry: true` produces. Set that flag: at its default the attestation is written to GitHub's attestations API and nowhere else, and Draugr reads the registry, so the image reports as unsigned.

The control's account of the run reports `coverage`, `scope` and `pinning` as counts, in the shape the infrastructure control already uses, so the row says the same thing whether a descriptor declares one signer or twenty. Pinning counts the images named by digest rather than by tag, because a tag can be moved to other bytes after the run that verified it.

`provenance` verifies Notary Project signatures too, with `notation`. Declare an `x509:` signer naming the roots a certificate must chain to and the subject it must carry, and Draugr checks images signed that way: an Azure Pipelines build signing with a key in Azure Key Vault, or anything signed by your own certificate authority. Which verifier runs follows from the signer, so a project signing some images with Sigstore and others with a certificate declares both and passes no flag. `draugr tools install notation` provisions the pinned build.

### Changed

The GitHub Action provisions with `draugr tools install --saga`, so setting `tools: true` fetches the scanners your descriptor's scan will run instead of the whole catalog, which is several hundred megabytes. `draugr tools install --all` asks for all of them by name, which is still what no arguments does, and passing it alongside `--saga` or a tool list is an error rather than a precedence rule. The note pointing at `--saga` now finds any `*.saga.yaml` rather than only `draugr.saga.yaml`, and the install plan states how many tools it will fetch even on a host that has none of them.

The HTML report's findings list is a block per finding rather than a seven-column table. A column table cannot hold a rule id, a message, a component, a location and an upgrade at any window width, so the widest column was cropped and the upgrade a reader came for was the one that went. Each finding now reads as its chips, what the rule said, and a line of labeled facts under it, the way the same list reads in the control plane.

The HTML report says what to do about every finding. The old `UPGRADE` column held a version where there was one and nothing at all for a misconfiguration, a hardcoded secret or a flaw in your own code, which is most of what a scan finds. `FIX` answers all of them: `upgrade to 3.3.7-r0`, `change the code`, `no upgrade published`, or `somebody else publishes it` for an image the descriptor declares `builtBy: upstream`.

### Fixed

A control setting of the wrong shape is now refused at `draugr validate` instead of being ignored. `deny: "AGPL-3.0-only"` under `config.controls.licenses` names a real setting, reads as a policy and resolved to an empty list, so the license gate a descriptor was written to apply was not applied and the run passed. Scanner options were already checked this way; a control's own settings now are too, on the project and on a component.

## [0.125.0] - 2026-09-15

### Added

A run says whether its findings came from a cache, how old the oldest reused one is, and which directory it came from. `stats.cache` in the report carries `enabled`, `dir`, `ttl`, `readOnly`, `hits`, `oldestHit` and the unpinned targets; the console adds the age of the oldest hit beside the count. `enabled` is the fact the counts could never carry: a run told not to cache and a run whose every entry had expired both reported zero hits, and they are not the same run.

`draugr doctor` says when a tool is not the version Draugr tests. A scanner installed from a distribution package, or with `tools install --version`, is very likely fine and is not the build Draugr's own suite ran against; the row now names the tested version and one line counts them with the command that closes the gap. A note rather than a failure, because refusing to run would mistake "I have not tested this" for "this is wrong", and said out loud because an older scanner finds fewer things. `--strict` fails the command as well, and `--json` carries `testedVersion` on a tool that is not running its pin.

### Changed

`stats.unpinnedCacheHits` in the report is now `stats.cache.unpinned`. It is a fact about the cache and, beside `scans`, it read as a fact about scanning. Anything reading the old key by name will find nothing there.

### Fixed

A finding keeps its identity in `draugr diff` when a scanner's wording changes. Identity was the tool, rule, file and **message**, so a scanner that varies its message between runs, by naming the commit in it for instance, produced the same finding as new and fixed at once. Draugr already computes a content fingerprint from the lines around each finding, and the diff now recognizes a finding by that as well as by the message, matching on either. Matching on either rather than replacing one with the other: a fingerprint present on only one side, which is what an edit near the finding produces, would otherwise churn for the opposite reason.

## [0.124.0] - 2026-09-15

### Added

Every environment variable you would set is in one table in the CLI reference, with the OpenTelemetry endpoints named rather than gestured at as `OTEL_*`. Sixteen of them were spread over eight pages, and `URLHAUS_AUTH_KEY` was in none of them, so the `threats` control could not be turned on from the published documentation at all.

Every scanner's reference page is on the docs site, versioned with the release it describes. What a tool sends to a third party, what data it reads and from where, its license and its terms were only on GitHub's default branch, so the catalog's links took a reader off `/docs/latest/` and showed them whatever was on `main`. The pages travel with the docs now.

What a scan sends to a third party, and what it changes, has a page of its own under Trust & operations. The four effects were an unlisted subsection of the `draugr scan` reference, so the answer to "what will this tell a vendor about my code" was reachable only by scrolling a 1,500-line page. Scope and disclaimer now names the scanners that upload rather than only fetch, which it had never said in either direction.

### Changed

`draugr controls` names its three blocks the way a scan report names a section. The first had no heading at all, which left the two that did have one reading as asides to it, and the two that did were written three different ways between them.

`draugr feeds status` names where the feeds come from the way the rest of the product names a section, and the cache path sits beside the title rather than being it.

`draugr tools list` asks for each tool's status through the same path the install plan does. It read the machine directly, which meant the one command whose whole output is a table of what is on this machine was the one nothing could pin.

`draugr tools list` marks a tool that is present at a version other than the pinned one, rather than ticking it as though it matched. `tools install` already treated it as work to do, so the two commands disagreed about one machine. The install plan and `feeds status` also spell an absent value the way every other table does.

The published JSON Schema no longer opens with a note written for whoever edits it. A thousand characters about Go structs, a test name and `go generate` was the first thing `draugr schema` printed, the first thing an editor read when somebody pinned validation to their build, and it is served from draugr.dev. It is one line now, pointing at a contributing page that holds the rest.

The quickstart stopped teaching the next page's material. It carried the same minimal descriptor as "Write your first Saga", byte for byte, and the same `draugr classify` transcript as the prioritization guide, so three pages had to be kept true about two things. It now points at each and gets on with running a scan.

The Saga reference opens with what you write. `components` was at line 1429 of 1660, after every `config` section, and the page began with ninety lines of editor setup. It now follows the descriptor, `project` then `release` then `components` then `config`, and editor setup is its own guide, which is also where somebody looking for autocomplete would have gone first.

What a report contains is reference. The SARIF property bag, the run's provenance and the fields that tell a partial run from a clean one were sections of the reports how-to, so anything consuming Draugr's output programmatically had to read a guide about rendering formats to find them. They are `reference/report-schema.md` now.

### Fixed

A descriptor error offers the values a field takes as a sentence rather than as a Go slice. `want one of [public authenticated internal restricted]` is brackets nobody typed and no separators between the words, shown at the moment somebody is stuck; it now reads `want public, authenticated, internal or restricted`.

Two documentation links pointed at pages that do not exist, and `check-doc-anchors` now catches the shape. It validated headings and skipped a link whose target file was missing, which is the half that breaks when a section moves between directories: the relative link travels with it and resolves against its new parent, staying correct markdown and pointing nowhere. It checks 723 links now rather than 190.

A survey that reaches nothing says so once. It printed the same sentence twice, as a warning about a run that had not happened and again as the failure, and the surveyor named itself inside a message the registry had already named it in. A Kubernetes survey with no cluster configured now names what Draugr actually reads, rather than relaying client-go's advice to set `KUBERNETES_MASTER`, which this command's own help does not mention.

`draugr classify` says which classifications it guessed. Running it with no answers, which a pipeline or a truncated session does, fell back to the middle of each ladder and reported the result exactly as it reports a choice somebody made. Exposure and criticality are what every priority band is computed from, so a guess mistaken for a decision is a whole backlog ranked on nothing. The file is still written and the run still succeeds.

`draugr config` tells a mistyped setting from one nobody set. Both answered "is not set", and a bad key on `config set` reported `field nope not found in type config.File`, which names a Go type at the reader least able to read one. A key that does not exist now says so and names the command that writes a file with every key in it.

`draugr explain` no longer heads a rule's description as though it were remediation. The block printed the scanner's `fullDescription`, which across a real report is a mixture of what the flaw is and what practice the rule enforces, under a heading that promised how to fix it. Its three sections are also named the way a scan report names one.

`draugr init` writes a project name a descriptor accepts. A directory called `My.Service` or `payments_api` produced `project: My.Service`, which Draugr rejects, so the scaffold this command exists to write failed on the very next command it suggests. The name is folded to lowercase letters, digits and dashes and stays recognizable.

## [0.123.0] - 2026-09-14

### Added

**A guide for scanning a monorepo.** One repository holding many teams' code breaks the model most scanners assume, and what to do about it was spread across the guides for fragments, caching and code scanning. [Scan a monorepo](https://github.com/draugr-dev/draugr/blob/main/docs/guides/monorepos.md) starts from the decision the rest follows from, whether the repository is one project or several, and covers carving it into components, giving each team a pipeline that covers its own code, and why two pipelines uploading against one commit keep both sets of alerts.

**A run can be scoped by what a component is, not only by its name.** `--labels team=web` scans what that team owns, and `--exposure public` or `--criticality critical` scan by the classification a component declares. Values within one flag are alternatives and the flags narrow together, so `--labels team=web --exposure public` is that team's public components. A repository holding many teams' code is the case they exist for: a team knows the label it files under, and a list of component names written out by hand goes stale the first time somebody adds one. A selector that matches nothing is an error rather than an empty run, so a typo or a label somebody moved cannot scan nothing and pass, and the error offers the values that key does have rather than every component name.

**A finding carries its component's labels.** `results.sarif` records them, so a platform holding many components can narrow a list to the ones somebody is answerable for. They are absent from the console, the Markdown report and pull-request comments, which answer what to fix for a reader who already knows the work is theirs.

**An editor explains every value a descriptor field accepts.** Choosing `justification: vulnerable_code_not_present` over `vulnerable_code_not_in_execute_path` is a published claim about your product, and the schema offered five identifiers and explained none of them. Both VEX fields now carry the OpenVEX specification's own words on each value, and so do `allowEffects`, the fifteen report formats, the four SBOM formats, `sbom.scope`, `builtBy` and `operatedBy`. A closed vocabulary that genuinely explains itself, such as `P1` to `P4`, says so in one place rather than being left bare by accident.

**`draugr tools outdated` says which scanners have moved on without you.** It compares every pinned tool against the version its upstream publishes, as a table or as JSON. A pin moves when a bump has been tested rather than when one appears, so this says what is available without changing anything.

**A scanner upgrade is proposed by a job that has already tried to break it.** One tool at a time: the pin moves, every tool installs, and a real project is scanned with every control three times against a cold cache, because the failure this guards against is intermittent and needs several scanners racing for one cache directory. The findings are compared with the previous pin and a control that goes quiet stops the bump. One pull request per tool, and nothing merges itself.

### Changed

A reachability verdict now lowers a finding's priority band only when the analyzer says it followed calls or data to get there. A verdict reached from a framework's routing conventions, from whether a package is imported anywhere, or from an analyzer that does not say how it decided, is reported under the finding and leaves the band where it is.

`draugr doctor` reads like a scan report: its three sections carry the same kind of heading the report uses, the tool table is named like the others, and no line points at another part of the screen. A missing tool or an invalid descriptor is now stated once rather than in a summary and again in the error under it.

Every pinned scanner moves to its current release: Trivy 0.74.0, Syft 1.51.1, Grype 0.118.0, gosec 2.29.0, kube-bench 0.16.0, cosign 3.1.3, Nuclei 3.11.1, govulncheck 1.8.0, Semgrep 1.177.0 and retire.js 5.7.0.

The "Not checked" block now has column headings. A surface is a word you wrote in your own descriptor and a control is one of Draugr's, and for `images`, `hosts` and `repositories` they are spelled the same, so `api images  1 control off: images` said nothing about which was which. The same block is what `doctor` prints, and the one-line form an agent reads over MCP names both vocabularies too.

### Fixed

A `dast` scan no longer fails when Nuclei's template set cannot be refreshed and a copy is already on disk. The set is republished daily from a host a scan does not control, and an egress allowlist, a rate limit or an outage used to stop a gate that had everything it needed. The run says which set it used. With nothing on disk it is still an error, because a scanner that could not run has found nothing.

A key under a control that Draugr does not read is now an error rather than a silent pass. `scanners: [gosec]` was the shape people wrote from memory, since it was a real key until 0.29.0, and it validated clean while gosec never ran. So did `gosec: true`, which reads as enabling a scanner and enables nothing, and so did a misspelled `deny`. Each of those descriptors claimed a decision it was not making, and the run went green either way. A control now declares the settings it takes, so a key that is neither `enabled`, a scanner, nor one of those settings is reported with what it should have been.

**A monorepo's cache survives a commit to one component.** A scan job scoped with `paths:` is now pinned to the content of its own subtree rather than to the repository's commit, so a commit touching one component leaves every other component's cached result valid. Measured on a two-component tree of twelve jobs: a warm run served all twelve, and a commit touching one component previously took that to zero and now takes it to nine. A job that reads the repository's history keeps the commit, because two commits can carry an identical tree and different history; so does a repository Draugr clones from a URL, whose trees it cannot read without fetching.

An editor no longer rejects a license policy that Draugr accepts. `config.controls.licenses.deny` and `warn` are documented and supported, and the published JSON Schema left them out, so a valid descriptor was flagged as invalid at the moment it was typed. Both are in the schema now, with the rest of a control's own settings, because the schema and the validator read one declaration.

`draugr tools install` with no arguments installs what this host can build and skips what it cannot, naming each skipped tool and the command to run once its runtime is there. Three scanners are built from source rather than downloaded, and a machine without Go, Node or Python used to have nine installs refused to report one. Asking for a tool by name still fails if it cannot be installed. `draugr tools list` now names the runtime each of those three needs.

`draugr validate` now warns when a `config.exclude` path names a directory that exists and does not select what is inside it. `tests*` matches the directory entry and `testsuite.go` and nothing under `tests/`, which reads as written and applies to nothing; the warning names the trailing-slash spelling that works.

A `config.exclude` path containing `**` is now refused at validation, naming the trailing-slash form instead. `repositories[].ignore` is unaffected and still crosses separators. The matcher has no `**`, so the second star read as an ordinary wildcard and `tests/**` matched one level down while looking like it matched every level, which is a suppression somebody reviewed and agreed to that covers a fraction of what they think.

The `iac` control could fail with `init Rego scanner: load checks` on a machine whose Trivy cache was cold. Trivy's vulnerability database and its checks bundle are two downloads into one cache directory, and only the first was warmed before a run's config scans started, so they raced to fetch the second and the losers read a bundle still being written. The message reads like a descriptor naming bad Rego and was not.

The reachability summary said "Unknown means the analyzer did not cover it", which named one tool for a state that means no analysis reached a verdict. More than one analyzer can run, and the line now says so.

## [0.122.0] - 2026-09-13

### Added

**A report says what produced it.** `report.json` gained a `draugr` block naming the version and commit that ran, and a `scanners` list naming each tool that ran and what decides its answers, the tool and its data together, so `trivy@0.69.3;db@2026-09-12T13:01:09Z` rather than a binary version alone. `results.sarif` carries the same two facts in SARIF's own fields. Two runs a month apart that disagree can now be told apart, because the documents say whether the code changed or the scanner did. A tool that will not say what version it is appears without one rather than with a placeholder.

**`draugr doctor` prints the hosts a scan contacts.** A new section lists each host, what it is fetched for, and whether it is warmed once or fetched on every scan, so a pipeline behind an egress allowlist has the list to permit rather than discovering it one failure at a time. Derived from what each scanner declares rather than kept by hand, which is how the previous list came to name two of seven sources.

### Fixed

**A scan fetches a scanner's data once, not once per job.** retire.js honors its own cache and a cold one did not survive concurrency: jobs starting together all found nothing, all fetched, and all kept their own copy, which nothing pruned. Scanning `draugr-demo` with the cache cleared went from four copies and 1.7 MB to one copy and 420 KB, with identical findings. Offline, retire.js is pointed at the copy already on disk, and says so by name when there is none.

**A scan without caching still records what ran.** The version of each scanner was only ever asked for when caching was enabled, so most runs recorded none, and `retirejs` and `govulncheck` had no probe wired at all despite both reporting one. A tool that accounts for itself more than once in a run, as `govulncheck` does per Go module, now carries its version on every entry rather than only the first.

**Asking Semgrep its version no longer calls Semgrep.** `semgrep --version` contacts semgrep.dev to check for a newer release, and Draugr asks every scanner its version on every run, so the question "which build is this" reached the network on a machine that may have said it has none. It is asked with the update check off, in the scan as well as the probe, which returns the same answer.

## [0.121.1] - 2026-09-13

### Fixed

**A component's row counts what the rest of the report counts.** Where two scanners report one flaw, the breakdown counted both copies while the bands, the controls and the gate counted one, so a run could say `P2 6` on one line and `P2 11` two lines down. Reporting one vulnerability as two because two scanners found it is the arithmetic that correlation exists to prevent, and the row naming the team was the one place it survived.

**A fixed row in a diff no longer repeats its version.** The sentence under it still opened with the package and the release that cleared it, both of which the Upgrade column beside it had already stated, because the prefix being removed was assembled from what the row draws and a fixed row draws no target.

**An actions listing with no work in it says so.** A change that only fixes things has nothing to do about it, and the heading counted to zero over a blank space rather than saying that.

**A GitLab reader can find that their platform is already covered.** The page routing somebody to their own CI system named GitHub and Azure and not GitLab, and the merge-request behavior in the GitLab guide sat under a heading containing none of the words anybody scans a contents list for, so the platform needing the least setup read as the one with no support. It is named where a reader looks, and the section is called what it does.

**`draugr diff` counts a flaw two scanners reported once**, the way `draugr scan` always has. A pull request adding a library that both a manifest scanner and a file scanner report was described as fourteen new findings in the comment and nine in the terminal, and both numbers were about the same change. The console row now also names the other scanner, as the scan report does, and the diff's SARIF is unchanged and still carries what each scanner found.

**Two components shipping the same vulnerable package are two findings again.** Where one repository holds several components scoped by `paths:`, which is how a monorepo is described, a flaw found in one component was counted under another and taken off the component that has it. A team fixing their own copy would have been told the flaw was handled somewhere else, and the team that still had it would have seen one fewer finding than it does.

**Two products scanned from one repository keep both sets of code-scanning alerts.** The SARIF Draugr writes now names which analysis it is, taken from the descriptor's `project:` and from what the run was narrowed to, so a monorepo publishing an `azure.saga.yaml` and a `gcp.saga.yaml` over the same commit no longer has the second upload silently replace the first. It applies to the file as well as to the `github` publisher, so an upload made by `github/codeql-action/upload-sarif` gets it too.

## [0.121.0] - 2026-09-12

### Changed

**A pipeline can post the work instead of the findings.** `--view actions` applies to `--format markdown`, so the pull-request comment groups a change into the things somebody would do and six advisories in one library are one upgrade. Set it once in the template rather than per run: `diff-view` on the GitHub Action, `DRAUGR_DIFF_VIEW` in the GitLab template, `--view` on the documented Azure step. The comment's summary carries a mark per state, which the terminal does not, because a terminal has the priority ramp to find a count by and a comment has one line somebody skims.

**A rule that suppressed nothing stands apart from one that worked.** `config.exclude` entries and supplier statements that matched no finding were a clause appended to the count of the ones that did, at the same weight, with the line naming which rule was dead dimmer than either. They are their own `UNMATCHED` block now, a row each, keyed by what you would open and edit, and each VEX statement is named by the vulnerability and package that did not line up rather than counted. A descriptor claiming a decision it is not making is a thing to go and fix, not a number to read.

**All three reports agree on where things are.** The console, the markdown and the HTML now run in one order: what argued with the ranking, then the controls, then the components, then what was accepted, then the findings, and last what stands behind the verdict. Everything describing the run rather than the findings, the gate, the SBOM, what was scanned, what each control measured against and which feeds were read, is one `Evidence` section at the end of each of them instead of bold paragraphs and stray italic lines between the tables.

**`draugr diff` takes the same `--view` as `draugr scan`.** `findings` carries the finding's own sentence under each row, `compact` is one line each, and `actions` groups a change into the things somebody would do about it, so six advisories in one library are one upgrade. Everything the change touched is one table ranked by priority instead of four lists read in sequence, with what happened to each finding in its own column and, within a band, what needs somebody before what does not.

**A diff row says what to upgrade to, and which verdict it was measured against.** The listing carried a CVSS score and the control's name and not the release that clears the finding, which is the only instruction on the row. It now shows the upgrade, the finding's own title, and the gate the verdict came from. Where no gate was asked for, no verdict is stated: `draugr diff` without `--fail-on-new` compares and exits 0, and a verdict nobody asked for would be inventing one.

**`draugr diff --top` caps a listing that had no cap at all.** A diff across two Draugr versions printed sixty-nine lines into a pull-request comment. It is `0` by default, unlike `scan`, because a diff is already only what one change did and truncating it silently removes the thing the command exists to show.

**The rendered reports say what the console says.** The markdown and HTML reports had drifted from every decision the console made: controls counted severities while the verdict beside them counted bands, the findings table carried a CVSS score and the control's name but not the release that clears the finding, what argued with the ranking was not reported at all, and everything set aside was one bold sentence. All three formats now answer in bands, name each signal and how many findings it moved, carry the upgrade and the finding's own title on the row, and give what was accepted a block. A rule that suppressed nothing is named in every format rather than only in the terminal.

**The rendered reports account for each acceptance.** A count says how much was set aside and cannot say what anybody thought was acceptable about it, though every suppressed finding carries the reason. The file reports now carry a row per decision, with how many findings it covers, who signed it, when it lapses and why, and the terminal shows the same under `--evidence`. An acceptance nobody signed is marked rather than left to be noticed among the names.

**Every report states the gate.** A verdict travels away from the machine that produced it, and the rule it was measured against did not travel with it.

**The report says what a thing is and stops.** Seven notes in the HTML report opened with a description and then argued for the design after it, so the half a reader came for was the half they had to dig out. The argument is in the code where it belongs. Where a number needed a caption to stop it looking wrong, the number is labeled instead: the timing table's share column says what it is a share of.

### Fixed

**A finding whose acceptance ended is no longer called "reopened".** The word is issue-tracker vocabulary for something that was fixed and came back; nothing here was ever fixed. It is `unaccepted`, named for the decision that ended rather than for a regression that did not happen. `pkg/diff.Result.Reopened` is `Unaccepted`.

**A diff ranks a critical nobody scored above a high that was scored.** The listing ordered on the CVSS score behind a severity, and not every scanner publishes one, so a finding raised to critical by an exploitation catalog sank beneath every scored high. Severity decides first now, and the score refines it where both have one, which is what the scan report already did.

**A diff whose only change is an acceptance keeps its component column.** Which component a finding belongs to was decided from the new and fixed findings alone, so a change that only accepted or un-accepted something lost the column that answers whether the finding is yours.

**The caching guide covers GitLab and Azure, not only GitHub.** Persisting Trivy's databases and Draugr's own result cache was shown as GitHub Actions YAML and nowhere else, so a reader on either of the other two systems got the reasoning and no way to act on it. Both now have the keys, the scoping each one does and does not give you, and where `--cache-read-only` belongs.

**The progress display stops emptying itself before it repaints.** Each update cleared the block a row at a time, walking up the screen, and then drew the new frame, so the emptiness visibly climbed the rows in front of whoever was watching. A frame is now written over its predecessor in one go, a row at a time from the top with no blank state in between, and a repaint that would say exactly what is already on screen writes nothing at all.

## [0.120.0] - 2026-09-12

### Changed

- **A control judged on its own threshold states it.** The gate read "fails on P1, except licenses
  on P2", which asks a reader to hold the first clause and subtract from it. Each control now says
  what it fails on, in the words the gate above it used.

- **A JavaScript finding says what to upgrade to, in the column that says it.** retire.js findings
  opened with the library and version, which the row already shows, and named the version that
  clears them at the end of a sentence that was being cut to fit.

- **One block says what moved your ranking.** KEV, EPSS, a control's floor and a reachability
  analyzer each accounted for themselves somewhere else, in three registers a reader could not
  compare. `SIGNALS` names each one and how many findings it moved, counted over the whole run
  rather than the listed part of it. The feeds keep their dates under `--evidence`, where the rest
  of what the run read is.

- **The compact view drops what describes the run.** Components, reachability, what each control
  was measured against and the block of things to try are gone from `--view compact`, which is for
  somebody who already knows what they are looking at. What stays is the answer and anything saying
  the answer is less than it appears.

- **The compact view marks a moved band beside the band.** `P1 ↑` on the row, in place of the line
  underneath naming what moved it, so the listing is one line per finding and still says which rows
  were argued with. It also drops the controls block, keeping only a control that could not run.

- **The controls block answers in bands.** It counted severities while the verdict, the components
  and the gate all talk about priority, so the one block meant to summarize the run asked a reader
  to hold two vocabularies and map between them. Severity stays where it is decided, on the
  finding's own row, and a run that ranked nothing still falls back to what it has.

- **The descriptor digest says what it is a digest of.** Eight characters of hex is not
  self-evidently anything; it is the merged document, fragments folded in, which is what makes two
  runs comparable when a descriptor is assembled from several files.

- **The documentation shows the report the way it prints now.** Every quoted run in `docs/` and the
  README's picture were refreshed from a real scan, including the blocks that changed name and the
  ones that moved behind `--evidence`.

- **The evidence is a section, below the findings.** Six paragraphs of provenance sat between the
  verdict and the list, so a reader who asked for both was pushed off the screen by the half they
  did not come for. What the run wrote, including an SBOM, is in there with it: Draugr writes a
  report and a SARIF file without announcing either, and one artifact naming itself beside the
  findings read as the important one.

- **The reachability block stopped repeating itself.** It printed a standing sentence about what a
  verdict does on every run that had one. What a verdict did is on the finding it moved.

- **The run line says what to do about a slow scan.** How many jobs ran at once, and which control
  took the most scanner time. It used to report how many jobs were answered by an identical one,
  which is the scheduler's own bookkeeping and nothing a reader can act on.

- **What was scanned is a table.** One row per repository, the host dropped because every row
  carries the same one. A descriptor with fifty repositories printed fifty sentences each naming a
  URL in the middle of it.

- **What was set aside is one block.** `config.exclude`, a supplier's VEX and a directive in the
  source each had a paragraph of their own, separated by blank lines, and a run with a couple of
  exclusions spent a third of the screen on them. `ACCEPTED` gives each a row, and the expired and
  matched-nothing cases fold into the row they belong to. Who accepted a finding moved to
  `--evidence`, where the question it answers is asked; it is unchanged in report.json and the SARIF.

### Fixed

- **A critical nothing scored no longer sorts below a high that was.** The ranked list ordered on
  the CVSS score behind a severity, and not every scanner publishes one, so a finding raised to
  critical by CISA's exploited catalog sank beneath every scored high on a list headed "fix first".
  Severity decides first now, and the score refines it where both have one.

- **A line that explains a control no longer runs off the screen.** What each control was measured
  against, and what a scanner could not narrow, wrap under themselves the way a control's errors
  already do. The half a reader acts on is the end of those sentences, and a line that leaves the
  screen keeps the name and takes away the reason.

- **An analyzer accounts for itself beside its own counts.** What a reachability analyzer could not
  cover was printed in the block naming what each control was measured against, where it sat apart
  from the counts it qualifies and read as contradicting them. It is on the analyzer's own row now,
  and it says where it could not look rather than making a claim about the repository, which a
  component scoped by paths scans as several trees.

- **How many jobs ran at once is reported only where it bound the run.** Concurrency is a ceiling,
  and "30 jobs, 32 at a time" is arithmetic a reader tries to make add up and cannot.

- **The docs are held to what the renderer prints.** A quoted run carrying a heading or a column
  set Draugr has stopped printing now fails the build, and so does one too wide to be read where it
  is published. Nothing checked that before: the goldens pin the layout and the tracking says which
  documents quote it, and neither could see a document still showing a layout from two releases ago.

## [0.119.1] - 2026-09-12

### Fixed

- **A mark never takes a line of its own.** A finding whose band was argued with opens its line
  with `↑ KEV` or `↓ unreachable`, and where the sentence beside it did not fit, the mark used to
  move to a line by itself. Two words between two rows that are one line each read as a row that
  broke rather than one that is long, so the sentence gives way instead, cut at the width every
  sentence Draugr prints is cut at.

## [0.119.0] - 2026-09-12

### Added

- **`--view` replaces `--group` and `--compact`, which were one question asked twice.**
  `--view findings` is the default, a row per finding with what argued with its band underneath;
  `--view actions` leads the report with the work, one row per thing to do; `--view compact` gives
  one line each, trimmed to your terminal, and in `json` and `sarif` strips indentation and relayed
  rule prose for a consumer that parses rather than reads. Both old flags still work and name what
  to write instead, and `config.output.group` became `config.output.view`.

### Changed

- **A band something argued with says so on the row.** A finding raised by KEV or EPSS, lowered by
  a reachability analyzer, or floored by a control opens its line with a named mark (`↑ KEV`,
  `↓ unreachable`) in that signal's own color, and the severity column shows the rating the band
  was actually computed from rather than the scanner's original word three lines above the note
  correcting it. The machine formats still carry what the scanner claimed.

- **`draugr scan` output speaks the same visual language as the dashboard and the HTML report.**
  The verdict, the priority bands and the per-control severity counts are filled chips in the
  project's own colors, exactly matching on a terminal that can show them and falling back to the
  sixteen every terminal has. P3 has a color of its own for the first time, so all four bands are
  distinguishable. The run's elapsed time sits beside the verdict rather than only under
  `--evidence`, and a finding that carries a link to its rule now carries one to the line it was
  found on, pinned to the commit that was scanned.

- The HTML report looks and works like the control plane. It carries the same palette and the same
  priority ramp, in both themes, with a theme control that follows your machine until you tell it
  otherwise. The findings list narrows the way the dashboard's does, by ticking values in a menu
  rather than choosing one: P1 and P2 together, cumulative across priority, severity, control and
  the component that was missing entirely. Every narrowing that is on shows as a chip you can take
  off, and "Show everything" clears them. A "What to do" view leads, grouping findings into the
  work that clears them, the same grouping `--view actions` prints, and clicking what an action
  clears opens the list narrowed to exactly those findings. The controls section states what each
  one found rather than laying four columns of mostly zeros, a repository with no remote says so
  and names the checkout instead of printing a bare dot, and the run's elapsed time sits beside
  the verdict rather than in the colophon.

- **The tips at the end of a scan became one block of things you may try.** They were sentences
  naming a flag in the middle of them, printed after a report that had just finished with a
  different block of sentences. `TRY` lists what to type and why, a row each. What no control looks
  at is its own `NOT CHECKED` block, and it now counts every control that examines a surface rather
  than only the ones Draugr would suggest enabling.

- **A finding says what to upgrade to before it says what is wrong.** The version that clears a
  dependency finding is a column of its own, colored like a passing verdict, so it cannot be cut
  off the end of a long advisory title. The title itself stops repeating the package: an advisory
  that opens with its own name, and a distribution that repeats it, are trimmed down to the
  sentence.

- **A scan with nothing classified says what its bands mean, beside them.** With no component
  declaring exposure or criticality, every one is read as public and critical, so the bands rank
  severity alone. That used to be a tip at the foot of the report, where a reader met it after
  taking the counts as a statement about their application.

## [0.118.0] - 2026-09-11

### Changed

- A destination that can deliver only one thing renders it for itself. `kind: github`, `kind:
  draugr-api` and the three sticky-comment publishers are complete instructions now: the format is
  not a choice anybody makes, and a descriptor that had to name it was one that failed when
  somebody forgot. `file` is the exception, because a directory has no format of its own, so it
  says what goes in it.

### Removed

- `config.reports` is gone. A report is rendered for a destination, so it is named on the
  destination that takes it: move each entry under the `config.publishers` entry it was for, which
  is also where `filename` and `minPriority` now mean something. A descriptor still carrying it is
  refused, with that sentence. For local artifacts and no destination at all, `-o <dir>` writes
  `report.json` and `results.sarif` and `--report <format>` adds to them, which is what the key
  never did.

## [0.117.0] - 2026-09-11

### Added

- A publisher says what it is given. `config.publishers[].reports` narrows a destination to the
  formats it is for, so writing HTML and JSON to a directory while posting a short markdown
  summary to a pull request is now expressible: it was three formats handed to every destination,
  each picking out what it recognized. `minPriority` and `filename` go under the destination that
  needs them. `config.reports` still names the set every destination that does not narrow is
  given, and is what `-o` writes with no publisher involved, so nothing that worked before
  changes. Each distinct report is still rendered once, however many destinations ask for it.

### Changed

- The example descriptors write every control, every publisher and every scanner option. `dast`
  and `threats` appeared in none of them, five of the six publishers appeared only in
  `publishing.saga.yaml`, and twenty-four scanner options, the kube-bench and Mend blocks among
  them, were in the schema and in no file anybody could copy. `examples/scanner-options.saga.yaml`
  is new and holds the last of those. Three guards keep the set honest: a control, a publisher or
  a scanner option added from now on fails the build until an example writes it.

### Fixed

- A cached scan result now names the commit it describes. A repository that declares no revision,
  which is what `url: .` and most descriptors write, had one cache identity for its whole life, so
  an entry outlived the commit it was computed from and the next run at any commit was served the
  previous one's findings. The visible direction was a stale failure; the quiet one was a clean
  answer about a commit that had just introduced a vulnerable dependency. Draugr resolves the
  revision to a commit before building the key, and a repository whose revision cannot be resolved
  is scanned and not cached rather than stored under a name that moves.

- A destination written twice is refused instead of delivering twice. `config.publishers` is a
  list and two entries of one kind may be deliberate, two directories or two servers, or a
  mistake, and the two were written identically. Draugr now refuses a pair that does not differ in
  the field which makes it a second destination, naming that field, which is `dir` for `file`,
  `url` for `draugr-api`, `repo` for `github` and the sticky comment's `marker` for the rest.

- A per-control gate threshold written as a priority band now decides something.
  `config.gate.controls` has taken a band since the gate took one, and every band was parsed as a
  severity, failed, and dropped, so the whole per-control block did nothing on a band gate, which
  is the default. A control held to `P2` under a `P1` gate now fails on a P2, the console says
  `fails on P1, except licenses on P2`, and `report.json` records what was applied rather than
  what was written.

- `config.gate.controls` no longer needs `config.gate.failOn` written above it. A descriptor that
  set per-control thresholds and left the gate on the default was refused with "there is none to
  refine", when the default gate is `P1` and there was one. A severity under that default band is
  still refused, and now says the default moved rather than that the gate does not exist.

- The main example recommends the gate Draugr recommends. `examples/draugr.saga.yaml` explained
  that `P1` is the default and then set `failOn: high` on the next line, so anyone copying it got
  a severity gate and the explanation read as advice against itself. It writes `failOn: P1`, with
  the severity form named as the alternative, and its per-control thresholds are bands rather than
  severities under a band gate, which is a pairing Draugr refuses.

## [0.116.0] - 2026-09-11

### Added

- `draugr scan` refuses a gate the descriptor's own classifications cannot produce, instead of
  passing every run in silence. A component declared `restricted` and `important` ranks a critical
  finding `P2`, so a gate on `P1` there could never fire; the message names the classification,
  the band it does reach, and the three things you can do about it. Where only some components are
  out of reach the run says so and continues. A control that declares a priority floor keeps its
  band reachable, so enabling `secrets` on a restricted component is not reported as a dead gate.

- `report.json` now records the gate the verdict was judged against, in a `gate` block: the
  severity threshold, any per-control overrides, the priority band when one is set, and whether
  `--no-gate` was set. A consumer reading the document could see that a run failed and not which
  rule produced it, so the answer to "why is this red" lived only in a descriptor that may not
  travel with the report. The threshold is always written out, including the default, because
  nothing downstream can look up what our default is.

### Changed

- A publisher that cannot use anything you render is refused when the descriptor loads, not after
  the scan. `config.publishers: [{kind: github}]` with no `sarif` under `config.reports` used to
  cost a whole pipeline to discover, and the message came from the publisher, telling you to go
  and edit a different block. Each publisher now declares the formats it delivers, `draugr
  validate` and `draugr scan` both check the pairing up front, and the reference table says what
  each one needs.

- **A run has one gate, written in one field.** `config.gate.failOn` and `--fail-on` now take
  either vocabulary: a priority band (`P1`-`P4`), which folds in the exposure and criticality your
  descriptor declares, or a severity (`critical`, `high`, `medium`, `low`), which is what the
  scanner called the flaw on its own terms. One field rather than two, so writing both is not
  expressible, a verdict with two possible reasons cannot be read back to the rule that produced
  it. `config.gate.controls` takes the same vocabulary as the gate it refines, and `draugr diff`'s
  `--fail-on-new` works the same way. `failOnPriority`, `--fail-on-priority` and
  `--fail-on-new-priority` are the older spellings of the band and still work.

- **Concept and how-to pages describe the console rather than paste a run.** A pasted scan carries
  package names and counts that go stale with nothing noticing, so `what-to-fix-first` and
  `caching-and-performance` now say what the shape is. `TestEveryPasteOfTheConsoleIsTracked` keeps
  the pages that do paste on the list a layout change refreshes.

- `config.controls` replaces `config.controllers`, and `controls:` replaces `controllers:` on a
  component. It is the word every other surface uses: `draugr controls` lists them, the catalog
  names them, every concept behind a `?` calls them controls, and `config.gate.controls` said it
  already, seventeen lines from the key that did not. The older spelling still loads and is folded
  into the new one when a descriptor is read, so no existing descriptor breaks.

- `config.gate.failOn` is new: a descriptor could set per-control thresholds and a priority band
  and not the threshold that failed most of its builds, which was settable only as a flag every
  pipeline had to remember and nothing reviewed.

- **One separator throughout the output.** Reports separate a label from what follows with `·`,
  the separator the rest of the output already used, in place of an em dash: `Draugr · FAIL`, `Fix
  first · 5 actions clear 6 findings`, `↑ ranked as critical · on KEV`. Error messages read as
  sentences rather than clauses joined by a dash. Anything parsing the console text should read
  the machine formats instead.

- **The default gate is now the priority band `P1`, not `high` severity.** Severity rates a flaw
  in the abstract; priority folds in the exposure and criticality your descriptor declares, which
  is context no scanner can compute, and it is the ranking Draugr exists to produce. On a
  component that declares nothing, `P1` catches exactly what `--fail-on high` caught. On a
  component you have classified, the gate now follows what you said about it.

- Your editor now completes `config.reachability.analyzers` and flags a name Draugr does not have,
  instead of accepting any string. The schema is generated from the same registry the planner
  reads, so a new analyzer is offered the moment it is registered.

### Fixed

- A descriptor error now names the key you wrote. A misspelling under `config.gate` reported
  `unknown field "failOnn" in gateconfig`, a word that appears nowhere in a descriptor, in the
  reference, or in the page the message links to. It now says `in config.gate`, which is the
  heading that page is indexed by, for every section of the file.

- `draugr validate` now refuses an `infrastructure.kind` Draugr does not audit, and the Saga
  schema offers the values it does. A kind nothing serves was dropped when jobs were planned, so a
  component declaring `kind: k8s` was scanned for everything except the infrastructure it named
  and read as covered.

- `report.json`'s `gate` block names one gate. It filled in `"threshold": "high"` whenever no
  severity threshold was set, so a run judged on the priority band wrote a document claiming both:
  the console said `Gate: fails on P1.` and the file said
  `{"threshold":"high","failOnPriority":"P1"}`. Exactly one of the two is present now, whichever
  the run actually asked.

- `report.json`'s priority counts are what the gate judged. They counted findings a
  `config.exclude` rule had set aside, and counted a flaw twice when two scanners both found it,
  so the console and `report.json` reported different numbers for one run: enabling the opt-in
  second matcher took a project from 4 P1 to 8 with nothing new wrong. Excused findings are now
  counted apart in a `suppressed` block rather than dropped, and each entry in `findings` says
  whether it was excused, with the reason and who accepted it.

- `results.sarif` marks a finding that is a second scanner's copy of a flaw already counted, with
  `properties.correlation.countedUnder`, and the counted one carries `alsoFoundBy` with each other
  tool's own rule id and rating. Nothing in the file said which was which, so GitHub code scanning
  opened eighteen alerts for nine vulnerabilities and dismissing one left its twin open under the
  other tool's rule id. `draugr diff`'s gate now skips the copies too: a pull request should not
  fail over findings that arrived because somebody enabled a second matcher.

- The `draugr diff` help and the reference now describe one gate. `--fail-on-new` takes a priority
  band or a severity, `--fail-on-new-priority` is deprecated alongside `--fail-on-priority`, and
  the examples that still wrote the deprecated spelling write the current one.

- The progress display no longer erases lines it did not draw. On a window narrow enough to wrap
  one of its rows, each repaint moved the cursor up one row short and cleared whatever was above,
  so a scan quietly ate the output that was on screen before it started. Rows are now cut to the
  window.

### Security

- Upgraded `google.golang.org/grpc` to 1.83.2, which fixes CVE-2026-84445: a gRPC-Go xDS server
  could be crashed by a request missing its `:authority` and `Host` headers. It reaches Draugr as
  an indirect dependency of the OpenTelemetry OTLP exporter, and Draugr runs no xDS server, so
  nothing here was exploitable; the dependency is upgraded because a known-vulnerable version in
  the tree is a finding Draugr would report on anybody else.

## [0.115.0] - 2026-09-06

### Added

- A finding raised by KEV now also records what EPSS said about it, where EPSS reached the same
  CVE. KEV still decides the rating — observed exploitation outranks a prediction about it — but
  the prediction is no longer discarded, so anything counting how often EPSS matters counts what
  it reached rather than what it won. It appears as `alsoMatched` on the escalation in
  `--format sarif` and in published evidence.

### Changed

- The hosted and self-hosted control plane is called **Draugr Server**. It was "Draugr Cloud",
  which was wrong for the deployment it names in the same sentence: the same artifact runs hosted
  and on your own infrastructure, and half of that is not a cloud. The product is Draugr either
  way; how you run it is the only difference.

## [0.114.0] - 2026-09-03

### Added

- **`draugr tools install govulncheck` works.** govulncheck was the one scanner Draugr could not
  provision — it publishes no release binary, existing only as a Go package path — so a descriptor
  asking for reachability meant installing a scanner by hand beside the tool that manages
  scanners. It now installs like every other: pinned, and verified against the Go checksum
  database, which covers every module in the build rather than one archive.

  It needs a Go toolchain, since building it is how it is obtained. Without one the error names
  Go and the `go install` line that does the same job; an install that cannot reach the checksum
  database still succeeds and is recorded as `unverified` rather than claiming a check that did
  not happen.

  `draugr tools list` also reports govulncheck's own version now. Its `-version` output names the
  Go toolchain first, so it had been reporting that instead — a number that is real, plausible,
  and about something else.

### Changed

- The prioritization guide now prints both ranking matrices in full, the CVSS score ranges behind
  each severity band, and four findings worked through from score to band — including the same CVE
  landing in two different bands on two components. It also names the difference between
  `criticality: critical`, which describes a component, and `severity: critical`, which describes a
  flaw.

### Fixed

- **`draugr doctor` now asks for the reachability analyzer a descriptor names.** A Saga with
  `config.reachability.analyzers` passed `doctor` clean and the scan then stopped on a missing
  analyzer — the one command whose job is answering "will this run?" answering yes because the
  analyzer is deliberately not selectable from a scanner block and so was filtered out with every
  scanner the control would not run. It is asked for when the control that would run it is
  enabled, and not otherwise.

### Security

- Draugr's own build takes `google.golang.org/grpc` 1.83.1, which fixes CVE-2026-84304. The
  package arrives through the OpenTelemetry OTLP exporter, so it is only reached when a Draugr
  run is configured to export traces or metrics over gRPC.

## [0.113.0] - 2026-09-01

### Removed

- **`release.name` is gone.** It named the project, which is what the top-level `project` names,
  and two fields for one identity meant a descriptor could state two. Move the value up —
  `project: payments-api` — and a release keeps only its version. A descriptor still carrying it is
  refused, with that sentence.

  `draugr validate` no longer prints deprecation notices, because there is nothing left to
  deprecate; it prints the error instead, on the file, when the field is still there.

  A report a template renders gains `{{.Project}}`. `{{.Release.Name}}` was the only way to print
  what a scan was about, and a release now carries a version and nothing else.

### Fixed

- `report.json` written by `draugr scan -o <dir>` names the project. It carried the release's name
  and nothing else, so a platform reading the file had nothing to file the run under.
- A VEX document for a descriptor that names no project omits the product identifier rather than
  publishing `pkg:generic/@2.4.0` — a package URL with no name in it, which a consumer reads,
  understands, and matches against nothing.

## [0.112.0] - 2026-08-31

### Added

- `builtBy` now works on a **repository** and on a **component**, not only on an image. Declare it
  once on a component that is entirely somebody else's software and it covers every target under
  it; a repository or an image may override it. It changes what the report tells you to do and
  nothing else — the finding keeps its severity and its band, is still counted, and still reaches
  the gate. Licenses are where it is felt most: a denied license in the dependency tree of a
  repository you do not publish is not one you chose and not one you can swap out, so the report
  stops telling you to change code you do not own.

- The `licenses` control now scans a component's **images** as well as its repositories. A license
  obligation inside a deployed image used to be invisible — and silently so, because the control
  ran and reported covered — which landed hardest on third-party images, where the source
  repository is not declared because the team does not build it. Nothing to change in your
  descriptor: `licenses: enabled: true` covers both, with the same policy.
- `licenses` gained `trivyLicense.full: true`, which turns on Trivy's `--license-full` to read
  `LICENSE` files and source headers rather than only package metadata. It finds licenses no
  manifest declares, and walks every file to do it — so a pull-request gate probably wants the
  fast answer and a release probably wants this one.

### Fixed

- `examples/` now writes every field a Saga descriptor has. `builtBy` on an image somebody else
  publishes, exclusions carrying `acceptedBy`, `expires` and a VEX status, exploitability feeds,
  fragments, SBOM scope, per-control gate thresholds, host authentication and OpenAPI-driven
  scans, and `operatedBy` on a managed cluster were all documented and in the schema without
  appearing in a single file anybody could copy. New examples: accepting a finding on the record,
  ranking on exploitability, and a root descriptor collecting fragments from the teams that own
  the code.

## [0.111.1] - 2026-08-30

### Fixed

**A dependency finding names the line that declared the package again.** Draugr reads Trivy's JSON rather than its SARIF, because the SARIF states the package only in prose — but the JSON carries no line, so an `sca` finding pointed at `requirements.txt` and no further, and a reader had to search the file for a name Draugr already knew. The line is read back from the manifest, the same way license findings already resolve theirs. Where it cannot be, it is absent rather than guessed: the finding still names the file.

**A project SBOM says what it is a bill of materials for.** The assembled document named its root component from `release.name`, which `project:` replaced — so a descriptor written the way the reference recommends produced a published artifact whose root had an empty name and a `bom-ref` of `draugr:release/`. Nothing about the document looked wrong. It is named from the project now, and the assembler is handed it rather than having to find it in a field that no longer carries it.

**A report names its project again when the descriptor uses `project:`.** Six places rendered the deprecated `release.name` directly, so a descriptor written the way the reference recommends — `project:` at the top level, no `release.name` — produced a console, Markdown and HTML report with no release line, an evidence bundle labeled "unnamed release", and a VEX document with **no author** and a product identifier of `pkg:generic/@2.4.0`, which is not a package URL. A VEX statement nothing matches is read, understood and applied to nothing.

**`draugr init` writes the field the docs tell you to use.** The scaffold wrote `release.name`, which `draugr validate` — the very next step of the quickstart — then warned about, on a descriptor Draugr had just written itself. `draugr survey` and the MCP server's descriptor scaffold did the same, and both name the flag "project name" now rather than "release name".

## [0.111.0] - 2026-08-29

### Added

**`fix_list` says which release clears each action.** An action groups every advisory one upgrade resolves, and the version to move to was the one thing it did not carry — an assistant reading the list could say what to do and not what to do it to. Every release the advisories named is listed, not the newest: they disagree, version ordering belongs to the ecosystem, and naming one of them as sufficient reads as "do this and you are done" while leaving findings behind.

## [0.110.0] - 2026-08-29

### Removed

**`environment` is gone from `hosts[]` and `infrastructure[]`, and `config.allowEffects` is a list only.** A permission is a property of the descriptor rather than of a target inside it: `allowEffects: [mutate]` applies to everything the descriptor points at. A scan that may do different things to different targets is a second descriptor — which is also a second file to review and a second run to point at something.

`allowEffects` had two shapes behind one key, so how strict a permission was depended on which one an author had reached for, and `environment` existed to be matched by the mapping. Nothing else read it. A descriptor that still sets either is refused by name, with the replacement in the message.

## [0.109.0] - 2026-08-29

### Added

Every finding now carries the component classification that produced its band. `exposure` and `criticality` sit on the finding beside `priority`, so a report explains its own bands with nothing else in hand — until now the two inputs that come from your descriptor rather than from the scanner could only be recovered by fetching the descriptor, and the one in your repository today is not necessarily the one that produced the finding you are reading.

The `consulted` block now says what set the EPSS threshold — `thresholdFrom` names the default, the descriptor key, or the flag. A score raised a finding because it crossed a line somebody drew, and the report already named the dataset and the day its copy was obtained while leaving the line itself anonymous.

## [0.108.0] - 2026-08-28

### Changed

A rule in the Saga is written as the value on its own: `exposure: public`, `failOnPriority: P1`, `deny: ["AGPL-3.0-only"]`. The `{value, reason}` shape that 0.107.0 briefly introduced is gone — it made every descriptor longer to carry something almost nobody would write. `config.exclude` is unchanged and still requires a reason, which is the one place a decision needs arguing for.

### Fixed

`make gate` spell-checks files you have added but not yet committed. It read only tracked files, so a new page's first gate never looked at it and the first check that did was CI, after the push.

## [0.107.0] - 2026-08-28

### Added

A rule in the Saga can now carry the reason somebody had for it. A rule is written as a value with a place for its reason — `failOnPriority: {value: P1, reason: "…"}` — and the argument travels with the rule into the report, where anybody asking why a finding was ranked that way can read it. The reason is optional; the shape is not, so an editor can complete it and nobody has to learn that a field is written two ways. The same applies to `config.gate.controls`, a component's `exposure` and `criticality`, and each entry in `controllers.licenses.deny` and `.warn`, which take `{id, reason}` because two licenses are rarely refused for the same reason. A YAML comment cannot do this: descriptors are merged and re-serialized before they are published, and comments do not survive that.

**`report.json` carries the descriptor itself, not only its digest.** `descriptor.effective` is the merged, environment-substituted Saga as YAML — the same bytes the digest is taken over, so `jq -r '.descriptor.effective' report.json | sha256sum` equals `descriptor.digest`.

A digest is worth nothing to somebody who cannot reproduce it, and the question a reader has is *what did this run apply* — which no list of filenames answers, and which the file in front of them may not either once a fragment has contributed an exclusion. It carries no credential: a descriptor has a field for the name of an environment variable and none for a value.

The SARIF report now records which exploitability datasets a scan had loaded, so anything reading it can tell *this CVE is not on KEV* from *KEV was never consulted*. The run's property bag gains `consulted`: the signal, the day the copy was obtained, how many records it held, and the EPSS threshold it was compared against. A scan with no exploitability data writes nothing, exactly as before.

### Changed

A license policy entry is now written `{id: AGPL-3.0-only}`, with an optional `reason`, rather than as a bare identifier. There is no deprecation window here: an entry Draugr could not read reached the scanner as a policy silently one license shorter, and a descriptor that does not load is the better outcome.

A rule written as a bare value — `exposure: public` — still loads and now says so, naming each one. **It stops loading in the next release.** Write it as `value:` with an optional `reason:` beneath. The window is there so a descriptor can be converted at all: until a published Draugr reads the new shape, a file scanned by the latest release cannot be moved to it. `draugr classify` writes the new shape and leaves any reason already there untouched.

`draugr controls` now says what each control looks for in plain terms rather than
in security vocabulary — and so do the descriptions your editor shows while you
edit a Saga, and the ones an AI assistant reads over MCP, because all three come
from the same string.

`draugr validate` now checks a control's own options — `licenses.deny` and `licenses.warn` among them — against what the control's scanners accept, rather than only a scanner's own block.

For anyone importing `pkg/saga`: a rule is now a `Reasoned[T]` rather than a bare string, so `component.Exposure` reads as `component.Exposure.Value`. `saga.Unstated(v)` builds one with no reason attached. This affects `Component.Exposure`, `Component.Criticality`, `GateConfig.FailOnPriority` and `GateConfig.Controls`.

The README and the terminal screenshot's description now explain what each check
looks for in plain terms, rather than assuming you already know what SAST, SCA
and IaC mean. The terms are still there — introduced after the meaning rather
than in place of it.

### Fixed

A license policy no longer stops the scan. Naming a license under `config.controllers.licenses.deny` or `warn` made every scan fail with `option "deny": expected array, got []string`, and no scanner ran at all — so the control worked only with no policy set, which is the one way nobody uses it.

**A release with prose release notes now tags itself.** The tag message was derived by a pipeline that looked for a list item; a section whose entries are written as paragraphs matched nothing, and the step that pushes the tag exited without saying why. `changelog.sh summary` reads either shape, and a section it cannot summarize yields an empty string rather than a failure.

`make gate` now spell-checks files you have added but not yet committed. It read only tracked files, so a new page's first gate never looked at it and the first check that did was CI, after the push.

**`results.sarif` now says why a band did not fall.** A finding whose priority was held above what its component's exposure and criticality alone would give — a leaked credential, which is valid wherever it is valid — carries `properties.priorityFloor` with the reason. It was computed and printed on the terminal, and dropped on the way into the file, so anything reading the report saw a P2 on a supporting internal component with nothing accounting for it.

**The descriptor in `report.json` is indented like a descriptor.** `descriptor.effective` was serialized with four-space indentation, so the copy a reader is asked to compare against their own file did not look like it. Two spaces now, which is what every descriptor uses and what the reference shows. **`descriptor.digest` is taken over that text, so it changes for every descriptor in this release** — a run before and after will report different digests for a Saga nobody edited. Verifying a digest against the text served with it still works, because both moved together; comparing digests across this release does not.

## [0.106.0] - 2026-08-23

### Added

**A report says what produced it, not only what it found.** `report.json` gained two blocks: `descriptor` — the digest of the merged, effective Saga plus every file it was assembled from, each with its own digest — and `ci`, the job the scan ran in on GitHub Actions, GitLab CI, Azure Pipelines, CircleCI or Buildkite.

Two runs carrying the same `descriptor.digest` were asked the same question, including through their fragments, which is not something a digest over one file can tell you. `draugr scan --evidence` prints both; anything reading the report, including a platform you publish to, receives them without asking.

**A target says which environment it is in, and what a scanner may do there.** `hosts[]` and `infrastructure[]` take an `environment`, and `config.allowEffects` can be keyed by it:

```yaml
config:
  allowEffects:
    staging: [mutate]
    production: []      # named, and accepting nothing
```

An effect happens to a target, so the permission is now resolved per target. A descriptor listing a staging endpoint and a production one used to permit an intrusive scan against both from one review of one file. A refusal names the environment that refused, so the fix is `config.allowEffects.production` rather than widening the permission to everything.

A plain `allowEffects: [mutate]` still means every environment, and `--allow-effects` still applies to the whole run. Findings from a target that declares an environment carry it, so a report can be read by where the finding actually is. Repositories and images take no environment: the same image digest may be deployed everywhere or nowhere.

**A Saga names its project directly.** `project: payments-api` at the top level says which project a descriptor describes, and a platform files its runs under it. `release.name` named the same thing and is deprecated: `draugr validate` says so, and it is removed after 2026-08-30. Two fields for one identity meant a platform had to remember an arbitrary string per project and could not tell a renamed project from a pipeline pointed at the wrong one.

**`results.sarif` now says why a finding was escalated.** A finding whose band was raised by exploitability data carries `properties.escalation` — the dataset that fired, the fact it asserted, and the day it was fetched. Anything reading the report can now explain a P1 sitting on a "high" row, instead of showing the band and asking you to take it on trust.

**`secrets` now recognizes Draugr's own ingest token.** The credential a pipeline presents to publish a run carries a fixed marker, and `draugr scan` catches one the moment it is pasted into a repository — as it would anybody else's leaked credential.

Draugr's rules **extend** whatever ruleset the scan would otherwise have used rather than replacing it, so a `gitleaks.config` you already set keeps working and gains this. Replacing yours would lose your rules; skipping ours when you have one would leave the token undetected in exactly the repositories configured most carefully.

### Deprecated

**`release.name` is deprecated** and is removed after 2026-08-30. Use the top-level `project` instead. Descriptors keep working until then; `draugr validate` names the file and the replacement.

### Removed

`release.stage` is gone. It was a free-form label that nothing read, so a descriptor that set it got no behavior from it; deleting the line changes no result. Where a scan is pointed is a property of the target, not of the release. A descriptor that still sets it now names the removal instead of reporting an unknown field.

## [0.105.0] - 2026-08-22

### Added

- **Every finding says which control found it.** `results.sarif` now carries
  `properties.control` — `sca`, `sast`, `secrets` — beside the scanner in `properties.tool`.
  Anything that reads the report and groups findings, from your editor to a platform to a script,
  can tell a dependency finding from a code finding without inferring it from the rule id.

- **One endpoint for the whole organization.** `draugr.config.yaml` gained a `publish.apiUrl`
  field, so forty repositories pointing at one install no longer repeat the endpoint in forty
  descriptors — set it once in a runner image and every pipeline picks it up.

  It is the least specific answer and loses to everything more specific:
  `~/.draugr/config.yaml` → `./draugr.config.yaml` → `$DRAUGR_API_URL` → `url:` in the Saga.
  Ambient-broad, ambient-narrow, ambient-immediate, then explicit — an environment variable is
  context, and a `url:` somebody wrote is intent.

  No token there, and there never will be: that file is committed, and a credential in it is a
  credential in somebody's git history.

### Fixed

- **The reference now documents the `draugr-api` publisher again.** Its section in the Saga
  schema reference went missing in 0.104.0; the publisher itself, its JSON schema entry and the
  how-to guide were unaffected, so a descriptor using it always worked. A test now checks every
  registered publisher appears in the catalog, the guide and the schema reference, because a
  publisher missing from any one of them is invisible to whoever started there.

  The reference also states where a setting comes from, least specific first:
  `~/.draugr/config.yaml` → `./draugr.config.yaml` → `$DRAUGR_API_URL` → `url:` in the Saga.
  Explicit wins: an environment variable is context, and a `url:` somebody wrote is intent.

## [0.104.0] - 2026-08-22

### Added

- **Findings keep their identity when code moves.** Draugr now emits SARIF
  `partialFingerprints`, computed from the code around a finding rather than the line it sits on.

  Adding an import at the top of a file used to change the line number of every finding below it,
  which made each one look like a finding that was fixed and a new one that appeared. Anything
  tracking findings over time — GitHub code scanning's alerts, a run comparison — read that as
  churn.

  Reformatting and reindenting do not change it either, since each line is normalized before
  hashing. An edit *immediately* next to a finding does change it, because the surrounding lines
  are part of what identifies it; without that, every bare closing brace in a repository would
  share one fingerprint.

  Findings about a dependency carry no fingerprint and need none — a vulnerable package is
  identified by the package.

- **`draugr-api` publisher: send runs somewhere they can be compared.** A terminal shows one scan.
  Pointing a pipeline at a server that keeps them shows the same findings across an organization
  and over time — which are new since last week, which have been there for months, which somebody
  accepted and who.

  ```yaml
  config:
    reports:
      - format: json      # the run
      - format: sarif     # its evidence
    publishers:
      - kind: draugr-api
  ```

  Two environment variables and nothing in the descriptor: `DRAUGR_API_URL` and `DRAUGR_API_TOKEN`.
  The token is write-only and scoped to one project — it can post runs and cannot read a finding,
  list another project, or waive anything.

  **Named for the protocol rather than a product.** Draugr Cloud implements it, hosted or installed
  where you want it; the three calls are documented, so anything else can implement it too and this
  publisher will not know the difference.

  Two things you will see in a build log. **A re-run that produced the same findings uploads
  nothing**, because the server addresses evidence by its content and can say it already has it.
  **A retried job does not become a second run**, because the run is keyed on the CI job id where
  the platform gives one and on the report's digest where it does not.

  With neither variable set the publisher skips, so the descriptor your pipeline uses still runs on
  your laptop.

### Changed

- **Log lines are shorter and easier to search.** A survey run without a token warned in a
  sentence that carried its own advice inline; it is now the event `surveyed without a token`
  with `scope` and `fix` as fields. Same information, but `grep` finds it whatever the wording
  becomes, and a log pipeline can query the parts. The other messages that read as sentences —
  `no controls enabled`, `no running images`, `--namespace not applied` — moved the same way.

### Fixed

- **Accepting a risk is no longer reported as fixing it.** `draugr diff` classified a finding that
  became suppressed between two scans as **fixed** — so a pull request whose only change was adding
  an exclusion read as `1 fixed`, and the pull-request comment said so. The reviewer was told the
  opposite of what happened on the change that most deserved their attention.

  A diff now has five outcomes. `accepted` is a finding somebody decided to live with, including
  one that arrived already covered by an existing rule — which previously appeared in no category
  at all, so nobody was told it had arrived. `reopened` is a finding whose exclusion lapsed or was
  removed: it was known and accepted, and reporting it as new lost the part that needs acting on.

  Both are printed only when they are not zero, so an ordinary diff reads exactly as before.

- **A finding silenced by a comment in the code is now visible.** A Semgrep `nosem`, a linter
  pragma — Draugr dropped these while reading a report, which made them indistinguishable from
  findings that were never made. They now appear, counted on their own line:

  ```console
  1 finding silenced in the source by a scanner directive — nobody signed these
  ```

  Counted apart from `config.exclude` suppressions and from a supplier's VEX claims, because the
  three have different people at the end of them. A descriptor rule was written where whoever owns
  the descriptor can see it; a supplier's claim is answerable by the supplier; this one was written
  by whoever was editing the file. They still do not count toward the verdict and do not appear in
  the findings table — what changed is that you can see they exist.

  Two things follow. `draugr explain <rule>` now works for a rule that only appears in findings you
  suppressed, which is often exactly when you want to know what it means. And the MCP
  `summarize_report` tool's suppressed count is now complete, so an assistant asked *what should I
  fix* accounts for everything set aside rather than only the part written in the descriptor.

## [0.103.0] - 2026-08-21

### Changed

- **One flaw found by two scanners is now counted once.** Point Trivy and Grype at the same
  manifest and four vulnerabilities were reported as eight findings — under rule ids that did not
  match, at severities that disagreed, each counted separately in the verdict and the priority
  bands.

  Both findings still appear in the report, because the disagreement between two scanners is the
  reason to run two and a merge that keeps one opinion throws away the thing you were paying for.
  What changed is the arithmetic: one is counted, the other is evidence, and the row you act on
  names the other tool.

  ```console
  P1  high  8.7  CVE-2018-1000656  sca  trivy  app/requirements.txt
      flask 0.12.2: python-flask: Denial of Service via crafted JSON file (fixed in 0.12.3)
      also found by grype
  ```

  Where the scanners disagree on severity the **stronger reading counts** — reporting the lower of
  two would be the report arguing itself down. Where they agree, the finding reported under the
  plain advisory id is the one shown, because that is the one you can look up and the one your
  exclusions are already written against.

  Where they disagree about how bad it is, the row says so — because two scanners drawing on
  different advisory sources and reaching different answers is a statement about coverage that
  neither makes alone:

  ```console
  P2  medium  4.3  CVE-2026-27205  sca  trivy  app/requirements.txt
      flask 0.12.2: Flask: Information disclosure via improper caching of session data
      also found by grype (low 2.3)
  ```

  Every scanner's own rule id, severity and score are kept in `report.json` and the SARIF whether
  they agree or not; the console shows a rating only where it differs, since repeating identical
  numbers on every row is noise.

  **An exclusion now covers every scanner's copy.** Excusing `CVE-2020-14343` excuses it whether
  Trivy or Grype found it — a decision about a vulnerability is about the vulnerability, not about
  one tool's report of it. You no longer need to write `CVE-2020-14343*` to reach both, as
  `examples/second-scanner.saga.yaml` used to advise. Wildcards in `config.exclude` work exactly as
  before; this is one fewer reason to need one.

  Correlation is on, with no setting to turn it on: reporting one vulnerability as two was a
  defect rather than a preference.

### Fixed

- **The suppression line no longer breaks down to more findings than it counts.** A run with both
  a `config.exclude` rule and a supplier's VEX document reported, for example, "2 findings
  suppressed — 2 from saga.yaml, 2 from supplier.openvex.json". Supplier claims are counted and
  attributed on their own line, and were being counted a second time in this one.

- **Grype's findings now carry the dependency they are about, so a supplier's VEX applies to
  them.** Grype states the package on the SARIF *rule* — a purl in its property bag, the fixing
  version in its help text — rather than on the finding, so every Grype finding arrived with no
  package identity at all. That is more than a missing column: a finding with no purl cannot be
  matched by a VEX statement, recognized as the same flaw another scanner reported, or tied back
  to an SBOM entry.

  Grype findings now report `name`, `version`, `fixedVersion`, `purl` and `ecosystem` like every
  other scanner's, and the purl matches the one Trivy reports for the same dependency.

- **A supplier's VEX statement now applies to whichever scanner found the vulnerability.** Grype
  reports `CVE-2019-1010083-flask` — the identifier plus the package — because one advisory can
  affect several packages in one scan. Matching on the rule id honored a statement for Trivy's
  finding and silently ignored Grype's; the same decoration also kept those findings out of the
  VEX document Draugr writes, so a vulnerability only Grype found was missing from it.

  Anything asking *which vulnerability a finding is about* now asks once, in one place, instead of
  comparing rule ids. Exploitability enrichment already worked this way, which is why KEV and EPSS
  had been ranking those findings correctly all along.

## [0.102.1] - 2026-08-21

### Fixed

- **Reachability no longer breaks a scan of a repository that is not a Go module.** Enabling
  `config.reachability` on a project whose repositories are Python, JavaScript or anything else
  failed the whole `sca` control with `scan incomplete: sca could not run`, because the analyzer
  was run at the repository root and there was no `go.mod` there.

  It now runs **once per Go module found in the tree**, so a polyglot repository keeping its Go
  service in a subdirectory is analyzed where the module actually is, and a monorepo with several
  gets one analysis each rather than whichever the root happened to be. Vendored and `testdata`
  modules are skipped: they are not part of the build.

  A repository with no Go module at all is reported rather than passed off as clean, because a
  repository the analyzer could not answer for must not read like one where it looked and found
  everything unreachable:

  ```console
  Measured against:
    sca  govulncheck — coverage this repository has no go.mod, so its findings carry no verdict
  ```

## [0.102.0] - 2026-08-21

### Changed

- **Reachability is now enabled under `config.reachability`, beside `config.exploitability`** —
  not as a scanner in the `sca` block:

  ```yaml
  config:
    reachability:
      analyzers: [govulncheck]
  ```

  The placement is the point. Every entry in a control's scanner block adds findings, so enabling
  one there reads as *check this too*. A reachability analyzer adds none — it ranks findings you
  already have **downward**, which can turn a failing gate green. Enabling that should look like
  what it is, next to the setting that ranks findings in the opposite direction, where whoever
  owns the gate sees it in a diff.

  A descriptor written the old way is rejected at load and told exactly what to write instead,
  rather than quietly honored.

- **Reachability now reports as a block, with a row per analyzer, and every finding it moved says
  so.** The single summary line has become a labeled block beside the other statements about how
  findings were treated:

  ```console
  Reachability:
    govulncheck  2 reachable, 6 unreachable
    Unreachable findings are ranked down in priority, not removed from the report.
  ```

  A finding whose band moved now carries the reason, the way one raised by KEV or EPSS already
  did — so a high-severity finding sitting at P2 accounts for itself rather than asking you to
  take the ranking on trust:

  ```console
  ↓ ranked as medium — the vulnerable code is never called (govulncheck, 2026-08-21)
  → reachable: main → ParseAcceptLanguage (govulncheck, 2026-08-21)
  ```

  **More than one analyzer can now be reported correctly.** Counts are kept per analyzer instead
  of summed, because two analyzers cover different ecosystems and reach their answers by different
  methods — a call graph and a framework heuristic are both reachability and are not the same
  evidence. Where two of them cover the same dependency and disagree, the stronger claim of
  exposure wins: an analyzer that found a call path outranks one that failed to find it.

  `report.json` follows: `reachability` now carries `analyzers[]` alongside the totals.

## [0.101.0] - 2026-08-21

### Added

- **Reachability for Go: know which vulnerabilities your code can actually reach.** Enable
  `govulncheck` on the `sca` control and every Go dependency finding is marked reachable,
  unreachable or undetermined — with the call path attached where there is one:

  ```yaml
  config:
    controllers:
      sca:
        enabled: true
        govulncheck:
          enabled: true
  ```

  Findings nothing can reach are ranked one band down, so `failOnPriority: P1` becomes a gate you
  can leave switched on: the build breaks for what your code reaches, and everything else stays in
  the report where you can still see it.

  ```console
  govulncheck: 2 reachable, 6 not — findings nothing can reach are ranked down, not removed
  ```

  It adds no findings of its own — a Go vulnerability is still reported once, not once as its CVE
  and again as its `GO-` advisory id — and it never suppresses anything. An unreachable finding
  keeps the severity its scanner gave it and stays in the report, because a suppression records
  that a person decided and a call graph is not a person. Where exploitability data has already
  raised a finding, that wins.

  Three verdicts rather than two, and the third is the one that matters: a dependency used only
  from tests produces no analysis at all, so "no answer" is reported as `unknown` rather than
  quietly counted as safe. `report.json` counts all three.

  The call path travels in `report.json` and the SARIF, ordered from your own code to the
  vulnerable symbol. **Go only** — see
  [reachability for Go](docs/reference/saga-schema.md#reachability-for-go).

## [0.100.0] - 2026-08-19

### Added

- **Draugr reads a supplier's VEX, not just writes one.** Point a component at an OpenVEX document
  someone else published and their exploitability analysis is applied to your findings — from a
  file, an HTTPS URL, or a path inside a git repository:

  ```yaml
  components:
    - name: payments-api
      vex:
        - repository:
            url:  https://github.com/acme/security
            ref:  v2026.08
            path: vex/api.openvex.json
  config:
    vexSources:                     # or once, for every component
      - url: https://platform.internal/vex/current.openvex.json
  ```

  The point is not that findings disappear — `config.exclude` already does that. It is that the
  analysis stays **theirs**: every finding a claim excused carries the author, the document and the
  date it was asserted, so a supplier's `not_affected` never becomes indistinguishable from a
  decision you made and are answerable for. Only `not_affected` and `fixed` suppress; your own
  exclusions still win; a statement matching nothing is reported rather than passing quietly.
  See [Reading somebody else's VEX](docs/guides/vex.md#reading-somebody-elses-vex).

_Nothing yet._

## [0.99.1] - 2026-08-17

### Fixed

- **A forge having a bad minute no longer fails your build.** Publishers retry a refused request
  (`429`, `502`, `503`, `504`) with a short backoff, honoring `Retry-After` when the forge sends
  one — so a pull-request comment survives a blip instead of turning a clean gate red. A write
  that vanished mid-flight is still not repeated, because two comments on one pull request is a
  worse outcome than one honest failure.

- **`draugr diff --publish` says which thing went wrong.** When the gate passed and only delivery
  failed, the error now leads with `the gate passed, but publishing failed` — previously a forge
  outage and a finding your change introduced produced the same red check and the same silence
  about which it was.

## [0.99.0] - 2026-08-17

### Added

- **`report.json` says where a slow run went.** `stats` now carries `durationMs` (wall-clock),
  `byControlMs` (each control's job time) and `toolWaitsMs` (time spent queueing for a tool's own
  cache rather than scanning) — so `jq '.stats' report.json` answers "why did that take so long"
  from the artifact your pipeline already keeps, not just from the terminal it scrolled past.
  See [Finding out where a slow run went](docs/guides/caching-and-performance.md#finding-out-where-a-slow-run-went).

### Changed

- **One spelling throughout.** Command help, error messages and the documentation now use American
  spelling consistently, so the same word reads the same way wherever you meet it. No flag,
  control, format, config key or schema value changed — nothing you have written needs editing.
  If you match on Draugr's human-readable output, `--format json` remains the stable surface.

- **Plugin authors: `plugin.NormaliseMethods` is now `plugin.NormalizeMethods`.** The only exported
  name in `pkg/` that the spelling change touched, and the only thing here that can break a build.
  It takes and returns exactly what it did; rename the call and nothing else moves.

### Fixed

- **Draugr's own CI uses the caching Draugr offers.** The self-scan re-provisioned four scanners
  and re-scanned an unchanged tree on every run, because the action's `cache-dir` was never set.
  Both are cached now, which is also the point: the content-hash caching users are offered is
  exercised by the job that judges this repository.

- **Registering something now proves it is reachable.** Guards cross the live registries against
  the places a plugin has to appear to be usable: a hyphenated scanner without its descriptor key,
  a scanner whose tool Draugr neither installs nor names a source for, and the hand-written parts
  of the Saga schema drifting from the Go values that decide what Draugr accepts. Each failure
  used to pass every test and surface as the capability appearing not to exist.

## [0.98.1] - 2026-08-16

### Fixed

- **`survey` and `list_surveyors` are reachable.** Both existed and neither was registered with
  the server, so no assistant could call them however the release notes read.

## [0.98.0] - 2026-08-16

### Added

- **A descriptor can gate on priority, not only severity.** `config.gate.failOnPriority` fails the
  build on anything at or above a band:

  ```yaml
  config:
    gate:
      failOnPriority: P1
  ```

  Priority folds in the exposure and criticality the descriptor declares, which severity alone
  cannot, so it is usually what a team that has classified its components wants to gate on — and
  until now it could only be said with a flag every pipeline had to remember. `--fail-on-priority`
  still overrides it for a single run. A scan through the MCP server applies it too, so an
  assistant and CI reach the same verdict.

- **The MCP server answers "what should I do", not only "what is wrong".** Four new tools for
  assistants:

  - `fix_list` returns the work a report implies — one row per remediation, most urgent first,
    each saying how many findings it clears. It uses the same grouping `--group action` prints, so
    an assistant and a terminal cannot describe one report differently.
  - `explain_rule` returns what a check means and the remediation its scanner published, read from
    the report the scan already wrote.
  - `diff_reports` compares two scans and reports what a change introduced and what it resolved,
    optionally answering whether a pull-request gate would fail. In a coding session the question
    is rarely "what is wrong with this repository" — a project with inherited findings answers
    that identically before and after a change.
  - `survey` discovers what an application is made of — the images running in a namespace, the
    repositories in an organization — and returns a descriptor for it, so an assistant setting
    Draugr up reads the real system instead of guessing from the schema. Several surveyors merge
    into one descriptor, and it returns YAML rather than writing a file. `list_surveyors` names
    what this build can discover.

- **Findings from the MCP server carry what it takes to act on them** — the remediation text, the
  package and the version that fixes it, the component, the image, whether the OS release is past
  end of service life, and whether the fix is an upgrade here or a newer image somebody else
  publishes. An assistant could previously say a finding was critical and not what to do about it.

### Fixed

- **An accepted risk is no longer handed back as work.** `summarize_report` counted and returned
  findings the descriptor had excluded, so an assistant would propose fixing something a security
  owner had already signed off — without the reason they recorded. Suppressed findings are now
  reported as a count of their own and left out of the ranking, as every other output does.

- **A scan through the MCP server applies the descriptor's gate.** It used a fixed threshold and
  ignored `config.gate`, so a descriptor gating a control at a different band got one verdict from
  an assistant and another from its own CI.

## [0.97.0] - 2026-08-16

### Added

- **The report says what gate produced the verdict.** A verdict is only as meaningful as the
  policy behind it, and a gate can be narrowed or switched off from the command line without
  leaving a trace in the report:

  ```
  Draugr — PASS   (draugr-demo 1.0)

  Controls:
    secrets  pass   1 high

  Gate: fails on critical.
  ```

  A narrowed gate or `--no-gate` is stated in the default view, because a pass under a narrowed
  gate otherwise looks exactly like a pass under a full one — and `--no-gate` exits 0 on a verdict
  of FAIL, so anything reading the exit code is told the opposite of what the report says. A
  stricter gate says nothing until asked: it can only fail more, and the failure speaks for
  itself. `--evidence` and `--report evidence` state the gate whatever it is.

  Where the policy lives is unchanged. It stays in the descriptor beside the other gate settings,
  and configuration remains a default a Saga overrides rather than a floor it cannot lower — a
  floor is not something a CLI running on the reader's own machine can keep, and one that can be
  quietly lowered is worth less than no floor plus a visible record.

### Changed

- **The gate takes the severity words the report prints.** `--fail-on`, `--fail-on-new` and
  `config.gate.controls` now take `critical`, `high`, `medium` or `low` — the bands in the counts
  beside them — instead of the SARIF levels `error`, `warning` and `note`.

  ```bash
  draugr scan draugr.saga.yaml --fail-on critical   # newly expressible
  ```

  `critical` had no SARIF level of its own, so until now it could not be named: it travelled as
  `error`, together with everything high. The old words still work everywhere and mean `high`,
  `medium` and `low`, so pipelines and descriptors written against them keep working.

### Fixed

- **A finding the report calls `high` now fails a gate set to high.** The gate compared the SARIF
  level a scanner wrote, while the report shows the band a finding's CVSS score puts it in. Those
  are different ladders — a scanner can publish a 7.8 as `warning` — so a finding listed as `high`
  could pass a gate its reader believed was set to catch it.

  This can fail builds that previously passed, and that is the point: the findings it now catches
  were always in the report. It cuts the other way too — a finding a scanner marked `error` but
  scored as a medium is a medium, and no longer fails a gate set to `high`. The verdict and the
  report now describe the same finding the same way.

## [0.96.0] - 2026-08-16

### Added

- **`--group action` shows the fix list as things to do rather than things that are wrong.** One
  row per action, saying how many findings it clears and where:

  ```
  Fix first — 5 actions clear 19 findings:
    P1  Upgrade Jinja2 2.10  sca · 6 findings
        fixed in 2.10.1, 3.1.6, 3.1.5 and 3 other releases — take the latest
    P1  Remove the credential  secrets · 4 findings
        docs/example.yaml:65 · scripts/build.ps1:164 · test/app.yaml:75
  ```

  A library a year out of date carries a dozen findings and one upgrade; the same
  misconfiguration in three Dockerfiles is one habit. Listing those as a dozen and three rows
  makes the repetitive work crowd out the rest.

  Findings on infrastructure your provider operates are not in this list at all — they are
  reported and counted on their own line. Actions are ranked by the worst priority they clear,
  never by how many: an action clearing one P1 outranks one clearing forty P4s.

  **Opt-in for now**, with one finding per row remaining the default. Grouping is only right once
  a descriptor says which images you build and which infrastructure you operate — without that, an
  action row states a fix nobody can apply, where a finding row merely reports something true you
  can look up. The report files are unchanged either way.

- **A concepts page explaining the fix list** — how findings become actions, how they are ranked,
  and how `operatedBy` and `builtBy` change what Draugr recommends. `--group` points at it.

- **`draugr explain <rule>` says what a finding means and how to fix it**, from the scan's own
  report.

  ```
  kube-bench/cis/4.3.1
  Ensure that the kube-proxy metrics service is bound to localhost (Automated)

  How to fix
    Modify or remove any values which bind the metrics service to a non-localhost address.
    The default value is 127.0.0.1:10249.
  ```

  A rule id and a truncated line are enough to rank a finding and not enough to decide anything.
  Scanners publish remediation text and Draugr has been recording it all along — there was just
  nowhere to read it, so the identifier sent you to whatever a search engine offered, which for a
  benchmark is a registration form in front of a PDF.

  Takes the id in full or the part that is unambiguous: `4.3.1` finds `kube-bench/cis/4.3.1`.

- **`builtBy` says whether you build an image or only run it**, and the fix list stops telling you
  to do the impossible.

  ```yaml
  images:
    - image: registry.example.com/vendor/redis:8.2.2
      builtBy: upstream     # self (default), or upstream for one somebody else publishes
  ```

  Nobody can upgrade a library inside an image they do not build — the fix is a newer image, or a
  wait for whoever publishes it. Findings in an `upstream` image now group into one action per
  image instead of one per package:

  ```
  P1  Update istio/install-cni:1.30.0  images · 184 findings · upstream
      CVE-2026-8925 +183
  ```

  On a real cluster scan that turned 80-odd rows telling the reader to upgrade libraries they
  cannot reach into five rows naming five images they can. `self` remains the default, because a
  descriptor written by hand describes what a team builds; a hint points at the setting when a run
  finds image vulnerabilities and no image has said either way.
- **Configuration can hold how you like the report**, and has a guide of its own.

  ```yaml
  output:
    group: action
    evidence: false
    top: 20
  ```

  `draugr scan` has 27 flags and most of them answer the same question every time you run it on a
  given machine. Rendering preferences now live in `draugr.config.yaml` alongside `tools`,
  `cache` and `controllers` — a preference belongs to a person or a machine, not to an
  application, and putting one in a descriptor asserts it on everyone else who scans that
  application.

  Flags still win, including when what you typed is the zero value: `--top 0` means show
  everything, and a configured cap does not override an explicit instruction.

  The new [configuration guide](docs/guides/configuration.md) covers where the file is read from,
  the question that decides whether a setting belongs there or in a Saga, and a worked example of
  a platform team setting defaults for every repository in a runner image.

- **`--evidence` shows what stands behind the verdict, and `--report evidence` writes it down.**

  Tool provenance, the scanned revision, and what the run cost are no longer in the default view.
  Each is justified on its own, and together they were most of what came before the findings — a
  developer opening a terminal is asking what to fix, and answers to questions they have not asked
  push the answer to the one they have off the screen. An auditor is a real reader, just not the
  default one.

  Both deliveries render from the same code, so they cannot disagree about what a run did.

  What stays in the default view is whatever changes what the verdict means, rather than
  supporting it: a control that did not run, a finding suppressed with nobody accepting it, a
  cache hit on a mutable reference, and **what each control was measured against** — which carries
  what it did not cover, such as the operations a spec-driven scan was not allowed to send. So do
  the receipts: what the scan did to your systems, and the SBOM it produced.

- **A component whose resources could not be scanned reports `ERROR`, not `pass`.**

  ```
  Components:
    istio-system    ERROR   3/3 images not scanned
  ```

  A control that could not run found nothing by looking at nothing, so a clean verdict beside it
  covers less than it appears to. The count carries its denominator, because "3 images not
  scanned" does not say whether that is all of them or three of ninety.
- **Findings say whether you can act on them**, and a descriptor can say who operates a cluster.

  ```yaml
  infrastructure:
    - kind: kubernetes
      ref: prod-cluster
      operatedBy: provider     # self (default), or provider for a managed service
  ```

  On a managed cluster the control plane, API server and etcd are not reachable — there is no host
  to log into and no file to change — so findings about their configuration are reported and
  counted but are not work this team can do. RBAC, Pod Security, network policy and node settings
  stay yours whoever runs the cluster underneath, and are unaffected.

  Every finding now classifies its remediation: a version to upgrade to, a release underneath to
  move, somebody else's to fix, or nothing published yet. Machine-readable for now — what the
  console does with it comes next.

- **The progress line says when jobs are failing**, as they fail:

  ```
  scanning 9/17 · 8 failed · sast/semgrep
  ```

  A run whose image jobs are all failing to authenticate is one to stop and fix. Learning that
  only from the report means waiting out a scan that was never going to cover them.

- **Findings say when their operating system is past end of service life.** Trivy reports it and
  Draugr was parsing past it.

  It changes what a finding means. On a supported release, "no fix available" is a state that
  ends when the vendor publishes one; past end of service life no fix is ever coming, and
  upgrading the release is the only thing that resolves those findings — usually the largest
  single reduction available, because it moves the whole OS layer at once.

  Carried on the finding and in the SARIF, alongside the image and operating system it describes.

- **Image findings say which layer they came in on, and the build step that put them there.**

  An image's findings divide into ones this component introduced and ones it inherited, and only
  the first are fixable without rebasing. Each finding now carries its layer — position, and the
  instruction verbatim from the image's own history, such as
  `RUN /bin/sh -c apt-get update && apt-get install -y curl` — which names the line to change.

  Draugr does not name a base image: an image records nothing about what it was built `FROM`, and
  where a multi-layer base ends is not in there either. The layer and its build step are facts;
  a base image name would be a guess in a field a reader would trust.

### Changed

- **Cache entries are named `.json.gz`**, which is what they have been since they were compressed.
  Entries written by an earlier version are not read, so the first scan after upgrading repopulates
  the cache — a cache is disposable and this costs one cold run. Entries under the old name are
  removed as their keys are rewritten; deleting the cache directory clears them all at once.

- **Findings you can act on are listed first within their priority band.** A package with a fix,
  then a release that can be moved, then one with no published fix, and last the findings that
  belong to a provider.

  It does not change the priority. That feeds the gate, so demoting a finding because nobody here
  can fix it would weaken a build gate as a side effect of annotating a descriptor — and the risk
  is unchanged either way: a vulnerable control plane is exactly as dangerous whether or not the
  fix is yours. This is what `operatedBy` and `builtBy` do when the fix list is ungrouped.

- **kube-proxy checks count as the provider's on a managed cluster.** Section 4.3 of the benchmark
  was treated as yours because kube-bench files it under the same "node" heading as the kubelet —
  but every managed platform runs kube-proxy as a DaemonSet it owns, so a reader told to change
  the address it binds to has nowhere to make the change. The kubelet stays yours, because node
  pool settings usually reach it.

- **Everything a run writes is recommended under `.draugr/`** — `.draugr/out/` for reports,
  `.draugr/cache/` for the result cache — beside the descriptor and exclusions Draugr already
  keeps there. One directory to ignore in git rather than several names.

  `draugr explain` looks there first, and still reads `draugr-out/` and `.draugr-out/`, the names
  that came before. Neither path is imposed: `-o` writes where you point it, and caching stays
  opt-in.

  The GitHub Action and the GitLab template keep writing to `draugr-out` for now. A pipeline that
  uploads `draugr-out/results.sarif` would not fail if that moved — it would upload nothing, and
  the security tab would quietly empty — so they move on their own, deliberately.

- **The cache caveat counts rather than names.** It listed the image references, which repeated
  what the marked rows already say and, on a descriptor with dozens of images, put a list nobody
  reads at the foot of the one they do. What the count adds is the part the rows cannot say —
  one image out of thirty is a different report from thirty out of thirty. Which ones is in the
  JSON and in `--evidence`.

- **Tips are shorter and read as one voice.** They ranged from 103 to 201 characters and were
  written one at a time; a tip interrupts somebody reading a report, so it has to earn the
  interruption in the space of a glance. They now share a shape — an observation and what to do
  about it — and a test holds them to it, because each addition is individually reasonable and
  that is how a tip block becomes furniture.

- **Action rows keep a way into the findings they stand for**, and lost the version noise:

  ```
  P1  Upgrade libcrypto3 3.6.0-r3  images · 54 findings
      chainguard-sync/redis:8.2.2 · chainguard-sync/argocd:3.2.11 · CVE-2026-31789 +53
  ```

  Grouping answers *what do I do* and had taken away *what exactly is wrong*, which is the
  question a reader has next: the rule identifier is gone from the row and with it the link to
  what the scanner published about it. One is named and linked now, and the rest are counted.

  The version to upgrade to moved into the title, and only when every advisory in the group
  agrees on one — a list of four near-identical OS package releases said little and filled the
  line.

  Image references drop the digest and the registry host for display. A digest-pinned reference
  from a private registry runs past 130 characters, and two of them left room for nothing else;
  the digest is what makes a scan reproducible and is still in the report and the SARIF.
- **The cache caveat is shorter, sits below the findings, and marks the rows it applies to.**

  ```
  P1  Move off debian 11.11 — past end of service life  images · 277 findings · from cache
  ...
  from cache: draugr-baseimg-test:1 was reused on a tag, so may describe an earlier build. Pin a digest.
  ```

  It was three lines of prose above the fix list, competing with the thing it is a caveat about
  and leaving the reader to work out which rows it applied to. An action is marked only when
  *every* finding in it came from a reused entry, since one stale row among three current ones is
  not a stale action.

### Fixed

- **A descriptor that declares `config.reports` with nowhere to write them says so.** Declared
  reports are rendered for publishers to deliver; with no publisher and no `-o` they were built
  and discarded in silence, which reads exactly like a run that wrote them.

  ```
  config.reports declares html, markdown and this run had nowhere to write them — pass -o <dir>, or add a publisher.
  ```

  A warning rather than an error: a descriptor written for a pipeline that has publishers is
  reasonable to run locally without one.

- **CIS check titles drop the `(Automated)` and `(Manual)` suffix.** That is the benchmark's
  vocabulary for whether a recommendation can be *assessed* programmatically. It says nothing
  about the finding or its fix, a reader sees it beside something they have been told to act on
  and reads it as a claim about the remediation, and it costs a dozen characters of a line that
  is already truncated. Draugr already draws the distinction it encodes: a check the tool could
  not settle comes back as a warning rather than a failure.
- **Effects, the SBOM line and the cache caveat reappear in the default listing.** They were
  reachable only from the row-per-finding view, so the grouped default — what almost everyone
  sees — silently dropped them, including the record of what a scan did to somebody's systems.

- **The progress display shows every scanner and marks each one as it finishes**, instead of one
  line listing whatever is in flight:

  ```
  Scanning 7/12  2 failed
    ✓ sast/semgrep                       1/1
    ▸ images/trivy                       2/5, 2 failed
    · sca/trivy-fs                       0/3
  ```

  A scanner used to vanish the moment it completed, so a reader watching could not tell work that
  had finished from work that had not been reached — and those call for different patience. Each
  row now stays and changes state, with colour reinforcing the mark rather than carrying it, so
  the display reads the same without colour.

  Still only on a terminal, and erased before the report.
- **A contended tool cache is reported once, with its total, instead of a line per wait.** Draugr
  plans concurrent jobs that share a scanner's cache, so they queue on it — and with three retries
  per job, a scan with many images could fill the screen with identical `waiting for the scanner
  cache` lines before reporting anything.

  Those lines are now `debug`, where they serve whoever is diagnosing contention. What a scan that
  took three times as long owes its reader is the total, and that now sits beside the duration:

  ```
  Ran 17 jobs in 18.2s — 4 from cache, 11s waiting for the trivy cache.
  ```

  One figure a reader can act on, rather than several that overlap and cannot honestly be added up.

- **A component whose scans failed no longer reports as passing.** A component whose whole surface
  is three container images, none of which could be pulled, rendered as `pass  no findings` —
  nothing looked at it, so there were none to have, and the row invited exactly the wrong reading.

  It now reports what went unexamined, against what the component has, beside the findings when
  there are both:

  ```
  Components:
    api   FAIL   P1 2  P2 2  sca   1/4 images not scanned
    mesh  ERROR  3/3 images not scanned
  ```

  The fraction is the point: three images not scanned is a component nobody looked at when it has
  three, and a gap in one that was mostly covered when it has thirty. A target one scanner failed
  on and another read is not counted — it was examined.

  The `! … did not complete — this verdict does not cover it` line is gone with it. It was
  imprecise where this is exact: a control can fail for one target and succeed for others, so
  saying the verdict does not cover a whole control was wrong whenever part of it ran.

- **`--report evidence` works.** The format was registered as a document and given a filename but
  never added to the renderer registry, so the CLI rejected it as unknown while the renderer's own
  tests passed — they called it directly. A test now crosses the two lists in both directions.

- **A failure message no longer breaks the URL in it.** Wrapping split any token longer than the
  line at the margin, so the endpoint a scanner could not reach arrived in two halves and could
  not be copied — which is the only reason it is in the message. Long tokens now overflow whole,
  and a truncated line is cut at a word boundary rather than mid-word.
- **The progress line no longer prints over the report.** It was erased when the command returned,
  which is after the report has been written — so on a terminal the verdict arrived welded to a
  job counter (`scanning 17/17    Draugr — FAIL`). It is now cleared the moment the run finishes,
  before anything is rendered.

## [0.95.0] - 2026-08-15

### Added

- **Image findings say which image and which operating system they came from**, and a new
  `gitlab-container-scanning` report files them where GitLab looks for them.

  GitLab routes findings by report type — its deduplication, its merge-request widget and its
  approval policies all key on it. Container findings previously arrived only through Code
  Quality, so a container-scanning approval policy looked in a report that did not exist and
  found nothing, which reads as a clean image.

  ```bash
  draugr scan draugr.saga.yaml -o out/ --report gitlab-container-scanning
  ```

  The image reference and the operating system are now fields on every image finding, in the
  report and in the SARIF, so `draugr diff` and every platform format still have them on the
  second read. A finding whose image has no identifiable distribution — scratch, distroless — is
  left out of this report rather than given an invented one, and still reaches a reviewer through
  `gitlab-codequality`.

### Changed

- **Image scans read Trivy's JSON rather than its SARIF**, which is where the package identity and
  the operating system are. Image findings now carry the same structured package — name, version,
  the version that fixes it, and a purl — that dependency findings already did.

## [0.94.0] - 2026-08-15

### Added

- **`sca` can find JavaScript that never reaches a lockfile**, with an opt-in retire.js scanner:

  ```yaml
  config:
    controllers:
      sca:
        retirejs: { enabled: true }
  ```

  Lockfile-based scanning answers for what the package manager installed. Front-end code routinely
  ships JavaScript it did not — a library pulled from a CDN, a vendored `.js` under `static/`,
  bundled output shipped without its manifest — and a repository serving a five-year-old jQuery
  **scans clean today**: the control runs, reports, and passes.

  Findings carry package identity (name, version, the version that fixes it, and a `pkg:npm/…`
  purl), are reported under their CVE where one exists, and say how the library was recognised —
  which is the answer to "why is this not in my lockfile".

  **`draugr tools install retire` provisions it**, the way Semgrep is provisioned: retire.js
  publishes to npm rather than as a binary, so the install comes from a lockfile built into the
  Draugr binary, with every package verified against its integrity digest and install scripts
  disabled. It needs Node 18 or newer. Its advisory database is cached under
  `~/.draugr/data/retirejs` rather than `/tmp`, so it survives a CI job and travels with an
  air-gapped install.

_Nothing yet._

## [0.93.0] - 2026-08-15

### Added

- **`dast` can scan an API from its OpenAPI specification.** An API has no HTML to crawl, so
  probing it blind reaches whatever the scanner can guess. Point it at the document instead:

  ```yaml
  hosts:
    - url: https://staging.example.com
      spec:
        path: ./openapi.yaml
        methods: [get, post]      # absent → GET and HEAD only
  ```

  **The scan targets the endpoint you declared, never the one the document names.** A specification
  whose `servers:` block says production would otherwise send probe traffic at production while
  your descriptor said staging.

  **Read-only unless you name write methods.** A specification lists `DELETE` too, and a scanner
  handed one will use it — a default run against a three-operation document sent nine `DELETE`
  requests. Operations whose method you have not named are removed before the scanner sees the
  file, so the restriction does not depend on the tool behaving.

  The run reports what it excluded, and how many operations declare parameters it could not supply,
  so a scan that covered part of an API does not read like one that covered all of it.

- **`dast` can authenticate.** An unauthenticated scan of an application that requires a login
  tests the login page — everything behind it goes unexamined, and the report reads as though it
  were checked. Declare the credential on the endpoint:

  ```yaml
  hosts:
    - url: https://api.example.com
      auth:
        type: bearer                 # or: type: header, header: X-API-Key
        tokenEnv: DRAUGR_API_TOKEN
  ```

  **There is no field for the credential itself.** `tokenEnv` names the variable holding it; a
  descriptor is committed, so a token written into one is a leaked token. The value is read at the
  moment of the scan, handed to the scanner in a `0600` file, and removed afterwards — never on a
  command line, where a process list would show it, and never in a cache key or a report.

  **An unset variable fails the scan** rather than quietly falling back to anonymous, which would
  produce the exact pass this prevents. The report records that the scan authenticated and which
  variable it read, so an authenticated run is never mistaken for an anonymous one — and the cache
  key carries the same marker, so adding credentials invalidates results gathered without them.

_Nothing yet._

### Fixed

- **Editors no longer offer every control name twice** under `config.controllers`. The schema
  described the allowed keys in two places at once — once as the controls this build serves, each
  with its own options, and again as a list of the same names — so completion had two sources for
  one set of keys.

  It now says it once, and says it more strictly: an unknown control under `controllers` is a
  schema error in your editor rather than a shape that validates there and is rejected when Draugr
  loads it.

## [0.92.0] - 2026-08-14

### Added

- **`draugr doctor` now says what nothing is looking at.** Every tool being present is only half of
  "will this scan tell me what I think it will" — the other half is whether any enabled control
  examines what the descriptor declares. A component declaring images while the `images` control is
  off scans clean having never looked at them, and doctor is the command you run *before* the scan
  to find that out:

  ```
  Not checked:
        api declares hosts, and headers, tls are not enabled
        api declares images, and images is not enabled
  ```

  It comes from the same place `draugr scan` gets it, so the two cannot disagree, and `--json`
  carries it as `uncoveredSurfaces`.

  **Reported, not failed.** A deliberately narrow descriptor is legitimate, and a preflight that
  fails on a choice you made is one you learn to ignore. Pass **`--fail-on-uncovered`** when you
  want it enforced — usually in CI, against a descriptor meant to be complete. A missing tool still
  outranks it: that stops the scan outright, while an uncovered surface only narrows it.

### Changed

- **`draugr scan --help` groups its flags by what you are trying to decide** — what is scanned,
  what fails the build, exploitability data, output, caching, and running the scan — instead of
  listing thirty-odd of them alphabetically. Alphabetical order put `--artifact-min-priority` nine
  lines from `--min-priority` when the two are one decision.

  The CLI reference is grouped the same way, and `--report` now appears in it: it was explained in
  prose but missing from the table listing every flag.

  Nothing about parsing, precedence or completion changes — only how help is printed.

### Fixed

- **A cached image scan now says when its key was a tag rather than a digest.** Draugr's cache is
  content-addressed, which holds for a repository at a revision and for an image pinned to a
  digest — but not for `acme/api:latest`, whose name is stable while the bytes behind it are not.
  A rebuilt tag kept the same key, so the previous image's findings were served with nothing to
  say so.

  The findings are still reused, and the report now tells you which ones rest on that:

  ```
  Reused from cache, keyed on a tag: acme/api:latest — a tag can be rebuilt, so these findings
  may describe an earlier image. Pin a digest, or re-scan with --cache-require-digest.
  ```

  It appears only when a result was actually reused — a fresh scan of a tag read whatever that tag
  points at now — and `--format json` carries the same list as `stats.unpinnedCacheHits`. Pinning a
  `digest:` in the descriptor removes the caveat, and `draugr survey` records the running digest
  for you.

_Nothing yet._

## [0.91.0] - 2026-08-14

### Added

- **Anchore Grype as a second scanner for `images` and `sca`.** Trivy still runs by default;
  Grype is opt-in, per project or per component, and both run together when you enable it:

  ```yaml
  config:
    controllers:
      images:
        grype: { enabled: true }
      sca:
        grypeFs: { enabled: true }
  ```

  Two matchers over the same image or the same dependency tree draw on different advisory
  sources — Grype's include Chainguard, Wolfi, Bitnami and the GitHub Security Advisories
  alongside the usual distribution trackers — so where they disagree, that is worth knowing.

  `draugr tools install grype` provisions it, pinned and checksum-verified, and `draugr doctor`
  reports whether its vulnerability database is present and current enough to scan with. Grype
  refuses a database older than five days, so a binary on `PATH` is not yet a scanner that can
  run, and doctor says so before a scan finds out.

  Findings are reported under their CVE rather than the advisory identifier the source happened
  to use, so a vulnerability Grype and Trivy both find is recognisably the same one in both rows.
  `byCve: false` turns that off.

  Two things to know before you enable it. **Finding counts rise**, because a flaw both scanners
  find is reported twice — once under each tool's rule identifier — and nothing yet folds the pair
  into a single finding with two observations. And **an exclusion needs a trailing `*`** to cover
  both: Grype names the package in its rule identifier (`CVE-2020-14343-pyyaml`) where Trivy does
  not, so `rules: ["CVE-2020-14343"]` suppresses one and silently leaves the other standing, while
  `rules: ["CVE-2020-14343*"]` covers both.

  For an air-gapped runner, `GRYPE_DB_UPDATE_URL` points at an internal mirror and
  `GRYPE_DB_CACHE_DIR` relocates the cache; `--offline` stops Grype checking for updates at all.
  See the [air-gapped guide](docs/guides/air-gapped.md).

- **`draugr survey azure repos` writes a descriptor from Azure DevOps.** One component per Git
  repository, with its clone URL and default branch, for a whole organization or for one project:

  ```bash
  draugr survey azure repos --org acme -o draugr.saga.yaml
  draugr survey azure repos --org acme --project Platform -o draugr.saga.yaml
  ```

  The project is optional because the two answer different questions — one project is a team's
  surface, the organization is the estate. Authentication reads `AZURE_DEVOPS_EXT_PAT` (what the
  `az` CLI already exports), then `AZURE_DEVOPS_TOKEN`, and needs the **Code (read)** scope. An
  Azure DevOps Server instance is named by `AZURE_DEVOPS_URL`, including its collection.

  Repositories that are disabled or have no commits are skipped and reported, rather than written
  into a descriptor whose clone will fail. Without a token the survey warns that it saw public
  projects only: the descriptor that results is valid and complete-looking, and missing every
  private repository.

  Azure DevOps answers an unauthenticated or under-scoped API request with `203` and a sign-in
  page rather than a `401`, so that case says which of "missing", "expired" or "wrong scope" to
  check instead of reporting a status code that means "this is fine, from a cache".

### Fixed

- **`draugr survey github repos` now reaches GitHub Enterprise Server.** It reads `GITHUB_API_URL`
  — the same variable the `github-pr-comment` publisher already uses, and the one GitHub Actions
  sets for you on a GHES runner — so a survey in CI needs nothing configured, and a survey from a
  workstation needs one variable:

  ```bash
  GITHUB_API_URL=https://github.example.com/api/v3 \
    draugr survey github repos --org acme -o draugr.saga.yaml
  ```

  Previously the surveyor always asked github.com, whatever the publisher was pointed at, so the
  one command whose job is to write your descriptor for you was unavailable to the organizations
  most likely to have hundreds of repositories to write down.

## [0.90.0] - 2026-08-14

### Added

- **A dependency finding says which package it is about.** Scanners have always known — Trivy's
  message reads `Package: flask`, `Fixed Version: 0.12.3` — and only ever said it in prose, which
  is a fact formatted for a human and unavailable to anything else. Findings now carry the package
  name, installed version, fixed version, purl and ecosystem as fields, through the report and the
  SARIF file both.

  Draugr reads Trivy's JSON rather than its SARIF to get them. Nothing is lost in the swap — the
  rule documentation, the advisory link and the CVSS score behind `security-severity` are all in
  the JSON under other names — and the location improves: it is now the manifest the package was
  declared in (`requirements.txt`) rather than the root that was scanned.

- **`gitlab-dependency-scanning`**, which that unblocked. GitLab's schema requires a structured
  package and version on every finding, so the format could not exist while the only copy of
  either was inside a sentence. Verified against GitLab's published schema.

  `container_scanning` is still absent: it requires an image and an operating system that image
  findings do not yet carry as fields, and a required field filled with a guess is worse than a
  report that does not exist.

### Changed

- **The Action and both CI templates provision Semgrep with `draugr tools install`**, like every
  other scanner. Each carried its own `pipx` line because Draugr could not install it; now that it
  can, one command provisions everything the descriptor's controls need. The GitLab template's
  `DRAUGR_SEMGREP` switch is gone with it — there is nothing left for it to turn off.

  A GitLab runner still needs a **Python 3.10 or newer** image, for a different reason than before:
  Draugr uses an interpreter to build the environment it installs Semgrep into.

  Draugr's own self-scan is the exception, and structurally so: it provisions its scanners before
  the step that downloads Draugr, so it cannot use Draugr to do it.

## [0.89.0] - 2026-08-13

### Added

- **`draugr tools install semgrep` works.** Semgrep was the one scanner Draugr could not provision,
  so every integration carried its own `pipx` line and `doctor` reported it as somebody else's
  problem. It is installed like everything else now.

  It arrives by a different route because it publishes no release binary — its GitHub releases
  carry no assets at all. Draugr builds a virtual environment it owns under `~/.draugr/venv/` and
  installs the pinned set from PyPI with `--require-hashes`, then puts a launcher beside the other
  tools. **Python 3.10 or newer** is required, and `doctor` names it when missing rather than
  letting a scan fail with `sast` reporting that it could not run.

  The provenance claim is the same one a pinned release archive makes, and covers more: every
  artifact in the resolved tree — dependencies included — matches a digest recorded in this build
  of Draugr, so `semgrep` reports as `pinned` rather than `external`. Where the pinned set does not
  cover a platform, Draugr installs the pinned version unhashed and records `unverified` rather
  than claiming a check it did not make.

  A second install method rather than a special case, so the next scanner that ships only as a
  package drops in instead of becoming another exception.

### Fixed

- **`draugr validate` rejects a report format or publisher kind this build does not have**, and
  names the nearest one. It used to accept them: the registries live in packages the descriptor's
  own validation cannot import, so it could only check the fields were present. The failure then
  surfaced at publish time, after every scanner had run — a four-minute scan ending in a typo a
  check catches in milliseconds.

- **One unrenderable report no longer costs you the rest.** Every configured format was rendered
  before any was delivered, and the first failure returned — so a single bad format meant no
  evidence at all from that run, including the reports a pipeline downstream was waiting on. What
  renders is now delivered, and what did not is reported alongside it. A run where nothing rendered
  still fails, naming every reason rather than the first.
- **A sticky pull-request comment stays sticky past the first hundred comments.** GitHub returns
  comments a page at a time, and the publisher read one page — so on a pull request with a real
  conversation on it the marker fell off the end, no existing comment was found, and a fresh report
  was posted every run. It degraded by adding noise rather than by failing, exactly where a long
  thread makes the one comment worth having. The listing is now followed to the end.

  Azure DevOps needs no equivalent: its API documents itself as returning all threads in a pull
  request and offers no paging parameters, so there is nothing to follow.

## [0.88.2] - 2026-08-13

### Fixed

- **GitLab now reads the properties in the SBOM at all.** The document did not declare
  `gitlab:meta:schema_version`, which GitLab requires before it will parse any `gitlab:` property.
  Its absence is quiet: packages still appear with names, versions and licences, because those are
  plain CycloneDX, and GitLab infers the packager from a purl on its own — so the dependency list
  looked nearly right while *Location* stayed empty and GitLab's own dependency scanning never ran
  against the SBOM.

## [0.88.1] - 2026-08-13

### Fixed

- **CI builds on an exact Go patch release.** The workflows asked for `1.26`, and setup-go's version
  manifest lags go.dev by a day or two — so a floating minor resolves to yesterday's patch, and
  `govulncheck` fails every pull request for stdlib vulnerabilities that were fixed in the newer
  one and that no pull request introduced. The release workflow is pinned too: the binary people
  install should be built on the toolchain the gate was checked against.

- **The dependency list's Location column is filled in.** `gitlab-cyclonedx` named the manifest on
  every package and not on the document, and GitLab reads the document-level property for that
  column — its own analyzers emit one SBOM per manifest, where Draugr emits one covering everything
  it scanned. Where every package came from the same file the two shapes agree and the path is now
  stated at both levels. With several manifests it is stated per package only: there is no single
  answer, and picking one would attribute a package to a file that does not declare it.

## [0.88.0] - 2026-08-13

### Added

- **`gitlab-cyclonedx`**, so GitLab can actually read the SBOM. GitLab accepts CycloneDX 1.4–1.6
  and Syft emits 1.7, so the SBOM was reported as *"could not be parsed"*; and the manifest each
  package came from, plus its package manager, have to be stated in GitLab's own property namespace
  or the Dependency List shows *Location* and *Packager* as **unknown** — and GitLab will not run
  its own dependency scanning against it at all.

  Both facts were already present, under Syft's names and inside each purl. The new format renders
  a view of the SBOM with them translated, at a spec version GitLab reads. Draugr's own SBOM is
  written beside it and unchanged, so nothing else that consumes it pays for this.

  Enable `config.sbom` and the GitLab template does the rest. With no SBOM to render the format
  says so rather than writing an empty document.

### Changed

- **GitLab reads as a first-class target everywhere, not just in its own guide.** The README and
  the quickstart named the GitHub Action as *the* way to run Draugr in CI; all three platforms now
  sit side by side with what each one's findings land in, and the quickstart says plainly that
  anywhere else is the binary and an exit code. `examples/gitlab-ci.yml` is a complete commented
  pipeline to copy, `examples/reporting.saga.yaml` declares the GitLab publisher and formats
  alongside the GitHub one, and the code-scanning guide points GitLab readers at the equivalent
  that is not an upload.

## [0.87.0] - 2026-08-13

### Added

- **GitLab's Dependency List and License Compliance tab are populated.** Both read a CycloneDX
  SBOM rather than a report of their own, and Draugr's SBOM already carries SPDX identifiers in
  each component's `licenses` — the only form GitLab reads. The template collects
  `draugr-out/sbom-*.cdx.json`, so enabling `config.sbom` in the descriptor is all it takes, and
  one artifact fills both: every package with its version and its licence. Ultimate tier.

- **`DRAUGR_GATE_DEFAULT_BRANCH`** in the GitLab template, because gating the default branch and
  populating GitLab's merge-request widgets turn out to be mutually exclusive. GitLab baselines
  those widgets against the default branch's last *successful* pipeline, so a project whose default
  branch legitimately fails the gate never establishes one — the reports upload and there is
  nothing to compare them against. On by default, since a gate that does not fail is not a gate;
  set it to `"false"` to keep the default branch green and reporting, and leave gating to the
  merge-request path. The guide gives the trade-off as a table.

### Fixed

- **The GitLab template's merge-request diff compares the right two trees.** It named the base
  descriptor while standing in the head checkout, and a component's `url: .` resolves against the
  working directory — so both scans read the head, every diff reported no change, and the
  differential gate could not trip. It failed green, which is the only way a gate fails that nobody
  notices. The base is scanned from inside its own worktree now, as the GitHub Action already did.

- **The GitLab template's merge-request diff has something to diff.** `--report` replaces the
  default `json,sarif` rather than adding to it, so a job asking only for GitLab's own formats
  wrote no `results.sarif` — and the diff then failed on a missing file, which points at the diff
  rather than at the report list that caused it. The template names `sarif` explicitly, and a test
  now checks that whatever the template diffs is a format it asked the scan to write.

## [0.86.2] - 2026-08-13

### Fixed

- **The `secrets` control works in a container.** Draugr asked Gitleaks to write its report to
  `/dev/stdout`, which is a symlink to the process's own file descriptor — opening it is not the
  same as writing to the descriptor it inherited, and where stdout is a pipe (every containerised
  runner: GitLab CI, a GitHub Actions container job, a Kubernetes runner, a local `docker run`)
  the tool exited successfully having written nothing. The scan then reported
  `parse gitleaks SARIF: unexpected end of JSON input`, which blames the JSON for a plumbing
  problem. The tool is handed a real file now.

- **`--log-level debug` no longer prints a repository's credentials.** Planning logged the whole
  target struct, and a checkout's URL or its resolved git remote carries whatever was used to fetch
  it — a CI runner writes a token straight into the remote, so this affected any pipeline running
  at debug, whether or not the descriptor mentioned a credential. The log now records the target's
  identity, which is credential-free by construction and already what reports and cache keys use.
  A host reached with credentials in its URL is covered too.

  If you have run Draugr at `--log-level debug` — or with `--log-file`, which records at debug
  regardless — in a pipeline that clones over HTTPS with a token, treat that token as exposed and
  rotate it.

- **The GitLab template now runs the scanners it provisions.** It ran on Alpine, where the tools
  Draugr distributes are built against glibc and Semgrep's wheels do not install at all — so a
  pipeline installed Draugr, started, and reported `sast` and `secrets` as controls that could not
  run. It uses a glibc image, installs Semgrep (`DRAUGR_SEMGREP`, on by default), and marks the
  checkout safe for git, which a runner that clones and executes as different users otherwise
  refuses to read.
- **`draugr doctor` is invoked correctly by the template.** It was passed `--saga`, which that
  command does not take; the surrounding `|| true` swallowed the error, so the step reported
  success and never ran. Both CI templates are now checked against the real command tree, so a
  flag a template passes has to exist.

## [0.86.1] - 2026-08-13

### Fixed

- **`draugr scan --report --help` lists every format there is.** It restated them as a fixed
  string, so a format could ship, work, and appear nowhere a user looks for the list — the GitLab
  reports were missing from it. Built from the registry now, as `--format` already was.
- **The GitLab template's documented `include:` now works.** It showed `include: project:`, which
  resolves against your own GitLab instance — and Draugr is not on it, so the pipeline failed with
  a project-not-found error that reads like a permissions problem. The form is
  `include: remote:` with the raw URL of a pinned tag, and the guide says what to do when a runner
  has no route to it.
- **A publisher that cannot deliver no longer hides `draugr diff`'s verdict.** With `--publish`, a
  failure to post the comment was returned instead of the gate result, so a merge request that
  introduced a P1 reported a missing token and never mentioned the finding — sending a reader to
  fix a credential when what actually happened is that the change should not merge. The verdict is
  now the outcome and the delivery problem is reported alongside it, which is how `draugr scan`
  has always reconciled the two. A run that could not publish still exits non-zero.

## [0.86.0] - 2026-08-13

### Added

- **Draugr comments on GitLab merge requests.** The new `gitlab-mr-comment` publisher posts the
  markdown report as a sticky comment — one note per merge request, updated in place on each
  pipeline run instead of stacking up:

  ```yaml
  config:
    reports:
      - format: markdown
    publishers:
      - kind: gitlab-mr-comment
  ```

  Everything else defaults from the runner, and it no-ops on branch pipelines, so the same Saga
  keeps working outside a merge request and on a laptop.

  `draugr diff --publish` now recognises GitLab too, and posts the delta there rather than choosing
  a publisher that had nothing to say on that runner.

  One thing to set up: `GITLAB_TOKEN` must hold a project or group access token with `api` scope,
  as a masked CI/CD variable. The `CI_JOB_TOKEN` GitLab puts in every job is read-only on the notes
  API, so Draugr names that in the error rather than leaving you with an unexplained 401.

- **Findings reach GitLab's own surfaces, not just a comment.** GitLab does not read SARIF — it
  reads its own schema, collected by the runner as a build artifact — so there are three new report
  formats rather than a publisher:

  ```yaml
  config:
    reports:
      - format: gitlab-sast              # gl-sast-report.json
      - format: gitlab-secret-detection  # gl-secret-detection-report.json
      - format: gitlab-codequality       # gl-code-quality-report.json
  ```

  `gitlab-codequality` shows every finding in the merge request's **Reports** tab on any tier,
  including Free. The two security reports feed the Vulnerability Report and the merge-request
  security widget, which are Ultimate — the guide says which surface needs which plan rather than
  describing the best case and leaving you wondering why nothing appeared.

  Severity is sourced differently on purpose: the security reports carry the flaw's severity,
  because GitLab's approval policies gate on that field, and Code Quality carries Draugr's P1–P4,
  because it is a list a reviewer reads in order. Suppressed findings are in neither — GitLab would
  show one as open and ask again for a decision your Saga already records.

  Dependency and container findings reach the merge request through `gitlab-codequality` for now.
  GitLab's typed reports for those require a structured package name, version and operating system
  that Draugr's findings currently carry as scanner prose, and guessing at a schema's required
  field is worse than not filling it.

- **A GitLab CI template**, the counterpart of the GitHub Action and the Azure Pipelines template:

  ```yaml
  include:
    - project: draugr-dev/draugr
      ref: v0.86.0
      file: /gitlab-ci/draugr.yml
  ```

  On a merge request it scans the head and the merge base and posts the delta, gated on what the
  change introduces. On the default branch it scans and gates the whole descriptor. Both feed
  GitLab's reports.

  It fetches the merge base explicitly, because GitLab clones 20 commits deep by default and the
  commit to compare against is usually not in the checkout — a diff that works on a small test
  repository and fails on a real one.
- **`draugr survey gitlab projects --group <path>`** writes a Saga from a GitLab group, one
  component per project — the counterpart of `survey github repos`:

  ```bash
  draugr survey gitlab projects --group acme -o draugr.saga.yaml
  ```

  Subgroups are included, because a group is a tree and stopping at the top level would produce a
  descriptor that looks like the whole organisation and describes one floor of it. Archived and
  empty projects are skipped with the reason logged. Without `GITLAB_TOKEN` the survey warns that
  it saw public projects only, since the descriptor that results looks complete either way.

### Fixed

- **Two repositories with the same name in different groups are no longer treated as one.**
  Repository references were matched on their last two path segments, so on a forge that nests
  groups — GitLab most of all — `payments/backend/api` and `platform/backend/api` compared as the
  same repository. `draugr diff --repository` then kept the wrong findings, and a pull request
  could be annotated with another team's, on a file this checkout happens to share. Matching now
  uses the whole path, and still accepts a short form: a CI variable saying `org/repo` matches a
  descriptor's full clone URL, as it always did. Ports and credentials in a URL are handled too.

## [0.85.0] - 2026-08-13

### Fixed

- **A pull request is no longer annotated with another repository's findings.** A descriptor can
  describe several repositories — its own components, or ones a `fragments:` entry contributes from
  another project — and their paths are relative to themselves. Uploaded to code scanning here, a
  finding from elsewhere landed on a same-named file in this repository, on a line that does not
  have that problem. The GitHub Action now drops them from the upload; they remain in the scan, the
  artifacts and the pull-request comment. Findings belonging to no repository, like an image's, are
  unaffected.

### Added

- **`draugr diff --repository`** — keep only new findings from one repository, plus those belonging
  to none. What the Action uses for the above, and what to reach for when uploading to any surface
  whose paths anchor to a single checkout.

## [0.84.0] - 2026-08-12

### Fixed

- **Findings in different repositories, or different components, are no longer collapsed into
  one.** A finding's identity did not include the repository it came from, and the component it
  belonged to was written into the SARIF but never read back. Three consequences, each hiding a
  real finding:

  - A component holding two repositories reported **one** finding where both had the same file at
    the same line. The same leaked credential in two projects was reported once, with nothing to
    say the second existed — and the report named both repositories as scanned, so it looked
    complete.
  - `draugr diff` — the pull-request gate — dropped the component when reading a report back, so
    two components sharing a repository collapsed on every pull request.
  - The diff keyed findings on tool, rule, path and message only, so it collapsed them again even
    when the file carried enough to tell them apart.

  The repository now travels with a finding, both it and the component survive a round trip through
  SARIF, and the report shows a `Repository` column when findings span more than one — the same
  rule the `Component` column already follows.

  **This changes what a finding is, so every baseline is new.** The first `draugr diff` after
  upgrading compares old identities against new ones and reports the existing findings as fixed and
  re-introduced. It settles after one run: re-baseline, or expect one noisy pull request.

## [0.83.0] - 2026-08-12

### Changed

- **A rule in a diff is a link to what it means.** `CVE-2018-1000656` in a pull-request comment was
  a string to copy into a search box; it now points at what the scanner published about it — Trivy's
  advisory page for a CVE, the rule's own documentation for a static-analysis finding — falling back
  to NVD or the GitHub advisory database when a scanner published nothing, and to plain text when
  neither applies. In the terminal too, where the link costs no width.
- **The SARIF a pull request uploads carries the rules its findings cite.** A code-scanning alert
  arrived as a bare identifier: no description, and a link guessed from the identifier's shape
  rather than the advisory the scanner named. Only the rules the new findings cite travel — carrying
  the rest would put back the noise the diff upload exists to remove.

## [0.82.1] - 2026-08-12

### Fixed

- **`code-scanning: new` now reaches the caller.** The action's `sarif` output resolved to the scan
  step, while the diff step wrote the new-findings file — so the setting shipped in 0.82.0 wrote a
  file nobody could name, and an upload step still received the complete scan. Nothing failed: the
  run succeeded and the only symptom was the noise the setting exists to remove.

## [0.82.0] - 2026-08-12

### Changed

- **On a pull request, code scanning now receives the findings the pull request introduced.** The
  GitHub Action uploaded every finding in the repository, so a reviewer was annotated with hundreds
  they did not cause and the ones they did were lost among them. In diff mode `outputs.sarif` now
  names a SARIF of the new findings only. Set `code-scanning: all` for the previous behaviour; on a
  push there is nothing to diff against, so the upload is still the complete scan, and
  `outputs.report` is always complete.

  Worth knowing before you upgrade: **code scanning resolves any alert missing from an upload as
  fixed**, so the first PR run closes the alerts for pre-existing findings. That is the point on a
  pull request — those findings are still in the complete scan the default branch uploads.

### Added

- **`draugr diff --format sarif`** — the new findings, and only those, as SARIF. Fixed and
  unchanged are deliberately absent: a fixed finding is no longer there to annotate, and an
  unchanged one is the pre-existing noise this removes.
- **`draugr diff --min-priority P1`** — report only new findings at or above a band, in any format.
  It narrows the diff, never the scans it was computed from; a diff taken from filtered inputs
  reads every finding the filter removed as fixed.
- **`config.reports[].minPriority`**, and **`draugr scan --artifact-min-priority`** — narrow one
  written report to a priority band, leaving the others complete. For the SARIF that becomes review
  comments, where showing everything is why nobody reads any of it.

  `--min-priority` still narrows only what is printed. The difference is that these are *declared*:
  a narrowed artifact records the band inside itself, so nothing reading it later mistakes it for a
  complete scan — which matters because `draugr diff` reads a missing finding as a fixed one.
- **`code-scanning-min-priority`** on the GitHub Action, applying the band to what is uploaded.

## [0.81.1] - 2026-08-11

### Changed

- **`draugr feeds update` keeps a cached feed when the fetch fails**, instead of failing the run. A
  403 from CISA blocked a pipeline that already had the catalogue on disk. The step exists so a
  scan cannot rank everything as though nothing were exploited — and a cached catalogue does not do
  that: it ranks on data of a known age, and the report says how old. The failed fetch is reported
  with the age of the copy it kept, and warned about, so a run whose ranking is older than you
  think says so. With **nothing** cached there is no answer to keep, and it still fails.

## [0.81.0] - 2026-08-11

### Changed

- **`draugr survey k8s images` writes one component per namespace, not one called `cluster`.**
  Without `--namespace` it collapsed every image in the cluster into a single component and
  proposed no exposure for it — because one exposure covering everything running anywhere in a
  cluster would not mean anything. That is the right conclusion from the wrong shape: a namespace
  is what a team owns, so it is what a finding has to be attributed to, and exposure is a property
  of one namespace's topology. Every namespace now gets the same treatment `--namespace a,b`
  already gave the two you named — its own images, and its own proposed exposure.

  `--namespace` still narrows *which* namespaces are described. On a large cluster the unnarrowed
  survey is a lot of components, so name the ones you own.

  An image running in two namespaces now appears under both, which is what each component's
  surface actually is. The engine collapses identical targets when it plans, so scanning costs the
  same.

- **A survey writes the same YAML as everything else that touches a descriptor.** It used
  `yaml.Marshal`, whose default is four spaces — not a choice anybody made, and every other command
  that writes a Saga uses two. So `draugr classify` reindented a surveyed descriptor end to end the
  first time it set a field: a two-field edit that rewrote every line, which is a diff nobody
  reviews. `draugr init`, `classify`, `validate --resolved` and `survey` now share one definition.

- **`draugr survey --fragment` writes a Saga fragment** — components and nothing else — for a
  descriptor to include:

  ```bash
  draugr survey k8s images --namespace team-a --fragment -o team-a.saga-fragment.yaml
  ```

  A fragment is part of a descriptor rather than a thing to release, so it carries no `release:`
  and enables no controls; the descriptor that includes it decides what to run. `--name` and
  `--version` are refused alongside it, and `-o` has to end in `.saga-fragment.yaml`, because a
  fragment written under a Saga's name is read back as a Saga and rejected for having no release.
- **`draugr survey k8s images --no-exposure`** leaves `exposure` unset instead of guessing it from
  cluster topology. The lookups are skipped rather than made and discarded — they need permissions
  a namespace-scoped credential may not have.

### Added

- **A surveyed `exposure` says what it was read from**, in a comment beside the value:

  ```yaml
  components:
      - name: checkout
        exposure: public # a Service of type LoadBalancer exposes it
      - name: batch
        exposure: internal # no Ingress, external Service or NetworkPolicy found
  ```

  A proposal and a decision are the same three characters in a file, and exposure is what turns a
  severity into a P1 or a P3. The survey already named its guesses on the way out, but a terminal
  scrolls and the descriptor is what somebody opens later — so the reasoning is where the value is.
  Only proposals are commented; an exposure the descriptor already carried is left alone.

## [0.80.0] - 2026-08-10

### Fixed

- **The JSON report can tell you a control did not run.** `--format json` carried nothing about the
  errors that stopped a control — and a control that produced nothing at all had no verdict row, so
  it was absent from the document entirely. A pipeline parsing the JSON saw a shorter list of
  controls rather than a failure, with every remaining field describing what was found rather than
  what was attempted. Reading the JSON is exactly the case where nobody is watching the terminal
  that says otherwise.

  Each affected control now carries `scanErrors`, and a control that produced nothing is listed
  with `"verdict": "fail"` and no counts. Gate on it with
  `jq -e '[.controls[].scanErrors // empty] | length == 0'`.

### Added

- **`notMeasured` in the JSON report**, matching the console's `Not measured` section: the control,
  scanner, component and reason for anything planned and then not run. Not an error — nothing went
  wrong, so no `scanErrors` are recorded for it.

Both are omitted when there is nothing to report, so a clean run's document is unchanged.

## [0.79.0] - 2026-08-10

### Changed

- **A scanner that can only audit a whole cluster is skipped for a component that claimed part of
  one, instead of the descriptor being rejected.** Declaring a cluster twice — once narrowed to the
  namespaces a component owns, once whole — is a reasonable thing to write, and 0.78.0 refused it,
  asking you to turn the scanner off by hand for the narrowed component. Draugr already knows which
  scanners cannot be narrowed, so it works it out: `kubeBench` and `kubeBenchJob` run against the
  component that claims the whole cluster, `draugrK8sPolicies` runs against both, and nothing needs
  disabling. `draugr validate` accepts the descriptor again.

### Added

- **A `Not measured` section in the report**, naming any scanner that was planned and then not run,
  the component it could not answer for, and why:

  ```
  Not measured:
    infrastructure  kube-bench-job on team-a — audits the whole cluster and cannot be narrowed to namespace team-a
  ```

  A scanner that quietly does not run reads exactly like one that ran and found nothing, and the
  difference decides what a `PASS` is worth. Nothing is printed when every scanner could answer.

## [0.78.0] - 2026-08-10

### Fixed

- **A control's failure is printed under that control's own row.** It was gathered after the
  whole table, indented, where it sat against whichever control happened to be listed last — and
  because the message names a scanner rather than a control, nothing in it contradicted the
  misreading. An `infrastructure` failure read as a `secrets` one.
- **A scanner that cannot be narrowed to a namespace says what to do instead.** The refusal spent
  most of its length explaining itself and was cut off by the report's wrap before reaching either
  of the two fixes it offered. It now names both.
- **A scan no longer prints its failures three times.** Every error was logged above the report as
  well as appearing under its control and in the line the command exits with. The report and the
  exit are what remain.

### Changed

- **`draugr validate` rejects a namespace scope no enabled scanner can honour.** A component that
  narrows its infrastructure with `namespaces`, while `kubeBench` or `kubeBenchJob` is enabled, is
  asking for something neither can do — they audit the whole cluster or nothing. The descriptor was
  accepted, and you found out partway through a run, after a cluster had been contacted and a Job
  possibly created. Both halves are written in the file, so both are checked in it: `validate` and
  `scan` now name the component, the scanner, and the two ways out, before anything runs.
- **Jobs queueing for a shared scanner cache report it as a wait, not a warning.** The message
  said the cache was held by another scan, so a reader went looking for a second Draugr that was
  never running — the holder is another job in the same scan. The wait is still reported at the
  default log level, because a scan that took three times as long deserves a reason on the screen.

## [0.77.0] - 2026-08-10

### Fixed

- **`draugr tools install semgrep` no longer behaves like an installer.** It printed a plan,
  counted semgrep as a tool to install, asked you to approve it, took a yes — and then printed a
  `pipx` command, having installed nothing. Draugr does not distribute semgrep and never did; the
  plan says so, the prompt is skipped when there is nothing for Draugr to download, and the command
  you need is the whole output.
- **A scanner Draugr did not install now says which build ran.** The version came from Draugr's
  own install record, so a tool you brought had none — and that is the case the line exists for.
  It reported that Draugr had not installed the tool, which is a fact about Draugr rather than
  about the run, and nothing could be reproduced from it. The tool is asked directly now:
  `Scanner (unverified): semgrep 1.169.0 — found on PATH; Draugr does not distribute it (pipx)`.
- **The report distinguishes a tool Draugr did not install from one it does not distribute.**
  `Scanner (unverified): semgrep — found on PATH; Draugr did not install it` read as an omission
  worth fixing, and the command to fix it does not exist. A tool Draugr provisions now names
  `draugr tools install <tool>`; one it does not says so and names what does install it.

### Changed

- **`--scan=ask` asks the way the current protocol requires.** MCP 2026-07-28 forbids a server
  prompting while it is serving a request, which is how consent was obtained — so on a client
  speaking that version `--scan=ask` could not ask at all. The `scan` tool now returns the question
  and the client calls again with your answer; clients too old for that are asked the previous way
  by the SDK, so both work. A refusal, a cancellation, a client that cannot prompt, or an answer
  Draugr cannot read still all mean no scan.
- **The MCP SDK is updated to 1.7.0**, which the above unblocks.

- **An infrastructure finding says what the scan covered.** The scope was reported only when a scan
  was narrowed to namespaces, so a scan of the whole cluster and a scan whose scope nobody recorded
  looked the same — and that difference decides whether a finding is a namespace owner's to fix or
  the cluster owner's. It is now stated either way, beside the benchmark and the coverage:

  ```
  draugr-k8s-policies: benchmark cis-1.12 · coverage 20 of 34 checks decided · scope whole cluster
  draugr-k8s-policies: benchmark cis-1.12 · coverage 20 of 34 checks decided · scope namespace team-a
  ```

## [0.76.0] - 2026-08-10

### Added

- **A scan says what it is doing while it does it.** One line on the terminal, redrawn as jobs
  finish:

  ```
  scanning 3/11 · images/trivy ×2, sca/trivy-fs
  ```

  Between the first line and the report a scan printed nothing, and the jobs worth waiting on are
  the slow ones — an image being pulled, a benchmark Job waiting for a node — so a run that was
  working and one that had hung looked identical for as long as they lasted. Drawn only when
  stderr is a terminal, so a piped report stays parseable and a CI log keeps one line per event;
  `--no-tips` turns it off with the rest.
- **The report says what the run cost, and what it avoided.**

  ```
  Ran 11 jobs in 34.5s — 4 from cache, 1 shared with an identical job.
  ```

  The engine has counted all of this since caching was added and only the HTML report showed any
  of it, which left `--cache-dir` unverifiable from a terminal: a second run is faster, and nothing
  said whether the cache was the reason.

### Fixed

- **Ctrl-C no longer leaves a privileged Job running in your cluster.** Draugr installed no signal
  handler, so an interrupt terminated the process where it stood and every deferred cleanup was
  skipped — including the one that removes the `kube-bench-job` Job, which then ran on with nothing
  left to delete it or to say it was there. An interrupt now cancels the scan so those run, and
  says so; interrupting a second time stops immediately and warns that something may be left.
- **The GitHub Action can be published to the Marketplace.** Its description was 214 characters
  against a limit of 125 — a limit nothing enforces until the moment you publish a release that has
  already been tagged and built. It is shorter now, and a test fails if it grows back.

## [0.75.2] - 2026-08-09

### Fixed

- **A `kube-bench-job` whose pod the cluster refused says which plugin refused it.** A pod turned
  away by a CNI or admission plugin waits in `ContainerCreating` indefinitely, so the report named
  a condition and no cause — and then advised a longer `timeout`, which cannot fix a pod that will
  never start. The cluster's own warning is now included, and the advice follows the diagnosis:
  nothing scheduled it, the cluster refused it, or it is still working and waiting longer will help.
- **A `kube-bench-job` that ran out of time says what its pod was doing.** The wait reported
  `client rate limiter Wait returned an error: context deadline exceeded` — a message about
  Draugr's own Kubernetes client, in place of the one explaining what to do. It now names the pod's
  state, so `ContainerCreating` (wait longer) is distinguishable from a pod never scheduled (fix
  the node selector), and both from a genuine hang.
- **A scanner names every effect it needs at once.** Accepting them was a sequence of scans: allow
  `mutate`, run again, get refused for `privilege`, run again. `kube-bench-job` declares both, and
  the decision is whether to let it do all of it — so it is asked once, with a single
  `--allow-effects mutate,privilege` to copy.

## [0.75.1] - 2026-08-09

### Changed

- **A secrets finding says why it outranks its component.** The note read `↑ ranked as
  internet-facing: a credential is valid wherever it is valid` — the mechanism, printed against a
  component you had classified as internal, so it read as a claim about the component that you
  could see was untrue. It now states the conclusion: `↑ a leaked credential is high priority
  wherever it is found`.

### Fixed

- **A scanner that tried several ways reports why each failed.** A tool looking for an image ends
  its first line with `4 errors occurred:` and puts them on the lines after — so the report said
  the image could not be found in any of four places, and dropped the line saying the registry
  answered `401 Unauthorized`. That is the difference between checking the image name and logging
  in. A message ending by promising a list now carries it.
- **A failing scanner leads with what went wrong.** A tool's error is a chain running from general
  to specific, and Draugr has already said which scanner, control and component — so the tool's own
  account of what it was doing spent the whole message restating that, and pushed the words naming
  the failure off the end. An image that cannot be pulled reported `FATAL Fatal error run error …`
  and is now `… unable to find the specified image "…" in ["docker" "containerd" …]`. The log
  timestamp and level are dropped too.

## [0.75.0] - 2026-08-09

### Fixed

- **A scan with several images no longer loses some of them to a busy cache.** Every Trivy-backed
  control shares one on-disk cache, and Trivy takes an exclusive lock to write analysis results
  into it. Draugr scans images and repositories concurrently, so on a slow run two scans could want
  that lock at once and the one that waited too long failed outright — reporting a plausible
  finding count that was quietly missing whatever those images held. A scan that finds the cache
  busy now waits and tries again, up to three times, and says so each time it waits. Anything else
  still fails immediately.
- **Four documentation pages describe what the commands actually do.** The CLI reference claimed
  the retired `survey` flags error with the subcommand that replaced them; they are rejected as
  unknown flags. The `k8s-cluster` example passed `--merge`, which no longer exists. The Saga
  reference still described prioritization as something that would feed in once it shipped. And the
  quickstart carried a half-written note where a token was meant to be explained.
- **A tool's error keeps the part that says what went wrong.** The first line of a failing
  scanner's output was clamped to fit a terminal line, from the front — and a tool reports a
  wrapped chain whose cause is at the *end*. A Trivy failure arrived as `unable to initialize
  cache: unable to…`, which is true of that failure and of nothing else; the words that named it
  (`cache may be in use by another process: timeout`) were the ones cut. The middle is elided now,
  so both the operation and the cause survive.

### Changed

- **`--help` says what a command does, not why it works that way.** Every command's description
  carried the reasoning behind its design as well as its usage — `draugr mcp` ran to 211 words, a
  paragraph of which argued why pointing an assistant at Draugr beats letting it improvise. The
  reasoning is in the docs, where somebody who wants it goes looking; in a terminal it sits between
  you and what you are trying to do. Descriptions are a fifth shorter and the instructions are
  easier to find.
- **Three runtime messages state the fact and stop.** A scan that planned no jobs, a scan that
  could not use `--allow-scan-errors`, and a stale feed each explained the decision behind the
  message as well as the message. They now say what happened and what to do about it.

## [0.74.0] - 2026-08-09

### Changed

- **`draugr survey` says which exposures it guessed.** Surveying a Kubernetes namespace proposes
  each component's `exposure` from cluster topology, and the value landed in the descriptor
  looking exactly like one you had chosen — while being the input that decides whether a finding
  is P1 or P3. Every proposal is now named on the way out, with the value picked:

  ```
  exposure proposed from cluster topology, not confirmed — run `draugr classify` to set it:
    payments      public
    cert-manager  internal
  ```

  A component that already carries an exposure keeps it and is not listed: the merge does not
  overwrite a decision, so there is nothing there to confirm.
- **Your editor now completes inside a control, not just up to it.** Typing
  `controllers.sast:` used to offer nothing further — not `semgrep`, not `gosec`, and none of the
  options either takes — because the schema described only `enabled` and accepted any key beside
  it. It now names each control's scanners and the options each declares, with the same
  descriptions `draugr controls --options` prints, so a mistyped scanner or an option a scanner
  does not take is flagged as you type rather than when you run it.
- **`draugr survey` adds to an existing descriptor instead of overwriting it.** A descriptor
  carries decisions a survey cannot rediscover — exposure, criticality, exclusions, controls
  somebody chose — so replacing it has to be asked for, with `--replace`. **`--merge` is removed**
  — it asked for what now always happens. Drop it from any script that passes it; the flag is
  rejected rather than ignored, so a pipeline still passing it fails rather than quietly doing
  something else.
- **`draugr controls [control]`** narrows everything to one control, because `--options` across
  eleven of them is a screenful you scroll past to find the one you were writing. A name that is
  not a control says so and lists the ones that are.
- **A truncated finding list points somewhere useful.** `… and 24 more finding(s)` used to be
  followed by advice about `--format json` — a machine format, offered to somebody reading a
  human-readable list. It now suggests `--top 0` and `--min-priority`, with the machine formats
  on their own line.
- **Console output states the fact and stops.** The lines under a finding explaining why it
  ranked where it did, or that it came from git history, were arguments rather than labels — and
  they print on every matching row of a table people scan rather than read. They are one short
  line now; the reasoning stays in the docs, where somebody who wants it will look.
- **`draugr init` names the file it found**, rather than reporting `# Detected: dependency
  manifest` and leaving you to work out which one it meant.
- **`draugr classify` finds your descriptor.** It took a filename and nothing else, so the
  command after `draugr scan .` was the one that made you type the path. It now takes a directory
  or no argument at all, exactly like a scan.
- **`draugr classify --components gateway,api`** asks about the components you name and leaves
  the rest alone. Naming one re-asks about it even if it is already classified, so correcting a
  single component no longer means `--all` and re-answering for every other one. A name that
  matches nothing is an error listing the components that exist.
- **Every `[link](#heading)` in the docs goes where it says.** Twelve pointed at headings that had
  been renamed, most of them into the CLI reference from the guides that link to it, and a
  duplicated heading in the Saga reference. A dead heading link renders as an ordinary one and
  jumps nowhere, so nothing but a reader following it ever notices — the gate checks them now.
- **`draugr tools install` reports what changed.** It printed the plan — every tool, its version,
  where it lives, which were already current — and then printed the same list again as it walked
  it, so one download arrived buried under seven lines saying nothing had happened. The tools that
  did not change are counted now (`7 tools unchanged.`), and a tool that turns out not to be
  current after all is still installed and still named.

### Fixed

- **`format: vex` is no longer rejected by editors.** The schema's list of report formats was
  written by hand and had fallen behind the CLI, so a descriptor asking for a VEX document was
  valid to Draugr and flagged by your editor. The list is generated now, and a test fails if a
  renderable format is missing from it.
- **A list option's accepted values are shown, not just enforced.** `draugr controls --options`
  and the schema both now report that `pkgTypes` takes `os` or `library`, rather than silently
  accepting a third value and letting the scan reject it.
- **The `infrastructure` control passed its own `enabled` flag to its scanners**, so a descriptor
  that merely turned the control on failed with `unknown option "enabled"` — naming a key nobody
  wrote where it was reported. Scanner blocks were leaking the same way. Both are now stripped,
  and genuine control-level settings like `context` still reach every scanner.
- **`draugr survey --namespace` fails on a namespace that does not exist.** Listing pods in a
  namespace that is not there returns an empty list rather than an error, so a typo produced a
  survey that succeeded, discovered nothing from that namespace, and said nothing about it —
  and the descriptor that resulted became the scope of every later scan. A namespace that exists
  but is empty is reported too, since silence there reads as "found your images".
- **`draugr survey --merge` no longer discards what the new survey learned.** An entry matching
  one already in the descriptor was dropped whole, so a second survey that resolved an image
  digest, narrowed a repository's `paths`, or named a host it had previously only seen by URL
  left none of that behind — and the summary still counted the entry, so the file said what it
  said before while the command said it had merged. Matching entries are now merged rather than
  skipped.

  The case that surfaced it: `survey k8s cluster --namespace <ns> --merge` reported success and
  changed nothing, because the cluster was already in the descriptor.

- **A cluster scope is never quietly narrowed.** Merging a namespace-scoped survey into a
  descriptor that covers the whole cluster keeps the whole cluster, and says so. Two scoped
  surveys union. A descriptor that silently began scanning less than it did the day before is the
  dangerous direction for this to be wrong in, and nobody re-reads a descriptor to check that it
  still covers what it used to.

## [0.73.1] - 2026-08-08

### Fixed

- **A secret found in git history no longer reports a path that may not exist.** With
  `gitleaks: {history: true}`, Gitleaks names the path a secret had in the commit that introduced
  it — so a file since renamed was reported under a directory that had been deleted, and the
  finding read as something already cleaned up. That is exactly backwards when the credential is
  still in the working tree.

  `history: true` now scans the tree **and** the history. A live secret is reported at the path it
  is at now; a history finding says so, with the commit:

  ```
  P1  high  github-pat  secrets  gitleaks  old/scripts/check.ps1:1
          ↩ found in commit history — this path is as it was then, and may have moved or gone
            since. Still needs rotating: removing it from the tip does not unpublish it.
  ```

  A secret genuinely removed from the tip is still reported, marked as history — removing it is
  not remediation, because it remains fetchable by anyone who can clone.

## [0.73.0] - 2026-08-08

### Changed

- **A leaked credential now ranks P1 wherever it is found.** The `secrets` control ranks its
  findings at the context tier a public, business-critical component gets, whatever the component
  actually declares — because a credential is valid wherever it is valid, and git history is often
  readable by more people than the service is reachable by.

  This replaces the P2 floor with the position it was a compromise between. `--fail-on-priority P1`
  is the gate the documentation recommends, so anything lower meant a credential failed the
  severity gate and passed the priority one — the same contradiction, one band over.

  A tier rather than a fixed band: severity still decides the row, so a critical finding and a
  high one do not collapse into one because they share a control. A finding you have judged still
  belongs in `config.exclude`, where it stays in the report marked suppressed with your reason.

## [0.72.0] - 2026-08-08

### Changed

- **A leaked credential is never ranked as routine.** Priority folds in a component's exposure and
  criticality, which is exactly right for a dependency CVE and wrong for a credential: a
  credential is valid wherever it is valid — a cloud account, a registry, an artifact store — and
  git history is often readable by more people than the service is reachable by. The `secrets`
  control now declares a **P2 floor**, so a secret on an internal supporting component is "this
  cycle" rather than backlog, and the report says why:

  ```
  P2   high   -   github-pat   secrets   gitleaks   cfg.txt:1
       ↑ not damped by exposure — a credential is valid wherever it is valid, not only where
         the component sits
  ```

  A floor, not a fixed band: exposure still raises a credential on a public critical component to
  P1. Controls that declare no floor are unchanged.


- `draugr mcp`'s `scan` result now states its own scope: the controls that ran, any surface your
  descriptor declares that no enabled control looked at, and the classes a control-based scan
  does not cover — trust boundaries, build-context hygiene, how credentials reach a subprocess.
  An assistant handed a verdict can now tell what the verdict answers, and carry on from there
  with the reproducible part already settled.
- **An option a scanner does not accept is now an error, not a silent no-op.** Every scanner
  declares the options it takes, so `gitleaks: { severity: high }` fails validation naming the
  key instead of being dropped between the descriptor and the tool. Several scanners were also
  reading options nothing documented: `kube-bench` (`targets`, `benchmark`, `version`, `context`,
  `configDir`), `kube-bench-job` (those plus `namespace`, `image`, `nodeSelector`, `timeout`),
  `trivy-license` and `mend-licenses` (`deny`, `warn`), and the Mend scanners (`productToken`,
  `project`, `resultTimeout`, `settings`). All are now declared and listed.
- **A missing scanner now tells you how to install it.** `sast` and `secrets` failing with
  `executable file not found` was correct and unhelpful — most likely to happen on a first scan,
  when Draugr is installed and nothing else is:

  ```
  secrets  ERROR  did not run
           run gitleaks: … executable file not found in $PATH — run `draugr tools install gitleaks`
  ```

  For a tool Draugr does not distribute, it says so instead of suggesting an install that would
  find nothing.

### Added

- **`secrets` can scan git history.** A credential committed and later removed is still fetchable
  by anyone who can clone, so it is still compromised — and a scan of the tree alone will not find
  it. Ask for it per repository:

  ```yaml
  config:
    controllers:
      secrets:
        gitleaks:
          history: true
  ```

  Off by default because it needs a full clone rather than a shallow one, which is slower on a
  large repository. A good split is history on a schedule and the tree on every pull request.
  The `secrets` docs also now show how to handle a vendor identifier that authenticates nothing —
  a product or tenant token is 64 hex characters, which is what an API key looks like — with
  `config.exclude`, so the finding stays in the report marked suppressed rather than being moved
  out of the descriptor to hide from the scanner.
- **The MCP scan approval describes the scan in front of you.** `draugr mcp --scan=ask` now names
  which controls will run over how many components, which scanners do more than read, whether
  anything sends traffic to a live host you declared, and where results will be delivered. Five
  read-only controls over a checkout and a `dast` run against a production host are different
  decisions, and the person answering is often not the person who wrote the descriptor.
- **A scan through MCP honours the descriptor's `reports` and `publishers`**, as `draugr scan`
  does, and the result names where each landed. A conversation is the least durable place a
  finding can end up; a saved report is one your assistant can point you at, or read back with
  `summarize_report` instead of scanning again.
- **Per-scanner options for `gitleaks`, `gosec`, `trivy`, `trivy-fs` and `trivy-config`.** Point
  Gitleaks at a ruleset shared across repositories (`config`); select gosec rules and build tags
  (`include`, `exclude`, `tags`); narrow Trivy to a package type or pull its database from an
  internal mirror (`pkgTypes`, `dbRepository`); and run your own Rego alongside Trivy's built-in
  misconfiguration checks (`checks`, `namespaces`).

  None of them filters findings, deliberately: `--severity` and `--ignorefile` drop findings
  inside the tool, where a suppression cannot be recorded or reviewed. Use `exclusions` for a
  finding you have judged — it stays in the report, marked suppressed with your reason — and the
  gate thresholds for what fails a build.
- **`draugr controls --options`** — what each scanner accepts in its Saga block, read from the
  same schemas the gate enforces, so it cannot drift from what is actually validated. A scanner
  shown with no options is configured by choosing it.
- The MCP `list_controls` tool returns the same option lists, so an assistant writing a
  descriptor stops guessing at keys.

## [0.71.0] - 2026-08-07

### Added

- **`--log-file <path>` keeps the whole run, while your terminal keeps the summary.** Trace
  output is bigger than a scrollback and it is what you attach to a bug report, so one
  `--log-level` was never going to serve both:

  ```bash
  draugr scan . --log-file draugr.log   # nothing extra on screen; everything in the file
  ```

  The terminal keeps whatever level you asked for. The file gets every record at `trace`, with
  **no ceiling** on how much of a tool's output is kept — on the same scan, a terminal shows
  about 5 KB and says it truncated, and the file holds 80 KB and did not.

  Appended rather than truncated, since the second run is usually the one that reproduces the
  problem. Written `0600`, never coloured. A path that cannot be opened **fails the run** instead
  of being skipped.

- **`--components` and `--controls` scope a scan**, for iterating on one failing component or one
  control without waiting for the rest — and without editing the descriptor, which is how a
  temporary change gets committed:

  ```bash
  draugr scan --components app,frontend
  draugr scan --components app --controls sca --log-level debug
  ```

  **A scoped run still gates.** Answering *"is my fix good?"* with "no verdict" would send you
  back to a full scan. What it never does is look like an unscoped one:

  ```
  Draugr — FAIL   (multi 1.0.0)   (scope: 1 of 3 components; sca)

  Components:
    app       FAIL   P1 9  P2 8  P3 1  sca
    frontend  not scanned  (--components)
    payments  not scanned  (--components)
  ```

  Skipped components are listed rather than omitted, the scope is recorded in `report.json` and in
  the SARIF, and **`draugr diff` refuses to compare runs of different scope** — every finding the
  head did not look for would otherwise be reported as fixed. A name matching nothing is an error,
  not an empty scan that passes.

- **`draugr survey k8s` takes more than one `--namespace`.** The descriptor's
  `infrastructure.namespaces` is a list, so someone who owns three namespaces could describe that
  and not discover it.

  ```bash
  draugr survey k8s images --namespace payments --namespace checkout -o draugr.saga.yaml
  ```

  Each namespace becomes **its own component, with its own proposed exposure** read from its own
  topology — which is the difference from naming none. A whole-cluster survey is a single
  component and proposes no exposure, because one value covering everything running anywhere in a
  cluster would not mean anything.

- **`draugr scan` now points out things about the run you would otherwise have to know to look
  for.** Up to two one-line tips follow a console report, each gated on the run it describes:

  - the run **passed while carrying P1 or P2 findings** and nothing gates on priority — the one
    case where the verdict is right and your reading of it is not;
  - it looks like **CI, and the report exists only in this log** — no `-o` and no
    `config.publishers`, so the evidence goes wherever the log does;
  - **no component sets `exposure` or `criticality`**, so priorities are severity alone;
  - the run **took over a minute with no `--cache-dir`**.

  Two per run at most, in that order. A block of five tips is one nobody reads, so the cap is
  deliberate. `--no-tips` or `DRAUGR_NO_TIPS=1` silences them, as before.

- **The uncovered-surface note now says why `dast` is not on its list.** A component declaring
  hosts with `headers` and `tls` off is told so — and told that `dast` is never suggested,
  because it sends attack traffic at a live service and that is a decision to make rather than
  one to be nudged into.

- **Mend can also serve the `licenses` control**, reporting the licence of every dependency it
  resolved:

  ```yaml
  config:
    controllers:
      licenses:
        mendLicenses: { enabled: true, productToken: "…" }
        deny: ["GPL-3.0-only"]
  ```

  It shares one upload with `mend-sca`, so enabling both scans your dependencies once rather than
  twice — and it works with `sca` disabled or served by Trivy, because the upload belongs to
  neither.

  **Two things to know before enabling it.** Mend often reports licences by its own names rather
  than SPDX identifiers (`"BSD 3"`, not `BSD-3-Clause`); those are used as-is and the scan warns,
  listing what the run produced, so you can write rules against the strings that will actually
  appear. And Mend supplies no licence *category*, so this scanner reports only the licences your
  policy names — where Trivy would also flag copyleft you never listed.

### Changed

- **`--log-level debug` and `--log-level trace` are readable now.** Debug output is where you go
  when a run did something you did not expect, and it was rendered in one weight — finding the
  line that mattered meant reading all of them.

  Each part of a record now carries its own weight: the **message** strongest, because that is
  what you scan for; the level coloured; timestamps and attribute keys dimmed; values plain. An
  `error` or a non-zero `exit_code` is coloured, since in a few hundred debug lines that is
  nearly always the one you are looking for.

- **A relayed tool stream prints as a block, not as an escaped attribute.** At trace level a
  scanner's whole stdout arrived as one quoted `slog` value, escapes and all — correct for
  `--log-format json`, and the opposite of useful for the case you reach trace in:

  ```console
  10:35:10 TRACE  tool stdout tool=trivy
    ┌ stdout
    │ {
    │   "version": "2.1.0",
    …
    └
  ```

  Colour changes the rendering and never the text, so records stay greppable; `NO_COLOR=1`, a
  pipe or a redirect give the same output without the escapes, and `--log-format json` and `text`
  are untouched.

## [0.70.0] - 2026-08-07

### Added

- **Mend can serve the `sca` control**, alongside Trivy or instead of it:

  ```yaml
  config:
    allowEffects: [mutate]
    controllers:
      sca:
        mendSca:
          enabled: true
          productToken: "…"
  ```

  Credentials come from `MEND_URL`, `MEND_EMAIL` and `MEND_USER_KEY` — never the descriptor. The
  product token does live there, because it identifies a product rather than granting access, and
  a component can point at a different one.

  **Opt-in, and it requires `mutate`**, because a scan creates a project in your Mend account that
  outlives it. Draugr will not write into a third party's account because a scan happened to run.

  A scan that resolved no dependencies from a tree that declares them is reported as a control
  that **could not run**, not as a clean pass — the Mend agent exits successfully in that case and
  replaces the project inventory with nothing, which every other signal would read as "no
  vulnerabilities found".

  Install the Mend CLI yourself; Draugr executes it and never distributes it, and `draugr doctor`
  says where it comes from.

### Fixed

- **A VEX product identifier no longer goes stale when you cut a release.** A VEX statement is
  about a *version* of a product — `not_affected` in 2.3 says nothing about 2.4 — so a
  `config.vex.product` with the version written into it kept claiming the old one after the
  release moved on, quietly, in a document you had signed.

  Leave the version out and Draugr appends `release.version`:

  ```yaml
  release: { name: acme-api, version: "2.4.0" }
  config:
    vex:
      product: "pkg:oci/acme/api"     # → pkg:oci/acme/api@2.4.0, and follows the release
  ```

  A version you write yourself is kept exactly as given, since pinning to a digest is often the
  point. Qualifiers and subpaths are preserved, and a `product` that is not a package URL is
  left untouched.

  The docs now also spell out what `release` and `config.vex` are each for: `release` is what
  you call the product internally, `config.vex.product` is the identifier a consumer matches
  against — and getting the second wrong means the document is read, understood, and applied to
  nothing.
- **A local checkout is now named by the repository it came from.** `url: .` reported as `.`,
  so a scan on a laptop and a scan in a pipeline were two unrelated sources — different cache
  entries, and nothing `draugr diff` could compare. Draugr now resolves the checkout's git remote:

  ```
  Scanned: https://github.com/acme/sample.git at 4c71c87c
  ```

  A checkout with no remote keeps its path, which is the only name it has and the one a reader
  can act on. The URL used to clone is unchanged.

- **A repository's credentials no longer reach reports, filenames or cache keys.** A clone URL of
  the form `https://oauth2:TOKEN@github.com/acme/api.git` — the ordinary shape in CI — had its
  token carried verbatim into the `Scanned:` line, the SARIF repository provenance and generated
  SBOM filenames.

  A finding is about a repository, not about who fetched it, so the username and any credentials
  are now **dropped** from everywhere a repository is named rather than merely hidden. The URL
  used to clone is untouched, because fetching is the one thing they are for.

  Two consequences beyond the leak. Azure DevOps URLs (`https://my-org@dev.azure.com/…`) no longer
  carry the organisation twice. And two people scanning one repository with different credentials
  now produce the **same** identity, so they share a cache entry and read as one source in a
  report instead of two.

## [0.69.0] - 2026-08-05

### Added

- **Mend can now serve the `sca` control**, alongside Trivy or instead of it:

  ```yaml
  config:
    allowEffects: [mutate]
    controllers:
      sca:
        mendSca:
          enabled: true
          productToken: "…"
  ```

  Credentials come from `MEND_URL`, `MEND_EMAIL` and `MEND_USER_KEY` — never the descriptor. The
  product token does live there, because it identifies a product rather than granting access, and
  a component can point at a different one.

  It is **opt-in and requires `mutate`**, because a scan creates a project in your Mend account
  that outlives it. Draugr will not write into a third party's account because a scan happened to
  run.

  A scan that resolved no dependencies from a tree that declares them is reported as a control
  that **could not run**, not as a clean pass — the agent exits successfully in that case and
  replaces the project inventory with nothing, which every other signal would read as "no
  vulnerabilities".

### Added

- **Saga fragments: split a descriptor across files.** A descriptor half of which is
  `config.exclude` is two things in one file — a structural account of the system, and a log of
  dated decisions by named people. They change at different times, for different reasons, and get
  reviewed by different people. `fragments:` lets them live apart:

  ```yaml
  # azure.saga.yaml
  release: { name: acme-azure, version: "3.1.0" }
  fragments:
    - path: "**/draugr.saga-fragment.yaml"    # every component's shared description
    - path: "**/azure.saga-fragment.yaml"     # plus the Azure-specific parts
  ```

  A fragment carries `components`, `config.exclude` and further `fragments` — it **adds scope or
  adds attributed suppressions, and can never change policy**, so pulling one in cannot quietly
  lower your gate or switch a control off.

  Two fragments naming one component **merge into one**, so a shared fragment can declare the
  repository and a per-cloud one add the image. That makes a monorepo serving several products
  work without duplicating anything: name the audience in the file's stem, and each product's
  Saga globs the exact stems it wants. Adding a component is one directory and no edit to either
  product's Saga.

  Globs use the descriptor's usual dialect (`*` within a segment, `**` across them), resolve
  relative to the file that names them, and a pattern matching **nothing is an error** — silence
  from a line somebody wrote on purpose is indistinguishable from a typo.

- **`draugr validate --resolved`** prints the descriptor with every fragment merged in, each
  block attributed to the file it came from. Provenance is emitted as comments, so the output is
  both the answer to "what is actually in force" and a valid descriptor you can scan — which is
  how you flatten a descriptor to carry across an air gap, or commit one to diff in CI so a
  one-line `fragments:` change is reviewed by its effect rather than its cause.

- **Fragments can live in another repository**, so a platform team can publish component
  descriptions once and every product pull them in:

  ```yaml
  fragments:
    - url: https://github.com/acme/platform.git
      revision: v2.4.0
      path: "components/**/draugr.saga-fragment.yaml"
  ```

  `revision` is **required** — without it your gate could change with no commit in your own
  repository. A tag is fine: the commit it resolved to is recorded, so a tag that moves is visible
  afterwards. Several fragments from one repository share a single clone.

  Offline, an unreachable fragment is an **error**, never a quietly smaller scan. Resolve on a
  connected machine and carry the flattened descriptor across instead —
  `draugr validate <saga> --resolved > flat.saga.yaml` — which is reproducible as well as
  portable.

- **`draugr init --fragment`** scaffolds a fragment, naming the component after its directory —
  the field that has to match for a component's fragments to merge into one.

- **`draugr schema --fragment`** prints the fragment schema this build enforces, for pinning or
  air-gapped editor validation.

- **The report says which file suppressed what** once exclusions live in more than one place:

  ```
  3 findings suppressed — 2 from extra.saga-fragment.yaml, 1 from sup.saga.yaml — 3 accepted by …
  ```

  A descriptor that is a single file reads exactly as before.

- **A published schema for fragments**, at
  `https://draugr.dev/schema/draugr.saga-fragment.schema.json` and in `draugr schema --fragment`.
  Editors validate a fragment as a fragment, and `draugr validate` checks one on its own.

### Removed

- **`componentsMetaSources`**, replaced by `fragments`, which does the same job for local and
  remote files with one key. It never resolved anything, so a descriptor using it was silently
  doing nothing; it is now a parse error naming the replacement.

## [0.68.0] - 2026-08-05

### Changed

- **Draugr's own release archives now ship a CycloneDX SBOM** (`*.cdx.json`, previously
  `*.sbom.json` in SPDX). Same format `config.sbom` produces by default, so the tool and its own
  artifacts agree about what an SBOM looks like here.

### Added

- **`--report vex` publishes an OpenVEX document** — for every vulnerability a scan saw, whether
  it affects your product and on whose authority. Your customers stop asking by email, one at a
  time, whether the CVEs in your SBOM matter.

  Most of it is already in your descriptor: a suppression keeps its reason, who accepted it and
  when that lapses, and those are most of a VEX statement. A finding nobody has triaged is
  published as `under_investigation`; a suppressed one as `affected`, carrying your reason.

  To claim a vulnerability cannot affect you, say so — Draugr will not read your `reason` and
  decide you meant it:

  ```yaml
  config:
    vex:
      author: "Acme Ltd <security@acme.example>"
      product: "pkg:oci/acme/api@2.4.0"
    exclude:
      - rules: ["CVE-2018-18074"]
        reason: "The redirect path that leaks the header is never taken; we pin the host."
        vex:
          status: not_affected
          justification: vulnerable_code_not_in_execute_path
  ```

  Trivy and Grype both read the result, so you can check it against a real consumer:
  `trivy image acme/api:2.4.0 --vex openvex.json`. The document is deterministic and its `@id` is
  a digest of its own content, so it can be committed and reviewed like any other file. See
  [publish a VEX document](docs/guides/vex.md).

- **`config.sbom.scope: project` produces one SBOM for the whole release**, instead of one per
  repository and image. SBOMs are asked for per product — a customer questionnaire, EO 14028 and
  the CRA all want the bill of materials of the thing you shipped — so a project with four
  repositories and three images used to produce seven documents and no answer to the question.

  ```yaml
  config:
    sbom:
      enabled: true
      scope: project      # component (default) | project | both
  ```

  The assembled document's root is the release, with a node per component, per repository or
  image, and then the packages. A package shared by three components appears **once**, with the
  graph recording which targets contain it — so "what do we ship" and "who ships it" are both
  answerable, and two versions of one library stay two packages. `both` keeps the per-target
  documents alongside the assembled one.

  CycloneDX JSON only for now, and it says so if you ask for anything else.

### Fixed

- The Saga JSON Schema still offered `spdx-json` as the SBOM default, so editor autocompletion
  disagreed with what a scan produced.

- **Generated SBOMs no longer embed the temporary checkout path.** A repository SBOM recorded each
  file it hashed by absolute path inside a throwaway directory, so scanning the same commit twice
  produced different documents and the inventory disagreed with the findings about where anything
  lived. Paths are now repository-relative, like `app/requirements.txt`.

## [0.67.0] - 2026-08-04

### Changed

- **Generated SBOMs are CycloneDX JSON by default** (previously SPDX JSON). A CycloneDX document
  can carry nested components and state how complete it is, so it can describe a whole project
  and not only one repository; it is also what most security tooling reads first. SPDX remains
  fully supported and is often the name a procurement or licence-compliance process asks for —
  set `config.sbom.format: spdx-json` to keep it. Anything consuming `sbom-*.spdx.json` by
  filename needs either that setting or a new filename.

## [0.66.0] - 2026-08-04

### Added

- **A `virustotal` scanner for the `threats` control**, opt-in beside `urlhaus`:

  ```yaml
  config:
    controllers:
      threats:
        enabled: true
        virustotal: { enabled: true }
  ```

  Two or more of VirusTotal's engines calling a domain malicious is an error; a single detection
  is a warning, because one engine flagging a legitimate domain is routine and failing a build on
  it is how a control gets switched off.

  **Domain reports only.** VirusTotal's terms attach sharing to "Sample submissions" — files and
  URLs sent for analysis — and a domain report is a lookup of an aggregate they already hold. The
  scanner has exactly one endpoint and a test that it has not grown another. Opt-in because a
  second feed means a second party told about your hosts.

- **Scanners can declare a rate limit, and Draugr respects it without slowing the run.** A scanner
  implementing `plugin.RateLimited` says how often it may be called; the engine spaces its calls
  out **before** taking a concurrency slot, so a hosted API allowing four requests a minute does
  not leave workers idle while every other control queues behind it.

  This is why `virustotal` needs no tuning: three hosts take about thirty seconds, nothing else
  waits, and you do not have to lower `--jobs` to avoid a 429. A paid key raises the limit with
  `requestsPerMinute`.

- **`threats` control** — asks whether your own hosts are already known to be serving malware,
  via [abuse.ch URLhaus](https://urlhaus.abuse.ch/).

  ```yaml
  config:
    controllers:
      threats: { enabled: true }
  ```

  It answers a question no scan of your own endpoint can. A scanner you point at your host checks
  the paths you know about; this asks whether somebody else has already seen that host serving
  malware — from a path you never deployed and would never think to probe. A hit means either a
  compromise you have not found, or a name that was abused before you held it.

  Malware being served **now** is an error; a host that served it once and no longer does is a
  warning. Treating a years-old record as an emergency is how a control gets switched off.

  Two things to know before enabling it. It **tells abuse.ch that your hosts exist** — declared as
  an effect, shown in `draugr controls` and in `draugr doctor`'s list of outbound calls, and the
  hostname is all that is ever sent. And abuse.ch's **free tier is non-commercial**: the key is
  free from https://auth.abuse.ch/ and goes in `URLHAUS_AUTH_KEY`, but commercial use is routed
  through a Spamhaus subscription, so read https://abuse.ch/terms-of-use/ before you rely on it.

  Offline, the control refuses and names the host it would have asked about, rather than passing
  quietly with nothing checked.

  VirusTotal, the optional second connector in the original issue, is **not** included: its terms
  and privacy notice are not readable by automation, and for a control whose whole risk is what a
  third party learns about your infrastructure, that is not something to infer from behaviour.

- **Running one Trivy server for the fleet is documented**, and needs nothing from Draugr — it
  passes its environment through, so `TRIVY_SERVER` is enough. Measured with an empty local
  cache: the `sca` control returned its usual findings and downloaded no database at all.

  The guide is explicit about the gap, because it is easy to miss: Trivy's client/server mode does
  not support `trivy config`, so the `iac` control still runs locally, and Gitleaks, Semgrep and
  Nuclei keep their own data regardless.

- **Cache settings live in `draugr.config.yaml`.** A cache directory is a fact about a runner
  image, not about an application, so every pipeline on that runner can share one setting instead
  of repeating four flags:

  ```yaml
  cache:
    dir: /var/cache/draugr
    ttl: 24h
    requireDigest: true
  ```

  A flag you type always wins — including `--cache-ttl 0` for no expiry, which is a deliberate
  instruction rather than an absent one. `readOnly` and `requireDigest` only ever turn *on* from
  the config, so a project file that never mentions caching cannot undo a machine that declared
  its results untrustworthy.

_Nothing yet._

## [0.65.0] - 2026-08-04

### Changed

- **A repository is checked out once per scan, not once per control.** Every repository scanner
  used to clone for itself, so a five-control scan cloned the same repository five times.

  At default concurrency this is not faster — the clones overlapped, so they cost about the
  wall-clock of one. What it saves is **bandwidth and disk**, in proportion to how many controls
  you run: on a four-control scan of a small repository, peak checkout disk halved. On a runner
  with constrained concurrency it is also faster (measured 3.35s → 1.62s at `-j 1`).

  The reason to do it anyway is agreement: independent clones of a branch that moves mid-scan can
  resolve to different commits, so two controls could report against different code while the
  report named one revision. One checkout per run removes the possibility.

  The shared checkout is **read-only**, so a tool that writes into what it scans fails where it
  writes rather than quietly changing what the next scanner reads.

## [0.64.0] - 2026-08-04

### Added

- **`draugr scan --working-tree`** scans the checkout as it is on disk, uncommitted work included.

  A scan reads the committed revision, which is what makes a report reproducible — and what makes
  the loop of fixing a finding need a commit per iteration. Now it does not:

  ```
  Scanned: . working tree at 3f9a1c2b+ (7 uncommitted files, not reproducible)
  ```

  It reads a **copy**, so scanners cannot write into your files and `paths`/`ignore` scoping prunes
  the copy rather than your work. The file list is git's own (`ls-files -co --exclude-standard`),
  so an ignored `node_modules` or `.env` stays out for the same reason a commit would leave it out.
  These scans are never cached, since two runs at one revision read different bytes. A remote
  repository is refused by name rather than quietly scanned at its committed revision.

- **The report names the revision it describes.**

  ```
  Scanned: . at 3f9a1c2b (7 uncommitted files not included)
  ```

  A scan reads the committed revision rather than your working tree so that a report names
  something reproducible — but the report never said which commit that was, and the only thing
  said out loud was a warning on every local run about the revision it was *not* reading. The
  commit is now in the console, Markdown and HTML reports and in the JSON under `repositories`,
  and the uncommitted count travels with it as a clause rather than a warning. The warning is
  gone.

- **A reusable Azure Pipelines template.** `azure-pipelines/draugr.yml` collapses the install,
  scanner provisioning, scan, pull-request diff and publishing into one reference. Copy it into
  your repository and the pipeline is four lines of Draugr:

  ```yaml
  steps:
    - template: .azure/draugr.yml
      parameters:
        saga: draugr.saga.yaml
  ```

  Parameters for the descriptor, the mode (`auto` scans a push and diffs a pull request), a pinned
  version, scanner provisioning, the priority to gate on, and whether to publish results.

- **`draugr scan --no-gate`** reports the verdict and exits 0 anyway. It is what the two scans
  either side of a `draugr diff` need: their job is to produce reports, and the diff is the gate.
  Without it the base scan's `FAIL` — which any repository with a backlog produces — takes the
  whole CI step down before the comparison runs.

  It suppresses the *verdict's* exit code and nothing else. A scan that could not run still fails,
  so a missing report can never reach a diff disguised as "no new findings" — which is exactly
  what `|| true` in a pipeline does instead.

- **A worked `draugr diff` pipeline for Azure DevOps.** GitHub's action hides the two-scan dance
  behind `mode: auto`; Azure has no first-party task, so
  [the guide](https://github.com/draugr-dev/draugr/blob/main/docs/guides/azure-pipelines.md)
  now spells it out — including getting back to the pull request's merge commit, which
  `git checkout -` cannot do.

- **The exploitability line says what the feeds actually did.** It named KEV and EPSS and their
  dates, which tells you enrichment ran but not whether it changed anything — so the only way to
  find out was to read every finding looking for a note that might not be there, and then wonder
  whether you had missed one.

  ```
  Exploitability: KEV 2026-08-04 · EPSS 2026-08-04 — 3 findings raised
  Exploitability: KEV 2026-08-04 · EPSS 2026-08-04 — nothing raised
  ```

  The count covers the whole run, not the visible listing, so `--top` and `--min-priority` cannot
  make it read as though a feed did less than it did.

_Nothing yet._

### Fixed

- **A mistyped gate level is now an error instead of a wider gate.** `--fail-on` and
  `--fail-on-new` accepted anything. An unrecognized level ranks below every finding, so
  `--fail-on-new high` — which is exactly what the report's `high` invites you to type — quietly
  meant *fail on anything new at all*, and looked like it had narrowed the gate. Both flags now
  reject what they cannot rank, and say so before the scan rather than after it. A severity band
  gets a message explaining that the gate is on the other ladder.

## [0.63.0] - 2026-08-04

### Added

- **`azure-pr-comment` publisher** — Draugr's report as a sticky Azure DevOps pull-request
  comment, updated in place on each push rather than stacking a copy per run:

  ```yaml
  config:
    reports:
      - format: markdown
    publishers:
      - kind: azure-pr-comment
  ```

  Everything defaults from the pipeline environment, so that is usually the whole configuration.
  Map `SYSTEM_ACCESSTOKEN: $(System.AccessToken)` into the step — Azure does not expose it to
  scripts by default — and grant the build service *Contribute to pull requests* on the
  repository. Draugr names both in its error messages rather than leaving you with a bare 401
  or 403.

  `draugr diff --publish` follows the CI system it is running on, so the same command posts to a
  GitHub or an Azure pull request. It used to name the GitHub publisher outright, which on an
  Azure agent meant a flag that quietly did nothing.

- **`draugr --version`** now works, printing exactly what `draugr version` prints. Container
  smoke tests, tool caches and version probes reach for the flag rather than the subcommand.

- **A report now says which build of each scanner produced it.** A scan runs whatever is on
  `PATH`, which is right — an operator may have an experimental build or a fork, and refusing
  them would be Draugr mistaking "I cannot verify this" for "this is wrong". But a report that
  cannot say which build produced its findings cannot be reproduced.

  ```
  Scanners: gitleaks 8.30.1, trivy 0.69.3
  Scanner (unverified): semgrep 1.99.0 — found on PATH; Draugr did not install it
  ```

  The first line lists the builds Draugr fetched and checked: in `~/.draugr/bin`, in the install
  record, and still hashing to what was recorded — which makes it a claim about a file rather than
  about a path. Anything else is used and labelled with the reason, and none of it affects the
  verdict: it is a fact about the run, not a finding about your software.

- **Pin the version of each scanner.** Write it once, where it gets reviewed, and every pipeline
  provisions the same build — so two runners cannot turn identical code into different findings:

  ```yaml
  # draugr.config.yaml
  tools:
    trivy:    { version: "0.69.3" }
    gitleaks: { version: "8.30.1" }
  ```

  `draugr tools install trivy --version 0.68.0` does it for one run.

  Draugr will not refuse a version it cannot vouch for — asking for a fork, a release candidate or
  a build newer than this release is a case where you know something Draugr does not. It installs
  what you asked for and records how well it could check it: matched against a checksum recorded
  in this build, against checksums the upstream signed, against an unsigned checksums file, or
  against nothing at all. That level then appears in every report the tool produces, so nothing is
  weakened quietly. A published checksum the download *contradicts* is still refused — that is
  evidence, not a gap.

### Fixed

- **`draugr diff` reports severity, not SARIF levels.** A column headed *Severity* printed
  `error` / `warning` / `note`, so the same finding read as "error" in a diff and "critical" in
  the scan report it came from, and a reader comparing the two had to translate between
  vocabularies. Diffs now use the same `critical` / `high` / `medium` / `low` bands everywhere,
  and the headline names only the bands that occur — `12 new (4 high, 8 medium)` rather than a
  row of zeroes. In `--format json`, `newByLevel` / `fixedByLevel` become
  `newBySeverity` / `fixedBySeverity`, counting bands instead of levels.

- **JUnit findings link to the advisory.** A CI test panel showed a CVE number and its
  description, which left the reader retyping the number into a search engine. The failure now
  carries the scanner's advisory URL — or one derived from the identifier when the scanner
  published none, and nothing at all when there is nowhere honest to point.

- **`draugr diff --publish` keeps its own pull-request comment.** It shared a marker with the
  Saga's PR-comment publisher, so a pipeline running both — the state of the branch, and what the
  pull request changed — got one comment silently overwritten by the other, with nothing to say a
  second had ever been posted. They are two questions and now get two comments. Set `marker` on
  the publisher if you were relying on the old shared one.

- **JUnit reports are written as `report.junit.xml` everywhere.** `-o` and the `file` publisher
  named the same format differently, so a CI step globbing for one found nothing when the other
  had produced it — and the common test-publishing tasks warn rather than fail, leaving a green
  run with no results in it. Every format now has exactly one name. If you glob for `junit.xml`,
  update it to `report.junit.xml`.

## [0.62.0] - 2026-08-03

### Added

- **`draugr config` — machine and organisation settings, kept apart from the Saga.** A Saga
  describes an application; which build of a scanner runs and what a control defaults to describe
  the environment scanning it, and want to be the same everywhere.

  ```
  $ draugr config show
  In effect:
    Setting                          Value            From
    controllers.sast.semgrep.config  p/owasp-top-ten  /repo/draugr.config.yaml
    tools.trivy.version              0.69.3           ~/.draugr/config.yaml
  ```

  Defaults are merged **underneath** the descriptor, so a project overrides only the keys it names
  and inherits the rest. Discovery is `~/.draugr/config.yaml` then `./draugr.config.yaml`, and
  `--config`/`DRAUGR_CONFIG` replaces both.

  **A broken config fails the run rather than falling back**, because silently reverting a pinned
  toolchain is how a scan stops being reproducible. Recovery is one command — `config validate`
  says what is wrong and `config init --force` starts again — and `config set`/`unset` cannot
  produce a broken file: they edit the document, so comments survive, and parse the result before
  saving.

## [0.61.0] - 2026-08-03

### Changed

- **Cache entries are compressed.** An entry is a whole SARIF report, which is repetitive by
  construction — a measured one went from 375 KB to 60 KB, a factor of six.

  It matters most where a cache is persisted between CI runs: uncompressed, a large project spends
  on restoring the cache what it saves on scanning. A cache written by an older Draugr still reads,
  so upgrading does not silently discard a warm one.
### Added

- **Two ways to keep a shared cache honest.** `--cache-read-only` reads entries and writes none,
  for a run whose results should not be trusted by the next one; `--cache-require-digest` refuses
  to cache a container image identified only by a tag, because a tag can be rebuilt and the key
  cannot tell.

  **The GitHub Action sets `--cache-read-only` on a pull request from a fork**, without being
  asked. A job running unreviewed code that can *write* a shared cache decides what the next run
  on your default branch reads — a pass nobody earned. GitHub's own cache already scopes writes by
  branch, but a bucket or a self-hosted runner does not, and the guarantee should not depend on
  which transport somebody picked. Reading stays on, because the entries already there are what
  make a pull-request scan fast.

  There is now a guide to [persisting a cache between CI runs](docs/guides/caching-and-performance.md),
  which leads with the part that carries no trust question at all: Trivy's databases are 2.6 GB and
  a cold runner downloads all of them before scanning anything.

## [0.60.0] - 2026-08-03

### Changed

- **`--format` prints, `--report` writes.** One flag used to mean both, and
  `--format html` answered by dumping a styled document — CSS and all — into the terminal.

  ```
  draugr: html is a document, not something to print: use `--report html` with `-o <dir>`
  ```

  `--format` now accepts only what a person or a pipe can receive: `console`, `markdown`,
  `json`, `sarif`, `template`. Documents are produced with `--report` into `-o`:

  ```bash
  draugr scan draugr.saga.yaml -o out/ --report html,junit
  ```

  `-o` alone still writes `report.json` and `results.sarif`. This mirrors the descriptor, which
  has always kept `config.reports` (what to render) apart from `config.publishers` (where to send
  it) — the command line just had no way to say it.
- **`draugr classify` asks one kind of question, in plain words, with the weight of each answer
  visible.** Exposure was a tree of yes/no questions and criticality a numbered list, so a reader
  switched modes halfway through a wizard whose whole point is to be quick.

  ```
    Exposure — who can reach it?
      1) public         anyone on the internet can reach it, no sign-in
      2) authenticated  on the internet, but behind a login
      3) internal       only from inside your own network or VPN
      4) restricted     inside your network and locked down further — an allowlist, a private link, its own segment
  ```

  Options are coloured by rank in the same palette findings use, so how exposed an answer is shows
  while you choose it rather than afterwards in a report. The list also shows the whole ladder: a
  decision tree hid `restricted` from anyone who answered "not public".

  **The wording names no platform.** "Is its network access restricted (namespace / network
  policy)?" was answerable if you run Kubernetes and a guess otherwise — and a guess here silently
  miscolours every P1 that follows, because exposure and criticality drive the whole ranking. The
  reference table now uses the same words.

## [0.59.0] - 2026-08-03

### Added

- **`draugr controls` now says who publishes each scanner.** Reading the control table,
  `draugr-headers` and `gitleaks` looked alike — one is Draugr's own detection logic needing no
  external tool, the other is somebody else's binary executing on your machine, and nothing on the
  row said so.

  ```
  Who publishes each scanner:
    Origin            Scanners
    draugr            draugr-headers, draugr-k8s-policies, draugr-tls
    aquasecurity      kube-bench, kube-bench-job, trivy, trivy-config, trivy-fs, trivy-license
    projectdiscovery  nuclei
  ```

  Grouped by publisher, because that is the shape of the question a supply-chain review asks. The
  origin is declared on the scanner rather than inferred from its name, and a plugin will not be
  able to set its own — the loader stamps it, so it is an answer the subject does not supply.

### Changed

- **A descriptor key that names no scanner is now an error.** `controllers.headers.httpHeaders`
  — or any other key a control does not have — used to be read by nothing and changed nothing, so
  a descriptor turning a scanner off ran it anyway and reported a pass either way.

  ```
  draugr: config.controllers.headers: "httpHeaders" is not a scanner of the "headers" control (it has draugrHeaders)
  ```

  It names the keys the control does accept, so a rename explains itself without anyone having
  written a migration note for it. That is why this release carries none: a per-rename entry only
  helps with the renames somebody thought of.

- **Draugr's own scanners now say so in their names**: `http-headers` → `draugr-headers`,
  `tls-probe` → `draugr-tls`, `k8s-policies` → `draugr-k8s-policies`.

  A table can carry a column saying who published a scanner. A descriptor cannot — there the name
  is all you get, and `controllers.headers.draugrHeaders` is the only place the provenance can
  appear. Same for a log line, a SARIF `tool` value, or a grep.

  **This renames descriptor keys.** `controllers.headers.httpHeaders` becomes `draugrHeaders`,
  `tls.tlsProbe` becomes `draugrTls`, and `infrastructure.k8sPolicies` becomes
  `draugrK8sPolicies`.

  Cache keys change with the names, so expect one re-scan. **Rule ids are unchanged** —
  `headers/csp-unsafe-inline` is already unambiguous, and renaming it would break every
  `config.exclude` that mentions it for no gain.

- **`draugr controls` no longer prints a Scope column.** Every controller is component-scoped, so
  it repeated one word down the whole table and took width the Purpose column wanted. It reappears
  on its own if a project-scoped control ever ships.

## [0.58.1] - 2026-08-03

### Added

- **A helper for editing the CHANGELOG.** `make changelog` checks its structure — a duplicate
  `### Fixed` under one version splits the published notes in half and looks perfectly correct in
  review — and `./scripts/changelog.sh add fixed` puts an entry under the right heading. See
  [CONTRIBUTING](CONTRIBUTING.md#editing-the-changelog).

### Fixed

- **A cached result is now invalidated by the update that made it wrong.** Only the Trivy-backed
  scanners folded their data version into the cache key; Semgrep, Nuclei, Gitleaks, gosec,
  trivy-license, kube-bench and the native scanners contributed nothing, so an upgrade left
  yesterday's `no findings` looking current.

  Nuclei is the sharpest case — its templates are republished daily, so a cached clean run could
  be answering a question from last week. Its key now follows the **template** version rather than
  the binary's. The native scanners key on Draugr's own version, so a release that adds a check
  re-scans what it affects instead of leaving every cached result standing.

  This mattered little on a fresh CI runner, which has nothing cached to serve. It is the
  prerequisite for a cache that outlives one machine — see
  [caching and performance](docs/guides/caching-and-performance.md) for what each scanner follows.

  **If you use `--cache-dir`, expect one full re-scan.** Every key changes, so every existing
  entry misses once. That is the fix working: those entries were answers to a question that had
  moved on.

## [0.58.0] - 2026-08-02

### Added

- **The `headers` control now grades your Content-Security-Policy, not just its presence.** A CSP
  of `default-src *; script-src 'unsafe-inline' 'unsafe-eval'` passed the old check while
  permitting exactly what a CSP exists to prevent.

  ```
  P1  error  headers/csp-unsafe-inline  headers  http-headers  https://app
      Content-Security-Policy allows 'unsafe-inline' in script-src, so an injected <script> tag
      or event handler runs — which is most of what a CSP is for. Use a nonce or a hash per
      script instead.
  ```

  Ten checks, each saying what to change, graded by real risk: an injected script running is an
  error, a missing `report-uri` is a note.

  **A nonce, a hash or `'strict-dynamic'` makes `'unsafe-inline'` inert**, and `'strict-dynamic'`
  does the same to host and scheme sources — so those are reported as *doing nothing* rather than
  as flaws. Without that distinction the check would fire on the policies people were right to
  write, which is how a checker becomes something you switch off.

  It also reports a missing `base-uri`, which does **not** inherit from `default-src` — the
  subtlety that most often leaves a policy weaker than its author believes.

### Fixed

- **A misspelled control name is now an error, and the schema knows every control.** Two halves of
  the same gap.

  `config.gate.controls: { iaac: error }` used to validate clean and do nothing — a gate policy
  that was reviewed, merged, and silently not applied. It now fails, wherever a control is named
  (`config.controllers`, `config.gate.controls`, a component's own `controllers`), and suggests
  the name you meant:

  ```
  draugr: config.gate.controls: "iaac" is not a control this build of Draugr provides — did you mean "iac"?
  ```

  **This can fail a descriptor that used to scan.** That is the point — the typo was never doing
  what it looked like it was doing — but it is a change worth knowing about before your pipeline
  finds it.

  Separately, the JSON Schema's control list had fallen two behind: `licenses` and
  `infrastructure` were missing, so an editor flagged descriptors Draugr accepts. Editors now also
  autocomplete control names inside `config.gate.controls`, which previously offered nothing.

  Both come from the registry rather than a hand-written list, so `draugr controls`, the schema and
  the validator cannot disagree again.

## [0.57.0] - 2026-08-02

### Added

- **The GitHub Action can fetch the exploitability feeds** — `feeds: true` runs
  `draugr feeds update` before the scan, so a Saga whose `config.exploitability` reads `cache` has
  something to read.

  Its own step on purpose, which is what the docs already told you to do by hand: the scan then
  never reaches the network, and a feed outage fails at the fetch instead of producing a scan that
  ranked everything as though nothing were exploited.

  Draugr's own self-scan now uses it.

  **The `draugr` binary is unchanged from 0.56.0.** This release exists to move the `v0` tag, which
  is how `draugr-dev/draugr@v0` picks up a new action input — there is nothing to gain from
  upgrading a pinned CLI.

## [0.56.0] - 2026-08-02

### Added

- **One way to say offline.** `--offline`, on any command, or `DRAUGR_OFFLINE=1`:

  ```bash
  draugr scan draugr.saga.yaml --offline
  ```

  Draugr reaches out from several places — a release check, Trivy's database, Nuclei's templates,
  the exploitability feeds, tool downloads — and each used to decide for itself, so an air-gapped
  runner met the failures one at a time. Now one flag covers all of them.

  Nothing fails quietly. An optional fetch is skipped with a line saying so; a command whose whole
  purpose is to download refuses and **names what it would have fetched**:

  ```
  draugr: draugr feeds update needs the network, and DRAUGR_OFFLINE/--offline is set

  it would have fetched https://www.cisa.gov/…/known_exploited_vulnerabilities.json
                        https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
  ```

  A scan runs against whatever each tool already has on disk, and Trivy is told not to refresh
  mid-scan — so a run with no vulnerability database reports an error rather than returning a
  clean result it never earned.

  **`draugr doctor` now lists every network call Draugr can make** and what each is for, so a
  runner can be prepared from that list instead of discovered one failure at a time. There is a
  new guide for [running air-gapped](https://github.com/draugr-dev/draugr/blob/main/docs/guides/air-gapped.md).

  `draugr doctor --offline` and `DRAUGR_NO_UPDATE_CHECK=1` keep working and keep their narrower
  meaning — "do not check for a release" is a reasonable thing to want on a machine that does
  have a network.
- **A report now says why a finding was escalated, and on what data.** Enrichment used to change
  a severity and leave no trace: the finding was critical, and nothing said it was critical
  because CISA had observed it being exploited on a particular date.

  ```
  Exploitability: KEV 2026-08-01 · EPSS 2026-08-02

    P1  high  8.1  CVE-2024-3094   sca  trivy  go.mod:12
        xz: malicious code in the upstream tarballs
        ↑ ranked as critical — on KEV (2026-08-01)
  ```

  The Severity column still shows what the scanner said — enrichment feeds the ranking rather
  than rewriting the scanner's rating — so the note is what explains a `high` finding sitting at
  P1.

  Findings nothing moved carry no note, so the note means something when it appears. Markdown and
  HTML get the same, and both `--format json` and `--format sarif` carry `escalation` per finding
  plus the feeds themselves — URL, fetch time and digest — so a report can be checked against the
  data it was computed from.

  A **stale** feed is now recorded in the report, not only warned about while the scan ran. The
  logs of the run that produced a report are exactly where nobody looks six weeks later.

- **Exploitability enrichment can be turned on in the Saga**, instead of a flag every pipeline
  has to remember:

  ```yaml
  config:
    exploitability:
      kev: cache          # path | cache | auto
      epss: cache
      epssThreshold: 0.5  # optional
      maxAge: 24h         # optional — how old a cached feed may be before it counts as stale
  ```

  ```bash
  draugr feeds update
  draugr scan draugr.saga.yaml     # enrichment is on, no flags
  ```

  It is a decision about how findings are ranked, so it belongs somewhere a reviewer sees it and
  every pipeline reads. `--kev`, `--epss` and `--epss-threshold` still work and override the
  descriptor — but only when you actually type them, so `--epss-threshold 0.5` beats a descriptor
  saying `0.1` while leaving it off does not.

  `maxAge` was a fixed 24 hours. A runner deliberately pinned to a known copy of the data has a
  legitimate reason to raise it: reproducing last quarter's verdict requires last quarter's feed.

- **`draugr feeds update` fetches the KEV and EPSS datasets for you.** Exploitability enrichment
  used to start with two `curl` commands and a `gunzip`, which meant knowing that CISA publishes
  KEV as JSON at a stable URL — so the feature was off for the people it helps most.

  ```bash
  draugr feeds update                                    # into ~/.draugr/feeds
  draugr scan draugr.saga.yaml --kev cache --epss cache
  ```

  `--kev` and `--epss` still take a file path, unchanged, and now also take `cache` (read what
  `feeds update` left; never touch the network) or `auto` (fetch when the cache is missing or
  over a day old). **A scan never fetches on its own**: the network is touched when you ask,
  which is what keeps a gated run reproducible and an air-gapped runner working.

  `draugr feeds status` reports what is cached, how old it is, and the digest of each copy —
  because "escalated to critical because it was on KEV as of 2026-08-01" is an auditable
  statement and "KEV said so" is not.

  Staleness is treated as a correctness problem rather than housekeeping. EPSS is republished
  daily, so a week-old copy does not fail — it ranks a finding lower than today's data would. A
  scan reading a feed over a day old warns and names the age. `DRAUGR_OFFLINE=1` stops `auto`
  fetching at all.

### Fixed

- **A count of days no longer reads as "4 daies".** The plural rule turned any noun ending in
  `y` into `-ies`, which is right after a consonant and wrong after a vowel.

## [0.55.0] - 2026-08-01

### Changed

- **CIS rule ids are namespaced by the scanner that emitted them** — `draugr/cis/5.1.1` and
  `kube-bench/cis/5.1.1`. Both scanners audit the same benchmark with the same numbering, so a
  bare `cis/5.1.1` was an id two tools both claimed. Inside Draugr the Scanner column told them
  apart; in SARIF, in GitHub code scanning and in an editor the rule id *is* the identity — and
  the collision also let one tool's description and `helpUri` attach to the other's finding.

  **This changes exclusion rules.** A `config.exclude` naming `cis/5.1.1` no longer matches. To
  excuse a check whichever scanner reports it — the more accurate thing to write in any case —
  glob the namespace:

  ```yaml
  exclude:
    - rules: ["*/cis/5.1.1"]
      reason: "wildcard roles are how our operator works; accepted"
  ```

### Added

- **A scan says when a local repository has uncommitted work it will not see.** A repository
  given as a path is cloned like any other source, so the scan describes the committed revision
  rather than the files on disk — which is what makes a report reproducible, and what makes an
  uncommitted change look like it did nothing:

  ```
  WARN scanning the committed revision, not your working tree repository=/srv/web uncommitted_files=3
  ```

  The reference now covers [URLs versus paths](https://github.com/draugr-dev/draugr/blob/main/docs/reference/saga-schema.md#where-a-repository-comes-from-urls-and-paths) in full, including
  what it means for `draugr diff`: scan, edit, re-scan compares `HEAD` with itself and reports no
  change, so commit between the two scans or name each `revision` explicitly.

- **A scan records which classifications it reached a verdict on.** Both CIS scanners now report
  the controls they settled — including the ones they found compliant, which produce no finding:

  ```json
  "decided": [{"taxonomy": "CIS-Kubernetes", "id": "5.1.1", "version": "cis-1.12"}]
  ```

  A scanner reporting nothing about a control has either examined it and been satisfied or never
  examined it at all, and those mean opposite things. Without this, "one of two scanners found it"
  is a guess that the other dissented — when far more often the other does not check that control.
  It is the prerequisite for saying two scanners agree, and for answering *what is nothing
  checking?*

  Decided, not examined: a control a scanner looked at and could not settle — kube-bench's `WARN`,
  our manual-review checks — is not a dissent either.

- **SARIF output declares the classifications a rule implements.** Both CIS scanners now reference
  the benchmark control their checks cover, using SARIF's own `taxonomies` and `taxa`:

  ```json
  "taxonomies": [{"name": "CIS-Kubernetes", "version": "cis-1.12",
                  "taxa": [{"id": "5.1.1", "name": "Minimize wildcard use"}]}]
  ```

  Namespacing the rule ids removed the accidental correspondence between the two scanners; this
  puts it back where it belongs. A consumer that has never heard of Draugr can group findings by
  the control they implement, from a published vocabulary rather than from two ids colliding —
  and a third-party scanner can join in by referencing the same taxon.

- **A scan reports exclusions that matched nothing.** An exclusion doing nothing reads exactly
  like one that is working — usually a typo, a rule id that moved, or a finding someone fixed and
  forgot to stop excusing. In every case the descriptor claims a decision it is not making:

  ```
  1 exclusion matched nothing in this run:
    rules cis/5.1.1 — written before the ids were namespaced
  ```

  An expired exclusion is still reported as lapsed rather than unmatched: it was withdrawn before
  matching was attempted, and saying both would describe two different things happening.

- **`draugr tools install kube-bench`** fetches the binary and its `cfg/` tree together — 276
  benchmark definitions the tool cannot run without. The scanner then points `--config-dir` at
  them, so the install is usable rather than merely complete.

  Installing the binary alone was the common mistake and did not look like one: every run exited
  with `config file is missing 'target_mapping' section`, naming an internal structure rather
  than the directory nobody copied.

### Fixed

- **`draugr doctor` with no descriptor reports rather than fails.** It treated the whole tool
  catalogue as required, so a clean machine was told it was missing seven tools it may never
  need — kube-bench most clearly, since the default infrastructure scanner is native Go and
  needs no binary at all.

  Nothing has been selected without a descriptor, so nothing is required. It now lists what is
  present, says which tools are absent, and points at `draugr doctor <saga>` — the same question
  with an answer. **`draugr doctor <saga>` is unchanged** and still fails on anything that
  descriptor needs.

- **A tool whose data is missing is no longer reported as already installed.** `tools install`
  compared versions and stopped there, so kube-bench with a current binary and no benchmarks was
  skipped by the very command that would have fixed it.

## [0.54.0] - 2026-08-01

### Added

- **`draugr doctor` sees kube-bench's missing benchmark configuration.** kube-bench ships its
  benchmarks as a `cfg/` tree beside the binary and people install the binary alone; every run
  then dies with `config file is missing 'target_mapping' section`, which names an internal
  structure rather than the directory nobody copied. Doctor checks the paths kube-bench itself
  searches, including beside the binary where a tarball extract leaves it.

- **The report says which component passed and which failed**, when there is more than one:

  ```
  Components:
    payments       FAIL   P1 10  P2 8  P3 1  sca, secrets
    internal-tool  pass   no findings
  ```

  The controls table answers "is the project shippable". A component is the unit a team owns and
  the unit `exposure` and `criticality` are declared on, so it is the unit someone is deciding
  about — and with five components, `sca FAIL` said the project had a problem and stopped there.

  Each component is judged by **the same policy as the run**, re-applied to its own findings, so
  the parts cannot disagree with the whole about what failing means. Clean components are listed
  too: a `pass` against a named component is the answer someone takes back to their team.
  Findings from project-wide controls belong to no component and are counted separately rather
  than quietly left out. Also in the markdown report.

### Fixed

- **`acceptedBy` reaches the report.** The field was parsed, validated, and used to count
  unattributed suppressions — and the name itself appeared nowhere: not the console, not the
  markdown report, not even SARIF. The point of recording who accepted a finding is that a reader
  months later can ask them, and there was nobody to ask:

  ```
  2 findings suppressed by config.exclude — 1 accepted by a.reviewer, 1 unattributed
  ```

  In every human format, and in SARIF's suppression property bag (with `expires`) so a consumer
  can filter on it rather than parse it out of a sentence.

- **The suppression line is no longer greyed out.** It is the one line saying part of the report
  was set aside, and dimming put it below the reading threshold of the thing it qualifies.

- **`draugr diff` names the component a finding belongs to.** Neither table read it, so two
  components sharing a dependency produced rows identical in every visible column — correctly
  counted as two, and indistinguishable to a reader:

  ```
  | Priority | Severity | Rule | Tool | Component | Location |
  ```

  This is the pull-request comment: one PR touches one service in a monorepo, and the first
  question is whether the finding is yours. Shown only when a finding has a component, so a
  single-component project is not given a column repeating itself.

## [0.53.0] - 2026-08-01

### Added

- **A scan says when part of your descriptor has nothing checking it.** A component declaring a
  `hosts:` entry with the host controls off was scanned for everything *except* the thing it
  exposes to the internet, and reported a clean pass over it:

  ```
  Note: nothing checks part of what this descriptor declares.
        web declares hosts, and headers, tls are not enabled
        svc declares images, and images is not enabled
        Run `draugr controls` to see what each control does.
  ```

  A note, not a failure — the choice may be deliberate. It appears whether or not the run found
  anything, because an empty report over an unchecked surface is exactly when a reader concludes
  there is nothing to find. Partial cover counts as cover, and `--no-tips` / `DRAUGR_NO_TIPS=1`
  silences it.

### Changed

- **`draugr scan <dir>` finds any `*.saga.yaml`**, not only `draugr.saga.yaml` — `web.saga.yaml`,
  `.saga.yaml` and the `.yml` spellings all count. These are the names our editor integration
  already validates, so a scan that ignored three of the four was contradicting it.

  **A directory with more than one stops the scan.** Two descriptors are two different accounts
  of what the project is, so Draugr does not choose: on a terminal it asks, and anywhere else it
  lists them and stops. Naming the file skips the question.

### Fixed

- **`draugr tools install` no longer plans work it will not do.** The plan listed every named
  tool whether or not it was already installed at the pinned version — six rows for one
  download — and presence was only discovered afterwards, inside the install loop. It is now
  resolved first and shown:

  ```
  Install plan:
    Tool      Version  Category  Verify  Destination
    trivy     0.69.3   scanner   —       already at 0.69.3
    cosign    3.1.1    utility   sha256  ~/.draugr/bin/cosign

  1 tool to install, 6 already current.
  ```

  A run with nothing to do says so and **does not prompt**: a confirmation that gates no action
  teaches people to answer it without reading, on the command where reading matters most. And
  the Semgrep instruction only appears when Semgrep is actually missing — being told to install
  something you already have reads as a failure.

- **An identical failure is reported once, with a count.** A control with two jobs that failed
  the same way printed the same sentence twice — and two identical lines invite the reader to
  look for the difference between them, which there isn't:

  ```
  sast  ERROR  did not run
        run semgrep: exec: "semgrep": executable file not found in $PATH (2 jobs)
  ```

  Collapsed when rendering, not when recording: each entry belongs to a real job, and the SARIF
  and JSON report keep them all.

- **`--log-level trace` relays a tool's stdout as well as its stderr.** It only ever showed
  stderr, and only on a non-zero exit — but our scanners are deliberately configured not to fail
  on findings, so success is the normal path, and a tool that produced an empty report because it
  was misconfigured looked exactly like one that found nothing. Long streams are trimmed with a
  note saying how much was left out.

- **`draugr mcp --scan=ask` can ask again.** The approval request went out without a
  `requestedSchema`, which the protocol requires for a form — so a spec-conformant client
  rejected it and the mode failed before it could prompt. Nothing was ever scanned without
  consent; the consent could not be requested at all.

- **`draugr survey` says what it wrote.** It produced a descriptor and reported nothing — no
  path, no counts, no account of what it discovered — so the only evidence a survey had worked
  was the absence of an error. With `-o .saga.yaml` the file is not even visible to `ls`:

  ```
  wrote .saga.yaml — 3 components, 3 repositories
  ```

  A merge says what this run contributed, and a survey that discovered nothing says so rather
  than reporting a count that reads as success.

- **`survey github repos` says when it could only see public repositories.** With no
  `GITHUB_TOKEN` the GitHub API answers with the org's public repositories, and the descriptor
  that resulted was syntactically fine, enabled every control, and silently omitted every private
  repository. Nothing about the artifact looked unfinished. It now warns, naming the consequence
  and the variable to set.

- **A prompt is no longer printed when stdin is `/dev/null`.** It is a character device, so the
  terminal check said yes to it — and it is exactly what a script redirects from when it means
  there is nobody here. Affected the `tools install` confirmation too.

## [0.52.0] - 2026-07-31

### Added

- **`ignore` on a repository removes paths from a scan.** Gitignore-shaped, applied after
  `paths`, so it can carve fixtures out of a subtree you selected:

  ```yaml
  repositories:
    - url: https://github.com/acme/monorepo.git
      paths: [services/web]
      ignore: ["**/testdata/**", vendor/]
  ```

  Not the same tool as `config.exclude`: `ignore` narrows what is **scanned**, so nothing is
  reported about those files at all. `exclude` narrows what is **counted** — the finding is still
  made and still in the report, marked suppressed with the reason someone gave. Use `ignore` for
  code that is not yours to answer for; use `exclude` for a finding you have looked at.

### Fixed

- **`--allow-scan-errors` can no longer pass a scan that ran nothing.** A descriptor enabling no
  control reported `no controls ran` and failed, as it should — and the flag the error message
  recommended turned that into a green **PASS** over a scan that had checked nothing.

  The flag accepts a *scanner* that failed, when other controls did run and you choose to proceed
  on those. A planning failure is not a scanner, so there is no partial result to accept. It now
  says so instead of offering the flag. A failed SBOM stays waivable: that is missing evidence,
  not a missing check.

- **A failure's explanation is wrapped rather than cut.** The one-line clamp is right for a
  tool's own stderr, which can be a usage screen, but it was also truncating Draugr's own
  sentences at the clause that said what to do.

- **`dast` works.** The Nuclei template download never ran: the prewarm passed `-duc` alongside
  `-update-templates`, and on that command `-duc` disables the update itself. Nuclei exits 0
  either way, so nothing noticed — every `dast` run then failed with Nuclei's own
  `no templates provided for scan`, which reads like a mistake in your descriptor.

  The flag is gone, and the download is now verified rather than assumed: Draugr asks Nuclei what
  template set it has afterwards, because an exit code that is 0 on both outcomes cannot answer
  that. If there is still no template set, the control's error says so instead of relaying the
  symptom.

- **`draugr doctor` reports a tool that is installed but cannot run.** Being on PATH is not the
  same as being able to work — Nuclei needs its template set — so doctor now probes for a tool's
  data and fails when it is missing, with how to get it:

  ```
  nuclei  ✗ no data  3.11.0  run `nuclei -update-templates`
  ```

- **A scanner's prewarm failure is now logged.** It was recorded as a trace span event and
  nowhere else, so the only thing a user ever saw was whatever the scanner said later about a
  consequence of it.

- **`paths` on a repository now scopes the scan.** It was accepted, documented and carried into
  the scan target, and no scanner ever read it — every repository control scanned the whole tree.
  A monorepo scoped to one service reported findings against a component that does not own the
  code.

  Draugr now checks out only the selected directories, so a large repository is cheaper to scan
  as well. **Files at the repository root always come with them**, whatever `paths` says:
  `go.mod`, `package.json`, `Dockerfile`, `.trivyignore` and their kin are how a scanner knows
  what it is looking at, and a tool that cannot find the manifest reports less rather than
  failing.

  **Scope is now part of a target's identity.** Two components on different subtrees of one
  repository previously shared a cache entry and collapsed into a single scan whose findings both
  received.

- **A publishing failure no longer hides the gate's verdict.** A run that both failed its gate
  and could not deliver its reports named only the publisher — so a red build read as "fix your
  token" when what actually happened is that it should not ship. The verdict leads and the
  publishing failure follows it:

  ```
  draugr: policy verdict: fail (publishing also failed: github publisher missing: $GITHUB_TOKEN)
  ```

## [0.51.0] - 2026-07-31

### Added

- **An exclusion can record who accepted it and when it lapses.** `acceptedBy` names the person
  to go back to; `expires` is a date after which the exclusion stops applying, the finding
  returns, and the report says the exclusion lapsed:

  ```yaml
  config:
    exclude:
      - rules: ["CVE-2026-1234"]
        reason: "no fixed release yet; not reachable from our entry points"
        acceptedBy: "a.reviewer"
        expires: "2026-09-30"
  ```

  Both are optional and existing descriptors keep working. Suppressions with nobody attached are
  counted in the report, because an exclusion nobody can be asked about is worth knowing about.
  An unparseable date is rejected when the descriptor loads rather than ignored — suppressing
  indefinitely while the descriptor says otherwise is worse than having no date.

- **The console names the component a finding came from**, when there is more than one to tell
  apart. A path alone does not say which part of the application it is relative to, and two
  components can carry the same one.

- **"Fix first" now says how much of the run it is showing** — `Fix first (top 10 of 56, by
  priority)` — so the heading stays true under `--top 0`, where the same words previously sat
  above every finding in the run.

- **The console shows what each control measured**, under the controls it describes.

- **A report now says what it measured and against what.** The `infrastructure` scanners record
  the benchmark applied, how much of it could be decided, and the namespaces in scope:

  ```
  Measured against
  - infrastructure — k8s-policies: benchmark cis-1.12 · coverage 20 of 34 checks decided
  ```

  Which standard was used is chosen from the cluster rather than stated in the descriptor, so
  until now nothing in the evidence recorded it — the first question an auditor asks had no answer
  in the artifact. The coverage figure is the other one a reader could not get: counting
  manual-review findings by hand was the only alternative.

  Rendered in `markdown`, `html` and `json`, and carried in SARIF's run property bag so it reaches
  consumers that read SARIF rather than only Draugr's reporters. Console follows.

- **A report can now carry what a scanner says about the run**, not only what it found — which
  benchmark was applied, how much of it could be decided, what the scan was scoped to. It travels
  in `--format json` and in SARIF's own run property bag, so it reaches any consumer that reads
  SARIF rather than only Draugr's reporters.

  Nothing renders it yet; the scanners that will fill it in, and the human-facing formats, follow.
  This is the plumbing.

- **Every report records the version of the scanner that produced it**, filled in by the engine
  so a scanner cannot forget. Where caching resolved a live version — Trivy folds in its
  vulnerability-DB version — that is the one recorded, so the evidence and the cache key cannot
  disagree about what ran.

### Fixed

- **`draugr scan <dir>` uses the descriptor in that directory.** It previously ran zero-config
  even with a `draugr.saga.yaml` present, discarding the controls, components, exposure and
  criticality the file declared, and then suggesting `draugr init` to scaffold a file the reader
  already had. Nothing in the output distinguished a project scanned as intended from one whose
  configuration had been ignored.

  A descriptor that cannot be read now fails the scan instead of falling back — falling back
  would reproduce the same problem with an extra step. Zero-config still applies to a directory
  with no descriptor.

  **This changes what an existing command does:** a pipeline running `draugr scan .` in a repo
  that has a descriptor will now honour it, which may enable more controls than the run used to.

- **Two components sharing a repository no longer collapse into one finding.** A finding's
  identity did not include its component, so the same issue reached from two components was
  deduplicated down to one — and which one survived was arbitrary, so a P1 on a public,
  business-critical component could be discarded in favour of the same issue on an internal tool.

## [0.50.0] - 2026-07-31

### Added

- **The native CIS reader decides 20 of the 34 policies checks**, up from 11 — nine past what
  kube-bench automates. Added: root containers, the NET_RAW capability, capabilities generally,
  Windows HostProcess containers, hostPath volumes, host ports, seccomp profiles, whether a
  securityContext was applied at all, and use of the default namespace.

  All nine are questions about a pod spec, so they cost nothing extra: the same single listing
  already answered the others. kube-bench leaves them manual because correlating pod specs is
  what a `kubectl | jq | xargs` pipeline is worst at.

  The 14 still reported for review are honestly manual — whether an admission control mechanism
  is in place, whether the CNI supports NetworkPolicy, whether secrets belong in an external
  store. Those are questions about intent, not cluster state.

- **A managed cluster's report now says which part of its benchmark went unassessed.** Every
  managed benchmark ships a **Managed Services** section — 33 checks on GKE, 12 on EKS, 13 on AKS
  — covering what the cloud provider controls rather than what the cluster does. Draugr evaluates
  none of it, and previously said nothing, so the benchmark looked smaller than it is and a clean
  result looked more complete than it is.

  One finding names the section, its benchmark and its size, rather than one per check: nothing
  in it is evaluated, so saying that once is clearer than fifty-eight identical prompts burying
  the findings that came from an actual assessment.

## [0.49.0] - 2026-07-31

### Added

- **`draugr survey` now enables the controls the discovered surface can be checked with**, so a
  descriptor written by discovery scans something. Repositories imply `sca`, `secrets`, `sast`
  and `iac`; images imply `images`; hosts imply `headers` and `tls`; infrastructure implies
  `infrastructure`.

  A surveyed descriptor previously enabled nothing, so its first scan reported `PASS` having run
  no control — not what "the descriptor writes itself" should mean.

  **`dast` is never enabled this way.** The other host controls read a response; `dast` sends
  attack traffic at a live service, and enabling that because a survey noticed the service exists
  is not a decision discovery gets to make for you.

  A control already in the descriptor is left exactly as it is, including one set to
  `enabled: false` — `--merge` runs against a file people edit, and a survey that switched
  something back on would be worse than the problem it solves.

- **`draugr survey k8s cluster`** writes the cluster itself as an `infrastructure` component, so
  the CIS benchmark controls apply to it without hand-writing the entry.

  A separate surveyor from `k8s images` rather than an option on it: a surveyor named for images
  that also emitted an infrastructure component would surprise anyone reading the command that
  produced the descriptor. They also describe different things — the images are the application,
  the cluster is what it runs on — and those differ in criticality often enough that one
  component would assert a single classification over both.

  `--namespace` makes the component own that namespace rather than the whole cluster, so a scoped
  survey produces a scoped component instead of one you narrow by hand afterwards.

- **`--context` on `draugr survey k8s`** selects which cluster to survey, for both of its
  surveyors, instead of relying on whatever the kubeconfig currently points at.

- **`draugr tools install --saga <descriptor>`** installs only the tools that descriptor's scan
  will run, instead of everything Draugr can provision. It resolves them exactly as
  `draugr doctor` does, so the command that tells you what you need and the one that installs it
  cannot disagree.

  A project running `sca` and `secrets` was getting `gosec` — a Go-only scanner it never enables.
  On a security tool that matters beyond disk: every binary on `PATH` is one more thing to trust,
  keep patched and explain.

  Where a descriptor needs something Draugr cannot provision — `kubectl`, `git`, semgrep via pipx
  — the plan names it rather than installing the rest and reporting success.

  Behaviour without the flag is unchanged. Where a descriptor is present in the working directory
  the plan points out what `--saga` would save, rather than quietly provisioning a smaller set
  that a pipeline may not expect.

- **A component can declare the namespaces it owns**, so a shared cluster stops reporting
  everybody's findings to everybody:

  ```yaml
  infrastructure:
    - kind: kubernetes
      ref: prod-cluster
      namespaces: [team-a, team-a-jobs]
  ```

  Most CIS policy checks are namespace-scoped, so a team owning three namespaces of eighty was
  receiving seventy-seven namespaces' worth of findings it could not act on. It also fixes what
  the component's `exposure` and `criticality` mean, which otherwise asserted a risk
  classification over everybody else's workloads.

  Scoping changes what is **read**, not what is kept: namespaced resources are listed per
  namespace, so a credential with access to only those namespaces can run the scan. Cluster-wide
  checks still run and are still reported — you are affected by a cluster-admin binding you
  cannot remove — and fall back to manual review where that credential cannot read them.

  The scope appears in the finding's location and in the cache key, because the same check
  against the same cluster means something different depending on how much of it was examined.

  Only the `k8sPolicies` scanner can honour a scope. `kubeBench` writes `--all-namespaces` into
  its own checks, and the in-cluster Job reads a node filesystem that has no namespace, so both
  **refuse** a scoped component rather than auditing everything and reporting it as if scoped.

### Changed

- **`draugr survey` now has a subcommand per surveyor** instead of a flag per surveyor:

  ```bash
  draugr survey k8s images --namespace prod -o draugr.saga.yaml
  draugr survey github repos --org acme --merge -o draugr.saga.yaml
  ```

  The old flags were related to each other in ways nothing expressed —
  `draugr survey --github-org acme --k8s-namespace prod` was accepted in silence, with the
  namespace applied to nothing and no warning that it had been. Each surveyor's options now sit
  on its own command, where an option that does not belong is rejected rather than ignored.

  Running several surveyors at once still works through `--merge`, which folds each survey into
  the Saga already at `--output`.

  `--k8s-images`, `--k8s-namespace` and `--github-org` now **error**, naming the subcommand that
  replaced them. A flag left behind to be ignored is the defect this change exists to fix.

### Fixed

- **Documentation that the last few releases had quietly falsified.** The glossary still said
  Draugr could not run the benchmark inside a cluster, which stopped being true in 0.46.0; the
  README described the `infrastructure` control as kube-bench and discovery as images-and-repos
  only. Same-PR doc discipline keeps the pages next to a change correct — it does not catch a
  page elsewhere the change made wrong.

  A test now holds the integrations catalog to the registry on the claim most likely to rot:
  which scanner a control runs **by default**. That one is written once in a table nobody
  revisits and read by everyone deciding what a scan does.

- **A scan that checked nothing no longer reports `PASS`.** A descriptor enabling no control — or
  none whose surface its components carry — produced no findings, no failures and a pass:
  output identical to a spotless application.

  The wrong reading was the likelier one. A descriptor reaches that state by being unfinished, or
  by being generated with `draugr survey`, which describes a surface without enabling anything to
  check it. It is now reported the same way a control that could not run is, because it is the
  same failure one level up — the gate answered without having looked.

  A descriptor that asks only for an SBOM is unaffected: it enables no control by design and
  still produces the evidence it was asked for.

## [0.48.0] - 2026-07-31

### Changed

- **The `infrastructure` control now reads section 5 through the Kubernetes API by default**,
  instead of exec'ing kube-bench. Both decide the same 11 of the section's 34 checks, so this
  costs no coverage — what changes is that a default scan needs neither `kube-bench` nor
  `kubectl` installed, creates nothing, and finishes in seconds on a cluster where the exec'd
  path took tens of minutes.

  `kubeBench: { enabled: true }` restores the previous behaviour, and remains the reference the
  native reader is checked against.

- **`draugr doctor` asks only for the tools a scan will actually use.** A control served by
  several scanners was reporting every tool any of them might need, so a project would be sent to
  install something its scan never runs — and a control it could run perfectly well would be
  reported as unable to. It now follows the same scanner selection `Plan` does, for every control
  rather than just `sast`. Where nothing is required it says so, instead of reporting an empty
  table as everything being present.

### Added

- **The native CIS reader now decides 11 of the 34 checks in the policies section**, up from 3 —
  the same count kube-bench automates. Added: broad access to secrets and to pod creation,
  service account token mounting, and the five pod-security checks (privileged containers,
  host PID/IPC/network namespaces, and privilege escalation).

  The six pod-security questions are answered from **one** listing rather than a `kubectl` call
  per pod per check: on a cluster of 8,393 pods that is 8.6 seconds.

  Access to secrets and to pod creation are asked of the cluster's own authorizer rather than
  reassembled from roles and bindings, so the answer matches what the cluster would actually
  allow. That query needs a permission a read-only credential may not have; where it is refused
  the check is reported for manual review rather than failing the scan.

- **The CIS catalogue is now checked against kube-bench's own benchmark definitions.** The
  `k8s-policies` scanner reports every check in the section so that partial coverage cannot read
  as a clean result — a guarantee only as good as the list, which is hand-maintained against a
  benchmark someone else revises. A check added upstream and missing here would never be
  reported; one retired upstream but left here would be reported forever. The check fails on
  either, naming it, and runs against definitions fetched at a verified commit that is kept in
  step with the kube-bench image, so bumping the tool is when a revision is discovered.

## [0.47.1] - 2026-07-30

### Fixed

- **AKS clusters are now audited against the AKS benchmark.** GKE and EKS put their distribution
  in the reported Kubernetes version; AKS does not — a real AKS cluster reports a bare `v1.34.2`,
  so it was treated as vanilla and measured against the generic `cis-*` benchmark. Nothing
  signalled it: with no platform detected there was no expectation for the output check to
  disagree with.

  Draugr now reads a node for the label AKS puts on its own nodes, fetching a single node and
  only when the version string came back bare. If reading nodes is denied, the platform is simply
  not detected and the version decides, as before.

  A cluster you manage yourself on Azure VMs is not affected: the `azure://` provider ID is
  deliberately not treated as a signal, because RKE2, RKE and kubeadm all carry it when the Azure
  cloud provider is configured. Distributions that stamp their own version — RKE2 among them —
  are resolved before any node is read.

## [0.47.0] - 2026-07-30

### Changed

- **The `infrastructure` control selects scanners the way every other control does**, with a
  per-scanner block instead of a `mode` setting:

  ```yaml
  config:
    controllers:
      infrastructure:
        enabled: true
        kubeBench: { enabled: false }    # section 5 by exec'ing kube-bench (the default)
        k8sPolicies: { enabled: true }   # section 5 through the Kubernetes API
        kubeBenchJob: { enabled: true }  # sections 1-4, from inside the cluster
  ```

  `mode` conflated two separate choices — which sections you want, and how section 5 is read —
  and it had no way to express the node sections *without* section 5. It also sat awkwardly with
  consent: effects are declared per scanner, so accepting `mutate` and `privilege` should mean
  accepting them for a scanner you named, not for a preset that implies one.

  **`mode` is removed rather than deprecated**, and a descriptor still using it fails at load
  naming the replacement. A setting that is read by nothing changes the scan without changing the
  verdict, which is the failure the whole control exists to refuse.

- **Scanner keys in a descriptor are camelCase**, like every other field: `kubeBenchJob`,
  `k8sPolicies`, `tlsProbe`. Scanner *names* are unchanged in reports and `draugr controls`. A
  hyphenated key is now an error at load — previously it matched no scanner and silently ran one
  fewer than asked for.

### Fixed

- **`mode: job` now covers the whole benchmark.** It ran the node and control-plane sections and
  silently omitted section 5 — RBAC, service accounts, Pod Security Standards, network policies —
  because a component plans one scanner and the Job does not request that section. The control
  reported a pass on the half it ran.

  It now plans the native reader alongside the Job, so one descriptor gets the complete
  benchmark. Nothing extra is created: that scanner only reads, and finishes in about a second on
  a cluster of eighty namespaces.

### Added

- **`mode: api` reads the CIS policies section through the Kubernetes API**, instead of running
  kube-bench:

  ```yaml
  config:
    controllers:
      infrastructure:
        enabled: true
        mode: api
  ```

  kube-bench answers this section with a shell pipeline per check, and for the pod-security ones
  a `kubectl` call per pod. On a shared cluster of 78 namespaces a pass takes tens of minutes,
  almost none of it spent on the queries. The same questions are a handful of API calls, and
  nothing needs `kubectl` installed.

  **Coverage is stated, not implied.** Every check in the section is reported: three are decided
  from the cluster's actual state, and the rest are reported as needing manual review — which is
  what CIS says about them and what kube-bench reports too. So a check that is not yet
  implemented can never read as a clean result, and implementing one only ever replaces a prompt
  with an answer.

  Rule ids are unchanged (`cis/5.1.1`), so an exclusion written against the default scanner keeps
  working when you switch.

## [0.46.2] - 2026-07-30

### Changed

- **The docs now say what the default `infrastructure` scan is worth.** Its section of the CIS
  benchmark is the advisory one: none of its 34 checks are scored and only 11 carry an audit
  command, so a clean result there is a list of things to review rather than a measured pass.
  The scored checks are the node and control-plane ones, which `mode: job` reaches.

### Fixed

- **The `infrastructure` control now audits a managed cluster against its own CIS benchmark.**
  EKS, GKE, AKS, k3s, RKE2 and ACK clusters were being measured against the generic `cis-*`
  benchmark instead of the provider one.

  The two are not variations on each other — they do not even share check numbers. The generic
  benchmark's policy checks are section 5; on EKS and GKE they are section 4. So a report cited
  rule ids that do not exist in the benchmark for that cluster, failed it for control-plane
  settings a managed provider does not expose, and skipped the provider checks that were the
  point.

  Nothing to change in your descriptor: Draugr reads the distribution from the version the
  cluster already reports. A vanilla cluster is unaffected. `benchmark` still pins a config
  directly — needed for OpenShift, which is identifiable only by running `oc`.

  A scan whose benchmark does not match the cluster now **fails** rather than reporting.
  Selecting a provider benchmark means letting kube-bench choose, and kube-bench falls back to a
  benchmark for Kubernetes 1.16 when its own detection fails, so the result is checked rather
  than assumed.

## [0.46.1] - 2026-07-30

### Fixed

- **The integrations catalog now lists `kubectl` among the utilities**, which the `kube-bench`
  scanner needs — its `policies` checks shell out to it. A test now holds the catalog's tool
  table to the registry `draugr doctor` checks, so a tool a scan requires cannot be missing from
  the page you read to find out what to install.

### Changed

- **Surveyors are called surveyors.** The docs previously introduced them as "Surveyors (the
  Ravens)" — two names for one thing. Nothing about how they work has changed.
- **The Saga and Surveyors concept pages now explain their subjects.** The descriptor page makes
  the case for a descriptor, walks the anatomy field by field, covers the two risk axes no
  scanner can infer, and states plainly that an excluded finding stays in the report marked
  suppressed. The surveyors page covers what `--merge` preserves, why the running digest is
  recorded, and what discovery cannot do for you — `criticality` is a judgement, and a proposed
  `exposure` is a proposal.

## [0.46.0] - 2026-07-30

### Added

- **The `infrastructure` control can now audit the rest of the CIS Benchmark**, by running
  kube-bench inside the cluster:

  ```yaml
  config:
    allowEffects: [mutate, privilege]
    controllers:
      infrastructure:
        enabled: true
        mode: job
  ```

  The default stays read-only and covers section 5 — RBAC, service accounts, Pod Security
  Standards — which is what can be answered through the Kubernetes API. Sections 1 to 4 read a
  node's own filesystem: API server manifests, kubelet configuration, etcd permissions. Those are
  **95 of the 130 checks in `cis-1.9`**, and the only way to reach them is from a pod on the node.

  So `mode: job` creates a short-lived Job, waits for it, reads its output, and deletes it —
  including when the scan fails or is cancelled. It needs `mutate` and `privilege` accepted
  first, and says exactly what it would do if they are not. Nothing is installed locally; the
  image carries the tool.

  The image is pinned **by digest**, not just by tag: a tag can be repushed, and a compliance
  result that changes while the descriptor does not is worth nothing. Override `image` for a
  private registry or air-gapped mirror — and pin yours by digest too.

  The Job mounts host paths **read-only** and asks for no RBAC, because these checks read the
  filesystem rather than the API. It is still a privileged pod, and a namespace enforcing the
  restricted Pod Security Standard will reject it — which is that standard working as intended.

  On a managed cluster (GKE, EKS, AKS) the control plane is not yours and cannot be inspected by
  any tool, so `targets: node` is the useful setting there.

## [0.45.0] - 2026-07-30

### Added

- **Scanners declare what they do to a target beyond reading it, and Draugr acts on it.** Most
  read an artifact and nothing else. A few do more, and now say so — before a scan, during it,
  and in the report.

  `draugr controls` lists them:

  ```
  Scanners that do more than read:
    Scanner  Effect   What happens
    nuclei   network  sends probe traffic to the endpoint, which is lawful only against
                      systems you own or have written permission to test
  ```

  **An effect that changes a target, or needs elevated access, does not run until accepted:**

  ```yaml
  config:
    allowEffects: [mutate]
  ```

  or `--allow-effects` for a single run. A scanner whose effect has not been accepted stops the
  run *before* it does anything, and says what it would have done.

  **Sending traffic is declared, not gated.** A dynamic scanner exists to send traffic, and
  demanding consent per run for the thing the control is *for* teaches people to accept without
  reading. `dast` now states it instead — until now nothing in the tool mentioned that probing a
  host is lawful only against systems you are entitled to test; only the scope and disclaimer
  did, which nobody reads mid-scan.

  What a run actually did is recorded in the report, so the evidence describes what happened
  rather than what was configured. Only scans that really executed count — a cache hit means the
  traffic was not sent that time.

- **A new `infrastructure` control**, auditing a Kubernetes cluster against the
  [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes) via
  [kube-bench](https://github.com/aquasecurity/kube-bench). A cluster is a component like any
  other — one with no code of its own:

  ```yaml
  components:
    - name: prod-cluster
      exposure: public
      criticality: critical
      infrastructure:
        - kind: kubernetes
          ref: prod-eu-west-1
  ```

  **It runs the benchmark's policies section** — RBAC, service accounts, Pod Security Standards,
  network policies, secrets usage: 35 of the 130 checks in `cis-1.9`, read-only, through the
  Kubernetes API. Those are the checks describing how a cluster is configured for the workloads
  on it, and they mean the same thing whether you run them from a laptop or from CI.

  The rest of the benchmark reads a node's own filesystem, so it needs kube-bench running inside
  the cluster. Draugr does not do that, and would rather cover a quarter of the benchmark
  honestly than report on files it never saw.

  A failing scored check is an error; a `WARN` is a warning, because in CIS terms it means
  "requires a manual check" rather than "this is broken". Passing checks are not reported —
  three hundred green rows bury the dozen that matter.

  **`ref` selects the cluster.** It is matched against a kubeconfig context, and both the version
  lookup and the `kubectl` calls kube-bench makes are pointed at it — so a report cannot name one
  cluster while describing whichever one your terminal happened to be pointed at. Set `context`
  where the kubeconfig's name for a cluster differs from yours. Omit `ref` and Draugr uses the
  current context, naming it in the findings so the report still says what it examined.

  **Draugr tells kube-bench which benchmark to use.** kube-bench picks one from the Kubernetes
  version, which it reads from the node it runs on — and from outside a node it cannot, so it
  quietly assumes 1.18 and audits against a benchmark for Kubernetes 1.16. On a v1.34 cluster
  that is 24 findings where the right benchmark reports 29. Draugr asks the cluster instead, and
  fails the scan rather than guessing if it cannot reach it.

  Needs `kube-bench` and `kubectl` on `PATH`. Point `configDir` at kube-bench's `cfg/` directory
  if it is not installed at `/etc/kube-bench/cfg`.

### Fixed

- **`draugr doctor` no longer says a scan will work when it will not.** A scanner needing a tool
  Draugr does not package was skipped silently, so enabling the `infrastructure` control and
  running `doctor` reported *"All required tools present"* against an empty table — from the one
  command whose job is answering "will a scan work?".

  It now checks every binary a registered scanner declares, packaged or not, and scanners can
  declare more than one. That second part matters for tools that shell out in turn: kube-bench's
  CIS checks invoke `kubectl`, so a machine with kube-bench and no kubectl used to fail at scan
  time, after a preflight that said everything was fine. Both now appear in `doctor` and
  `tools list`.

## [0.44.0] - 2026-07-30

### Added

- **The HTML report carries its own data, and you can search it.** Two download links —
  `results.sarif` (the complete report) and `findings.tsv` (every finding, ready for a
  spreadsheet) — so the file someone emailed you is enough to work from. Tab-separated rather
  than comma-separated: finding messages are full of commas, and TSV needs no escaping and opens
  on a double-click.

  A search box and per-priority, per-severity and per-control toggles narrow the table as you
  type. Both are **progressive enhancement**: with JavaScript disabled the page still renders the
  complete table and both downloads, and the toolbar stays hidden rather than showing controls
  that do nothing.

  Findings now show their message on its own line beneath the row, so it has room to be read
  instead of being squeezed into an eighth column. Suppressed findings get their own section with
  the reason each was set aside, and the footer records when the scan ran, which version produced
  it, and the run's statistics.

  Instead of a job count, the footer reports how long the run took and a per-control breakdown of
  where the time went — worst first, with shares of total work rather than of the wall clock,
  since controls run in parallel.

### Fixed

- **A failed scanner now says what it said.** A control whose tool exited badly reported
  `run nuclei: exit status 1`, which tells you nothing you can act on — and that line is what
  reaches the terminal, the HTML report and the pull-request comment. The tool's own first line
  of output now travels with it:
  `run nuclei: exit status 1: [FTL] Could not run nuclei: no templates provided for scan`.
  `--log-level trace` still relays everything it printed.

- **The HTML and Markdown reports now say what the run couldn't do.** A control whose scanner
  failed was missing from both entirely — so a report you sent to someone listed the controls
  that worked and gave no sign the others had been asked for. They now carry an `ERROR` row and
  the reason, as the console already did.

  Both also report the suppression count and any SBOMs, and say when the finding list was
  narrowed by `--min-priority` — HTML filtered silently before, showing 21 of 56 findings beside
  priority counts that still read 56.

  While there: rule ids in the HTML report link to their documentation, dark mode is legible
  (the page asked the browser for it without styling for it), and there are print styles for
  saving to PDF.

- **`--min-priority` now works with `--format sarif`.** It was silently ignored: the output was
  byte-identical with and without the flag, so the machine consumer with the strongest reason to
  ask for "just the P1s" was the one it didn't serve — and the one least able to notice. On
  Draugr's demo repository, `--format sarif --compact --min-priority p1` is now **61% smaller**
  (11.7 KB against 30.1 KB), because the rules the omitted findings referenced leave with them.

  It narrows what a run **shows**, never what it **records**. `results.sarif` under `-o` and
  everything sent to a publisher stay complete, and a run that had to ignore the flag says so.
  The reason is one asymmetry worth knowing: GitHub code scanning resolves any alert missing
  from an upload as fixed, so a filtered report published there would quietly close real
  findings — and `results.sarif` is also what `draugr diff` compares against, where a
  short baseline makes the next delta wrong.

- **The same scan now produces the same report, byte for byte.** Controls were listed in whatever
  order Go's map iteration happened to yield, so two runs of an unchanged repository printed the
  `Controls:` block differently and wrote different `report.json`, markdown and HTML — enough to
  make the artifacts diff against each other when nothing had changed. They are now always
  alphabetical.

- **Findings read properly in your editor and on pull requests.** Trivy writes its finding
  message as a field dump whose first line is a filename, and a SARIF viewer shows the first
  line — so a Kubernetes manifest with fourteen misconfigurations produced fourteen rows in the
  Problems panel all reading `Artifact: deploy/pod.yaml`, with the one distinguishing fact five
  lines down.

  Messages are now normalized where a scanner's output is decoded rather than where the terminal
  renders it, so the advisory title (`Image user should not be 'root'`) reaches every consumer:
  the SARIF you open in VS Code or JetBrains, GitHub code-scanning annotations, and MCP clients.
  On the demo repository that is 39 of 56 findings. The scanner's full detail is unchanged and
  still travels on the rule, which is what a viewer shows beside a selected finding.

  Terminal output is unaffected — it already showed the title.

## [0.43.0] - 2026-07-28

### Added

- **Dependency licence compliance.** A new `licenses` control reports the licences in your
  dependency tree that carry an obligation:

  ```yaml
  config:
    controllers:
      licenses:
        enabled: true
        deny: ["AGPL-3.0-only", "GPL-3.0-only"]   # → error, whatever Trivy called it
        warn: ["MPL-2.0"]
  ```

  **It reports problems, not an inventory.** Copyleft, forbidden and unidentified licences are
  findings; permissive ones aren't. On Draugr's own repository that's the difference between 77
  rows saying "MIT is fine" and none at all. The inventory question is what `config.sbom`
  answers, with a licence per package.

  Findings land on the line where the dependency is declared, so they show up on the right row in
  your editor rather than at the top of `go.mod`. Each one explains the obligation — when
  copyleft actually bites, and when it doesn't — rather than only naming the licence.

  A separate control from `sca` on purpose: licence risk isn't a vulnerability, and
  `config.gate.controls` can now hold it to its own threshold. Fail the build on a forbidden
  licence while medium CVEs stay a warning.

  Project and component `deny`/`warn` lists **union** rather than override, so a component can
  tighten the organisation's policy but never silently drop it. Loosening goes through
  `config.exclude`, which requires a reason.

- **Per-control gate thresholds.** One threshold never served every control — licence policy is
  owned by legal and vulnerability policy by security, and *"fail on a forbidden licence but only
  warn on a medium CVE"* was unsayable:

  ```yaml
  config:
    gate:
      controls:
        licenses: error
        sast: note
  ```

  Overrides `--fail-on` for the named control only. In the Saga rather than a flag because it's
  policy: reviewed in a pull request, and applied identically by every pipeline instead of
  remembered by whoever wrote the workflow.

- **`config.exclude` rules accept wildcards.** `rules: ["CVE-2019-*"]` suppresses a family of
  findings without listing each one. `*` matches any run of characters including `/`, so
  compound rule ids work too; a pattern with no `*` still matches exactly, as before.

  Safe because it is loud: a suppressed finding is not deleted, so a pattern that matched more
  than you meant shows up in the `N findings suppressed by config.exclude` count, with every one
  of them in the SARIF carrying your reason.

- **A scope and disclaimer page**, under Trust & operations. What a `PASS` is silent about, why
  licence findings are information rather than legal advice, that evidence is a record and not a
  certification, that the tools Draugr runs carry their own terms, and that probing a host is
  your authorisation to obtain. Worth reading once if you are relying on a verdict in front of an
  auditor or a customer.

### Changed

- **Draugr's own scan now uses `config.exclude` instead of scanner-specific ignore files.** Its
  `.semgrepignore` and `.gitleaks.toml` are gone; both exclusions live in its Saga, with reasons.
  Nothing changes for your scans — this is us using what we shipped.

## [0.42.0] - 2026-07-28

### Added

- **Exclude findings in the Saga, with a reason.** One syntax for every scanner, in the file that
  already describes your scope:

  ```yaml
  config:
    exclude:
      - paths: ["test/integration/repo_scan_test.go"]
        rules: ["private-key"]
        reason: "Deliberate test fixture; the key material is fake."
  ```

  **The finding is suppressed, not deleted.** It stays in the SARIF marked with your
  justification, so GitHub code scanning files it as closed-as-suppressed and anyone auditing can
  see what was set aside and why. It stops counting toward the summary, the verdict and the
  fix-first list, and the console reports how many were suppressed — because an exclusion that
  left no trace would read exactly like a finding that was never there.

  A `reason` is required. When both `paths` and `rules` are given, a finding has to match both,
  so "ignore this rule in the fixture" can't quietly become "ignore this rule everywhere".

### Fixed

- **Dependency findings say what the vulnerability is.** A `sca` row used to read
  `Package: Flask Installed Version: 0.12.2 Vulnerability CVE-…` — every field of which Draugr
  already shows in its own column, and long enough that the line was cut off before reaching the
  part that explains anything. It now shows the advisory title:
  `PyYAML: command execution through python/object/apply constructor in FullLoader`. Findings
  from scanners that already write a sentence are untouched.

- **Long rule ids no longer look corrupted.** A shortened id cut mid-word
  (`…ction-tag.github-actions-mutable-action-tag`), which reads like something went wrong. It
  now cuts on a separator: `…github-actions-mutable-action-tag`.

- **The GitHub Action now writes its artifacts on pull requests.** On a PR the action runs in
  diff mode, and diff mode wrote both scans to a temporary directory that vanished with the
  runner — so `output` was ignored, an uploaded `draugr-out/` artifact was always empty, and the
  `sarif` and `report` step outputs named files that had never been written. The head scan (the
  one describing the code under review) now goes where `output` says, on every event. Only the
  base scan stays throwaway.

## [0.41.0] - 2026-07-28

### Added

- **Software Bills of Materials, via [Syft](https://github.com/anchore/syft).** Turn it on with
  `config.sbom` in your Saga and every scan also produces an inventory of each repository and
  image:

  ```yaml
  config:
    sbom:
      enabled: true
      format: spdx-json      # defaults to spdx-json
  ```

  Four formats, both open specifications in both of their standard encodings — `spdx-json`,
  `spdx-tag-value`, `cyclonedx-json`, `cyclonedx-xml` — so you can hand the document to whatever
  reads it. An unsupported value is rejected when the Saga loads, not after the scan has run.

  The documents land beside your other artifacts with `-o`, and go to any publisher you have
  configured. `draugr tools install syft` fetches the tool.

  **An SBOM is not a control, and won't appear as one.** Every row in the `Controls:` table
  means "we checked this, and here is the verdict". An SBOM finds nothing — it's an inventory —
  so a row there would always read "pass" without ever having looked. It's reported on its own
  line instead, and never affects whether your scan passes.

  What it *will* do is fail the scan if it was asked for and couldn't run, the same as a missing
  scanner: you asked for an inventory and didn't get one, and silence would let you believe you
  had it. `--allow-scan-errors` accepts the partial result.

## [0.40.1] - 2026-07-28

### Changed

- **Draugr's own dogfood scan now gates its CI.** It ran on every pull request before, but as a
  non-blocking step — so the check stayed green whatever the scan found. It now fails the build
  on a P1. Nothing changes for your scans; this is us holding ourselves to what we ask of you.

### Fixed

- **Updated gRPC to 1.82.1**, picking up the fix for
  [GO-2026-6061](https://pkg.go.dev/vuln/GO-2026-6061) — vulnerabilities in gRPC's xDS RBAC
  authorization engine and HTTP/2 transport server. It reached Draugr as an indirect dependency
  of the OpenTelemetry exporter, and the vulnerable code was reachable from telemetry startup.

### Added

- **Saga files now validate in your editor with no setup.** The Saga schema is registered with
  [SchemaStore](https://www.schemastore.org/), which VS Code's YAML extension and JetBrains IDEs
  consult by default — open any `*.saga.yaml` and you get completion, hover docs and typo
  warnings without a modeline or a settings entry. The modeline `draugr init` writes still works,
  and still matters for editors that don't use the catalog.

## [0.40.0] - 2026-07-27

### Added

- **The MCP server now carries Draugr's icon.** Clients that show an icon beside a connected
  server will display the mark instead of a placeholder. It travels three ways so it shows up
  however you installed: in the protocol handshake, in the registry listing, and inside the
  `.mcpb` bundle itself — the bundled copy means the icon still works on an offline install.

## [0.39.0] - 2026-07-27

### Added

- **Releases now carry an MCP Bundle (`.mcpb`).** A one-step install of Draugr's MCP server for
  clients that support bundles, and the packaging the MCP Registry requires for a tool
  distributed as a native binary. It's assembled from the release's own published archives, so
  the binaries inside are bit-for-bit the ones covered by `checksums.txt`, and it carries its own
  SHA-256. One bundle covers macOS (universal), Linux amd64 and Windows amd64.

- **`check_tools` over MCP.** An assistant can now ask which external scanners are present and,
  when one is missing, gets the exact command that fixes it — narrowed to what your descriptor
  actually needs. This matters more since a control that can't run stopped reporting a pass: an
  assistant that hits a missing scanner should be able to say what's wrong rather than guess.

  **There is deliberately no install tool.** Installing binaries is a write to your machine, and
  your client already has a permission model for running commands that is stronger than anything
  this server could offer. Draugr reports the command; you approve it where you approve
  everything else.

## [0.38.0] - 2026-07-26

### Changed

- **A control that couldn't run no longer passes the gate.** If a scanner binary is missing, a
  tool exits badly, or a control can't be planned, `draugr scan` now fails and names it:

  ```
  Controls:
    sca  ERROR  did not run
         trivy-fs: exec: "trivy": executable file not found in $PATH

  draugr: scan incomplete: sca could not run (use --allow-scan-errors to accept partial results)
  ```

  Previously this logged a warning and reported `PASS` with exit 0 — a green build from a check
  that never ran, which is exactly what happens in CI when scanner provisioning fails and the
  warning scrolls past unread. An empty report from a scanner that didn't run isn't evidence of
  anything, and the gate now says so.

  **This can newly fail pipelines that were silently passing.** That's the point, but if you
  want best-effort scanning, `--allow-scan-errors` restores the old exit code. The errored
  control is reported either way — the flag buys a passing exit code, not silence.

### Fixed

- **Controls that error are no longer missing from the report.** A control whose scan failed was
  absent from the `Controls:` block entirely, so the output got *shorter* precisely when
  something had gone wrong. It now appears as `ERROR`, with the reason underneath — including
  when it produced some findings before failing, where the results are partial rather than
  complete.

## [0.37.0] - 2026-07-26

### Added

- **An install script that verifies before it installs.**

  ```bash
  curl -fsSL https://draugr.dev/install.sh | sh
  ```

  It detects your OS and architecture, installs to `~/.local/bin` without `sudo`, and tells you
  if that isn't on your `PATH`. It always checks the archive's SHA-256 against the release's
  `checksums.txt`, and when cosign is available it verifies that `checksums.txt` was signed by
  Draugr's release workflow — then says which of the two checks actually ran, rather than
  implying more than it did. Nothing is installed if a check fails. `DRAUGR_VERSION` pins a
  release, `DRAUGR_INSTALL_DIR` changes where it lands, and `DRAUGR_REQUIRE_SIGNATURE=1` refuses
  to install without a verified signature — worth setting in CI.

### Changed

- **The MCP guide shows what an assistant actually gets back.** It listed the five tools and
  never showed a result — now it carries a real session against Draugr's own scan, which also
  makes the division of labour visible: priorities and scores come from the scan, while the
  assistant contributes the grouping and the judgement about which findings need a human.

## [0.36.1] - 2026-07-26

### Fixed

- **Image findings name the image you scanned.** They were reported at `library/python` line 1
  — the registry path with the tag dropped, and a line number that means nothing for a
  container image — which the console rendered as `library/python:1`, and which made two images
  in one component impossible to tell apart. They now read `python:3.8-slim`. The stray path
  also made SARIF consumers treat an image reference as a file in your workspace; that stops too.

## [0.36.0] - 2026-07-26

### Added

- **`draugr mcp` — Draugr for AI coding assistants.** Serves Draugr over the Model Context
  Protocol, so an assistant asked "is this safe to ship?" answers from your Saga instead of
  improvising a scan over a scope it invented. It can list the controls that exist, hand back
  the descriptor schema *this build* enforces, validate a Saga before you write it, and rank an
  existing report by priority. **Scanning is off by default** — it clones repositories, runs
  external scanners and uses the network, so it's offered only when you say so: `--scan=ask`
  prompts for your approval on each call, `--scan=always` skips the prompt for sandboxes and CI.
  Draugr also exposes every `*.saga.yaml` it finds nearby as an MCP resource, so an assistant
  reads your committed scope instead of inventing one. Register it with
  `claude mcp add draugr -- draugr mcp`, or the equivalent for your client. New guide:
  **Use Draugr from an AI coding assistant**.

## [0.35.0] - 2026-07-26

### Added

- **`--compact` for machine-readable output.** `draugr scan --format sarif --compact` (and
  `--format json`) strips indentation and the rule documentation Draugr relays from each
  scanner, while staying valid SARIF: 17,355 → 5,831 bytes on Draugr's own repository, for the
  same findings. Rule prose is roughly 60% of a report and a consumer that can follow a link
  doesn't need it inlined, so `helpUri` survives and the paragraphs don't. It's for something
  that *acts* on the report — a script, a policy engine, an agent paying for context. Leave it
  off for your editor and for GitHub code scanning, which both display the fields it removes.

- **See your findings in your editor.** A scan's `results.sarif` now opens as inline
  diagnostics — squiggles on the offending lines, a Problems list, click-to-line — in VS Code
  (via Microsoft's SARIF Viewer) and JetBrains IDEs, with no Draugr-specific extension. Draugr
  now relays each rule's description, remediation help and documentation link from the scanner
  that published it, and declares its relative paths against `%SRCROOT%` so a viewer resolves
  them onto files in your open workspace instead of asking you to find each one. The same
  metadata is what GitHub code scanning shows beside an alert, so alerts get fuller too. New
  guide: **See findings in your editor**.

### Changed

- **Every command's output now looks like it came from the same tool.** `doctor`, `tools`,
  `controls` and `diff` share the scan report's palette and table layout: consistent Title Case
  headers, green for pass, red for fail, dimmed supporting detail, and columns that line up
  whether or not colour is on. Colour is still emitted only for an interactive terminal with
  `NO_COLOR` unset, and that decision is now made in exactly one place instead of three.
- **Rule ids in the "Fix first" table link to their documentation, and no longer wreck the
  table.** The id now links to wherever the scanner documents the rule — every scanner, not
  just `CVE-`/`GHSA-` ids — and long namespaced ids (Semgrep's run past a hundred characters,
  which pushed the location off the screen) are shortened from the front, keeping the specific
  tail. The full id is unchanged in the JSON and SARIF reports.
- **The "Fix first" table now explains each finding.** It identified findings only by their
  scanner's rule id — `DS-0002`, `KSV-0014` — which is precise and meaningless if you don't
  already know the scanner. Each row now carries the finding's own message beneath it, dimmed,
  and rule ids with a stable public home (CVE, GHSA) become clickable links to the advisory in
  terminals that support them, costing no width in ones that don't.

## [0.34.0] - 2026-07-26

### Added

- **You can finally see what Draugr is doing.** A scan used to emit essentially nothing — one
  line at `--log-level debug`. It now narrates the run: what was planned, the **exact command**
  handed to each scanner with its working directory, duration and exit code, cache hits, findings
  per control, and aggregation. And a new **`--log-level trace`** relays what the scanners
  themselves print — Draugr captures a tool's stderr and normally only summarises it, but that
  output is usually where the real explanation is.
- **A fuller example Saga, and the severity/level relationship documented.** `examples/draugr.saga.yaml`
  now shows what a real descriptor looks like — three components with different surfaces, risk
  classification, a pinned image digest, path-scoped repositories, a per-component control
  override, and references — since people copy an example rather than read a schema. The CLI
  reference now also explains the two scales that appear side by side: severity bands come from
  CVSS, `--fail-on` takes SARIF levels, and a table shows how they line up.
- **`draugr validate` now takes globs, or no arguments at all.** A repo can hold one Saga per
  service; validating them one command at a time didn't scale. `draugr validate` discovers every
  `*.saga.yaml` beneath the current directory, `draugr validate 'svc/*/*.saga.yaml'` expands a
  pattern, and every file is reported on its own line so one failure doesn't hide the rest. Exits
  non-zero if any file is invalid.

### Fixed

- **A misspelled tool name is now an error.** `draugr tools install trivvy` printed a plan with a
  row of dashes and then asked whether to continue; it now stops, lists what can be installed,
  and suggests the near-miss (`did you mean "trivy"?`). One bad name fails the whole command —
  half-installing after a typo is the surprising outcome.
- **`--min-priority` now works on every output, not just JSON.** It filtered the JSON report and
  was silently ignored by the console, Markdown, HTML and JUnit reporters — so on the default
  output the flag did nothing. The listing is filtered while the priority counts still describe
  the whole run, and the heading says what was hidden
  (`Fix first (P2 and above; 13 lower-priority finding(s) hidden):`) so a short list next to
  large counts isn't a puzzle.

## [0.33.0] - 2026-07-26

### Added

- **Your editor now understands a Saga.** Draugr publishes a
  [JSON Schema](https://draugr.dev/schema/draugr.saga.schema.json) for `*.saga.yaml`, so VS Code,
  JetBrains and Neovim complete control and field names, offer the valid `exposure`,
  `criticality` and report-format values, show what each field means on hover, and flag typos as
  you type instead of at scan time. `draugr init` writes the `# yaml-language-server: $schema=…`
  line for you; paste it into an existing Saga, or map `*.saga.yaml` once in your editor
  settings — see [editor support](https://draugr.dev/docs/latest/reference/saga-schema/).
- **Pin the schema to your Draugr version.** Every release publishes an immutable copy at
  `…/schema/vX.Y.Z/draugr.saga.schema.json`, and `draugr init` pins to its own version, so an
  editor validates against the same rules your installed binary applies. The unversioned URL
  still tracks the newest release.
- **`draugr schema`** prints the schema embedded in the binary (`-o` writes it to a file). It
  needs no network and cannot disagree with the build you're running — the option to reach for
  when you're offline, air-gapped, or want validation pinned exactly.

### Fixed

- **A typo in a Saga is now an error, not a shrug.** Unknown fields were silently ignored, so
  `repositores:` disabled a whole surface without a word — and your editor flagged it while the
  CLI accepted it, since the published schema was already strict. Both now agree:
  `unknown field "bogusField" in release`. Scanner options are unaffected:
  `controllers.<control>.<scanner>` stays free-form, validated against that scanner's own schema
  when the scan is planned.

### Changed

- **`tools install` skips tools that are already installed.** Re-running no longer re-downloads
  and re-verifies a tool that's already present at the pinned build — a repeat `install trivy`
  went from ~3s (162 MB re-download) to 0.08s, which adds up in CI where provisioning runs on
  every job. "Already present" means the exact bytes Draugr installed, compared by checksum, so
  a **modified binary is replaced rather than accepted**; a changed pin also reinstalls. Use
  `--force` to reinstall unconditionally.

## [0.32.0] - 2026-07-25

### Added

- **`draugr version --json`.** The same build metadata as a JSON object, so scripts and CI can
  read a field instead of regexing the prose line:
  `draugr version --json | jq -r .version`.

### Changed

- **Installing is simpler.** The install guide now leads with a four-line `curl` recipe that
  needs nothing but curl and resolves the latest release itself — previously it led with
  `gh release download`, which meant installing the GitHub CLI first. `gh` remains documented
  for those who have it.

## [0.31.1] - 2026-07-25

### Fixed

- **`draugr version` now prints to stdout** instead of stderr, so `v=$(draugr version)` captures
  it. It was using a Cobra helper that writes to stderr.

## [0.31.0] - 2026-07-25

### Added

- **New `tls` control — TLS and certificate assessment.** Point a component's `hosts:` at an
  endpoint and enable `tls` to catch the things that page you at 3am: a certificate that has
  expired or is about to (14/30-day warnings), one that isn't trusted or doesn't match the
  hostname, weak keys or SHA-1 signatures, and endpoints still accepting TLS 1.0/1.1 — or
  refusing TLS 1.2+ entirely. It's a **native probe**, so there's no tool to install and a scan
  takes seconds:

  ```yaml
  config:
    controllers:
      tls:
        enabled: true
  components:
    - name: web
      hosts:
        - url: https://api.example.com
  ```

  Certificate-expiry windows are tunable (`controllers.tls.tls-probe.expiryWarnDays` /
  `expiryErrorDays`) — useful for endpoints with automated renewal, where the default 30-day
  warning would otherwise trip a `--fail-on warning` gate during normal rotation.

  Deeper protocol auditing (SSLv2/v3, cipher enumeration, protocol vulns) via testssl.sh is
  planned as an opt-in engine.

### Fixed

- **`draugr controls` pointed at a removed setting.** Its footnote told you to enable an opt-in
  scanner via `controllers.<control>.scanners` — a list removed in 0.29.0. It now shows the
  current form, `controllers.<control>.<scanner>.enabled: true`.
- Config-validation errors no longer repeat the word "config"
  (`tls/web/tls-probe: config: unknown option "…"`).

## [0.30.0] - 2026-07-24

### Added

- **Pin the GitHub Action to `@v0`.** Releases now publish a moving major tag, so
  `uses: draugr-dev/draugr@v0` always gets the newest `v0.x` release — no more editing a pinned
  version to stay current. Pin an exact `@vX.Y.Z` when you want reproducible CI.
- **`scan --top N`.** Control how many findings the console "Fix first" table lists (default 10;
  `--top 0` shows all) — handy when you want the whole list in the terminal.
- **Contextual scan tips.** When a scan finds issues but no component sets `exposure`/`criticality`,
  Draugr now prints a one-line tip that priorities are using severity alone and suggests
  `draugr classify` to make P1–P4 risk-aware. Tips are advisory (never affect the verdict) and can
  be turned off with `--no-tips` or `DRAUGR_NO_TIPS`.

## [0.29.0] - 2026-07-24

### Added

- **Human-readable, colorized logs.** Draugr now logs in a compact, legible console format by
  default (`21:15:21 WARN  scan completed with issues error="…"`), with the level colorized when
  you're on a terminal. Piped or redirected output stays plain text, and `NO_COLOR` is honored.
  Structured logs are still one flag away — `--log-format json` — for CI and observability
  pipelines.
- **Clearer "Fix first" table.** The terminal scan summary now prints a column header and a
  **Scanner** column, so you can see at a glance which control *and* which scanner flagged each
  finding. The Markdown and HTML reports label that column **Scanner** too (previously "Tool"),
  for consistent vocabulary across every report.
- **Per-scanner config in the Saga.** You can now tune a scanner from
  `controllers.<control>.<scanner>`. The first option: point Semgrep at your own ruleset with
  `controllers.sast.semgrep.config` (a registry ref such as `p/owasp-top-ten`, or a path/URL to
  a rules file — defaults to `p/default`). Options are validated against each scanner's schema,
  so a mistyped key or wrong value type is reported before the scan runs, not silently ignored.

### Changed

- **SAST scanner selection moved to per-scanner blocks.** Enable a scanner under its own key
  with an `enabled` flag instead of listing names. Replace
  `sast: { scanners: [semgrep, gosec] }` with `sast: { gosec: { enabled: true } }` (Semgrep runs
  by default; add `semgrep: { enabled: false }` to turn it off). This unifies enablement and
  config in one place per scanner.
- **Removed** the `controllers.sast.scanners` list (superseded by per-scanner `enabled`). Sagas
  using it must migrate to the block form above.
- **Default log format is now `console`** (human-readable) instead of `json`. If you parse
  Draugr's logs in a pipeline, pass `--log-format json` to restore structured output.

## [0.28.0] - 2026-07-24

### Added

- **New `dast` control — dynamic application security testing.** Point a component's `hosts:`
  at a running (e.g. staging) endpoint and enable `dast` in your Saga to probe it for runtime
  issues static analysis can't see: exposures, misconfigurations, information disclosure,
  outdated libraries, default credentials. It's backed by [Nuclei](https://github.com/projectdiscovery/nuclei)
  — a single Go binary, so nothing to run in a container — and complements the `headers` control
  (which keeps ownership of HTTP security-header checks). Install it with
  `draugr tools install nuclei`; `dast` is opt-in, like every component control. It runs Nuclei's
  default (safe) template set — no active/attack scanning.

## [0.27.0] - 2026-07-20

### Added

- **Event-aware GitHub Action.** The first-party action has a new `mode` input (`auto` by
  default): on a **push** it runs a full scan and publishes to code scanning; on a **pull
  request** it scans the base and head and posts one **sticky new/fixed comment** — from a
  single workflow and a single Saga. Because code-scanning upload stays on push, PRs don't get a
  second, overlapping "GitHub Advanced Security" comment next to Draugr's own. New `fail-on-new`
  / `fail-on-new-priority` inputs gate a PR on the findings it introduces.
- **`draugr scan --no-publish`** runs a scan without triggering the Saga's configured
  publishers — it still writes `-o` artifacts and stdout. Used by the action's diff mode, and
  handy anywhere you want results without side effects (like a code-scanning upload).

## [0.26.1] - 2026-07-18

### Changed

- **Docs now use plain, standard terms.** The user docs describe the pass/fail step as
  **the gate** / **verdict** and the output step as **report** / **reporting**, instead of the
  internal code names — so the vocabulary reads clearly when you describe Draugr to others.
  No CLI, config, or file-format changes.

## [0.26.0] - 2026-07-18

### Changed

- **The human report now speaks severity bands (critical/high/medium/low), not SARIF levels.**
  The console/markdown/html per-control counts and the "fix first" list show severity — from the
  CVSS score when a scanner provides one, else derived from the finding's level. The gate
  (`--fail-on`) and machine formats (`json`/`sarif`) still use SARIF levels. See
  [Understanding the report](docs/concepts/verdict-and-gating.md#understanding-the-report).
- **Colored console output on a terminal.** The verdict, priorities, and severities are
  color-coded when stdout is a TTY; set `NO_COLOR` to disable. Piped/redirected output stays plain.

## [0.25.0] - 2026-07-17

### Added

- **Zero-config `draugr scan .`** — point `scan` at a directory (or omit the argument for the
  current one) and Draugr scans that repository with `sca`, `secrets`, `sast`, and `iac` — no Saga
  file required. The 60-second path from install to a verdict.
- **`draugr init`** — scaffold a `draugr.saga.yaml` for your project, detecting the stack (Go →
  gosec, a Dockerfile → an images stub, dependency manifests → SCA) so you start from a sensible,
  commented descriptor. `-o -` prints to stdout; `--force` overwrites.

## [0.24.1] - 2026-07-17

### Fixed

- **Finding messages are now repo-relative too**, not just locations. Some scanners (e.g. Gitleaks)
  embed the absolute checkout path in the message (`…detected secret for file /tmp/draugr-repo-…/x`).
  That leaked temp path is now stripped, so messages are clean and — because they no longer vary by
  the (per-scan) temp directory — `draugr diff` no longer reports an unchanged secret finding as
  both new and fixed (#197).

## [0.24.0] - 2026-07-17

### Added

- **The GitHub Action can provision the scanners itself** — set `tools: true` and the action runs
  `draugr tools install` (Trivy, Gitleaks, gosec) plus Semgrep via pipx before scanning, so a
  workflow needs no per-tool setup steps. Default `false` (unchanged for existing users). This
  makes the upcoming code-scanning **starter workflow** a simple checkout → Draugr → upload-sarif.

## [0.23.0] - 2026-07-17

### Added

- **`github-pr-comment` publisher + `draugr diff --publish`.** Post a security report — or a PR's
  **diff** (new / fixed findings) — as a **sticky pull-request comment** that updates in place on
  each push. `draugr diff base.sarif head.sarif --publish` renders the markdown delta and comments
  it on the PR; a Saga can also add `{ kind: github-pr-comment }` to `config.publishers`. Repo/PR
  come from the GitHub Actions environment and the token from `$GITHUB_TOKEN` (never the Saga); it
  no-ops off a pull request.

### Security

- Bumped `golang.org/x/net` (0.55.0 → 0.56.0) and `golang.org/x/text` (0.37.0 → 0.39.0) to clear
  CVE-2026-46600 and CVE-2026-56852 in transitive dependencies.

## [0.22.0] - 2026-07-17

### Added

- **The GitHub Action forwards `GITHUB_TOKEN` to the scan**, so a Saga's `github` publisher can
  upload SARIF to code scanning with no extra step (grant the job `security-events: write`). See
  `examples/github-actions-code-scanning.yml` and `examples/reporting.saga.yaml`.

### Changed

- **Code-scanning alerts now show which scanner found each issue.** Draugr's SARIF tags every
  rule with `scanner:<name>` (e.g. `scanner:semgrep`, `scanner:trivy`), so a GitHub code scanning
  alert surfaces the originating tool in its Tags — Draugr still reports as a single `Draugr` tool.
- **The `github` publisher no-ops outside GitHub Actions** (when no repo/commit/ref/token is
  resolvable) instead of erroring, so a Saga that publishes to code scanning in CI still runs
  cleanly on a developer's machine.

### Fixed

- **Repository-scan findings now use repo-relative paths.** `sast`/`secrets` findings previously
  carried absolute temp-checkout paths (`/tmp/draugr-repo-…/…`), which GitHub code scanning
  couldn't map to files (no PR annotations, unusable Security-tab entries). Paths are now rewritten
  to be repo-relative.

## [0.21.0] - 2026-07-17

### Added

- **`template` report format — custom payloads with no code.** `--format template` (or a
  `config.reports` entry) renders a [Go `text/template`](https://pkg.go.dev/text/template) against
  a stable view of the scan (`.Verdict`, `.Priorities`, `.Controls`, `.Findings`, …) — for a
  bespoke summary line, a Slack payload, or any custom text. Supply it inline (`--template` /
  `template:`) or from a file (`--template-file` / `templateFile:`).
- **Report publishers — declarative, multi-format, multi-destination output.** A Saga can now
  declare `config.reports` (which formats to render) and `config.publishers` (where to deliver
  them); a scan renders each report once and delivers all of them to every publisher. Reports are
  delivered even when the gate fails, so you always get evidence. Built-in publishers:
  - **`file`** — writes each report to a directory.
  - **`github`** — uploads the `sarif` report to GitHub **code scanning** (the Security tab).
    Repo/commit/ref default to the GitHub Actions environment; the token is read from
    `$GITHUB_TOKEN` (or a `tokenEnv` you name) and never stored in the Saga.

  This completes the pluggable reporting model (#58): pick any report formats and deliver them
  anywhere, no code required.

```yaml
config:
  reports:    [ { format: sarif }, { format: markdown }, { format: html } ]
  publishers: [ { kind: file, dir: ./out } ]
```

## [0.20.0] - 2026-07-17

### Added

- **`draugr diff <base.sarif> <head.sarif>`** — compare two scans and classify every finding as
  **new / fixed / unchanged**, with a delta by severity and priority. The headline use case is a
  PR's security impact vs its base branch. Adds a **differential gate** (`--fail-on-new` /
  `--fail-on-new-priority`) that fails a build only for findings the change *introduces*, not the
  pre-existing backlog — so gating stays adoptable. Renders as `console`, `markdown` (a ready-made
  MR comment), or `json`. Findings are matched line-insensitively, so carried-over findings that
  merely moved lines aren't reported as fixed + new.
- **Two more `draugr scan --format` outputs.** `html` renders a self-contained, browser-viewable
  report (inline CSS, no assets) you can publish as a build artifact; `junit` emits JUnit XML so
  CI systems (GitLab, Jenkins, Azure DevOps…) surface findings in their native test-results panel
  — one `<testsuite>` per control, one failing `<testcase>` per finding. Both plug into the same
  Reporter interface as `console`/`markdown`/`json`/`sarif`.

## [0.19.0] - 2026-07-16

### Added

- **Human-readable report formats, independent of GitHub/ADO.** `draugr scan --format` selects
  the stdout format: **`console`** (a grouped summary — verdict, P1–P4 counts, "fix first"),
  **`markdown`** (portable for GitLab/Bitbucket MR comments, wikis, Slack), plus `json` and
  `sarif`. Built on a new pluggable **Reporter** interface (first slice of #58).

### Changed

- **`draugr scan` now prints the console summary by default** instead of raw JSON — the common
  interactive/CI-log case is now readable at a glance. Use `--format json` (or `--output` for
  `report.json` + `results.sarif`) for machine consumption. `--output` is unchanged.

## [0.18.0] - 2026-07-16

### Added

- **`draugr controls`** — list the security controls Draugr can run: what each checks, its
  scope, and which scanner(s) implement it (default, plus opt-in alternatives like gosec marked
  `*`). Makes it easy to see what Draugr covers and how to enable each control.
- **`draugr tools list` now shows a CONTROLS column** — which control(s) each tool backs (e.g.
  `trivy` → `images,sca,iac`), so it's clear why a given scanner matters. `controls` maps
  control → scanners; `tools list` maps tool → controls.

## [0.17.0] - 2026-07-16

### Added

- **`draugr self-update`** — update the running binary in place to the latest release (or a
  pinned `--version`), verified against the release's SHA-256 checksums and, when the `cosign`
  CLI is present, its keyless signature. `--check` reports current vs latest without changing
  anything; `-y` skips the prompt. Because it replaces the binary you're actually running, it
  avoids the stale-copy/PATH confusion of having draugr installed in two places. (CI should
  still pin a release.)
- **`draugr doctor` now reports your Draugr version vs the latest available** (best-effort,
  short timeout), nudging `self-update` when you're behind. Opt out with `--offline` or
  `DRAUGR_NO_UPDATE_CHECK=1`; it never blocks or fails the command.
- **`draugr tools install` shows an install plan and confirms interactively.** It prints the
  plan first — tool, version, **category**, verification, destination — and asks for
  confirmation on a TTY (`-y` to skip, `--dry-run` to only preview); CI/pipes proceed
  automatically.
- **cosign is now installable** (`draugr tools install cosign`) — a pinned, SHA-256-verified
  utility. It's what Draugr uses to verify other tools' and its own releases' provenance, so
  making it installable lets signature verification "just work" without hunting for it. Optional:
  `doctor` reports it but never fails when absent.
- **`draugr tools list` gained a CATEGORY column** (scanner vs utility).

### Changed

- **`draugr self-update` now prompts only when interactive** (consistent with `tools install`):
  a TTY gets the prompt; CI/pipes proceed automatically. `-y` still skips it.

## [0.16.0] - 2026-07-16

### Added

- **`draugr scan -j/--jobs N`** — cap how many scan jobs run in parallel (`0` = auto, one per
  CPU; `1` = serial). Scanners like Trivy and Semgrep are themselves multi-threaded, so on a
  small or busy machine the default can oversubscribe and slow a run down — `-j` lets you dial
  it in (down on a laptop, up on a big CI runner). The run's JSON `stats` now also reports the
  effective **`concurrency`** and the **`deduped`** count (identical jobs collapsed in-run), so
  you can see the effect and tune from evidence.

## [0.15.0] - 2026-07-16

### Added

- **SLSA build provenance for releases.** Each release now publishes signed **build provenance
  attestations** for its archives and `checksums.txt` (GitHub `attest-build-provenance`), so you
  can verify *where and how* a binary was built:
  `gh attestation verify draugr_<ver>_<os>_<arch>.tar.gz --repo draugr-dev/draugr`. This is on
  top of the existing cosign-signed checksums and SBOMs.

## [0.14.0] - 2026-07-16

### Added

- **gosec as a second `sast` scanner.** The `sast` control can now run **gosec** — a
  Go-specialized static analyzer — alongside (or instead of) Semgrep. Select the scanner set
  with `controllers.sast.scanners: [semgrep, gosec]` (default `[semgrep]`); it works at the
  project level or as a per-component override, so you can enable gosec just on your Go
  components. `draugr tools install gosec` provisions a pinned, SHA-256-verified binary, and
  `draugr doctor` knows about it. gosec is Go-only (it errors on non-Go repos), which is why
  it's opt-in.

## [0.13.0] - 2026-07-15

### Changed

- **Releases now sign with the modern Sigstore bundle.** The release's `checksums.txt` is
  signed with keyless cosign into a single `checksums.txt.sigstore.json` bundle (via
  cosign-installer v4), replacing the separate `checksums.txt.sig` + `.pem` files. Verify with
  `cosign verify-blob --bundle checksums.txt.sigstore.json --certificate-identity-regexp … …`.
  The self-scan, the GitHub Action, and the docs verify the new bundle; the install/quickstart
  recipes are updated accordingly.

### Added

- **`draugr tools install` now verifies upstream cosign signatures** (where the upstream
  publishes them), on top of the mandatory SHA-256 pin. For Trivy, Draugr verifies the keyless
  signature over the release's checksums file — checking the signing certificate identity and
  OIDC issuer via the `cosign` CLI, then confirming the downloaded archive is listed in the
  signed checksums — giving signed provenance, not just integrity. It degrades gracefully to
  SHA-256-only (with a note) when `cosign` isn't installed or the upstream isn't signed (e.g.
  gitleaks); if `cosign` is present but verification fails, the install aborts. Each installed
  tool reports what was verified.

## [0.12.1] - 2026-07-15

### Changed

- **Action metadata for the GitHub Marketplace.** Renamed the action to
  **Draugr Security Scan** (a Marketplace name must be unique across all actions/users/orgs)
  and shortened its description to meet the 125-character limit. No behavior or input change —
  `uses: draugr-dev/draugr@…` is unchanged.

## [0.12.0] - 2026-07-15

### Added

- **First-party GitHub Action.** Add Draugr to CI and GitHub code scanning with
  `uses: draugr-dev/draugr@vX.Y.Z` — it downloads a cosign-verified Draugr release for the
  runner, runs `draugr scan` against your Saga, and exposes the merged SARIF (`sarif` output)
  for `upload-sarif`, so findings land as one clean **Draugr** tool in the Security tab.
  Inputs cover `saga`, `version`, `fail-on`, `fail-on-priority`, `min-priority`, `cache-dir`,
  `output`, `working-directory`, and a raw-`args` escape hatch; the release signature is
  cosign-verified by default. Draugr's own self-scan now dogfoods this action.

## [0.11.0] - 2026-07-15

### Added

- **Content-addressed image caching.** A container image can now carry an immutable
  `digest:` alongside its `image:` tag in the Saga. With `--cache-dir`, results are keyed on
  the digest, so a rebuilt image pushed under the same tag re-scans immediately instead of
  serving the old result until the TTL. The `k8s-images` surveyor captures the running
  digest of each image automatically; you can also pin `digest:` by hand. When a digest is
  set, Draugr scans the digest-pinned reference (`repo:tag@sha256:…`) so the bytes scanned
  match what the result is cached under, while the readable tag is kept in the report.

### Changed

- **Faster high-volume scanning.** Before the concurrent scan fan-out, Draugr now pre-warms
  shared scanner state once — for Trivy, it downloads the vulnerability DB a single time
  (`trivy image --download-db-only`) instead of every parallel process cold-starting it. And
  identical jobs within a run (the same scanner + target + config, e.g. one image referenced by
  two components) are de-duplicated so the target is scanned once and the result shared. Run
  stats now report `deduped` alongside `scans` and `cacheHits`.

## [0.10.0] - 2026-07-15

### Changed

- **SARIF now reports as a single `Draugr` tool.** Draugr is an orchestrator that normalizes many
  scanners into one report, so its SARIF is emitted as one `Draugr` run instead of one run per
  underlying scanner — each finding keeps its originating scanner in `properties.tool`. In GitHub
  code scanning this shows a single "Draugr" analysis/check rather than separate "Trivy",
  "Semgrep OSS", … checks, with per-finding attribution preserved.
- **Result cache now invalidates when Trivy's vulnerability DB updates.** With `--cache-dir`,
  cached image/dependency/IaC results were keyed without the scanner or DB version, so a new
  Trivy DB (new CVEs) wouldn't trigger a re-scan until the TTL expired. The cache key now folds
  in the Trivy tool and vuln-DB version, so a DB refresh correctly invalidates stale results.
  The version is probed once per run and only when caching is enabled (no overhead otherwise).

## [0.9.0] - 2026-07-14

### Added

- **`headers` control** — a native HTTP security-header analyzer (no external tool) for a
  component's `hosts:`. Fetches each endpoint and checks it against the OWASP Secure Headers
  guidance — HSTS, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`, `Permissions-Policy`, wildcard CORS, and `Server`/`X-Powered-By`
  disclosure — normalized to SARIF like every other control. The checklist is tuned by each
  host's `type` (`browser` — the default — vs. `api`), so browser-only headers aren't flagged
  on APIs. The host `type` values are now **`browser` | `api`** (was `web` | `api`).

## [0.8.0] - 2026-07-14

### Added

- **`draugr tools install`** — fetch pinned, **checksum-verified** scanner binaries (`trivy`,
  `gitleaks`) into a Draugr-managed `~/.draugr/bin`, which Draugr adds to `PATH` automatically so
  `scan` and `doctor` use them with no shell config. Opt-in and explicit — nothing is ever
  downloaded during a scan, and every download is verified against a SHA-256 recorded in Draugr
  before it's placed on disk. Semgrep (a Python package) prints its pinned `pipx` command instead.
  `draugr tools list` shows what's pinned and what's installed.

## [0.7.0] - 2026-07-14

### Added

- **`draugr doctor`** — a preflight that reports which external scanner tools are present,
  missing, or of what version, with an install hint for each, so a missing tool is caught up
  front instead of failing mid-scan. Given a Saga it validates the descriptor and checks only
  the tools its enabled controls need (plus `git` for repo scans); `--json` for CI. Exits
  non-zero when the descriptor is invalid or a required tool is missing, so it gates a
  pipeline: `draugr doctor saga.yaml && draugr scan saga.yaml`. It only reports — it never
  downloads anything.
- **`draugr validate <saga.yaml>`** — check a Saga against the schema without running any
  scanners. Fast and dependency-free, for a pre-commit hook, CI lint step, or editor.
- **Exploitability enrichment** — `draugr scan --kev <file>` escalates any finding whose CVE
  is on the CISA Known Exploited Vulnerabilities catalog to critical, and `--epss <file>`
  (with `--epss-threshold`) bumps CVEs the FIRST EPSS model predicts are likely to be
  exploited. Both are optional and offline (bring your own downloaded feed), so priority
  reflects real-world exploitability, not just CVSS.
- The **`k8s-images` surveyor now proposes a component's `exposure`** from namespace topology
  when surveying a specific namespace — an Ingress or externally-reachable Service →
  `public`, a NetworkPolicy → `restricted`, otherwise `internal`. It's a suggestion to review
  (authentication can't be inferred; downgrade to `authenticated` where appropriate).

### Changed

- **Clearer descriptor errors.** When `scan`, `classify`, or `survey` hit an invalid Saga they
  now say which file is bad, list every problem at once, and point you at
  `draugr validate <file>` — instead of a bare, context-free validation message.

## [0.6.0] - 2026-07-13

### Added

- **`draugr classify`** — a guided wizard that asks a few questions about each component and
  writes its `exposure` and `criticality` back into the Saga (comments and formatting
  preserved). The easy way to set up prioritization without hand-editing the descriptor.

### Changed

- **Breaking:** component risk classification now uses readable labels instead of codes —
  `exposure: public | authenticated | internal | restricted` and
  `criticality: critical | important | supporting` (was `re1`–`re4` / `bc1`–`bc3`). They're
  self-documenting in the descriptor and reports. Pre-1.0 change — update any descriptors
  that used the old codes.

## [0.5.0] - 2026-07-13

### Added

- **Finding prioritization** — declare a component's `exposure` and `criticality` and Draugr
  ranks every finding into a priority band (P1–P4) by combining its severity with how exposed
  and how business-critical its component is. The report includes `priorities` counts, and
  `draugr scan --min-priority P2` lists just the findings worth acting on now. Unclassified
  components are treated as high-risk so nothing slips.
- **Priority gating** — `draugr scan --fail-on-priority P1` fails the gate on any finding at
  or above a priority band. Because priority already folds in a component's exposure and
  criticality, this gates per component without per-component config; it composes with
  `--fail-on` (the run fails if either trips).

### Changed

- Merged SARIF output now preserves each finding's numeric **`security-severity`** score
  (read from the scanner and re-emitted), so GitHub / GitLab / Azure DevOps rank Draugr's
  findings by their real CVSS-style severity instead of a coarse pass/fail level.

## [0.4.0] - 2026-07-12

### Added

- **IaC scanning** (`iac` control, via [Trivy](https://trivy.dev) config mode): scans a
  component's repositories for insecure Infrastructure as Code — Terraform, Kubernetes
  manifests, Dockerfiles, Helm, and more. Requires `trivy` on your `PATH`.

### Fixed

- In-source scanner suppressions are now honored: results a scanner marks as suppressed
  (e.g. Semgrep `// nosem` comments) are dropped instead of counted, so intentional,
  justified exceptions no longer fail the gate.

## [0.3.0] - 2026-07-11

### Added

- **Static analysis** (`sast` control, via [Semgrep](https://semgrep.dev)): scans a
  component's repositories for security bugs in your own source code (injection, unsafe APIs,
  and more). Requires `semgrep` on your `PATH`.

### Fixed

- SARIF results that omit a severity level now inherit it from the rule definition (per the
  SARIF spec), so Semgrep's error-level findings are correctly reported as errors and fail
  the gate — instead of all being downgraded to warnings.

## [0.2.0] - 2026-07-11

### Added

- **Secret detection** (`secrets` control, via [Gitleaks](https://github.com/gitleaks/gitleaks)):
  scans a component's repositories for leaked credentials — API keys, tokens, private keys.
  Any detected secret **fails the gate** regardless of how the scanner rated it. Requires
  `gitleaks` on your `PATH`.

### Changed

- The **self-scan** CI now dogfoods the **latest** Draugr release automatically (no pinned
  version), so new controls take effect as soon as they ship.

## [0.1.0] - 2026-07-11

First public preview of Draugr.

### Highlights

- **Describe your app, scan it, get a verdict.** Write a `draugr.saga.yaml`, run
  `draugr scan`, and get pass/fail evidence as JSON + SARIF.
- **Container image scanning** (`images`, via Trivy) and **dependency scanning / SCA**
  (`sca`, via Trivy) work out of the box.
- **Discovery — "the Ravens":** `draugr survey` writes the descriptor for you from a
  Kubernetes cluster or a GitHub organization.
- **Cheap at scale:** content-hash caching means unchanged components are never re-scanned.
- **CI-ready:** exits non-zero on a failing verdict, and results are SARIF, so they flow
  straight into GitHub / GitLab / Azure DevOps security dashboards.

### Added

- Commands: `draugr scan`, `draugr survey`, `draugr version`.
- Controls: `images`, `sca`. Scanners: `trivy`, `trivy-fs`. Surveyors: `k8s-images`,
  `github-org-repos`.
- Policy gate with `--fail-on`; JSON + merged SARIF reports (`--output`).
- Content-hash caching (`--cache-dir`); structured logs and opt-in OpenTelemetry.

### Notes

- **Early preview** — the CLI and the Saga schema may change before 1.0.
- Requires **Trivy** on your `PATH` (and `git` for repository scans).

[Unreleased]: https://github.com/draugr-dev/draugr/compare/v0.214.0...HEAD
[0.214.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.214.0
[0.213.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.213.0
[0.212.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.212.0
[0.211.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.211.1
[0.211.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.211.0
[0.210.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.210.0
[0.209.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.209.1
[0.209.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.209.0
[0.208.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.208.1
[0.208.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.208.0
[0.207.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.207.0
[0.206.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.206.0
[0.205.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.205.1
[0.205.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.205.0
[0.204.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.204.0
[0.203.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.203.0
[0.202.4]: https://github.com/draugr-dev/draugr/releases/tag/v0.202.4
[0.202.3]: https://github.com/draugr-dev/draugr/releases/tag/v0.202.3
[0.202.2]: https://github.com/draugr-dev/draugr/releases/tag/v0.202.2
[0.202.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.202.1
[0.202.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.202.0
[0.201.7]: https://github.com/draugr-dev/draugr/releases/tag/v0.201.7
[0.201.6]: https://github.com/draugr-dev/draugr/releases/tag/v0.201.6
[0.201.5]: https://github.com/draugr-dev/draugr/releases/tag/v0.201.5
[0.201.4]: https://github.com/draugr-dev/draugr/releases/tag/v0.201.4
[0.201.3]: https://github.com/draugr-dev/draugr/releases/tag/v0.201.3
[0.201.2]: https://github.com/draugr-dev/draugr/releases/tag/v0.201.2
[0.201.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.201.1
[0.201.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.201.0
[0.200.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.200.0
[0.199.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.199.0
[0.198.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.198.0
[0.197.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.197.0
[0.196.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.196.1
[0.196.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.196.0
[0.195.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.195.0
[0.194.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.194.0
[0.193.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.193.0
[0.192.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.192.0
[0.191.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.191.0
[0.190.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.190.1
[0.190.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.190.0
[0.189.5]: https://github.com/draugr-dev/draugr/releases/tag/v0.189.5
[0.189.4]: https://github.com/draugr-dev/draugr/releases/tag/v0.189.4
[0.189.3]: https://github.com/draugr-dev/draugr/releases/tag/v0.189.3
[0.189.2]: https://github.com/draugr-dev/draugr/releases/tag/v0.189.2
[0.189.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.189.1
[0.189.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.189.0
[0.188.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.188.1
[0.188.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.188.0
[0.187.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.187.1
[0.187.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.187.0
[0.186.2]: https://github.com/draugr-dev/draugr/releases/tag/v0.186.2
[0.186.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.186.1
[0.186.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.186.0
[0.185.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.185.0
[0.184.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.184.0
[0.183.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.183.0
[0.182.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.182.0
[0.181.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.181.1
[0.181.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.181.0
[0.180.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.180.0
[0.179.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.179.0
[0.178.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.178.0
[0.177.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.177.0
[0.176.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.176.1
[0.176.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.176.0
[0.175.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.175.0
[0.174.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.174.0
[0.173.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.173.0
[0.172.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.172.0
[0.171.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.171.0
[0.170.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.170.0
[0.169.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.169.0
[0.168.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.168.0
[0.167.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.167.0
[0.166.3]: https://github.com/draugr-dev/draugr/releases/tag/v0.166.3
[0.166.2]: https://github.com/draugr-dev/draugr/releases/tag/v0.166.2
[0.166.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.166.1
[0.166.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.166.0
[0.165.6]: https://github.com/draugr-dev/draugr/releases/tag/v0.165.6
[0.165.5]: https://github.com/draugr-dev/draugr/releases/tag/v0.165.5
[0.165.4]: https://github.com/draugr-dev/draugr/releases/tag/v0.165.4
[0.165.3]: https://github.com/draugr-dev/draugr/releases/tag/v0.165.3
[0.165.2]: https://github.com/draugr-dev/draugr/releases/tag/v0.165.2
[0.165.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.165.1
[0.165.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.165.0
[0.164.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.164.1
[0.164.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.164.0
[0.163.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.163.0
[0.162.2]: https://github.com/draugr-dev/draugr/releases/tag/v0.162.2
[0.162.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.162.1
[0.162.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.162.0
[0.161.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.161.0
[0.160.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.160.0
[0.159.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.159.0
[0.158.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.158.1
[0.158.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.158.0
[0.157.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.157.0
[0.156.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.156.0
[0.155.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.155.1
[0.155.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.155.0
[0.154.2]: https://github.com/draugr-dev/draugr/releases/tag/v0.154.2
[0.154.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.154.1
[0.154.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.154.0
[0.153.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.153.0
[0.152.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.152.1
[0.152.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.152.0
[0.151.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.151.0
[0.150.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.150.0
[0.149.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.149.1
[0.149.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.149.0
[0.148.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.148.0
[0.147.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.147.0
[0.146.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.146.0
[0.145.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.145.0
[0.144.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.144.0
[0.143.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.143.1
[0.143.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.143.0
[0.142.2]: https://github.com/draugr-dev/draugr/releases/tag/v0.142.2
[0.142.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.142.1
[0.142.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.142.0
[0.141.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.141.0
[0.140.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.140.0
[0.139.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.139.0
[0.138.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.138.0
[0.137.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.137.0
[0.136.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.136.0
[0.135.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.135.1
[0.135.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.135.0
[0.134.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.134.0
[0.133.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.133.0
[0.132.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.132.0
[0.131.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.131.1
[0.131.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.131.0
[0.130.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.130.0
[0.129.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.129.0
[0.128.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.128.0
[0.127.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.127.0
[0.126.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.126.0
[0.125.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.125.0
[0.124.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.124.0
[0.123.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.123.0
[0.122.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.122.0
[0.121.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.121.1
[0.121.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.121.0
[0.120.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.120.0
[0.119.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.119.1
[0.119.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.119.0
[0.118.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.118.0
[0.117.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.117.0
[0.116.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.116.0
[0.115.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.115.0
[0.114.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.114.0
[0.113.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.113.0
[0.112.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.112.0
[0.111.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.111.1
[0.111.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.111.0
[0.110.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.110.0
[0.109.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.109.0
[0.108.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.108.0
[0.107.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.107.0
[0.106.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.106.0
[0.105.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.105.0
[0.104.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.104.0
[0.103.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.103.0
[0.102.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.102.1
[0.102.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.102.0
[0.101.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.101.0
[0.100.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.100.0
[0.99.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.99.1
[0.99.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.99.0
[0.98.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.98.1
[0.98.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.98.0
[0.97.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.97.0
[0.96.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.96.0
[0.95.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.95.0
[0.94.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.94.0
[0.93.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.93.0
[0.92.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.92.0
[0.91.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.91.0
[0.90.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.90.0
[0.89.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.89.0
[0.88.2]: https://github.com/draugr-dev/draugr/releases/tag/v0.88.2
[0.88.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.88.1
[0.88.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.88.0
[0.87.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.87.0
[0.86.2]: https://github.com/draugr-dev/draugr/releases/tag/v0.86.2
[0.86.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.86.1
[0.86.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.86.0
[0.85.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.85.0
[0.84.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.84.0
[0.83.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.83.0
[0.82.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.82.1
[0.82.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.82.0
[0.81.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.81.1
[0.81.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.81.0
[0.80.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.80.0
[0.79.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.79.0
[0.78.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.78.0
[0.77.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.77.0
[0.76.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.76.0
[0.75.2]: https://github.com/draugr-dev/draugr/releases/tag/v0.75.2
[0.75.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.75.1
[0.75.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.75.0
[0.74.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.74.0
[0.73.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.73.1
[0.73.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.73.0
[0.72.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.72.0
[0.71.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.71.0
[0.70.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.70.0
[0.69.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.69.0
[0.68.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.68.0
[0.67.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.67.0
[0.66.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.66.0
[0.65.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.65.0
[0.64.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.64.0
[0.63.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.63.0
[0.62.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.62.0
[0.61.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.61.0
[0.60.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.60.0
[0.59.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.59.0
[0.58.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.58.1
[0.58.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.58.0
[0.57.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.57.0
[0.56.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.56.0
[0.55.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.55.0
[0.54.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.54.0
[0.53.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.53.0
[0.52.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.52.0
[0.51.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.51.0
[0.50.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.50.0
[0.49.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.49.0
[0.48.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.48.0
[0.47.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.47.1
[0.47.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.47.0
[0.46.2]: https://github.com/draugr-dev/draugr/releases/tag/v0.46.2
[0.46.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.46.1
[0.46.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.46.0
[0.45.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.45.0
[0.44.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.44.0
[0.43.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.43.0
[0.42.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.42.0
[0.41.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.41.0
[0.40.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.40.1
[0.40.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.40.0
[0.39.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.39.0
[0.38.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.38.0
[0.37.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.37.0
[0.36.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.36.1
[0.36.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.36.0
[0.35.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.35.0
[0.34.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.34.0
[0.33.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.33.0
[0.32.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.32.0
[0.31.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.31.1
[0.31.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.31.0
[0.30.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.30.0
[0.29.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.29.0
[0.28.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.28.0
[0.27.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.27.0
[0.26.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.26.1
[0.26.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.26.0
[0.25.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.25.0
[0.24.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.24.1
[0.24.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.24.0
[0.23.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.23.0
[0.22.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.22.0
[0.21.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.21.0
[0.20.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.20.0
[0.19.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.19.0
[0.18.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.18.0
[0.17.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.17.0
[0.16.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.16.0
[0.15.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.15.0
[0.14.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.14.0
[0.13.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.13.0
[0.12.1]: https://github.com/draugr-dev/draugr/releases/tag/v0.12.1
[0.12.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.12.0
[0.11.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.11.0
[0.10.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.10.0
[0.9.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.9.0
[0.8.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.8.0
[0.7.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.7.0
[0.6.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.6.0
[0.5.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.5.0
[0.4.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.4.0
[0.3.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.3.0
[0.2.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.2.0
[0.1.0]: https://github.com/draugr-dev/draugr/releases/tag/v0.1.0
