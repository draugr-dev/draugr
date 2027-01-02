---
title: "gosec"
description: "Go-specialized static analysis, type-aware and deep on Go idioms. Opt-in alongside Semgrep."
section: Scanners
order: 50
---

# Scanner: `gosec` (Go static analysis)

- **Control:** [`sast`](../controllers/sast.md)
- **Tool:** **gosec**, https://github.com/securego/gosec
- **Status:** ✅ implemented
- **Target:** source repository (`RepositoryTarget`), checked out at the scanned revision
- **License / terms:** **Apache-2.0** (permissive). Exec only, do not bundle or import.

## What it does

A **Go-specialized** static analyzer that complements the polyglot [Semgrep](semgrep.md) with
deeper Go-specific rules (AST/SSA). Checks out the component's repository and runs gosec **once
per Go module**, for every directory holding a `go.mod` outside `vendor/` and `testdata/`. A module
below the root and a module nested inside another are each analyzed, and each finding is located
under its own module's directory. A tree with no `go.mod` is reported as analyzed by nothing, never
as clean.

gosec is given the directory of each package in the module, as `go list ./...` lists them with
gosec's build tags:

```
gosec -fmt sarif -no-fail -track-suppressions -concurrency 2 -out <file> -stdout -verbose json -log <file> <package directory>…
```

That is every package the go command builds as part of the module, including one whose directory
name contains `vendor`, such as `vendorhash/`, and every package of a module in a directory
such as `vendor-api/`. These are not analyzed:

- the module's `vendor/` directory, a copy of other modules' code
- `testdata/` directories, and directories whose names start with `.` or `_`
- a module nested inside it, which has a run of its own
- a directory holding only `_test.go` files, and a file behind a build tag not in `tags`

### Code for other platforms

gosec builds a module for the platform it runs on, so on Linux a file behind `//go:build windows`,
or named `*_windows.go`, is not in the build and gosec would not read it. Draugr reads it too. A
module holding code the machine's own build leaves out gets a run for each of linux/amd64,
windows/amd64 and darwin/arm64 that builds it, apart from the machine's own platform, with `GOOS`
and `GOARCH` set to that platform and `CGO_ENABLED=0`. That run reads only the packages holding such code, and keeps only its findings in those
files, since the machine's own run reports the rest.

A finding from such a run names the build after its location, as
`internal/checks/audit_process_windows.go:21 · windows/amd64 build`, and carries the platform in
`platforms` in `report.json` and the SARIF.

A Go file that only another platform builds, such as one behind `//go:build plan9` or
`//go:build !unix && !windows`, is an `unread-files` caveat with the reason
`gosec: not built for linux/amd64, windows/amd64, darwin/arm64`. A file behind a tag that is not a
platform, such as `integration`, is read only when `tags` names it.

gosec writes its SARIF report to a temporary file and the same findings as JSON to its output. The
JSON names each file by its full path, which Draugr uses to locate each SARIF finding under its
module. gosec's log goes to a temporary file, where Draugr reads which packages gosec skipped rules
for.

Each module's run stands on its own:

- **A module with no Go package**, such as a documentation site built with Hugo that has its own
  `go.mod`, is one `go list` lists no package of, and gosec does not run over it. Its `go.mod` is an
  `unread-files` caveat with the reason `no Go packages`, and the findings from the other modules
  are kept. The control is not in error because of it.
- **A module whose run fails for any other reason** puts the control in error and the run is
  incomplete, with the module named in the error, as `run gosec over tools/go.mod: exit status 1: …`.
  The findings from the modules gosec did read are kept in the report beside the error.
- **A module the go command cannot load** puts the control in error with the go command's message:

  ```
  run gosec over go.mod: go list -e -deps ./... cannot load the module, so gosec did not run: exit status 1: go: go.mod requires go >= 1.99 (running go 1.26.10; GOTOOLCHAIN=local)
  ```

  When the go command prints a fix, the message ends with it, as `go: updates to go.mod needed; to
  update it: go mod tidy`. Run it in the directory of the `go.mod` named after `run gosec over`.

  Draugr runs that `go list` in the module, with gosec's environment and build tags, before gosec,
  because gosec skips a package it cannot load and exits 0. The findings from the other modules are
  kept. A problem inside one package does not stop the load; see
  [Packages that do not compile](#packages-that-do-not-compile).
- **A module in a `go.work` workspace** is loaded as the workspace builds it, from a copy of the
  `go.work` outside the read-only checkout, so a repository that commits `go.work` without a
  complete `go.work.sum` is analyzed in full. A module the `go.work` does not list runs with
  `GOWORK=off`. [govulncheck](govulncheck.md) runs with the same environment and describes the
  copy, a vendored workspace, and a `GOWORK` you set yourself.

### Packages that do not compile

gosec's data-flow rules follow a value from where it enters the program to where it is used, which
takes a package that compiles. gosec skips them for a package with a compile error, and for every
package that imports it, and exits 0. Code that a build step generates and nobody committed is enough.

Each such package is an `unread-files` caveat on the file with the first error. The count includes
the packages that import it:

```
  unread-files · sast · api
    routes.go  gosec: data-flow rules skipped for 2 packages: line 3: undefined: generatedRoutes
```

gosec 2.31.0 skips G113, G115, G118 to G124, G407 to G409, G602 and G701 to G710, which include
injection, path traversal and server-side request forgery. gosec's other rules still report on the
package.

To clear the caveat, fix the error, or commit the file it names. Running the build step before the
scan does not help where `.gitignore` names what it writes: a scan reads the commits, and
`--working-tree` leaves out ignored files. For a `go:embed` pattern that matches nothing, a committed
placeholder that matches it is enough. gosec names the first errors it meets, so another file can take
this one's place on the next scan: `git ls-files -oi --exclude-standard` lists every ignored file in
your checkout. To fail a run that has one, set
[`config.gate.failOnCaveats: [unread-files]`](../../docs/reference/saga-schema.md#configgate).

A package gosec could not load at all has the reason `gosec: package not read:` and gosec's error. No
gosec rule ran on it.

A component scoped by `paths` to part of a module shares an analysis of the whole module, and keeps
only the findings in its own files. [Scoping a
repository](../../docs/reference/saga-schema.md#scoping-a-repository) has the rule for shared code
no component names.

- `-no-fail` keeps the process successful when findings exist (findings live in the SARIF
  report, not the exit code; the [`sast`](../controllers/sast.md) controller judges severity).
- `-track-suppressions` keeps a `#nosec` result in the report, marked, carrying the text after
  the `--` as its justification. Without it gosec removes the result, and a finding somebody
  excluded reads as a finding nobody ever made.
- `-quiet` is deliberately **not** used: it suppresses all output on a clean scan, which would
  leave no SARIF to parse.
- `-concurrency 2` loads two packages at once, each building with `-p` at half of the
  [parallelism bound](../../docs/reference/cli.md#draugr-scan-sagayaml--dir) n, rounded down, so
  the compile processes of both loads together stay within n. Where n is 1, gosec loads one
  package at a time. A `-p` already in your `GOFLAGS` is kept.

## Severity

gosec rates each rule `HIGH`, `MEDIUM` or `LOW`, and a finding's severity is that rating: high,
medium or low. gosec writes SARIF level `error` for `HIGH` and `MEDIUM` rules alike and records the rating as
a tag on the rule, so Draugr reads the tag rather than the level. A rule without a rating tag keeps
the level gosec wrote.

### Values that are not credentials

`G101`, *Potential hardcoded credentials*, reports a string given to a name such as `token` or
`password`, whatever the string is. Where the whole value shows that it is something else, the finding
is one level lower, medium in place of high, and its evidence line says what the value is:

| The value is | Example | Evidence line |
|---|---|---|
| a path of two segments or more | `/settings/security/password` | `value is a path` |
| an `http` or `https` URL with no user, query or fragment | `https://oauth2.googleapis.com/token` | `value is a URL` |
| a SQL statement with no quoted text, hex value or comment in it | `SELECT id, token FROM tokens WHERE id = $1` | `value is a SQL statement` |

Every other value keeps gosec's rating:

- One word, such as `invalid_credentials`, or a sentence, because a password or a passphrase can look
  the same.
- A path or a URL with a segment, or a part of its host name, that does not read as words. A key can
  start with a slash, and a webhook's address is itself the secret, in its path or in its host name.
- A SQL statement with a comment, other than comment lines of letters alone above it, such as the
  `-- name: GetToken :one` that sqlc writes.
- A statement that sets several names, or a struct or a map with several such keys, unless every value
  passes. gosec reports the statement and not which value it meant.
- A value in the format of a known key, which gosec names in its message.

A word is letters with at most two digits after them. It has at most 16 letters in one case in a row,
and a run of more than eight has no four consonants together. Some real words fail that, such as
`subscriptions`, and the finding then keeps its rating. A key of 16 lower-case letters or fewer can
pass it, and the finding then ranks one level lower.

The finding stays in the report and in the gate's count, and `results.sarif` keeps the level gosec
wrote beside the rating. An [imported gosec file](sarif-import.md#each-tools-own-rating) keeps gosec's
rating, because the import has no source to read the value from.

## What a `#nosec` becomes

gosec reports it as a SARIF suppression of kind `inSource`, which Draugr keeps and marks with
[`origin: tool`](../../docs/reference/saga-schema.md#configexclude). It is the weakest of the three
origins and counted apart from them: a comment beside the line was written by whoever was editing
the file, and nothing about it went past a second person.

```go
/* #nosec G204 -- the name is a constant in this program, reviewed 2026-09-22 */
_ = exec.Command("sh", "-c", name)
```

## What a `//nolint:gosec` becomes

A project that runs gosec through golangci-lint marks a reviewed line with `//nolint:gosec`, the
directive golangci-lint reads. gosec run on its own reads only `#nosec`, so Draugr reads the
`//nolint` itself. The result stays in the report, suppressed in source with `origin: tool` and
counted under `scanner exclusions`, with the text after a second `//` as its justification (after a
bare `//nolint`, the text that follows it). Without that text the justification is empty.

```go
const envToken = "GITHUB_TOKEN" //nolint:gosec // the variable's name, not a value
```

A `//nolint`, `// nolint`, `//nolint:all` or a `//nolint:` list naming `gosec` covers less than it
does in golangci-lint, so that one comment cannot set aside every finding in a function or a file:

- the line it ends, as a trailing comment;
- alone on its line, the first line of the statement or declaration directly below it.

A later line of that statement, a function's body under a directive above the function, a whole file
under a directive above `package`, and a line under a blank line or another comment all stay
findings. Mark each of those lines, or use `#nosec`.

A `//nolint:` naming only other linters leaves the result a finding.

## Opt-in

gosec is Go-only, so it doesn't run by default. Enable it under the `sast` control, where it runs
beside Semgrep:

```yaml
config:
  controls:
    sast:
      enabled: true
      gosec:
        enabled: true
```

The same key works as a per-component override. Only enable gosec for Go components: a repository
whose every module holds no Go package is a caveat for each `go.mod` and nothing analyzed.

## Saga options

```yaml
config:
  controls:
    sast:
      gosec:
        enabled: true
        exclude: [G104]        # rules that do not apply to this codebase
        tags: [integration]    # code behind a build tag gosec does not build, it does not analyze
```

| Option | What it does |
|---|---|
| `include` | Run only these rule IDs (`-include`). |
| `exclude` | Skip these rule IDs (`-exclude`). |
| `tags` | Go build tags to compile with (`-tags`). |

gosec's `-severity` and `-confidence` floors are deliberately not exposed. Both drop findings
inside the tool, where Draugr cannot mark them suppressed or record who accepted them. A finding
you have judged belongs in `config.exclude`, which keeps it in the report with your reason; what
should fail a build is the gate's decision. Selecting rules is a different statement. That a
check does not apply to this codebase at all.

## Notes

- Integration mode: **exec** over a local checkout; `gosec` + `git` must be on `PATH`
  (`draugr tools install gosec` provisions a pinned, SHA-256-verified copy).
- gosec loads a module's packages with `go`, so Go must be on `PATH` too. Without it gosec exits 0
  having analyzed nothing, and the scan fails the control with ``gosec needs Go, and no `go` is on
  PATH`` rather than reporting the module clean. A tree holding no module runs nothing and needs no
  Go.
- gosec and govulncheck take turns loading Go packages across the whole run, so this scanner's
  job can wait for another load to end; the wait is in `stats.orderWaitsMs`.
- gosec signs its releases with a **key-based** cosign bundle; Draugr's identity-based signature
  verification (used for Trivy) doesn't cover that yet, so `tools install` verifies gosec by
  SHA-256 only for now.

## Data

Nothing is fetched for gosec itself: its rules are compiled into its binary. It loads packages with
`go`, which downloads a dependency missing from `vendor/` and the module cache from the Go module
proxy. Offline, Draugr sets `GOPROXY=off`, so no dependency is downloaded.
