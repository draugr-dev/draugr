---
title: Write a converter
description: Bring a tool Draugr has no reader for into a scan, with each finding's package, CWE ids or a raise to a higher priority, through a converter your pipeline runs and Draugr reads.
section: Guides
order: 28
---

# Write a converter

A converter turns another tool's output into a file in Draugr's [converter
contract](../reference/converter-contract.md), for a tool that writes no SARIF, or whose SARIF
leaves out what Draugr ranks a finding by, such as the package or the CWE ids. Your pipeline runs the
converter after the tool, and the descriptor imports the file it writes with `format:
draugr-converter`. Draugr runs no converter. It reads the file, holds it to the commit, and refuses
it unless the converter is the one the descriptor declares.

[`contrib/converters/npm-audit`](../../contrib/converters/npm-audit/) is a working converter for
`npm audit --json`, which writes no SARIF. The steps below use it; a converter for another tool has
the same shape.

## 1. Choose what the converter sets

Every converter writes the finding as the tool reported it: its rule id, message, severity and
location. Beyond that, it may set any of these of Draugr's own properties, and nothing else:

| property | use it for |
|---|---|
| `package` | a dependency finding: the package, installed and fixed versions, package URL |
| `cwe` | the CWE ids the tool names for a flaw |
| `labels` | your own labels on a finding, such as the team that triages it |
| `reachable` | a verdict that your code reaches the vulnerable code |
| `raise` | a band a finding is ranked at least at, with the reason |

A converter can never set a finding aside or lower one. A file that names `suppression`, `aside`,
`reachable: false`, or a `priority` on a result (use `raise`) is refused, naming the property
([What no converter may set](../reference/converter-contract.md#what-no-converter-may-set)).

The npm audit converter sets `package` and `cwe`.

## 2. Write the converter

A converter can be written in any language, since all it has to do is write one JSON file. The
smallest file the contract accepts is the header and the results:

```json
{"contract": "draugr-converter", "version": 1,
 "converter": {"name": "npm-audit"}, "source": {"tool": "npm audit"},
 "commit": "7de995591d35d5cc0c7745d13cc00c948dea1672",
 "results": [{"ruleId": "GHSA-xvch-5gv4-984h", "message": "Prototype Pollution in minimist",
   "severity": "critical", "package": {"name": "minimist", "version": "1.2.5",
   "ecosystem": "npm"}, "cwe": ["CWE-1321"]}]}
```

Read the tool's output and write one result per flaw. The npm audit converter reads each advisory npm
lists against a package and takes the installed version from `package-lock.json`.

- **Use the advisory id the tool reports as `ruleId`**, a GHSA or CVE id, and give `package` its
  `ecosystem` or `purl`. The finding then merges with another scanner's copy of the same advisory.
  Without either key it counts twice.
- **Write paths relative to the repository's root**, as the import reads them.
- **Take `commit` as an argument**, such as `$GITHUB_SHA`. The contract requires it, and Draugr
  refuses a file converted on another commit than the one it scans.
- **Check the file before writing it.** The npm audit converter reads its own output back with the
  reader the import runs, and writes nothing on an error. In another language, validate against
  [`draugr-converter.v1.schema.json`](../../pkg/converter/draugr-converter.v1.schema.json).
- **Test it on a recorded output of the tool**, as `convert_test.go` does with a real `npm audit
  --json`, so a change in the tool's output fails a test before it fails a scan.

## 3. Run it in the pipeline

Run the converter after the tool and before `draugr scan`. The npm audit converter's
[README](../../contrib/converters/npm-audit/README.md#in-ci) has the CI steps, with the converter
pinned to a Draugr release.

## 4. Declare the import

Under the component the tool scanned, add an import with `format: draugr-converter` and a
`converter` block naming the converter, the contract version it writes, and what it may set. The
npm audit converter's [`manifest.yaml`](../../contrib/converters/npm-audit/manifest.yaml) is that
entry, ready to copy.

`name` and `contract` are required. `sets` is optional, and left out it lets the converter set none
of Draugr's properties, so its findings are only what the tool reported. A file is refused unless
its `converter.name` matches, and any property it sets beyond `sets` is refused too.

Declare the converter in the descriptor itself. A fragment that declares one, or imports a
converter's file, is refused.

In a component with several repositories, the converter also writes `repository`, the one the tool
scanned.

## 5. Check it

`draugr doctor` reads the file as the scan will, and holds it to the commit the scan reads:

```console
TARGETS
Kind        Target                       Result
repository  .                            ✓ resolves to 7de995591d35
file        npm-audit.draugr.json · web  ✓ converter file, 5 findings, commit 7de995591d35
```

`draugr scan` ranks the findings with the rest. Each names the converter, and what it set:

```console
  P1  critical  GHSA-xvch-5gv4-984h
      Prototype Pollution in minimist
      scanner npm audit · minimist 1.2.5 → 1.2.8
      package-lock.json · converter npm-audit: package, cwe · also found by trivy
```

`report.json` carries the stamp on each finding, with the SHA-256 of the file read:

```json
"cwe": ["CWE-1321"],
"converter": {"name": "npm-audit", "version": "1.0.0", "contract": 1,
              "sha256": "9b372fda5b1ebf4bdd5badd3452520623de27b49de1caedeff193f65d53fa539",
              "set": ["package", "cwe"]}
```

A file the contract refuses is not read and fails the run, and the **Errors** block names the file
and the key at fault. A converter's file edited to set `aside` on its first result reads `results[0] sets aside,
which no converter may set`, and `draugr doctor` fails the file with the same words.

## See also

- [Converter contract](../reference/converter-contract.md), every key of the file.
- [Import another scanner's SARIF](importing-sarif.md), for a tool that writes SARIF.
- [`components[].imports`](../reference/saga-schema.md#componentsimports), the import's fields.
