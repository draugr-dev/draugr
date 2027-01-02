#!/usr/bin/env python3
"""Collects the license texts of what the image's Go programs and Python packages are made of.

    collect-licenses.py <out> <tools folder> <site-packages> <go program>...

An image handed to somebody else has to carry the license and notice texts of everything in it. A Go
program holds the code of every module it was built from and none of their texts, so each module named
in its build record is downloaded, checked against the hash in that record, and its texts are copied
to <out>/go/<module>@<version>/. Python packages install their own texts; the ones that install none
are listed in PYTHON_DECLARED, and get the text of the license their metadata declares.

A part with no license text stops the build, because a missing text looks like any other image until
somebody reads the folder for it.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

COMMON = "/usr/share/common-licenses"
LICENSE = re.compile(r"^(un)?(licen[sc]e|copying|copyright)", re.I)
NOTICE = re.compile(r"^(notice|patents|authors)", re.I)
SOURCE = re.compile(r"\.(go|py|js|ts|c|h|rs|java|rb|sh|ya?ml|json|tmpl)$", re.I)

# Modules whose own files hold no license text, with the license their README states.
GO_DECLARED = {"github.com/alibabacloud-go/cr-20160607": "Apache-2.0"}
# Programs whose build record names no module of their own.
GO_MAIN = {"gitleaks": "github.com/zricethezav/gitleaks/v8"}
# Packages that install no license text, with the license their metadata declares.
PYTHON_DECLARED = {
    "semgrep": ("LGPL-2.1-or-later", "LGPL-2.1"),
    "opentelemetry-util-http": ("Apache-2.0", "Apache-2.0"),
}


def parse_build_record(text):
    """Returns the (module, version, hash) rows of one `go version -m`, each replacement applied."""
    rows = []
    for line in text.splitlines():
        f = line.split("\t")
        if len(f) < 4 or f[0] != "":
            continue
        if f[1] in ("mod", "dep"):
            rows.append((f[2], f[3], f[4] if len(f) > 4 else ""))
        elif f[1] == "=>":
            rows[-1] = (f[2], f[3], f[4] if len(f) > 4 else "")
    return rows


def modules_of(program, tools):
    """Returns {(module, version): hash} for a program, its own module among them."""
    name = os.path.basename(program)
    text = subprocess.run(["go", "version", "-m", program], check=True, capture_output=True, text=True).stdout
    found, main = {}, GO_MAIN.get(name)
    for path, version, digest in parse_build_record(text):
        if path == main:
            continue
        if not version.startswith("v"):
            raise SystemExit(f"{name} is built from {path} {version or 'with no version'}, which names no release")
        found[(path, version)] = digest
    if main:
        found[(main, "v" + tools[name]["version"])] = ""
    if not found:
        raise SystemExit(f"{name} holds no build record to read its modules from")
    return found


def texts_in(folder):
    """Returns (path, is a license) for every license and notice file below folder, tests left out."""
    out = []
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d != "testdata"]
        for name in files:
            if SOURCE.search(name):
                continue
            if LICENSE.match(name) or NOTICE.match(name):
                rel = os.path.relpath(os.path.join(root, name), folder)
                out.append((rel, bool(LICENSE.match(name)) and os.sep not in rel))
    return sorted(out)


def copy(source, target):
    os.makedirs(os.path.dirname(target), exist_ok=True)
    shutil.copyfile(source, target)


def download(modules):
    """Downloads modules in eight parts at a time, because one `go mod download` fetches few at once."""
    asked = sorted(f"{p}@{v}" for p, v in modules)
    with ThreadPoolExecutor(8) as pool:
        return [row for rows in pool.map(download_part, filter(None, (asked[i::8] for i in range(8)))) for row in rows]


def download_part(asked):
    """Downloads modules with Go, which checks each against its checksum database."""
    run = subprocess.run(["go", "mod", "download", "-json", *asked], capture_output=True, text=True)
    rows, decoder, text = [], json.JSONDecoder(), run.stdout.strip()
    while text:
        row, end = decoder.raw_decode(text)
        rows.append(row)
        text = text[end:].lstrip()
    failed = [f"{r['Path']}@{r['Version']}: {r['Error']}" for r in rows if r.get("Error")]
    if failed or len(rows) != len(asked):
        raise SystemExit("modules that could not be downloaded:\n" + "\n".join(failed or [run.stderr]))
    return rows


def collect_go(out, tools, programs):
    """Copies every module's texts, and returns what has none."""
    wanted, used = {}, {}
    for program in programs:
        for key, digest in modules_of(program, tools).items():
            wanted[key] = wanted.get(key) or digest
            used.setdefault(key, []).append(os.path.basename(program))
    missing = []
    for row in download(wanted):
        key = (row["Path"], row["Version"])
        name = "@".join(key)
        if wanted[key] and wanted[key] != row["Sum"]:
            raise SystemExit(f"{name} was built from other code than the module downloaded: {wanted[key]}, {row['Sum']}")
        texts = texts_in(row["Dir"])
        target = os.path.join(out, "go", name)
        for rel, _ in texts:
            copy(os.path.join(row["Dir"], rel), os.path.join(target, rel))
        if not any(is_license for _, is_license in texts):
            declared = GO_DECLARED.get(row["Path"])
            if not declared:
                missing.append(name)
                continue
            copy(os.path.join(row["Dir"], "README.md"), os.path.join(target, "README.md"))
            copy(os.path.join(COMMON, declared), os.path.join(target, "LICENSE"))
    with open(os.path.join(out, "go-modules.txt"), "w", encoding="utf-8") as f:
        for key in sorted(used):
            f.write(f"{'@'.join(key)}\t{' '.join(sorted(used[key]))}\n")
    return missing


def metadata(folder):
    """Returns the name and declared license of an installed Python package."""
    fields = {}
    with open(os.path.join(folder, "METADATA"), encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                break
            key, _, value = line.partition(": ")
            fields.setdefault(key, value.strip())
    return fields["Name"], fields.get("License-Expression", "")


def collect_python(out, site):
    """Writes the text of each package that installs none, and returns what it cannot name."""
    missing = []
    for entry in sorted(os.listdir(site)):
        folder = os.path.join(site, entry)
        if not entry.endswith(".dist-info") or any(
            LICENSE.match(name) for _, _, files in os.walk(folder) for name in files
        ):
            continue
        name, license_ = metadata(folder)
        declared, text = PYTHON_DECLARED.get(name.lower().replace("_", "-"), (None, None))
        if not declared or declared != license_:
            missing.append(f"{name} (declares {license_ or 'no license'})")
            continue
        copy(os.path.join(COMMON, text), os.path.join(out, "python", name, "LICENSE"))
    return missing


def main(argv):
    if len(argv) < 5:
        raise SystemExit("usage: collect-licenses.py <out> <tools folder> <site-packages> <go program>...")
    out, tools_dir, site, programs = argv[1], argv[2], argv[3], argv[4:]
    with open(os.path.join(tools_dir, ".draugr-tools.json"), encoding="utf-8") as f:
        tools = json.load(f)
    os.makedirs(out, exist_ok=True)
    missing = collect_go(out, tools, programs) + collect_python(out, site)
    if missing:
        raise SystemExit("no license text found for:\n" + "\n".join("  " + m for m in missing))


if __name__ == "__main__":
    main(sys.argv)
