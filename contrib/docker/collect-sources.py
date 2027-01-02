#!/usr/bin/env python3
"""Collects the source code an image holding Draugr and its scanners owes the people it is handed to.

    collect-sources.py <source> <licenses> <debian packages> <site-packages>

Writes to <source> the source of every Debian package, of Semgrep with its engine's packages and native
libraries, and of each Go module under a license that asks for it. <licenses> holds what
collect-licenses.py wrote, and gains the texts of what Semgrep's engine and the compiled Python packages
were built from, which are read out of their source. <debian packages> lists the image's source packages and versions.

Every version is read from the image itself, so the source is that of the build it ships beside. An
archive that differs from its recorded hash, a library no source is recorded for and a part with no
license text each stop the build. Needs bsdtar, go and the network.
"""

import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

lic = importlib.import_module("collect-licenses")

ARCHIVE = re.compile(r"\.(tar(\.(gz|bz2|xz|zst|lz|Z))?|tgz|tbz2?|txz|zip|crate)$", re.I)
COPYLEFT = re.compile(r"Mozilla Public License|GNU (LESSER |LIBRARY |AFFERO )?GENERAL PUBLIC LICENSE", re.I)
BUILD_ID = b"\x04\0\0\0\x14\0\0\0\x03\0\0\0GNU\0"

# What a compiled Python package links in and its wheel does not name.
LINKED = {
    "cffi": ["https://raw.githubusercontent.com/libffi/libffi/v3.4.6/LICENSE"],
    "charset-normalizer": ["https://raw.githubusercontent.com/python/mypy/v1.18.2/LICENSE"],
    "tomli": ["https://raw.githubusercontent.com/python/mypy/v1.18.2/LICENSE"],
}
RUST = [f"https://raw.githubusercontent.com/rust-lang/rust/1.90.0/LICENSE-{x}" for x in ("MIT", "APACHE")]

# Sources that state their license in a file of another name, and the file or folder that does.
STATED_IN = {
    "ambient-context": "README.md",
    "e2fsprogs": "NOTICE",
    "krb5": "NOTICE",
    "mirage-crypto": "licenses",
    "opentelemetry": "opentelemetry.opam",  # names its authors and the license, whose text is below
    "r-efi": "AUTHORS",
    "zlib": "README",
}
# Sources that name their license and leave its text out of what they publish, and where the text is.
PUBLISHED_AT = {
    "opentelemetry": "https://raw.githubusercontent.com/spdx/license-list-data/v3.27.0/text/MIT.txt",
    "trace": "https://raw.githubusercontent.com/ocaml-tracing/ocaml-trace/3f66b2689c436a22dd46fa68ec0a50e60f2a07aa/LICENSE",
    "wit-bindgen-rt": "https://raw.githubusercontent.com/bytecodealliance/wit-bindgen/v0.39.0/LICENSE-MIT",
}


def get(url, tries=4):
    """Reads a URL, trying again when the server is busy."""
    for n in range(1, tries + 1):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "collect-sources"})
            with urllib.request.urlopen(request, timeout=300) as r:
                return r.read()
        except (urllib.error.URLError, OSError) as e:
            if n == tries or getattr(e, "code", 0) in (403, 404, 410):
                raise SystemExit(f"{url}: {e}") from e
            time.sleep(5 * n)


def fetch(url, target, algorithm="", digest=""):
    """Downloads url to target, and stops when it is not the file the digest names."""
    data = get(url)
    if digest and hashlib.new(algorithm, data).hexdigest() != digest:
        raise SystemExit(f"{url} is not the file recorded for it")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "wb") as f:
        f.write(data)


def in_parallel(work, jobs, workers=8):
    with ThreadPoolExecutor(workers) as pool:
        return list(pool.map(lambda job: work(*job), jobs))


def texts_of(archive, name, target):
    """Copies the license and notice texts inside an archive to target, and returns whether it has one."""
    found = False
    with tempfile.TemporaryDirectory() as tmp:
        if archive.endswith(".rpm"):  # a source package: the archives inside it hold the texts
            subprocess.run(["bsdtar", "-xf", archive, "-C", tmp], check=True)
            inner = [f for f in sorted(os.listdir(tmp)) if ARCHIVE.search(f)]
            return any([texts_of(os.path.join(tmp, f), name, target) for f in inner])
        subprocess.run(["bsdtar", "-xf", archive, "-C", tmp], check=True)
        root = tmp
        if len(os.listdir(tmp)) == 1 and os.path.isdir(os.path.join(tmp, os.listdir(tmp)[0])):
            root = os.path.join(tmp, os.listdir(tmp)[0])
        for rel, is_license in lic.texts_in(root):
            source = os.path.join(root, rel)
            if os.path.isfile(source):
                lic.copy(source, os.path.join(target, rel))
                found = found or is_license
        stated = os.path.join(root, STATED_IN[name]) if name in STATED_IN else ""
        if os.path.isdir(stated):
            shutil.copytree(stated, os.path.join(target, STATED_IN[name]), dirs_exist_ok=True)
        elif os.path.isfile(stated):
            lic.copy(stated, os.path.join(target, STATED_IN[name]))
        found = found or os.path.exists(stated)
    if name in PUBLISHED_AT:
        fetch(PUBLISHED_AT[name], os.path.join(target, "LICENSE"))
        found = True
    return found


def debian(out, listed):
    """Downloads each listed source package from snapshot.debian.org, which keeps every version."""
    with open(listed, encoding="utf-8") as f:
        packages = [line.split() for line in f]

    def files(name, version):
        url = f"https://snapshot.debian.org/mr/package/{name}/{urllib.parse.quote(version)}/srcfiles?fileinfo=1"
        return [(name, places[0]["name"], digest) for digest, places in json.loads(get(url))["fileinfo"].items()]

    jobs = {}
    for name, file, digest in sum(in_parallel(files, packages, 4), []):
        jobs[os.path.join(out, "debian", name, file)] = (f"https://snapshot.debian.org/file/{digest}", digest)
    in_parallel(lambda path, url, digest: fetch(url, path, "sha1", digest), [(p, *v) for p, v in jobs.items()], 4)


def build_id(path):
    with open(path, "rb") as f:
        data = f.read()
    at = data.find(BUILD_ID)
    return data[at + len(BUILD_ID):][:20].hex() if at >= 0 else ""


def libraries(out, licenses, site, table, version):
    """Downloads the source of each native library in Semgrep's wheel, by the build ID it holds."""
    recorded, sources = {}, {}
    with open(table, encoding="utf-8") as f:
        rows = [line.split() for line in f if line.strip() and not line.startswith("#")]
    for row in rows:
        if row[0] == "semgrep" and row[1] != version:
            raise SystemExit(f"semgrep-libraries.txt is for Semgrep {row[1]} and the image holds {version}: "
                             "run find-semgrep-libraries.py")
        if row[0] == "source":
            sources[os.path.basename(row[2])] = (row[1], row[2])
        if row[0] == "library":
            recorded[(row[2], row[3])] = row[4]
    wanted, folder = set(), os.path.join(site, "semgrep/bin/libs")
    for name in sorted(os.listdir(folder)):
        source = recorded.get((name, build_id(os.path.join(folder, name))))
        if not source:
            raise SystemExit(f"semgrep-libraries.txt records no source for the {name} in the image")
        wanted.add(source)

    def one(source):
        digest, url = sources[source]
        path = os.path.join(out, "semgrep/libraries", "tree-sitter-" + source if source[0] == "v" else source)
        fetch(url, path, "sha256", digest)
        name = re.sub(r"-[\dv].*", "", os.path.basename(path))
        return [] if texts_of(path, name, os.path.join(licenses, "semgrep/libraries", name)) else [name]

    return sum(in_parallel(one, [(s,) for s in sorted(wanted)]), [])


def parse_opam(text):
    """Returns the (url, {algorithm: digest}) of each archive an opam package file names."""
    found = []
    for url, sums in re.findall(r'src:\s*"([^"]+)"\s*(?:checksum:\s*(\[[^\]]*\]|"[^"]*"))?', text):
        found.append((url, dict(re.findall(r"(md5|sha256|sha512)=([0-9a-f]+)", sums))))
    return found


def parse_lock(text):
    """Returns the locked packages as name.version, and the git address each pinned one is built from."""
    packages = [f"{n}.{v}" for n, v in re.findall(r'"([^"]+)" \{= "([^"]+)"', text)]
    pins = dict(re.findall(r'\[\s*"([^"]+)"\s*"(git\+[^"]+)"\s*\]', text))
    local = set(re.findall(r'\[\s*"([^"]+)"\s*"file://[^"]+"\s*\]', text))
    return [p for p in packages if p not in local], pins


def github_archive(address):
    """Turns git+https://github.com/<owner>/<repo>.git#<commit> into that commit's archive."""
    m = re.fullmatch(r"git\+https://github\.com/([^/]+/[^/#]+?)(?:\.git)?\\?#([0-9a-f]{40})", address)
    if not m:
        raise SystemExit(f"{address} names no commit on GitHub")
    return f"https://github.com/{m[1]}/archive/{m[2]}.tar.gz", f"{m[1].split('/')[1]}-{m[2][:12]}.tar.gz"


def engine(out, licenses, version):
    """Downloads Semgrep's source and that of every package its engine is locked to."""
    home = os.path.join(out, "semgrep")
    release = os.path.join(home, f"semgrep-{version}.tar.gz")
    fetch(f"https://github.com/semgrep/semgrep/archive/refs/tags/v{version}.tar.gz", release)
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["bsdtar", "-xf", release, "-C", tmp, "--strip-components", "1"], check=True)
        arch = subprocess.run(["dpkg", "--print-architecture"], check=True, capture_output=True, text=True).stdout.strip()
        with open(os.path.join(tmp, f"opam-lockfiles/semgrep.opam.linux-{arch}.locked"), encoding="utf-8") as f:
            packages, pins = parse_lock(f.read())
        with open(os.path.join(tmp, "Makefile"), encoding="utf-8") as f:
            pin = re.search(r"^OPAM_REPOSITORY_PIN = (\S+)", f.read(), re.M)
    url, name = github_archive(pin[1])
    index = os.path.join(home, name)
    fetch(url, index)
    jobs, used = {}, {}
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["bsdtar", "-xf", index, "-C", tmp, "--strip-components", "1"], check=True)
        for package in packages:
            if package in pins:
                url, name = github_archive(pins[package])
                archives = [(url, {}, name)]
            else:
                path = os.path.join(tmp, "packages", package.split(".")[0], package, "opam")
                if not os.path.isfile(path):
                    raise SystemExit(f"the package index Semgrep pins has no {package}")
                with open(path, encoding="utf-8") as f:
                    archives = [(u, d, f"{package}-{os.path.basename(u)}") for u, d in parse_opam(f.read())]
            for url, digests, name in archives:
                jobs.setdefault(url, (digests, name))
                used.setdefault(url, []).append(package)

    def one(url, digests, name):
        path = os.path.join(home, "engine", name)
        algorithm = next((a for a in ("sha512", "sha256", "md5") if a in digests), "")
        fetch(url, path, algorithm, digests.get(algorithm, ""))
        if not ARCHIVE.search(name):
            return []  # a patch
        part = used[url][0]
        return [] if texts_of(path, part.split(".")[0], os.path.join(licenses, "semgrep/engine", part)) else [part]

    missing = sum(in_parallel(one, [(u, *v) for u, v in jobs.items()]), [])
    if not texts_of(release, "semgrep", os.path.join(licenses, "semgrep/engine/semgrep")):
        missing.append("semgrep")
    with open(os.path.join(licenses, "semgrep/engine-packages.txt"), "w", encoding="utf-8") as f:
        f.writelines(f"{url}\t{' '.join(packages)}\n" for url, packages in sorted(used.items()))
    return missing


def wheels(licenses, site):
    """Writes the texts of what the compiled Python packages link in, by the crates their wheels list."""
    missing, crates, pages = [], {}, {}
    for entry in sorted(os.listdir(site)):
        if not entry.endswith(".dist-info"):
            continue
        name = entry.rsplit("-", 1)[0].removesuffix(".dist").rsplit("-", 1)[0].replace("_", "-")
        boms = os.path.join(site, entry, "sboms")
        for url in LINKED.get(name, []):
            pages[os.path.join(licenses, "python", name, url.split("/")[4], "LICENSE")] = url
        for bom in sorted(os.listdir(boms)) if os.path.isdir(boms) else ():
            with open(os.path.join(boms, bom), encoding="utf-8") as f:
                for part in json.load(f).get("components", []):
                    if "download_url=file:" in part.get("purl", ""):
                        continue  # the package's own crate, under the package's own text
                    if part.get("purl", "").startswith("pkg:cargo/"):
                        digest = next(h["content"] for h in part["hashes"] if h["alg"] == "SHA-256")
                        crates[(part["name"], part["version"])] = digest
                        for url in RUST:
                            pages[os.path.join(licenses, "python/rust", os.path.basename(url))] = url
                    elif part["name"] == "openssl":
                        pages[os.path.join(licenses, "python", name, "openssl/LICENSE.txt")] = (
                            f"https://raw.githubusercontent.com/openssl/openssl/openssl-{part['version']}/LICENSE.txt")
                    else:
                        missing.append(f"{part['name']} in {name}")

    def one(name, version, digest):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, f"{name}-{version}.crate")
            fetch(f"https://static.crates.io/crates/{name}/{name}-{version}.crate", path, "sha256", digest)
            target = os.path.join(licenses, "python/rust", f"{name}-{version}")
            return [] if texts_of(path, name, target) else [f"{name} {version} (crate)"]

    in_parallel(lambda path, url: fetch(url, path), list(pages.items()))
    return missing + sum(in_parallel(one, [(n, v, d) for (n, v), d in sorted(crates.items())]), [])


def go_modules(out, licenses):
    """Copies the source of each Go module whose license asks that it be available."""
    asked, home = [], os.path.join(licenses, "go")
    with open(os.path.join(licenses, "go-modules.txt"), encoding="utf-8") as f:
        modules = [line.split("\t")[0] for line in f]
    for module in modules:
        folder = os.path.join(home, module)
        for name in os.listdir(folder):
            if os.path.isfile(os.path.join(folder, name)) and lic.LICENSE.match(name):
                with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as f:
                    if COPYLEFT.search(f.read()):
                        asked.append(module)
                        break
    for row in lic.download({tuple(m.rsplit("@", 1)) for m in asked}):
        lic.copy(row["Zip"], os.path.join(out, "go", row["Path"], row["Version"] + ".zip"))


def main(argv):
    if len(argv) != 5:
        raise SystemExit("usage: collect-sources.py <source> <licenses> <debian packages> <site-packages>")
    out, licenses, packages, site = argv[1:]
    version = next(e for e in os.listdir(site) if re.fullmatch(r"semgrep-[\d.]+\.dist-info", e))[8:-10]
    table = os.path.join(os.path.dirname(os.path.abspath(__file__)), "semgrep-libraries.txt")
    parts = [
        lambda: libraries(out, licenses, site, table, version),
        lambda: engine(out, licenses, version),
        lambda: wheels(licenses, site),
        lambda: go_modules(out, licenses),
        lambda: debian(out, packages),
    ]
    missing = [m for found in in_parallel(lambda part: part(), [(p,) for p in parts]) for m in found or []]
    if missing:
        raise SystemExit("no license text found for:\n" + "\n".join("  " + m for m in sorted(missing)))


if __name__ == "__main__":
    main(sys.argv)
