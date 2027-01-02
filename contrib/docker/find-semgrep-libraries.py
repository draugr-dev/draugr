#!/usr/bin/env python3
"""Writes semgrep-libraries.txt beside itself: the source package of each native library in Semgrep's wheels.

    find-semgrep-libraries.py <semgrep version>

`pinbump` runs it when Draugr's Semgrep pin moves. Semgrep's wheels carry libraries copied from the system they
were built on, with nothing that names their version. Each library holds a build ID, and the package
indexes of AlmaLinux 9 and EPEL 9 list the build IDs of the packages they publish, so the ID names the
exact package, and the package names its source. Needs readelf, zstd and the network.
"""

import gzip
import hashlib
import io
import json
import lzma
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

ARCHES = {"amd64": "x86_64", "arm64": "aarch64"}
INDEXES = (
    "https://repo.almalinux.org/almalinux/9/BaseOS/{arch}/os/",
    "https://repo.almalinux.org/almalinux/9/AppStream/{arch}/os/",
    "https://dl.fedoraproject.org/pub/epel/9/Everything/{arch}/",
)
SOURCES = {
    "BaseOS": "https://repo.almalinux.org/vault/9/BaseOS/Source/Packages/{rpm}",
    "AppStream": "https://repo.almalinux.org/vault/9/AppStream/Source/Packages/{rpm}",
    "epel": "https://dl.fedoraproject.org/pub/epel/9/Everything/source/tree/Packages/{initial}/{rpm}",
}
TREE_SITTER = "https://github.com/tree-sitter/tree-sitter/archive/refs/tags/v{version}.tar.gz"
TREE_SITTER_VERSION = (
    "https://raw.githubusercontent.com/semgrep/semgrep/v{version}/"
    "libs/ocaml-tree-sitter-semgrep/core/tree-sitter-version"
)


def get(url):
    with urllib.request.urlopen(url, timeout=300) as r:
        return r.read()


def unpack(data):
    if data[:2] == b"\x1f\x8b":
        return gzip.decompress(data)
    if data[:4] == b"\x28\xb5\x2f\xfd":
        return subprocess.run(["zstd", "-dc"], input=data, capture_output=True, check=True).stdout
    if data[:6] == b"\xfd7zXZ\0":
        return lzma.decompress(data)
    return data


def libraries(version, arch):
    """Returns {library: build ID} of one wheel."""
    files = json.loads(get(f"https://pypi.org/pypi/semgrep/{version}/json"))["urls"]
    wheel = next(f for f in files if f["filename"].endswith(f"_{arch}.whl") and "manylinux" in f["filename"])
    data = get(wheel["url"])
    if hashlib.sha256(data).hexdigest() != wheel["digests"]["sha256"]:
        raise SystemExit(f"{wheel['filename']} is not the file PyPI describes")
    found = {}
    with zipfile.ZipFile(io.BytesIO(data)) as z, tempfile.TemporaryDirectory() as tmp:
        for name in z.namelist():
            if "/bin/libs/" in name and not name.endswith("/"):
                path = z.extract(name, tmp)
                notes = subprocess.run(["readelf", "-n", path], check=True, capture_output=True, text=True).stdout
                found[os.path.basename(name)] = re.search(r"Build ID: (\w+)", notes)[1]
    return found


def source_packages(ids, arch):
    """Returns {build ID: source package URL} for the IDs the indexes list."""
    found = {}
    for index in INDEXES:
        base = index.format(arch=arch)
        where = dict(
            re.findall(r'<data type="(\w+)">.*?<location href="([^"]+)"', get(base + "repodata/repomd.xml").decode(), re.S)
        )
        files = unpack(get(base + where["filelists"])).decode("utf-8", "replace")
        packages = {}
        for pkgid, body in re.findall(r'<package pkgid="(\w+)"[^>]*>(.*?)</package>', files, re.S):
            for a, b in re.findall(r"/\.build-id/(\w\w)/(\w+)", body):
                if a + b in ids and a + b not in found:
                    packages.setdefault(pkgid, []).append(a + b)
        if not packages:
            continue
        template = SOURCES[next(k for k in SOURCES if k in base)]
        for package in re.findall(r'<package type="rpm">.*?</package>', unpack(get(base + where["primary"])).decode(), re.S):
            pkgid = re.search(r"<checksum[^>]*>(\w+)<", package)[1]
            rpm = re.search(r"<rpm:sourcerpm>(.*?)<", package)
            for i in packages.get(pkgid, ()):
                found[i] = template.format(rpm=rpm[1], initial=rpm[1][0].lower())
    return found


def main(argv):
    if len(argv) != 2:
        raise SystemExit("usage: find-semgrep-libraries.py <semgrep version>")
    version, rows, urls = argv[1], [], {}
    for name, arch in ARCHES.items():
        ids = libraries(version, arch)
        found = source_packages(set(ids.values()), arch)
        for library, build_id in sorted(ids.items()):
            if library.startswith("libtree-sitter."):  # built by Semgrep's own build
                pin = get(TREE_SITTER_VERSION.format(version=version)).decode().strip()
                found[build_id] = TREE_SITTER.format(version=pin)
            if build_id not in found:
                raise SystemExit(f"{library} ({name}, build ID {build_id}) is in no index read, so its source is unknown")
            rows.append((name, library, build_id, found[build_id]))
    for url in sorted({r[3] for r in rows}):
        print(f"reading {url}", file=sys.stderr)
        urls[url] = hashlib.sha256(get(url)).hexdigest()
    lines = [
        "# The native libraries in Semgrep's wheels and the source each was built from.",
        "# Written by find-semgrep-libraries.py: run it again when Draugr's Semgrep pin moves.",
        f"semgrep {version}",
        *(f"source {digest} {url}" for url, digest in sorted(urls.items())),
        *(f"library {name} {library} {i} {os.path.basename(url)}" for name, library, i, url in rows),
    ]
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "semgrep-libraries.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main(sys.argv)
