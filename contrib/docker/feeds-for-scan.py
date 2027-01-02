#!/usr/bin/env python3
"""Print the feeds a `draugr scan` with these arguments reads, one line, separated by spaces.

    feeds-for-scan.py scan --kev cache draugr.saga.yaml

A descriptor's feeds come from `draugr doctor`, which applies the scan's own rules. A --kev or --epss
flag overrides the descriptor, as it does in the scan. Without a descriptor only a flag can ask for
KEV or EPSS, and the Go vulnerability database is fetched in case the tree holds a go.mod.

Where this cannot tell, it prints KEV, EPSS and the Go database, and says why: a feed nobody reads costs a download, and one the scan
reads and does not have can stop it.
"""

import json
import os
import re
import subprocess
import sys

# What is fetched where the scan's own feeds are not known.
FALLBACK = ["kev", "epss", "govulndb"]
DESCRIPTORS = (".saga.yaml", ".saga.yml")
# The first release whose doctor lists the feeds a scan reads. An earlier one lists none, whatever
# the descriptor asks for.
DOCTOR_LISTS_FEEDS = (0, 211, 1)


class CannotTell(Exception):
    """The arguments or the descriptor do not say which feeds the scan reads."""


def read_args(args):
    """The --kev, --epss and --config values given, and the descriptor or folder, None for neither."""
    flags, target, unclear = {}, None, []
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        name, eq, value = arg.partition("=")
        if arg == "--":
            target = args[i] if i < len(args) else target
            break
        if name in ("--kev", "--epss", "--config"):
            if not eq:
                if i == len(args):
                    raise CannotTell(f"{name} has no value")
                value = args[i]
                i += 1
            flags[name[2:]] = value
        elif not arg.startswith("-"):
            target = arg
        elif not eq and i < len(args) and not args[i].startswith("-"):
            # The value of this flag, or the descriptor after a flag that takes none.
            if args[i].endswith(DESCRIPTORS):
                target = args[i]
            else:
                unclear.append(args[i])
            i += 1
    if target is None and any(os.path.exists(a) for a in unclear):
        raise CannotTell("cannot tell which argument is the descriptor or folder · put it right after `scan`")
    return flags, target


def descriptor(target):
    """The descriptor the scan loads, or None where it scans a folder that holds none."""
    target = target or "."
    if os.path.isfile(target):
        return target
    if not os.path.isdir(target):
        raise CannotTell(f"{target} is not here")
    found = [
        e.path
        for e in os.scandir(target)
        if not e.is_dir(follow_symlinks=False) and e.name.endswith(DESCRIPTORS)
    ]
    if len(found) > 1:
        raise CannotTell(f"{target} holds {len(found)} descriptors")
    return found[0] if found else None


def doctor_feeds(path, config):
    """The feeds doctor says a scan of the descriptor reads."""
    cmd = ["draugr", "doctor", "--json", path]
    if config is not None:
        cmd += ["--config", config]
    # Offline, because which feeds are read does not depend on the network, and the checks that use
    # it take time. Its exit code says whether the scan would run, which is not the question here.
    done = subprocess.run(
        cmd, env={**os.environ, "DRAUGR_OFFLINE": "1"}, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, check=False,
    )
    report = json.loads(done.stdout)
    version = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", report["draugr"]["version"])
    if not version or tuple(map(int, version.groups())) < DOCTOR_LISTS_FEEDS:
        raise CannotTell("the image's Draugr is older than v0.211.1 · build the image again with --no-cache")
    if not report["descriptor"]["valid"]:
        raise CannotTell("draugr doctor could not read the descriptor offline · check it with `draugr validate`")
    return [f["name"] for f in report.get("feeds", [])]


def feeds_for(args):
    flags, target = read_args(args)
    path = descriptor(target)
    names = doctor_feeds(path, flags.get("config")) if path else ["govulndb"]
    for feed in ("kev", "epss"):
        if feed not in flags:
            continue
        names = [n for n in names if n != feed]
        if flags[feed] in ("auto", "cache"):
            # A scan that reads KEV or EPSS looks up a Go advisory's CVE in the Go database.
            names += [feed, "govulndb"]
    return list(dict.fromkeys(names))


def main():
    try:
        names = feeds_for(sys.argv[2:])
    except (CannotTell, OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        why = e if isinstance(e, (CannotTell, OSError)) else "draugr doctor gave no report"
        print(
            f"fetching KEV, EPSS and the Go vulnerability database, as this scan's feeds are not known: {why}",
            file=sys.stderr,
        )
        names = FALLBACK
    print(" ".join(names))


if __name__ == "__main__":
    main()
