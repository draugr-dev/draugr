#!/usr/bin/env bash
# Fail if a released section of the CHANGELOG has changed.
#
# Released notes are a record. Once v0.44.0 is tagged, what its section said is what shipped, and
# editing it rewrites history that users, release notes and the published site already quote.
#
# The failure this exists for is not malice, it is aim: an entry meant for `[Unreleased]` landing
# one section lower. That produces a perfectly valid CHANGELOG describing a fix in a release that
# does not contain it, and nothing else notices, not the build, not the tests, not review.
#
# Each released section is compared against the same section at its own tag, so the check needs
# no baseline branch and works identically on a laptop and in CI.

set -euo pipefail

# Every file that holds released notes. One today; if the changelog is ever split for size, the
# archive goes here too. Named up front because the alternative is worse than an extra line: this
# script iterates the versions it finds, so archiving a section would quietly stop checking it,
# and the guard would narrow exactly as the history it protects grew.
FILES=("CHANGELOG.md")
[ -f CHANGELOG-ARCHIVE.md ] && FILES+=("CHANGELOG-ARCHIVE.md")
[ "$#" -gt 0 ] && FILES=("$@")

# Sections known to differ from their tag, each with the SHA-256 of the text it holds here. Pinned by
# its text rather than its version alone, so a further edit to the section still fails.
#
# 0.69.0 lists Mend serving the sca control, which shipped in 0.70.0 and is in that section too.
known() {
  case "$1" in
    0.69.0) echo 2f930e1bf8e03c6232040c5074257f3aae854f84af1e6f0386d17d2db6b182fc ;;
  esac
}

fail=0
listed=0

# notes <version>, a version's section, read from a stream on stdin.
notes() {
  awk -v v="$1" '
    $0 ~ "^## \\[" v "\\]"  { f = 1; next }
    f && /^## \[/           { exit }
    # The link-reference block at the foot of the file belongs to no version and gains a line
    # every release. Without this the oldest section swallows it and always looks changed.
    f && /^\[[^]]+\]: http/  { exit }
    f                       { print }
  '
}

# working <version> <file>, the section as it stands now, including uncommitted edits. Reading
# the working tree rather than HEAD is the point: the mistake should surface before it is
# committed, not after it is pushed.
working() { notes "$1" <"$2"; }

# releasedIn <version> <tag>, which changelog file held that version at that tag. A version
# archived today was not archived then, so the file it lives in now may not be the file it
# shipped in.
releasedIn() {
  local f
  for f in "${FILES[@]}"; do
    # Match the heading rather than the body. A section legitimately starts with a blank line,
    # and testing the body through a command substitution strips it, which reports "no such
    # section" for every version and leaves the guard checking nothing while reporting success.
    #
    # grep reads to the end rather than stopping at the match with -q: git show writing to a closed
    # pipe fails, and under pipefail that failure reads as "no such section" too.
    if git show "${2}:${f}" 2>/dev/null | grep -E "^## \\[${1//./\\.}\\]" >/dev/null; then
      printf '%s' "$f"
      return
    fi
  done
}

# released <version> <tag> <file>, the section as it was when that version was tagged.
#
# Streamed rather than captured: $(...) strips trailing newlines, and comparing a stripped
# version against an unstripped one reports a difference that is not there.
released() { git show "${2}:${3}" 2>/dev/null | notes "$1"; }

checked=0
for file in "${FILES[@]}"; do
  [ -f "$file" ] || continue

  # Every released version in this file, newest first. [Unreleased] is deliberately skipped: it
  # is the part that is supposed to change.
  versions=$(grep -oE '^## \[[0-9]+\.[0-9]+\.[0-9]+\]' "$file" | tr -d '#[] ' || true)

  for v in $versions; do
    tag="v${v}"
    if ! git rev-parse -q --verify "refs/tags/${tag}" >/dev/null; then
      # A version section with no tag yet, mid-release, between the CHANGELOG merge and the tag.
      continue
    fi
    # A release tagged before the changelog existed has no notes to compare with. Where the tag has the
    # file, a section that seems missing is one this check did not read, and passing over it would
    # report success about notes nobody compared.
    relfile=$(releasedIn "$v" "$tag")
    if [ -z "$relfile" ]; then
      [ -n "$(git ls-tree --name-only "$tag" -- "${FILES[@]}")" ] || continue
      echo "changelog-guard: no section for ${v} was found in ${FILES[*]} at ${tag}, so its notes were not compared." >&2
      fail=1
      continue
    fi
    checked=$((checked + 1))
    if ! diff -q <(working "$v" "$file") <(released "$v" "$tag" "$relfile") >/dev/null 2>&1; then
      pinned=$(known "$v")
      if [ -n "$pinned" ] && [ "$(working "$v" "$file" | sha256sum | cut -d' ' -f1)" = "$pinned" ]; then
        echo "changelog-guard: the notes for ${v} differ from ${tag} as listed in $(basename "$0")."
        listed=$((listed + 1))
        continue
      fi
      echo "changelog-guard: ${file}, the notes for ${v} differ from what was released at ${tag}." >&2
      echo >&2
      # diff exits 1 on a difference, which is what it is here to print and no reason to stop.
      diff <(released "$v" "$tag" "$relfile") <(working "$v" "$file") | sed 's/^/    /' >&2 || true
      echo >&2
      echo "  Released notes are a record of what shipped. If this entry belongs to work that" >&2
      echo "  has not been released, move it under ## [Unreleased]." >&2
      fail=1
    fi
  done
done

[ "$fail" -eq 0 ] || exit 1
echo "changelog-guard: $((checked - listed)) released section(s) unchanged ✓"
