#!/usr/bin/env bash
# Render the Homebrew formula for a released version, for the `draugr-dev/homebrew-tap` repository.
#
# The four checksums come from the release's own checksums.txt, which the release workflow signs, and
# never from hashing a download here: a hash taken from a download certifies whatever was downloaded.
# Verify the signature before passing the file in.
#
# Usage: render-formula.sh <version> <checksums.txt>      # version with or without the leading v
set -euo pipefail

VERSION="${1:?usage: render-formula.sh <version> <checksums.txt>}"
VERSION="${VERSION#v}"
CHECKSUMS="${2:?usage: render-formula.sh <version> <checksums.txt>}"
TEMPLATE="$(cd "$(dirname "$0")" && pwd)/draugr.rb.tmpl"

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a release version: $VERSION" >&2; exit 1; }
[ -r "$CHECKSUMS" ] || { echo "cannot read $CHECKSUMS" >&2; exit 1; }

formula=$(<"$TEMPLATE")
for platform in darwin_amd64 darwin_arm64 linux_amd64 linux_arm64; do
  asset="draugr_${VERSION}_${platform}.tar.gz"
  sha=$(awk -v f="$asset" '$2 == f { print $1 }' "$CHECKSUMS")
  [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || { echo "$CHECKSUMS has no one SHA-256 for $asset" >&2; exit 1; }
  formula="${formula//__SHA256_${platform}__/$sha}"
done
formula="${formula//__VERSION__/$VERSION}"

if [[ "$formula" == *__* ]]; then
  echo "a placeholder in $TEMPLATE was not filled" >&2
  exit 1
fi
printf '%s\n' "$formula"
