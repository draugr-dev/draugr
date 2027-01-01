#!/usr/bin/env bash
# Scans a checkout owned by each kind of user with an image built from this folder's Dockerfile.
#
#   contrib/docker/check-owners.sh <image>
#
# The image runs as user 1000, and git refuses a repository another user owns unless it is told to
# trust it, so a checkout owned by 1000 alone would pass whatever the image's git settings are. Each
# scan has to find the made-up key committed below: a scan that could not read the repository exits
# non-zero as well, and only the finding tells them apart.
set -euo pipefail

image=${1:?usage: check-owners.sh <image>}
volume=draugr-check-owners-$$
trap 'docker volume rm -f "$volume" >/dev/null' EXIT
docker volume create "$volume" >/dev/null

# The repositories are made in a volume by the image's own root, so the check needs no root here.
docker run --rm -i -u 0 -v "$volume":/work --entrypoint bash "$image" -s <<'SETUP'
set -euo pipefail
export HOME=/tmp
git config --global user.name check && git config --global user.email check@example.com
git config --global init.defaultBranch main
key="ghp_$(tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 36 || true)"
make_repo() {
  git init -q "$1"
  printf 'package k\n\nconst k = "%s"\n' "$key" > "$1/k.go"
  printf 'project: owners\nconfig:\n  controls: {secrets: {enabled: true}}\ncomponents:\n  - name: web\n    repositories: [{url: %s}]\n' "$2" > "$1/draugr.saga.yaml"
  git -C "$1" add k.go draugr.saga.yaml
  git -C "$1" commit -qm check
}
make_repo /work .
make_repo /work/nested /work/nested
SETUP

failed=0
for owner in 1000 1001 0; do
  docker run --rm -u 0 -v "$volume":/work --entrypoint chown "$image" -R "$owner:$owner" /work
  for descriptor in draugr.saga.yaml nested/draugr.saga.yaml; do
    out=$(docker run --rm -v "$volume":/work "$image" scan "$descriptor" --offline --format json 2>&1) || true
    if grep -q '"k.go"' <<<"$out"; then
      echo "ok: $descriptor owned by $owner is scanned"
    else
      echo "FAIL: $descriptor owned by $owner: the scan did not report the key in k.go" >&2
      tail -20 <<<"$out" >&2
      failed=1
    fi
  done
done
exit "$failed"
