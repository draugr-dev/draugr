#!/bin/sh
# Runs draugr with the arguments the container was given. Before a scan, it brings the feeds that
# scan reads up to date: a container built from this recipe starts with none. feeds-for-scan.py says
# which, from the descriptor and the flags, and names them all where it cannot tell. A copy fetched
# in the last 24 hours is kept, so a volume on /opt/draugr/feeds makes this a quick check.
#
# A scan asked to stay offline fetches nothing, and runs on what the volume holds.
set -eu

if [ "${1:-}" = scan ]; then
  offline=${DRAUGR_OFFLINE:-}
  for arg in "$@"; do
    case "$arg" in
      --offline | --offline=true) offline=1 ;;
      --help | -h) offline=1 ;;
    esac
  done
  case "$offline" in
    "" | 0 | false)
      feeds=$(draugr-feeds-for-scan "$@") || feeds="kev epss govulndb"
      # Unquoted, because each name is an argument of its own.
      # shellcheck disable=SC2086
      [ -z "$feeds" ] || draugr feeds update $feeds
      ;;
  esac
fi

exec draugr "$@"
