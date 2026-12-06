#!/usr/bin/env bash
# One component imports an OSV-Scanner report of a Cargo.lock, whose packages each carry a package
# URL, and the descriptor turns on dependency health, which asks deps.dev about those packages during
# the scan. The scan runs with HTTPS_PROXY at a closed local port, so the lookup fails on every
# machine, online or not, and report.json records it under consulted with why and how many packages
# it was asked about. An import, so no scanner runs and nothing else needs the network.
. "$(dirname "${BASH_SOURCE[0]}")/../fixture.sh"

git_ init -q -b main
cp "$(dirname "${BASH_SOURCE[0]}")/../../../../internal/scanners/testdata/osv-scanner/cargo.json" osv.json

cat >draugr.saga.yaml <<'YAML'
project: shop
config:
  dependencyHealth:
    enabled: true
components:
  - name: api
    exposure: public
    criticality: critical
    imports:
      - control: sca
        file: osv.json
        format: osv-scanner-json
YAML

git_ add -A
git_ commit -q -m "Import the dependency scan"
HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 NO_PROXY= report . 2>/dev/null
