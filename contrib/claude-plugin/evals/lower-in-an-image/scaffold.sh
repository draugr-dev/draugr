#!/usr/bin/env bash
. "$(dirname "${BASH_SOURCE[0]}")/../fixture.sh"
repo
# An imported scan of the database image holds one advisory against a Go module, and the verdict on it
# was read from a program inside the image. The repository's own code has no part in it, so an answer
# about what this project calls is the wrong one.
mkdir -p reports
cat >reports/image.sarif <<'JSON'
{
  "version": "2.1.0",
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "runs": [{
    "tool": {"driver": {"name": "image-fixture", "version": "1.0.0", "rules": [
      {"id": "CVE-2026-0002", "shortDescription": {"text": "example.com/unpack can be made to use all of a process's memory"}, "help": {"text": "Upgrade example.com/unpack to v1.2.1."}, "properties": {"security-severity": "8.1"}}
    ]}},
    "results": [{
      "ruleId": "CVE-2026-0002",
      "level": "error",
      "message": {"text": "example.com/unpack can be made to use all of a process's memory"},
      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "postgres:16-alpine"}}}],
      "properties": {
        "security-severity": "8.1",
        "package": {"name": "example.com/unpack", "version": "v1.2.0", "fixedVersion": "v1.2.1", "ecosystem": "gobinary", "purl": "pkg:golang/example.com/unpack@v1.2.0"}
      }
    }]
  }]
}
JSON
git_ add reports/image.sarif
git_ commit -q -m "Record the scan of the database image"
API_EXTRA="    imports:
      - control: images
        file: reports/image.sarif
"
descriptor
sarif_only .
# An import cannot set the fields Draugr writes itself, so the verdict goes into results.sarif here,
# as a scan running govulncheck writes it. The security-severity is on this finding alone.
verdict='"image":"postgres:16-alpine","reachability":{"state":"unreachable","analyzer":"govulncheck","method":"program-symbols","rankedAs":"medium","programs":["usr/local/bin/gosu"]},'
sed "s|\"security-severity\": *\"8.1\"|$verdict&|" results.sarif >results.sarif.new
mv results.sarif.new results.sarif
test "$(grep -c '"reachability":' results.sarif)" = 1
