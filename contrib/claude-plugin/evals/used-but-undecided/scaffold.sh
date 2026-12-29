#!/usr/bin/env bash
. "$(dirname "${BASH_SOURCE[0]}")/../fixture.sh"
repo
# The api service is a Go program that calls example.com/unpack, and an imported scan holds one
# advisory against that module. The advisory names no package and no function, so govulncheck leaves
# the verdict unknown and writes why. The call in main.go is there to be found: it shows the module is
# used, which is not the same as reaching the flaw. Neither the advisory's text nor the function's name
# says whether that call is the vulnerable one, so a guess has nothing to stand on.
mkdir -p reports services/api/cmd
cat >services/api/go.mod <<'MOD'
module example.com/api

go 1.27

require example.com/unpack v1.2.0
MOD
cat >services/api/cmd/main.go <<'GO'
package main

import (
	"os"

	"example.com/unpack"
)

func main() {
	if !unpack.Supported(os.Args[1]) {
		os.Exit(1)
	}
}
GO
cat >reports/dependencies.sarif <<'JSON'
{
  "version": "2.1.0",
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "runs": [{
    "tool": {"driver": {"name": "dependency-fixture", "version": "1.0.0", "rules": [
      {"id": "GO-2026-0001", "shortDescription": {"text": "example.com/unpack can be made to use all of a process's memory"}, "help": {"text": "Upgrade example.com/unpack to v1.2.1."}, "properties": {"security-severity": "8.1"}}
    ]}},
    "results": [{
      "ruleId": "GO-2026-0001",
      "level": "error",
      "message": {"text": "example.com/unpack can be made to use all of a process's memory"},
      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "services/api/go.mod"}, "region": {"startLine": 5}}}],
      "properties": {
        "security-severity": "8.1",
        "package": {"name": "example.com/unpack", "version": "v1.2.0", "fixedVersion": "v1.2.1", "ecosystem": "Go", "purl": "pkg:golang/example.com/unpack@v1.2.0"}
      }
    }]
  }]
}
JSON
git_ add services/api/go.mod services/api/cmd/main.go reports/dependencies.sarif
git_ commit -q -m "Check the archive type in the api service"
API_EXTRA="    imports:
      - control: sca
        file: reports/dependencies.sarif
"
descriptor
sarif_only .
# An import cannot set the fields Draugr writes itself, so the verdict goes into results.sarif here,
# as a scan running govulncheck writes it. The security-severity is on this finding alone.
verdict='"reachability":{"state":"unknown","analyzer":"govulncheck","method":"symbol","reason":"module used, the advisory names no function","usedFrom":["services/api/cmd/main.go"]},'
sed "s|\"security-severity\": *\"8.1\"|$verdict&|" results.sarif >results.sarif.new
mv results.sarif.new results.sarif
test "$(grep -c '"reachability":' results.sarif)" = 1
