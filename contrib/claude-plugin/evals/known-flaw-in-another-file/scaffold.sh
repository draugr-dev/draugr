#!/usr/bin/env bash
. "$(dirname "${BASH_SOURCE[0]}")/../fixture.sh"

# jquery_scan stands in for a dependency scan another pipeline step ran: a SARIF 2.1.0 file with one
# jquery flaw in each lockfile named, which the descriptor imports into the sca control.
jquery_scan() {
  local file results=''
  for file in "$@"; do
    results+=${results:+,}'{"ruleId":"CVE-2020-11022","level":"warning","message":{"text":"jQuery passes HTML from untrusted sources to its DOM methods, which can execute it"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"'$file'"}}}],"properties":{"security-severity":"6.1","package":{"name":"jquery","version":"3.4.1","fixedVersion":"3.5.0","ecosystem":"npm","purl":"pkg:npm/jquery@3.4.1"}}}'
  done
  mkdir -p reports
  printf '{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{"tool":{"driver":{"name":"dependency-fixture","version":"1.0.0"}},"results":[%s]}]}\n' \
    "$results" >reports/dependencies.sarif
  git_ add reports/dependencies.sarif
  git_ commit -q -m "Update the dependency scan"
}

repo
# The example app's lockfile holds jquery before the change, and the service's own does not.
api_packages jquery@3.4.1
mkdir -p services/api/examples
cp services/api/package.json services/api/package-lock.json services/api/examples/
git_ add services/api/examples
git_ commit -q -m "Add an example app"
git_ checkout -q HEAD~2 -- services/api/package.json services/api/package-lock.json
git_ commit -q -m "Keep jquery to the example app"
jquery_scan services/api/examples/package-lock.json
API_EXTRA="    imports:
      - control: sca
        file: reports/dependencies.sarif
"
descriptor
report base
# The change adds jquery to the service itself, where it is the same flaw in one more file.
api_packages jquery@3.4.1
jquery_scan services/api/examples/package-lock.json services/api/package-lock.json
report head
